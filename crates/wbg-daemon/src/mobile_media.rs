//! Optional transfers of the phone owner's media. The native wrapper supplies
//! a short-lived yes/no observation, never a network identity or battery history.
use std::num::NonZeroU32;
use std::sync::atomic::AtomicU8;
use tokio::time::{Instant, sleep_until};

use super::{Arc, BYTES_PER_MIB, DaemonCore, DaemonError, Duration, Ordering, Result, watch};
use crate::config::{
    read_saved_media_limit, write_saved_media_limit, write_saved_media_relay_limit,
};

pub(super) struct MobileMedia {
    relay_limit: AtomicU8,
    until: watch::Sender<Option<Instant>>,
}

impl MobileMedia {
    pub(super) fn new(limit: u8) -> Self {
        Self {
            relay_limit: AtomicU8::new(limit),
            until: watch::channel(None).0,
        }
    }

    fn ready(&self) -> bool {
        self.until.borrow().is_some_and(|end| end > Instant::now())
    }

    async fn paused(&self) {
        let mut updates = self.until.subscribe();
        loop {
            let Some(end) = *updates.borrow_and_update() else {
                return;
            };
            if end <= Instant::now() {
                return;
            }
            tokio::select! {
                _ = sleep_until(end) => {}
                _ = updates.changed() => {}
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MediaLimit {
    QuotaMib(NonZeroU32),
    RelayCopyLimit(u8),
}

impl DaemonCore {
    pub(super) fn attachment_relay_limit(&self) -> Option<u8> {
        self.mobile_media
            .as_ref()
            .map(|m| m.relay_limit.load(Ordering::Acquire))
            .or(self.config.media_relay_limit)
    }

    pub(super) fn may_send_copy(&self, index: usize) -> bool {
        self.mobile_media.as_ref().is_none_or(|m| {
            index < usize::from(m.relay_limit.load(Ordering::Acquire)) && (index == 0 || m.ready())
        })
    }

    pub(crate) fn optional_media_ready(&self) -> bool {
        self.mobile_media.as_ref().is_none_or(MobileMedia::ready)
    }

    pub(crate) async fn optional_media_paused(&self) {
        match &self.mobile_media {
            Some(mobile) => mobile.paused().await,
            None => std::future::pending().await,
        }
    }

    pub(crate) fn update_mobile_conditions(&self, allowed: bool) {
        let Some(mobile) = &self.mobile_media else {
            return;
        };
        let now = Instant::now();
        let previous = mobile
            .until
            .send_replace(allowed.then(|| now + Duration::from_secs(15)));
        if allowed && previous.is_none_or(|end| end <= now) {
            self.offline_saves.wake.notify_one();
            self.relay_repair_notify.notify_one();
        }
    }

    pub(crate) async fn save_mobile_limit(self: &Arc<Self>, change: MediaLimit) -> Result<()> {
        let core = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let mobile = core
                .mobile_media
                .as_ref()
                .ok_or_else(|| DaemonError::NotFound("mobile controls".into()))?;
            let guard = core.unlocked.blocking_lock();
            guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let _reload = core
                .media_limit_reload
                .lock()
                .map_err(|_| DaemonError::Io)?;
            let dir = &core.config.data_dir;
            match change {
                MediaLimit::QuotaMib(mib) => {
                    let previous = read_saved_media_limit(dir)?;
                    write_saved_media_limit(dir, Some(mib))?;
                    let quota = u64::from(mib.get()) * BYTES_PER_MIB;
                    if let Err(error) = core.blockstore.set_max_total_bytes(quota) {
                        // A live reservation may prevent lowering the cap.
                        write_saved_media_limit(dir, previous)?;
                        return Err(error.into());
                    }
                }
                MediaLimit::RelayCopyLimit(limit) => {
                    write_saved_media_relay_limit(dir, Some(limit))?;
                    mobile.relay_limit.store(limit, Ordering::Release);
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| DaemonError::Io)?
    }
}
