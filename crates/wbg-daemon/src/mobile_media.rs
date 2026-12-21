//! Optional transfers of the phone owner's media. The native wrapper supplies
//! a short-lived yes/no observation, never a network identity or battery history.
use std::num::NonZeroU32;
use std::sync::atomic::AtomicU8;
use tokio::time::{Instant, sleep_until};

use super::{Arc, BYTES_PER_MIB, DaemonCore, DaemonError, Duration, Ordering, Result, watch};
use crate::config::{save_mobile_relay_limit, stage_mobile_quota};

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
    pub(crate) fn attachment_relay_limit(&self) -> Option<u8> {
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

    pub(super) async fn may_upload_chunk(
        &self,
        placement: Option<&super::UploadPlacement>,
        copy_index: usize,
    ) -> bool {
        if let Some(policy) = placement
            && !policy.current(self).await
        {
            return false;
        }
        // The vault lock can outlast the phone's allowance. Read both the
        // live copy limit and the short-lived signal after that wait.
        self.may_send_copy(copy_index)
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
                    let commit = stage_mobile_quota(dir, mib)?;
                    let quota = u64::from(mib.get()) * BYTES_PER_MIB;
                    core.blockstore
                        .set_max_total_bytes_with_commit(quota, commit)?;
                }
                MediaLimit::RelayCopyLimit(limit) => {
                    save_mobile_relay_limit(dir, limit)?;
                    mobile.relay_limit.store(limit, Ordering::Release);
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| DaemonError::Io)?
    }
}

#[cfg(all(unix, test))]
#[tokio::test]
async fn mobile_pause_while_waiting_for_placement_stops_the_next_extra_chunk() {
    use crate::{CreateAccountRequest, DaemonConfig, DaemonHandle};
    let dir = tempfile::tempdir().unwrap();
    let mut config = DaemonConfig::new(dir.path());
    config.mobile_media_controls = true;
    let daemon = DaemonHandle::spawn(config).await.unwrap();
    let core = &daemon.core;
    core.create_account(CreateAccountRequest {
        alias: "Phone".into(),
        passphrase: "temporary transfer test".into(),
        home_domain: None,
    })
    .await
    .unwrap();
    core.save_mobile_limit(MediaLimit::RelayCopyLimit(2))
        .await
        .unwrap();
    core.update_mobile_conditions(true);
    let placement = {
        let guard = core.unlocked.lock().await;
        super::UploadPlacement::prepare(guard.as_ref().unwrap(), None).unwrap()
    };
    assert!(core.may_send_copy(1));
    {
        let guard = core.unlocked.lock().await;
        let waiting = core.may_upload_chunk(Some(&placement), 1);
        tokio::pin!(waiting);
        // Poll once under the held lock. No scheduler timing or real radio needed.
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("placement did not wait for the vault"),
            () = std::future::ready(()) => {}
        }
        core.update_mobile_conditions(false);
        drop(guard);
        assert!(!waiting.await);
    }
    assert!(core.may_upload_chunk(Some(&placement), 0).await);
    core.update_mobile_conditions(true);
    assert!(core.may_upload_chunk(Some(&placement), 1).await);
    core.save_mobile_limit(MediaLimit::RelayCopyLimit(0))
        .await
        .unwrap();
    assert!(!core.may_upload_chunk(Some(&placement), 0).await);
    daemon.shutdown().await;
}

#[cfg(all(unix, test))]
#[tokio::test]
async fn damaged_mobile_limit_preserves_vault_and_saved_media() {
    use crate::{CreateAccountRequest, DaemonConfig, DaemonHandle, PassphraseRequest};
    use std::{fs, os::unix::fs::symlink};

    let dir = tempfile::tempdir().unwrap();
    let setting = dir.path().join("media-limit-mib");
    let relay_setting = dir.path().join("media-relay-limit");
    let mut config = DaemonConfig::new(dir.path());
    config.mobile_media_controls = true;
    let quota = |mib| MediaLimit::QuotaMib(NonZeroU32::new(mib).unwrap());
    let passphrase = "disposable phone vault";
    let daemon = DaemonHandle::spawn(config.clone()).await.unwrap();
    let core = &daemon.core;
    let owner = core
        .create_account(CreateAccountRequest {
            alias: "Phone".into(),
            passphrase: passphrase.into(),
            home_domain: None,
        })
        .await
        .unwrap()
        .account
        .account_id;
    core.save_mobile_limit(quota(3)).await.unwrap();
    core.save_mobile_limit(MediaLimit::RelayCopyLimit(2))
        .await
        .unwrap();
    let chunk = vec![0x22; 65536];
    for index in 0..17 {
        core.blockstore.put_chunk(&[7; 32], index, &chunk).unwrap();
    }
    daemon.shutdown().await;

    let damaged = b"damaged storage setting";
    fs::write(&setting, damaged).unwrap();
    fs::write(&relay_setting, [0xff]).unwrap();
    assert!(config.load_saved_media_quota().is_err());
    let daemon = DaemonHandle::spawn(config.clone()).await.unwrap();
    let core = &daemon.core;
    assert!(matches!(
        core.save_mobile_limit(quota(9)).await,
        Err(DaemonError::VaultLocked)
    ));
    assert_eq!(fs::read(&setting).unwrap(), damaged);
    let usage = core.media_storage_status().unwrap();
    assert!(usage.configured_quota_unavailable && usage.configured_relay_copy_limit_unavailable);
    assert_eq!(usage.quota_bytes, BYTES_PER_MIB);
    assert_eq!(usage.relay_copy_limit, Some(0));
    assert!(usage.used_bytes > usage.quota_bytes);
    let unlocked = core
        .unlock_account(PassphraseRequest {
            passphrase: passphrase.into(),
        })
        .await
        .unwrap();
    assert_eq!(unlocked.account.account_id, owner);
    assert_eq!(
        core.blockstore.get_chunk(&[7; 32], 16).unwrap(),
        Some(chunk)
    );
    core.save_mobile_limit(quota(9)).await.unwrap();
    core.save_mobile_limit(MediaLimit::RelayCopyLimit(1))
        .await
        .unwrap();
    let usage = core.media_storage_status().unwrap();
    assert_eq!(usage.configured_quota_bytes, Some(9 * BYTES_PER_MIB));
    assert_eq!(usage.quota_bytes, 9 * BYTES_PER_MIB);
    assert_eq!(usage.relay_copy_limit, Some(1));

    let original = dir.path().join("original");
    fs::rename(&setting, &original).unwrap();
    symlink(&original, &setting).unwrap();
    assert!(core.save_mobile_limit(quota(2)).await.is_err());
    assert!(setting.is_symlink());
    assert_eq!(fs::read(&original).unwrap(), b"9\n");
    daemon.shutdown().await;
    assert!(DaemonHandle::spawn(config.clone()).await.is_err());
    fs::remove_file(&setting).unwrap();
    fs::rename(&original, &setting).unwrap();
    let daemon = DaemonHandle::spawn(config).await.unwrap();
    assert_eq!(daemon.core.blockstore.max_total_bytes(), 9 * BYTES_PER_MIB);
    assert_eq!(daemon.core.attachment_relay_limit(), Some(1));
    daemon.shutdown().await;
}
