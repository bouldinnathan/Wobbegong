//! Session-scoped seeding for one DM attachment at a named router.
//! Never persist a temporary grant as a permanent repair schedule.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;

use crate::error::{DaemonError, Result};
use crate::media_repair::{
    connected_relay, dm_attachment, repair_capability, validate_replica_extent,
};
use crate::service::{DaemonCore, UnlockedRuntime, unix_ms};
use crate::types::AttachmentRef;

const MAX_GRANTS: usize = 4;
const MAX_ATTEMPTS: u8 = 3;
const RECHECK: Duration = Duration::from_secs(600);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeedRequest {
    user_consented: bool,
    relay_spec: String,
    minutes: u16,
}

#[derive(Clone, Serialize)]
pub(crate) struct SeedJob {
    pub(crate) id: String,
    pub(crate) message_id: String,
    pub(crate) attachment_index: usize,
    pub(crate) relay_spec: String,
    expires_at_ms: u64,
    pub(crate) attempts: u8,
    last_result: &'static str,
}

struct Grant {
    job: SeedJob,
    contact: String,
    cid: [u8; 32],
    started_ms: u64,
    deadline: Instant,
    next: Instant,
    // Removing a grant cancels the worker's outstanding network future.
    lifetime: watch::Sender<()>,
}

impl Grant {
    fn live(&self, now: Instant, wall_ms: u64) -> bool {
        now < self.deadline && (self.started_ms..self.job.expires_at_ms).contains(&wall_ms)
    }
}

#[derive(Default)]
pub(crate) struct MediaSeeds(BTreeMap<String, Grant>);

impl MediaSeeds {
    pub(crate) fn require(
        &self,
        id: &str,
        message: &str,
        index: usize,
        contact: &str,
        attachment: &AttachmentRef,
    ) -> Result<()> {
        if self.0.get(id).is_some_and(|grant| {
            grant.job.message_id == message
                && grant.job.attachment_index == index
                && grant.contact == contact
                && repair_capability(attachment)
                    .is_ok_and(|cap| cap.blob_cid.as_bytes() == &grant.cid)
                && grant.live(Instant::now(), unix_ms())
        }) {
            Ok(())
        } else {
            Err(DaemonError::ConsentRequired)
        }
    }

    pub(crate) fn revoke_contact(&mut self, contact: &str) {
        self.0.retain(|_, grant| grant.contact != contact);
    }

    pub(crate) fn revoke_copy(&mut self, cid: &[u8; 32]) {
        self.0.retain(|_, grant| grant.cid != *cid);
    }
}

#[test]
fn seed_window_expires_on_either_clock_and_withdrawal_cancels_work() {
    let now = Instant::now();
    let (lifetime, active) = watch::channel(());
    let grant = Grant {
        job: SeedJob {
            id: "grant".into(),
            message_id: "message".into(),
            attachment_index: 0,
            relay_spec: "fixture".into(),
            expires_at_ms: 61_000,
            attempts: 0,
            last_result: "scheduled",
        },
        contact: "peer".into(),
        cid: [1; 32],
        started_ms: 1000,
        deadline: now + Duration::from_secs(60),
        next: now,
        lifetime,
    };
    assert!(grant.live(now, 1000));
    assert!(!grant.live(now, 999));
    assert!(!grant.live(now, 61_000));
    assert!(!grant.live(now + Duration::from_secs(60), 1000));
    let mut seeds = MediaSeeds::default();
    seeds.0.insert(grant.job.id.clone(), grant);
    seeds.revoke_copy(&[2; 32]);
    assert!(active.has_changed().is_ok());
    seeds.revoke_copy(&[1; 32]);
    assert!(active.has_changed().is_err());
}

fn authorized(
    rt: &UnlockedRuntime,
    message_id: &str,
    index: usize,
) -> Result<(String, AttachmentRef)> {
    let (contact, attachment) = dm_attachment(rt, message_id, index)?;
    if !rt.authorized_dm_contact(&contact)?.verified {
        return Err(DaemonError::Forbidden(
            "verify this DM contact before sharing".into(),
        ));
    }
    Ok((contact, attachment))
}

fn prune(rt: &mut UnlockedRuntime) {
    let now = Instant::now();
    let wall = unix_ms();
    let mut grants = std::mem::take(&mut rt.media_seeds.0);
    grants.retain(|_, grant| {
        grant.live(now, wall)
            && authorized(rt, &grant.job.message_id, grant.job.attachment_index).is_ok_and(
                |(peer, attachment)| {
                    peer == grant.contact
                        && repair_capability(&attachment)
                            .is_ok_and(|cap| cap.blob_cid.as_bytes() == &grant.cid)
                },
            )
    });
    rt.media_seeds.0 = grants;
}

impl DaemonCore {
    fn seeding_enabled(&self) -> bool {
        !self.config.mobile_media_controls && !self.config.relay_enabled
    }

    pub(crate) async fn start_media_seed(
        self: &Arc<Self>,
        message_id: &str,
        index: usize,
        request: SeedRequest,
    ) -> Result<String> {
        if !request.user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        if !self.seeding_enabled() {
            return Err(DaemonError::Forbidden(
                "temporary sharing needs a desktop client".into(),
            ));
        }
        if !matches!(request.minutes, 15 | 60) {
            return Err(DaemonError::InvalidInput("choose 15 or 60 minutes".into()));
        }
        let generation = *self.subscribe_vault_locks().borrow();
        let destination = connected_relay(&self.client_routers().await, &request.relay_spec)?;
        let core = Arc::clone(self);
        let message_id = message_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut guard = core.unlocked.blocking_lock();
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            if *core.subscribe_vault_locks().borrow() != generation {
                return Err(DaemonError::VaultLocked);
            }
            core.require_media_destination(&destination)?;
            let relay_spec = destination.to_peer_spec();
            let (contact, attachment) = authorized(rt, &message_id, index)?;
            let cap = repair_capability(&attachment)?;
            let cid = *cap.blob_cid.as_bytes();
            prune(rt);
            let grants = &mut rt.media_seeds.0;
            if grants.len() >= MAX_GRANTS || grants.values().any(|grant| grant.cid == cid) {
                return Err(DaemonError::Conflict(
                    "already shared or temporary sharing limit reached".into(),
                ));
            }
            let bytes = validate_replica_extent(&attachment)?;
            if !core
                .blockstore
                .local_attachment_copy(&cid, bytes)?
                .is_some_and(|copy| !copy.damaged)
            {
                return Err(DaemonError::NotFound("complete local attachment".into()));
            }
            let mut random = [0; 16];
            getrandom::getrandom(&mut random).map_err(|_| DaemonError::Io)?;
            let id = hex::encode(random);
            let now = Instant::now();
            let started_ms = unix_ms();
            let seconds = u64::from(request.minutes) * 60;
            let job = SeedJob {
                id: id.clone(),
                message_id,
                attachment_index: index,
                relay_spec,
                expires_at_ms: started_ms.saturating_add(seconds * 1000),
                attempts: 0,
                last_result: "scheduled",
            };
            grants.insert(
                id.clone(),
                Grant {
                    job,
                    contact,
                    cid,
                    started_ms,
                    next: now,
                    deadline: now + Duration::from_secs(seconds),
                    lifetime: watch::channel(()).0,
                },
            );
            core.relay_repair_notify.notify_one();
            Ok(id)
        })
        .await
        .map_err(|_| DaemonError::Io)?
    }

    pub(crate) async fn list_media_seeds(&self) -> Result<serde_json::Value> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        prune(rt);
        let jobs: Vec<_> = rt.media_seeds.0.values().map(|grant| &grant.job).collect();
        Ok(json!({"enabled":self.seeding_enabled(), "jobs":jobs}))
    }

    pub(crate) async fn withdraw_media_seed(&self, id: &str) -> Result<()> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        rt.media_seeds.0.remove(id);
        Ok(())
    }

    pub(crate) async fn run_due_media_seed(&self) -> Result<()> {
        let (job, vault, attachment, deadline, mut withdrawn) = {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else {
                return Ok(());
            };
            if rt.media_seeds.0.is_empty() {
                return Ok(());
            }
            prune(rt);
            let now = Instant::now();
            let Some(grant) = rt
                .media_seeds
                .0
                .values_mut()
                .filter(|grant| grant.next <= now && grant.job.attempts < MAX_ATTEMPTS)
                .min_by_key(|grant| grant.next)
            else {
                return Ok(());
            };
            // Charge even a failed or interrupted attempt against the cap.
            grant.next = now + RECHECK;
            grant.job.attempts += 1;
            grant.job.last_result = "checking";
            let job = grant.job.clone();
            let deadline = grant.deadline;
            let withdrawn = grant.lifetime.subscribe();
            let (_, attachment) = authorized(rt, &job.message_id, job.attachment_index)?;
            (
                job,
                Arc::downgrade(&rt.vault),
                attachment,
                deadline,
                withdrawn,
            )
        };
        tokio::select! {
            biased;
            _ = withdrawn.changed() => {}
            () = tokio::time::sleep_until(deadline.into()) => {}
            () = async {
                let result = self.seed_from_device(&job, vault.clone(), attachment)
                    .await.unwrap_or("unconfirmed");
                if result == "confirmed" {
                    // Never queue an announcement for later delivery or send on
                    // the strength of a probe. A hint cannot authorize a fetch.
                    let _ = self.send_seed_notice(&job.id, &job.message_id, job.attachment_index).await;
                }
                let mut guard = self.unlocked.lock().await;
                if let Some(rt) = guard.as_mut()
                    && vault.ptr_eq(&Arc::downgrade(&rt.vault))
                    && let Some(grant) = rt.media_seeds.0.get_mut(&job.id)
                {
                    grant.job.last_result = result;
                }
            } => {}
        }
        Ok(())
    }
}
