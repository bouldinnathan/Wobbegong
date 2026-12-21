//! Verify and restore replicas of authorized DM attachments.

use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use tokio::{sync::watch, task::JoinHandle};
use wbg_crypto::{
    AttachmentCapability, BlobCid, MEDIA_CHUNK_BYTES, MediaKey, SUITE_TAG, decrypt_media_chunk,
};
use wbg_overlay::{ReplicaAvailability, RouteHop};
use wbg_vault::{RelayRepairJob, VaultDb};
use zeroize::Zeroizing;

use crate::error::{DaemonError, Result};
use crate::replicas::{MAX_STAGED_BYTES, TAG_BYTES};
use crate::service::{
    DaemonCore, UnlockedRuntime, media_replica_handle, parse_wbg0_or_hex_32, unix_ms,
};
use crate::types::{AttachmentRef, MediaReplicationReport};

const REPAIR_RECHECK_MS: u64 = 10 * 60 * 1000;
const REPAIR_TICK: Duration = Duration::from_secs(15);

// A check just before expiry could miss the loss for another ten minutes.
// A relay can postpone one probe by at most one minute. It cannot shorten
// the interval, suppress later checks or authorize an upload with a date.
fn next_repair_check(normal_ms: u64, expires_at_ms: Option<u64>) -> u64 {
    expires_at_ms
        .and_then(|expiry| expiry.checked_add(1_000))
        .filter(|&probe| probe > normal_ms && probe <= normal_ms.saturating_add(60_000))
        .unwrap_or(normal_ms)
}

#[test]
fn relay_expiry_cannot_accelerate_or_suppress_a_scheduled_check() {
    let due = REPAIR_RECHECK_MS;
    for expiry in [
        None,
        Some(0),
        Some(due - 1_000),
        Some(due + 60_000),
        Some(u64::MAX),
    ] {
        assert_eq!(next_repair_check(due, expiry), due);
    }
    assert_eq!(next_repair_check(due, Some(due)), due + 1_000);
    assert_eq!(next_repair_check(due, Some(due + 59_000)), due + 60_000);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestoreRelayCopyRequest {
    pub(crate) user_consented: bool,
    #[serde(default)]
    pub(crate) include_details: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestoreRelayCopyToRequest {
    pub(crate) user_consented: bool,
    pub(crate) relay_spec: String,
    #[serde(default)]
    pub(crate) include_details: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScheduleRelayRepairRequest {
    user_consented: bool,
    relay_spec: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepairStandbyRequest {
    id: i64,
    message_id: String,
    attachment_index: usize,
    source_relay: String,
    standby_relay: String,
    standby_revision: i64,
    enabled: bool,
    user_consented: bool,
    #[serde(default)]
    promote_now: bool,
}

impl RepairStandbyRequest {
    fn matches(&self, job: &RelayRepairJob) -> bool {
        job.id == self.id
            && job.message_id == self.message_id
            && job.attachment_index == self.attachment_index
            && job.relay_spec == self.source_relay
            && job.standby_revision.unwrap_or(0) == self.standby_revision
    }
}

#[derive(Clone, Copy)]
enum StandbyTrigger {
    CompleteAndDraining,
    UserWithLocalCopy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifyRelayCopyRequest {
    pub(crate) user_consented: bool,
    pub(crate) source_relay: String,
}

#[derive(Serialize)]
pub(crate) struct VerifiedRelayRead {
    verified_remote_bytes: u64,
    recovery_ms: u128,
    storage_service: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HandoffRelayCopyRequest {
    pub(crate) user_consented: bool,
    pub(crate) source_relay: String,
    pub(crate) destination_relay: String,
    pub(crate) expected_vault_lock_generation: Option<u64>,
    #[serde(default)]
    pub(crate) include_details: bool,
}

#[derive(Serialize)]
pub(crate) struct RelayRepairReport {
    #[serde(flatten)]
    replication: MediaReplicationReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery: Option<RecoveryDetails>,
}

// An acknowledgment can be an idempotent retry. It cannot establish
// new physical allocation, independent service or earned credit.
#[derive(Serialize)]
struct RecoveryDetails {
    verified_local_bytes: u64,
    verified_remote_bytes: u64,
    recovery_ms: u128,
    replication_ms: u128,
    acknowledged_copy_bytes: u64,
    storage_service: &'static str,
}

pub(crate) enum RelayCopyRoute {
    Local(Option<String>),
    ChooseSource(String),
    BetweenRelays {
        source: String,
        destination: String,
        expected_vault_lock_generation: Option<u64>,
    },
}

enum RepairSource {
    Local,
    Backup(Vec<u8>),
    Relay(RouteHop),
    LocalOrRelay(Vec<RouteHop>),
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum FileCopyRequest {
    Backup {
        user_consented: bool,
    },
    Restore {
        user_consented: bool,
        ciphertext: String,
    },
}

pub(crate) struct ReplicaRepairAccess<'a> {
    vault: Weak<VaultDb>,
    message_id: &'a str,
    index: usize,
    attachment: AttachmentRef,
    job_id: Option<i64>,
    seed_id: Option<&'a str>,
    standby: Option<StandbyAccess<'a>>,
}

struct StandbyAccess<'a> {
    job: &'a RelayRepairJob,
    source: RouteHop,
    target: RouteHop,
    placement_revision: u64,
}

fn same_router(spec: &str, hop: &RouteHop) -> bool {
    RouteHop::from_peer_spec(spec).is_ok_and(|other| other.hop_pk == hop.hop_pk)
}

fn standby_reserved(jobs: &[RelayRepairJob], job: &RelayRepairJob, target: &RouteHop) -> bool {
    jobs.iter().any(|other| {
        other.id != job.id
            && other.attachment_handle == job.attachment_handle
            && (same_router(&other.relay_spec, target)
                || other
                    .standby_relay
                    .as_deref()
                    .is_some_and(|pin| same_router(pin, target)))
    })
}

fn standby_changed() -> DaemonError {
    DaemonError::Conflict("Repair schedule changed. Refresh and review it again.".into())
}

pub(crate) fn dm_attachment(
    rt: &UnlockedRuntime,
    message_id: &str,
    index: usize,
) -> Result<(String, AttachmentRef)> {
    let (contact, raw) = rt
        .vault
        .live_dm_attachment_source(message_id, unix_ms())?
        .ok_or_else(|| DaemonError::NotFound("DM attachment".into()))?;
    let attachments: Vec<AttachmentRef> = serde_json::from_str(&raw).unwrap_or_default();
    let attachment = attachments
        .into_iter()
        .nth(index)
        .ok_or_else(|| DaemonError::NotFound("DM attachment".into()))?;
    Ok((contact, attachment))
}

pub(crate) fn validate_replica_extent(attachment: &AttachmentRef) -> Result<u64> {
    let ciphertext_bytes = attachment
        .total_bytes
        .saturating_add(u64::from(attachment.chunk_count) * TAG_BYTES as u64);
    if u64::from(attachment.chunk_count)
        != attachment
            .total_bytes
            .div_ceil(MEDIA_CHUNK_BYTES as u64)
            .max(1)
        || ciphertext_bytes > MAX_STAGED_BYTES as u64
    {
        return Err(DaemonError::InvalidInput("invalid replica size".into()));
    }
    Ok(ciphertext_bytes)
}

pub(crate) fn repair_capability(attachment: &AttachmentRef) -> Result<AttachmentCapability> {
    validate_replica_extent(attachment)?;
    let cid = parse_wbg0_or_hex_32(&attachment.blob_cid)?;
    let key = Zeroizing::new(parse_wbg0_or_hex_32(&attachment.media_key)?);
    Ok(AttachmentCapability {
        suite: SUITE_TAG,
        blob_cid: BlobCid(cid),
        media_key: MediaKey::from_bytes(*key),
        mime: attachment.mime.clone(),
        total_bytes: attachment.total_bytes,
        chunk_count: attachment.chunk_count,
        sha256_or_b3: [0; 32],
    })
}

pub(crate) fn connected_relay(relays: &[RouteHop], spec: &str) -> Result<RouteHop> {
    // Use the negotiated address and key from the live peer table.
    relays
        .iter()
        .find(|hop| hop.to_peer_spec() == spec.trim())
        .cloned()
        .ok_or(DaemonError::RelayKeyMismatch)
}

impl DaemonCore {
    pub(crate) async fn check_replica_repair(
        &self,
        access: &ReplicaRepairAccess<'_>,
    ) -> Result<()> {
        if let Some(grant) = &access.standby
            && !self.overlay.has_live_relay_tunnel(&grant.target).await
        {
            return Err(DaemonError::RelayKeyMismatch);
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        self.validate_repair_access(rt, access)
    }

    fn validate_repair_access(
        &self,
        rt: &UnlockedRuntime,
        access: &ReplicaRepairAccess<'_>,
    ) -> Result<()> {
        if !access.vault.ptr_eq(&Arc::downgrade(&rt.vault)) {
            return Err(DaemonError::VaultLocked);
        }
        let (peer, attachment) = dm_attachment(rt, access.message_id, access.index)?;
        if let Some(grant) = &access.standby {
            if !rt.vault.has_repair_standby(grant.job)?
                || !rt.standby_policy_current(grant.placement_revision)
                || self.attachment_relay_limit() == Some(0)
                || !self.overlay.mesh_router_allowed(&grant.source.hop_pk)
                || !self.overlay.mesh_router_allowed(&grant.target.hop_pk)
                || !self.optional_media_ready()
            {
                return Err(standby_changed());
            }
            rt.authorized_dm_contact(&peer)?;
            self.require_media_destination(&grant.source)?;
            self.require_media_destination(&grant.target)?;
        } else if let Some(id) = access.job_id
            && !rt.vault.has_relay_repair(id)?
        {
            return Err(DaemonError::Conflict("relay repair was cancelled".into()));
        }
        if let Some(id) = access.seed_id {
            rt.media_seeds
                .require(id, access.message_id, access.index, &peer, &attachment)?;
            if !rt.authorized_dm_contact(&peer)?.verified {
                return Err(DaemonError::Forbidden("verify this contact first".into()));
            }
        }
        if attachment != access.attachment {
            return Err(DaemonError::Conflict(
                "attachment changed during restore".into(),
            ));
        }
        Ok(())
    }

    // Probe only on a gap in the local copy, and only for automatic source
    // selection. Reports can prioritize a read but never authorize an upload.
    async fn repair_sources(
        &self,
        candidates: &[RouteHop],
        handle: [u8; 32],
        access: &ReplicaRepairAccess<'_>,
    ) -> Result<Vec<RouteHop>> {
        self.check_replica_repair(access).await?;
        let permitted = self.client_routers().await;
        let mut live = Vec::new();
        for hop in candidates {
            if permitted.contains(hop) && self.overlay.has_live_relay_tunnel(hop).await {
                live.push(hop.clone());
            }
        }
        let ciphertext_bytes = validate_replica_extent(&access.attachment)?;
        let reports = self
            .probe_relay_availability(live.clone(), handle, ciphertext_bytes)
            .await;
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        self.validate_repair_access(rt, access)?;
        let mut sources = Vec::new();
        for report in reports {
            let peer = &live[report.index];
            rt.media_sources.observe(
                handle,
                peer.hop_pk,
                access.attachment.chunk_count,
                report.availability,
                report.present,
            );
            if matches!(
                report.availability,
                ReplicaAvailability::Complete | ReplicaAvailability::Partial
            ) {
                sources.push(peer.clone());
            }
        }
        Ok(sources)
    }

    async fn manual_replica_access<'a>(
        &self,
        message_id: &'a str,
        index: usize,
        user_consented: bool,
        expected_lock_generation: Option<u64>,
    ) -> Result<ReplicaRepairAccess<'a>> {
        if !user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if let Some(generation) = expected_lock_generation
            && *self.subscribe_vault_locks().borrow() != generation
        {
            return Err(DaemonError::VaultLocked);
        }
        Ok(ReplicaRepairAccess {
            vault: Arc::downgrade(&rt.vault),
            message_id,
            index,
            attachment: dm_attachment(rt, message_id, index)?.1,
            job_id: None,
            seed_id: None,
            standby: None,
        })
    }

    /// Transfer only ordered ciphertext. The file supplies no authority,
    /// key, file metadata, chunk geometry, message history or router address.
    pub(crate) async fn dm_file_copy(
        &self,
        message_id: &str,
        index: usize,
        request: FileCopyRequest,
    ) -> Result<serde_json::Value> {
        let (consented, file) = match request {
            FileCopyRequest::Backup { user_consented } => (user_consented, None),
            FileCopyRequest::Restore {
                user_consented,
                ciphertext,
            } => (user_consented, Some(ciphertext)),
        };
        let access = self
            .manual_replica_access(message_id, index, consented, None)
            .await?;
        let cap = repair_capability(&access.attachment)?;
        let size = validate_replica_extent(&access.attachment)? as usize;
        if size > crate::ipc::MAX_DM_COPY_BYTES {
            return Err(DaemonError::InvalidInput(
                "attachment exceeds backup size limit".into(),
            ));
        }
        let _permit = self
            .attachment_transfer_slot
            .try_acquire()
            .map_err(|_| DaemonError::Conflict("another attachment transfer is running".into()))?;
        let restore = file.is_some();
        let source = if let Some(encoded) = file {
            let invalid = || DaemonError::InvalidInput("invalid attachment backup".into());
            if encoded.len() != size.div_ceil(3) * 4 {
                return Err(invalid());
            }
            let bytes = STANDARD.decode(encoded).map_err(|_| invalid())?;
            if bytes.len() != size {
                return Err(invalid());
            }
            RepairSource::Backup(bytes)
        } else {
            RepairSource::Local
        };
        let handle = media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key);
        let mut chunks = Vec::with_capacity(cap.chunk_count as usize);
        self.read_verified_copy(source, &access, &cap, handle, Some(&mut chunks))
            .await?;
        if !restore {
            let ciphertext = STANDARD.encode(chunks.concat());
            self.check_replica_repair(&access).await?;
            return Ok(serde_json::json!({ "ciphertext": ciphertext }));
        }
        // Commit under the same vault lock as the live grant check. The
        // blockstore checks quota and swaps all chunks in one transaction.
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        self.validate_repair_access(rt, &access)?;
        self.blockstore
            .save_offline_attachment(cap.blob_cid.as_bytes(), &chunks)?;
        Ok(serde_json::json!({ "available_offline": true }))
    }

    pub(crate) async fn verify_relay_copy(
        &self,
        message_id: &str,
        index: usize,
        request: VerifyRelayCopyRequest,
    ) -> Result<VerifiedRelayRead> {
        let access = self
            .manual_replica_access(message_id, index, request.user_consented, None)
            .await?;
        let relay = connected_relay(&self.client_routers().await, &request.source_relay)?;
        let _permit = self
            .attachment_transfer_slot
            .try_acquire()
            .map_err(|_| DaemonError::Conflict("another attachment transfer is running".into()))?;
        let cap = repair_capability(&access.attachment)?;
        let handle = media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key);
        // No local fallback, second source, retained chunks or upload phase.
        // Bound the complete read inside the CLI's one-minute response timeout.
        let started = Instant::now();
        let (_, verified_remote_bytes) = tokio::time::timeout(
            Duration::from_secs(55),
            self.read_verified_copy(RepairSource::Relay(relay), &access, &cap, handle, None),
        )
        .await
        .map_err(|_| DaemonError::RequestTimeout)??;
        self.check_replica_repair(&access).await?;
        Ok(VerifiedRelayRead {
            verified_remote_bytes,
            recovery_ms: started.elapsed().as_millis(),
            storage_service: "unverified",
        })
    }

    pub(crate) async fn restore_relay_copy(
        &self,
        message_id: &str,
        index: usize,
        user_consented: bool,
        route: RelayCopyRoute,
        include_details: bool,
    ) -> Result<RelayRepairReport> {
        let generation = match &route {
            RelayCopyRoute::BetweenRelays {
                expected_vault_lock_generation,
                ..
            } => *expected_vault_lock_generation,
            _ => None,
        };
        let access = self
            .manual_replica_access(message_id, index, user_consented, generation)
            .await?;
        let relays = self.client_routers().await;
        let (source, destinations) = match route {
            RelayCopyRoute::Local(None) => {
                let had_relays = !relays.is_empty();
                let eligible = self.eligible_media_destinations(relays);
                if had_relays && eligible.is_empty() {
                    return Err(DaemonError::Forbidden(
                        "media uploads are disabled for every connected router".into(),
                    ));
                }
                (RepairSource::Local, eligible)
            }
            RelayCopyRoute::Local(Some(spec)) => {
                (RepairSource::Local, vec![connected_relay(&relays, &spec)?])
            }
            RelayCopyRoute::ChooseSource(spec) => {
                let destination = connected_relay(&relays, &spec)?;
                let sources = relays
                    .into_iter()
                    .filter(|source| source.hop_pk != destination.hop_pk)
                    .collect();
                (RepairSource::LocalOrRelay(sources), vec![destination])
            }
            RelayCopyRoute::BetweenRelays {
                source,
                destination,
                ..
            } => {
                let source = connected_relay(&relays, &source)?;
                let destination = connected_relay(&relays, &destination)?;
                if source.hop_pk == destination.hop_pk {
                    return Err(DaemonError::InvalidInput(
                        "choose two different relays".into(),
                    ));
                }
                (RepairSource::Relay(source), vec![destination])
            }
        };
        let _permit = self
            .attachment_transfer_slot
            .try_acquire()
            .map_err(|_| DaemonError::Conflict("another attachment transfer is running".into()))?;
        let cap = repair_capability(&access.attachment)?;
        let handle = media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key);
        let (replication, recovery) = self
            .transfer_repair(source, &destinations, &access, &cap, handle)
            .await?;
        Ok(RelayRepairReport {
            replication,
            recovery: include_details.then_some(recovery),
        })
    }

    async fn transfer_repair(
        &self,
        source: RepairSource,
        destinations: &[RouteHop],
        access: &ReplicaRepairAccess<'_>,
        cap: &AttachmentCapability,
        handle: [u8; 32],
    ) -> Result<(MediaReplicationReport, RecoveryDetails)> {
        // Refuse a denied destination before asking any source about a file.
        // An explicit request must never be redirected to a different key.
        for hop in destinations {
            self.require_media_destination(hop)?;
        }
        // validate_replica_extent caps the single in-flight buffer at 64 MiB.
        // Retain only ciphertext until both ordered digests have passed.
        let started = Instant::now();
        let mut chunks = Vec::with_capacity(cap.chunk_count as usize);
        let (verified_local_bytes, verified_remote_bytes) = self
            .read_verified_copy(source, access, cap, handle, Some(&mut chunks))
            .await?;
        let recovered = Instant::now();
        let replication = self
            .replicate_media_chunks(handle, &chunks, destinations, Some(access))
            .await?;
        let recovery = RecoveryDetails {
            verified_local_bytes,
            verified_remote_bytes,
            recovery_ms: recovered.duration_since(started).as_millis(),
            replication_ms: recovered.elapsed().as_millis(),
            acknowledged_copy_bytes: (verified_local_bytes + verified_remote_bytes)
                .saturating_mul(replication.replicas_stored as u64),
            storage_service: "unverified",
        };
        Ok((replication, recovery))
    }

    async fn read_verified_copy(
        &self,
        source: RepairSource,
        access: &ReplicaRepairAccess<'_>,
        cap: &AttachmentCapability,
        handle: [u8; 32],
        mut retained: Option<&mut Vec<Vec<u8>>>,
    ) -> Result<(u64, u64)> {
        let mut verified_local_bytes = 0_u64;
        let mut verified_remote_bytes = 0_u64;
        let expected = access
            .attachment
            .sha256_or_b3
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(parse_wbg0_or_hex_32)
            .transpose()?;
        let mut ciphertext_digest = blake3::Hasher::new();
        let mut plaintext_digest = expected.map(|_| blake3::Hasher::new());
        let mut automatic_sources = None;
        for index in 0..cap.chunk_count {
            let local = match &source {
                RepairSource::Relay(_) => None,
                RepairSource::Backup(bytes) => {
                    let width = MEDIA_CHUNK_BYTES + TAG_BYTES;
                    let start = index as usize * width;
                    Some(bytes[start..(start + width).min(bytes.len())].to_vec())
                }
                _ => self.blockstore.get_chunk(cap.blob_cid.as_bytes(), index)?,
            }
            .and_then(|bytes| {
                decrypt_media_chunk(cap, index, &bytes)
                    .ok()
                    .map(|part| (bytes, Zeroizing::new(part)))
            });
            let (ciphertext, plaintext) = if let Some((bytes, part)) = local {
                verified_local_bytes += bytes.len() as u64;
                (bytes, part)
            } else {
                let sources = match &source {
                    RepairSource::Backup(_) => {
                        return Err(DaemonError::InvalidInput(
                            "attachment backup does not match".into(),
                        ));
                    }
                    RepairSource::Local => {
                        return Err(DaemonError::NotFound("complete local attachment".into()));
                    }
                    RepairSource::Relay(peer) => std::slice::from_ref(peer),
                    RepairSource::LocalOrRelay(candidates) => {
                        if automatic_sources.is_none() {
                            automatic_sources =
                                Some(self.repair_sources(candidates, handle, access).await?);
                        }
                        automatic_sources.as_deref().unwrap_or_default()
                    }
                };
                let (bytes, part) = self
                    .fetch_authenticated_media_chunk(sources, handle, index, cap, || {
                        self.check_replica_repair(access)
                    })
                    .await?;
                verified_remote_bytes += bytes.len() as u64;
                (bytes, part)
            };
            ciphertext_digest.update(&ciphertext);
            if let Some(digest) = &mut plaintext_digest {
                digest.update(&plaintext);
            }
            if let Some(chunks) = &mut retained {
                chunks.push(ciphertext);
            }
            tokio::task::yield_now().await;
        }
        if ciphertext_digest.finalize().as_bytes() != cap.blob_cid.as_bytes()
            || plaintext_digest.map(|digest| *digest.finalize().as_bytes()) != expected
        {
            return Err(DaemonError::InvalidInput(
                "attachment digest mismatch".into(),
            ));
        }
        Ok((verified_local_bytes, verified_remote_bytes))
    }

    pub(crate) async fn schedule_relay_repair(
        &self,
        message_id: &str,
        index: usize,
        request: ScheduleRelayRepairRequest,
    ) -> Result<i64> {
        if !request.user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        let relays = self.client_routers().await;
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let destination = connected_relay(&relays, &request.relay_spec)?;
        self.require_media_destination(&destination)?;
        let (_, attachment) = dm_attachment(rt, message_id, index)?;
        let cap = repair_capability(&attachment)?;
        let handle = media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key);
        let spec = destination.to_peer_spec();
        // Consent stays with the original DM reference. Preserve exact retries
        // even if an older vault holds multiple schedules for this copy.
        let jobs = rt.vault.list_relay_repairs()?;
        if jobs.iter().any(|job| {
            job.attachment_handle == handle
                && job
                    .standby_relay
                    .as_deref()
                    .is_some_and(|pin| same_router(pin, &destination))
        }) {
            return Err(DaemonError::RelayRepairAlreadyScheduled);
        }
        let same_copy =
            |job: &RelayRepairJob| job.attachment_handle == handle && job.relay_spec == spec;
        if jobs.iter().any(same_copy)
            && !jobs.iter().any(|job| {
                same_copy(job) && job.message_id == message_id && job.attachment_index == index
            })
        {
            return Err(DaemonError::RelayRepairAlreadyScheduled);
        }
        let id = rt
            .vault
            .schedule_relay_repair(message_id, index, &spec, &handle, unix_ms())?
            .ok_or_else(|| {
                DaemonError::Conflict("relay repair schedule already holds 16 entries".into())
            })?;
        self.relay_repair_notify.notify_one();
        Ok(id)
    }

    pub(crate) async fn set_repair_standby(&self, req: RepairStandbyRequest) -> Result<()> {
        if !req.user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        if req.promote_now {
            if !req.enabled {
                return Err(DaemonError::InvalidInput(
                    "Choose either move or remove.".into(),
                ));
            }
            return self.move_to_saved_standby(&req).await;
        }
        // Bind to this unlocked vault before checking local tunnel state. A
        // disconnected pin must never prevent withdrawing existing authority.
        let vault = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            Arc::downgrade(&rt.vault)
        };
        let pins = if req.enabled {
            let live = self.client_routers().await;
            let source = connected_relay(&live, &req.source_relay)?;
            let target = connected_relay(&live, &req.standby_relay)?;
            if target.to_peer_spec() != req.standby_relay
                || !self.overlay.has_live_relay_tunnel(&source).await
                || !self.overlay.has_live_relay_tunnel(&target).await
            {
                return Err(DaemonError::RelayKeyMismatch);
            }
            Some((source, target))
        } else {
            None
        };
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if !vault.ptr_eq(&Arc::downgrade(&rt.vault)) {
            return Err(DaemonError::VaultLocked);
        }
        let jobs = rt.vault.list_relay_repairs()?;
        let job = jobs
            .iter()
            .find(|job| req.matches(job))
            .ok_or_else(standby_changed)?;
        let standby = if let Some((source, target)) = &pins {
            if self.attachment_relay_limit() == Some(0) {
                return Err(DaemonError::Forbidden(
                    "Automatic relay uploads are disabled.".into(),
                ));
            }
            if job.standby_relay.is_some() {
                return Err(standby_changed());
            }
            let (peer, attachment) = dm_attachment(rt, &job.message_id, job.attachment_index)?;
            let cap = repair_capability(&attachment)?;
            if job.attachment_handle
                != media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key)
            {
                return Err(standby_changed());
            }
            self.require_media_destination(source)?;
            self.require_media_destination(target)?;
            rt.authorize_repair_standby(&peer, source, target)?;
            if standby_reserved(&jobs, job, target) {
                return Err(DaemonError::RelayRepairAlreadyScheduled);
            }
            Some(req.standby_relay.as_str())
        } else {
            if job.standby_relay.as_deref() != Some(req.standby_relay.as_str()) {
                return Err(standby_changed());
            }
            None
        };
        if !rt.vault.set_repair_standby(job, standby)? {
            return Err(standby_changed());
        }
        Ok(())
    }

    pub(crate) async fn list_relay_repairs(&self) -> Result<Vec<RelayRepairJob>> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        Ok(rt.vault.list_relay_repairs()?)
    }

    pub(crate) async fn cancel_relay_repair(&self, id: i64) -> Result<()> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if !rt.vault.cancel_relay_repair(id)? {
            return Err(DaemonError::NotFound("scheduled relay repair".into()));
        }
        Ok(())
    }

    pub(crate) fn spawn_relay_repair_worker(
        core: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(REPAIR_TICK);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    () = async {
                        tokio::select! {
                            _ = ticker.tick(), if core.optional_media_ready() => {}
                            () = core.relay_repair_notify.notified() => {}
                        }
                        tokio::select! {
                            biased;
                            // Drop scheduled probes, reads and uploads together.
                            // Manual repairs have their own explicit consent.
                            () = core.optional_media_paused() => {}
                            () = async {
                                let _ = core.run_due_relay_repair().await;
                                let _ = core.run_due_media_seed().await;
                            } => {}
                        }
                    } => {}
                }
            }
        })
    }

    async fn live_repair_destination(&self, relays: &[RouteHop], spec: &str) -> Option<RouteHop> {
        let hop = connected_relay(relays, spec).ok()?;
        (self.media_upload_allowed(&hop) && self.overlay.has_live_relay_tunnel(&hop).await)
            .then_some(hop)
    }

    async fn run_due_relay_repair(&self) -> Result<()> {
        let now = unix_ms();
        let (jobs, vault) = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(());
            };
            if !self.optional_media_ready() {
                return Ok(());
            }
            let jobs = rt.vault.list_relay_repairs()?;
            if jobs.first().is_none_or(|job| job.next_check_ms > now) {
                return Ok(());
            }
            (jobs, Arc::downgrade(&rt.vault))
        };
        // The worker often wakes before the first router has reconnected.
        // Inspect existing tunnels only. Skip waiting jobs in this bounded
        // queue so another approved destination can use this pass.
        let relays = self.client_routers().await;
        let (due, later) = jobs.split_at(jobs.partition_point(|job| job.next_check_ms <= now));
        for job in due {
            // Older duplicate schedules share the retry window. Leave each
            // consent and due time intact so the oldest gets the next turn.
            if later.iter().any(|other| {
                other.attachment_handle == job.attachment_handle
                    && other.relay_spec == job.relay_spec
            }) {
                continue;
            }
            let ready = self
                .live_repair_destination(&relays, &job.relay_spec)
                .await
                .is_some();
            // Don't reread messages for a waiting destination every tick.
            // Deleting the message already removes its schedules in the vault.
            if !ready && job.last_result == "destination_unavailable" {
                continue;
            }
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard
                .as_ref()
                .filter(|rt| vault.ptr_eq(&Arc::downgrade(&rt.vault)))
            else {
                return Ok(());
            };
            if !self.optional_media_ready() {
                return Ok(());
            }
            if !rt.vault.has_relay_repair(job.id)? {
                continue;
            }
            let attachment = match dm_attachment(rt, &job.message_id, job.attachment_index) {
                Ok((_, attachment)) => attachment,
                Err(DaemonError::NotFound(_) | DaemonError::Forbidden(_)) => {
                    rt.vault.cancel_relay_repair(job.id)?;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if !ready {
                rt.vault.record_relay_repair(
                    job.id,
                    job.next_check_ms,
                    "destination_unavailable",
                    job.expires_at_ms,
                )?;
                continue;
            }
            // Local contention hasn't used a router probe. Leave the job
            // due for the next worker pass and avoid rewriting a busy vault
            // at every tick. The normal window starts only with a slot.
            let Ok(permit) = self.attachment_transfer_slot.try_acquire() else {
                if job.last_result != "transfer_busy" {
                    rt.vault.record_relay_repair(
                        job.id,
                        now,
                        "transfer_busy",
                        job.expires_at_ms,
                    )?;
                }
                return Ok(());
            };
            // An interrupted mobile check must stay due, even if the app
            // stops before a resume signal. Other hosts reserve the retry
            // window before starting network work as usual.
            let next = unix_ms().saturating_add(REPAIR_RECHECK_MS);
            if !self.config.mobile_media_controls {
                rt.vault
                    .record_relay_repair(job.id, next, "checking", job.expires_at_ms)?;
            }
            drop(guard);
            return self
                .check_due_repair(job, vault, attachment, permit, next)
                .await;
        }
        Ok(())
    }

    async fn check_due_repair(
        &self,
        job: &RelayRepairJob,
        vault: Weak<VaultDb>,
        attachment: AttachmentRef,
        permit: tokio::sync::SemaphorePermit<'_>,
        next: u64,
    ) -> Result<()> {
        let access = ReplicaRepairAccess {
            vault,
            message_id: &job.message_id,
            index: job.attachment_index,
            attachment,
            job_id: Some(job.id),
            seed_id: None,
            standby: None,
        };
        let cap = repair_capability(&access.attachment)?;
        let handle = media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key);
        let (outcome, expiry) = if job.attachment_handle != handle {
            ("attachment_changed", None)
        } else {
            self.check_scheduled_destination(&job.relay_spec, &access, &cap, handle, false, &permit)
                .await
        };
        // Only this fresh, authenticated response from the exact source can
        // exercise the separate standby grant. Never use a stored warning,
        // timeout, guessed expiry or the loss of a tunnel as the trigger.
        let standby_result =
            if outcome == "reported_complete_draining" && job.standby_relay.is_some() {
                Some(
                    match self
                        .try_repair_standby(
                            job,
                            &access,
                            &cap,
                            handle,
                            StandbyTrigger::CompleteAndDraining,
                        )
                        .await
                    {
                        Ok("handoff_confirmed") => return Ok(()),
                        Ok(result) => result,
                        Err(DaemonError::RelayKeyMismatch) => "unavailable",
                        Err(DaemonError::NotFound(_) | DaemonError::RelayReadBusy) => {
                            "source_unavailable"
                        }
                        Err(
                            DaemonError::Forbidden(_)
                            | DaemonError::Conflict(_)
                            | DaemonError::DmContactBlocked,
                        ) => "policy_changed",
                        Err(_) => "unconfirmed",
                    },
                )
            } else {
                None
            };
        let guard = self.unlocked.lock().await;
        if let Some(rt) = guard.as_ref()
            && access.vault.ptr_eq(&Arc::downgrade(&rt.vault))
            && self.optional_media_ready()
        {
            if outcome == "attachment_changed" {
                rt.vault.cancel_relay_repair(job.id)?;
            } else if outcome == "destination_unavailable" {
                // The exact tunnel disappeared between selection and the
                // final preflight. No probe started, so restore its due time.
                rt.vault.record_relay_repair(
                    job.id,
                    job.next_check_ms,
                    outcome,
                    job.expires_at_ms,
                )?;
            } else {
                let next = if let Some(result) = standby_result {
                    rt.vault.record_repair_standby(job, result)?;
                    // A long transfer must not cause an immediate second probe.
                    unix_ms().saturating_add(REPAIR_RECHECK_MS)
                } else {
                    next
                };
                // No report leaves the previous observation visible. Only a
                // fresh deadline can influence the next check.
                let last_expiry = if outcome == "destination_unchecked" {
                    job.expires_at_ms
                } else {
                    expiry
                };
                rt.vault.record_relay_repair(
                    job.id,
                    next_repair_check(next, expiry),
                    outcome,
                    last_expiry,
                )?;
            }
        }
        Ok(())
    }

    // A separate, explicit request can move an already granted schedule
    // during an outage. Use this device or the exact standby, never other
    // sources. It gives no additional authority to the background worker.
    async fn move_to_saved_standby(&self, req: &RepairStandbyRequest) -> Result<()> {
        let _permit = self
            .attachment_transfer_slot
            .try_acquire()
            .map_err(|_| DaemonError::LocalRequestBusy)?;
        let (job, vault, attachment) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let job = rt
                .vault
                .list_relay_repairs()?
                .into_iter()
                .find(|job| {
                    req.matches(job) && job.standby_relay.as_deref() == Some(&req.standby_relay)
                })
                .ok_or_else(standby_changed)?;
            let (_, attachment) = dm_attachment(rt, &job.message_id, job.attachment_index)?;
            (job, Arc::downgrade(&rt.vault), attachment)
        };
        let cap = repair_capability(&attachment)?;
        let handle = media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key);
        if job.attachment_handle != handle {
            return Err(standby_changed());
        }
        let access = ReplicaRepairAccess {
            vault,
            message_id: &job.message_id,
            index: job.attachment_index,
            attachment,
            job_id: Some(job.id),
            seed_id: None,
            standby: None,
        };
        match self
            .try_repair_standby(
                &job,
                &access,
                &cap,
                handle,
                StandbyTrigger::UserWithLocalCopy,
            )
            .await
        {
            Ok("handoff_confirmed") => Ok(()),
            Ok(_) | Err(DaemonError::NotFound(_)) => Err(DaemonError::StandbyUnconfirmed),
            Err(error) => Err(error),
        }
    }

    // The caller still holds the single attachment transfer slot. Keep the
    // original schedule until the exact standby returns the verified bytes.
    // A report or an upload acknowledgement alone cannot retire the source.
    async fn try_repair_standby(
        &self,
        job: &RelayRepairJob,
        original: &ReplicaRepairAccess<'_>,
        cap: &AttachmentCapability,
        handle: [u8; 32],
        trigger: StandbyTrigger,
    ) -> Result<&'static str> {
        let pin = job.standby_relay.as_deref().ok_or_else(standby_changed)?;
        let live = self.client_routers().await;
        let source = match trigger {
            StandbyTrigger::CompleteAndDraining => self
                .live_repair_destination(&live, &job.relay_spec)
                .await
                .ok_or(DaemonError::RelayKeyMismatch)?,
            StandbyTrigger::UserWithLocalCopy => {
                RouteHop::from_peer_spec(&job.relay_spec).map_err(|_| standby_changed())?
            }
        };
        let target = self
            .live_repair_destination(&live, pin)
            .await
            .ok_or(DaemonError::RelayKeyMismatch)?;
        let placement_revision = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            self.validate_repair_access(rt, original)?;
            if standby_reserved(&rt.vault.list_relay_repairs()?, job, &target) {
                return Err(standby_changed());
            }
            let (peer, _) = dm_attachment(rt, &job.message_id, job.attachment_index)?;
            rt.authorize_repair_standby(&peer, &source, &target)
                .map_err(|_| standby_changed())?
        };
        let access = ReplicaRepairAccess {
            vault: original.vault.clone(),
            message_id: &job.message_id,
            index: job.attachment_index,
            attachment: original.attachment.clone(),
            job_id: Some(job.id),
            seed_id: None,
            standby: Some(StandbyAccess {
                job,
                source: source.clone(),
                target: target.clone(),
                placement_revision,
            }),
        };
        self.check_replica_repair(&access).await?;
        let extent = validate_replica_extent(&access.attachment)?;
        let reports = self
            .probe_relay_availability(vec![target.clone()], handle, extent)
            .await;
        self.check_replica_repair(&access).await?;
        let Some(report) = reports.first() else {
            return Ok("unchecked");
        };
        if report.draining {
            return Ok("draining");
        }
        let expiry = match report.availability {
            ReplicaAvailability::Complete => report.expires_at_ms,
            ReplicaAvailability::Missing
            | ReplicaAvailability::Partial
            | ReplicaAvailability::Expired => {
                // Neither action can search other holders. The background
                // grant can read only the draining router. A manual move
                // can upload only the fully authenticated local file.
                let from = match trigger {
                    StandbyTrigger::CompleteAndDraining => RepairSource::Relay(source),
                    StandbyTrigger::UserWithLocalCopy => RepairSource::Local,
                };
                let (upload, _) = self
                    .transfer_repair(from, std::slice::from_ref(&target), &access, cap, handle)
                    .await?;
                if upload.replicas_stored != 1 {
                    return Ok(if upload.relays_paused == Some(1) {
                        "paused"
                    } else if upload.relays_without_space == 1 {
                        "full"
                    } else {
                        "unconfirmed"
                    });
                }
                upload.earliest_relay_expiry_ms
            }
        };
        self.check_replica_repair(&access).await?;
        match self
            .read_verified_copy(RepairSource::Relay(target), &access, cap, handle, None)
            .await
        {
            Ok(_) => {}
            Err(DaemonError::NotFound(_) | DaemonError::RelayReadBusy) => return Ok("unconfirmed"),
            Err(error) => return Err(error),
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        self.validate_repair_access(rt, &access)?;
        let next = next_repair_check(unix_ms().saturating_add(REPAIR_RECHECK_MS), expiry);
        if !rt.vault.promote_repair_standby(job, next, expiry)? {
            return Err(standby_changed());
        }
        Ok("handoff_confirmed")
    }

    pub(crate) async fn seed_from_device(
        &self,
        seed: &crate::media_seeds::SeedJob,
        vault: Weak<VaultDb>,
        attachment: AttachmentRef,
    ) -> Result<&'static str> {
        let cap = repair_capability(&attachment)?;
        let handle = media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key);
        let access = ReplicaRepairAccess {
            vault,
            message_id: &seed.message_id,
            index: seed.attachment_index,
            attachment,
            job_id: None,
            seed_id: Some(&seed.id),
            standby: None,
        };
        let Ok(permit) = self.attachment_transfer_slot.try_acquire() else {
            return Ok("transfer_busy");
        };
        Ok(self
            .check_scheduled_destination(
                &seed.relay_spec,
                &access,
                &cap,
                handle,
                seed.attempts == 1,
                &permit,
            )
            .await
            .0)
    }

    async fn check_scheduled_destination(
        &self,
        spec: &str,
        access: &ReplicaRepairAccess<'_>,
        cap: &AttachmentCapability,
        handle: [u8; 32],
        initial_seed: bool,
        _permit: &tokio::sync::SemaphorePermit<'_>,
    ) -> (&'static str, Option<u64>) {
        let relays = self.client_routers().await;
        let destination = if access.job_id.is_some() {
            self.live_repair_destination(&relays, spec).await
        } else {
            connected_relay(&relays, spec)
                .ok()
                .filter(|hop| self.media_upload_allowed(hop))
        };
        let Some(destination) = destination else {
            return ("destination_unavailable", None);
        };
        if self.check_replica_repair(access).await.is_err() {
            return ("interrupted", None);
        }
        let Ok(ciphertext_bytes) = validate_replica_extent(&access.attachment) else {
            return ("attachment_changed", None);
        };
        // First verify and offer the entire local original. A router's
        // availability report alone never triggers a private announcement.
        if !initial_seed {
            let reports = self
                .probe_relay_availability(vec![destination.clone()], handle, ciphertext_bytes)
                .await;
            match reports.first() {
                Some(report) if report.availability == ReplicaAvailability::Complete => {
                    // Withdrawal is advisory. A complete copy needs no upload,
                    // and a temporary seed keeps its existing probe result.
                    let outcome = if access.job_id.is_some() && report.draining {
                        "reported_complete_draining"
                    } else {
                        "reported_complete"
                    };
                    return (outcome, report.expires_at_ms);
                }
                None => return ("destination_unchecked", None),
                _ => {}
            }
        }
        if self.check_replica_repair(access).await.is_err() {
            return ("interrupted", None);
        }
        let source = if access.seed_id.is_some() {
            RepairSource::Local
        } else {
            RepairSource::LocalOrRelay(
                relays
                    .into_iter()
                    .filter(|relay| relay.hop_pk != destination.hop_pk)
                    .collect(),
            )
        };
        match self
            .transfer_repair(source, &[destination], access, cap, handle)
            .await
        {
            Ok((report, _)) if report.replicas_stored == 1 => {
                ("confirmed", report.earliest_relay_expiry_ms)
            }
            Ok((report, _)) if report.relays_paused == Some(1) => ("destination_paused", None),
            Ok((report, _)) if report.relays_without_space == 1 => ("destination_full", None),
            Err(DaemonError::NotFound(_)) => ("source_unavailable", None),
            _ => ("unconfirmed", None),
        }
    }
}
