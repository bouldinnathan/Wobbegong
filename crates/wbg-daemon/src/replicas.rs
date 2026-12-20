//! Bounded relay staging. Only complete opaque replicas are committed to disk.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use wbg_crypto::MEDIA_CHUNK_BYTES;
use wbg_overlay::ReplicaAvailability;
use wbg_vault::blockstore::BlockReservation;
use wbg_vault::{BlockStore, VaultError};

pub(crate) const TAG_BYTES: usize = 16;
const FULL_CHUNK_BYTES: usize = MEDIA_CHUNK_BYTES + TAG_BYTES;
pub(crate) const MAX_STAGED_BYTES: usize = 64 * 1024 * 1024;
const MAX_STAGED_REPLICAS: usize = 32;
const STAGE_IDLE: Duration = Duration::from_secs(30);

// Leave working room for the host even if its configured Wobbegong quota
// is generous. The additional factor covers a second copy during journaling.
const HOST_RESERVE: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostSpace {
    Unmanaged,
    Unknown,
    Available(u64),
}

impl HostSpace {
    pub(crate) fn measure(config: &crate::DaemonConfig) -> Self {
        if !config.managed_router {
            return Self::Unmanaged;
        }
        #[cfg(target_os = "linux")]
        {
            let Ok(stat) = rustix::fs::statvfs(config.data_dir.join("blocks")) else {
                return Self::Unknown;
            };
            let size = if stat.f_frsize == 0 {
                stat.f_bsize
            } else {
                stat.f_frsize
            };
            if size == 0 {
                return Self::Unknown;
            }
            Self::Available(stat.f_bavail.saturating_mul(size))
        }
        #[cfg(not(target_os = "linux"))]
        Self::Unmanaged
    }

    pub(crate) fn capacity(self, pending: u64) -> u64 {
        match self {
            Self::Unmanaged => u64::MAX,
            Self::Unknown => 0,
            Self::Available(bytes) => {
                (bytes.saturating_sub(HOST_RESERVE) / 2).saturating_sub(pending)
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StageRefusal {
    Rejected,
    StorageQuota,
    UploadsPaused,
}

/// A retry can acknowledge an existing part without storing a new copy.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StageOutcome {
    Existing(Option<u64>),
    Pending { verified: bool },
    Committed { expiry: Option<u64>, verified: bool },
}

impl StageOutcome {
    /// Only an upload pinned to a part manifest can attest to completion.
    pub(crate) fn acknowledgement(&self) -> (Option<u64>, Option<bool>) {
        match *self {
            Self::Existing(expiry) => (expiry, None),
            Self::Pending { verified } => (None, verified.then_some(false)),
            Self::Committed { expiry, verified } => (expiry, verified.then_some(true)),
        }
    }
}

struct PendingReplica {
    last_progress: Instant,
    ciphertext_bytes: usize,
    // Every valid part includes an authentication tag. Empty slots are gaps.
    chunks: Vec<Vec<u8>>,
    received: usize,
    part_hashes: Vec<u8>,
    reservation: BlockReservation,
}

/// Commit to the ordered ciphertext parts without disclosing the media key.
/// Endpoint authentication still belongs to the recipient.
pub(crate) fn replica_part_hashes(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut hashes = Vec::with_capacity(chunks.len() * blake3::OUT_LEN);
    for chunk in chunks {
        hashes.extend_from_slice(blake3::hash(chunk).as_bytes());
    }
    hashes
}

pub(crate) struct ReplicaChunk {
    pub(crate) handle: [u8; 32],
    pub(crate) chunk_index: u32,
    pub(crate) ciphertext_bytes: u64,
    pub(crate) data: Vec<u8>,
    pub(crate) accept_expiring: bool,
    pub(crate) part_hashes: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct ReplicaStaging {
    pending: HashMap<[u8; 32], PendingReplica>,
    retention_ms: Option<u64>,
    local_reserve_bytes: u64,
    uploads_paused: bool,
    controller_paused: bool,
    draining: bool,
}

impl ReplicaStaging {
    pub(crate) fn new(retention_ms: Option<u64>, local_reserve_bytes: u64) -> Self {
        Self {
            pending: HashMap::new(),
            retention_ms,
            local_reserve_bytes,
            uploads_paused: false,
            controller_paused: false,
            draining: false,
        }
    }

    pub(crate) fn uploads_paused(&self) -> bool {
        self.uploads_paused || self.controller_paused || self.draining
    }

    pub(crate) fn set_controller_paused(&mut self, paused: bool) {
        self.controller_paused = paused;
    }

    pub(crate) fn local_pause(&self) -> bool {
        self.uploads_paused
    }

    pub(crate) fn set_draining(&mut self, draining: bool) {
        self.draining = draining;
    }

    pub(crate) fn pending_uploads(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn set_uploads_paused(&mut self, paused: bool) {
        self.uploads_paused = paused;
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        self.pending
            .retain(|_, replica| now.duration_since(replica.last_progress) < STAGE_IDLE);
    }

    pub(crate) fn reserved_bytes(&self) -> usize {
        self.pending
            .values()
            .map(|replica| replica.ciphertext_bytes)
            .sum()
    }

    pub(crate) fn free_upload_slots(&self) -> usize {
        MAX_STAGED_REPLICAS.saturating_sub(self.pending.len())
    }

    pub(crate) fn new_copy_limit_bytes(&self, reserved_bytes: usize) -> usize {
        if self.uploads_paused() || self.free_upload_slots() == 0 {
            return 0;
        }
        MAX_STAGED_BYTES.saturating_sub(reserved_bytes)
    }

    #[cfg(test)]
    fn stage(
        &mut self,
        store: &BlockStore,
        chunk: ReplicaChunk,
        now: Instant,
        now_ms: u64,
    ) -> Result<Option<u64>, StageRefusal> {
        self.stage_with_space(store, chunk, now, now_ms, HostSpace::Unmanaged)
            .map(|result| result.acknowledgement().0)
    }

    pub(crate) fn stage_with_space(
        &mut self,
        store: &BlockStore,
        chunk: ReplicaChunk,
        now: Instant,
        now_ms: u64,
        space: HostSpace,
    ) -> Result<StageOutcome, StageRefusal> {
        use StageRefusal::{Rejected, StorageQuota, UploadsPaused};

        self.expire(now);
        let ReplicaChunk {
            handle,
            chunk_index,
            ciphertext_bytes,
            data,
            accept_expiring,
            part_hashes,
        } = chunk;
        let total = usize::try_from(ciphertext_bytes).map_err(|_| Rejected)?;
        let index = chunk_index as usize;
        let count = total.div_ceil(FULL_CHUNK_BYTES);
        if !(TAG_BYTES..=MAX_STAGED_BYTES).contains(&total) || index >= count {
            return Err(Rejected);
        }
        let tail = total - (count - 1) * FULL_CHUNK_BYTES;
        let expected = (total - index * FULL_CHUNK_BYTES).min(FULL_CHUNK_BYTES);
        if data.len() != expected || (count > 1 && tail <= TAG_BYTES) {
            return Err(Rejected);
        }
        if !part_hashes.is_empty()
            && (index != 0
                || part_hashes.len() != count * blake3::OUT_LEN
                || !part_hashes.starts_with(blake3::hash(&data).as_bytes()))
        {
            return Err(Rejected);
        }
        if let Some(replica) = self.pending.get(&handle) {
            if replica.ciphertext_bytes != total
                || (index == 0 && replica.part_hashes != part_hashes)
            {
                return Err(Rejected);
            }
            if replica.part_hashes.is_empty() {
                if index > replica.received {
                    return Err(Rejected);
                }
            } else if index != 0 {
                let offset = index * blake3::OUT_LEN;
                if !replica.part_hashes[offset..].starts_with(blake3::hash(&data).as_bytes()) {
                    return Err(Rejected);
                }
            }
        }

        let undated_key = replica_storage_key(&handle);
        if let Some(existing) = store
            .get_chunk(&undated_key, chunk_index)
            .map_err(|_| Rejected)?
        {
            return (existing == data)
                .then_some(StageOutcome::Existing(None))
                .ok_or(Rejected);
        }

        let expiring_key = expiring_replica_storage_key(&handle);
        if let Some((existing, expiry)) = store
            .opaque_replica_chunk(&expiring_key, chunk_index)
            .map_err(|_| Rejected)?
        {
            let deadline = expiry.ok_or(Rejected)?;
            if deadline <= now_ms {
                store
                    .prune_expired_opaque_replica(&expiring_key, now_ms)
                    .map_err(|_| Rejected)?;
            } else {
                return (existing == data && accept_expiring)
                    .then_some(StageOutcome::Existing(Some(deadline)))
                    .ok_or(Rejected);
            }
        }

        if self.retention_ms.is_some() && !accept_expiring {
            return Err(Rejected);
        }
        if !self.pending.contains_key(&handle) {
            if index != 0 {
                return Err(Rejected);
            }
            if self.uploads_paused() {
                return Err(UploadsPaused);
            }
            let reserved = self.reserved_bytes();
            if ciphertext_bytes > space.capacity(reserved as u64) {
                return Err(StorageQuota);
            }
            if total > self.new_copy_limit_bytes(reserved) {
                return Err(Rejected);
            }
            if (total + reserved) as u64
                > store
                    .max_total_bytes()
                    .saturating_sub(self.local_reserve_bytes)
            {
                return Err(StorageQuota);
            }
            let reserve =
                || store.reserve_replica_bytes(ciphertext_bytes, self.local_reserve_bytes);
            let reservation = match reserve() {
                Err(VaultError::QuotaExceeded) => {
                    store
                        .prune_expired_opaque_replicas(now_ms)
                        .map_err(|_| Rejected)?;
                    reserve()
                }
                result => result,
            }
            .map_err(replica_storage_refusal)?;
            self.pending.insert(
                handle,
                PendingReplica {
                    last_progress: now,
                    ciphertext_bytes: total,
                    chunks: vec![Vec::new(); count],
                    received: 0,
                    part_hashes,
                    reservation,
                },
            );
        }
        let replica = self.pending.get_mut(&handle).ok_or(Rejected)?;
        let verified = !replica.part_hashes.is_empty();
        let slot = &mut replica.chunks[index];
        if !slot.is_empty() {
            return (*slot == data)
                .then_some(StageOutcome::Pending { verified })
                .ok_or(Rejected);
        }
        *slot = data;
        replica.received += 1;
        replica.last_progress = now;
        if replica.received != count {
            return Ok(StageOutcome::Pending { verified });
        }
        let replica = self.pending.remove(&handle).ok_or(Rejected)?;
        // Other programs may have consumed the free space since admission.
        // Dropping the uncommitted reservation leaves previous copies intact.
        if ciphertext_bytes > space.capacity(self.reserved_bytes() as u64) {
            return Err(StorageQuota);
        }
        let deadline = self
            .retention_ms
            .map(|duration| now_ms.saturating_add(duration));
        store
            .put_reserved_opaque_replica(
                if deadline.is_some() {
                    &expiring_key
                } else {
                    &undated_key
                },
                &replica.chunks,
                deadline,
                replica.reservation,
            )
            .map(|expiry| StageOutcome::Committed { expiry, verified })
            .map_err(replica_storage_refusal)
    }
}

fn replica_storage_refusal(err: VaultError) -> StageRefusal {
    match err {
        VaultError::QuotaExceeded => StageRefusal::StorageQuota,
        // The sender needs to choose another host. Keep the reason local.
        err if err.is_disk_full() => StageRefusal::StorageQuota,
        _ => StageRefusal::Rejected,
    }
}

fn replica_storage_key(handle: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("wbg.v1.media.replica-storage-key", handle)
}

fn expiring_replica_storage_key(handle: &[u8; 32]) -> [u8; 32] {
    // Older relay builds cannot serve these copies without checking the deadline.
    blake3::derive_key("wbg.v2.media.expiring-replica-storage-key", handle)
}

pub(crate) fn replica_probe(
    store: &BlockStore,
    handle: &[u8; 32],
    ciphertext_bytes: u64,
    now_ms: u64,
) -> Option<(ReplicaAvailability, Vec<u8>, Option<u64>)> {
    if !(TAG_BYTES as u64..=MAX_STAGED_BYTES as u64).contains(&ciphertext_bytes) {
        return None;
    }
    let expected_chunks = ciphertext_bytes.div_ceil(FULL_CHUNK_BYTES as u64);
    let mut expired = false;
    for (key, timed) in [
        (replica_storage_key(handle), false),
        (expiring_replica_storage_key(handle), true),
        (
            blake3::derive_key("wbg.v0.media.replica-storage-key", handle),
            false,
        ),
    ] {
        let (chunks, bytes, deadline) = store
            .opaque_replica_extent(&key, expected_chunks, now_ms)
            .ok()?;
        let expires_at_ms = if timed {
            let Some(deadline) = deadline else {
                continue;
            };
            if deadline <= now_ms {
                expired = true;
                continue;
            }
            Some(deadline)
        } else {
            None
        };
        if chunks == expected_chunks && bytes == ciphertext_bytes {
            return Some((ReplicaAvailability::Complete, Vec::new(), expires_at_ms));
        }
        if chunks > 0 {
            // The extent limit bounds this hint to 1,024 bits. Only the
            // committed replica namespace contributes to the map.
            let count = u32::try_from(expected_chunks).ok()?;
            let mut present = vec![0; (count as usize).div_ceil(8)];
            for index in store.blob_chunk_indexes(&key, count).ok()? {
                present[index as usize / 8] |= 1 << (index % 8);
            }
            return Some((ReplicaAvailability::Partial, present, None));
        }
    }
    let availability = if expired {
        ReplicaAvailability::Expired
    } else {
        ReplicaAvailability::Missing
    };
    Some((availability, Vec::new(), None))
}

pub(crate) fn replica_chunk(
    store: &BlockStore,
    handle: &[u8; 32],
    index: u32,
    now_ms: u64,
) -> Option<Vec<u8>> {
    let undated_key = replica_storage_key(handle);
    if let Some(chunk) = store.get_chunk(&undated_key, index).ok()? {
        return Some(chunk);
    }
    let expiring_key = expiring_replica_storage_key(handle);
    if let Some((chunk, Some(deadline))) = store.opaque_replica_chunk(&expiring_key, index).ok()?
        && deadline > now_ms
    {
        return Some(chunk);
    }
    if index != 0
        && (store.has_chunk(&undated_key, 0).ok()?
            || store
                .opaque_replica_chunk(&expiring_key, 0)
                .ok()?
                .is_some_and(|(_, expiry)| expiry.is_some_and(|deadline| deadline > now_ms)))
    {
        return None;
    }
    let legacy = blake3::derive_key("wbg.v0.media.replica-storage-key", handle);
    store.get_chunk(&legacy, index).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use StageRefusal::{Rejected, StorageQuota};

    fn stage(
        staging: &mut ReplicaStaging,
        store: &BlockStore,
        handle: [u8; 32],
        chunk_index: u32,
        ciphertext_bytes: u64,
        data: Vec<u8>,
        now: Instant,
    ) -> Result<Option<u64>, StageRefusal> {
        staging.stage(
            store,
            ReplicaChunk {
                handle,
                chunk_index,
                ciphertext_bytes,
                data,
                accept_expiring: true,
                part_hashes: Vec::new(),
            },
            now,
            100,
        )
    }

    #[test]
    fn manifest_pins_parts_and_commits_only_after_the_last_gap() {
        let chunks = vec![
            vec![1; FULL_CHUNK_BYTES],
            vec![2; FULL_CHUNK_BYTES],
            vec![3; TAG_BYTES + 1],
        ];
        let total = chunks.iter().map(|chunk| chunk.len() as u64).sum();
        let hashes = replica_part_hashes(&chunks);
        let handle = [9; 32];
        let store = BlockStore::open_in_memory(total, FULL_CHUNK_BYTES).unwrap();
        let mut staging = ReplicaStaging::new(Some(100), 0);
        let now = Instant::now();
        let send = |staging: &mut ReplicaStaging, index: usize, data: &[u8], manifest: &[u8]| {
            staging.stage_with_space(
                &store,
                ReplicaChunk {
                    handle,
                    chunk_index: index as u32,
                    ciphertext_bytes: total,
                    data: data.to_vec(),
                    accept_expiring: true,
                    part_hashes: manifest.to_vec(),
                },
                now,
                100,
                HostSpace::Unmanaged,
            )
        };
        let pending = Ok(StageOutcome::Pending { verified: true });
        assert_eq!(
            send(&mut staging, 0, &chunks[0], &hashes[1..]),
            Err(Rejected)
        );
        assert_eq!(send(&mut staging, 0, &chunks[1], &hashes), Err(Rejected));
        assert_eq!(send(&mut staging, 2, &chunks[2], &[]), Err(Rejected));
        assert_eq!(staging.reserved_bytes(), 0);

        // A legacy upload cannot be upgraded midstream or skip its next part.
        assert_eq!(
            send(&mut staging, 0, &chunks[0], &[]),
            Ok(StageOutcome::Pending { verified: false })
        );
        assert_eq!(send(&mut staging, 0, &chunks[0], &hashes), Err(Rejected));
        assert_eq!(send(&mut staging, 2, &chunks[2], &[]), Err(Rejected));
        staging.expire(now + STAGE_IDLE);
        assert_eq!(staging.reserved_bytes(), 0);

        assert_eq!(send(&mut staging, 0, &chunks[0], &hashes), pending);
        assert_eq!(send(&mut staging, 0, &chunks[0], &hashes), pending);
        let mut replacement = hashes.clone();
        replacement[blake3::OUT_LEN] ^= 1;
        assert_eq!(
            send(&mut staging, 0, &chunks[0], &replacement),
            Err(Rejected)
        );
        assert_eq!(send(&mut staging, 0, &chunks[0], &[]), Err(Rejected));
        assert_eq!(send(&mut staging, 1, &chunks[0], &[]), Err(Rejected));
        assert_eq!(send(&mut staging, 2, &chunks[2], &hashes), Err(Rejected));
        assert_eq!(send(&mut staging, 2, &chunks[2], &[]), pending);
        assert_eq!(send(&mut staging, 2, &chunks[2], &[]), pending);
        assert_eq!(staging.reserved_bytes() as u64, total);
        assert_eq!(store.quota_usage().unwrap(), (total, 0, total));
        assert_eq!(replica_chunk(&store, &handle, 2, 100), None);
        assert_eq!(
            replica_probe(&store, &handle, total, 100),
            Some((ReplicaAvailability::Missing, vec![], None))
        );

        assert_eq!(
            send(&mut staging, 1, &chunks[1], &[]),
            Ok(StageOutcome::Committed {
                expiry: Some(200),
                verified: true
            })
        );
        assert_eq!(store.quota_usage().unwrap(), (total, total, 0));
        for (index, part) in chunks.iter().enumerate() {
            assert_eq!(
                replica_chunk(&store, &handle, index as u32, 100).as_ref(),
                Some(part)
            );
        }
        // A retry against disk alone cannot claim a fresh manifest verification.
        assert_eq!(
            send(&mut staging, 0, &chunks[0], &hashes),
            Ok(StageOutcome::Existing(Some(200)))
        );
        assert_eq!(replica_chunk(&store, &handle, 2, 200), None);
    }

    #[test]
    fn managed_router_host_space_guards_admission_and_final_commit() {
        let total = (FULL_CHUNK_BYTES + TAG_BYTES + 1) as u64;
        let store = BlockStore::open_in_memory(total * 4, FULL_CHUNK_BYTES).unwrap();
        let mut staging = ReplicaStaging::default();
        let room = HostSpace::Available(HOST_RESERVE + total * 2);
        let low = HostSpace::Available(HOST_RESERVE + total * 2 - 1);
        let send = |staging: &mut ReplicaStaging, handle, index, space| {
            staging.stage_with_space(
                &store,
                ReplicaChunk {
                    handle,
                    chunk_index: index,
                    ciphertext_bytes: total,
                    data: vec![
                        8;
                        if index == 0 {
                            FULL_CHUNK_BYTES
                        } else {
                            TAG_BYTES + 1
                        }
                    ],
                    accept_expiring: true,
                    part_hashes: Vec::new(),
                },
                Instant::now(),
                100,
                space,
            )
        };
        let first = [1; 32];
        let second = [2; 32];
        for space in [HostSpace::Unknown, low, HostSpace::Available(0)] {
            assert_eq!(send(&mut staging, first, 0, space), Err(StorageQuota));
            assert_eq!(staging.reserved_bytes(), 0);
        }
        assert_eq!(
            send(&mut staging, first, 0, room),
            Ok(StageOutcome::Pending { verified: false })
        );
        assert_eq!(send(&mut staging, second, 0, room), Err(StorageQuota));
        assert_eq!(send(&mut staging, first, 1, low), Err(StorageQuota));
        assert_eq!(staging.reserved_bytes(), 0);
        assert_eq!(store.quota_usage().unwrap(), (total * 4, 0, 0));
        assert!(replica_chunk(&store, &first, 0, 100).is_none());

        // A new attempt can complete when space returns. Reads and
        // idempotent retries remain available during another shortage.
        assert_eq!(
            send(&mut staging, second, 0, room),
            Ok(StageOutcome::Pending { verified: false })
        );
        assert_eq!(
            send(&mut staging, second, 1, room),
            Ok(StageOutcome::Committed {
                expiry: None,
                verified: false
            })
        );
        assert_eq!(
            send(&mut staging, second, 0, HostSpace::Unknown),
            Ok(StageOutcome::Existing(None))
        );
        assert_eq!(
            replica_chunk(&store, &second, 1, 100),
            Some(vec![8; TAG_BYTES + 1])
        );
    }

    #[test]
    fn interrupted_replica_reserves_room_but_stores_no_chunks() {
        let total = (FULL_CHUNK_BYTES + TAG_BYTES + 1) as u64;
        let store = BlockStore::open_in_memory(total, FULL_CHUNK_BYTES).unwrap();
        let mut staging = ReplicaStaging::default();
        let handle = [1; 32];
        let other = [2; 32];
        let head = vec![3; FULL_CHUNK_BYTES];
        let tail = vec![4; TAG_BYTES + 1];
        let now = Instant::now();
        assert_eq!(
            stage(&mut staging, &store, handle, 0, total, head.clone(), now),
            Ok(None)
        );
        assert_eq!(
            stage(&mut staging, &store, handle, 0, total, head.clone(), now),
            Ok(None)
        );
        assert_eq!(
            stage(
                &mut staging,
                &store,
                handle,
                0,
                total,
                vec![5; FULL_CHUNK_BYTES],
                now
            ),
            Err(Rejected)
        );
        assert!(replica_chunk(&store, &handle, 0, 100).is_none());
        assert_eq!(
            replica_probe(&store, &handle, total, 100),
            Some((ReplicaAvailability::Missing, vec![], None))
        );
        let usage = store.relay_storage_usage(100).unwrap();
        assert_eq!(
            (usage.used_bytes, usage.active_copies, usage.active_bytes),
            (0, 0, 0)
        );
        assert_eq!(staging.reserved_bytes() as u64, total);
        assert_eq!(
            stage(&mut staging, &store, other, 0, total, head.clone(), now),
            Err(StorageQuota)
        );

        let later = now + STAGE_IDLE;
        assert_eq!(
            stage(&mut staging, &store, handle, 1, total, tail.clone(), later),
            Err(Rejected)
        );
        assert_eq!(staging.reserved_bytes(), 0);
        assert!(stage(&mut staging, &store, other, 0, total, head.clone(), later).is_ok());
        assert!(stage(&mut staging, &store, other, 1, total, tail.clone(), later).is_ok());
        assert!(stage(&mut staging, &store, other, 1, total, tail.clone(), later).is_ok());
        assert_eq!(staging.reserved_bytes(), 0);
        let usage = store.relay_storage_usage(100).unwrap();
        assert_eq!(
            (usage.used_bytes, usage.active_copies, usage.active_bytes),
            (total, 1, total)
        );
        assert_eq!(replica_chunk(&store, &other, 0, 100), Some(head));
        assert_eq!(replica_chunk(&store, &other, 1, 100), Some(tail));
    }

    #[test]
    fn local_writes_cannot_spend_a_pending_replica_reservation() {
        let total = (FULL_CHUNK_BYTES + TAG_BYTES + 1) as u64;
        let store = BlockStore::open_in_memory(total, FULL_CHUNK_BYTES).unwrap();
        let mut staging = ReplicaStaging::default();
        let now = Instant::now();
        let handle = [3; 32];
        assert!(
            stage(
                &mut staging,
                &store,
                handle,
                0,
                total,
                vec![6; FULL_CHUNK_BYTES],
                now
            )
            .is_ok()
        );
        assert!(matches!(
            store.put_chunk(&[7; 32], 0, &[8]),
            Err(VaultError::QuotaExceeded)
        ));
        let local = [8_u8];
        let local_cid = blake3::hash(&local);
        assert!(matches!(
            store.put_attachment_blob(local_cid.as_bytes(), &[local], None),
            Err(VaultError::QuotaExceeded)
        ));
        assert_eq!(store.used_bytes().unwrap(), 0);
        assert!(replica_chunk(&store, &handle, 0, 100).is_none());
        let tail = vec![9; TAG_BYTES + 1];
        assert_eq!(
            stage(&mut staging, &store, handle, 1, total, tail.clone(), now),
            Ok(None)
        );
        assert_eq!(store.used_bytes().unwrap(), total);
        assert_eq!(staging.reserved_bytes(), 0);
        assert_eq!(
            replica_chunk(&store, &handle, 0, 100),
            Some(vec![6; FULL_CHUNK_BYTES])
        );
        assert_eq!(replica_chunk(&store, &handle, 1, 100), Some(tail));
    }

    #[test]
    fn legacy_replicas_remain_readable() {
        let store = BlockStore::open_in_memory(100, FULL_CHUNK_BYTES).unwrap();
        let handle = [4; 32];
        let legacy = blake3::derive_key("wbg.v0.media.replica-storage-key", &handle);
        let bytes = vec![1; TAG_BYTES + 1];
        store.put_chunk(&legacy, 0, &bytes).unwrap();
        assert_eq!(
            replica_probe(&store, &handle, bytes.len() as u64, 100),
            Some((ReplicaAvailability::Complete, vec![], None))
        );
        assert_eq!(
            replica_probe(&store, &handle, bytes.len() as u64 + 1, 100),
            Some((ReplicaAvailability::Partial, vec![1], None))
        );
        assert_eq!(replica_chunk(&store, &handle, 0, 100), Some(bytes));
        let usage = store.relay_storage_usage(100).unwrap();
        assert_eq!(usage.used_bytes, (TAG_BYTES + 1) as u64);
        assert_eq!((usage.active_copies, usage.active_bytes), (0, 0));
        store.put_chunk(&legacy, 9, &[1; TAG_BYTES + 1]).unwrap();
        store
            .put_offline_stage_chunk(&legacy, 1, &[2; TAG_BYTES + 1])
            .unwrap();
        let total = (9 * FULL_CHUNK_BYTES + TAG_BYTES + 1) as u64;
        assert_eq!(
            replica_probe(&store, &handle, total, 100),
            Some((ReplicaAvailability::Partial, vec![1, 2], None))
        );
    }

    #[test]
    fn reclaim_reports_one_bounded_batch_and_preserves_live_copies() {
        let store = BlockStore::open_in_memory(4_096, FULL_CHUNK_BYTES).unwrap();
        let data = [5; TAG_BYTES + 1];
        let size = data.len() as u64;
        for expired in 1..=33 {
            store
                .put_opaque_replica_with_deadline(&[expired; 32], &[data], Some(200))
                .unwrap();
        }
        let live = [100; 32];
        store
            .put_opaque_replica_with_deadline(&live, &[data], Some(300))
            .unwrap();
        let undated = [101; 32];
        store.put_opaque_replica(&undated, &[data]).unwrap();
        let local = blake3::hash(&data);
        store
            .put_attachment_blob(local.as_bytes(), &[data], None)
            .unwrap();

        let before = store.relay_storage_usage(200).unwrap();
        assert_eq!(before.used_bytes, 36 * size);
        assert_eq!((before.active_copies, before.active_bytes), (2, 2 * size));
        assert_eq!(before.expired_bytes, 33 * size);
        assert_eq!(before.next_expiry_ms, Some(300));
        let batch = store.prune_expired_opaque_replicas(200).unwrap();
        assert_eq!(batch.replicas_removed, 32);
        assert_eq!(batch.ciphertext_bytes_freed, 32 * size);
        assert_eq!(store.relay_storage_usage(200).unwrap().expired_bytes, size);
        let remainder = store.prune_expired_opaque_replicas(200).unwrap();
        assert_eq!(remainder.replicas_removed, 1);
        assert_eq!(remainder.ciphertext_bytes_freed, size);
        assert_eq!(
            store
                .prune_expired_opaque_replicas(200)
                .unwrap()
                .replicas_removed,
            0
        );

        let after = store.relay_storage_usage(200).unwrap();
        assert_eq!(after.used_bytes, 3 * size);
        assert_eq!((after.active_copies, after.active_bytes), (2, 2 * size));
        assert_eq!(after.expired_bytes, 0);
        assert_eq!(after.next_expiry_ms, Some(300));
        assert_eq!(
            store.opaque_replica_extent(&[1; 32], 1, 201).unwrap(),
            (0, 0, Some(200))
        );
        for key in [live, undated, *local.as_bytes()] {
            assert_eq!(store.get_chunk(&key, 0).unwrap(), Some(data.to_vec()));
        }
        assert!(matches!(
            store.delete_attachment_copy(&undated),
            Err(VaultError::ChunkConflict)
        ));
        assert_eq!(store.delete_blob(&undated).unwrap(), 1);
        let after_removal = store.relay_storage_usage(200).unwrap();
        assert_eq!(
            (after_removal.active_copies, after_removal.active_bytes),
            (1, size)
        );
    }

    #[test]
    fn replica_deadline_survives_restart_and_pruning_returns_quota() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = vec![5; TAG_BYTES + 1];
        let total = bytes.len() as u64;
        let quota = total * 2;
        let store = BlockStore::open(dir.path(), quota, FULL_CHUNK_BYTES).unwrap();
        let older = [6; 32];
        let expiring = [7; 32];
        let replacement = [8; 32];
        let now = Instant::now();
        let mut staging = ReplicaStaging::default();
        assert_eq!(
            stage(&mut staging, &store, older, 0, total, bytes.clone(), now),
            Ok(None)
        );

        let upload = |handle, accept_expiring| ReplicaChunk {
            handle,
            chunk_index: 0,
            ciphertext_bytes: total,
            data: bytes.clone(),
            accept_expiring,
            part_hashes: Vec::new(),
        };
        let mut staging = ReplicaStaging::new(Some(100), 0);
        assert_eq!(
            staging.stage(&store, upload(older, false), now, 1_000),
            Ok(None)
        );
        assert_eq!(
            staging.stage(&store, upload(expiring, false), now, 1_000),
            Err(Rejected)
        );
        assert_eq!(store.used_bytes().unwrap(), total);
        assert_eq!(
            staging.stage(&store, upload(expiring, true), now, 1_000),
            Ok(Some(1_100))
        );
        assert_eq!(
            staging.stage(&store, upload(expiring, true), now, 1_090),
            Ok(Some(1_100))
        );
        assert_eq!(store.used_bytes().unwrap(), quota);
        drop(store);

        let store = BlockStore::open(dir.path(), quota, FULL_CHUNK_BYTES).unwrap();
        let before_expiry = store.relay_storage_usage(1_099).unwrap();
        assert_eq!(
            (before_expiry.active_copies, before_expiry.active_bytes),
            (2, quota)
        );
        let at_expiry = store.relay_storage_usage(1_100).unwrap();
        assert_eq!(
            (at_expiry.active_copies, at_expiry.active_bytes),
            (1, total)
        );
        assert_eq!(at_expiry.expired_bytes, total);
        assert!(!store.has_chunk(&replica_storage_key(&expiring), 0).unwrap());
        let mut undated = ReplicaStaging::default();
        assert_eq!(
            undated.stage(&store, upload(expiring, false), now, 1_099),
            Err(Rejected)
        );
        assert_eq!(
            replica_chunk(&store, &expiring, 0, 1_099),
            Some(bytes.clone())
        );
        assert_eq!(
            replica_probe(&store, &expiring, total, 1_099),
            Some((ReplicaAvailability::Complete, vec![], Some(1_100)))
        );
        assert_eq!(
            replica_probe(&store, &expiring, total + 1, 1_099),
            Some((ReplicaAvailability::Partial, vec![1], None))
        );
        assert_eq!(
            replica_probe(&store, &older, total, 1_099),
            Some((ReplicaAvailability::Complete, vec![], None))
        );
        assert_eq!(
            staging.stage(&store, upload(replacement, true), now, 1_099),
            Err(StorageQuota)
        );
        assert_eq!(store.used_bytes().unwrap(), quota);
        assert!(replica_chunk(&store, &expiring, 0, 1_100).is_none());
        assert_eq!(
            replica_probe(&store, &expiring, total, 1_100),
            Some((ReplicaAvailability::Expired, vec![], None))
        );
        assert_eq!(
            staging.stage(&store, upload(replacement, true), now, 1_100),
            Ok(Some(1_200))
        );
        assert_eq!(store.used_bytes().unwrap(), quota);
        drop(store);
        let store = BlockStore::open(dir.path(), quota, FULL_CHUNK_BYTES).unwrap();
        assert_eq!(
            replica_probe(&store, &expiring, total, 1_101),
            Some((ReplicaAvailability::Expired, vec![], None))
        );
        assert_eq!(
            replica_probe(&store, &replacement, total, 1_101),
            Some((ReplicaAvailability::Complete, vec![], Some(1_200)))
        );
        assert_eq!(
            replica_probe(&store, &[9; 32], total, 1_101),
            Some((ReplicaAvailability::Missing, vec![], None))
        );
        let beyond_notice = 1_100 + 24 * 60 * 60 * 1_000;
        assert_eq!(
            replica_probe(&store, &expiring, total, beyond_notice),
            Some((ReplicaAvailability::Missing, vec![], None))
        );
        assert_eq!(replica_chunk(&store, &older, 0, 1_100), Some(bytes.clone()));
        assert_eq!(
            staging.stage(&store, upload(expiring, true), now, 1_200),
            Ok(Some(1_300))
        );
        assert_eq!(store.used_bytes().unwrap(), quota);
        assert_eq!(
            replica_probe(&store, &expiring, total, 1_200),
            Some((ReplicaAvailability::Complete, vec![], Some(1_300)))
        );
        assert_eq!(
            replica_probe(&store, &replacement, total, 1_200),
            Some((ReplicaAvailability::Expired, vec![], None))
        );
    }
}
