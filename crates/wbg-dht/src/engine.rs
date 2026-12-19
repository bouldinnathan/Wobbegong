//! Thread-safe zero-knowledge DHT storage, monotonic rollback enforcement, and `WatchEvent` push.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Cursor;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;

use crate::SUITE_TAG;
use crate::error::{DhtError, Result};
use crate::schema::DhtSchema;
use crate::subkey::{SignedSubkey, validate_ciphertext_bounds, verify_subkey_signature};
use crate::types::OpaqueRecordId;

/// Default `tokio::sync::broadcast` ring capacity per watched `OpaqueRecordId`.
pub const DEFAULT_WATCH_CHANNEL_CAPACITY: usize = 256;

/// Binary magic header prefixing CBOR snapshots exported by [`DhtEngine`].
const SNAPSHOT_BINARY_MAGIC: &[u8; 8] = b"WBG0DHT\0";

/// Maximum serialized snapshot byte size accepted by [`DhtEngine::import_snapshot`] (64 MiB).
const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

/// Reactive watch notification emitted whenever [`DhtEngine::put_subkey`] accepts a newer subkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEvent {
    /// Updated record identifier.
    pub record_id: OpaqueRecordId,
    /// Updated subkey index.
    pub subkey: u16,
    /// Newly committed monotonic sequence number.
    pub seq: u64,
    /// `Ed25519` public key that signed the accepted write.
    pub writer_pk: [u8; 32],
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredRecord {
    owner_pk: [u8; 32],
    schema: DhtSchema,
    subkeys: BTreeMap<u16, SignedSubkey>,
}

#[derive(Serialize, Deserialize)]
struct DhtSnapshot {
    records: Vec<SnapshotRecord>,
}

#[derive(Serialize, Deserialize)]
struct SnapshotRecord {
    record_id: OpaqueRecordId,
    owner_pk: [u8; 32],
    schema: DhtSchema,
    subkeys: Vec<SignedSubkey>,
}

struct DhtState {
    records: BTreeMap<OpaqueRecordId, StoredRecord>,
    watchers: BTreeMap<OpaqueRecordId, broadcast::Sender<WatchEvent>>,
    watch_capacity: usize,
}

/// Thread-safe zero-knowledge DHT storage and watch engine shared across endpoints and blind relays.
///
/// Validates record descriptors, `SingleOwner`/`SlotRoster` slot authorization, `Ed25519`
/// signatures, and strict `entry.seq > existing_seq` monotonicity without possessing `RecordSecret`.
#[derive(Clone)]
pub struct DhtEngine {
    inner: Arc<RwLock<DhtState>>,
}

impl Default for DhtEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for DhtEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (record_count, watcher_count) = {
            let state = self.read_state();
            (state.records.len(), state.watchers.len())
        };
        f.debug_struct("DhtEngine")
            .field("record_count", &record_count)
            .field("watcher_count", &watcher_count)
            .finish()
    }
}

impl DhtEngine {
    /// Creates an empty zero-knowledge `DhtEngine` with default watch channel capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_watch_capacity(DEFAULT_WATCH_CHANNEL_CAPACITY)
    }

    /// Creates an empty `DhtEngine` with custom per-record broadcast buffer capacity.
    #[must_use]
    pub fn with_watch_capacity(watch_capacity: usize) -> Self {
        let watch_capacity = watch_capacity.max(1);
        Self {
            inner: Arc::new(RwLock::new(DhtState {
                records: BTreeMap::new(),
                watchers: BTreeMap::new(),
                watch_capacity,
            })),
        }
    }

    fn read_state(&self) -> RwLockReadGuard<'_, DhtState> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, DhtState> {
        self.inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns the number of registered DHT records currently held by this engine.
    #[must_use]
    pub fn record_count(&self) -> usize {
        self.read_state().records.len()
    }

    /// Returns `true` if `record_id` has a registered descriptor in this engine.
    #[must_use]
    pub fn has_record(&self, record_id: OpaqueRecordId) -> bool {
        self.read_state().records.contains_key(&record_id)
    }

    /// Registers `(owner_pk, schema)` and returns its self-certifying [`OpaqueRecordId`].
    ///
    /// Idempotent when `(owner_pk, schema)` matches an already-registered record (preserving
    /// all stored subkeys and active watchers); rejects any mismatched re-registration.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::InvalidSchema`], [`DhtError::SchemaTooLarge`], or
    /// [`DhtError::DescriptorMismatch`] if validation or descriptor binding fails.
    pub fn register_record(&self, owner_pk: [u8; 32], schema: DhtSchema) -> Result<OpaqueRecordId> {
        let record_id = OpaqueRecordId::derive(&owner_pk, &schema)?;
        self.register_record_with_id(record_id, owner_pk, schema)
    }

    /// Registers `(owner_pk, schema)` while asserting it binds to `expected_record_id`.
    ///
    /// Rejects mismatched re-registrations against an existing `expected_record_id` as well
    /// as descriptors whose derived `OpaqueRecordId` differs from `expected_record_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::DescriptorMismatch`] if `expected_record_id` does not match
    /// `(owner_pk, schema)` or conflicts with an existing descriptor.
    pub fn register_record_with_id(
        &self,
        expected_record_id: OpaqueRecordId,
        owner_pk: [u8; 32],
        schema: DhtSchema,
    ) -> Result<OpaqueRecordId> {
        self.register_record_persisted(expected_record_id, owner_pk, schema, || Ok(()))
    }

    /// Validate a descriptor and commit it before making it visible to readers.
    /// The callback runs under the engine write lock, including for exact retries.
    /// It must not reenter this engine.
    ///
    /// # Errors
    ///
    /// Returns descriptor or persistence errors without changing the engine.
    pub fn register_record_persisted<E: From<DhtError>>(
        &self,
        expected_record_id: OpaqueRecordId,
        owner_pk: [u8; 32],
        schema: DhtSchema,
        persist: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<OpaqueRecordId, E> {
        let derived_id = OpaqueRecordId::derive(&owner_pk, &schema)?;
        if derived_id != expected_record_id {
            return Err(DhtError::DescriptorMismatch {
                record_id: expected_record_id,
            }
            .into());
        }

        let mut state = self.write_state();
        if let Some(existing) = state.records.get(&expected_record_id) {
            if !bool::from(existing.owner_pk.ct_eq(&owner_pk)) || existing.schema != schema {
                return Err(DhtError::DescriptorMismatch {
                    record_id: expected_record_id,
                }
                .into());
            }
            persist()?;
            return Ok(expected_record_id);
        }

        persist()?;
        state.records.insert(
            expected_record_id,
            StoredRecord {
                owner_pk,
                schema,
                subkeys: BTreeMap::new(),
            },
        );
        Ok(expected_record_id)
    }

    /// Validates and stores a signed encrypted subkey entry zero-knowledge, enforcing
    /// strict sequence monotonicity (`entry.seq > existing_seq`).
    ///
    /// Emits a [`WatchEvent`] to active [`Self::watch_record`] subscribers when accepted.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`DhtError::PayloadTooShort`] / [`DhtError::PayloadTooLarge`] if ciphertext bounds fail,
    /// - [`DhtError::RecordNotFound`] if `entry.record_id` is not registered,
    /// - [`DhtError::SubkeyOutOfBounds`] if `entry.subkey` exceeds schema bounds,
    /// - [`DhtError::UnauthorizedWriter`] if `entry.writer_pk` does not own the subkey slot,
    /// - [`DhtError::InvalidSignature`] if the `Ed25519` signature is invalid,
    /// - [`DhtError::RollbackRejected`] if `entry.seq <= existing_seq`.
    pub fn put_subkey(&self, entry: SignedSubkey) -> Result<()> {
        self.apply_subkey(entry, false, |_| Ok(()))
    }

    /// Commit a verified update before publishing its value or notifying watchers.
    /// Exact retries check persistence again but emit no duplicate event. The
    /// callback runs under the write lock and must not reenter this engine.
    ///
    /// # Errors
    ///
    /// Returns validation or persistence errors without changing the engine.
    pub fn put_subkey_persisted<E: From<DhtError>>(
        &self,
        entry: SignedSubkey,
        persist: impl FnOnce(&SignedSubkey) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        self.apply_subkey(entry, true, persist)
    }

    fn apply_subkey<E: From<DhtError>>(
        &self,
        entry: SignedSubkey,
        allow_exact_retry: bool,
        persist: impl FnOnce(&SignedSubkey) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        validate_ciphertext_bounds(&entry.ciphertext)?;

        let (owner_pk, schema, existing_writer_pk) = {
            let state = self.read_state();
            let record = state
                .records
                .get(&entry.record_id)
                .ok_or(DhtError::RecordNotFound(entry.record_id))?;
            let pinned = record.subkeys.get(&entry.subkey).map(|e| e.writer_pk);
            (record.owner_pk, record.schema.clone(), pinned)
        };

        schema.verify_writer_with_existing(
            &owner_pk,
            entry.subkey,
            &entry.writer_pk,
            existing_writer_pk.as_ref(),
        )?;
        verify_subkey_signature(&entry)?;

        let event = WatchEvent {
            record_id: entry.record_id,
            subkey: entry.subkey,
            seq: entry.seq,
            writer_pk: entry.writer_pk,
        };

        let mut state = self.write_state();
        let record = state
            .records
            .get_mut(&entry.record_id)
            .ok_or(DhtError::RecordNotFound(entry.record_id))?;

        let live_existing_writer = record.subkeys.get(&entry.subkey).map(|e| e.writer_pk);
        record.schema.verify_writer_with_existing(
            &record.owner_pk,
            entry.subkey,
            &entry.writer_pk,
            live_existing_writer.as_ref(),
        )?;

        if let Some(existing) = record.subkeys.get(&entry.subkey)
            && entry.seq <= existing.seq
        {
            if allow_exact_retry && existing == &entry {
                return persist(&entry);
            }
            return Err(DhtError::RollbackRejected {
                current_seq: existing.seq,
                attempted_seq: entry.seq,
            }
            .into());
        }

        persist(&entry)?;
        record.subkeys.insert(entry.subkey, entry);
        let cleanup_watcher = if let Some(tx) = state.watchers.get(&event.record_id) {
            tx.send(event).is_err()
        } else {
            false
        };
        if cleanup_watcher {
            state.watchers.remove(&event.record_id);
        }

        Ok(())
    }

    /// Delete expired descriptors, subkeys and watches in the same order as
    /// durable mutations. The callback must not reenter this engine.
    ///
    /// # Errors
    ///
    /// If database cleanup fails, the cache is left unchanged.
    pub fn remove_persisted_records<E>(
        &self,
        remove: impl FnOnce() -> std::result::Result<Vec<OpaqueRecordId>, E>,
    ) -> std::result::Result<usize, E> {
        let mut state = self.write_state();
        let ids = remove()?;
        for id in &ids {
            state.records.remove(id);
            state.watchers.remove(id);
        }
        Ok(ids.len())
    }

    /// Retrieves the latest accepted [`SignedSubkey`] for `(record_id, subkey)`.
    #[must_use]
    pub fn get_subkey(&self, record_id: OpaqueRecordId, subkey: u16) -> Option<SignedSubkey> {
        let state = self.read_state();
        state
            .records
            .get(&record_id)
            .and_then(|rec| rec.subkeys.get(&subkey))
            .cloned()
    }

    /// Retrieves all populated subkeys for `record_id` ordered by ascending subkey index.
    #[must_use]
    pub fn get_all_subkeys(&self, record_id: OpaqueRecordId) -> Vec<SignedSubkey> {
        let state = self.read_state();
        state
            .records
            .get(&record_id)
            .map(|rec| rec.subkeys.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Retrieves the registered `(owner_pk, schema)` descriptor for `record_id`.
    #[must_use]
    pub fn get_record_descriptor(
        &self,
        record_id: OpaqueRecordId,
    ) -> Option<([u8; 32], DhtSchema)> {
        let state = self.read_state();
        state
            .records
            .get(&record_id)
            .map(|rec| (rec.owner_pk, rec.schema.clone()))
    }

    /// Returns all stored subkeys for `record_id` whose `seq > since_seq`, ordered by subkey index.
    #[must_use]
    pub fn get_subkeys_since(
        &self,
        record_id: OpaqueRecordId,
        since_seq: u64,
    ) -> Vec<SignedSubkey> {
        let state = self.read_state();
        state
            .records
            .get(&record_id)
            .map(|rec| {
                rec.subkeys
                    .values()
                    .filter(|entry| entry.seq > since_seq)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Subscribes to real-time [`WatchEvent`] notifications for `record_id`.
    ///
    /// May be called before or after [`Self::register_record`].
    #[must_use]
    pub fn watch_record(&self, record_id: OpaqueRecordId) -> broadcast::Receiver<WatchEvent> {
        let mut state = self.write_state();
        let cap = state.watch_capacity;
        let sender = state.watchers.entry(record_id).or_insert_with(|| {
            let (tx, _rx) = broadcast::channel(cap);
            tx
        });
        sender.subscribe()
    }

    /// Exports all registered descriptors and signed subkeys as framed CBOR bytes for
    /// persistence or peer state synchronization.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::InvalidEncoding`] if CBOR serialization fails.
    pub fn export_snapshot(&self) -> Result<Vec<u8>> {
        let snapshot = {
            let state = self.read_state();
            let records = state
                .records
                .iter()
                .map(|(record_id, stored)| SnapshotRecord {
                    record_id: *record_id,
                    owner_pk: stored.owner_pk,
                    schema: stored.schema.clone(),
                    subkeys: stored.subkeys.values().cloned().collect(),
                })
                .collect();
            DhtSnapshot { records }
        };

        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(SNAPSHOT_BINARY_MAGIC);
        ciborium::into_writer(&snapshot, &mut out)
            .map_err(|_| DhtError::InvalidEncoding("failed to serialize DHT snapshot CBOR"))?;
        Ok(out)
    }

    fn decode_and_validate_snapshot(
        snapshot_bytes: &[u8],
    ) -> Result<BTreeMap<OpaqueRecordId, StoredRecord>> {
        if snapshot_bytes.len() < SNAPSHOT_BINARY_MAGIC.len()
            || snapshot_bytes.len() > MAX_SNAPSHOT_BYTES
            || &snapshot_bytes[..4] != SUITE_TAG.as_slice()
            || &snapshot_bytes[..SNAPSHOT_BINARY_MAGIC.len()] != SNAPSHOT_BINARY_MAGIC
        {
            return Err(DhtError::InvalidEncoding("invalid DHT snapshot header"));
        }

        let payload = &snapshot_bytes[SNAPSHOT_BINARY_MAGIC.len()..];
        let mut cursor = Cursor::new(payload);
        let snapshot: DhtSnapshot = ciborium::from_reader(&mut cursor)
            .map_err(|_| DhtError::InvalidEncoding("malformed DHT snapshot CBOR"))?;
        if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != payload.len() {
            return Err(DhtError::InvalidEncoding(
                "trailing bytes after DHT snapshot CBOR",
            ));
        }

        let mut validated: BTreeMap<OpaqueRecordId, StoredRecord> = BTreeMap::new();
        for rec in snapshot.records {
            let derived = OpaqueRecordId::derive(&rec.owner_pk, &rec.schema)?;
            if derived != rec.record_id {
                return Err(DhtError::DescriptorMismatch {
                    record_id: rec.record_id,
                });
            }
            if let Some(prev) = validated.get(&rec.record_id)
                && (!bool::from(prev.owner_pk.ct_eq(&rec.owner_pk)) || prev.schema != rec.schema)
            {
                return Err(DhtError::DescriptorMismatch {
                    record_id: rec.record_id,
                });
            }

            let mut subkey_map: BTreeMap<u16, SignedSubkey> = BTreeMap::new();
            for entry in rec.subkeys {
                if entry.record_id != rec.record_id {
                    return Err(DhtError::DescriptorMismatch {
                        record_id: entry.record_id,
                    });
                }
                let prev_writer = subkey_map.get(&entry.subkey).map(|e| &e.writer_pk);
                rec.schema.verify_writer_with_existing(
                    &rec.owner_pk,
                    entry.subkey,
                    &entry.writer_pk,
                    prev_writer,
                )?;
                verify_subkey_signature(&entry)?;

                match subkey_map.get(&entry.subkey) {
                    Some(prev_entry) if entry.seq <= prev_entry.seq => {
                        return Err(DhtError::RollbackRejected {
                            current_seq: prev_entry.seq,
                            attempted_seq: entry.seq,
                        });
                    }
                    _ => {
                        subkey_map.insert(entry.subkey, entry);
                    }
                }
            }

            let target = validated
                .entry(rec.record_id)
                .or_insert_with(|| StoredRecord {
                    owner_pk: rec.owner_pk,
                    schema: rec.schema,
                    subkeys: BTreeMap::new(),
                });
            for (subkey_idx, entry) in subkey_map {
                let existing_writer = target.subkeys.get(&subkey_idx).map(|e| &e.writer_pk);
                target.schema.verify_writer_with_existing(
                    &target.owner_pk,
                    subkey_idx,
                    &entry.writer_pk,
                    existing_writer,
                )?;
                if target
                    .subkeys
                    .get(&subkey_idx)
                    .is_none_or(|existing| entry.seq > existing.seq)
                {
                    target.subkeys.insert(subkey_idx, entry);
                }
            }
        }
        Ok(validated)
    }

    /// Atomically validates all descriptors and `Ed25519`-signed subkeys in `snapshot_bytes`
    /// and merges strictly newer subkey entries (`seq > existing_seq`) into this engine.
    ///
    /// Returns the number of newly inserted or advanced subkeys. If any descriptor or
    /// signature in the snapshot is invalid, returns an error without mutating engine state.
    ///
    /// # Errors
    ///
    /// Returns an error if framing, schema bounds, descriptor hashes, slot writers, or
    /// signatures fail verification.
    pub fn import_snapshot(&self, snapshot_bytes: &[u8]) -> Result<usize> {
        let validated = Self::decode_and_validate_snapshot(snapshot_bytes)?;

        // Phase 2: Check descriptor and first-claimant compatibility with live state, then merge monotonically.
        let mut state = self.write_state();
        for (record_id, incoming) in &validated {
            if let Some(existing) = state.records.get(record_id) {
                if !bool::from(existing.owner_pk.ct_eq(&incoming.owner_pk))
                    || existing.schema != incoming.schema
                {
                    return Err(DhtError::DescriptorMismatch {
                        record_id: *record_id,
                    });
                }
                for (subkey_idx, entry) in &incoming.subkeys {
                    if let Some(existing_entry) = existing.subkeys.get(subkey_idx) {
                        existing.schema.verify_writer_with_existing(
                            &existing.owner_pk,
                            *subkey_idx,
                            &entry.writer_pk,
                            Some(&existing_entry.writer_pk),
                        )?;
                    }
                }
            }
        }

        let mut updated_subkeys = 0usize;
        let mut emitted_events = Vec::new();
        for (record_id, incoming) in validated {
            let stored = state
                .records
                .entry(record_id)
                .or_insert_with(|| StoredRecord {
                    owner_pk: incoming.owner_pk,
                    schema: incoming.schema,
                    subkeys: BTreeMap::new(),
                });
            for (subkey_idx, entry) in incoming.subkeys {
                let is_newer = stored
                    .subkeys
                    .get(&subkey_idx)
                    .is_none_or(|existing| entry.seq > existing.seq);
                if is_newer {
                    emitted_events.push(WatchEvent {
                        record_id,
                        subkey: subkey_idx,
                        seq: entry.seq,
                        writer_pk: entry.writer_pk,
                    });
                    stored.subkeys.insert(subkey_idx, entry);
                    updated_subkeys += 1;
                }
            }
        }

        for event in emitted_events {
            let dead = if let Some(tx) = state.watchers.get(&event.record_id) {
                tx.send(event).is_err()
            } else {
                false
            };
            if dead {
                state.watchers.remove(&event.record_id);
            }
        }

        Ok(updated_subkeys)
    }

    /// Reconstructs a fresh `DhtEngine` populated from `snapshot_bytes`.
    ///
    /// # Errors
    ///
    /// Propagates validation errors from [`Self::import_snapshot`].
    pub fn from_snapshot(snapshot_bytes: &[u8]) -> Result<Self> {
        let engine = Self::new();
        engine.import_snapshot(snapshot_bytes)?;
        Ok(engine)
    }
}
