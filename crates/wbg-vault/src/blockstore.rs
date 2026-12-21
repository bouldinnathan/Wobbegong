//! Isolated quota-bounded ciphertext `BlockStore`.
//!
//! Stores ONLY opaque client-side encrypted chunks keyed by `(blob_cid: [u8; 32], chunk_index: u32)`.
//! This module intentionally has zero imports of `VaultDb`, `LocalAccountRecord`,
//! `MessageRecord`, or any `MediaKey` / decryption primitives, preserving strict
//! provider-role isolation between ciphertext block storage and messaging keys.

use crate::error::{Result, VaultError};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Default local ciphertext blockstore quota ceiling (`256 MiB`).
pub const DEFAULT_BLOCKSTORE_QUOTA_BYTES: u64 = 256 * 1024 * 1024;

/// Default maximum size of a single encrypted media chunk (`66_000` bytes:
/// `64 KiB` plaintext + AEAD tag & framing margin).
pub const DEFAULT_MAX_CHUNK_BYTES: usize = 66_000;

/// Default filename for the isolated blockstore `SQLite` database inside `block_dir`.
pub const BLOCKS_DB_FILENAME: &str = "blocks.db";

const RELAY_EXPIRY_NOTICE_MS: u64 = 24 * 60 * 60 * 1_000;
const MAX_RELAY_EXPIRY_NOTICES: i64 = 4_096;
const RELAY_CLEANUP_BATCH: i64 = 32;
const ROUTER_DRAINING: &str = "SELECT EXISTS(SELECT 1 FROM router_drain WHERE singleton = 1)";

const BLOCKSTORE_SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS encrypted_blocks (
    blob_cid BLOB NOT NULL CHECK (length(blob_cid) = 32),
    chunk_index INTEGER NOT NULL CHECK (chunk_index >= 0),
    byte_len INTEGER NOT NULL CHECK (byte_len > 0),
    ciphertext BLOB NOT NULL,
    PRIMARY KEY (blob_cid, chunk_index)
);
CREATE TABLE IF NOT EXISTS offline_stage_chunks (
    stage BLOB NOT NULL CHECK (length(stage) = 32),
    chunk_index INTEGER NOT NULL CHECK (chunk_index >= 0),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) > 0),
    PRIMARY KEY (stage, chunk_index)
) WITHOUT ROWID;
CREATE VIEW IF NOT EXISTS blockstore_usage AS
SELECT (SELECT COALESCE(SUM(byte_len), 0) FROM encrypted_blocks)
     + (SELECT COALESCE(SUM(length(ciphertext)), 0) FROM offline_stage_chunks) AS used_bytes;
CREATE TABLE IF NOT EXISTS relay_replica_deadlines (
    storage_key BLOB PRIMARY KEY NOT NULL CHECK (length(storage_key) = 32),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0)
);
CREATE INDEX IF NOT EXISTS relay_replica_deadlines_by_time
ON relay_replica_deadlines (expires_at_ms, storage_key);
CREATE TABLE IF NOT EXISTS undated_relay_replicas (
    storage_key BLOB PRIMARY KEY NOT NULL CHECK (length(storage_key) = 32)
);
CREATE TABLE IF NOT EXISTS relay_upload_pause (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1)
);
CREATE TABLE IF NOT EXISTS router_drain (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1)
);
CREATE TABLE IF NOT EXISTS router_controller (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    controller_pk BLOB NOT NULL CHECK (length(controller_pk) = 32),
    uploads_paused INTEGER NOT NULL DEFAULT 0 CHECK (uploads_paused IN (0, 1))
);
CREATE TABLE IF NOT EXISTS router_traffic (
    day INTEGER NOT NULL CHECK (day >= 0),
    claimed INTEGER NOT NULL CHECK (claimed IN (0, 1)),
    accepted INTEGER NOT NULL CHECK (accepted >= 0),
    forwarded INTEGER NOT NULL CHECK (forwarded >= 0),
    forwarded_bytes INTEGER NOT NULL CHECK (forwarded_bytes >= 0),
    mailbox_written INTEGER NOT NULL CHECK (mailbox_written >= 0),
    mailbox_collected INTEGER NOT NULL CHECK (mailbox_collected >= 0),
    expired INTEGER NOT NULL CHECK (expired >= 0),
    evicted INTEGER NOT NULL CHECK (evicted >= 0),
    PRIMARY KEY (day, claimed)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS router_media_traffic (
    day INTEGER NOT NULL CHECK (day >= 0),
    claimed INTEGER NOT NULL CHECK (claimed IN (0, 1)),
    replicas_stored INTEGER NOT NULL CHECK (replicas_stored >= 0),
    replica_bytes_stored INTEGER NOT NULL CHECK (replica_bytes_stored >= 0),
    replica_chunks_read INTEGER NOT NULL CHECK (replica_chunks_read >= 0),
    replica_bytes_read INTEGER NOT NULL CHECK (replica_bytes_read >= 0),
    PRIMARY KEY (day, claimed)
) WITHOUT ROWID;
-- Older versions also prune router_traffic, without enabling foreign keys.
CREATE TRIGGER IF NOT EXISTS prune_router_media_traffic
AFTER DELETE ON router_traffic
BEGIN
    DELETE FROM router_media_traffic WHERE day = OLD.day AND claimed = OLD.claimed;
END;
CREATE TABLE IF NOT EXISTS expired_relay_replicas (
    storage_key BLOB PRIMARY KEY NOT NULL CHECK (length(storage_key) = 32),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0)
);
CREATE INDEX IF NOT EXISTS expired_relay_replicas_by_time
ON expired_relay_replicas (expires_at_ms, storage_key);
CREATE TABLE IF NOT EXISTS managed_attachment_blobs (
    blob_cid BLOB PRIMARY KEY NOT NULL CHECK (length(blob_cid) = 32),
    draft_session BLOB CHECK (draft_session IS NULL OR length(draft_session) = 16)
);
";

#[derive(Clone, Copy)]
enum BlobUse<'a> {
    Other,
    Attachment(Option<&'a [u8; 16]>),
    RelayReplica(Option<i64>),
}

/// In-memory space held for a pending ciphertext write. Dropping it releases the space.
pub struct BlockReservation {
    reserved_bytes: Arc<AtomicU64>,
    bytes: u64,
}

impl Drop for BlockReservation {
    fn drop(&mut self) {
        self.reserved_bytes.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// Quota held for the net growth of one complete offline attachment.
pub struct OfflineAttachmentReservation {
    blob_cid: [u8; 32],
    ciphertext_bytes: u64,
    space: BlockReservation,
}

/// Local router activity grouped by UTC day and claim state. No peer identifiers
/// or recipient delivery receipts are recorded here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouterTrafficDay {
    /// Whole UTC days since the Unix epoch.
    pub day: u64,
    /// Whether a controller was linked during this activity.
    pub claimed: bool,
    /// Envelopes accepted for forwarding.
    pub accepted: u64,
    /// Envelopes forwarded.
    pub forwarded: u64,
    /// Bytes forwarded.
    pub forwarded_bytes: u64,
    /// Envelopes written to temporary mailboxes.
    pub mailbox_written: u64,
    /// Envelopes collected from temporary mailboxes.
    pub mailbox_collected: u64,
    /// Mailbox envelopes removed at expiry.
    pub expired: u64,
    /// Mailbox envelopes evicted before expiry.
    pub evicted: u64,
    /// Complete encrypted replica writes committed by this router.
    pub replicas_stored: u64,
    /// Ciphertext bytes in those committed writes.
    pub replica_bytes_stored: u64,
    /// Successful reads of stored replica chunks.
    pub replica_chunks_read: u64,
    /// Ciphertext bytes in those reads.
    pub replica_bytes_read: u64,
}

/// One logical SQLite snapshot of the entire local blockstore. Filesystem
/// allocation, journals and the separate chat vault are outside these totals.
#[derive(Debug, Clone, Copy)]
pub struct BlockStorePageUsage {
    /// Bytes per SQLite page.
    pub page_bytes: u64,
    /// Main database pages, including unused pages still in the file.
    pub database_bytes: u64,
    /// Whole pages on SQLite's freelist, available for reuse in this database.
    pub reusable_bytes: u64,
    /// Ciphertext counted against quota, including offline staging.
    pub payload_bytes: u64,
}

/// Ciphertext usage and relay retention from one blockstore snapshot.
pub struct RelayStorageUsage {
    /// Running ciphertext limit.
    pub quota_bytes: u64,
    /// All stored ciphertext payload bytes, including expired relay copies.
    pub used_bytes: u64,
    /// Payload bytes reserved for local attachment copies and incomplete relay uploads.
    pub reserved_bytes: u64,
    /// Complete, unexpired replicas with a recorded relay storage role.
    pub active_copies: u64,
    /// Payload bytes occupied by those replicas.
    pub active_bytes: u64,
    /// Number of expired replicas whose ciphertext is still stored.
    pub expired_copies: u64,
    /// Payload bytes still held by expired relay copies.
    pub expired_bytes: u64,
    /// First deadline strictly after the time of this snapshot.
    pub next_expiry_ms: Option<u64>,
}

/// Ciphertext removed by one committed batch of expiry cleanup or local withdrawal.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReclaimedRelayStorage {
    /// Number of opaque replicas removed from this store.
    pub replicas_removed: usize,
    /// Payload bytes freed for future blockstore writes.
    pub ciphertext_bytes_freed: u64,
}

/// Quota used by a local attachment, including a damaged managed copy.
pub struct LocalAttachmentCopy {
    /// Bytes charged to the local block quota.
    pub stored_bytes: u64,
    /// The saved blocks fail the digest or size check.
    pub damaged: bool,
}

/// Structural result for a local ciphertext copy. The caller authenticates its contents.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineCopyStatus {
    /// No local ciphertext rows, or the key is reserved for a hosted replica.
    Absent,
    /// Missing, extra, out-of-order or malformed blocks.
    Incomplete,
    /// All expected blocks were visited in order.
    Complete,
}

/// Read-only access to the ciphertext store of a stopped Linux backup.
/// The caller holds the profile lease and supplies only authorized local CIDs.
#[cfg(target_os = "linux")]
pub struct OfflineBlockReader {
    conn: Connection,
}

#[cfg(target_os = "linux")]
impl OfflineBlockReader {
    /// Open an existing store without creating, migrating or repairing files.
    ///
    /// # Errors
    /// Refuses linked files, pending journals, WAL mode and incompatible stores.
    pub fn open(block_dir: &Path) -> Result<Self> {
        use rustix::fs::{Mode, OFlags, open};
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        let invalid = || VaultError::InvalidInput("invalid backup blockstore".into());
        for dir in block_dir
            .ancestors()
            .filter(|dir| !dir.as_os_str().is_empty())
        {
            if !fs::symlink_metadata(dir)?.is_dir() {
                return Err(invalid());
            }
        }
        for suffix in ["-journal", "-wal", "-shm"] {
            match fs::symlink_metadata(block_dir.join(format!("{BLOCKS_DB_FILENAME}{suffix}"))) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
                Ok(_) => {
                    return Err(VaultError::InvalidInput(
                        "pending blockstore journal".into(),
                    ));
                }
            }
        }
        let database = block_dir.join(BLOCKS_DB_FILENAME);
        // SQLite can create WAL sidecars even for a read-only connection.
        // Check the file's write/read format bytes before opening it with SQLite.
        let mut file = fs::File::from(
            open(
                &database,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(std::io::Error::from)?,
        );
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(invalid());
        }
        let mut header = [0; 20];
        file.read_exact(&mut header)?;
        if &header[..16] != b"SQLite format 3\0" || header[18..] != [1, 1] {
            return Err(invalid());
        }
        drop(file);
        let conn = Connection::open_with_flags(
            database,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.pragma_update(None, "trusted_schema", false)?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 128 * 1024)?;
        // A local lookup also needs the replica markers to exclude hosted data.
        if !conn.query_row(
            "SELECT COUNT(*) = 4
               AND (SELECT COUNT(*) = 2 FROM pragma_table_info('encrypted_blocks')
                    WHERE (name = 'blob_cid' AND pk = 1) OR (name = 'chunk_index' AND pk = 2))
             FROM sqlite_schema WHERE type = 'table'
               AND name IN ('encrypted_blocks', 'relay_replica_deadlines',
                            'undated_relay_replicas', 'expired_relay_replicas')",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(invalid());
        }
        conn.prepare(
            "SELECT blob_cid, chunk_index, byte_len, ciphertext FROM encrypted_blocks LIMIT 0",
        )?;
        Ok(Self { conn })
    }

    /// Visit the valid prefix of a copy without collecting the file in memory.
    /// Consume the result only after checking for [`OfflineCopyStatus::Complete`].
    ///
    /// # Errors
    /// Fails on invalid chunk counts, a database error or a visitor error.
    pub fn visit_copy(
        &self,
        cid: &[u8; 32],
        chunk_count: u32,
        mut visit: impl FnMut(u32, &[u8]) -> Result<()>,
    ) -> Result<OfflineCopyStatus> {
        if !(1..=4096).contains(&chunk_count) {
            return Err(VaultError::InvalidInput("invalid chunk count".into()));
        }
        if has_relay_record(&self.conn, cid)? {
            return Ok(OfflineCopyStatus::Absent);
        }
        let mut stmt = self.conn.prepare(
            "SELECT chunk_index,
                    CASE WHEN typeof(ciphertext) = 'blob' AND typeof(byte_len) = 'integer'
                         AND byte_len BETWEEN 1 AND ?2 AND length(ciphertext) = byte_len
                         THEN ciphertext END
             FROM encrypted_blocks WHERE blob_cid = ?1 ORDER BY chunk_index LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![
            cid.as_slice(),
            i64::try_from(DEFAULT_MAX_CHUNK_BYTES).map_err(|_| VaultError::CounterOverflow)?,
            chunk_count + 1
        ])?;
        let mut next = 0;
        while let Some(row) = rows.next()? {
            if next >= chunk_count || row.get_ref(0)? != ValueRef::Integer(i64::from(next)) {
                return Ok(OfflineCopyStatus::Incomplete);
            }
            let ValueRef::Blob(chunk) = row.get_ref(1)? else {
                return Ok(OfflineCopyStatus::Incomplete);
            };
            visit(next, chunk)?;
            next += 1;
        }
        Ok(match next {
            0 => OfflineCopyStatus::Absent,
            n if n == chunk_count => OfflineCopyStatus::Complete,
            _ => OfflineCopyStatus::Incomplete,
        })
    }
}

/// Main database file size before and after blockstore compaction.
pub struct BlockStoreCompaction {
    /// Size before compaction in bytes.
    pub database_bytes_before: u64,
    /// Size after compaction in bytes.
    pub database_bytes_after: u64,
}

// SQLite keeps the database open, but its journal and the host's free
// space checks depend on the mount. A replacement with the same saved
// store ID is still a different live database. Only a restart can rebind.
#[cfg(target_os = "linux")]
struct RouterVolume {
    dir: fs::File,
    dir_id: (u64, u64),
    db_id: (u64, u64),
    detached: std::sync::atomic::AtomicBool,
}

#[cfg(target_os = "linux")]
impl RouterVolume {
    fn identity(meta: &fs::Metadata) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    }

    fn capture(path: &Path, db: &fs::Metadata) -> Result<Self> {
        use rustix::fs::{Mode, OFlags, open};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir = fs::File::from(open(path, flags, Mode::empty()).map_err(std::io::Error::from)?);
        let volume = Self {
            dir_id: Self::identity(&dir.metadata()?),
            db_id: Self::identity(db),
            dir,
            detached: false.into(),
        };
        if volume.detached(path) {
            return Err(VaultError::InvalidInput(
                "router media store changed while opening".into(),
            ));
        }
        Ok(volume)
    }

    fn detached(&self, path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        if self.detached.load(Ordering::Acquire) {
            return true;
        }
        // Compare metadata without opening and closing another database
        // descriptor. Closing it could release SQLite's process locks.
        if !fs::symlink_metadata(path)
            .is_ok_and(|meta| meta.is_dir() && Self::identity(&meta) == self.dir_id)
            || !fs::symlink_metadata(path.join(BLOCKS_DB_FILENAME)).is_ok_and(|meta| {
                meta.is_file() && meta.nlink() == 1 && Self::identity(&meta) == self.db_id
            })
        {
            self.detached.store(true, Ordering::Release);
        }
        self.detached.load(Ordering::Acquire)
    }
}

/// Isolated quota-bounded ciphertext `BlockStore` (`<block-dir>/blocks.db`).
///
/// Holds opaque encrypted chunks keyed by `(blob_cid: [u8; 32], chunk_index: u32)`
/// while strictly enforcing `max_total_bytes` and `max_chunk_bytes` ceilings.
pub struct BlockStore {
    conn: Mutex<Connection>,
    #[cfg(target_os = "linux")]
    router_volume: Option<RouterVolume>,
    reserved_bytes: Arc<AtomicU64>,
    block_dir: Option<PathBuf>,
    max_total_bytes: AtomicU64,
    max_chunk_bytes: usize,
}

impl fmt::Debug for BlockStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockStore")
            .field("in_memory", &self.block_dir.is_none())
            .field("max_total_bytes", &self.max_total_bytes())
            .field("max_chunk_bytes", &self.max_chunk_bytes)
            .finish_non_exhaustive()
    }
}

impl BlockStore {
    /// Opens (or creates) an isolated on-disk `BlockStore` at `<block_dir>/blocks.db`
    /// with explicit `max_total_bytes` and `max_chunk_bytes` ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] if `max_chunk_bytes == 0`, or I/O / `SQLite`
    /// errors if opening `<block_dir>/blocks.db` fails.
    pub fn open(block_dir: &Path, max_total_bytes: u64, max_chunk_bytes: usize) -> Result<Self> {
        if max_chunk_bytes == 0 {
            return Err(VaultError::InvalidInput(
                "max_chunk_bytes must be greater than zero".to_string(),
            ));
        }
        fs::create_dir_all(block_dir)?;
        set_dir_permissions_0700(block_dir)?;
        let db_path = block_dir.join(BLOCKS_DB_FILENAME);
        let conn = Connection::open(&db_path)?;
        set_file_permissions_0600(&db_path)?;
        init_blockstore_conn(&conn)?;
        Ok(Self::from_disk(
            conn,
            block_dir,
            max_total_bytes,
            max_chunk_bytes,
        ))
    }

    /// Opens a router's ciphertext store under the caller's exclusive profile lease.
    /// The returned non-secret identifier belongs in a separate profile record.
    /// A valid legacy store can enroll once, before that record exists.
    ///
    /// # Errors
    /// Refuses missing, unrecognized or mismatched stores. Only a first launch
    /// with no expected identifier and explicit creation permission may create one.
    pub fn open_router(
        block_dir: &Path,
        max_total_bytes: u64,
        max_chunk_bytes: usize,
        router_key: &[u8; 32],
        expected: Option<&[u8; 32]>,
        allow_create: bool,
    ) -> Result<(Self, [u8; 32])> {
        if max_chunk_bytes == 0 {
            return Err(VaultError::InvalidInput(
                "max_chunk_bytes must be greater than zero".into(),
            ));
        }
        let (mut conn, database, _metadata) =
            checked_blockstore(block_dir, allow_create && expected.is_none())?;
        #[cfg(target_os = "linux")]
        let volume = RouterVolume::capture(block_dir, &_metadata)?;
        configure_blockstore_conn(&conn)?;
        let tx = conn.transaction()?;
        let binding = router_store_id(&tx, router_key, expected)?;
        set_dir_permissions_0700(block_dir)?;
        set_file_permissions_0600(&database)?;
        let id = match binding {
            Some(id) => id,
            None => {
                tx.execute_batch(
                    "CREATE TABLE router_blockstore (
                        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                        router_key BLOB NOT NULL CHECK (length(router_key) = 32),
                        store_id BLOB NOT NULL CHECK (length(store_id) = 32)
                    );",
                )?;
                tx.query_row(
                    "INSERT INTO router_blockstore VALUES (1, ?1, randomblob(32)) RETURNING store_id",
                    [router_key.as_slice()],
                    |row| row.get(0),
                )?
            }
        };
        tx.execute_batch(BLOCKSTORE_SCHEMA_SQL)?;
        tx.commit()?;
        let store = Self::from_disk(conn, block_dir, max_total_bytes, max_chunk_bytes);
        #[cfg(target_os = "linux")]
        let store = Self {
            router_volume: Some(volume),
            ..store
        };
        Ok((store, id))
    }

    fn from_disk(
        conn: Connection,
        block_dir: &Path,
        max_total_bytes: u64,
        max_chunk_bytes: usize,
    ) -> Self {
        Self {
            conn: Mutex::new(conn),
            reserved_bytes: Arc::default(),
            block_dir: Some(block_dir.to_path_buf()),
            #[cfg(target_os = "linux")]
            router_volume: None,
            max_total_bytes: AtomicU64::new(max_total_bytes),
            max_chunk_bytes,
        }
    }

    /// Opens an isolated on-disk `BlockStore` with [`DEFAULT_BLOCKSTORE_QUOTA_BYTES`]
    /// (`256 MiB`) and [`DEFAULT_MAX_CHUNK_BYTES`] (`66_000` bytes).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on directory or `SQLite` initialization failure.
    pub fn open_default(block_dir: &Path) -> Result<Self> {
        Self::open(
            block_dir,
            DEFAULT_BLOCKSTORE_QUOTA_BYTES,
            DEFAULT_MAX_CHUNK_BYTES,
        )
    }

    /// Reclaims unused space in an existing blockstore file while preserving its records.
    /// The caller must hold the node's exclusive data directory lock.
    ///
    /// # Errors
    /// Returns an error if the store is missing, unsuitable for compaction, or SQLite
    /// cannot rebuild it.
    pub fn compact_existing(block_dir: &Path) -> Result<BlockStoreCompaction> {
        let (conn, database, metadata) = checked_blockstore(block_dir, false)?;
        Self::compact(conn, &database, metadata.len())
    }

    /// Compacts only the already enrolled router store under the profile lease.
    ///
    /// # Errors
    /// Refuses a missing or mismatched binding before running `VACUUM`.
    pub fn compact_router_existing(
        block_dir: &Path,
        router_key: &[u8; 32],
        expected: &[u8; 32],
    ) -> Result<BlockStoreCompaction> {
        let (conn, database, metadata) = checked_blockstore(block_dir, false)?;
        let _ = router_store_id(&conn, router_key, Some(expected))?;
        Self::compact(conn, &database, metadata.len())
    }

    fn compact(
        conn: Connection,
        database: &Path,
        database_bytes_before: u64,
    ) -> Result<BlockStoreCompaction> {
        conn.pragma_update(None, "temp_store", "FILE")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch("VACUUM")?;
        conn.close().map_err(|(_, err)| err)?;
        Ok(BlockStoreCompaction {
            database_bytes_before,
            database_bytes_after: fs::metadata(database)?.len(),
        })
    }

    /// Opens an ephemeral in-memory `BlockStore` with explicit byte ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] if `max_chunk_bytes == 0`, or `SQLite` errors.
    pub fn open_in_memory(max_total_bytes: u64, max_chunk_bytes: usize) -> Result<Self> {
        if max_chunk_bytes == 0 {
            return Err(VaultError::InvalidInput(
                "max_chunk_bytes must be greater than zero".to_string(),
            ));
        }
        let conn = Connection::open_in_memory()?;
        init_blockstore_conn(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            reserved_bytes: Arc::default(),
            block_dir: None,
            #[cfg(target_os = "linux")]
            router_volume: None,
            max_total_bytes: AtomicU64::new(max_total_bytes),
            max_chunk_bytes,
        })
    }

    /// Configured total byte ceiling across all stored chunks.
    #[must_use]
    pub fn max_total_bytes(&self) -> u64 {
        self.max_total_bytes.load(Ordering::Relaxed)
    }

    /// Changes the running limit under the same lock as writes and reservations.
    /// Existing ciphertext is retained, even above the new limit.
    ///
    /// # Errors
    /// Returns [`VaultError::QuotaInUse`] if lowering the limit would invalidate
    /// active reservations, or a storage error if usage cannot be checked.
    pub fn set_max_total_bytes(&self, max_total_bytes: u64) -> Result<()> {
        self.set_max_total_bytes_with_reserve(max_total_bytes, 0)
    }

    /// Persists a personal quota before making it effective, with no relay reserve.
    /// After validation, `commit` runs once under the write and reservation lock.
    /// It must only persist the pre-staged settings file and never re-enter this store.
    ///
    /// # Errors
    /// Validation errors skip `commit`. A failed commit returns [`VaultError::Io`].
    /// Either failure leaves the running limit unchanged.
    pub fn set_max_total_bytes_with_commit(
        &self,
        max_total_bytes: u64,
        commit: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<()> {
        self.commit_quota(max_total_bytes, 0, commit)
    }

    /// Changes the quota while protecting the local headroom promised at
    /// admission to transfers in progress. Idle stores may retain more bytes
    /// than the new limit. No stored blocks are removed.
    ///
    /// # Errors
    /// Returns [`VaultError::InvalidInput`] if the reserve exceeds the new quota,
    /// [`VaultError::QuotaInUse`] if shrinking it would displace a reservation
    /// or its headroom, or a storage error if usage cannot be checked.
    pub fn set_max_total_bytes_with_reserve(
        &self,
        max_total_bytes: u64,
        local_reserve_bytes: u64,
    ) -> Result<()> {
        self.commit_quota(max_total_bytes, local_reserve_bytes, || Ok(()))
    }

    fn commit_quota(
        &self,
        max_total_bytes: u64,
        local_reserve_bytes: u64,
        commit: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<()> {
        let usable = max_total_bytes
            .checked_sub(local_reserve_bytes)
            .ok_or_else(|| {
                VaultError::InvalidInput("the relay local reserve exceeds the media quota".into())
            })?;
        let conn = self.lock_conn()?;
        let reserved_bytes = self.reserved_bytes.load(Ordering::Relaxed);
        if max_total_bytes < self.max_total_bytes()
            && reserved_bytes > 0
            && reserved_bytes > usable.saturating_sub(query_used_bytes_conn(&conn)?)
        {
            return Err(VaultError::QuotaInUse);
        }
        commit()?;
        self.max_total_bytes
            .store(max_total_bytes, Ordering::Relaxed);
        Ok(())
    }

    /// Configured maximum byte size of any single encrypted chunk.
    #[must_use]
    pub const fn max_chunk_bytes(&self) -> usize {
        self.max_chunk_bytes
    }

    /// Holds space for a complete opaque relay replica while leaving local headroom.
    ///
    /// # Errors
    /// Returns an error for a zero-byte reservation, insufficient quota, or a database read failure.
    pub fn reserve_replica_bytes(
        &self,
        bytes: u64,
        local_reserve: u64,
    ) -> Result<BlockReservation> {
        self.reserve_block_bytes(bytes, local_reserve)
    }

    /// Holds the space needed for a new encrypted attachment.
    ///
    /// # Errors
    /// Returns an error for a zero-byte reservation, insufficient quota, or a database read failure.
    pub fn reserve_attachment_bytes(&self, bytes: u64) -> Result<BlockReservation> {
        self.reserve_block_bytes(bytes, 0)
    }

    fn reserve_block_bytes(&self, bytes: u64, local_reserve: u64) -> Result<BlockReservation> {
        if bytes == 0 {
            return Err(VaultError::InvalidInput("empty block reservation".into()));
        }
        // Check and reserve under the same lock as every ciphertext insert.
        let conn = self.lock_conn()?;
        self.hold_block_bytes(&conn, bytes, local_reserve)
    }

    fn hold_block_bytes(
        &self,
        conn: &Connection,
        bytes: u64,
        local_reserve: u64,
    ) -> Result<BlockReservation> {
        self.check_growth(conn, bytes, local_reserve)?;
        self.reserved_bytes.fetch_add(bytes, Ordering::Relaxed);
        Ok(BlockReservation {
            reserved_bytes: Arc::clone(&self.reserved_bytes),
            bytes,
        })
    }

    fn check_growth(&self, conn: &Connection, bytes: u64, local_reserve: u64) -> Result<()> {
        if bytes > 0 {
            let available = self
                .unreserved_limit()
                .saturating_sub(query_used_bytes_conn(conn)?)
                .saturating_sub(local_reserve);
            if bytes > available {
                return Err(VaultError::QuotaExceeded);
            }
        }
        Ok(())
    }

    fn unreserved_limit(&self) -> u64 {
        self.max_total_bytes()
            .saturating_sub(self.reserved_bytes.load(Ordering::Relaxed))
    }

    /// Stores a single opaque encrypted chunk keyed by `(blob_cid, chunk_index)`.
    ///
    /// Identical retries for an existing `(blob_cid, chunk_index)` succeed idempotently
    /// without double-counting quota; conflicting bytes for the same `(blob_cid, chunk_index)`
    /// fail with [`VaultError::ChunkConflict`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::ChunkTooLarge`] if `encrypted_bytes.len() > max_chunk_bytes`,
    /// [`VaultError::QuotaExceeded`] if the chunk would exceed available unreserved space,
    /// [`VaultError::ChunkConflict`] on content-addressed immutability violation, or
    /// [`VaultError::InvalidInput`] if `encrypted_bytes` is empty.
    pub fn put_chunk(
        &self,
        blob_cid: &[u8; 32],
        chunk_index: u32,
        encrypted_bytes: &[u8],
    ) -> Result<()> {
        if encrypted_bytes.is_empty() {
            return Err(VaultError::InvalidInput(
                "encrypted chunk must not be empty".to_string(),
            ));
        }
        if encrypted_bytes.len() > self.max_chunk_bytes {
            return Err(VaultError::ChunkTooLarge);
        }

        let added_bytes =
            u64::try_from(encrypted_bytes.len()).map_err(|_| VaultError::CounterOverflow)?;
        let sql_byte_len =
            i64::try_from(encrypted_bytes.len()).map_err(|_| VaultError::CounterOverflow)?;

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT ciphertext FROM encrypted_blocks
                 WHERE blob_cid = ?1 AND chunk_index = ?2",
                params![blob_cid.as_slice(), i64::from(chunk_index)],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(prev_bytes) = existing {
            if prev_bytes.as_slice() == encrypted_bytes {
                tx.commit()?;
                return Ok(());
            }
            return Err(VaultError::ChunkConflict);
        }

        let used = query_used_bytes_conn(&tx)?;
        let new_total = used
            .checked_add(added_bytes)
            .ok_or(VaultError::QuotaExceeded)?;
        if new_total > self.unreserved_limit() {
            return Err(VaultError::QuotaExceeded);
        }

        tx.execute(
            "INSERT INTO encrypted_blocks (blob_cid, chunk_index, byte_len, ciphertext)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                blob_cid.as_slice(),
                i64::from(chunk_index),
                sql_byte_len,
                encrypted_bytes,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically verifies `BLAKE3(concat(chunks)) == blob_cid` and stores all chunks
    /// `(0..chunks.len())` within a single quota-checked transaction.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::BlobCidMismatch`] if the `BLAKE3` digest does not match
    /// `blob_cid`, [`VaultError::ChunkTooLarge`] if any chunk exceeds `max_chunk_bytes`,
    /// or [`VaultError::QuotaExceeded`] if added bytes exceed available unreserved space.
    pub fn put_verified_blob<B: AsRef<[u8]>>(
        &self,
        blob_cid: &[u8; 32],
        chunks: &[B],
    ) -> Result<()> {
        self.put_verified(blob_cid, chunks, BlobUse::Other, None)
    }

    /// Stores verified endpoint attachment bytes and records their cleanup role.
    /// A draft session protects newly staged media until that vault session ends.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid ciphertext, insufficient quota, or a database failure.
    pub fn put_attachment_blob<B: AsRef<[u8]>>(
        &self,
        blob_cid: &[u8; 32],
        chunks: &[B],
        draft_session: Option<&[u8; 16]>,
    ) -> Result<()> {
        self.put_verified(blob_cid, chunks, BlobUse::Attachment(draft_session), None)
    }

    /// Exchanges reserved bytes for a verified encrypted attachment.
    ///
    /// # Errors
    /// Returns an error for a reservation from another store or of a different size,
    /// invalid ciphertext, or a failed write. The reservation is released on failure.
    pub fn put_reserved_attachment_blob<B: AsRef<[u8]>>(
        &self,
        blob_cid: &[u8; 32],
        chunks: &[B],
        draft_session: Option<&[u8; 16]>,
        reservation: BlockReservation,
    ) -> Result<()> {
        self.put_verified(
            blob_cid,
            chunks,
            BlobUse::Attachment(draft_session),
            Some(reservation),
        )
    }

    /// Atomically saves the complete, digest-verified ciphertext for an offline copy.
    /// A replacement may reuse the quota charged to the current copy. An existing
    /// cleanup role and draft protection are preserved.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, a key with a relay storage record,
    /// insufficient quota for growth, or a database failure.
    pub fn save_offline_attachment<B: AsRef<[u8]>>(
        &self,
        blob_cid: &[u8; 32],
        chunks: &[B],
    ) -> Result<()> {
        self.write_offline_attachment(blob_cid, chunks, None, None)
    }

    /// Holds the extra space needed to save a complete offline copy.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty copy, a key used by a relay replica,
    /// insufficient free space, or a database read failure.
    pub fn reserve_offline_attachment(
        &self,
        blob_cid: [u8; 32],
        ciphertext_bytes: u64,
    ) -> Result<OfflineAttachmentReservation> {
        if ciphertext_bytes == 0 {
            return Err(VaultError::InvalidInput("empty offline attachment".into()));
        }
        let conn = self.lock_conn()?;
        let previous_size = offline_attachment_bytes(&conn, &blob_cid)?;
        let growth = ciphertext_bytes.saturating_sub(previous_size);
        Ok(OfflineAttachmentReservation {
            blob_cid,
            ciphertext_bytes,
            space: self.hold_block_bytes(&conn, growth, 0)?,
        })
    }

    /// Replaces an offline copy using its held quota and checks the current usage.
    ///
    /// # Errors
    ///
    /// Returns an error for a mismatched reservation or ciphertext, insufficient
    /// quota after concurrent changes, or a database write failure.
    pub fn save_reserved_offline_attachment<B: AsRef<[u8]>>(
        &self,
        chunks: &[B],
        reservation: OfflineAttachmentReservation,
    ) -> Result<()> {
        let blob_cid = reservation.blob_cid;
        self.write_offline_attachment(&blob_cid, chunks, Some(reservation), None)
    }

    /// Reads unfinished ciphertext by the opaque ID of a consented offline save.
    /// The caller must authenticate the chunk again before using it.
    ///
    /// # Errors
    /// Returns an error if the staging table cannot be read.
    pub fn offline_stage_chunk(&self, stage: &[u8; 32], index: u32) -> Result<Option<Vec<u8>>> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT ciphertext FROM offline_stage_chunks WHERE stage = ?1 AND chunk_index = ?2",
                params![stage.as_slice(), index],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Persists one authenticated encrypted part without exposing it to normal
    /// reads. Replacing a damaged part consumes quota only for net growth.
    ///
    /// # Errors
    /// Rejects invalid chunk sizes, insufficient unreserved quota or a failed write.
    pub fn put_offline_stage_chunk(
        &self,
        stage: &[u8; 32],
        index: u32,
        bytes: &[u8],
    ) -> Result<()> {
        self.validate_blob_chunks(&[bytes])?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: i64 = tx
            .query_row(
                "SELECT length(ciphertext) FROM offline_stage_chunks WHERE stage = ?1 AND chunk_index = ?2",
                params![stage.as_slice(), index],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let growth = (bytes.len() as u64)
            .saturating_sub(u64::try_from(existing).map_err(|_| VaultError::CounterOverflow)?);
        self.check_growth(&tx, growth, 0)?;
        tx.execute(
            "INSERT INTO offline_stage_chunks (stage, chunk_index, ciphertext) VALUES (?1, ?2, ?3)
             ON CONFLICT(stage, chunk_index) DO UPDATE SET ciphertext = excluded.ciphertext",
            params![stage.as_slice(), index, bytes],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Releases the quota of one cancelled save while preserving completed copies.
    ///
    /// # Errors
    /// Returns an error if the staged chunks cannot be deleted.
    pub fn discard_offline_stage(&self, stage: &[u8; 32]) -> Result<()> {
        self.lock_conn()?.execute(
            "DELETE FROM offline_stage_chunks WHERE stage = ?1",
            [stage.as_slice()],
        )?;
        Ok(())
    }

    /// Removes unfinished ciphertext outside the unlocked vault's active save queue.
    ///
    /// # Errors
    /// Returns an error if cleanup cannot be committed.
    pub fn prune_offline_stages(&self, keep: &[[u8; 32]]) -> Result<()> {
        let conn = self.lock_conn()?;
        if keep.is_empty() {
            conn.execute("DELETE FROM offline_stage_chunks", [])?;
        } else {
            let slots = vec!["?"; keep.len()].join(",");
            conn.execute(
                &format!("DELETE FROM offline_stage_chunks WHERE stage NOT IN ({slots})"),
                rusqlite::params_from_iter(keep.iter().map(|stage| stage.as_slice())),
            )?;
        }
        Ok(())
    }

    /// Verifies a complete copy assembled from staged and existing chunks.
    /// Commits the copy and releases the stage in the same transaction.
    ///
    /// # Errors
    /// Leaves the stage intact on invalid input, quota failure, a relay key
    /// conflict or a failed write.
    pub fn finish_offline_stage<B: AsRef<[u8]>>(
        &self,
        stage: &[u8; 32],
        cid: &[u8; 32],
        chunks: &[B],
    ) -> Result<()> {
        self.write_offline_attachment(cid, chunks, None, Some(stage))
    }

    fn write_offline_attachment<B: AsRef<[u8]>>(
        &self,
        blob_cid: &[u8; 32],
        chunks: &[B],
        reservation: Option<OfflineAttachmentReservation>,
        stage: Option<&[u8; 32]>,
    ) -> Result<()> {
        self.verify_blob_cid(blob_cid, chunks)?;
        let expected_size = chunks.iter().try_fold(0u64, |size, chunk| {
            size.checked_add(chunk.as_ref().len() as u64)
                .ok_or(VaultError::CounterOverflow)
        })?;
        if reservation.as_ref().is_some_and(|held| {
            !Arc::ptr_eq(&self.reserved_bytes, &held.space.reserved_bytes)
                || expected_size != held.ciphertext_bytes
        }) {
            return Err(VaultError::InvalidInput(
                "offline attachment reservation does not match".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        // Exchange the reservation for stored bytes under the blockstore lock.
        drop(reservation);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous_size = offline_attachment_bytes(&tx, blob_cid)?;
        let staged = if let Some(stage) = stage {
            let bytes: i64 = tx.query_row(
                "SELECT COALESCE(SUM(length(ciphertext)), 0) FROM offline_stage_chunks WHERE stage = ?1",
                [stage.as_slice()],
                |row| row.get(0),
            )?;
            u64::try_from(bytes).map_err(|_| VaultError::CounterOverflow)?
        } else {
            0
        };
        let growth = expected_size
            .saturating_sub(previous_size)
            .saturating_sub(staged);
        self.check_growth(&tx, growth, 0)?;

        if let Some(stage) = stage {
            tx.execute(
                "DELETE FROM offline_stage_chunks WHERE stage = ?1",
                [stage.as_slice()],
            )?;
        }
        let key = blob_cid.as_slice();
        tx.execute("DELETE FROM encrypted_blocks WHERE blob_cid = ?1", [key])?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO encrypted_blocks (blob_cid, chunk_index, byte_len, ciphertext)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (index, chunk) in chunks.iter().enumerate() {
                let ciphertext = chunk.as_ref();
                let index = i64::try_from(index).map_err(|_| VaultError::CounterOverflow)?;
                let size =
                    i64::try_from(ciphertext.len()).map_err(|_| VaultError::CounterOverflow)?;
                insert.execute(params![key, index, size, ciphertext])?;
            }
        }
        if previous_size == 0 {
            tx.execute(
                "INSERT OR IGNORE INTO managed_attachment_blobs (blob_cid, draft_session) VALUES (?1, NULL)",
                [key],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Removes only the current session's draft protection from an attachment.
    ///
    /// # Errors
    ///
    /// Returns an error if the blockstore update fails.
    pub fn release_attachment_draft(
        &self,
        blob_cid: &[u8; 32],
        draft_session: &[u8; 16],
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let released = conn.execute(
            "UPDATE managed_attachment_blobs SET draft_session = NULL
             WHERE blob_cid = ?1 AND draft_session = ?2",
            params![blob_cid.as_slice(), draft_session.as_slice()],
        )?;
        Ok(released != 0)
    }

    fn put_verified<B: AsRef<[u8]>>(
        &self,
        blob_cid: &[u8; 32],
        chunks: &[B],
        purpose: BlobUse<'_>,
        reservation: Option<BlockReservation>,
    ) -> Result<()> {
        self.verify_blob_cid(blob_cid, chunks)?;
        self.commit_blob_chunks(blob_cid, chunks, purpose, reservation)
            .map(|_| ())
    }

    fn verify_blob_cid<B: AsRef<[u8]>>(&self, blob_cid: &[u8; 32], chunks: &[B]) -> Result<()> {
        self.validate_blob_chunks(chunks)?;
        let mut hasher = blake3::Hasher::new();
        for chunk in chunks {
            hasher.update(chunk.as_ref());
        }
        if hasher.finalize().as_bytes() != blob_cid {
            return Err(VaultError::BlobCidMismatch);
        }
        Ok(())
    }

    /// Atomically retains an opaque replica under a relay-scoped storage key.
    ///
    /// The relay has neither the original digest nor the decryption key.
    /// Endpoints must authenticate chunks before treating the replica as usable.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid chunk sizes, conflicting bytes, quota
    /// exhaustion, or a database write failure.
    pub fn put_opaque_replica<B: AsRef<[u8]>>(
        &self,
        storage_key: &[u8; 32],
        chunks: &[B],
    ) -> Result<()> {
        self.put_opaque_replica_with_deadline(storage_key, chunks, None)
            .map(|_| ())
    }

    /// Commits the complete opaque copy and its optional expiry in the same transaction.
    /// Identical retries return the original expiry, including undated older copies.
    ///
    /// # Errors
    /// Returns an error for invalid expiry, chunk sizes, conflicting bytes, quota
    /// exhaustion, or a database write failure.
    pub fn put_opaque_replica_with_deadline<B: AsRef<[u8]>>(
        &self,
        storage_key: &[u8; 32],
        chunks: &[B],
        expires_at_ms: Option<u64>,
    ) -> Result<Option<u64>> {
        self.put_opaque_replica_inner(storage_key, chunks, expires_at_ms, None)
    }

    /// Exchanges a reservation from this store for the complete opaque replica.
    ///
    /// # Errors
    /// Returns an error if the reservation is from another store or differs in size,
    /// or if the replica would otherwise fail validation or could not be committed.
    /// Releases the reservation even on failure.
    pub fn put_reserved_opaque_replica<B: AsRef<[u8]>>(
        &self,
        storage_key: &[u8; 32],
        chunks: &[B],
        expires_at_ms: Option<u64>,
        reservation: BlockReservation,
    ) -> Result<Option<u64>> {
        self.put_opaque_replica_inner(storage_key, chunks, expires_at_ms, Some(reservation))
    }

    fn put_opaque_replica_inner<B: AsRef<[u8]>>(
        &self,
        storage_key: &[u8; 32],
        chunks: &[B],
        expires_at_ms: Option<u64>,
        reservation: Option<BlockReservation>,
    ) -> Result<Option<u64>> {
        self.validate_blob_chunks(chunks)?;
        let expiry = expires_at_ms
            .map(|time| {
                i64::try_from(time)
                    .ok()
                    .filter(|&time| time > 0)
                    .ok_or_else(|| VaultError::InvalidInput("invalid replica expiry".into()))
            })
            .transpose()?;
        self.commit_blob_chunks(
            storage_key,
            chunks,
            BlobUse::RelayReplica(expiry),
            reservation,
        )
    }

    fn validate_blob_chunks<B: AsRef<[u8]>>(&self, chunks: &[B]) -> Result<()> {
        if chunks.is_empty() {
            return Err(VaultError::InvalidInput(
                "blob must contain at least one encrypted chunk".to_string(),
            ));
        }

        for chunk in chunks {
            let slice = chunk.as_ref();
            if slice.is_empty() {
                return Err(VaultError::InvalidInput(
                    "encrypted chunk must not be empty".to_string(),
                ));
            }
            if slice.len() > self.max_chunk_bytes {
                return Err(VaultError::ChunkTooLarge);
            }
        }
        Ok(())
    }

    fn commit_blob_chunks<B: AsRef<[u8]>>(
        &self,
        key: &[u8; 32],
        chunks: &[B],
        purpose: BlobUse<'_>,
        reservation: Option<BlockReservation>,
    ) -> Result<Option<u64>> {
        if let Some(reservation) = &reservation {
            let total = chunks.iter().try_fold(0_u64, |bytes, chunk| {
                bytes.checked_add(chunk.as_ref().len() as u64)
            });
            if !Arc::ptr_eq(&self.reserved_bytes, &reservation.reserved_bytes)
                || total != Some(reservation.bytes)
            {
                return Err(VaultError::InvalidInput(
                    "block reservation does not match".into(),
                ));
            }
        }
        let mut conn = self.lock_conn()?;
        // Keep the write lock while exchanging this reservation for stored bytes.
        drop(reservation);
        let byte_limit = self.unreserved_limit();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let new_attachment = matches!(purpose, BlobUse::Attachment(_))
            && !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM encrypted_blocks WHERE blob_cid = ?1)",
                [key.as_slice()],
                |row| row.get::<_, bool>(0),
            )?;
        let mut used = query_used_bytes_conn(&tx)?;
        let mut started_new_blob = false;

        for (idx, chunk) in chunks.iter().enumerate() {
            let chunk_index = u32::try_from(idx)
                .map_err(|_| VaultError::InvalidInput("too many chunks".into()))?;
            let slice = chunk.as_ref();

            let existing: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT ciphertext FROM encrypted_blocks
                     WHERE blob_cid = ?1 AND chunk_index = ?2",
                    params![key.as_slice(), i64::from(chunk_index)],
                    |row| row.get(0),
                )
                .optional()?;

            if let Some(prev) = existing {
                if prev.as_slice() != slice {
                    return Err(VaultError::ChunkConflict);
                }
                continue;
            }

            let added_bytes =
                u64::try_from(slice.len()).map_err(|_| VaultError::CounterOverflow)?;
            let sql_byte_len =
                i64::try_from(slice.len()).map_err(|_| VaultError::CounterOverflow)?;
            used = used
                .checked_add(added_bytes)
                .ok_or(VaultError::QuotaExceeded)?;
            if used > byte_limit {
                return Err(VaultError::QuotaExceeded);
            }

            tx.execute(
                "INSERT INTO encrypted_blocks (blob_cid, chunk_index, byte_len, ciphertext)
                 VALUES (?1, ?2, ?3, ?4)",
                params![key.as_slice(), i64::from(chunk_index), sql_byte_len, slice],
            )?;
            if idx == 0 {
                started_new_blob = true;
            }
        }

        if let BlobUse::RelayReplica(expiry) = purpose
            && started_new_blob
        {
            if let Some(expiry) = expiry {
                tx.execute(
                    "INSERT INTO relay_replica_deadlines (storage_key, expires_at_ms) VALUES (?1, ?2)",
                    params![key.as_slice(), expiry],
                )?;
                tx.execute(
                    "DELETE FROM expired_relay_replicas WHERE storage_key = ?1",
                    [key.as_slice()],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO undated_relay_replicas (storage_key) VALUES (?1)
                     ON CONFLICT(storage_key) DO NOTHING",
                    [key.as_slice()],
                )?;
            }
        }
        match purpose {
            BlobUse::Attachment(draft) if new_attachment => {
                tx.execute(
                    "INSERT INTO managed_attachment_blobs (blob_cid, draft_session) VALUES (?1, ?2)",
                    params![key.as_slice(), draft.map(|session| session.as_slice())],
                )?;
            }
            BlobUse::Attachment(Some(draft)) => {
                // Re-pinning a tracked copy never classifies an existing unknown blob.
                tx.execute(
                    "UPDATE managed_attachment_blobs SET draft_session = ?1 WHERE blob_cid = ?2",
                    params![draft.as_slice(), key.as_slice()],
                )?;
            }
            BlobUse::Attachment(None) => {}
            BlobUse::RelayReplica(_) | BlobUse::Other => {
                tx.execute(
                    "DELETE FROM managed_attachment_blobs WHERE blob_cid = ?1",
                    [key.as_slice()],
                )?;
            }
        }
        let expiry = replica_deadline(&tx, key)?;
        tx.commit()?;
        Ok(expiry)
    }

    /// Reads one opaque relay chunk and its deadline together, including expired records.
    ///
    /// # Errors
    /// Returns an error on database read failure.
    pub fn opaque_replica_chunk(
        &self,
        storage_key: &[u8; 32],
        index: u32,
    ) -> Result<Option<(Vec<u8>, Option<u64>)>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT b.ciphertext, d.expires_at_ms FROM encrypted_blocks b
             LEFT JOIN relay_replica_deadlines d ON d.storage_key = b.blob_cid
             WHERE b.blob_cid = ?1 AND b.chunk_index = ?2",
                params![storage_key.as_slice(), i64::from(index)],
                |row| Ok((row.get(0)?, row.get::<_, Option<i64>>(1)?)),
            )
            .optional()?;
        row.map(|(chunk, deadline)| Ok((chunk, decode_replica_deadline(deadline)?)))
            .transpose()
    }

    /// Deletes a bounded batch of expired ciphertext, keeping brief expiry notices.
    ///
    /// # Errors
    /// Returns an error on database failure.
    pub fn prune_expired_opaque_replicas(&self, now_ms: u64) -> Result<ReclaimedRelayStorage> {
        let mut conn = self.lock_conn()?;
        let cutoff = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let keys = {
            let mut stmt = conn.prepare(
                "SELECT storage_key FROM relay_replica_deadlines WHERE expires_at_ms <= ?1
                 ORDER BY expires_at_ms, storage_key LIMIT ?2",
            )?;
            stmt.query_map(params![cutoff, RELAY_CLEANUP_BATCH], |row| {
                row.get::<_, Vec<u8>>(0)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut reclaimed = ReclaimedRelayStorage::default();
        if keys.is_empty()
            && !conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM expired_relay_replicas WHERE expires_at_ms <= ?1)",
                [expiry_notice_cutoff(now_ms)],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Ok(reclaimed);
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for key in keys {
            if let Some(bytes) = delete_expired_replica(&tx, &key, cutoff)? {
                reclaimed.replicas_removed += 1;
                reclaimed.ciphertext_bytes_freed += bytes;
            }
        }
        prune_expiry_notices(&tx, now_ms, reclaimed.replicas_removed != 0)?;
        tx.commit()?;
        Ok(reclaimed)
    }

    /// Drops this relay copy at its persisted deadline before admitting a fresh upload.
    ///
    /// # Errors
    /// Returns an error on database failure.
    pub fn prune_expired_opaque_replica(&self, key: &[u8; 32], now_ms: u64) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if delete_expired_replica(&tx, key, i64::try_from(now_ms).unwrap_or(i64::MAX))?.is_some() {
            prune_expiry_notices(&tx, now_ms, true)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Reads the number and declared byte count of in-range replica chunks, and
    /// the active deadline or recent expiry notice, without reading ciphertext.
    ///
    /// # Errors
    /// Returns an error on database read failure.
    pub fn opaque_replica_extent(
        &self,
        key: &[u8; 32],
        expected_chunks: u64,
        now_ms: u64,
    ) -> Result<(u64, u64, Option<u64>)> {
        let conn = self.lock_conn()?;
        let expected_chunks = i64::try_from(expected_chunks)
            .map_err(|_| VaultError::InvalidInput("invalid replica chunk count".into()))?;
        let (count, bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(byte_len), 0) FROM encrypted_blocks
             WHERE blob_cid = ?1 AND chunk_index < ?2",
            params![key.as_slice(), expected_chunks],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let (Ok(count), Ok(bytes)) = (u64::try_from(count), u64::try_from(bytes)) else {
            return Err(VaultError::CorruptVault(
                "invalid relay replica extent".into(),
            ));
        };
        let deadline = if let Some(deadline) = replica_deadline(&conn, key)? {
            Some(deadline)
        } else {
            let notice = conn
                .query_row(
                    "SELECT expires_at_ms FROM expired_relay_replicas
                 WHERE storage_key = ?1 AND expires_at_ms > ?2",
                    params![key.as_slice(), expiry_notice_cutoff(now_ms)],
                    |row| row.get(0),
                )
                .optional()?;
            decode_replica_deadline(notice)?
        };
        Ok((count, bytes, deadline))
    }

    /// Retrieves a single opaque encrypted chunk by `(blob_cid, chunk_index)`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_chunk(&self, blob_cid: &[u8; 32], chunk_index: u32) -> Result<Option<Vec<u8>>> {
        let conn = self.lock_conn()?;
        let chunk = conn
            .query_row(
                "SELECT ciphertext FROM encrypted_blocks
                 WHERE blob_cid = ?1 AND chunk_index = ?2",
                params![blob_cid.as_slice(), i64::from(chunk_index)],
                |row| row.get(0),
            )
            .optional()?;
        Ok(chunk)
    }

    /// Retrieves all stored chunks for `blob_cid` ordered by `chunk_index ASC`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_blob_chunks(&self, blob_cid: &[u8; 32]) -> Result<Vec<(u32, Vec<u8>)>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT chunk_index, ciphertext FROM encrypted_blocks
             WHERE blob_cid = ?1 ORDER BY chunk_index ASC",
        )?;
        let rows = stmt.query_map(params![blob_cid.as_slice()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (idx_i64, bytes) = row?;
            let idx = u32::try_from(idx_i64)
                .map_err(|_| VaultError::CorruptVault("negative chunk_index".to_string()))?;
            out.push((idx, bytes));
        }
        Ok(out)
    }

    /// Lists stored indexes below `chunk_count` in order, without reading ciphertext.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn blob_chunk_indexes(&self, blob_cid: &[u8; 32], chunk_count: u32) -> Result<Vec<u32>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT chunk_index FROM encrypted_blocks
             WHERE blob_cid = ?1 AND chunk_index < ?2 ORDER BY chunk_index ASC",
        )?;
        let rows = stmt.query_map(params![blob_cid.as_slice(), chunk_count], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Returns `true` if `(blob_cid, chunk_index)` is present in the store.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn has_chunk(&self, blob_cid: &[u8; 32], chunk_index: u32) -> Result<bool> {
        let conn = self.lock_conn()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM encrypted_blocks WHERE blob_cid = ?1 AND chunk_index = ?2",
                params![blob_cid.as_slice(), i64::from(chunk_index)],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Deletes all chunks belonging to `blob_cid`, freeing their quota bytes.
    ///
    /// Returns the number of chunks removed.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database write failure.
    pub fn delete_blob(&self, blob_cid: &[u8; 32]) -> Result<usize> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let removed = delete_block_rows(&tx, blob_cid)?;
        tx.commit()?;
        Ok(removed)
    }

    /// Removes a complete local copy after checking its ciphertext digest.
    /// Storage keys in the relay replica namespace cannot authorize this removal.
    /// Returns zero if the copy was already absent.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::BlobCidMismatch`] if the stored bytes do not match the
    /// requested digest, or [`VaultError`] on a database failure.
    pub fn delete_verified_blob(&self, blob_cid: &[u8; 32]) -> Result<usize> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if verified_blob_size(&tx, blob_cid)?.is_none() {
            return Ok(0);
        }
        let removed = delete_block_rows(&tx, blob_cid)?;
        tx.commit()?;
        Ok(removed)
    }

    /// Returns the ciphertext byte count of a local blob verified against its digest.
    /// A missing blob returns `None`.
    ///
    /// # Errors
    ///
    /// Returns a database error or an error if the stored bytes fail verification.
    pub fn verified_blob_size(&self, blob_cid: &[u8; 32]) -> Result<Option<u64>> {
        let conn = self.lock_conn()?;
        verified_blob_size(&conn, blob_cid)
    }

    /// Identifies verified local copies and damaged copies with a recorded attachment role.
    ///
    /// # Errors
    ///
    /// Returns a database error if the stored metadata cannot be read.
    pub fn local_attachment_copy(
        &self,
        blob_cid: &[u8; 32],
        expected_bytes: u64,
    ) -> Result<Option<LocalAttachmentCopy>> {
        let conn = self.lock_conn()?;
        if has_relay_record(&conn, blob_cid)? {
            return Ok(None);
        }
        match verified_blob_size(&conn, blob_cid) {
            Ok(Some(bytes)) if bytes == expected_bytes => Ok(Some(LocalAttachmentCopy {
                stored_bytes: bytes,
                damaged: false,
            })),
            Ok(None) => Ok(None),
            Ok(Some(_)) | Err(VaultError::BlobCidMismatch) => Ok(managed_attachment_bytes(
                &conn, blob_cid,
            )?
            .map(|bytes| LocalAttachmentCopy {
                stored_bytes: bytes,
                damaged: true,
            })),
            Err(err) => Err(err),
        }
    }

    /// Removes a local attachment identified by its recorded storage role or verified digest.
    ///
    /// # Errors
    ///
    /// Returns an error for a relay record, an unclassified damaged blob, or a database failure.
    pub fn delete_attachment_copy(&self, blob_cid: &[u8; 32]) -> Result<usize> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if has_relay_record(&tx, blob_cid)? {
            return Err(VaultError::ChunkConflict);
        }
        if managed_attachment_bytes(&tx, blob_cid)?.is_none()
            && verified_blob_size(&tx, blob_cid)?.is_none()
        {
            return Ok(0);
        }
        let removed = delete_block_rows(&tx, blob_cid)?;
        tx.commit()?;
        Ok(removed)
    }

    /// Previews managed attachment copies outside `retained` and the current
    /// draft session. Deletes precisely that batch if `approve` accepts it.
    /// Selection, approval, and removal share one blockstore transaction.
    ///
    /// # Errors
    ///
    /// Returns an error on corrupt data or a database failure. A failed deletion
    /// is rolled back as a batch.
    pub fn reclaim_attachment_batch(
        &self,
        retained: &BTreeSet<[u8; 32]>,
        draft_session: &[u8; 16],
        limit: usize,
        approve: impl FnOnce(&[([u8; 32], u64)]) -> bool,
    ) -> Result<Vec<([u8; 32], u64)>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut batch = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT m.blob_cid, SUM(b.byte_len)
                 FROM managed_attachment_blobs m
                 JOIN encrypted_blocks b ON m.blob_cid = b.blob_cid
                 WHERE (m.draft_session IS NULL OR m.draft_session <> ?1)
                   AND NOT EXISTS (
                       SELECT 1 FROM relay_replica_deadlines WHERE storage_key = m.blob_cid
                       UNION ALL SELECT 1 FROM undated_relay_replicas WHERE storage_key = m.blob_cid
                       UNION ALL SELECT 1 FROM expired_relay_replicas WHERE storage_key = m.blob_cid
                   )
                 GROUP BY m.blob_cid ORDER BY SUM(b.byte_len) DESC, m.blob_cid",
            )?;
            let mut rows = stmt.query([draft_session.as_slice()])?;
            while batch.len() < limit {
                let Some(row) = rows.next()? else { break };
                let cid: [u8; 32] = row.get(0)?;
                if !retained.contains(&cid) {
                    let bytes = u64::try_from(row.get::<_, i64>(1)?)
                        .map_err(|_| VaultError::CorruptVault("negative attachment size".into()))?;
                    batch.push((cid, bytes));
                }
            }
        }
        if approve(&batch) {
            for (cid, _) in &batch {
                delete_block_rows(&tx, cid)?;
            }
        }
        tx.commit()?;
        Ok(batch)
    }

    /// Returns the exact total ciphertext bytes currently stored across all chunks.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn used_bytes(&self) -> Result<u64> {
        let conn = self.lock_conn()?;
        query_used_bytes_conn(&conn)
    }

    /// Measure the existing database without opening a second connection,
    /// reading media contents or counting pending reservations as stored.
    /// In-memory stores have no disk measurement.
    ///
    /// # Errors
    /// Fails if page counters or usage cannot be read consistently.
    pub fn database_page_usage(&self) -> Result<Option<BlockStorePageUsage>> {
        if self.block_dir.is_none() {
            return Ok(None);
        }
        let conn = self.lock_conn()?;
        let (page, pages, free, payload): (u32, u32, u32, i64) = conn.query_row(
            "SELECT page_size, page_count, freelist_count, used_bytes
             FROM pragma_page_size, pragma_page_count, pragma_freelist_count, blockstore_usage",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        let invalid = || VaultError::CorruptVault("invalid blockstore page totals".into());
        let payload_bytes = u64::try_from(payload).map_err(|_| invalid())?;
        let page_bytes = u64::from(page);
        if !page.is_power_of_two()
            || !(512..=65_536).contains(&page)
            || free >= pages
            || payload_bytes > u64::from(pages - free) * page_bytes
        {
            return Err(invalid());
        }
        Ok(Some(BlockStorePageUsage {
            page_bytes,
            database_bytes: u64::from(pages) * page_bytes,
            reusable_bytes: u64::from(free) * page_bytes,
            payload_bytes,
        }))
    }

    /// Reads stored and reserved ciphertext byte counts in that order.
    ///
    /// # Errors
    /// Returns an error on a database read failure or an invalid stored count.
    pub fn usage_with_reservations(&self) -> Result<(u64, u64)> {
        let (_, used_bytes, reserved_bytes) = self.quota_usage()?;
        Ok((used_bytes, reserved_bytes))
    }

    /// Reads the byte limit, committed usage, and pending reservations in that order.
    ///
    /// # Errors
    /// Returns an error on a database read failure or an invalid stored count.
    pub fn quota_usage(&self) -> Result<(u64, u64, u64)> {
        let conn = self.lock_conn()?;
        Ok((
            self.max_total_bytes(),
            query_used_bytes_conn(&conn)?,
            self.reserved_bytes.load(Ordering::Relaxed),
        ))
    }

    /// Checks whether the local operator paused new relay uploads.
    ///
    /// # Errors
    /// Returns an error if the saved pause cannot be read.
    pub fn relay_uploads_paused(&self) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM relay_upload_pause)",
            [],
            |row| row.get(0),
        )?)
    }

    /// Persists the local operator's pause across a restart.
    ///
    /// # Errors
    /// Returns an error if the blockstore cannot save the setting.
    pub fn set_relay_uploads_paused(&self, paused: bool) -> Result<()> {
        let conn = self.lock_conn()?;
        if paused {
            conn.execute(
                "INSERT INTO relay_upload_pause VALUES (1) ON CONFLICT DO NOTHING",
                [],
            )?;
        } else {
            conn.execute("DELETE FROM relay_upload_pause WHERE singleton = 1", [])?;
        }
        Ok(())
    }

    /// Merges one checkpoint into its day and claim state. Counts saturate at
    /// SQLite's largest integer. Empty checkpoints still prune the seven-day window.
    ///
    /// # Errors
    /// Returns an error on an out-of-range day or a failed transaction.
    pub fn add_router_traffic(&self, delta: RouterTrafficDay) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let day = prune_router_traffic(&tx, delta.day)?;
        let count = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        let has_media = delta.replicas_stored != 0
            || delta.replica_bytes_stored != 0
            || delta.replica_chunks_read != 0
            || delta.replica_bytes_read != 0;
        // Clamp before the addition so SQLite never promotes an overflow to REAL.
        tx.execute(
            "INSERT INTO router_traffic
             (day, claimed, accepted, forwarded, forwarded_bytes, mailbox_written,
              mailbox_collected, expired, evicted)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
             WHERE MAX(?3, ?4, ?5, ?6, ?7, ?8, ?9) > 0 OR ?11
             ON CONFLICT(day, claimed) DO UPDATE SET
               accepted = accepted + MIN(?10 - accepted, excluded.accepted),
               forwarded = forwarded + MIN(?10 - forwarded, excluded.forwarded),
               forwarded_bytes = forwarded_bytes + MIN(?10 - forwarded_bytes, excluded.forwarded_bytes),
               mailbox_written = mailbox_written + MIN(?10 - mailbox_written, excluded.mailbox_written),
               mailbox_collected = mailbox_collected + MIN(?10 - mailbox_collected, excluded.mailbox_collected),
               expired = expired + MIN(?10 - expired, excluded.expired),
               evicted = evicted + MIN(?10 - evicted, excluded.evicted)",
            params![
                day,
                delta.claimed,
                count(delta.accepted),
                count(delta.forwarded),
                count(delta.forwarded_bytes),
                count(delta.mailbox_written),
                count(delta.mailbox_collected),
                count(delta.expired),
                count(delta.evicted),
                i64::MAX,
                has_media,
            ],
        )?;
        if has_media {
            tx.execute(
                "INSERT INTO router_media_traffic
                 (day, claimed, replicas_stored, replica_bytes_stored, replica_chunks_read, replica_bytes_read)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(day, claimed) DO UPDATE SET
                   replicas_stored = replicas_stored + MIN(?7 - replicas_stored, excluded.replicas_stored),
                   replica_bytes_stored = replica_bytes_stored + MIN(?7 - replica_bytes_stored, excluded.replica_bytes_stored),
                   replica_chunks_read = replica_chunks_read + MIN(?7 - replica_chunks_read, excluded.replica_chunks_read),
                   replica_bytes_read = replica_bytes_read + MIN(?7 - replica_bytes_read, excluded.replica_bytes_read)",
                params![
                    day,
                    delta.claimed,
                    count(delta.replicas_stored),
                    count(delta.replica_bytes_stored),
                    count(delta.replica_chunks_read),
                    count(delta.replica_bytes_read),
                    i64::MAX,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns at most two rows per day for today and the six preceding UTC
    /// days, oldest first and unclaimed before claimed.
    ///
    /// # Errors
    /// Returns an error if the day is out of range or the snapshot cannot be read.
    pub fn router_traffic_days(&self, today: u64) -> Result<Vec<RouterTrafficDay>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        prune_router_traffic(&tx, today)?;
        let mut days = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT day, claimed, accepted, forwarded, forwarded_bytes, mailbox_written,
                        mailbox_collected, expired, evicted,
                        COALESCE(replicas_stored, 0), COALESCE(replica_bytes_stored, 0),
                        COALESCE(replica_chunks_read, 0), COALESCE(replica_bytes_read, 0)
                 FROM router_traffic LEFT JOIN router_media_traffic USING (day, claimed)
                 ORDER BY day, claimed",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let count = |index: usize| {
                    u64::try_from(row.get::<_, i64>(index)?)
                        .map_err(|_| VaultError::CounterOverflow)
                };
                days.push(RouterTrafficDay {
                    day: count(0)?,
                    claimed: row.get(1)?,
                    accepted: count(2)?,
                    forwarded: count(3)?,
                    forwarded_bytes: count(4)?,
                    mailbox_written: count(5)?,
                    mailbox_collected: count(6)?,
                    expired: count(7)?,
                    evicted: count(8)?,
                    replicas_stored: count(9)?,
                    replica_bytes_stored: count(10)?,
                    replica_chunks_read: count(11)?,
                    replica_bytes_read: count(12)?,
                });
            }
        }
        tx.commit()?;
        Ok(days)
    }

    /// Returns the current controller's public key, if this router is claimed.
    ///
    /// # Errors
    /// Returns an error if the controller record cannot be read.
    pub fn router_controller(&self) -> Result<Option<[u8; 32]>> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT controller_pk FROM router_controller WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Installs one public controller key after both sides approve the claim.
    ///
    /// # Errors
    /// Rejects any second claim, including a replay, or a failed write.
    pub fn claim_router(&self, controller: [u8; 32]) -> Result<()> {
        if self.lock_conn()?.execute(
            "INSERT INTO router_controller (singleton, controller_pk) VALUES (1, ?1)
             ON CONFLICT(singleton) DO NOTHING",
            [controller.as_slice()],
        )? == 0
        {
            return Err(VaultError::InvalidInput("router is already claimed".into()));
        }
        Ok(())
    }

    /// Reads only the active controller's upload pause. Unclaimed routers return false.
    ///
    /// # Errors
    /// Returns an error if the setting cannot be read.
    pub fn router_controller_paused(&self) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM router_controller WHERE singleton = 1 AND uploads_paused = 1)",
            [],
            |row| row.get(0),
        )?)
    }

    /// Changes the linked controller's upload pause independently of local policy.
    ///
    /// # Errors
    /// Rejects a revoked or mismatched controller, or a failed write.
    pub fn set_router_controller_paused(&self, controller: [u8; 32], paused: bool) -> Result<()> {
        if self.lock_conn()?.execute(
            "UPDATE router_controller SET uploads_paused = ?1
             WHERE singleton = 1 AND controller_pk = ?2",
            params![paused, controller.as_slice()],
        )? == 0
        {
            return Err(VaultError::NotFound("router controller".into()));
        }
        Ok(())
    }

    /// Revokes the exact controller and its pause without changing the operator's pause.
    ///
    /// # Errors
    /// Rejects a revoked or mismatched controller, or a failed deletion.
    pub fn unclaim_router(&self, controller: [u8; 32]) -> Result<()> {
        if self.lock_conn()?.execute(
            "DELETE FROM router_controller WHERE singleton = 1 AND controller_pk = ?1",
            [controller.as_slice()],
        )? == 0
        {
            return Err(VaultError::NotFound("router controller".into()));
        }
        Ok(())
    }

    /// Reads the router drain setting independently of the media upload pause.
    ///
    /// # Errors
    /// Returns an error if the saved setting cannot be read.
    pub fn router_draining(&self) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(ROUTER_DRAINING, [], |row| row.get(0))?)
    }

    /// Persists the operator's drain decision without changing existing copies.
    ///
    /// # Errors
    /// Returns an error if the blockstore cannot save the setting.
    pub fn set_router_draining(&self, draining: bool) -> Result<()> {
        let conn = self.lock_conn()?;
        if draining {
            conn.execute(
                "INSERT INTO router_drain VALUES (1) ON CONFLICT DO NOTHING",
                [],
            )?;
        } else {
            conn.execute("DELETE FROM router_drain WHERE singleton = 1", [])?;
        }
        Ok(())
    }

    /// Withdraws up to 32 tracked relay copies from this router, including
    /// undated and expired copies. The caller checks role, consent and staging.
    ///
    /// # Errors
    /// Rolls back the batch if the router is not draining or a database operation fails.
    pub fn withdraw_router_replicas(&self) -> Result<ReclaimedRelayStorage> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !tx.query_row(ROUTER_DRAINING, [], |row| row.get::<_, bool>(0))? {
            return Err(VaultError::InvalidInput(
                "Start draining the router before withdrawing hosted copies.".into(),
            ));
        }
        let batch = {
            let mut stmt = tx.prepare(
                "SELECT storage_key,
                        (SELECT COALESCE(SUM(byte_len), 0) FROM encrypted_blocks
                         WHERE blob_cid = hosted.storage_key)
                 FROM (SELECT storage_key FROM relay_replica_deadlines
                       UNION ALL SELECT storage_key FROM undated_relay_replicas) hosted
                 WHERE NOT EXISTS (SELECT 1 FROM managed_attachment_blobs
                                   WHERE blob_cid = hosted.storage_key)
                 LIMIT ?1",
            )?;
            stmt.query_map([RELAY_CLEANUP_BATCH], |row| {
                Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut reclaimed = ReclaimedRelayStorage::default();
        for (key, bytes) in batch {
            if delete_block_rows(&tx, &key)? != 0 {
                reclaimed.replicas_removed += 1;
                reclaimed.ciphertext_bytes_freed = reclaimed
                    .ciphertext_bytes_freed
                    .checked_add(u64::try_from(bytes).map_err(|_| VaultError::CounterOverflow)?)
                    .ok_or(VaultError::CounterOverflow)?;
            }
        }
        tx.commit()?;
        Ok(reclaimed)
    }

    /// Reads relay retention totals without retrieving or changing encrypted chunks.
    ///
    /// # Errors
    /// Returns an error on database read failure or an invalid stored count.
    pub fn relay_storage_usage(&self, now_ms: u64) -> Result<RelayStorageUsage> {
        let conn = self.lock_conn()?;
        let cutoff = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let (used_bytes, expired_copies, expired_bytes, next_expiry, active_copies, active_bytes):
            (i64, i64, i64, Option<i64>, i64, i64) = conn.query_row(
            "WITH active_keys AS (
                SELECT storage_key FROM relay_replica_deadlines WHERE expires_at_ms > ?1
                UNION SELECT storage_key FROM undated_relay_replicas
             ), expired AS (
                SELECT COUNT(DISTINCT d.storage_key) AS copies, COALESCE(SUM(b.byte_len), 0) AS bytes
                FROM relay_replica_deadlines d JOIN encrypted_blocks b ON b.blob_cid = d.storage_key
                WHERE d.expires_at_ms <= ?1
             )
             SELECT (SELECT used_bytes FROM blockstore_usage),
                    (SELECT copies FROM expired), (SELECT bytes FROM expired),
                    (SELECT MIN(expires_at_ms) FROM relay_replica_deadlines WHERE expires_at_ms > ?1),
                    COUNT(DISTINCT k.storage_key), COALESCE(SUM(b.byte_len), 0)
             FROM active_keys k JOIN encrypted_blocks b ON b.blob_cid = k.storage_key",
            [cutoff],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
        )?;
        Ok(RelayStorageUsage {
            quota_bytes: self.max_total_bytes(),
            used_bytes: u64::try_from(used_bytes)
                .map_err(|_| VaultError::CorruptVault("negative total block bytes".into()))?,
            reserved_bytes: self.reserved_bytes.load(Ordering::Relaxed),
            active_copies: u64::try_from(active_copies)
                .map_err(|_| VaultError::CorruptVault("negative live replica count".into()))?,
            active_bytes: u64::try_from(active_bytes)
                .map_err(|_| VaultError::CorruptVault("negative live replica bytes".into()))?,
            expired_copies: u64::try_from(expired_copies)
                .map_err(|_| VaultError::CorruptVault("negative expired replica count".into()))?,
            expired_bytes: u64::try_from(expired_bytes)
                .map_err(|_| VaultError::CorruptVault("negative expired replica bytes".into()))?,
            next_expiry_ms: decode_replica_deadline(next_expiry)?,
        })
    }

    /// Returns the total number of stored chunks across all blobs.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn chunk_count(&self) -> Result<usize> {
        let conn = self.lock_conn()?;
        let count_i64: i64 =
            conn.query_row("SELECT COUNT(*) FROM encrypted_blocks", [], |row| {
                row.get(0)
            })?;
        usize::try_from(count_i64)
            .map_err(|_| VaultError::CorruptVault("negative block count".to_string()))
    }

    /// True once this Linux router has lost its original media directory or database.
    #[must_use]
    pub fn router_store_detached(&self) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(volume) = &self.router_volume {
            return self
                .block_dir
                .as_deref()
                .is_none_or(|path| volume.detached(path));
        }
        false
    }

    /// Free bytes for the running Linux router, measured on its original volume.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn router_available_disk_bytes(&self) -> Option<u64> {
        if self.router_store_detached() {
            return None;
        }
        let stat = rustix::fs::fstatvfs(&self.router_volume.as_ref()?.dir).ok()?;
        let size = if stat.f_frsize == 0 {
            stat.f_bsize
        } else {
            stat.f_frsize
        };
        (size != 0).then(|| stat.f_bavail.saturating_mul(size))
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>> {
        let conn = self.conn.lock().map_err(|_| VaultError::LockPoisoned)?;
        if self.router_store_detached() {
            return Err(VaultError::InvalidInput(
                "router media store unavailable or changed".into(),
            ));
        }
        Ok(conn)
    }
}

fn prune_router_traffic(conn: &Connection, today: u64) -> Result<i64> {
    let day = i64::try_from(today).map_err(|_| VaultError::CounterOverflow)?;
    // Drop future buckets on clock rollback instead of relabeling their activity.
    conn.execute(
        "DELETE FROM router_traffic WHERE day NOT BETWEEN ?1 - 6 AND ?1",
        [day],
    )?;
    Ok(day)
}

fn verified_blob_size(conn: &Connection, blob_cid: &[u8; 32]) -> Result<Option<u64>> {
    let mut stmt = conn.prepare(
        "SELECT ciphertext FROM encrypted_blocks WHERE blob_cid = ?1 ORDER BY chunk_index",
    )?;
    let mut rows = stmt.query(params![blob_cid.as_slice()])?;
    let mut digest = blake3::Hasher::new();
    let mut bytes = 0_u64;
    while let Some(row) = rows.next()? {
        let ValueRef::Blob(chunk) = row.get_ref(0)? else {
            return Err(VaultError::BlobCidMismatch);
        };
        digest.update(chunk);
        bytes = bytes
            .checked_add(chunk.len() as u64)
            .ok_or(VaultError::CounterOverflow)?;
    }
    if bytes == 0 {
        return Ok(None);
    }
    if digest.finalize().as_bytes() != blob_cid {
        return Err(VaultError::BlobCidMismatch);
    }
    Ok(Some(bytes))
}

fn managed_attachment_bytes(conn: &Connection, cid: &[u8; 32]) -> Result<Option<u64>> {
    let bytes: Option<i64> = conn.query_row(
        "SELECT SUM(b.byte_len) FROM managed_attachment_blobs m
         JOIN encrypted_blocks b ON b.blob_cid = m.blob_cid WHERE m.blob_cid = ?1",
        [cid.as_slice()],
        |row| row.get(0),
    )?;
    bytes
        .map(u64::try_from)
        .transpose()
        .map_err(|_| VaultError::CorruptVault("negative attachment size".into()))
}

fn has_relay_record(conn: &Connection, key: &[u8; 32]) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM relay_replica_deadlines WHERE storage_key = ?1
          UNION ALL SELECT 1 FROM undated_relay_replicas WHERE storage_key = ?1
          UNION ALL SELECT 1 FROM expired_relay_replicas WHERE storage_key = ?1)",
        [key.as_slice()],
        |row| row.get(0),
    )?)
}

fn offline_attachment_bytes(conn: &Connection, blob_cid: &[u8; 32]) -> Result<u64> {
    if has_relay_record(conn, blob_cid)? {
        return Err(VaultError::ChunkConflict);
    }
    let size: i64 = conn.query_row(
        "SELECT COALESCE(SUM(byte_len), 0) FROM encrypted_blocks WHERE blob_cid = ?1",
        [blob_cid.as_slice()],
        |row| row.get(0),
    )?;
    u64::try_from(size).map_err(|_| VaultError::CounterOverflow)
}

fn replica_deadline(conn: &Connection, key: &[u8]) -> Result<Option<u64>> {
    let deadline = conn
        .query_row(
            "SELECT expires_at_ms FROM relay_replica_deadlines WHERE storage_key = ?1",
            [key],
            |row| row.get(0),
        )
        .optional()?;
    decode_replica_deadline(deadline)
}

fn decode_replica_deadline(deadline: Option<i64>) -> Result<Option<u64>> {
    deadline
        .map(u64::try_from)
        .transpose()
        .map_err(|_| VaultError::CorruptVault("invalid relay replica deadline".into()))
}

fn delete_expired_replica(conn: &Connection, key: &[u8], cutoff: i64) -> Result<Option<u64>> {
    conn.execute(
        "INSERT INTO expired_relay_replicas (storage_key, expires_at_ms)
         SELECT storage_key, expires_at_ms FROM relay_replica_deadlines
         WHERE storage_key = ?1 AND expires_at_ms <= ?2
         ON CONFLICT(storage_key) DO UPDATE SET expires_at_ms = excluded.expires_at_ms",
        params![key, cutoff],
    )?;
    let expired = conn.execute(
        "DELETE FROM relay_replica_deadlines WHERE storage_key = ?1 AND expires_at_ms <= ?2",
        params![key, cutoff],
    )? != 0;
    if !expired {
        return Ok(None);
    }
    let bytes: i64 = conn.query_row(
        "SELECT COALESCE(SUM(byte_len), 0) FROM encrypted_blocks WHERE blob_cid = ?1",
        [key],
        |row| row.get(0),
    )?;
    let freed = u64::try_from(bytes)
        .map_err(|_| VaultError::CorruptVault("negative expired replica bytes".into()))?;
    conn.execute("DELETE FROM encrypted_blocks WHERE blob_cid = ?1", [key])?;
    Ok(Some(freed))
}

fn expiry_notice_cutoff(now_ms: u64) -> i64 {
    i64::try_from(now_ms.saturating_sub(RELAY_EXPIRY_NOTICE_MS)).unwrap_or(i64::MAX)
}

fn prune_expiry_notices(conn: &Connection, now_ms: u64, trim_count: bool) -> Result<()> {
    conn.execute(
        "DELETE FROM expired_relay_replicas WHERE expires_at_ms <= ?1",
        [expiry_notice_cutoff(now_ms)],
    )?;
    if trim_count {
        conn.execute(
            "DELETE FROM expired_relay_replicas WHERE storage_key IN (
                SELECT storage_key FROM expired_relay_replicas
                ORDER BY expires_at_ms DESC, storage_key DESC LIMIT -1 OFFSET ?1
            )",
            [MAX_RELAY_EXPIRY_NOTICES],
        )?;
    }
    Ok(())
}

fn delete_block_rows(conn: &Connection, key: &[u8]) -> Result<usize> {
    let count = conn.execute("DELETE FROM encrypted_blocks WHERE blob_cid = ?1", [key])?;
    conn.execute(
        "DELETE FROM relay_replica_deadlines WHERE storage_key = ?1",
        [key],
    )?;
    conn.execute(
        "DELETE FROM undated_relay_replicas WHERE storage_key = ?1",
        [key],
    )?;
    conn.execute(
        "DELETE FROM expired_relay_replicas WHERE storage_key = ?1",
        [key],
    )?;
    conn.execute(
        "DELETE FROM managed_attachment_blobs WHERE blob_cid = ?1",
        [key],
    )?;
    Ok(count)
}

/// Open a single connection without initializing or changing an existing store.
/// Publish a fresh schema atomically. A failed first boot can retry without
/// leaving an empty file indistinguishable from a damaged database.
fn checked_blockstore(
    block_dir: &Path,
    allow_create: bool,
) -> Result<(Connection, PathBuf, fs::Metadata)> {
    if allow_create {
        let mut dirs = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dirs.mode(0o700);
        }
        dirs.recursive(true).create(block_dir)?;
    }
    if !fs::symlink_metadata(block_dir).is_ok_and(|metadata| metadata.is_dir()) {
        return Err(VaultError::InvalidInput(
            "no regular blockstore directory found in the selected vault".into(),
        ));
    }
    // Resolve any alias for the profile directory before opening the non-linked database.
    let database = fs::canonicalize(block_dir)?.join(BLOCKS_DB_FILENAME);
    let metadata = match fs::symlink_metadata(&database) {
        Ok(metadata) if metadata.is_file() => metadata,
        Err(err) if allow_create && err.kind() == std::io::ErrorKind::NotFound => {
            let staged = tempfile::Builder::new()
                .prefix(".wbg-blocks-")
                .tempfile_in(block_dir)?;
            let fresh = Connection::open(staged.path())?;
            init_blockstore_conn(&fresh)?;
            fresh.close().map_err(|(_, err)| err)?;
            staged
                .persist_noclobber(&database)
                .map_err(|err| err.error)?
                .metadata()?
        }
        _ => {
            return Err(VaultError::InvalidInput(
                "no regular blockstore file found in the selected vault".into(),
            ));
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(VaultError::InvalidInput(
                "the blockstore file must have only one link".into(),
            ));
        }
    }
    let conn = Connection::open_with_flags(
        &database,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.pragma_update(None, "trusted_schema", false)?;
    // Check the format without running schema initialization on an existing database.
    if !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'encrypted_blocks')",
            [],
            |row| row.get::<_, bool>(0),
    )? {
        return Err(VaultError::InvalidInput("the file is not a Wobbegong blockstore".into()));
    }
    conn.prepare(
        "SELECT blob_cid, chunk_index, byte_len, ciphertext FROM encrypted_blocks LIMIT 0",
    )
    .map_err(|_| VaultError::InvalidInput("the file is not a Wobbegong blockstore".into()))?;
    Ok((conn, database, metadata))
}

/// Only the complete absence of the binding table on a first enrollment is
/// eligible for migration. An empty table, a view or a bad row must fail closed.
fn router_store_id(
    conn: &Connection,
    router_key: &[u8; 32],
    expected: Option<&[u8; 32]>,
) -> Result<Option<[u8; 32]>> {
    let binding = conn
        .query_row(
            "SELECT type FROM sqlite_schema WHERE name = 'router_blockstore' COLLATE NOCASE",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if binding.is_none() && expected.is_none() {
        return Ok(None);
    }
    let mismatch = || VaultError::InvalidInput("router blockstore binding mismatch".into());
    if binding.as_deref() != Some("table") {
        return Err(mismatch());
    }
    let (key, id): ([u8; 32], [u8; 32]) = conn.query_row(
        "SELECT router_key, store_id FROM router_blockstore
         WHERE singleton = 1 AND (SELECT COUNT(*) FROM router_blockstore) = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if &key != router_key || expected.is_some_and(|prior| prior != &id) {
        return Err(mismatch());
    }
    Ok(Some(id))
}

fn configure_blockstore_conn(conn: &Connection) -> Result<()> {
    conn.busy_timeout(Duration::from_millis(5_000))?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    Ok(())
}

fn init_blockstore_conn(conn: &Connection) -> Result<()> {
    configure_blockstore_conn(conn)?;
    conn.execute_batch(BLOCKSTORE_SCHEMA_SQL)?;
    Ok(())
}

fn query_used_bytes_conn(conn: &Connection) -> Result<u64> {
    let sum_i64: i64 = conn.query_row("SELECT used_bytes FROM blockstore_usage", [], |row| {
        row.get(0)
    })?;
    u64::try_from(sum_i64)
        .map_err(|_| VaultError::CorruptVault("negative total byte_len in BlockStore".to_string()))
}

#[cfg(unix)]
fn set_dir_permissions_0700(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_dir_permissions_0700(_dir: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_file_permissions_0600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_file_permissions_0600(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn offline_block_reader_checks_bounded_copies_without_changing_files() {
    use OfflineCopyStatus::{Absent, Complete, Incomplete};
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("blocks");
    let db = dir.join(BLOCKS_DB_FILENAME);
    assert!(OfflineBlockReader::open(&dir).is_err());
    assert!(!dir.exists());
    let store = BlockStore::open_default(&dir).unwrap();
    store.put_chunk(&[1; 32], 0, b"one").unwrap();
    store.put_chunk(&[1; 32], 1, b"two").unwrap();
    store.put_chunk(&[2; 32], 1, b"gap").unwrap();
    store.put_opaque_replica(&[3; 32], &[b"relay"]).unwrap();
    store
        .put_offline_stage_chunk(&[4; 32], 0, b"stage")
        .unwrap();
    store.put_chunk(&[5; 32], 0, b"wrong size").unwrap();
    store
        .lock_conn()
        .unwrap()
        .execute(
            "UPDATE encrypted_blocks SET byte_len = 1 WHERE blob_cid = ?1",
            [[5u8; 32].as_slice()],
        )
        .unwrap();
    drop(store);
    fs::set_permissions(&db, fs::Permissions::from_mode(0o400)).unwrap();
    let before = fs::read(&db).unwrap();
    let reader = OfflineBlockReader::open(&dir).unwrap();
    let mut seen = Vec::new();
    let status = reader
        .visit_copy(&[1; 32], 2, |index, chunk| {
            seen.push((index, chunk.to_vec()));
            Ok(())
        })
        .unwrap();
    assert_eq!(status, Complete);
    assert_eq!(seen, [(0, b"one".to_vec()), (1, b"two".to_vec())]);
    for count in [1, 3] {
        assert_eq!(
            reader.visit_copy(&[1; 32], count, |_, _| Ok(())).unwrap(),
            Incomplete
        );
    }
    for (key, expected) in [
        (0, Absent),
        (2, Incomplete),
        (3, Absent),
        (4, Absent),
        (5, Incomplete),
    ] {
        assert_eq!(
            reader
                .visit_copy(&[key; 32], 1, |_, _| panic!("unexpected chunk"))
                .unwrap(),
            expected
        );
    }
    drop(reader);
    assert!(fs::read(&db).unwrap() == before);
    assert_eq!(
        fs::metadata(&db).unwrap().permissions().mode() & 0o777,
        0o400
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

    let alias = root.path().join("alias");
    symlink(&dir, &alias).unwrap();
    assert!(OfflineBlockReader::open(&alias).is_err());
    let link = root.path().join("linked.db");
    fs::hard_link(&db, &link).unwrap();
    assert!(OfflineBlockReader::open(&dir).is_err());
    fs::remove_file(link).unwrap();
    for suffix in ["-journal", "-wal", "-shm"] {
        let sidecar = dir.join(format!("{BLOCKS_DB_FILENAME}{suffix}"));
        fs::write(&sidecar, b"keep").unwrap();
        assert!(OfflineBlockReader::open(&dir).is_err());
        assert_eq!(fs::read(&sidecar).unwrap(), b"keep");
        fs::remove_file(sidecar).unwrap();
    }
    assert!(fs::read(&db).unwrap() == before);
}

#[test]
fn offline_stage_survives_restart_and_commits_only_verified_copies() {
    let dir = tempfile::tempdir().unwrap();
    let stage = [1; 32];
    let other = [2; 32];
    let cid = *blake3::hash(b"abcdef").as_bytes();
    let store = BlockStore::open(dir.path(), 6, 4).unwrap();
    store.put_offline_stage_chunk(&stage, 1, b"cdef").unwrap();
    store.put_offline_stage_chunk(&other, 0, b"xy").unwrap();
    drop(store);

    let store = BlockStore::open(dir.path(), 6, 4).unwrap();
    assert_eq!(store.used_bytes().unwrap(), 6);
    assert_eq!(store.chunk_count().unwrap(), 0);
    assert!(store.get_chunk(&stage, 1).unwrap().is_none());
    assert_eq!(store.relay_storage_usage(0).unwrap().active_copies, 0);
    assert!(matches!(
        store.put_chunk(&cid, 0, b"ab"),
        Err(VaultError::QuotaExceeded)
    ));
    store.prune_offline_stages(&[stage]).unwrap();
    assert!(store.offline_stage_chunk(&other, 0).unwrap().is_none());
    store.put_offline_stage_chunk(&other, 0, b"xy").unwrap();
    store.discard_offline_stage(&other).unwrap();
    store.put_chunk(&cid, 0, b"ab").unwrap();
    let chunks = [b"ab".as_slice(), b"cdef".as_slice()];
    assert!(matches!(
        store.finish_offline_stage(&stage, &cid, &[chunks[0], b"xxxx"]),
        Err(VaultError::BlobCidMismatch)
    ));
    assert!(store.get_chunk(&cid, 1).unwrap().is_none());
    assert_eq!(
        store.offline_stage_chunk(&stage, 1).unwrap().as_deref(),
        Some(chunks[1])
    );
    store.finish_offline_stage(&stage, &cid, &chunks).unwrap();
    assert!(store.offline_stage_chunk(&stage, 1).unwrap().is_none());
    assert_eq!(store.verified_blob_size(&cid).unwrap(), Some(6));
    assert_eq!(store.used_bytes().unwrap(), 6);
}

#[test]
fn router_traffic_merges_bounds_and_prunes_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = BlockStore::open_default(dir.path()).unwrap();
    // Simulate a pre-upgrade blockstore with an envelope-only checkpoint.
    let legacy = RouterTrafficDay {
        accepted: 1,
        ..Default::default()
    };
    store.add_router_traffic(legacy).unwrap();
    store
        .lock_conn()
        .unwrap()
        .execute_batch("DROP TRIGGER prune_router_media_traffic; DROP TABLE router_media_traffic;")
        .unwrap();
    drop(store);
    let key = [17; 32];
    let open = |router_key: &[u8; 32], expected: Option<&[u8; 32]>| {
        BlockStore::open_router(dir.path(), 1024, 512, router_key, expected, false)
    };
    // An enrolled profile must never adopt an unbound legacy store.
    assert!(open(&key, Some(&[1; 32])).is_err());
    let (store, id) = open(&key, None).unwrap();
    assert_eq!(store.router_traffic_days(0).unwrap(), [legacy]);
    let delta = RouterTrafficDay {
        day: 7,
        claimed: true,
        accepted: 5,
        forwarded: 3,
        forwarded_bytes: 40,
        mailbox_written: 2,
        mailbox_collected: 1,
        expired: 1,
        evicted: 1,
        replicas_stored: 2,
        replica_bytes_stored: 90,
        replica_chunks_read: 3,
        replica_bytes_read: 64,
    };
    for day in 0..=7 {
        for claimed in [false, true] {
            store
                .add_router_traffic(RouterTrafficDay {
                    day,
                    claimed,
                    ..delta
                })
                .unwrap();
        }
    }
    store
        .add_router_traffic(RouterTrafficDay {
            forwarded_bytes: u64::MAX,
            replica_bytes_read: u64::MAX,
            ..delta
        })
        .unwrap();
    drop(store);

    assert!(open(&[18; 32], None).is_err());
    let mut other = id;
    other[0] ^= 1;
    assert!(open(&key, Some(&other)).is_err());
    assert!(BlockStore::compact_router_existing(dir.path(), &key, &other).is_err());
    BlockStore::compact_router_existing(dir.path(), &key, &id).unwrap();
    let (reopened, retained) = open(&key, Some(&id)).unwrap();
    assert_eq!(id, retained);
    let days = reopened.router_traffic_days(7).unwrap();
    assert_eq!(days.len(), 14);
    assert_eq!(days[0].day, 1);
    assert_eq!(
        days[12],
        RouterTrafficDay {
            claimed: false,
            ..delta
        }
    );
    assert_eq!(
        days[13],
        RouterTrafficDay {
            accepted: 10,
            forwarded: 6,
            forwarded_bytes: i64::MAX as u64,
            mailbox_written: 4,
            mailbox_collected: 2,
            expired: 2,
            evicted: 2,
            replicas_stored: 4,
            replica_bytes_stored: 180,
            replica_chunks_read: 6,
            replica_bytes_read: i64::MAX as u64,
            ..delta
        }
    );
    // Rollback removes future totals permanently, without reassigning them.
    assert_eq!(reopened.router_traffic_days(6).unwrap().len(), 12);
    assert_eq!(reopened.router_traffic_days(7).unwrap().len(), 12);
    let media_only = RouterTrafficDay {
        day: 7,
        replica_chunks_read: 1,
        replica_bytes_read: 16,
        ..Default::default()
    };
    reopened.add_router_traffic(media_only).unwrap();
    assert_eq!(
        reopened.router_traffic_days(7).unwrap().last(),
        Some(&media_only)
    );
    reopened
        .add_router_traffic(RouterTrafficDay {
            day: 14,
            ..Default::default()
        })
        .unwrap();
    assert!(reopened.router_traffic_days(14).unwrap().is_empty());
    let rows: i64 = reopened
        .lock_conn()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM router_media_traffic", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(rows, 0);
}

#[test]
fn router_withdrawal_requires_persisted_drain_and_preserves_local_copies() {
    let dir = tempfile::tempdir().unwrap();
    let store = BlockStore::open_default(dir.path()).unwrap();
    let saved = *blake3::hash(b"saved").as_bytes();
    let local = *blake3::hash(b"local").as_bytes();
    store.save_offline_attachment(&saved, &[b"saved"]).unwrap();
    store.put_verified_blob(&local, &[b"local"]).unwrap();
    store.put_chunk(&[99; 32], 0, b"other").unwrap();
    for id in 0..33 {
        let deadline = match id {
            0 => Some(100),
            1 => Some(200),
            _ => None,
        };
        store
            .put_opaque_replica_with_deadline(&[id; 32], &[b"ab", b"cd"], deadline)
            .unwrap();
    }
    store.set_relay_uploads_paused(true).unwrap();
    assert!(!store.router_draining().unwrap());
    assert!(matches!(
        store.withdraw_router_replicas(),
        Err(VaultError::InvalidInput(_))
    ));
    store.set_router_draining(true).unwrap();
    drop(store);

    let store = BlockStore::open_default(dir.path()).unwrap();
    assert!(store.router_draining().unwrap());
    // Fail after one two-chunk replica has been deleted from the 69 stored chunks.
    store
        .lock_conn()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_withdrawal BEFORE DELETE ON encrypted_blocks
             WHEN (SELECT COUNT(*) FROM encrypted_blocks) = 67
             BEGIN SELECT RAISE(ABORT, 'withdrawal interrupted'); END;",
        )
        .unwrap();
    assert!(matches!(
        store.withdraw_router_replicas(),
        Err(VaultError::Sqlite(_))
    ));
    drop(store);

    let store = BlockStore::open_default(dir.path()).unwrap();
    let before = store.relay_storage_usage(100).unwrap();
    assert_eq!(before.active_copies, 32);
    assert_eq!((before.expired_copies, before.expired_bytes), (1, 4));
    for expected in [32, 1, 0] {
        let removed = store.withdraw_router_replicas().unwrap();
        assert_eq!(removed.replicas_removed, expected);
        assert_eq!(removed.ciphertext_bytes_freed, expected as u64 * 4);
    }
    let after = store.relay_storage_usage(100).unwrap();
    assert_eq!(
        (after.active_copies, after.expired_copies, after.used_bytes),
        (0, 0, 15)
    );
    assert_eq!(store.verified_blob_size(&saved).unwrap(), Some(5));
    assert_eq!(store.verified_blob_size(&local).unwrap(), Some(5));
    assert_eq!(store.get_chunk(&[99; 32], 0).unwrap().unwrap(), b"other");
    assert!(store.router_draining().unwrap());
    store.set_router_draining(false).unwrap();
    drop(store);
    let reopened = BlockStore::open_default(dir.path()).unwrap();
    assert!(!reopened.router_draining().unwrap());
    assert!(reopened.relay_uploads_paused().unwrap());
}

#[test]
fn sqlite_full_rolls_back_reserved_copy_and_reopens_with_saved_media() {
    let dir = tempfile::tempdir().unwrap();
    let store = BlockStore::open_default(dir.path()).unwrap();
    let saved = *blake3::hash(b"saved").as_bytes();
    store.save_offline_attachment(&saved, &[b"saved"]).unwrap();

    // Bound this connection to its current pages. The small first chunk fits,
    // but the second forces SQLite to request another page.
    {
        let conn = store.lock_conn().unwrap();
        let pages: u32 = conn
            .pragma_query_value(None, "page_count", |row| row.get(0))
            .unwrap();
        conn.pragma_update(None, "max_page_count", pages).unwrap();
    }
    let key = [9; 32];
    let payload = vec![7; 64 * 1024];
    let chunks = [b"first".as_slice(), &payload];
    let bytes = chunks.iter().map(|chunk| chunk.len() as u64).sum();
    let held = store.reserve_replica_bytes(bytes, 0).unwrap();
    let error = store
        .put_reserved_opaque_replica(&key, &chunks, Some(500), held)
        .unwrap_err();
    assert!(error.is_disk_full());
    assert!(!VaultError::QuotaExceeded.is_disk_full());
    assert!(!VaultError::Io(std::io::Error::other("SQLITE_FULL")).is_disk_full());
    assert_eq!(store.usage_with_reservations().unwrap(), (5, 0));
    drop(store);

    let reopened = BlockStore::open_default(dir.path()).unwrap();
    assert_eq!(reopened.usage_with_reservations().unwrap(), (5, 0));
    assert_eq!(reopened.get_chunk(&saved, 0).unwrap().unwrap(), b"saved");
    assert!(reopened.get_blob_chunks(&key).unwrap().is_empty());
    assert_eq!(reopened.relay_storage_usage(100).unwrap().active_copies, 0);
    let retry = reopened.reserve_replica_bytes(bytes, 0).unwrap();
    reopened
        .put_reserved_opaque_replica(&key, &chunks, Some(500), retry)
        .unwrap();
    assert_eq!(reopened.usage_with_reservations().unwrap(), (5 + bytes, 0));
}
