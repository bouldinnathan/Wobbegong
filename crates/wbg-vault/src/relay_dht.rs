//! Vaultless zero-knowledge DHT record and subkey persistence (`<relay-dht-dir>/dht.sqlite`).
//!
//! Blind relays (`wbgd --relay`) run without an endpoint identity or `VaultDb` passphrase.
//! Because `wbg_dht::SignedSubkey` values are already client-side `XChaCha20-Poly1305`
//! ciphertexts authenticated by `Ed25519` signatures and bound to opaque `BLAKE3`
//! `OpaqueRecordId` digests, `RelayDhtStore` persists accepted descriptors and signed
//! subkeys across relay restarts with zero plaintext ever touching disk.

use crate::error::{Result, VaultError};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use wbg_dht::{DhtEngine, DhtSchema, OpaqueRecordId, SignedSubkey};

/// Default filename for the vaultless relay DHT `SQLite` database inside `relay-dht/`.
pub const RELAY_DHT_DB_FILENAME: &str = "dht.sqlite";

// Charge descriptors to owners and signed slots to actual writers, including
// delegated and first-claimant slots. Row limits bound metadata independently
// of the encoded payload budget.
#[derive(Clone, Copy)]
struct DirectoryLimits {
    rows: i64,
    bytes: i64,
    writer_rows: i64,
    writer_bytes: i64,
}

const LIMITS: DirectoryLimits = DirectoryLimits {
    rows: 16_384,
    bytes: 64 * 1024 * 1024,
    writer_rows: 1_024,
    writer_bytes: 4 * 1024 * 1024,
};
const REGISTRATION_SECS: i64 = 60 * 60;
const LEASE_SECS: i64 = 30 * 24 * 60 * 60;

const RELAY_DHT_SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS relay_dht_records (
    record_id BLOB PRIMARY KEY CHECK (length(record_id) = 32),
    owner_pk BLOB NOT NULL CHECK (length(owner_pk) = 32),
    schema_cbor BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS relay_dht_subkeys (
    record_id BLOB NOT NULL CHECK (length(record_id) = 32),
    subkey INTEGER NOT NULL CHECK (subkey >= 0 AND subkey <= 65535),
    seq INTEGER NOT NULL CHECK (seq >= 0),
    signed_subkey_cbor BLOB NOT NULL,
    writer_pk BLOB NOT NULL CHECK (length(writer_pk) = 32),
    PRIMARY KEY (record_id, subkey),
    FOREIGN KEY (record_id) REFERENCES relay_dht_records(record_id) ON DELETE CASCADE
);
";

/// Vaultless persistent zero-knowledge DHT store for blind relay nodes (`<dir>/dht.sqlite`).
pub struct RelayDhtStore {
    conn: Mutex<Connection>,
    store_dir: Option<PathBuf>,
    limits: DirectoryLimits,
}

impl fmt::Debug for RelayDhtStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayDhtStore")
            .field("in_memory", &self.store_dir.is_none())
            .finish_non_exhaustive()
    }
}

impl RelayDhtStore {
    /// Opens (or creates) a vaultless persistent DHT store at `<dir>/dht.sqlite`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] if directory creation, permissions, or `SQLite` setup fails.
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        set_dir_permissions_0700(dir)?;
        let db_path = dir.join(RELAY_DHT_DB_FILENAME);
        let mut conn = Connection::open(&db_path)?;
        set_file_permissions_0600(&db_path)?;
        init_relay_dht_conn(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            store_dir: Some(dir.to_path_buf()),
            limits: LIMITS,
        })
    }

    /// Opens an ephemeral in-memory `RelayDhtStore` for unit testing.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on `SQLite` initialization failure.
    pub fn open_in_memory() -> Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        init_relay_dht_conn(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            store_dir: None,
            limits: LIMITS,
        })
    }

    /// Remove expired records and their subkeys and retire the corresponding
    /// in-process entries atomically with respect to engine mutations.
    ///
    /// # Errors
    ///
    /// Returns a storage error without discarding the cache on a failed commit.
    pub fn expire_records(&self, engine: &DhtEngine) -> Result<usize> {
        engine.remove_persisted_records(|| {
            let mut conn = self.lock_conn()?;
            let due: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM relay_dht_records WHERE expires_at <= unixepoch())",
                [],
                |row| row.get(0),
            )?;
            if !due {
                return Ok(Vec::new());
            }
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let removed = {
                let mut delete = tx.prepare(
                    "DELETE FROM relay_dht_records WHERE expires_at <= unixepoch() RETURNING record_id",
                )?;
                delete.query_map([], |row| Ok(OpaqueRecordId::from_bytes(row.get(0)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            tx.commit()?;
            Ok(removed)
        })
    }

    // Read indexed lengths from the live rows inside the write transaction.
    // No separate accounting can go stale after a crash or cascade delete.
    fn admit(
        &self,
        conn: &Connection,
        writer: &[u8; 32],
        previous: Option<i64>,
        bytes: usize,
    ) -> Result<()> {
        let bytes = i64::try_from(bytes).map_err(|_| VaultError::CounterOverflow)?;
        if previous.is_some_and(|prior| prior >= bytes) {
            return Ok(());
        }
        let more_bytes = bytes - previous.unwrap_or(0);
        let more_rows = i64::from(previous.is_none());
        let (rows, used, writer_rows, writer_used): (i64, i64, i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size),0),
                    COUNT(*) FILTER (WHERE writer = ?1),
                    COALESCE(SUM(size) FILTER (WHERE writer = ?1),0)
             FROM relay_dht_usage",
            [writer],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let limit = self.limits;
        if rows.saturating_add(more_rows) > limit.rows
            || used.saturating_add(more_bytes) > limit.bytes
            || writer_rows.saturating_add(more_rows) > limit.writer_rows
            || writer_used.saturating_add(more_bytes) > limit.writer_bytes
        {
            return Err(VaultError::DhtQuotaExceeded);
        }
        Ok(())
    }

    /// Persist a validated descriptor idempotently. An unsigned registration
    /// never extends the lease of an existing record.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::DhtRecordConflict`] if a conflicting descriptor already exists,
    /// or [`VaultError`] on database write failure.
    pub fn put_record(
        &self,
        record_id: &[u8; 32],
        owner_pk: &[u8; 32],
        schema_cbor: &[u8],
    ) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT owner_pk, schema_cbor FROM relay_dht_records WHERE record_id = ?1",
                params![record_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        if let Some((prev_owner, prev_schema)) = existing {
            if prev_owner.as_slice() != owner_pk.as_slice() || prev_schema.as_slice() != schema_cbor
            {
                return Err(VaultError::DhtRecordConflict(hex::encode(record_id)));
            }
            tx.commit()?;
            return Ok(());
        }

        self.admit(&tx, owner_pk, None, schema_cbor.len())?;
        tx.execute(
            "INSERT INTO relay_dht_records (record_id, owner_pk, schema_cbor, expires_at)
             VALUES (?1, ?2, ?3, unixepoch() + ?4)",
            params![
                record_id.as_slice(),
                owner_pk.as_slice(),
                schema_cbor,
                REGISTRATION_SECS
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Persists a signed encrypted subkey `(record_id, subkey, seq, signed_subkey_cbor)`,
    /// advancing the lease only for a newer signed value. Exact retries are
    /// idempotent and cannot keep a record alive indefinitely.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] if `record_id` is unregistered,
    /// [`VaultError::StaleDhtSubkey`] on rollback or conflict, or [`VaultError`] on SQL error.
    pub fn put_subkey(
        &self,
        record_id: &[u8; 32],
        subkey: u16,
        seq: u64,
        signed_subkey_cbor: &[u8],
    ) -> Result<()> {
        let signed = SignedSubkey::from_cbor_bytes(signed_subkey_cbor)
            .map_err(|_| VaultError::InvalidInput("invalid signed directory entry".into()))?;
        if signed.record_id.as_bytes() != record_id || signed.subkey != subkey || signed.seq != seq
        {
            return Err(VaultError::InvalidInput("directory entry mismatch".into()));
        }
        let seq_sql = i64::try_from(seq)
            .map_err(|_| VaultError::InvalidInput(format!("seq={seq} exceeds SQLite i64::MAX")))?;
        let subkey_sql = i64::from(subkey);
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let record_exists: bool = tx
            .query_row(
                "SELECT 1 FROM relay_dht_records WHERE record_id = ?1 AND expires_at > unixepoch()",
                params![record_id.as_slice()],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !record_exists {
            return Err(VaultError::NotFound(format!(
                "relay_dht_record {} not registered",
                hex::encode(record_id)
            )));
        }

        let previous: Option<(i64, [u8; 32], Vec<u8>)> = tx
            .query_row(
                "SELECT seq, writer_pk, signed_subkey_cbor FROM relay_dht_subkeys
                 WHERE record_id = ?1 AND subkey = ?2",
                params![record_id.as_slice(), subkey_sql],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let prior_size = if let Some((existing_seq, writer, prior)) = previous {
            let existing_seq = u64::try_from(existing_seq).map_err(|_| {
                VaultError::CorruptVault("negative relay directory sequence".into())
            })?;
            if seq == existing_seq && prior == signed_subkey_cbor {
                tx.commit()?;
                return Ok(());
            }
            if seq <= existing_seq || signed.writer_pk != writer {
                return Err(VaultError::StaleDhtSubkey {
                    existing_seq,
                    attempted_seq: seq,
                });
            }
            Some(i64::try_from(prior.len()).map_err(|_| VaultError::CounterOverflow)?)
        } else {
            None
        };

        self.admit(&tx, &signed.writer_pk, prior_size, signed_subkey_cbor.len())?;
        tx.execute(
            "INSERT INTO relay_dht_subkeys (record_id, subkey, seq, signed_subkey_cbor, writer_pk)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(record_id, subkey) DO UPDATE SET
                seq = excluded.seq,
                signed_subkey_cbor = excluded.signed_subkey_cbor",
            params![
                record_id.as_slice(),
                subkey_sql,
                seq_sql,
                signed_subkey_cbor,
                signed.writer_pk
            ],
        )?;
        tx.execute(
            "UPDATE relay_dht_records SET expires_at = unixepoch() + ?2 WHERE record_id = ?1",
            params![record_id.as_slice(), LEASE_SECS],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reloads all persisted descriptors and `SignedSubkey` entries into `engine`,
    /// re-verifying schema canonical CBOR, self-certifying `OpaqueRecordId` binding,
    /// writer authorization (including `FirstClaimant` pinning), and `Ed25519` signatures.
    ///
    /// Returns the number of signed subkeys restored into `engine`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] if reading or cryptographic verification of persisted entries fails.
    pub fn load_into_engine(&self, engine: &DhtEngine) -> Result<usize> {
        self.expire_records(engine)?;
        let (records, subkeys) = {
            let conn = self.lock_conn()?;
            let mut rec_stmt = conn.prepare(
                "SELECT record_id, owner_pk, schema_cbor
                 FROM relay_dht_records ORDER BY record_id ASC",
            )?;
            let rec_rows = rec_stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            let mut recs = Vec::new();
            for row in rec_rows {
                recs.push(row?);
            }

            let mut sub_stmt = conn.prepare(
                "SELECT signed_subkey_cbor, record_id, subkey, seq, writer_pk
                 FROM relay_dht_subkeys ORDER BY record_id ASC, subkey ASC",
            )?;
            let sub_rows = sub_stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, [u8; 32]>(1)?,
                    row.get::<_, u16>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, [u8; 32]>(4)?,
                ))
            })?;
            let mut subs = Vec::new();
            for row in sub_rows {
                subs.push(row?);
            }
            (recs, subs)
        };

        for (rec_id_vec, owner_vec, schema_cbor) in records {
            let id_bytes: [u8; 32] = rec_id_vec.try_into().map_err(|_| {
                VaultError::CorruptVault("relay_dht_records.record_id != 32B".into())
            })?;
            let owner_pk: [u8; 32] = owner_vec.try_into().map_err(|_| {
                VaultError::CorruptVault("relay_dht_records.owner_pk != 32B".into())
            })?;
            let schema = DhtSchema::from_canonical_cbor(&schema_cbor)
                .map_err(|e| VaultError::CorruptVault(format!("invalid relay DHT schema: {e}")))?;
            engine
                .register_record_with_id(OpaqueRecordId::from_bytes(id_bytes), owner_pk, schema)
                .map_err(|e| {
                    VaultError::CorruptVault(format!("relay DHT descriptor mismatch: {e}"))
                })?;
        }

        let mut loaded = 0usize;
        for (subkey_cbor, id, slot, seq, writer) in subkeys {
            let entry = SignedSubkey::from_cbor_bytes(&subkey_cbor).map_err(|e| {
                VaultError::CorruptVault(format!("invalid relay SignedSubkey: {e}"))
            })?;
            if entry.record_id.to_bytes() != id
                || entry.subkey != slot
                || i64::try_from(entry.seq) != Ok(seq)
                || entry.writer_pk != writer
            {
                return Err(VaultError::CorruptVault(
                    "relay directory entry mismatch".into(),
                ));
            }
            match engine.put_subkey(entry) {
                Ok(()) => loaded += 1,
                Err(wbg_dht::DhtError::RollbackRejected { .. }) => {}
                Err(e) => {
                    return Err(VaultError::CorruptVault(format!(
                        "relay SignedSubkey verification failed: {e}"
                    )));
                }
            }
        }
        Ok(loaded)
    }

    /// Returns the number of persisted DHT record descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn record_count(&self) -> Result<usize> {
        let conn = self.lock_conn()?;
        let cnt: i64 =
            conn.query_row("SELECT COUNT(*) FROM relay_dht_records", [], |r| r.get(0))?;
        usize::try_from(cnt).map_err(|_| VaultError::CorruptVault("negative record count".into()))
    }

    /// Returns the number of persisted DHT subkey entries.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn subkey_count(&self) -> Result<usize> {
        let conn = self.lock_conn()?;
        let cnt: i64 =
            conn.query_row("SELECT COUNT(*) FROM relay_dht_subkeys", [], |r| r.get(0))?;
        usize::try_from(cnt).map_err(|_| VaultError::CorruptVault("negative subkey count".into()))
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| VaultError::LockPoisoned)
    }
}

fn init_relay_dht_conn(conn: &mut Connection) -> Result<()> {
    conn.busy_timeout(Duration::from_millis(5_000))?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(RELAY_DHT_SCHEMA_SQL)?;
    // v0.1.1 stored neither lease timestamps nor the authenticated writer.
    // Migrate in one transaction and grant existing rows a single grace lease.
    if !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('relay_dht_records') WHERE name = 'expires_at')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        tx.execute_batch(
            "ALTER TABLE relay_dht_records ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE relay_dht_subkeys ADD COLUMN writer_pk BLOB CHECK (length(writer_pk) = 32);",
        )?;
        tx.execute("UPDATE relay_dht_records SET expires_at = unixepoch() + ?1", [LEASE_SECS])?;
        let mut stmt = tx.prepare("SELECT rowid, signed_subkey_cbor FROM relay_dht_subkeys")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let entry = SignedSubkey::from_cbor_bytes(&row.get::<_, Vec<u8>>(1)?)
                .map_err(|_| VaultError::CorruptVault("invalid legacy directory entry".into()))?;
            tx.execute(
                "UPDATE relay_dht_subkeys SET writer_pk = ?1 WHERE rowid = ?2",
                params![entry.writer_pk, row.get::<_, i64>(0)?],
            )?;
        }
    }
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS relay_dht_expiry ON relay_dht_records(expires_at);
         CREATE INDEX IF NOT EXISTS relay_dht_owner_usage ON relay_dht_records(owner_pk, length(schema_cbor));
         CREATE INDEX IF NOT EXISTS relay_dht_writer_usage ON relay_dht_subkeys(writer_pk, length(signed_subkey_cbor));
         CREATE TEMP VIEW relay_dht_usage AS
            SELECT owner_pk AS writer, length(schema_cbor) AS size
            FROM relay_dht_records INDEXED BY relay_dht_owner_usage
            UNION ALL
            SELECT writer_pk, length(signed_subkey_cbor)
            FROM relay_dht_subkeys INDEXED BY relay_dht_writer_usage;",
    )?;
    tx.commit()?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use wbg_dht::{create_contact_invite, seal_invite_response};

    #[test]
    fn relay_dht_reconciles_leases_and_writer_budgets_across_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let owner = key.verifying_key().to_bytes();
        let record = create_contact_invite(owner).unwrap();
        let id = record.record_id.as_bytes();
        let schema = record.schema.to_canonical_cbor().unwrap();
        let signed = |seq, body: &[u8]| {
            seal_invite_response(&record.invitee_capability, seq, body)
                .unwrap()
                .to_cbor_bytes()
                .unwrap()
        };
        let first = signed(1, b"one");
        let mut store = RelayDhtStore::open(tmp.path()).unwrap();
        // The owner and a delegated writer each consume exactly one slot.
        store.limits.writer_rows = 1;
        store.put_record(id, &owner, &schema).unwrap();
        store.put_subkey(id, 1, 1, &first).unwrap();
        assert!(matches!(
            store.put_record(&[8; 32], &owner, &schema),
            Err(VaultError::DhtQuotaExceeded)
        ));
        let expiry = |db: &RelayDhtStore| -> i64 {
            db.lock_conn()
                .unwrap()
                .query_row(
                    "SELECT expires_at FROM relay_dht_records WHERE record_id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap()
        };
        store
            .lock_conn()
            .unwrap()
            .execute(
                "UPDATE relay_dht_records SET expires_at = unixepoch() + 120",
                [],
            )
            .unwrap();
        let expires = expiry(&store);
        store.put_record(id, &owner, &schema).unwrap();
        store.put_subkey(id, 1, 1, &first).unwrap();
        assert_eq!(expiry(&store), expires);
        assert!(matches!(
            store.put_subkey(id, 1, 1, &signed(1, b"two")),
            Err(VaultError::StaleDhtSubkey { .. })
        ));
        let changed = signed(2, &[3; 128]);
        store.put_subkey(id, 1, 2, &changed).unwrap();
        assert!(expiry(&store) > expires);
        drop(store);

        let mut reopened = RelayDhtStore::open(tmp.path()).unwrap();
        let engine = DhtEngine::new();
        assert_eq!(reopened.load_into_engine(&engine).unwrap(), 1);
        assert_eq!(engine.get_subkey(record.record_id, 1).unwrap().seq, 2);
        let total = i64::try_from(schema.len() + changed.len()).unwrap();
        reopened.limits.rows = 2;
        assert!(matches!(
            reopened.put_record(&[8; 32], &[7; 32], &schema),
            Err(VaultError::DhtQuotaExceeded)
        ));
        reopened.limits = DirectoryLimits {
            bytes: total,
            ..LIMITS
        };
        let large = signed(3, &[8; 512]);
        assert!(matches!(
            reopened.put_subkey(id, 1, 3, &large),
            Err(VaultError::DhtQuotaExceeded)
        ));
        reopened.limits = DirectoryLimits {
            writer_bytes: i64::try_from(changed.len()).unwrap(),
            ..LIMITS
        };
        assert!(matches!(
            reopened.put_subkey(id, 1, 3, &large),
            Err(VaultError::DhtQuotaExceeded)
        ));
        reopened.put_subkey(id, 1, 3, &signed(3, b"new")).unwrap();
        reopened
            .lock_conn()
            .unwrap()
            .execute("UPDATE relay_dht_records SET expires_at = 0", [])
            .unwrap();
        assert_eq!(reopened.expire_records(&engine).unwrap(), 1);
        assert!(!engine.has_record(record.record_id));
        assert_eq!(reopened.subkey_count().unwrap(), 0);
        assert_eq!(reopened.record_count().unwrap(), 0);
        reopened.limits.rows = 1;
        reopened.put_record(id, &owner, &schema).unwrap();
    }

    #[test]
    fn relay_dht_migrates_existing_records_once() {
        let tmp = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[6; 32]);
        let owner = key.verifying_key().to_bytes();
        let cap = create_contact_invite(owner).unwrap();
        let id = cap.record_id.as_bytes();
        let signed = cap.seal_offer(&key, 5, b"offer").unwrap();
        let db = Connection::open(tmp.path().join(RELAY_DHT_DB_FILENAME)).unwrap();
        db.execute_batch(
            "CREATE TABLE relay_dht_records (record_id BLOB PRIMARY KEY, owner_pk BLOB, schema_cbor BLOB);
             CREATE TABLE relay_dht_subkeys (record_id BLOB, subkey INTEGER, seq INTEGER,
                 signed_subkey_cbor BLOB, PRIMARY KEY(record_id, subkey),
                 FOREIGN KEY(record_id) REFERENCES relay_dht_records(record_id) ON DELETE CASCADE);",
        ).unwrap();
        db.execute(
            "INSERT INTO relay_dht_records VALUES (?1, ?2, ?3)",
            params![id, owner, cap.schema.to_canonical_cbor().unwrap()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO relay_dht_subkeys VALUES (?1, 0, 5, ?2)",
            params![id, signed.to_cbor_bytes().unwrap()],
        )
        .unwrap();
        drop(db);
        let store = RelayDhtStore::open(tmp.path()).unwrap();
        let engine = DhtEngine::new();
        assert_eq!(store.load_into_engine(&engine).unwrap(), 1);
        assert_eq!(engine.get_subkey(cap.record_id, 0), Some(signed));
        store
            .lock_conn()
            .unwrap()
            .execute("UPDATE relay_dht_records SET expires_at = 0", [])
            .unwrap();
        drop(store);
        let next = RelayDhtStore::open(tmp.path()).unwrap();
        assert_eq!(next.load_into_engine(&engine).unwrap(), 0);
        assert!(!engine.has_record(cap.record_id));
    }
}
