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

const RELAY_DHT_SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS relay_dht_records (
    record_id BLOB PRIMARY KEY CHECK (length(record_id) = 32),
    owner_pk BLOB NOT NULL CHECK (length(owner_pk) = 32),
    schema_cbor BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS relay_dht_subkeys (
    record_id BLOB NOT NULL CHECK (length(record_id) = 32),
    subkey INTEGER NOT NULL CHECK (subkey >= 0 AND subkey <= 65535),
    seq INTEGER NOT NULL CHECK (seq >= 0),
    signed_subkey_cbor BLOB NOT NULL,
    PRIMARY KEY (record_id, subkey),
    FOREIGN KEY (record_id) REFERENCES relay_dht_records(record_id) ON DELETE CASCADE
);
";

/// Vaultless persistent zero-knowledge DHT store for blind relay nodes (`<dir>/dht.sqlite`).
pub struct RelayDhtStore {
    conn: Mutex<Connection>,
    store_dir: Option<PathBuf>,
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
        let conn = Connection::open(&db_path)?;
        set_file_permissions_0600(&db_path)?;
        init_relay_dht_conn(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            store_dir: Some(dir.to_path_buf()),
        })
    }

    /// Opens an ephemeral in-memory `RelayDhtStore` for unit testing.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on `SQLite` initialization failure.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        init_relay_dht_conn(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            store_dir: None,
        })
    }

    /// Persists a validated `(record_id, owner_pk, schema_cbor)` descriptor idempotently.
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

        tx.execute(
            "INSERT INTO relay_dht_records (record_id, owner_pk, schema_cbor)
             VALUES (?1, ?2, ?3)",
            params![record_id.as_slice(), owner_pk.as_slice(), schema_cbor],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Persists a signed encrypted subkey `(record_id, subkey, seq, signed_subkey_cbor)`,
    /// enforcing strict monotonic sequence advancement (`seq > existing_seq`).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] if `record_id` is unregistered,
    /// [`VaultError::StaleDhtSubkey`] if `seq <= existing_seq`, or [`VaultError`] on SQL error.
    pub fn put_subkey(
        &self,
        record_id: &[u8; 32],
        subkey: u16,
        seq: u64,
        signed_subkey_cbor: &[u8],
    ) -> Result<()> {
        let seq_sql = i64::try_from(seq)
            .map_err(|_| VaultError::InvalidInput(format!("seq={seq} exceeds SQLite i64::MAX")))?;
        let subkey_sql = i64::from(subkey);
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let record_exists: bool = tx
            .query_row(
                "SELECT 1 FROM relay_dht_records WHERE record_id = ?1",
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

        let prev_seq_raw: Option<i64> = tx
            .query_row(
                "SELECT seq FROM relay_dht_subkeys WHERE record_id = ?1 AND subkey = ?2",
                params![record_id.as_slice(), subkey_sql],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(prev_i64) = prev_seq_raw {
            let existing_seq = u64::try_from(prev_i64).map_err(|_| {
                VaultError::CorruptVault("negative seq in relay_dht_subkeys".into())
            })?;
            if seq <= existing_seq {
                return Err(VaultError::StaleDhtSubkey {
                    existing_seq,
                    attempted_seq: seq,
                });
            }
        }

        tx.execute(
            "INSERT INTO relay_dht_subkeys (record_id, subkey, seq, signed_subkey_cbor)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(record_id, subkey) DO UPDATE SET
                seq = excluded.seq,
                signed_subkey_cbor = excluded.signed_subkey_cbor",
            params![
                record_id.as_slice(),
                subkey_sql,
                seq_sql,
                signed_subkey_cbor
            ],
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
                "SELECT signed_subkey_cbor
                 FROM relay_dht_subkeys ORDER BY record_id ASC, subkey ASC",
            )?;
            let sub_rows = sub_stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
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
        for subkey_cbor in subkeys {
            let entry = SignedSubkey::from_cbor_bytes(&subkey_cbor).map_err(|e| {
                VaultError::CorruptVault(format!("invalid relay SignedSubkey: {e}"))
            })?;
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

fn init_relay_dht_conn(conn: &Connection) -> Result<()> {
    conn.busy_timeout(Duration::from_millis(5_000))?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.execute_batch(RELAY_DHT_SCHEMA_SQL)?;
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
