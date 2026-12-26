//! Owner checkpoints and the device's last authenticated view. A checkpoint
//! records continuity with this vault, never permission to send a live DM.

use super::{MAX_LINKS, Result, VaultDb, has_table, invalid, target};
use rusqlite::{Connection, OptionalExtension, params};
use wbg_crypto::AccountId;

pub(super) const EMPTY: [u8; 32] = [0; 32];

/// A previously observed account device list, possibly out of date.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceRoster {
    /// Owner-local sequence, increasing on membership changes.
    pub revision: u64,
    /// Original device's separate signing key.
    pub primary: [u8; 32],
    /// Approved keys, including devices that may still be finishing enrollment.
    pub approved: Vec<[u8; 32]>,
    checkpoint: [u8; 32],
}

impl DeviceRoster {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut bytes = self.revision.to_be_bytes().to_vec();
        bytes.extend_from_slice(&self.checkpoint);
        bytes.extend_from_slice(&self.primary);
        for key in &self.approved {
            bytes.extend_from_slice(key);
        }
        bytes
    }

    fn decode(bytes: &[u8], device: &[u8]) -> Result<Self> {
        if !(104..=72 + 32 * usize::from(MAX_LINKS)).contains(&bytes.len())
            || !(bytes.len() - 72).is_multiple_of(32)
        {
            return Err(invalid());
        }
        let view = Self {
            revision: u64::from_be_bytes(bytes[..8].try_into().map_err(|_| invalid())?),
            checkpoint: bytes[8..40].try_into().map_err(|_| invalid())?,
            primary: bytes[40..72].try_into().map_err(|_| invalid())?,
            approved: bytes[72..]
                .chunks_exact(32)
                .map(|key| key.try_into().map_err(|_| invalid()))
                .collect::<Result<_>>()?,
        };
        if view.revision == 0
            || view.checkpoint == EMPTY
            || view.approved.contains(&view.primary)
            || !view.approved.iter().any(|key| key == device)
            || !view.approved.windows(2).all(|pair| pair[0] < pair[1])
        {
            return Err(invalid());
        }
        Ok(view)
    }

    pub(super) fn checkpoint(&self) -> &[u8; 32] {
        &self.checkpoint
    }
}

/// Read-only hint for reviewing signed requests. Approval still checks the
/// live membership and checkpoint together in its own transaction.
pub(super) fn latest_owner_checkpoint(conn: &Connection) -> Result<Option<[u8; 32]>> {
    if !has_table(conn, "device_roster_changes")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT checkpoint FROM device_roster_changes ORDER BY revision DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?)
}

// Each membership change gets a unique ID in the same transaction. A restored
// branch cannot recreate a missing ID by simply advancing its counter. Keep
// past IDs so a device may miss any number of intervening changes.
pub(super) fn owner_view(
    vault: &VaultDb,
    conn: &Connection,
    account: AccountId,
    previous: &[u8; 32],
) -> Result<DeviceRoster> {
    let primary =
        super::super::local_device::read(conn, &account.to_wbg0_string())?.ok_or_else(invalid)?;
    let mut approved = vault.local_approvals(conn)?;
    approved.sort_unstable();
    if approved.len() > usize::from(MAX_LINKS) || approved.contains(&primary) {
        return Err(invalid());
    }
    let mut hash = blake3::Hasher::new();
    hash.update(b"wbg.v0.device-roster.state.v1\0");
    hash.update(account.as_bytes());
    hash.update(&primary);
    hash.update(
        &u64::try_from(approved.len())
            .map_err(|_| invalid())?
            .to_be_bytes(),
    );
    for key in &approved {
        hash.update(key);
    }
    if has_table(conn, "device_link_revocations")? {
        let mut revoked =
            conn.prepare("SELECT device FROM device_link_revocations ORDER BY device")?;
        for key in revoked.query_map([], |row| row.get::<_, [u8; 32]>(0))? {
            let key = key?;
            if approved.contains(&key) {
                return Err(invalid());
            }
            hash.update(&key);
        }
    }
    let digest = *hash.finalize().as_bytes();
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_roster_changes (
        revision INTEGER PRIMARY KEY,
        checkpoint BLOB UNIQUE NOT NULL CHECK(length(checkpoint) = 32),
        digest BLOB NOT NULL CHECK(length(digest) = 32)
    )",
    )?;
    if *previous != EMPTY
        && !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_roster_changes WHERE checkpoint = ?1)",
            [previous],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(super::VaultError::InvalidInput(
            "the original vault lacks a device-list update this device already saw".into(),
        ));
    }
    let last = conn.query_row(
        "SELECT revision, checkpoint, digest FROM device_roster_changes ORDER BY revision DESC LIMIT 1",
        [], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,[u8;32]>(1)?, r.get::<_,[u8;32]>(2)?))
    ).optional()?;
    let (revision, checkpoint) = match last {
        Some((revision, checkpoint, saved)) if saved == digest => {
            (u64::try_from(revision).map_err(|_| invalid())?, checkpoint)
        }
        _ => {
            let mut id = [0; 32];
            getrandom::getrandom(&mut id).map_err(|_| invalid())?;
            if id == EMPTY {
                return Err(invalid());
            }
            conn.execute(
                "INSERT INTO device_roster_changes(checkpoint,digest) VALUES (?1,?2)",
                params![id, digest],
            )?;
            (
                u64::try_from(conn.last_insert_rowid()).map_err(|_| invalid())?,
                id,
            )
        }
    };
    Ok(DeviceRoster {
        revision,
        primary,
        approved,
        checkpoint,
    })
}

pub(super) fn initialize(conn: &Connection, initial: &[u8; 32]) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE device_roster_target (
        singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
        initial BLOB NOT NULL CHECK(length(initial) = 32),
        roster BLOB CHECK(length(roster) BETWEEN 104 AND 584)
    )",
    )?;
    conn.execute(
        "INSERT INTO device_roster_target VALUES (1,?1,NULL)",
        [initial],
    )?;
    Ok(())
}

pub(super) fn initial(conn: &Connection) -> Result<[u8; 32]> {
    Ok(conn.query_row(
        "SELECT initial FROM device_roster_target WHERE singleton = 1",
        [],
        |r| r.get(0),
    )?)
}

fn saved(conn: &Connection, device: &[u8]) -> Result<Option<DeviceRoster>> {
    if !has_table(conn, "device_roster_target")? {
        return Ok(None);
    }
    let bytes = conn.query_row(
        "SELECT roster FROM device_roster_target WHERE singleton = 1",
        [],
        |r| r.get::<_, Option<Vec<u8>>>(0),
    )?;
    bytes
        .map(|data| DeviceRoster::decode(&data, device))
        .transpose()
}

pub(super) fn pin(conn: &Connection, device: &[u8]) -> Result<[u8; 32]> {
    if let Some(view) = saved(conn, device)? {
        return Ok(view.checkpoint);
    }
    if has_table(conn, "device_roster_target")? {
        return initial(conn);
    }
    // Already confirmed links from before checkpoints start at their first sync.
    Ok(EMPTY)
}

pub(super) fn accept(conn: &Connection, device: &[u8], bytes: &[u8]) -> Result<DeviceRoster> {
    let next = DeviceRoster::decode(bytes, device)?;
    if let Some(old) = saved(conn, device)?
        && (next.primary != old.primary
            || next.revision < old.revision
            || (next.revision == old.revision && next != old)
            || (next.revision > old.revision && next.checkpoint == old.checkpoint))
    {
        return Err(invalid());
    }
    if !has_table(conn, "device_roster_target")? {
        initialize(conn, &EMPTY)?;
    }
    conn.execute(
        "UPDATE device_roster_target SET roster = ?1 WHERE singleton = 1",
        [bytes],
    )?;
    Ok(next)
}

impl VaultDb {
    /// Compare the authenticated list before and after a private history
    /// update without exposing the checkpoint or any device identifiers.
    ///
    /// # Errors
    /// Refuses unconfirmed or revoked links and unreadable device lists.
    pub fn linked_device_list_version(&self) -> Result<impl Eq + use<>> {
        let conn = self.lock_conn()?;
        let (req, proof) = target(&conn)?;
        req.approved_account(&proof.ok_or_else(invalid)?)?;
        pin(&conn, &req.0[..32])
    }

    /// Return a saved observation, never an authoritative live access decision.
    ///
    /// # Errors
    /// Refuses an unconfirmed or revoked link and invalid stored data.
    pub fn linked_device_roster(&self) -> Result<Option<DeviceRoster>> {
        let conn = self.lock_conn()?;
        let (req, proof) = target(&conn)?;
        req.approved_account(&proof.ok_or_else(invalid)?)?;
        saved(&conn, &req.0[..32])
    }
}
