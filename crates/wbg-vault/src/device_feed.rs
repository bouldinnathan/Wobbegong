//! An owner explicitly authorizes one verified conversation per linked
//! device and relay. Each pull uses a new response key and the last committed
//! checkpoint. No contact name, reusable session key or direct address goes
//! in the request. Automatic and offline requests have different domains.
use super::super::chat::inbox::{InboxDirectory, PendingRenewal};
use super::{
    LinkedUpdate, Result, Selection, VaultDb, accept_snapshot, catchup, confirmed, fresh,
    has_table, invalid, public, roster,
};
use ed25519_dalek::{Signer, SigningKey};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::net::SocketAddrV4;
use wbg_crypto::IdentityKeyPair;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub(super) const DOMAIN: &[u8] = b"wbg.v0.linked-history.pull.v1\0";
const MAX_AGE: u64 = 60;
pub(super) const BATCH_PREFIX: &str = "WBG-SHARED-CHATS-1:";
pub(super) const BATCH_REQUEST: &[u8] = b"wbg.v0.linked-history.shared-request.v1\0";
const BATCH_RESPONSE: &[u8] = b"wbg.v0.linked-history.shared-pages.v1\0";
/// Maximum independent first pages in the 64 KiB private handoff.
pub const MAX_SHARED_CHATS: usize = 4;

/// Public keys included in the signed, encrypted first page.
#[derive(Clone, Copy, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// The only permitted router.
    pub relay: [u8; 32],
    /// Public hop of the original desktop.
    pub owner: [u8; 32],
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    id: [u8; 32],
    route: Route,
}

fn random() -> Result<[u8; 32]> {
    let mut value = [0; 32];
    getrandom::getrandom(&mut value).map_err(|_| invalid())?;
    Ok(value)
}

fn owner_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_feed_grants(
            device BLOB NOT NULL REFERENCES device_link_approvals(device) ON DELETE CASCADE,
            contact TEXT NOT NULL, grant_id BLOB NOT NULL UNIQUE,
            relay BLOB NOT NULL, owner BLOB NOT NULL, dirty INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(device,contact)
        );
        CREATE INDEX IF NOT EXISTS device_feed_contact ON device_feed_grants(contact);
        CREATE TABLE IF NOT EXISTS device_feed_seen(
            grant_id BLOB NOT NULL REFERENCES device_feed_grants(grant_id) ON DELETE CASCADE,
            recipient BLOB NOT NULL, issued INTEGER NOT NULL,
            PRIMARY KEY(grant_id,recipient)
        );
        CREATE TRIGGER IF NOT EXISTS device_feed_block AFTER INSERT ON blocked_dm_contacts
        BEGIN DELETE FROM device_feed_grants WHERE contact=NEW.contact_id; END;
        CREATE TRIGGER IF NOT EXISTS device_feed_remove AFTER INSERT ON removed_dm_contacts
        BEGIN DELETE FROM device_feed_grants WHERE contact=NEW.contact_id; END;
        CREATE TRIGGER IF NOT EXISTS device_feed_timer AFTER INSERT ON dm_retention
        BEGIN DELETE FROM device_feed_grants WHERE contact=NEW.contact_id; END;
        CREATE TRIGGER IF NOT EXISTS device_feed_unverify AFTER UPDATE ON contacts
        WHEN NEW.verified=0 OR OLD.descriptor_cbor<>NEW.descriptor_cbor
        BEGIN DELETE FROM device_feed_grants WHERE contact=OLD.contact_id; END;
        CREATE TRIGGER IF NOT EXISTS device_feed_delete AFTER DELETE ON contacts
        BEGIN DELETE FROM device_feed_grants WHERE contact=OLD.contact_id; END;
        CREATE TRIGGER IF NOT EXISTS device_feed_added AFTER INSERT ON messages
        BEGIN UPDATE device_feed_grants SET dirty=1 WHERE contact=NEW.scope_id; END;
        CREATE TRIGGER IF NOT EXISTS device_feed_changed AFTER UPDATE ON messages
        BEGIN UPDATE device_feed_grants SET dirty=1 WHERE contact IN (OLD.scope_id,NEW.scope_id); END;
        CREATE TRIGGER IF NOT EXISTS device_feed_removed AFTER DELETE ON messages
        BEGIN UPDATE device_feed_grants SET dirty=1 WHERE contact=OLD.scope_id; END;"
    )?;
    for table in ["tombstones", "dm_expirations"] {
        for (action, row) in [("INSERT", "NEW"), ("DELETE", "OLD")] {
            conn.execute_batch(&format!(
                "CREATE TRIGGER IF NOT EXISTS device_feed_{table}_{action} AFTER {action} ON {table}
                BEGIN UPDATE device_feed_grants SET dirty=1 WHERE contact=(
                    SELECT scope_id FROM messages WHERE message_id={row}.message_id
                ); END;"
            ))?;
        }
    }
    Ok(())
}

// Idle checks and subsequent pages need not rescan every message. Clearing
// dirty and reconciling share the same transaction, including on failure.
pub(super) fn needs_refresh(conn: &Connection, device: &[u8; 32], contact: &str) -> Result<bool> {
    if !has_table(conn, "device_feed_grants")? {
        return Ok(true);
    }
    let dirty = conn
        .query_row(
            "SELECT dirty FROM device_feed_grants WHERE device=?1 AND contact=?2",
            params![device, contact],
            |row| row.get::<_, bool>(0),
        )
        .optional()?;
    if dirty == Some(true) {
        conn.execute(
            "UPDATE device_feed_grants SET dirty=0 WHERE device=?1 AND contact=?2",
            params![device, contact],
        )?;
    }
    Ok(dirty.unwrap_or(true))
}

pub(super) fn authorize(
    conn: &Connection,
    device: &[u8; 32],
    contact: &str,
    route: Route,
    cursor: &[u8; 32],
) -> Result<Grant> {
    owner_tables(conn)?;
    grant_for_page(conn, device, contact, route, cursor)
}

pub(super) fn remember(conn: &Connection, contact: &str, grant: &Grant) -> Result<()> {
    if grant.route.owner == grant.route.relay
        || grant.route.owner == [0; 32]
        || grant.route.relay == [0; 32]
    {
        return Err(invalid());
    }
    conn.execute_batch("CREATE TABLE IF NOT EXISTS device_feed_local(
        contact TEXT PRIMARY KEY,grant_id BLOB NOT NULL UNIQUE,relay BLOB NOT NULL,owner BLOB NOT NULL
    );")?;
    conn.execute(
        "INSERT INTO device_feed_local VALUES (?1,?2,?3,?4)
         ON CONFLICT(contact) DO UPDATE SET grant_id=excluded.grant_id,relay=excluded.relay,owner=excluded.owner",
        params![contact, grant.id, grant.route.relay, grant.route.owner],
    )?;
    Ok(())
}

pub(super) fn forget(conn: &Connection, contact: Option<&str>) -> Result<()> {
    if has_table(conn, "device_feed_local")? {
        conn.execute(
            "DELETE FROM device_feed_local WHERE ?1 IS NULL OR contact=?1",
            [contact],
        )?;
    }
    Ok(())
}

// Retrying a handoff must leave the working subscription and replay
// records intact, even if the new page is lost or cannot be imported.
fn grant_for_page(
    conn: &Connection,
    device: &[u8; 32],
    contact: &str,
    route: Route,
    cursor: &[u8; 32],
) -> Result<Grant> {
    if route.owner == route.relay || route.owner == [0; 32] || route.relay == [0; 32] {
        return Err(invalid());
    }
    let existing: Option<([u8; 32], [u8; 32], [u8; 32])> = conn
        .query_row(
            "SELECT grant_id,relay,owner FROM device_feed_grants WHERE device=?1 AND contact=?2",
            params![device, contact],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((id, relay, owner)) = existing {
        if relay == route.relay && owner == route.owner {
            return Ok(Grant { id, route });
        }
        // Only a signed continuation can move an existing grant. Export
        // checks the cursor against this device and chat before commit.
        if *cursor == [0; 32] {
            return Err(invalid());
        }
    }
    let grant = Grant {
        id: random()?,
        route,
    };
    conn.execute(
        "INSERT OR REPLACE INTO device_feed_grants(device,contact,grant_id,relay,owner)
         VALUES (?1,?2,?3,?4,?5)",
        params![device, contact, grant.id, route.relay, route.owner],
    )?;
    Ok(grant)
}

pub(super) fn export_batch(
    conn: &Connection,
    device: &[u8; 32],
    account: &str,
    contacts: &[&str],
    route: Route,
) -> Result<Zeroizing<Vec<u8>>> {
    if !(2..=MAX_SHARED_CHATS).contains(&contacts.len()) {
        return Err(invalid());
    }
    owner_tables(conn)?;
    let mut packet = Zeroizing::new(BATCH_RESPONSE.to_vec());
    for (index, &contact) in contacts.iter().enumerate() {
        if contacts[..index].contains(&contact) {
            return Err(invalid());
        }
        let grant = grant_for_page(conn, device, contact, route, &[0; 32])?;
        let page = catchup::export(
            conn,
            device,
            account,
            contact,
            &[0; 32],
            catchup::Delivery::Batch(grant),
        )?;
        packet.extend_from_slice(
            &u16::try_from(page.len())
                .map_err(|_| invalid())?
                .to_be_bytes(),
        );
        packet.extend_from_slice(&page);
        if packet.len() > super::MAX_BYTES {
            return Err(invalid());
        }
    }
    Ok(packet)
}

pub(super) fn import_batch(
    conn: &Connection,
    account: &str,
    body: &[u8],
) -> Result<Vec<super::History>> {
    if body.len() > super::MAX_BYTES {
        return Err(invalid());
    }
    let mut bytes = body.strip_prefix(BATCH_RESPONSE).ok_or_else(invalid)?;
    let mut pages = Vec::new();
    while !bytes.is_empty() {
        if pages.len() >= MAX_SHARED_CHATS {
            return Err(invalid());
        }
        let (size, rest) = bytes.split_first_chunk::<2>().ok_or_else(invalid)?;
        let (page, rest) = rest
            .split_at_checked(usize::from(u16::from_be_bytes(*size)))
            .ok_or_else(invalid)?;
        pages.push(page);
        bytes = rest;
    }
    if pages.len() < 2 {
        return Err(invalid());
    }
    // The most recently saved conversation appears first in the picker.
    let mut histories = Vec::new();
    for page in pages.into_iter().rev() {
        histories.push(catchup::import(
            conn,
            account,
            &[0; 32],
            page,
            catchup::PageSource::Batch,
        )?);
    }
    histories.reverse();
    Ok(histories)
}

/// An untrusted sealed request after opening at the original. No route
/// may be used until the grant and device signature have been verified.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Request {
    raw: [u8; 296],
    owner: [u8; 32],
    relay: [u8; 32],
    hop: [u8; 32],
}

// Keep only a fingerprint of each live route when the grant is deleted.
// The device, grant and two hop keys are each exactly 32 bytes.
fn withdrawal_scope(device: &[u8], grant: &[u8], relay: &[u8], owner: &[u8]) -> blake3::Hash {
    blake3::Hasher::new()
        .update(b"wbg.v0.linked-history.withdrawal-scope.v1\0")
        .update(device)
        .update(grant)
        .update(relay)
        .update(owner)
        .finalize()
}

pub(in crate::vault::device_link) fn capture_withdrawal(
    conn: &Connection,
    device: &[u8; 32],
) -> Result<()> {
    if !has_table(conn, "device_feed_grants")? {
        return Ok(());
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_feed_withdrawals(
            scope BLOB PRIMARY KEY NOT NULL, last_issued INTEGER NOT NULL
        )",
    )?;
    let mut stmt = conn.prepare(
        "SELECT grant_id,relay,owner,COALESCE(
            (SELECT MAX(issued) FROM device_feed_seen WHERE grant_id=g.grant_id),0)
         FROM device_feed_grants g WHERE device=?1",
    )?;
    let mut rows = stmt.query([device])?;
    while let Some(row) = rows.next()? {
        let scope = withdrawal_scope(
            device,
            &row.get::<_, [u8; 32]>(0)?,
            &row.get::<_, [u8; 32]>(1)?,
            &row.get::<_, [u8; 32]>(2)?,
        );
        conn.execute(
            "INSERT INTO device_feed_withdrawals VALUES (?1,?2)",
            params![scope.as_bytes(), row.get::<_, i64>(3)?],
        )?;
    }
    Ok(())
}

impl Request {
    /// Read a bounded request, supplying the original's actual local hop.
    ///
    /// # Errors
    /// Rejects unexpected lengths and circular routes.
    pub fn parse(bytes: &[u8], owner: [u8; 32]) -> Result<Self> {
        let raw: [u8; 296] = bytes.try_into().map_err(|_| invalid())?;
        let relay = raw[168..200].try_into().map_err(|_| invalid())?;
        let hop = raw[200..232].try_into().map_err(|_| invalid())?;
        if hop == owner || hop == relay || hop == [0; 32] {
            return Err(invalid());
        }
        Ok(Self {
            raw,
            owner,
            relay,
            hop,
        })
    }
    pub(super) fn bytes(&self) -> &[u8] {
        &self.raw
    }
    /// Required relay public key. This is never a dial address.
    #[must_use]
    pub fn relay(&self) -> [u8; 32] {
        self.relay
    }
    /// The linked device's ephemeral return tunnel key.
    #[must_use]
    pub fn hop(&self) -> [u8; 32] {
        self.hop
    }

    // Called only after signature and clock verification. Accept at most one
    // reply per issued second, including pulls answered before revocation.
    pub(super) fn claim_withdrawal(&self, conn: &Connection, now: u64, issued: u64) -> Result<()> {
        let scope = withdrawal_scope(
            &self.raw[..32],
            &self.raw[136..168],
            &self.relay,
            &self.owner,
        );
        if now - issued > MAX_AGE
            || self.raw[104..136] == [0; 32]
            || !has_table(conn, "device_feed_withdrawals")?
            || conn.execute(
                "UPDATE device_feed_withdrawals SET last_issued=?2 WHERE scope=?1 AND last_issued<?2",
                params![scope.as_bytes(), i64::try_from(issued).map_err(|_| invalid())?],
            )? != 1
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn authorized_contact(&self, conn: &Connection, now: u64) -> Result<String> {
        let issued = u64::from_be_bytes(self.raw[64..72].try_into().map_err(|_| invalid())?);
        if now.saturating_sub(issued) > MAX_AGE
            || self.raw[104..136] == [0; 32]
            || !has_table(conn, "device_feed_grants")?
        {
            return Err(invalid());
        }
        let grant = &self.raw[136..168];
        let contact = conn
            .query_row(
                "SELECT contact FROM device_feed_grants
             WHERE grant_id=?1 AND device=?2 AND relay=?3 AND owner=?4",
                params![grant, &self.raw[..32], self.relay(), self.owner],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .ok_or_else(invalid)?;
        conn.execute(
            "DELETE FROM device_feed_seen WHERE grant_id=?1 AND issued<?2",
            params![
                grant,
                i64::try_from(now.saturating_sub(MAX_AGE)).map_err(|_| invalid())?
            ],
        )?;
        if conn.execute(
            "INSERT OR IGNORE INTO device_feed_seen SELECT ?1,?2,?3
             WHERE (SELECT count(*) FROM device_feed_seen WHERE grant_id=?1)<128",
            params![
                grant,
                &self.raw[32..64],
                i64::try_from(issued).map_err(|_| invalid())?
            ],
        )? != 1
        {
            return Err(invalid());
        }
        Ok(contact)
    }
}

/// An optional address for a shared conversation on this device.
pub struct HistoryRouter {
    pub contact: String,
    pub address: SocketAddrV4,
    pub relay: [u8; 32],
    /// Deadline of a renewal that matched this saved route when requested.
    /// Callers must also check the current pending renewal and network policy.
    pub confirmation_until: Option<i64>,
}

/// Local scope of a received sharing grant. Each run rechecks the stored
/// scope before sending and again before committing a reply.
pub struct Subscription {
    contact: String,
    grant: Grant,
}

impl Subscription {
    /// The single verified conversation covered by this local grant.
    #[must_use]
    pub fn contact(&self) -> &str {
        &self.contact
    }

    /// Original desktop tunnel key from the signed initial page.
    #[must_use]
    pub fn owner_hop(&self) -> [u8; 32] {
        self.grant.route.owner
    }

    fn cursor(&self, conn: &Connection) -> Result<[u8; 32]> {
        conn.query_row(
            "SELECT token FROM device_feed_local JOIN device_history_progress USING(contact)
             WHERE contact=?1 AND grant_id=?2 AND relay=?3 AND owner=?4",
            params![
                self.contact,
                self.grant.id,
                self.grant.route.relay,
                self.grant.route.owner
            ],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(invalid)
    }
}

/// The response key is memory-only. After loss or restart, always pull
/// again from the last committed checkpoint using a different key.
pub struct Pending<'a> {
    subscription: &'a Subscription,
    cursor: [u8; 32],
    secret: Zeroizing<[u8; 32]>,
    issued: u64,
    used: bool,
    advanced: bool,
}

impl Pending<'_> {
    /// True only after committing a signed page with a newer text checkpoint.
    /// An empty refresh reuses the checkpoint even if the contact was renamed.
    #[must_use]
    pub fn advanced(&self) -> bool {
        self.advanced
    }
}

/// A local history permission on the original account. An approval alone
/// cannot prove that a device completed setup or imported its first page.
pub struct HistoryAccess {
    /// Public ID of an approved device.
    pub device: [u8; 32],
    /// Whether the owner has granted ongoing access to this conversation.
    pub shared: bool,
    /// The owner accepted a signed pull for this grant. Delivery is unknown.
    pub sync_requested: bool,
    /// A restored approval can be present but locally disabled.
    pub paused: bool,
}

/// The original account's ongoing history grants for one approved device.
pub struct DeviceHistoryAccess {
    /// Local permission is missing, so saved grants cannot currently be used.
    pub paused: bool,
    /// Contact IDs only. A grant does not prove the first page was imported.
    pub contacts: Vec<String>,
    /// Subset of contacts with a recorded pull for the current grant.
    pub sync_requested: Vec<String>,
}

// Use only the existing replay records. A replacement grant has a new ID.
// Keep permissions reviewable even if an older vault has no pull records.
fn pull_recorded(conn: &Connection) -> Result<&'static str> {
    Ok(if has_table(conn, "device_feed_seen")? {
        "EXISTS(SELECT 1 FROM device_feed_seen s WHERE s.grant_id=g.grant_id)"
    } else {
        "0"
    })
}

impl VaultDb {
    /// Review one device across all routes without opening any conversation.
    ///
    /// # Errors
    /// Rejects unknown or revoked keys and unreadable or oversized grant lists.
    pub fn device_history_access(&self, device: &[u8; 32]) -> Result<DeviceHistoryAccess> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        if !Self::saved_approvals(&tx)?.contains(device) {
            return Err(invalid());
        }
        let paused = !self.local_approvals(&tx)?.contains(device);
        let mut contacts = Vec::new();
        let mut sync_requested = Vec::new();
        if has_table(&tx, "device_feed_grants")? {
            let mut stmt = tx.prepare(&format!(
                "SELECT contact, {} FROM device_feed_grants g WHERE device=?1 ORDER BY contact LIMIT ?2",
                pull_recorded(&tx)?
            ))?;
            let mut rows = stmt.query(params![device, super::MAX_SAVED + 1])?;
            while let Some(row) = rows.next()? {
                let contact: String = row.get(0)?;
                if row.get::<_, bool>(1)? {
                    sync_requested.push(contact.clone());
                }
                contacts.push(contact);
            }
            // A truncated review could hide a grant the owner wants to withdraw.
            if i64::try_from(contacts.len()).map_err(|_| invalid())? > super::MAX_SAVED {
                return Err(invalid());
            }
        }
        Ok(DeviceHistoryAccess {
            paused,
            contacts,
            sync_requested,
        })
    }

    // The presence of a key means history is shared. Its value records
    // whether this grant has received a signed pull, not whether it arrived.
    pub(in crate::vault::device_link) fn shared_history_by_device(
        conn: &Connection,
        contact: &str,
    ) -> Result<std::collections::BTreeMap<[u8; 32], bool>> {
        let mut shared = std::collections::BTreeMap::<[u8; 32], bool>::new();
        if has_table(conn, "device_feed_grants")? {
            let mut stmt = conn.prepare(&format!(
                "SELECT device, {} FROM device_feed_grants g WHERE contact=?1",
                pull_recorded(conn)?
            ))?;
            shared = stmt
                .query_map([contact], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
        }
        Ok(shared)
    }

    /// Review one conversation without reading messages or exposing routes.
    ///
    /// # Errors
    /// Rejects missing accounts, unreadable grants or inconsistent approvals.
    pub fn history_access(&self, contact: &str) -> Result<Vec<HistoryAccess>> {
        let conn = self.lock_conn()?;
        let devices = Self::saved_approvals(&conn)?;
        let active = self.local_approvals(&conn)?;
        let shared = Self::shared_history_by_device(&conn, contact)?;
        Ok(devices
            .into_iter()
            .map(|device| HistoryAccess {
                device,
                shared: shared.contains_key(&device),
                sync_requested: shared.get(&device).copied().unwrap_or(false),
                paused: !active.contains(&device),
            })
            .collect())
    }

    /// Share the first pages of two to four selected conversations atomically.
    /// Each conversation has an independent grant and continuation checkpoint.
    ///
    /// # Errors
    /// Rejects ordinary requests, repeated or ineligible contacts, changed
    /// routes and unconfirmed or revoked devices. A failed seal rolls back all grants.
    pub fn share_linked_histories(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        request: &str,
        selected: (&[&str], Route),
        now: u64,
        seal: impl FnOnce(&[u8; 32], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        self.seal_history(
            signer,
            device,
            Selection::Shared(request, selected.0, selected.1),
            now,
            seal,
        )
    }

    /// Authorize ongoing read-only updates when exporting the first page
    /// or a manual continuation. Only the owner chooses the conversation.
    ///
    /// # Errors
    /// Refuses unverified contacts, wrong devices, expired or stale requests,
    /// and changes to an existing route without a matching continuation.
    pub fn share_linked_history(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        request: &str,
        selected: (&str, Route),
        now: u64,
        seal: impl FnOnce(&[u8; 32], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        self.seal_history(
            signer,
            device,
            Selection::CatchUp(request, selected.0, Some(selected.1)),
            now,
            seal,
        )
    }

    /// Withdraw continuing access without affecting independent approvals.
    ///
    /// # Errors
    /// Rejects a different owner or unknown subscription.
    pub fn stop_history_sharing(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        contact: &str,
    ) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !has_table(&tx, "device_feed_grants")?
            || tx.execute(
                "DELETE FROM device_feed_grants WHERE device=?1 AND contact=?2
             AND EXISTS(SELECT 1 FROM local_account WHERE account_id=?3)",
                params![device, contact, signer.account_id().to_wbg0_string()],
            )? != 1
        {
            return Err(invalid());
        }
        if self.local_approvals(&tx)?.contains(device) || Self::protected_approvals(&tx)? {
            self.update_link_permissions(&tx, None)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Check local configuration only. The original may have withdrawn access.
    ///
    /// # Errors
    /// Refuses a revoked or unconfirmed profile.
    pub fn history_sync_configured(&self, contact: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        confirmed(&conn)?;
        Ok(has_table(&conn, "device_feed_local")?
            && conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_feed_local WHERE contact=?1)",
                [contact],
                |row| row.get::<_, bool>(0),
            )?)
    }

    /// Stop future pulls locally while preserving already imported texts.
    ///
    /// # Errors
    /// Refuses a revoked profile or conversation without a local grant.
    pub fn disconnect_history(&self, contact: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        confirmed(&conn)?;
        if !has_table(&conn, "device_feed_local")?
            || conn.execute("DELETE FROM device_feed_local WHERE contact=?1", [contact])? != 1
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Save a numeric address alongside the current sharing grant, separately
    /// from any short-lived inbox. The original supplies only the relay key.
    ///
    /// # Errors
    /// Rejects revoked links, missing grants, wrong pins and unusable ports.
    pub fn remember_history_router(
        &self,
        contact: &str,
        address: SocketAddrV4,
        relay: [u8; 32],
    ) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        confirmed(&tx)?;
        if address.port() == 0 || !has_table(&tx, "device_feed_local")? {
            return Err(invalid());
        }
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_feed_routers(
                contact TEXT PRIMARY KEY REFERENCES device_feed_local(contact) ON DELETE CASCADE,
                address TEXT NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS device_feed_router_changed
            AFTER UPDATE ON device_feed_local
            WHEN OLD.grant_id<>NEW.grant_id OR OLD.relay<>NEW.relay OR OLD.owner<>NEW.owner BEGIN
                DELETE FROM device_feed_routers WHERE contact=OLD.contact;
            END;",
        )?;
        if tx.execute(
            "INSERT OR REPLACE INTO device_feed_routers(contact,address)
             SELECT contact,?3 FROM device_feed_local WHERE contact=?1 AND relay=?2",
            params![contact, relay, address.to_string()],
        )? != 1
        {
            return Err(invalid());
        }
        tx.commit()?;
        Ok(())
    }

    /// Group shared contacts by the same original endpoint and pinned router.
    /// Only contact IDs leave the vault. No saved network address is required.
    ///
    /// # Errors
    /// Refuses a revoked link or an unreadable or oversized directory.
    pub fn shared_history_groups(&self) -> Result<Vec<Vec<String>>> {
        self.shared_history_groups_matching(|_, _| true)
    }

    /// Suggest renewal only where each established inbox matches its own
    /// history grant. A shared router alone does not identify the desktop.
    /// The renewal transaction checks every grant again before sending.
    ///
    /// # Errors
    /// Refuses a revoked link or an unreadable or oversized directory.
    pub fn shared_renewal_groups(
        &self,
        inboxes: &InboxDirectory,
        renewals: &[PendingRenewal],
    ) -> Result<Vec<Vec<String>>> {
        self.shared_history_groups_matching(|id, relay| {
            inboxes.matching_inbox_until(id, relay).is_some()
                && !inboxes
                    .pending_replies
                    .iter()
                    .any(|item| item.contact == id)
                && !renewals.iter().any(|item| item.contact == id)
        })
    }

    fn shared_history_groups_matching(
        &self,
        include: impl Fn(&str, &[u8; 32]) -> bool,
    ) -> Result<Vec<Vec<String>>> {
        let conn = self.lock_conn()?;
        confirmed(&conn)?;
        if !has_table(&conn, "device_feed_local")? {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare(
            "SELECT contact,relay,owner FROM device_feed_local ORDER BY contact LIMIT ?1",
        )?;
        let mut rows = stmt.query([super::MAX_SAVED + 1])?;
        let mut routes = std::collections::BTreeMap::new();
        let mut count = 0;
        while let Some(row) = rows.next()? {
            count += 1;
            if count > super::MAX_SAVED {
                return Err(invalid());
            }
            let relay: [u8; 32] = row.get(1)?;
            let owner: [u8; 32] = row.get(2)?;
            let contact: String = row.get(0)?;
            if include(&contact, &relay) {
                let group: &mut Vec<String> = routes.entry((relay, owner)).or_default();
                group.push(contact);
            }
        }
        let mut groups: Vec<_> = routes.into_values().filter(|ids| ids.len() > 1).collect();
        groups.sort_unstable();
        Ok(groups)
    }

    /// Read local history addresses. Callers must apply current network policy.
    ///
    /// # Errors
    /// Rejects revoked links and inaccessible storage.
    pub fn history_routers(&self) -> Result<Vec<HistoryRouter>> {
        let conn = self.lock_conn()?;
        let device = confirmed(&conn)?.device;
        if !has_table(&conn, "device_feed_routers")? {
            return Ok(Vec::new());
        }
        let linked = has_table(&conn, "linked_renewal_history")?;
        let deadline = if linked {
            "(SELECT deadline FROM linked_renewal_history h
              JOIN linked_inbox_renewals USING(contact,device)
              WHERE h.contact=f.contact AND h.device=?1)"
        } else {
            "NULL"
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT contact,address,relay,{deadline} FROM device_feed_routers f
             JOIN device_feed_local USING(contact) ORDER BY contact LIMIT 128",
        ))?;
        let mut rows = if linked {
            stmt.query([device])?
        } else {
            stmt.query([])?
        };
        let mut hints = Vec::new();
        while let Some(row) = rows.next()? {
            hints.push(HistoryRouter {
                contact: row.get(0)?,
                address: row.get::<_, String>(1)?.parse().map_err(|_| invalid())?,
                relay: row.get(2)?,
                confirmation_until: row.get(3)?,
            });
        }
        Ok(hints)
    }

    /// Remove only this conversation's local history address.
    ///
    /// # Errors
    /// Rejects revoked links and inaccessible storage.
    pub fn forget_history_router(&self, contact: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        confirmed(&conn)?;
        if has_table(&conn, "device_feed_routers")? {
            conn.execute(
                "DELETE FROM device_feed_routers WHERE contact=?1",
                [contact],
            )?;
        }
        Ok(())
    }

    /// List the conversations explicitly shared on this router.
    ///
    /// # Errors
    /// Refuses a revoked or unconfirmed store.
    pub fn history_subscriptions(&self, relay: [u8; 32]) -> Result<Vec<Subscription>> {
        let conn = self.lock_conn()?;
        confirmed(&conn)?;
        if !has_table(&conn, "device_feed_local")? {
            return Ok(vec![]);
        }
        let mut query = conn.prepare(
            "SELECT contact,grant_id,owner FROM device_feed_local WHERE relay=?1 ORDER BY contact",
        )?;
        Ok(query
            .query_map([relay], |row| {
                Ok(Subscription {
                    contact: row.get(0)?,
                    grant: Grant {
                        id: row.get(1)?,
                        route: Route {
                            relay,
                            owner: row.get(2)?,
                        },
                    },
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Sign a single continuation bound to its checkpoint and return tunnel.
    ///
    /// # Errors
    /// Refuses a revoked device, forgotten conversation or unusable route.
    pub fn pull_history<'a>(
        &self,
        sub: &'a Subscription,
        hop: [u8; 32],
        now: u64,
        seal: impl FnOnce(&[u8; 32], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<(Pending<'a>, Vec<u8>)> {
        fresh(now, now)?;
        let conn = self.lock_conn()?;
        let link = confirmed(&conn)?;
        let cursor = sub.cursor(&conn)?;
        let secret = Zeroizing::new(random()?);
        let seed = Zeroizing::new(conn.query_row(
            "SELECT seed FROM device_link_target WHERE singleton=1",
            [],
            |r| r.get::<_, [u8; 32]>(0),
        )?);
        let mut raw = Zeroizing::new(
            [
                link.device.as_slice(),
                &public(&secret),
                &now.to_be_bytes(),
                &roster::pin(&conn, &link.device)?,
                &cursor,
                &sub.grant.id,
                &sub.grant.route.relay,
                &hop,
            ]
            .concat(),
        );
        let proof =
            SigningKey::from_bytes(&seed).sign(&[DOMAIN, link.account.as_bytes(), &raw].concat());
        raw.extend_from_slice(&proof.to_bytes());
        let wire = seal(&link.owner_route, &raw)?;
        Ok((
            Pending {
                subscription: sub,
                cursor,
                secret,
                issued: now,
                used: false,
                advanced: false,
            },
            wire,
        ))
    }

    /// Recheck the signed request, relay, grant, verification and device list
    /// inside the same transaction that exports each page.
    ///
    /// # Errors
    /// Refuses forged, mismatched, replayed or stale pulls. A revoked device
    /// can receive only its own signed withdrawal on a formerly shared route.
    pub fn answer_history_pull(
        &self,
        signer: &IdentityKeyPair,
        request: &Request,
        now: u64,
        seal: impl FnOnce(&[u8; 32], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let device = request.raw[..32].try_into().map_err(|_| invalid())?;
        self.seal_history(signer, &device, Selection::Automatic(request), now, seal)
    }

    /// Recheck the local link and checkpoint before retransmitting the
    /// same sealed request. This never issues a new request or extends it.
    ///
    /// # Errors
    /// Rejects a consumed or expired pull, a changed grant or cursor, or a
    /// link that is no longer confirmed.
    pub fn check_history_retry(&self, pending: &Pending<'_>, now: u64) -> Result<()> {
        fresh(pending.issued, now)?;
        if pending.used || now - pending.issued > MAX_AGE {
            return Err(invalid());
        }
        let conn = self.lock_conn()?;
        confirmed(&conn)?;
        if pending.subscription.cursor(&conn)? != pending.cursor {
            return Err(invalid());
        }
        Ok(())
    }

    /// Commit a signed page and device list atomically. Returns `None` only
    /// after locking the link with a verified owner withdrawal. A failed
    /// response cannot consume a request or advance a checkpoint.
    ///
    /// # Errors
    /// Rejects a changed grant, expired request, invalid signature, replay,
    /// stale device list or response for a different conversation.
    pub fn accept_history_pull(
        &self,
        pending: &mut Pending<'_>,
        now: u64,
        open: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>>,
    ) -> Result<Option<LinkedUpdate>> {
        fresh(pending.issued, now)?;
        if pending.used || now - pending.issued > MAX_AGE {
            return Err(invalid());
        }
        let bytes = Zeroizing::new(open(&pending.secret)?);
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let link = confirmed(&tx)?;
        let sub = pending.subscription;
        if sub.cursor(&tx)? != pending.cursor {
            return Err(invalid());
        }
        if bytes.starts_with(super::super::REVOKED_PREFIX.as_bytes()) {
            let notice = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
            Self::record_revocation(&tx, notice)?;
            let retained = self.retain_withdrawal(&tx, notice);
            tx.commit()?;
            pending.used = true;
            pending.secret.zeroize();
            retained?;
            return Ok(None);
        }
        let (roster, body) = accept_snapshot(&tx, &link, &pending.secret, pending.issued, &bytes)?;
        let page = body
            .strip_prefix(catchup::RESPONSE)
            .and_then(|b| b.strip_prefix(pending.cursor.as_slice()))
            .ok_or_else(invalid)?;
        let history = catchup::import(
            &tx,
            &link.account.to_wbg0_string(),
            &pending.cursor,
            page,
            catchup::PageSource::Tunnel,
        )?;
        if history.contact != sub.contact {
            return Err(invalid());
        }
        let advanced = sub.cursor(&tx)? != pending.cursor;
        // A manual continuation from this exact checkpoint can no longer
        // be imported. Checkpoint tokens are unique across saved chats.
        // Initial requests use zero and recent copies have no pending token.
        if advanced && catchup::pending(&tx)? == Some(pending.cursor) {
            catchup::cancel(&tx)?;
            tx.execute(
                "UPDATE device_link_history SET secret=NULL, issued=NULL WHERE singleton=1",
                [],
            )?;
        }
        super::note_synced_name(&tx, &history.contact)?;
        tx.commit()?;
        pending.advanced = advanced;
        pending.used = true;
        pending.secret.zeroize();
        Ok(Some(LinkedUpdate {
            roster,
            histories: vec![history],
            contacts_only: 0,
            copied_contacts: Vec::new(),
            kept_names: 0,
        }))
    }
}
