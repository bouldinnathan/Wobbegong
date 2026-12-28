//! Opt-in ordinary DM copies for a signed, expiring device grant.
//! The queue references existing messages. It never takes ownership of
//! the regular contact ratchet, primary outbox or primary receipt keys.
use super::super::{has_table, history};
use super::{
    Endpoint, FRAME, Handoff, InboxDuration, Packet, Result, Session, VaultDb, Window,
    expire_sessions, invalid, live, load_session, sync,
};
use crate::MessageRecord;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddrV4;
use wbg_crypto::{AccountId, IdentityKeyPair, decode_wbg0_cbor, encode_wbg0_cbor};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const LIMIT: usize = 8192;
const STOPPED: &[u8] = b"wbg.v0.device-inbox.stopped.v1\0";
const STOP_PREFIX: &str = "WBG-INBOX-STOPPED-1:";

// A missing entry, including on an older vault, always means 15 minutes.
// Keep the marker on invalidation so a replay cannot reset a revoked session.
// The issuance time prevents a later short grant inheriting the previous day.
// Keep the old marker format intact. An older client can never infer the
// extra setup interval from a previously approved 24-hour grant.
pub(super) fn ensure_windows(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS linked_inbox_days(
            contact TEXT NOT NULL, device BLOB NOT NULL, issued INTEGER NOT NULL,
            PRIMARY KEY(contact,device),
            FOREIGN KEY(contact,device) REFERENCES linked_text_sessions(contact,device) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS linked_inbox_days_with_setup(
            contact TEXT NOT NULL, device BLOB NOT NULL, issued INTEGER NOT NULL,
            PRIMARY KEY(contact,device),
            FOREIGN KEY(contact,device) REFERENCES linked_text_sessions(contact,device) ON DELETE CASCADE
        );",
    )?;
    Ok(())
}

pub(super) fn set_duration(
    conn: &Connection,
    contact: &str,
    device: &[u8; 32],
    window: Window,
) -> Result<()> {
    ensure_windows(conn)?;
    conn.execute(
        "DELETE FROM linked_inbox_days WHERE contact=?1 AND device=?2",
        params![contact, device],
    )?;
    conn.execute(
        "DELETE FROM linked_inbox_days_with_setup WHERE contact=?1 AND device=?2",
        params![contact, device],
    )?;
    let insert = match window.duration {
        InboxDuration::OneDay | InboxDuration::OneDayWithReplies => {
            "INSERT INTO linked_inbox_days VALUES (?1,?2,?3)"
        }
        InboxDuration::DayWithSetup | InboxDuration::DayWithSetupAndReplies => {
            "INSERT INTO linked_inbox_days_with_setup VALUES (?1,?2,?3)"
        }
        InboxDuration::Preview | InboxDuration::PreviewWithReplies => return Ok(()),
    };
    conn.execute(
        insert,
        params![
            contact,
            device,
            i64::try_from(window.issued).map_err(|_| invalid())?
        ],
    )?;
    Ok(())
}

pub(super) fn duration(
    conn: &Connection,
    contact: &str,
    device: &[u8; 32],
    issued: u64,
) -> Result<InboxDuration> {
    let issued = i64::try_from(issued).map_err(|_| invalid())?;
    if has_table(conn, "linked_inbox_days_with_setup")? && conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM linked_inbox_days_with_setup WHERE contact=?1 AND device=?2 AND issued=?3)",
        params![contact, device, issued], |r| r.get::<_, bool>(0),
    )? {
        Ok(InboxDuration::DayWithSetup)
    } else if has_table(conn, "linked_inbox_days")? && conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM linked_inbox_days WHERE contact=?1 AND device=?2 AND issued=?3)",
        params![contact, device, issued], |r| r.get::<_, bool>(0),
    )? {
        Ok(InboxDuration::OneDay)
    } else {
        Ok(InboxDuration::Preview)
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct Ordinary {
    id: String,
    pub(super) body: String,
    pub(super) sent_ms: u64,
}

fn ordinary_id(id: &str) -> bool {
    id.strip_prefix("dm-")
        .and_then(|s| s.split_once('-'))
        .is_some_and(|(seq, tail)| {
            seq.parse::<u64>().is_ok()
                && tail.len() == 8
                && tail.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

// The peer can deliver a copy while the original is offline. A subsequent
// deletion must reach that inbox even if no history page ever held the text.
// Day grants always require an inbox. Older preview grants without an
// explicit inbox marker cannot be distinguished from saved live chats.
pub(in crate::vault) fn record_deletion(conn: &Connection, id: &str) -> Result<()> {
    if !ordinary_id(id) || !has_table(conn, "device_sync_grants")? {
        return Ok(());
    }
    sync::grant_tables(conn)?;
    history::catchup::owner_tables(conn)?;
    conn.execute(
        "INSERT OR REPLACE INTO device_history_changes(device,contact,tag)
         SELECT DISTINCT g.device,g.contact,?2 FROM messages m
         JOIN device_sync_grants g ON g.contact=m.scope_id
         LEFT JOIN device_sync_preview_inboxes p USING(grant_id)
         LEFT JOIN device_sync_days d USING(grant_id)
         LEFT JOIN device_sync_days_with_setup s USING(grant_id)
         WHERE m.message_id=?1 AND m.scope_kind='dm' AND m.sender_id=m.scope_id
           AND m.deleted=0 AND m.attachments_json IN ('','[]') AND m.embed_json=''
           AND (m.edited_at_ms IS NOT NULL OR length(CAST(m.body AS BLOB)) BETWEEN 1 AND ?6)
           AND NOT EXISTS(SELECT 1 FROM dm_expirations WHERE message_id=?1)
           AND g.issued<=m.created_at_ms/1000
           AND m.created_at_ms/1000-g.issued < CASE
             WHEN s.grant_id IS NOT NULL THEN ?5
             WHEN d.grant_id IS NOT NULL THEN ?4
             WHEN p.grant_id IS NOT NULL THEN ?3 ELSE 0 END",
        params![
            id,
            blake3::hash(id.as_bytes()).as_bytes(),
            InboxDuration::Preview.sql_seconds()?,
            InboxDuration::OneDay.sql_seconds()?,
            InboxDuration::DayWithSetup.sql_seconds()?,
            i64::try_from(LIMIT).map_err(|_| invalid())?
        ],
    )?;
    Ok(())
}

impl Ordinary {
    pub(super) fn save(&self, exchange: &sync::Exchange<'_>) -> Result<bool> {
        exchange.window.check(self.sent_ms / 1000)?;
        if !ordinary_id(&self.id)
            || self.sent_ms / 1000 > exchange.time.as_secs()
            || self.body.trim().is_empty()
            || self.body.len() > LIMIT
        {
            return Err(invalid());
        }
        let contact = exchange.contact.to_wbg0_string();
        let tag = blake3::hash(self.id.as_bytes());
        // A signed owner snapshot may have already arrived with the same
        // text, a newer edit, or a deletion. Never replace its decision.
        if exchange.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM linked_inbox_seen WHERE contact=?1 AND tag=?2)",
            params![contact, tag.as_bytes()],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(false);
        }
        history::save_live(
            exchange.conn,
            &contact,
            &self.id,
            false,
            self.sent_ms,
            &self.body,
        )?;
        observed(exchange.conn, &contact, tag.as_bytes())?;
        Ok(true)
    }
}

/// A local deadline for a contact. This record alone never grants access.
#[derive(Serialize)]
pub struct InboxReminder {
    /// Verified contact for this approval, renewal or pending reply.
    pub contact: String,
    /// End of the applicable window in Unix seconds (exclusive).
    pub expires_at: i64,
}

/// An unfinished renewal. Older requests only recorded the final deadline.
#[derive(Serialize)]
pub struct PendingRenewal {
    pub contact: String,
    pub expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup: Option<RenewalSetup>,
    #[serde(skip)]
    batch: Option<[u8; 16]>,
}

impl PendingRenewal {
    /// Private resume may suggest the remaining members of one reviewed
    /// selection. Never return the local batch identifier or infer a match
    /// from equal deadlines. Each tunnel still checks its own request.
    pub fn confirmation_groups(pending: &[Self]) -> Vec<Vec<&str>> {
        let mut groups = BTreeMap::<_, Vec<&str>>::new();
        for entry in pending {
            if let Some(batch) = entry.batch {
                groups.entry(batch).or_default().push(&entry.contact);
            }
        }
        let mut groups: Vec<_> = groups.into_values().filter(|ids| ids.len() > 1).collect();
        groups.sort_unstable();
        groups
    }
}

/// Local guidance only. Acceptance and discard still check the signed request.
#[derive(Serialize)]
pub struct RenewalSetup {
    pub approve_by: i64,
    pub duration: InboxDuration,
    pub needs_reapproval: bool,
}

/// A shorter sharing approval can overlap a longer ordinary inbox approval.
#[derive(Serialize)]
pub struct ApprovedInbox {
    pub contact: String,
    pub expires_at: i64,
    /// Latest open request deadline, independent of the inbox lifetime.
    /// Retrying still requires the signed request and a fresh review.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_until: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_sharing_until: Option<i64>,
    /// Separate old records even if a newer, shorter approval overlaps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_list: Option<PreviousListApproval>,
}

#[derive(Serialize)]
pub struct PreviousListApproval {
    pub until: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_until: Option<i64>,
}

/// Owner-side approvals, independent of acceptance or delivery by the contact.
#[derive(Serialize)]
pub struct InboxApprovals {
    /// Local permission to issue new grants is missing.
    pub paused: bool,
    /// Latest unexpired approval per contact, earliest deadline first.
    pub approvals: Vec<ApprovedInbox>,
}

/// One enrolled device, including those with no current approval for a chat.
pub struct ChatInboxApproval {
    pub device: [u8; 32],
    pub paused: bool,
    pub approval: Option<ApprovedInbox>,
    /// Absent for an inbox-only review.
    pub history: Option<ChatHistoryPermission>,
}

#[derive(Serialize)]
pub struct ChatHistoryPermission {
    pub shared: bool,
    pub sync_requested: bool,
}

impl VaultDb {
    /// Review recorded inbox approvals for one enrolled device across all
    /// routers. Never read messages, pending requests or routing material.
    ///
    /// # Errors
    /// Rejects unknown or revoked devices, unreadable records or a list too
    /// large to display in full.
    pub fn owner_inbox_approvals(&self, device: &[u8; 32], now: u64) -> Result<InboxApprovals> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        if !Self::saved_approvals(&tx)?.contains(device) {
            return Err(invalid());
        }
        let paused = !self.local_approvals(&tx)?.contains(device);
        let approvals = Self::inbox_deadlines(&tx, device, now, None)?;
        Ok(InboxApprovals { paused, approvals })
    }

    /// Compare one chat across enrolled devices in a single read snapshot.
    ///
    /// # Errors
    /// Rejects a missing account, malformed device list or unreadable records.
    pub fn owner_chat_inbox_approvals(
        &self,
        contact: AccountId,
        now: u64,
    ) -> Result<Vec<ChatInboxApproval>> {
        self.chat_approvals(contact, now, false)
    }

    /// Review history permissions and inbox deadlines together, without
    /// reading messages, addresses or request contents.
    ///
    /// # Errors
    /// Rejects unreadable approvals, grants or device lists.
    pub fn owner_chat_access(
        &self,
        contact: AccountId,
        now: u64,
    ) -> Result<Vec<ChatInboxApproval>> {
        self.chat_approvals(contact, now, true)
    }

    fn chat_approvals(
        &self,
        contact: AccountId,
        now: u64,
        include_history: bool,
    ) -> Result<Vec<ChatInboxApproval>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let active = self.local_approvals(&tx)?;
        let contact = contact.to_wbg0_string();
        let history = include_history
            .then(|| Self::shared_history_by_device(&tx, &contact))
            .transpose()?;
        Self::saved_approvals(&tx)?
            .into_iter()
            .map(|device| {
                let approval = Self::inbox_deadlines(&tx, &device, now, Some(&contact))?.pop();
                Ok(ChatInboxApproval {
                    device,
                    paused: !active.contains(&device),
                    approval,
                    history: history.as_ref().map(|grants| ChatHistoryPermission {
                        shared: grants.contains_key(&device),
                        sync_requested: grants.get(&device).copied().unwrap_or(false),
                    }),
                })
            })
            .collect()
    }

    fn inbox_deadlines(
        tx: &Connection,
        device: &[u8; 32],
        now: u64,
        contact: Option<&str>,
    ) -> Result<Vec<ApprovedInbox>> {
        const MAX_CONTACTS: i64 = 128;
        let now = i64::try_from(now).map_err(|_| invalid())?;
        #[derive(Default)]
        struct Deadlines {
            access: i64,
            retry_until: Option<i64>,
            current: Option<i64>,
            previous: Option<i64>,
        }
        let mut latest = BTreeMap::<String, Deadlines>::new();
        // Older vaults may lack individual marker tables. An unmarked saved
        // session can be a private exchange and is not proof of inbox access.
        // Compare with the latest recorded list without issuing a new one.
        // A shared-reply request from an older roster cannot be approved
        // again. Its delivery window can still be relevant to this review.
        let (sharing_join, review_columns) = if has_table(tx, "device_sync_reply_inboxes")?
            && has_table(tx, "device_roster_changes")?
        {
            (
                "LEFT JOIN device_sync_reply_inboxes r ON r.grant_id=g.grant_id
                 LEFT JOIN (SELECT checkpoint FROM device_roster_changes
                            ORDER BY revision DESC LIMIT 1) latest ON 1",
                "MAX(CASE WHEN r.checkpoint=latest.checkpoint THEN g.issued + ?3 END),
                 MAX(CASE WHEN r.checkpoint<>latest.checkpoint THEN g.issued + ?3 END),
                 MAX(CASE WHEN r.grant_id IS NULL OR r.checkpoint=latest.checkpoint THEN g.issued END)",
            )
        } else {
            // Without roster data, report access but do not suggest a retry.
            ("", "NULL, NULL, NULL")
        };
        let request_window = i64::try_from(super::LIFETIME_SECONDS).map_err(|_| invalid())?;
        for (table, duration) in [
            ("device_sync_preview_inboxes", InboxDuration::Preview),
            ("device_sync_days", InboxDuration::OneDay),
            ("device_sync_days_with_setup", InboxDuration::DayWithSetup),
        ] {
            if !has_table(tx, table)? {
                continue;
            }
            let mut stmt = tx.prepare(&format!(
                "SELECT g.contact, MAX(g.issued) + ?3, {review_columns} FROM device_sync_grants g
                 JOIN {table} USING(grant_id) {sharing_join}
                 WHERE g.device=?1 AND g.issued>0 AND g.issued<=?2 AND g.issued>?2-?3
                 AND (?5 IS NULL OR g.contact=?5)
                 GROUP BY g.contact LIMIT ?4"
            ))?;
            let mut rows = stmt.query(params![
                device,
                now,
                duration.sql_seconds()?,
                MAX_CONTACTS + 1,
                contact
            ])?;
            while let Some(row) = rows.next()? {
                let ends = latest.entry(row.get(0)?).or_default();
                ends.access = ends.access.max(row.get(1)?);
                ends.current = ends.current.max(row.get(2)?);
                ends.previous = ends.previous.max(row.get(3)?);
                if let Some(issued) = row.get::<_, Option<i64>>(4)? {
                    let deadline = issued.checked_add(request_window).ok_or_else(invalid)?;
                    if deadline > now {
                        ends.retry_until = ends.retry_until.max(Some(deadline));
                    }
                }
                if i64::try_from(latest.len()).map_err(|_| invalid())? > MAX_CONTACTS {
                    return Err(invalid());
                }
            }
        }
        let mut approvals: Vec<_> = latest
            .into_iter()
            .map(|(contact, ends)| ApprovedInbox {
                contact,
                expires_at: ends.access,
                retry_until: ends.retry_until,
                reply_sharing_until: ends.current.max(ends.previous),
                previous_list: ends.previous.map(|until| PreviousListApproval {
                    until,
                    current_until: ends.current,
                }),
            })
            .collect();
        approvals.sort_by_key(|item| item.expires_at);
        Ok(approvals)
    }
}

/// Unresolved replies grouped by contact. Never exposes a message or receipt tag.
#[derive(Serialize)]
pub struct ExpiredInboxReplies {
    pub contact: String,
    /// Most recent end of access among this contact's unresolved replies.
    pub expires_at: i64,
    pub count: i64,
}

/// A new request alone cannot tell us whether the contact accepted it.
/// A replacement enters the active session only after verified confirmation.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InboxSetup {
    Requested {
        approve_by: u64,
        duration: InboxDuration,
        shared_route: bool,
    },
    Renewed {
        shared_route: bool,
    },
}

fn shares_history_route(conn: &Connection, contact: &str, relay: [u8; 32]) -> Result<bool> {
    Ok(has_table(conn, "device_feed_local")?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_feed_local WHERE contact=?1 AND relay=?2)",
            params![contact, relay],
            |row| row.get(0),
        )?)
}

pub(super) fn setup_hint(
    conn: &Connection,
    link: &history::Confirmed,
    contact: &str,
    window: Window,
    request: &[u8],
    relay: [u8; 32],
) -> Result<InboxSetup> {
    let peer = AccountId::from_wbg0_string(contact).map_err(|_| invalid())?;
    let offer = super::parse_request(request, link.account, peer, &link.device)?;
    if offer.issued != window.issued
        || offer.duration != window.duration
        || !offer
            .live
            .is_some_and(|route| route.inbox && route.save && route.relay == relay)
    {
        return Err(invalid());
    }
    // A confirmed successor may still be waiting for the contact's
    // first setup packet. Recheck the current history grant on reopen.
    let shared_route = shares_history_route(conn, contact, relay)?;
    Ok(if offer.replaces.is_some() {
        InboxSetup::Renewed { shared_route }
    } else {
        InboxSetup::Requested {
            duration: offer.duration,
            shared_route,
            approve_by: offer
                .issued
                .checked_add(super::LIFETIME_SECONDS)
                .ok_or_else(invalid)?,
        }
    })
}

/// Local session metadata. Establishment does not authorize a send or renewal.
#[derive(Serialize)]
pub struct InboxAccess {
    pub contact: String,
    pub expires_at: i64,
    pub established: bool,
    // Compare against allowed router shortcuts locally. The directory
    // response must never disclose an inbox pin or a tunnel endpoint.
    #[serde(skip)]
    relay: [u8; 32],
    #[serde(skip)]
    copy_review: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub share_replies: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub needs_reapproval: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup: Option<InboxSetup>,
}

/// Private queue summary. Only the first reply can already be in flight.
#[derive(Serialize)]
pub struct PendingReplies {
    pub contact: String,
    pub expires_at: i64,
    pub reply_count: usize,
    pub first_unsent: bool,
}

/// Access windows and unconfirmed replies from the same bounded session scan.
#[derive(Default)]
pub struct InboxDirectory {
    pub access: Vec<InboxAccess>,
    /// Waiting contacts sharing a verified inbox pin. No addresses or keys.
    pub setup_checks: Vec<Vec<String>>,
    pub pending_replies: Vec<PendingReplies>,
    pub closed: Vec<InboxReminder>,
}

impl InboxDirectory {
    /// Private receive-only suggestions for established inboxes. Group by the
    /// session pin even if the user never saved an address. Expose only IDs.
    pub fn receive_groups(&self, renewals: &[PendingRenewal]) -> Vec<Vec<&str>> {
        let mut groups = BTreeMap::<_, Vec<&str>>::new();
        for entry in &self.access {
            if entry.established && !renewals.iter().any(|item| item.contact == entry.contact) {
                groups.entry(entry.relay).or_default().push(&entry.contact);
            }
        }
        let mut groups: Vec<_> = groups.into_values().filter(|ids| ids.len() > 1).collect();
        groups.sort_unstable();
        groups
    }

    /// Let a successfully established inbox rejoin an earlier receive group
    /// after restart. Return one active contact per matching key, even when
    /// no address was saved. This does not make a waiting inbox ready.
    pub fn setup_receive_sources<'a>(
        &'a self,
        renewals: &[PendingRenewal],
    ) -> BTreeMap<&'a str, &'a str> {
        let current = |entry: &&InboxAccess| {
            !entry.needs_reapproval && !renewals.iter().any(|r| r.contact == entry.contact)
        };
        let mut ready = BTreeMap::<_, &InboxAccess>::new();
        for entry in self.access.iter().filter(current).filter(|e| e.established) {
            // Prefer the match that remains usable longest.
            let source = ready.entry(entry.relay).or_insert(entry);
            if entry.expires_at > source.expires_at {
                *source = entry;
            }
        }
        self.access
            .iter()
            .filter(current)
            .filter(|e| !e.established && e.setup.is_some())
            .filter_map(|e| {
                let source = ready.get(&e.relay)?;
                Some((e.contact.as_str(), source.contact.as_str()))
            })
            .collect()
    }

    /// Suggest a confirmed inbox's saved address for unfinished private
    /// requests on the same pin. Only the private client's policy-approved
    /// hints participate. Never choose between conflicting addresses.
    pub fn setup_router_sources<'a>(
        &self,
        routers: impl IntoIterator<Item = &'a InboxRouter>,
        renewals: &[PendingRenewal],
    ) -> BTreeMap<&str, &'a str> {
        let current = |item: &InboxAccess| {
            !item.needs_reapproval && !renewals.iter().any(|r| r.contact == item.contact)
        };
        let mut sources = BTreeMap::<_, Option<&InboxRouter>>::new();
        for hint in routers {
            if !self.access.iter().any(|item| {
                item.contact == hint.contact
                    && item.established
                    && current(item)
                    && item.relay == hint.relay
                    && u64::try_from(item.expires_at) == Ok(hint.expires_at)
            }) {
                continue;
            }
            sources
                .entry(hint.relay)
                .and_modify(|source| {
                    if source.is_some_and(|other| other.address != hint.address) {
                        *source = None;
                    }
                })
                .or_insert(Some(hint));
        }
        let mut matches = BTreeMap::new();
        for item in &self.access {
            if !item.established
                && current(item)
                && matches!(
                    item.setup,
                    Some(InboxSetup::Requested {
                        shared_route: false,
                        ..
                    })
                )
                && let Some(Some(source)) = sources.get(&item.relay)
            {
                matches.insert(item.contact.as_str(), source.contact.as_str());
            }
        }
        matches
    }

    /// Return only reminders bound to the private launcher's pinned router.
    pub fn copy_reviews(&self, relay: &[u8; 32]) -> Vec<&str> {
        self.access
            .iter()
            .filter(|entry| {
                entry.copy_review
                    && entry.established
                    && !entry.needs_reapproval
                    && entry.relay == *relay
            })
            .map(|entry| entry.contact.as_str())
            .collect()
    }

    /// Match an established inbox to a history router. Queued replies do
    /// not prevent receive-only checks. Renewal enforces its own limits.
    pub fn matching_inbox_until(&self, contact: &str, relay: &[u8; 32]) -> Option<i64> {
        self.access
            .iter()
            .find(|entry| entry.contact == contact && entry.established && entry.relay == *relay)
            .map(|entry| entry.expires_at)
    }
}

// Invalidation keeps the original window for replay protection. Show that
// wait only on saved conversations, never resurrect a forgotten contact.
fn closed_inboxes(
    conn: &Connection,
    device: &[u8; 32],
    clock: i64,
    contact: Option<&str>,
) -> Result<Vec<InboxReminder>> {
    if !has_table(conn, "device_link_conversations")? || !has_table(conn, "linked_text_sessions")? {
        return Ok(Vec::new());
    }
    ensure_windows(conn)?;
    let mut stmt = conn.prepare(
        "SELECT s.contact,s.issued + CASE WHEN extra.issued IS NOT NULL THEN ?4
                WHEN day.issued IS NOT NULL THEN ?5 ELSE ?6 END AS deadline
         FROM linked_text_sessions s JOIN device_link_conversations c USING(contact)
         LEFT JOIN linked_inbox_days_with_setup extra USING(contact,device,issued)
         LEFT JOIN linked_inbox_days day USING(contact,device,issued)
         WHERE s.device=?1 AND s.state IS NULL AND s.issued<=?2 AND s.observed<=?2
           AND (?3 IS NULL OR s.contact=?3) AND deadline>?2
         ORDER BY deadline,s.contact LIMIT 128",
    )?;
    let rows = stmt.query_map(
        params![
            device,
            clock,
            contact,
            InboxDuration::DayWithSetup.sql_seconds()?,
            InboxDuration::OneDay.sql_seconds()?,
            InboxDuration::Preview.sql_seconds()?
        ],
        |row| {
            Ok(InboxReminder {
                contact: row.get(0)?,
                expires_at: row.get(1)?,
            })
        },
    )?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

// The outgoing note just installed the exact receipt tag in this transaction.
// Replacement moves an unresolved tag and deadline out of the live slot.
// Neither the packet nor its contents belong in the expiry summary.
pub(super) fn track_reply(exchange: &sync::Exchange<'_>) -> Result<()> {
    let window = exchange.window;
    let expires = i64::try_from(window.issued)
        .map_err(|_| invalid())?
        .checked_add(window.duration.sql_seconds()?)
        .ok_or_else(invalid)?;
    exchange.conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS linked_inbox_reply_deadlines(
            contact TEXT PRIMARY KEY REFERENCES device_history_waiting(contact) ON DELETE CASCADE,
            expires INTEGER NOT NULL
        )",
    )?;
    exchange.conn.execute(
        "INSERT INTO linked_inbox_reply_deadlines(contact,expires) VALUES(?1,?2)",
        params![exchange.contact.to_wbg0_string(), expires],
    )?;
    Ok(())
}

/// Local address hint for a single approved inbox. It never grants access.
pub struct InboxRouter {
    pub contact: String,
    pub address: SocketAddrV4,
    pub relay: [u8; 32],
    pub expires_at: u64,
    /// The local history grant uses this same router key. Advisory only.
    pub shared_route: bool,
}

fn established_inbox_window(
    conn: &Connection,
    contact: &str,
    device: &[u8; 32],
    relay: [u8; 32],
    now: u64,
) -> Result<Option<std::ops::Range<u64>>> {
    let Some((window, session)) = load_session(conn, contact, device, now)? else {
        return Ok(None);
    };
    if !session
        .live
        .as_ref()
        .is_some_and(|s| s.save && s.inbox && s.remote.is_some() && s.relay == relay)
    {
        return Ok(None);
    }
    let expires_at = window
        .issued
        .checked_add(window.duration.seconds())
        .ok_or_else(invalid)?;
    Ok(Some(window.issued..expires_at))
}

impl VaultDb {
    /// Check one saved history address against a live inbox without polling,
    /// advancing its clock or releasing any queued reply. A pending renewal
    /// has a separate confirmation flow.
    ///
    /// # Errors
    /// Rejects revoked links, clock rollback and unreadable session storage.
    pub fn saved_history_inbox_until(
        &self,
        contact: &str,
        address: SocketAddrV4,
        relay: [u8; 32],
        now: u64,
    ) -> Result<Option<u64>> {
        self.inbox_route_until(contact, Some(address), relay, now)
    }

    /// Match a supplied router key to one established local inbox. This
    /// neither verifies a history address nor authorizes a send.
    ///
    /// # Errors
    /// Rejects revoked links, clock rollback and unreadable session storage.
    pub fn pinned_inbox_until(
        &self,
        contact: &str,
        relay: [u8; 32],
        now: u64,
    ) -> Result<Option<u64>> {
        self.inbox_route_until(contact, None, relay, now)
    }

    fn inbox_route_until(
        &self,
        contact: &str,
        history_address: Option<SocketAddrV4>,
        relay: [u8; 32],
        now: u64,
    ) -> Result<Option<u64>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let device = history::confirmed(&tx)?.device;
        if !has_table(&tx, "linked_inbox_local")? {
            return Ok(None);
        }
        let present = if let Some(address) = history_address {
            has_table(&tx, "device_feed_routers")?
                && tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM device_feed_routers
                     JOIN device_feed_local USING(contact) JOIN linked_inbox_local USING(contact)
                     WHERE contact=?1 AND address=?2 AND relay=?3)",
                    params![contact, address.to_string(), relay],
                    |row| row.get::<_, bool>(0),
                )?
        } else {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM linked_inbox_local WHERE contact=?1)",
                [contact],
                |row| row.get::<_, bool>(0),
            )?
        };
        if !present {
            return Ok(None);
        }
        if has_table(&tx, "linked_inbox_renewals")?
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM linked_inbox_renewals
                 WHERE contact=?1 AND device=?2 AND deadline>?3)",
                params![contact, device, i64::try_from(now).map_err(|_| invalid())?],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Ok(None);
        }
        Ok(established_inbox_window(&tx, contact, &device, relay, now)?.map(|window| window.end))
    }

    /// Remember the numeric address chosen for a confirmed inbox, only until
    /// this grant ends. The caller enforces its network policy on every use.
    ///
    /// # Errors
    /// Refuses an unconfirmed, expired, revoked or differently pinned session.
    pub fn remember_inbox_router(
        &self,
        contact: &str,
        address: SocketAddrV4,
        relay: [u8; 32],
        now: u64,
    ) -> Result<u64> {
        self.remember_inbox_router_with_hint(contact, address, relay, now)
            .map(|hint| hint.expires_at)
    }

    /// Save the inbox address and return its local hint from the same transaction.
    /// A matching history key suggests an address only. Each pull checks the grant.
    ///
    /// # Errors
    /// Refuses an unconfirmed, expired, revoked or differently pinned session.
    pub fn remember_inbox_router_with_hint(
        &self,
        contact: &str,
        address: SocketAddrV4,
        relay: [u8; 32],
        now: u64,
    ) -> Result<InboxRouter> {
        if address.port() == 0 || relay == [0; 32] {
            return Err(invalid());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let device = history::confirmed(&tx)?.device;
        let window =
            established_inbox_window(&tx, contact, &device, relay, now)?.ok_or_else(invalid)?;
        let expires_at = window.end;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS linked_inbox_routers(
                contact TEXT PRIMARY KEY REFERENCES linked_inbox_local(contact) ON DELETE CASCADE,
                device BLOB NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL,
                address TEXT NOT NULL, relay BLOB NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS linked_router_renewal AFTER UPDATE OF issued ON linked_text_sessions
            WHEN OLD.issued<>NEW.issued BEGIN
                DELETE FROM linked_inbox_routers WHERE contact=OLD.contact AND device=OLD.device;
            END;",
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO linked_inbox_routers VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                contact,
                device,
                i64::try_from(window.start).map_err(|_| invalid())?,
                i64::try_from(expires_at).map_err(|_| invalid())?,
                address.to_string(),
                relay
            ],
        )?;
        // History is optional. If its match cannot be established, keep the
        // verified inbox address without offering it for history.
        let shared_route = shares_history_route(&tx, contact, relay).unwrap_or(false);
        tx.commit()?;
        Ok(InboxRouter {
            contact: contact.to_owned(),
            address,
            relay,
            expires_at,
            shared_route,
        })
    }

    /// Read local hints without opening a tunnel or advancing the session.
    ///
    /// # Errors
    /// Rejects a revoked link or inaccessible storage.
    pub fn inbox_routers(&self, now: u64) -> Result<Vec<InboxRouter>> {
        let conn = self.lock_conn()?;
        let device = history::confirmed(&conn)?.device;
        if !has_table(&conn, "linked_inbox_routers")? {
            return Ok(Vec::new());
        }
        // The same contact may use different routers for history and
        // delivery. Compare the keys here without exposing another address.
        let shared = if has_table(&conn, "device_feed_local")? {
            "EXISTS(SELECT 1 FROM device_feed_local f WHERE f.contact=h.contact AND f.relay=h.relay)"
        } else {
            "0"
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT h.contact,h.address,h.relay,h.expires,{shared} FROM linked_inbox_routers h
             JOIN linked_text_sessions s USING(contact,device,issued)
             WHERE h.device=?1 AND s.state IS NOT NULL AND s.observed<=?2
             AND h.issued<=?2 AND h.expires>?2 ORDER BY h.issued DESC,h.contact LIMIT 128",
        ))?;
        let mut rows = stmt.query(params![device, i64::try_from(now).map_err(|_| invalid())?])?;
        let mut hints = Vec::new();
        while let Some(row) = rows.next()? {
            let contact: String = row.get(0)?;
            let address = row.get::<_, String>(1)?.parse().map_err(|_| invalid())?;
            let relay = row.get(2)?;
            let expires_at = u64::try_from(row.get::<_, i64>(3)?).map_err(|_| invalid())?;
            hints.push(InboxRouter {
                contact,
                address,
                relay,
                expires_at,
                shared_route: row.get(4)?,
            });
        }
        Ok(hints)
    }

    /// Forget a local address without changing the inbox or its permission.
    ///
    /// # Errors
    /// Rejects a revoked link or inaccessible storage.
    pub fn forget_inbox_router(&self, contact: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        history::confirmed(&conn)?;
        if has_table(&conn, "linked_inbox_routers")? {
            conn.execute(
                "DELETE FROM linked_inbox_routers WHERE contact=?1",
                [contact],
            )?;
        }
        Ok(())
    }
}

/// Local display hints for one saved chat. Every operation still checks
/// the grant, the selected router and the live session independently.
#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SavedInbox {
    Unconfigured,
    Closed {
        expires_at: u64,
    },
    Waiting {
        expires_at: u64,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        share_replies: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        needs_reapproval: bool,
        setup: InboxSetup,
    },
    Ready {
        expires_at: u64,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        share_replies: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        needs_reapproval: bool,
    },
    Pending {
        expires_at: u64,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        share_replies: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        needs_reapproval: bool,
        reply_count: usize,
        first_unsent: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        setup: Option<InboxSetup>,
    },
    Renewing {
        expires_at: u64,
    },
}

impl VaultDb {
    /// Read one linked device's inbox without polling or advancing its session.
    ///
    /// # Errors
    /// Rejects revoked links, clock rollback and invalid session storage.
    pub fn saved_inbox(&self, contact: &str, now: u64) -> Result<SavedInbox> {
        let conn = self.lock_conn()?;
        let link = history::confirmed(&conn)?;
        Self::saved_inbox_on(&conn, &link, contact, now)
    }

    pub(in crate::vault::device_link) fn saved_inbox_on(
        conn: &Connection,
        link: &history::Confirmed,
        contact: &str,
        now: u64,
    ) -> Result<SavedInbox> {
        let device = link.device;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        // A renewal can outlive the old inbox and its local picker entry.
        if has_table(conn, "linked_inbox_renewals")?
            && let Some((deadline, valid_time)) = conn
                .query_row(
                    "SELECT r.deadline,s.issued<=?3 AND s.observed<=?3 FROM linked_inbox_renewals r
                     JOIN linked_text_sessions s USING(contact,device)
                     WHERE r.contact=?1 AND r.device=?2 AND r.deadline>?3",
                    params![contact, device, clock],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?)),
                )
                .optional()?
        {
            if !valid_time {
                return Err(invalid());
            }
            return Ok(SavedInbox::Renewing {
                expires_at: u64::try_from(deadline).map_err(|_| invalid())?,
            });
        }
        if !has_table(conn, "linked_inbox_local")?
            || !conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM linked_inbox_local WHERE contact=?1)",
                [contact],
                |r| r.get::<_, bool>(0),
            )?
        {
            if let Some(closed) = closed_inboxes(conn, &device, clock, Some(contact))?.first() {
                return Ok(SavedInbox::Closed {
                    expires_at: u64::try_from(closed.expires_at).map_err(|_| invalid())?,
                });
            }
            return Ok(SavedInbox::Unconfigured);
        }
        let Some((window, session)) = load_session(conn, contact, &device, now)? else {
            return Ok(SavedInbox::Unconfigured);
        };
        let live = session
            .live
            .as_ref()
            .filter(|s| s.inbox && s.save)
            .ok_or_else(invalid)?;
        let expires_at = window
            .issued
            .checked_add(window.duration.seconds())
            .ok_or_else(invalid)?;
        // Renewal can retain a local draft before the successor has a
        // remote endpoint. A queue alone says nothing about setup.
        let setup = if live.remote.is_none() {
            Some(setup_hint(
                conn,
                link,
                contact,
                window,
                &session.request,
                live.relay,
            )?)
        } else {
            None
        };
        let share_replies = window.duration.shares_replies();
        let needs_reapproval =
            share_replies && session.reply_checkpoint != Some(super::roster::pin(conn, &device)?);
        Ok(if live.first_unsent() || !session.last_sent.is_empty() {
            SavedInbox::Pending {
                expires_at,
                share_replies,
                needs_reapproval,
                reply_count: live.queued_count(),
                first_unsent: live.first_unsent(),
                setup,
            }
        } else if let Some(setup) = setup {
            SavedInbox::Waiting {
                expires_at,
                share_replies,
                needs_reapproval,
                setup,
            }
        } else {
            SavedInbox::Ready {
                expires_at,
                share_replies,
                needs_reapproval,
            }
        })
    }

    /// Replies still unconfirmed when their inbox access expired.
    ///
    /// # Errors
    /// Rejects revoked links and inaccessible storage.
    pub fn expired_inbox_replies(&self, now: u64) -> Result<Vec<ExpiredInboxReplies>> {
        let conn = self.lock_conn()?;
        history::confirmed(&conn)?;
        if !has_table(&conn, "linked_inbox_reply_deadlines")? {
            return Ok(Vec::new());
        }
        expire_sessions(&conn, now)?;
        // Older vaults have only the current receipt slot. Group before
        // limiting the result so one contact cannot displace another.
        let sql = if has_table(&conn, "device_history_unconfirmed")? {
            "SELECT contact,MAX(expires),COUNT(*) FROM (
                SELECT contact,expires FROM linked_inbox_reply_deadlines WHERE expires<=?1
                UNION ALL
                SELECT contact,expires FROM device_history_unconfirmed WHERE expires<=?1
             ) GROUP BY contact ORDER BY MAX(expires) DESC,contact LIMIT 128"
        } else {
            "SELECT contact,expires,1 FROM linked_inbox_reply_deadlines
             WHERE expires<=?1 ORDER BY expires DESC,contact LIMIT 128"
        };
        let mut stmt = conn.prepare(sql)?;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        let rows = stmt.query_map([clock], |row| {
            Ok(ExpiredInboxReplies {
                contact: row.get(0)?,
                expires_at: row.get(1)?,
                count: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Return only deadlines and contact IDs for unacknowledged inbox replies.
    /// Read the committed session, without polling, retrying or advancing it.
    ///
    /// # Errors
    /// Rejects revoked links, malformed sessions and inaccessible storage.
    pub fn pending_inbox_replies(&self, now: u64) -> Result<Vec<InboxReminder>> {
        Ok(self
            .linked_inbox_directory(now)?
            .pending_replies
            .into_iter()
            .map(|item| InboxReminder {
                contact: item.contact,
                expires_at: item.expires_at,
            })
            .collect())
    }

    /// List live inbox deadlines without polling, reading message bodies or
    /// returning any saved routes. Pending renewals are listed separately.
    ///
    /// # Errors
    /// Rejects revoked links, malformed sessions and inaccessible storage.
    pub fn linked_inbox_directory(&self, now: u64) -> Result<InboxDirectory> {
        // A verified setup packet or incoming text binds the remote endpoint.
        // Only its presence matters here. Never copy its value into the result.
        #[derive(Deserialize)]
        struct Route {
            relay: [u8; 32],
            remote: Option<serde::de::IgnoredAny>,
            pending: Option<serde::de::IgnoredAny>,
            #[serde(default)]
            followups: Vec<serde::de::IgnoredAny>,
            #[serde(default)]
            copy_review: bool,
            inbox: bool,
            save: bool,
        }
        #[derive(Deserialize, ZeroizeOnDrop)]
        struct Retry {
            #[serde(default)]
            reply_checkpoint: Option<[u8; 32]>,
            #[serde(default)]
            #[zeroize(skip)]
            reply_duration: Option<InboxDuration>,
            request: Vec<u8>,
            last_sent: Vec<u8>,
            #[zeroize(skip)]
            live: Route,
        }
        let conn = self.lock_conn()?;
        let link = history::confirmed(&conn)?;
        let device = link.device;
        let mut directory = InboxDirectory::default();
        let mut waiting = BTreeMap::<[u8; 32], Vec<String>>::new();
        if !has_table(&conn, "linked_inbox_local")? {
            return Ok(directory);
        }
        expire_sessions(&conn, now)?;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        directory.closed = closed_inboxes(&conn, &device, clock, None)?;
        let mut current_list = None;
        let mut stmt = conn.prepare(
            "SELECT s.contact,s.issued,s.state,extra.issued IS NOT NULL,day.issued IS NOT NULL
             FROM linked_text_sessions s
             JOIN linked_inbox_local USING(contact)
             LEFT JOIN linked_inbox_days_with_setup extra USING(contact,device,issued)
             LEFT JOIN linked_inbox_days day USING(contact,device,issued)
             WHERE s.device=?1 AND s.state IS NOT NULL AND s.issued<=?2 AND s.observed<=?2
             ORDER BY s.issued DESC,s.contact LIMIT 128",
        )?;
        let mut rows = stmt.query(params![device, clock])?;
        while let Some(row) = rows.next()? {
            let state = row.get_ref(2)?.as_blob().map_err(|_| invalid())?;
            let retry: Retry = decode_wbg0_cbor(state).map_err(|_| invalid())?;
            if !retry.live.inbox || !retry.live.save {
                return Err(invalid());
            }
            let contact: String = row.get(0)?;
            let issued: i64 = row.get(1)?;
            let window = if row.get::<_, bool>(3)? {
                InboxDuration::DayWithSetup
            } else if row.get::<_, bool>(4)? {
                InboxDuration::OneDay
            } else {
                InboxDuration::Preview
            };
            let window = window.restore(retry.reply_checkpoint.is_some(), retry.reply_duration)?;
            let expires_at = issued
                .checked_add(window.sql_seconds()?)
                .ok_or_else(invalid)?;
            if retry.live.pending.is_some() || !retry.last_sent.is_empty() {
                // The head has a saved packet only after release for sending.
                // Follow-ups are always drafts. Ignore all their contents.
                directory.pending_replies.push(PendingReplies {
                    contact: contact.clone(),
                    expires_at,
                    reply_count: 1 + retry.live.followups.len(),
                    first_unsent: retry.last_sent.is_empty(),
                });
            }
            let established = retry.live.remote.is_some();
            let setup = if established {
                None
            } else {
                let window = Window {
                    issued: u64::try_from(issued).map_err(|_| invalid())?,
                    duration: window,
                };
                let setup = setup_hint(
                    &conn,
                    &link,
                    &contact,
                    window,
                    &retry.request,
                    retry.live.relay,
                )?;
                // This group is only for receive-only review. A carried
                // draft must not prevent its new inbox from getting setup.
                waiting
                    .entry(retry.live.relay)
                    .or_default()
                    .push(contact.clone());
                Some(setup)
            };
            if retry.reply_checkpoint.is_some() && current_list.is_none() {
                current_list = Some(super::roster::pin(&conn, &device)?);
            }
            directory.access.push(InboxAccess {
                contact,
                expires_at,
                established,
                relay: retry.live.relay,
                copy_review: retry.live.copy_review,
                share_replies: window.shares_replies(),
                needs_reapproval: retry.reply_checkpoint.is_some()
                    && retry.reply_checkpoint != current_list,
                setup,
            });
        }
        directory.setup_checks = waiting.into_values().filter(|ids| ids.len() > 1).collect();
        directory
            .pending_replies
            .sort_by_key(|item| item.expires_at);
        Ok(directory)
    }

    /// List unfinished renewals separately from inboxes eligible for polling.
    /// The old session and its picker entry can expire before confirmation.
    /// Never load the draft, router or session keys for display.
    ///
    /// # Errors
    /// Rejects revoked links and inaccessible storage.
    pub fn pending_inbox_renewals(&self, now: u64) -> Result<Vec<PendingRenewal>> {
        let conn = self.lock_conn()?;
        let device = history::confirmed(&conn)?.device;
        if !has_table(&conn, "linked_inbox_renewals")? {
            return Ok(Vec::new());
        }
        expire_sessions(&conn, now)?;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        let (columns, join) = if has_table(&conn, "linked_inbox_renewal_setup")? {
            (
                "h.duration,h.reply_checkpoint",
                "LEFT JOIN linked_inbox_renewal_setup h ON h.contact=r.contact AND h.device=r.device",
            )
        } else {
            ("NULL,NULL", "")
        };
        let (batch, membership) = if has_table(&conn, "linked_renewal_groups")? {
            (
                "g.batch",
                "LEFT JOIN linked_renewal_groups g ON g.contact=r.contact AND g.device=r.device",
            )
        } else {
            ("NULL", "")
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT r.contact,r.deadline,{columns},{batch} FROM linked_inbox_renewals r
             JOIN linked_text_sessions s ON s.contact=r.contact AND s.device=r.device
             {join} {membership}
             WHERE r.device=?1 AND r.deadline>?2 AND s.issued<=?2 AND s.observed<=?2
             ORDER BY r.deadline,r.contact LIMIT 128",
        ))?;
        let mut rows = stmt.query(params![device, clock])?;
        let mut pending = Vec::new();
        let mut current_list = None;
        while let Some(row) = rows.next()? {
            let expires_at: i64 = row.get(1)?;
            let setup = if let Some(encoded) = row.get::<_, Option<Vec<u8>>>(2)? {
                let duration: InboxDuration = decode_wbg0_cbor(&encoded).map_err(|_| invalid())?;
                let checkpoint = row.get::<_, Option<[u8; 32]>>(3)?;
                let issued = expires_at
                    .checked_sub(duration.sql_seconds()?)
                    .ok_or_else(invalid)?;
                if duration.shares_replies() != checkpoint.is_some()
                    || issued <= 0
                    || issued > clock
                {
                    return Err(invalid());
                }
                let approve_by = issued
                    .checked_add(InboxDuration::Preview.sql_seconds()?)
                    .ok_or_else(invalid)?;
                if checkpoint.is_some() && current_list.is_none() {
                    current_list = Some(super::roster::pin(&conn, &device)?);
                }
                Some(RenewalSetup {
                    approve_by,
                    duration,
                    needs_reapproval: checkpoint.is_some() && checkpoint != current_list,
                })
            } else {
                None
            };
            pending.push(PendingRenewal {
                contact: row.get(0)?,
                expires_at,
                setup,
                batch: row.get(4)?,
            });
        }
        Ok(pending)
    }

    /// Local picker entries only. A request awaiting its first text also
    /// needs to be selectable. No session, route or message is returned.
    /// Each check must still validate the contact, grant and router pin.
    ///
    /// # Errors
    /// Rejects revoked links and inaccessible storage.
    pub fn linked_inbox_contacts(&self, now: u64) -> Result<Vec<String>> {
        let conn = self.lock_conn()?;
        let device = history::confirmed(&conn)?.device;
        if !has_table(&conn, "linked_inbox_local")? {
            return Ok(Vec::new());
        }
        expire_sessions(&conn, now)?;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        let mut stmt = conn.prepare(
            "SELECT s.contact FROM linked_text_sessions s
             JOIN linked_inbox_local i ON i.contact=s.contact
             WHERE s.device=?1 AND s.state IS NOT NULL AND s.issued<=?2 AND s.observed<=?2
             ORDER BY s.issued DESC,s.contact LIMIT 128",
        )?;
        Ok(stmt
            .query_map(params![device, clock], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }
}

pub(super) fn begin(conn: &Connection, contact: &str) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS linked_inbox_local(contact TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS linked_inbox_seen(
            contact TEXT NOT NULL REFERENCES linked_inbox_local(contact) ON DELETE CASCADE,
            tag BLOB NOT NULL, PRIMARY KEY(contact,tag)
        );
        CREATE TRIGGER IF NOT EXISTS linked_inbox_end AFTER UPDATE OF state ON linked_text_sessions
        WHEN NEW.state IS NULL BEGIN DELETE FROM linked_inbox_local WHERE contact=OLD.contact; END;
        CREATE TRIGGER IF NOT EXISTS linked_inbox_forget AFTER DELETE ON linked_text_sessions
        BEGIN DELETE FROM linked_inbox_local WHERE contact=OLD.contact; END;",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO linked_inbox_local VALUES (?1)",
        [contact],
    )?;
    Ok(())
}

pub(in crate::vault::device_link) fn observed(
    conn: &Connection,
    contact: &str,
    tag: &[u8; 32],
) -> Result<()> {
    if has_table(conn, "linked_inbox_local")? {
        conn.execute("INSERT OR IGNORE INTO linked_inbox_seen SELECT contact,?2 FROM linked_inbox_local WHERE contact=?1",
            params![contact,tag])?;
    }
    Ok(())
}

pub(super) fn register(
    conn: &Connection,
    contact: &str,
    device: &[u8; 32],
    session: &Session,
    issued: u64,
    now: u64,
) -> Result<()> {
    let live = session
        .live
        .as_ref()
        .filter(|s| s.inbox && s.save)
        .ok_or_else(invalid)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_inbox_grants(
            grant_id BLOB PRIMARY KEY, contact TEXT NOT NULL, device BLOB NOT NULL,
            relay BLOB NOT NULL, issued INTEGER NOT NULL, UNIQUE(contact,device)
        );
        CREATE TABLE IF NOT EXISTS device_inbox_queue(
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            grant_id BLOB NOT NULL REFERENCES device_inbox_grants(grant_id) ON DELETE CASCADE,
            message TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
            wire BLOB, digest BLOB, retry INTEGER NOT NULL DEFAULT 0, UNIQUE(grant_id,message)
        );
        CREATE INDEX IF NOT EXISTS device_inbox_order ON device_inbox_queue(grant_id,seq);
        CREATE TABLE IF NOT EXISTS device_inbox_pairs(
            grant_id BLOB PRIMARY KEY REFERENCES device_inbox_grants(grant_id) ON DELETE CASCADE,
            through_seq INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS device_inbox_batches(
            grant_id BLOB PRIMARY KEY REFERENCES device_inbox_grants(grant_id) ON DELETE CASCADE,
            through_seq INTEGER NOT NULL DEFAULT 0,
            sealed INTEGER NOT NULL DEFAULT 0 CHECK(sealed BETWEEN 0 AND 4)
        );
        CREATE TABLE IF NOT EXISTS device_inbox_openings(
            grant_id BLOB PRIMARY KEY REFERENCES device_inbox_grants(grant_id) ON DELETE CASCADE,
            deadline INTEGER NOT NULL, retry INTEGER NOT NULL DEFAULT 0, wire BLOB, digest BLOB
        );
        CREATE TRIGGER IF NOT EXISTS device_inbox_first_text AFTER INSERT ON device_inbox_queue
        BEGIN DELETE FROM device_inbox_openings WHERE grant_id=NEW.grant_id; END;
        CREATE TRIGGER IF NOT EXISTS device_inbox_expire AFTER UPDATE OF state ON linked_text_sessions
        WHEN NEW.state IS NULL BEGIN DELETE FROM device_inbox_grants WHERE contact=OLD.contact AND device=OLD.device; END;
        CREATE TRIGGER IF NOT EXISTS device_inbox_ban AFTER DELETE ON linked_text_sessions
        BEGIN DELETE FROM device_inbox_grants WHERE contact=OLD.contact AND device=OLD.device; END;
        CREATE TRIGGER IF NOT EXISTS device_inbox_change AFTER UPDATE OF body,deleted,edited_at_ms,attachments_json,embed_json,scope_id,sender_id ON messages
        WHEN NEW.deleted=1 OR NEW.body<>OLD.body OR NEW.edited_at_ms IS NOT OLD.edited_at_ms OR
             NEW.attachments_json<>OLD.attachments_json OR NEW.embed_json<>OLD.embed_json OR
             NEW.scope_id<>OLD.scope_id OR NEW.sender_id<>OLD.sender_id
        BEGIN DELETE FROM device_inbox_queue WHERE message=OLD.message_id; END;
        CREATE TRIGGER IF NOT EXISTS device_inbox_retract AFTER INSERT ON tombstones
        BEGIN DELETE FROM device_inbox_queue WHERE message=NEW.message_id; END;
        CREATE TRIGGER IF NOT EXISTS device_inbox_timer AFTER INSERT ON dm_expirations
        BEGIN DELETE FROM device_inbox_queue WHERE message=NEW.message_id; END;"
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO device_inbox_grants VALUES (?1,?2,?3,?4,?5)",
        params![
            blake3::hash(&session.grant).as_bytes(),
            contact,
            device,
            live.relay,
            i64::try_from(issued).map_err(|_| invalid())?
        ],
    )?;
    if live.receipts.four() {
        conn.execute(
            "INSERT INTO device_inbox_batches(grant_id) VALUES (?1)",
            [blake3::hash(&session.grant).as_bytes()],
        )?;
    } else if !live.receipts.single() {
        conn.execute(
            "INSERT INTO device_inbox_pairs(grant_id) VALUES (?1)",
            [blake3::hash(&session.grant).as_bytes()],
        )?;
    }
    if let Some(checkpoint) = session.reply_checkpoint {
        sync::replies::register(conn, &session.grant, &checkpoint)?;
    }
    // A regular text carries the same route. Never delay one behind
    // setup, even when an older linked client ignores the new frame.
    conn.execute(
        "INSERT INTO device_inbox_openings(grant_id,deadline) VALUES (?1,?2)",
        params![
            blake3::hash(&session.grant).as_bytes(),
            i64::try_from(now.saturating_add(60)).map_err(|_| invalid())?
        ],
    )?;
    Ok(())
}

// Only the normal outward DM commit calls this. Imports, receipts, saved
// device replies, retries and messages predating acceptance never enqueue.
pub(in crate::vault) fn enqueue(
    db: &VaultDb,
    conn: &Connection,
    msg: &MessageRecord,
) -> Result<()> {
    if !ordinary_id(&msg.message_id)
        || msg.body.trim().is_empty()
        || msg.body.len() > LIMIT
        || !matches!(msg.attachments_json.as_str(), "" | "[]")
        || !msg.embed_json.is_empty()
        || msg.edited_at_ms.is_some()
        || !has_table(conn, "device_inbox_grants")?
    {
        return Ok(());
    }
    db.guard_peer_sessions(conn)?;
    ensure_windows(conn)?;
    conn.execute(
        "INSERT OR IGNORE INTO device_inbox_queue(grant_id,message)
         SELECT g.grant_id,?1 FROM device_inbox_grants g WHERE g.contact=?2 AND g.issued<=?3
         AND (g.issued>?3-?4 OR (g.issued>?3-?6 AND EXISTS (
            SELECT 1 FROM linked_inbox_days d WHERE d.contact=g.contact AND d.device=g.device AND d.issued=g.issued))
         OR (g.issued>?3-?7 AND EXISTS (
            SELECT 1 FROM linked_inbox_days_with_setup d WHERE d.contact=g.contact AND d.device=g.device AND d.issued=g.issued)))
         AND EXISTS(SELECT 1 FROM local_account WHERE account_id=?5)
         AND NOT EXISTS(SELECT 1 FROM dm_expirations WHERE message_id=?1)",
        params![msg.message_id,msg.scope_id,i64::try_from(msg.created_at_ms/1000).map_err(|_|invalid())?,
            InboxDuration::Preview.sql_seconds()?,msg.sender_id,InboxDuration::OneDay.sql_seconds()?,
            InboxDuration::DayWithSetup.sql_seconds()?])?;
    Ok(())
}

pub(super) fn ack(conn: &Connection, grant: &[u8], digest: &[u8; 32]) -> Result<bool> {
    let id = *blake3::hash(grant).as_bytes();
    // A valid setup or text receipt proves the new keys are already in
    // use. An unmatched receipt rolls the whole transaction back.
    if has_table(conn, "device_inbox_confirmations")? {
        conn.execute(
            "DELETE FROM device_inbox_confirmations WHERE grant_id=?1",
            [id],
        )?;
    }
    if conn.execute(
        "DELETE FROM device_inbox_queue WHERE grant_id=?1 AND digest=?2",
        params![id, digest],
    )? == 1
    {
        return Ok(true);
    }
    if has_table(conn, "device_inbox_openings")?
        && conn.execute(
            "DELETE FROM device_inbox_openings WHERE grant_id=?1 AND digest=?2",
            params![id, digest],
        )? == 1
    {
        return Ok(false);
    }
    Err(invalid())
}

#[derive(Clone, Copy)]
enum PacketKind {
    Text(i64),
    Setup,
    Confirmation,
}

/// Maximum linked deliveries prepared by one outbox pass.
pub const INBOX_BATCH_LIMIT: usize = 64;

/// A candidate for one independent device queue, never a primary DM receipt.
pub struct Pending {
    kind: PacketKind,
    grant: [u8; 32],
    /// The relay explicitly approved by all three profiles.
    pub relay: [u8; 32],
}

/// Authenticated result for the contact's regular client.
pub struct Delivery {
    /// The contact whose linked device was verified.
    pub contact: String,
    /// Pinned router key.
    pub relay: [u8; 32],
    /// Authenticated linked tunnel key.
    pub remote: [u8; 32],
    /// A sealed ordinary text or a ratcheted reply receipt.
    pub wire: Option<Vec<u8>>,
    /// Only present when a new linked reply entered regular history.
    pub message_id: Option<String>,
    /// Next queued text for this grant after a verified receipt. Preparation
    /// still checks the current grant, message and retry deadline.
    pub next_text: Option<Pending>,
}

struct Channel {
    contact: String,
    device: [u8; 32],
    relay: [u8; 32],
    remote: [u8; 32],
    window: Window,
    state: Session,
}

impl Channel {
    fn load(
        db: &VaultDb,
        conn: &Connection,
        identity: &IdentityKeyPair,
        grant: &[u8; 32],
        now: u64,
    ) -> Result<Self> {
        let (contact, device, relay): (String, [u8; 32], [u8; 32]) = conn
            .query_row(
                "SELECT contact,device,relay FROM device_inbox_grants WHERE grant_id=?1",
                [grant],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or_else(invalid)?;
        super::session_device(db, conn, Endpoint::Peer(identity, device), &contact)?;
        let (window, state) = load_session(conn, &contact, &device, now)?.ok_or_else(invalid)?;
        let live = state
            .live
            .as_ref()
            .filter(|s| s.inbox && s.save && s.relay == relay)
            .ok_or_else(invalid)?;
        let remote = live.remote.ok_or_else(invalid)?;
        if blake3::hash(&state.grant).as_bytes() != grant {
            return Err(invalid());
        }
        Ok(Self {
            contact,
            device,
            relay,
            remote,
            window,
            state,
        })
    }

    fn store(
        self,
        conn: &Connection,
        now: u64,
        wire: Option<Vec<u8>>,
        message_id: Option<String>,
    ) -> Result<Delivery> {
        let encoded = Zeroizing::new(encode_wbg0_cbor(&self.state).map_err(|_| invalid())?);
        if conn.execute("UPDATE linked_text_sessions SET observed=?3,state=?4 WHERE contact=?1 AND device=?2 AND state IS NOT NULL",
            params![self.contact,self.device,i64::try_from(now).map_err(|_|invalid())?,encoded.as_slice()])?!=1 {return Err(invalid());}
        Ok(Delivery {
            contact: self.contact,
            relay: self.relay,
            remote: self.remote,
            wire,
            message_id,
            next_text: None,
        })
    }
}

/// Identifies a past delivery attempt. This carries no sending authority.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryReview {
    pub issued: u64,
    pub attempt_until: u64,
    pub confirmation: bool,
}

/// Local retry choice for a single verified contact and router.
pub struct MissedSignal {
    pub device: [u8; 32],
    pub expires_at: u64,
    pub review: RetryReview,
}

/// One local delivery attempt selected by the accepting contact.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxSignal {
    Setup,
    Confirmation,
}

/// A running attempt is not a receipt and cannot authorize a retry.
pub enum SignalStatus {
    Waiting { until: u64 },
    Retry(MissedSignal),
}

/// Compare accepted grants on this desktop only. A match says nothing
/// about whether a device is online or has since learned of a revocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReplyMatch {
    Compatible { until: u64 },
    DifferentRouter,
    DifferentDeviceList,
    DifferentRouterAndList,
}

/// A linked destination accepted by this sender for one verified contact.
/// Queue depth counts texts and linked replies, never setup or renewal signals.
pub struct InboxDestination {
    pub device: [u8; 32],
    pub expires_at: u64,
    pub share_replies: bool,
    /// Other opted-in devices for this contact, without router keys or checkpoints.
    pub reply_peers: BTreeMap<[u8; 32], ReplyMatch>,
    pub queued: u32,
    /// Sealed copies in this queue. A seal does not prove transmission.
    pub prepared: u32,
    /// An unacknowledged attempt eligible for a separate, pinned retry.
    pub retry: Option<RetryReview>,
    /// Local selection check for this grant and queue, never authorization.
    pub revision: [u8; 32],
}

impl InboxDestination {
    fn load(conn: &Connection, channel: &Channel, grant: &[u8; 32]) -> Result<Self> {
        let window = channel.window;
        let expires_at = window
            .issued
            .checked_add(window.duration.seconds())
            .ok_or_else(invalid)?;
        // The digest is stored atomically with the sealed retry packet.
        let (queued, prepared, last): (u32, u32, i64) = conn.query_row(
            "SELECT COUNT(*),COUNT(digest),IFNULL(MAX(seq),0) FROM device_inbox_queue WHERE grant_id=?1",
            [grant],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        // A receipt followed by a new text can leave the count unchanged.
        // seq is monotonic, even when the last queued copy was removed.
        let mut revision = blake3::Hasher::new();
        revision.update(b"wbg-inbox-destination-v2\0");
        revision.update(grant);
        revision.update(&expires_at.to_be_bytes());
        revision.update(&queued.to_be_bytes());
        // A newly prepared copy may already be in transit. Reconfirm the
        // stop against that changed review, but ignore identical retries.
        revision.update(&prepared.to_be_bytes());
        revision.update(&last.to_be_bytes());
        Ok(Self {
            device: channel.device,
            expires_at,
            share_replies: window.duration.shares_replies(),
            reply_peers: BTreeMap::new(),
            queued,
            prepared,
            retry: None,
            revision: *revision.finalize().as_bytes(),
        })
    }
}

impl VaultDb {
    /// Review current delivery grants without sending or consuming anything.
    ///
    /// # Errors
    /// Rejects a wrong account, unverified contact, invalid session or clock.
    pub fn inbox_destinations(
        &self,
        identity: &IdentityKeyPair,
        contact: AccountId,
        now: u64,
    ) -> Result<Vec<InboxDestination>> {
        let mut conn = self.lock_conn()?;
        // Evaluate restore and expiry rules on one snapshot. Dropping the
        // transaction rolls back cleanup, including work on unrelated chats.
        let tx = conn.transaction()?;
        let account = super::check_owner(&tx, identity)?;
        let id = contact.to_wbg0_string();
        history::verified_contact(&tx, &account.to_wbg0_string(), &id)?;
        if !has_table(&tx, "device_inbox_grants")? {
            return Ok(Vec::new());
        }
        self.guard_peer_sessions(&tx)?;
        expire_sessions(&tx, now)?;
        let missed = Self::missed_inbox_signals(&tx, &id, None, now)?;
        let mut stmt = tx.prepare(
            "SELECT grant_id FROM device_inbox_grants WHERE contact=?1 ORDER BY device LIMIT ?2",
        )?;
        let mut rows = stmt.query(params![id, super::super::MAX_LINKS + 1])?;
        let mut destinations = Vec::new();
        // Only compare active sessions from this one verified conversation.
        // Keep routing and roster material inside the review transaction.
        let mut sharing = Vec::new();
        while let Some(row) = rows.next()? {
            if destinations.len() == usize::from(super::super::MAX_LINKS) {
                return Err(invalid());
            }
            let grant = row.get(0)?;
            let channel = Channel::load(self, &tx, identity, &grant, now)?;
            let mut destination = InboxDestination::load(&tx, &channel, &grant)?;
            destination.retry = missed
                .iter()
                .find(|signal| {
                    signal.device == channel.device
                        && signal.review.issued == channel.window.issued
                        && signal.expires_at == destination.expires_at
                })
                .map(|signal| signal.review);
            if destination.share_replies {
                let checkpoint = channel.state.reply_checkpoint.ok_or_else(invalid)?;
                // The delivery join uses this index. Never report a match
                // if its entry is missing or disagrees with the session.
                let indexed: [u8; 32] = tx.query_row(
                    "SELECT checkpoint FROM device_reply_grants WHERE grant_id=?1",
                    [grant],
                    |row| row.get(0),
                )?;
                if indexed != checkpoint {
                    return Err(invalid());
                }
                sharing.push((destinations.len(), channel.relay, checkpoint));
            }
            destinations.push(destination);
        }
        for (pos, &(i, router, list)) in sharing.iter().enumerate() {
            for &(j, other_router, other_list) in &sharing[pos + 1..] {
                let (left, right) = destinations.split_at_mut(j);
                let (a, b) = (&mut left[i], &mut right[0]);
                let comparison = match (router == other_router, list == other_list) {
                    (true, true) => ReplyMatch::Compatible {
                        until: a.expires_at.min(b.expires_at),
                    },
                    (false, true) => ReplyMatch::DifferentRouter,
                    (true, false) => ReplyMatch::DifferentDeviceList,
                    (false, false) => ReplyMatch::DifferentRouterAndList,
                };
                a.reply_peers.insert(b.device, comparison);
                b.reply_peers.insert(a.device, comparison);
            }
        }
        destinations.sort_by_key(|item| item.expires_at);
        Ok(destinations)
    }

    /// End this desktop's acceptance of one contact's linked inbox. Keep
    /// the old session timestamp to prevent replay until its original expiry.
    /// Only the owner can revoke the device across the account.
    /// A private notice is optional. Failure to seal it must never prevent
    /// the local stop. No notice leaves this call before the commit.
    ///
    /// # Errors
    /// Rejects a stale selection, unauthorized session or permission-store failure.
    pub fn stop_inbox_delivery(
        &self,
        identity: &IdentityKeyPair,
        contact: AccountId,
        device: &[u8; 32],
        revision: &[u8; 32],
        now: u64,
        codec: &dyn Handoff,
    ) -> Result<Option<Vec<u8>>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id = contact.to_wbg0_string();
        let grant: [u8; 32] = tx
            .query_row(
                "SELECT grant_id FROM device_inbox_grants WHERE contact=?1 AND device=?2",
                params![id, device],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(invalid)?;
        let channel = Channel::load(self, &tx, identity, &grant, now)?;
        let current = InboxDestination::load(&tx, &channel, &grant)?;
        if current.revision != *revision || current.device != *device {
            return Err(invalid());
        }
        let proof = super::super::owner_proof(identity, STOP_PREFIX, STOPPED, &grant);
        let notice = encode_wbg0_cbor(&(channel.state.grant.as_slice(), proof))
            .ok()
            .and_then(|body| codec.seal(&channel.state.route, &body).ok());
        // The expiry trigger removes the grant, queued copies and setup
        // signals. Keep the regular DM and previously accepted replies.
        if tx.execute(
            "UPDATE linked_text_sessions SET state=NULL,observed=?3
             WHERE contact=?1 AND device=?2 AND state IS NOT NULL",
            params![id, device, i64::try_from(now).map_err(|_| invalid())?],
        )? != 1
        {
            return Err(invalid());
        }
        self.rotate_peer_permission(&tx)?;
        tx.commit()?;
        Ok(notice)
    }

    /// Apply the contact's stop to the exact request on this linked device.
    /// Saved messages stay readable. A sealed reply can no longer be retried.
    ///
    /// # Errors
    /// Rejects an unrelated notice, expired session, pending renewal or
    /// unsent drafts. The user can review drafts before applying the notice.
    pub fn apply_inbox_stop(
        &self,
        contact: AccountId,
        wire: &[u8],
        now: u64,
        codec: &dyn Handoff,
    ) -> Result<u64> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let link = history::confirmed(&tx)?;
        let id = contact.to_wbg0_string();
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        let (window, session) = load_session(&tx, &id, &link.device, now)?.ok_or_else(invalid)?;
        let expires_at = window
            .issued
            .checked_add(window.duration.seconds())
            .ok_or_else(invalid)?;
        if !session
            .live
            .as_ref()
            .is_some_and(|s| s.inbox && s.save && !s.has_drafts())
            || (has_table(&tx, "linked_inbox_renewals")?
                && tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM linked_inbox_renewals
                 WHERE contact=?1 AND device=?2 AND deadline>?3)",
                    params![id, link.device, clock],
                    |r| r.get::<_, bool>(0),
                )?)
        {
            return Err(invalid());
        }
        // Setup may never have reached this device. Verify both approvals
        // against its signed request even when there is no local grant yet.
        let body = codec.open(&session.identity()?, wire)?;
        let (grant, proof): (Vec<u8>, String) = decode_wbg0_cbor(&body).map_err(|_| invalid())?;
        if super::signed_body(&grant, super::GRANT, &link.owner_key)? != session.request
            || super::verify_owner(
                &proof,
                STOP_PREFIX,
                STOPPED,
                blake3::hash(&grant).as_bytes(),
            )? != contact
        {
            return Err(invalid());
        }
        if tx.execute(
            "UPDATE linked_text_sessions SET state=NULL,observed=?3
             WHERE contact=?1 AND device=?2 AND state IS NOT NULL",
            params![id, link.device, clock],
        )? != 1
        {
            return Err(invalid());
        }
        if has_table(&tx, "linked_inbox_reply_deadlines")? {
            tx.execute(
                "UPDATE linked_inbox_reply_deadlines SET expires=MIN(expires,?2)
                        WHERE contact=?1",
                params![id, clock],
            )?;
        }
        tx.commit()?;
        Ok(expires_at)
    }

    /// Review just one accepted device on its original router. A missing
    /// signal does not prove delivery: an ordinary text can replace setup.
    ///
    /// # Errors
    /// Rejects unverified contacts, invalid sessions and inaccessible vaults.
    pub fn review_inbox_signal(
        &self,
        identity: &IdentityKeyPair,
        contact: AccountId,
        device: [u8; 32],
        relay: [u8; 32],
        signal: InboxSignal,
        now: u64,
    ) -> Result<Option<SignalStatus>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let account = super::check_owner(&tx, identity)?;
        let id = contact.to_wbg0_string();
        history::verified_contact(&tx, &account.to_wbg0_string(), &id)?;
        if !has_table(&tx, "device_inbox_grants")? {
            return Ok(None);
        }
        self.guard_peer_sessions(&tx)?;
        expire_sessions(&tx, now)?;
        let grant: Option<[u8; 32]> = tx
            .query_row(
                "SELECT grant_id FROM device_inbox_grants WHERE contact=?1 AND device=?2 AND relay=?3",
                params![id, device, relay],
                |row| row.get(0),
            )
            .optional()?;
        let Some(grant) = grant else { return Ok(None) };
        let channel = Channel::load(self, &tx, identity, &grant, now)?;
        let issued = channel.window.issued;
        let expires_at = issued
            .checked_add(channel.window.duration.seconds())
            .ok_or_else(invalid)?;
        // As in the full review, a routed confirmation takes precedence
        // over the setup it also retries. Never downgrade a confirmation.
        for (confirmation, table) in [
            (true, "device_inbox_confirmations"),
            (false, "device_inbox_openings"),
        ] {
            if !has_table(&tx, table)? {
                continue;
            }
            let deadline: Option<i64> = tx
                .query_row(
                    &format!("SELECT deadline FROM {table} WHERE grant_id=?1"),
                    [grant],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(deadline) = deadline else { continue };
            if confirmation != matches!(signal, InboxSignal::Confirmation) {
                return Ok(None);
            }
            let attempt_until = deadline.unsigned_abs();
            if attempt_until > now {
                // A negative deadline stays dormant even if the clock moves back.
                return Ok((deadline > 0).then_some(SignalStatus::Waiting {
                    until: attempt_until.min(expires_at),
                }));
            }
            return Ok(Some(SignalStatus::Retry(MissedSignal {
                device,
                expires_at,
                review: RetryReview {
                    issued,
                    attempt_until,
                    confirmation,
                },
            })));
        }
        Ok(None)
    }

    /// List only unacknowledged signals whose retry window has ended.
    /// A confirmation retry also covers setup, so prefer it when both are due.
    ///
    /// # Errors
    /// Rejects an invalid identity, contact, clock or inaccessible vault.
    pub fn review_inbox_retries(
        &self,
        identity: &IdentityKeyPair,
        contact: AccountId,
        relay: [u8; 32],
        now: u64,
    ) -> Result<Vec<MissedSignal>> {
        let mut conn = self.lock_conn()?;
        // Roll back any invalidation by the restore guard on this local read.
        let tx = conn.transaction()?;
        let account = super::check_owner(&tx, identity)?;
        let id = contact.to_wbg0_string();
        history::verified_contact(&tx, &account.to_wbg0_string(), &id)?;
        if !has_table(&tx, "device_inbox_grants")? {
            return Ok(Vec::new());
        }
        self.guard_peer_sessions(&tx)?;
        Self::missed_inbox_signals(&tx, &id, Some(relay), now)
    }

    // Only a local destination review can span routers. Retrying still
    // requires the original pin, device, grant and attempt in one write.
    fn missed_inbox_signals(
        tx: &Connection,
        id: &str,
        relay: Option<[u8; 32]>,
        now: u64,
    ) -> Result<Vec<MissedSignal>> {
        let mut missed = Vec::<MissedSignal>::new();
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        for (confirmation, table) in [
            (true, "device_inbox_confirmations"),
            (false, "device_inbox_openings"),
        ] {
            if !has_table(tx, table)? {
                continue;
            }
            let mut stmt = tx.prepare(&format!(
                "SELECT g.device,g.issued,o.deadline FROM {table} o
                 JOIN device_inbox_grants g USING(grant_id)
                 JOIN linked_text_sessions s USING(contact,device,issued)
                 WHERE g.contact=?1 AND (?2 IS NULL OR g.relay=?2) AND s.state IS NOT NULL
                 AND s.issued<=?3 AND s.observed<=?3 AND o.deadline BETWEEN -?3 AND ?3
                 AND NOT EXISTS(SELECT 1 FROM linked_text_revocations r
                     WHERE r.contact=g.contact AND r.device=g.device)
                 ORDER BY g.issued DESC,g.device LIMIT ?4"
            ))?;
            let mut rows = stmt.query(params![id, relay, clock, super::super::MAX_LINKS])?;
            while let Some(row) = rows.next()? {
                let device = row.get::<_, [u8; 32]>(0)?;
                if missed.iter().any(|item| item.device == device) {
                    continue;
                }
                let issued = u64::try_from(row.get::<_, i64>(1)?).map_err(|_| invalid())?;
                let window = duration(tx, id, &device, issued)?;
                let expires_at = issued.checked_add(window.seconds()).ok_or_else(invalid)?;
                if expires_at > now {
                    missed.push(MissedSignal {
                        device,
                        expires_at,
                        review: RetryReview {
                            issued,
                            attempt_until: row.get::<_, i64>(2)?.unsigned_abs(),
                            confirmation,
                        },
                    });
                }
            }
        }
        Ok(missed)
    }

    /// Retry a missed setup signal for at most one minute within the same
    /// accepted grant. Never recreate an opening cleared by a receipt or DM.
    ///
    /// # Errors
    /// Rejects an inactive grant, wrong peer or pin, and an ongoing attempt.
    pub fn retry_inbox_setup(
        &self,
        identity: &IdentityKeyPair,
        contact: AccountId,
        device: [u8; 32],
        relay: [u8; 32],
        now: u64,
    ) -> Result<u64> {
        self.retry_inbox_signal(identity, contact, device, relay, now, (false, None))
    }

    /// Retry the existing sealed renewal confirmation and any missed setup.
    /// Never create a transmission for a private-code acceptance.
    ///
    /// # Errors
    /// Rejects a missing, active or acknowledged confirmation, an expired
    /// grant, or a mismatched contact, device, identity or relay.
    pub fn retry_inbox_confirmation(
        &self,
        identity: &IdentityKeyPair,
        contact: AccountId,
        device: [u8; 32],
        relay: [u8; 32],
        now: u64,
    ) -> Result<u64> {
        self.retry_inbox_signal(identity, contact, device, relay, now, (true, None))
    }

    /// Retry only the exact grant and attempt selected in the local review.
    ///
    /// # Errors
    /// Refuses a changed selection or a retry that is no longer permitted.
    pub fn retry_reviewed_inbox(
        &self,
        identity: &IdentityKeyPair,
        contact: AccountId,
        device: [u8; 32],
        relay: [u8; 32],
        now: u64,
        review: RetryReview,
    ) -> Result<u64> {
        self.retry_inbox_signal(
            identity,
            contact,
            device,
            relay,
            now,
            (review.confirmation, Some(review)),
        )
    }

    fn retry_inbox_signal(
        &self,
        identity: &IdentityKeyPair,
        contact: AccountId,
        device: [u8; 32],
        relay: [u8; 32],
        now: u64,
        (confirmation, review): (bool, Option<RetryReview>),
    ) -> Result<u64> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let grant: [u8; 32] = tx.query_row(
            "SELECT grant_id FROM device_inbox_grants WHERE contact=?1 AND device=?2 AND relay=?3",
            params![contact.to_wbg0_string(), device, relay],
            |row| row.get(0),
        )?;
        let channel = Channel::load(self, &tx, identity, &grant, now)?;
        if let Some(review) = review {
            let table = if confirmation {
                "device_inbox_confirmations"
            } else {
                "device_inbox_openings"
            };
            let previous: i64 = tx.query_row(
                &format!("SELECT deadline FROM {table} WHERE grant_id=?1"),
                [grant],
                |row| row.get(0),
            )?;
            if channel.window.issued != review.issued
                || previous.unsigned_abs() != review.attempt_until
            {
                return Err(invalid());
            }
        }
        let expiry = channel
            .window
            .issued
            .saturating_add(channel.window.duration.seconds());
        let until = now.saturating_add(60).min(expiry);
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        let deadline = i64::try_from(until).map_err(|_| invalid())?;
        if confirmation
            && (!has_table(&tx, "device_inbox_confirmations")?
                || tx.execute(
                    "UPDATE device_inbox_confirmations SET deadline=?1,retry=0
                     WHERE grant_id=?2 AND deadline BETWEEN -?3 AND ?3",
                    params![deadline, grant, clock],
                )? != 1)
        {
            return Err(invalid());
        }
        // The first ordinary message supersedes setup, but its recipient
        // still needs the confirmation before they can read that message.
        let opened = tx.execute(
            "UPDATE device_inbox_openings SET deadline=?1,retry=0
             WHERE grant_id=?2 AND deadline BETWEEN -?3 AND ?3",
            params![deadline, grant, clock],
        )?;
        if !confirmation && opened != 1 {
            return Err(invalid());
        }
        tx.execute(
            "UPDATE linked_text_sessions SET observed=?1 WHERE contact=?2 AND device=?3",
            params![clock, channel.contact, device],
        )?;
        tx.commit()?;
        Ok(until)
    }

    /// Prioritize each device's oldest text before additional copies and setup.
    ///
    /// # Errors
    /// Refuses a damaged queue or invalid clock.
    pub fn due_inbox_texts(&self, now_ms: u64) -> Result<Vec<Pending>> {
        self.inbox_candidates(now_ms, None)
    }

    /// Select due copies on currently reachable routers before limiting the
    /// batch. This cannot change the router bound to a grant or authorize a send.
    ///
    /// # Errors
    /// Refuses a damaged queue or invalid clock.
    pub fn due_inbox_texts_on(&self, now_ms: u64, pins: &[[u8; 32]]) -> Result<Vec<Pending>> {
        self.inbox_candidates(now_ms, Some(pins))
    }

    fn inbox_candidates(&self, now_ms: u64, pins: Option<&[[u8; 32]]>) -> Result<Vec<Pending>> {
        let conn = self.lock_conn()?;
        if !has_table(&conn, "device_inbox_grants")? {
            return Ok(vec![]);
        }
        self.guard_peer_sessions(&conn)?;
        expire_sessions(&conn, now_ms / 1000)?;
        let clock = i64::try_from(now_ms).map_err(|_| invalid())?;
        // Bind the pins as blobs. Only placeholders enter the SQL string.
        let scope = match pins {
            None => String::new(),
            Some([]) => " AND 0".to_owned(),
            Some(keys) => format!(" AND g.relay IN ({})", vec!["?"; keys.len()].join(",")),
        };
        let mut due = Vec::new();
        let mut collect = |sql: &str, signal: Option<PacketKind>| -> Result<()> {
            let remaining = i64::try_from(INBOX_BATCH_LIMIT - due.len()).map_err(|_| invalid())?;
            if remaining == 0 {
                return Ok(());
            }
            let mut args: Vec<&dyn rusqlite::ToSql> = vec![&clock];
            for pin in pins.unwrap_or_default() {
                args.push(pin);
            }
            args.push(&remaining);
            let mut stmt = conn.prepare(sql)?;
            let mut rows = stmt.query(args.as_slice())?;
            while let Some(row) = rows.next()? {
                due.push(Pending {
                    kind: match signal {
                        Some(kind) => kind,
                        None => PacketKind::Text(row.get(0)?),
                    },
                    grant: row.get(1)?,
                    relay: row.get(2)?,
                });
            }
            Ok(())
        };
        collect(
            &format!(
                "SELECT q.seq,q.grant_id,g.relay FROM device_inbox_queue q
                 JOIN device_inbox_grants g USING(grant_id)
                 WHERE q.retry<=?1 {scope} AND NOT EXISTS(SELECT 1 FROM device_inbox_queue old
                    WHERE old.grant_id=q.grant_id AND old.seq<q.seq)
                 ORDER BY q.retry,q.seq LIMIT ?"
            ),
            None,
        )?;
        // Only pair ordinary texts. A sibling reply must keep its original
        // position. A retry may use the second slot, but a new pair cannot
        // start while either member of the preceding pair is outstanding.
        if has_table(&conn, "device_inbox_pairs")? {
            collect(
                &format!(
                    "SELECT q.seq,p.grant_id,g.relay FROM device_inbox_pairs p
                 JOIN device_inbox_grants g USING(grant_id)
                 JOIN device_inbox_queue h ON h.seq=(SELECT seq FROM device_inbox_queue
                    WHERE grant_id=p.grant_id ORDER BY seq LIMIT 1)
                 JOIN device_inbox_queue q ON q.seq=(SELECT seq FROM device_inbox_queue
                    WHERE grant_id=p.grant_id ORDER BY seq LIMIT 1 OFFSET 1)
                 JOIN messages a ON a.message_id=h.message JOIN messages b ON b.message_id=q.message
                 WHERE h.wire IS NOT NULL AND q.retry<=?1 AND a.sender_id<>g.contact AND b.sender_id=a.sender_id
                   AND (h.seq>p.through_seq OR q.seq=p.through_seq)
                   {scope} ORDER BY q.retry,q.seq LIMIT ?"
                ),
                None,
            )?;
        }
        // Retry each sealed member independently, but offer only the first
        // unsealed ordinary text. Never step over a sibling device's reply.
        // Count the whole batch even if a later receipt arrived first.
        if has_table(&conn, "device_inbox_batches")? {
            collect(
                &format!(
                    "SELECT q.seq,p.grant_id,g.relay FROM device_inbox_batches p
                 JOIN device_inbox_grants g USING(grant_id)
                 JOIN device_inbox_queue h ON h.seq=(SELECT seq FROM device_inbox_queue
                    WHERE grant_id=p.grant_id ORDER BY seq LIMIT 1)
                 JOIN device_inbox_queue q ON q.seq IN (SELECT seq FROM device_inbox_queue
                    WHERE grant_id=p.grant_id ORDER BY seq LIMIT 3 OFFSET 1)
                 JOIN messages a ON a.message_id=h.message JOIN messages b ON b.message_id=q.message
                 WHERE h.wire IS NOT NULL AND q.retry<=?1 AND a.sender_id<>g.contact AND b.sender_id=a.sender_id
                   AND (q.wire IS NOT NULL OR (p.sealed<4 AND q.seq=(SELECT seq FROM device_inbox_queue
                     WHERE grant_id=p.grant_id AND seq>p.through_seq ORDER BY seq LIMIT 1)))
                   {scope} ORDER BY q.retry,q.seq LIMIT ?"
                ),
                None,
            )?;
        }
        for (kind, table) in [
            (PacketKind::Confirmation, "device_inbox_confirmations"),
            (PacketKind::Setup, "device_inbox_openings"),
        ] {
            if !has_table(&conn, table)? {
                continue;
            }
            // Keep at most one sealed packet of each kind until receipt or
            // grant expiry. Negative deadlines stay dormant on clock rollback.
            // Only an explicit peer retry can make them due again.
            conn.execute(
                &format!("UPDATE {table} SET deadline=-deadline WHERE deadline>0 AND deadline<=?1"),
                [clock / 1000],
            )?;
            collect(
                &format!(
                    "SELECT NULL,o.grant_id,g.relay FROM {table} o
                     JOIN device_inbox_grants g USING(grant_id)
                     WHERE o.retry<=?1 AND o.deadline>(?1/1000) {scope}
                     ORDER BY o.retry,o.deadline LIMIT ?"
                ),
                Some(kind),
            )?;
        }
        Ok(due)
    }

    /// Seal at most once and retry the exact packet. The primary outbox
    /// remains queued until the original account sends its own receipt.
    ///
    /// # Errors
    /// Refuses expired, deleted, blocked or mismatched deliveries.
    pub fn prepare_inbox_text(
        &self,
        identity: &IdentityKeyPair,
        host: [u8; 32],
        pending: &Pending,
        now_ms: u64,
        codec: &impl Handoff,
    ) -> Result<Delivery> {
        let now = now_ms / 1000;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut channel = Channel::load(self, &tx, identity, &pending.grant, now)?;
        let mut live = channel.state.live.take().ok_or_else(invalid)?;
        if channel.relay != pending.relay || live.host.is_some_and(|key| key != host) {
            return Err(invalid());
        }
        let retry = i64::try_from(now_ms.saturating_add(4000)).map_err(|_| invalid())?;
        if matches!(pending.kind, PacketKind::Confirmation) {
            let clock = i64::try_from(now_ms).map_err(|_| invalid())?;
            let wire = tx.query_row(
                "UPDATE device_inbox_confirmations SET retry=?1
                 WHERE grant_id=?2 AND retry<=?3 AND deadline>?4 RETURNING wire",
                params![retry, pending.grant, clock, clock / 1000],
                |r| r.get(0),
            )?;
            channel.state.live = Some(live);
            let delivery = channel.store(&tx, now, Some(wire), None)?;
            tx.commit()?;
            return Ok(delivery);
        }
        let PacketKind::Text(seq) = pending.kind else {
            let clock = i64::try_from(now_ms).map_err(|_| invalid())?;
            let cached: Option<Vec<u8>> = tx.query_row(
                "SELECT wire FROM device_inbox_openings
                 WHERE grant_id=?1 AND retry<=?2 AND deadline>?3",
                params![pending.grant, clock, clock / 1000],
                |r| r.get(0),
            )?;
            let wire = match cached {
                Some(wire) => wire,
                None => live.inbox_packet(&mut channel.state, host, None, codec)?,
            };
            tx.execute(
                "UPDATE device_inbox_openings SET wire=?1,digest=?2,retry=?3 WHERE grant_id=?4",
                params![wire, blake3::hash(&wire).as_bytes(), retry, pending.grant],
            )?;
            channel.state.live = Some(live);
            let delivery = channel.store(&tx, now, Some(wire), None)?;
            tx.commit()?;
            return Ok(delivery);
        };
        let (id,body,created,cached,sender):(String,String,i64,Option<Vec<u8>>,String)=tx.query_row(
            "SELECT m.message_id,m.body,m.created_at_ms,q.wire,m.sender_id FROM device_inbox_queue q JOIN messages m ON m.message_id=q.message
            WHERE q.seq=?1 AND q.grant_id=?2 AND q.retry<=?3 AND m.scope_kind='dm' AND m.scope_id=?4
            AND m.deleted=0 AND m.edited_at_ms IS NULL AND m.attachments_json IN ('','[]') AND m.embed_json=''
            AND NOT EXISTS(SELECT 1 FROM tombstones WHERE message_id=m.message_id)
            AND NOT EXISTS(SELECT 1 FROM dm_expirations WHERE message_id=m.message_id)",
            params![seq,pending.grant,i64::try_from(now_ms).map_err(|_|invalid())?,channel.contact],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        let sent_ms = u64::try_from(created).map_err(|_| invalid())?;
        let text = if sender == identity.account_id().to_wbg0_string() && ordinary_id(&id) {
            live::InboxText::Ordinary(Ordinary { id, body, sent_ms })
        } else if sender == channel.contact && channel.state.reply_checkpoint.is_some() {
            live::InboxText::LinkedReply(sync::replies::LinkedReply::queued(
                &tx,
                seq,
                &pending.grant,
                now,
                &id,
                body,
                sent_ms,
            )?)
        } else {
            return Err(invalid());
        };
        let wire = if let Some(wire) = cached {
            wire
        } else {
            // A new head starts a batch only after the previous one drained.
            // Check the reservation again under the same lock as sealing.
            if live.receipts.four() && matches!(text, live::InboxText::Ordinary(_)) {
                let changed = tx.execute(
                    "UPDATE device_inbox_batches SET through_seq=?2,
                       sealed=CASE WHEN EXISTS(SELECT 1 FROM device_inbox_queue
                         WHERE grant_id=?1 AND seq<?2) THEN sealed+1 ELSE 1 END
                     WHERE grant_id=?1 AND ?2=(SELECT seq FROM device_inbox_queue
                       WHERE grant_id=?1 AND seq>through_seq ORDER BY seq LIMIT 1)",
                    params![pending.grant, seq],
                )?;
                if changed != 1 {
                    return Err(invalid());
                }
            } else if !live.receipts.single() && matches!(text, live::InboxText::Ordinary(_)) {
                tx.execute(
                    "UPDATE device_inbox_pairs SET through_seq=?2 WHERE grant_id=?1
                     AND EXISTS(SELECT 1 FROM device_inbox_queue
                       WHERE grant_id=?1 AND seq<?2 AND seq>through_seq)",
                    params![pending.grant, seq],
                )?;
            }
            live.inbox_packet(&mut channel.state, host, Some(text), codec)?
        };
        channel.state.live = Some(live);
        tx.execute(
            "UPDATE device_inbox_queue SET wire=?1,digest=?2,retry=?3 WHERE seq=?4",
            params![wire, blake3::hash(&wire).as_bytes(), retry, seq],
        )?;
        let delivery = channel.store(&tx, now, Some(wire), None)?;
        tx.commit()?;
        Ok(delivery)
    }

    /// Identify the session by the exact accepted grant inside the sealed
    /// envelope. The ratchet authenticates the text before any state changes.
    ///
    /// # Errors
    /// Rejects foreign, expired, revoked, wrongly routed or forged frames.
    pub fn receive_inbox_text(
        &self,
        identity: &IdentityKeyPair,
        host: [u8; 32],
        pins: &[[u8; 32]],
        wire: &[u8],
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Delivery> {
        let mut conn = self.lock_conn()?;
        if wire.len() > 16384 || !has_table(&conn, "device_inbox_grants")? {
            return Err(invalid());
        }
        expire_sessions(&conn, now)?;
        let payload = codec.open(identity, wire)?;
        let packet: Packet = decode_wbg0_cbor(payload.strip_prefix(FRAME).ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let grant = *blake3::hash(&packet.grant).as_bytes();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut channel = Channel::load(self, &tx, identity, &grant, now)?;
        let mut live = channel.state.live.take().ok_or_else(invalid)?;
        if live.host != Some(host) || !pins.contains(&channel.relay) {
            return Err(invalid());
        }
        let contact = AccountId::from_wbg0_string(&channel.contact).map_err(|_| invalid())?;
        let exchange = sync::Exchange {
            conn: &tx,
            local: Endpoint::Peer(identity, channel.device),
            contact,
            window: channel.window,
            time: std::time::Duration::from_secs(now),
            relay: channel.relay,
        };
        let update = live.apply(
            &mut channel.state,
            live::Operation::Receive(wire),
            codec,
            &exchange,
            |session, _| session.decrypt(&tx, contact, &payload, now),
        )?;
        channel.state.live = Some(live);
        let mut delivery = channel.store(&tx, now, update.outbound, update.message_id)?;
        // Leave other sealed texts on their own retry timers. Only hint
        // a newly exposed, unsealed queue head.
        if update.delivered {
            delivery.next_text = tx
                .query_row(
                    "SELECT seq FROM (SELECT seq,wire FROM device_inbox_queue
                     WHERE grant_id=?1 ORDER BY seq LIMIT 1) WHERE wire IS NULL",
                    [grant],
                    |row| {
                        Ok(Pending {
                            kind: PacketKind::Text(row.get(0)?),
                            grant,
                            relay: delivery.relay,
                        })
                    },
                )
                .optional()?;
        }
        tx.commit()?;
        Ok(delivery)
    }
}

#[test]
fn offline_grants_do_not_fill_the_reachable_inbox_batch() -> Result<()> {
    let db = VaultDb::open_in_memory(b"queue fixture")?;
    let offline = [7u8; 32];
    let online = [8u8; 32];
    {
        // Only scheduling columns are needed. No session, key or message
        // content is created by this queue fixture.
        let conn = db.lock_conn()?;
        conn.execute_batch(
            "CREATE TABLE device_inbox_grants(grant_id BLOB PRIMARY KEY, relay BLOB);
             CREATE TABLE device_inbox_queue(seq INTEGER PRIMARY KEY, grant_id BLOB, retry INTEGER);
             CREATE TABLE device_inbox_openings(grant_id BLOB, deadline INTEGER, retry INTEGER);
             CREATE TABLE device_inbox_confirmations(grant_id BLOB, deadline INTEGER, retry INTEGER);",
        )?;
        for i in 0..=INBOX_BATCH_LIMIT {
            let grant = [u8::try_from(i).unwrap(); 32];
            let pin = if i < INBOX_BATCH_LIMIT {
                offline
            } else {
                online
            };
            conn.execute(
                "INSERT INTO device_inbox_grants VALUES (?1,?2)",
                params![grant, pin],
            )?;
            conn.execute(
                "INSERT INTO device_inbox_queue(grant_id,retry) VALUES (?1,0)",
                [grant],
            )?;
        }
        for (i, pin) in [(100u8, offline), (101, online)] {
            for (tag, table) in [
                (i, "device_inbox_openings"),
                (i + 2, "device_inbox_confirmations"),
            ] {
                let grant = [tag; 32];
                conn.execute(
                    "INSERT INTO device_inbox_grants VALUES (?1,?2)",
                    params![grant, pin],
                )?;
                conn.execute(&format!("INSERT INTO {table} VALUES (?1,12,0)"), [grant])?;
            }
        }
    }
    let full = db.due_inbox_texts(11_999)?;
    assert_eq!(full.len(), INBOX_BATCH_LIMIT);
    assert!(full.iter().all(|item| item.relay == offline));
    let live = db.due_inbox_texts_on(11_999, &[online])?;
    assert_eq!(live.len(), 3);
    assert!(live.iter().all(|item| item.relay == online));
    assert!(matches!(live[0].kind, PacketKind::Text(_)));
    assert!(matches!(live[1].kind, PacketKind::Confirmation));
    assert!(matches!(live[2].kind, PacketKind::Setup));
    let resumed = db.due_inbox_texts_on(11_999, &[offline])?;
    assert!(
        full.iter()
            .map(|p| p.grant)
            .eq(resumed.iter().map(|p| p.grant))
    );
    // Even with no live pins, expiring signals must stay expired on rollback.
    assert!(db.due_inbox_texts_on(12_000, &[])?.is_empty());
    assert_eq!(db.due_inbox_texts_on(11_999, &[online])?.len(), 1);
    Ok(())
}
