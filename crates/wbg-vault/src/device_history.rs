//! Owner-selected conversation updates between linked devices. The `SQLCipher`
//! transaction pins the approval, contact policy and selection while sealing.
//! Only a single-use transfer secret is ever passed to the envelope opener.

use super::{
    LIFETIME_SECONDS, Result, VaultDb, decode, has_table, invalid, revoked, roster, target, verify,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use wbg_crypto::{AccountId, IdentityDescriptor, IdentityKeyPair};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[path = "device_catchup.rs"]
pub(super) mod catchup;
#[path = "device_feed.rs"]
pub mod feed;

#[derive(Clone, Copy)]
enum RequestKind<'a> {
    Recent,
    Shared,
    CatchUp(Option<&'a str>),
}

#[derive(Clone, Copy)]
enum Selection<'a> {
    Recent(&'a str, &'a [&'a str]),
    Contacts(&'a str, &'a [&'a str]),
    Mixed(&'a str, MixedSelection<'a>),
    Shared(&'a str, &'a [&'a str], feed::Route),
    CatchUp(&'a str, &'a str, Option<feed::Route>),
    Automatic(&'a feed::Request),
}

const REQUEST: &[u8] = b"wbg.v0.linked-history.request.v2\0";
const SNAPSHOT: &[u8] = b"wbg.v0.linked-history.snapshot.v2\0";
const PREFIX: &str = "WBG-HISTORY-2:";
// Distinct from an empty history, which means the owner removed all texts.
const CONTACTS: &[u8] = b"wbg.contacts.v1\0";
const MIXED: &[u8] = b"wbg.mixed-copy.v1\0";
const MAX_BYTES: usize = 60 * 1024;
const MAX_MESSAGES: usize = 50;
const MAX_TEXT: usize = 8192;
/// Maximum conversations selected for a single signed update.
pub const MAX_SELECTION: usize = 16;
const MAX_SAVED: i64 = 128;

/// The latest signed transfer request, without the single-use opening key.
pub struct PendingUpdate {
    /// The original text to transfer privately to the owner.
    pub code: String,
    /// A continuation is bound to one saved conversation.
    pub contact: Option<String>,
    /// Original expiry in Unix seconds. Reopening never renews it.
    pub expires_at: u64,
}

/// Two disjoint, explicit selections for one recent copy. Neither grants
/// ongoing access. Only conversations may be read from the message store.
#[derive(Clone, Copy)]
pub struct MixedSelection<'a> {
    pub conversations: &'a [&'a str],
    pub names_only: &'a [&'a str],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MixedCopy {
    histories: Vec<History>,
    names_only: Vec<ContactLabel>,
}

/// Authenticated device-list update with optional conversations.
pub struct LinkedUpdate {
    /// Snapshot at the time of the owner's response.
    pub roster: roster::DeviceRoster,
    /// Only included contacts are refreshed. An empty list is a roster update.
    pub histories: Vec<History>,
    /// Number of names and IDs refreshed without transferring any texts.
    pub contacts_only: usize,
    /// Authenticated IDs in transfer order for a fully applied contacts-only copy.
    pub copied_contacts: Vec<String>,
    /// Conflicting manual labels skipped in favor of a signed history sync.
    pub kept_names: usize,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct ContactLabel {
    contact: String,
    alias: String,
}

/// One choice in the linked profile's local conversation picker.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
pub struct SavedContact {
    /// Contact ID checked by the original account.
    pub contact: String,
    /// This device's private name, falling back to the last received label.
    pub alias: String,
    /// The linked device has chosen its own name for this conversation.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub named_here: bool,
    /// A local history subscription exists. The original may have withdrawn it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub history_shared: bool,
    /// The last authenticated page said that more changes were available.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub history_incomplete: bool,
}

/// A read-only view of a selected conversation, never an active DM session.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct History {
    /// Verified contact's account ID.
    pub contact: String,
    /// Original device's label for the contact.
    pub alias: String,
    /// Eligible messages in chronological order.
    pub messages: Vec<HistoryText>,
    /// Whether another older page is available in this device's saved copy.
    #[serde(skip_deserializing, skip_serializing_if = "std::ops::Not::not")]
    pub older: bool,
    /// Present only for full-history catch-up. True means more transfers remain.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub catch_up: Option<bool>,
}

/// Local reader metadata, kept outside signed history and network messages.
pub struct SavedPage {
    /// Saved conversation with internal message tags removed.
    pub history: History,
    /// Number of newer texts skipped, counted from the latest message.
    pub offset: u64,
    /// Zero-based positions of newly opened texts in chronological order.
    pub new_positions: Vec<usize>,
    /// Outgoing texts independently verified from another linked device.
    pub other_device_positions: Vec<usize>,
    /// First newly displayed reply from another device on this page.
    pub first_linked_reply: Option<usize>,
}

#[derive(Clone, Copy)]
enum PageAccess<'a> {
    Inspect,
    Search(&'a str),
    Display,
    OnlyUnreadChat,
    OnlyActivityChat(Option<&'a [&'a str]>),
    OnlyIn {
        selected: &'a [&'a str],
        replies: bool,
    },
    LinkedReply,
    OnlyLinkedReplyChat,
    LastChat,
}

// A reminder from a different conversation makes automatic selection unsafe.
// The page lookup separately requires a matching reminder in the chosen chat.
fn other_reminders(conn: &Connection, contact: &str, replies: bool) -> Result<bool> {
    let table = catchup::reminder_table(replies);
    if !has_table(conn, table)? {
        return Err(invalid());
    }
    Ok(conn.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE contact<>?1)"),
        [contact],
        |row| row.get(0),
    )?)
}

fn other_selected_reminders(
    conn: &Connection,
    contact: &str,
    selected: &[&str],
    replies: bool,
) -> Result<bool> {
    let table = catchup::reminder_table(replies);
    let mut query = conn.prepare(&format!(
        "SELECT EXISTS(SELECT 1 FROM {table} WHERE contact=?1)"
    ))?;
    for &id in selected {
        if id != contact && query.query_row([id], |row| row.get::<_, bool>(0))? {
            return Ok(true);
        }
    }
    Ok(false)
}

// A notification cannot identify a chat or the kind of activity. Check
// both reminder tables inside the page-opening transaction. A larger
// offset means an older page, even for a backdated history import.
fn activity_offset(conn: &Connection, history: &History, selected: Option<&[&str]>) -> Result<u64> {
    let mut oldest = None;
    for replies in [false, true] {
        let table = catchup::reminder_table(replies);
        if !has_table(conn, table)? {
            continue;
        }
        let ambiguous = match selected {
            Some(ids) => other_selected_reminders(conn, &history.contact, ids, replies)?,
            None => other_reminders(conn, &history.contact, replies)?,
        };
        if ambiguous {
            return Err(invalid());
        }
        let any: bool = conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE contact=?1)"),
            [&history.contact],
            |r| r.get(0),
        )?;
        if any {
            oldest = oldest.max(Some(catchup::first_unopened_offset(
                conn, history, replies,
            )?));
        }
    }
    oldest.ok_or_else(invalid)
}

/// Plain text only. No media keys, reply references, routing or session data.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct HistoryText {
    // Only recent snapshots need an opaque key to reconcile locally received
    // device texts. A full catch-up already carries a key on each change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tag: Option<String>,
    /// True for messages sent by the linked account.
    pub outgoing: bool,
    /// Original send time in milliseconds.
    pub created_at_ms: u64,
    /// Current message text.
    pub body: String,
}

// Different linked devices can send in the same clock tick. Recent copies
// arrive in the original's ID order, while live and full-history rows use
// opaque tags. Use the same tie-breaker in every linked view. Legacy rows
// without tags retain their relative order. Keep tags in storage only.
fn sort_messages(messages: &mut [HistoryText]) {
    messages.sort_by(|a, b| {
        a.created_at_ms
            .cmp(&b.created_at_ms)
            .then_with(|| a.tag.cmp(&b.tag))
    });
}

fn hide_tags(messages: &mut [HistoryText]) {
    for message in messages {
        message.tag = None;
    }
}

pub(super) fn fresh(issued: u64, now: u64) -> Result<()> {
    if issued == 0 || now < issued || now - issued >= LIFETIME_SECONDS {
        return Err(invalid());
    }
    Ok(())
}

pub(super) struct Confirmed {
    pub(super) account: AccountId,
    pub(super) owner_key: [u8; 32],
    pub(super) owner_route: [u8; 32],
    pub(super) device: [u8; 32],
}

pub(super) fn confirmed(conn: &Connection) -> Result<Confirmed> {
    let (req, saved) = target(conn)?;
    let code = saved.ok_or_else(invalid)?;
    let account = req.approved_account(&code)?;
    let proof: [u8; 128] = if code.starts_with(super::PINNED_PREFIX) {
        decode(super::split_approval(&code)?.0, super::PINNED_PREFIX)?
    } else {
        decode(&code, "WBG-APPROVAL-1:")?
    };
    Ok(Confirmed {
        account,
        owner_key: proof[..32].try_into().map_err(|_| invalid())?,
        owner_route: proof[32..64].try_into().map_err(|_| invalid())?,
        device: req.0[..32].try_into().map_err(|_| invalid())?,
    })
}

fn public(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

fn snapshot_header(
    account: AccountId,
    device: &[u8; 32],
    recipient: &[u8; 32],
    issued: u64,
    previous: &[u8; 32],
) -> Vec<u8> {
    [
        SNAPSHOT,
        account.as_bytes(),
        device,
        recipient,
        &issued.to_be_bytes(),
        previous,
    ]
    .concat()
}

pub(super) fn verified_contact(
    conn: &Connection,
    account: &str,
    contact: &str,
) -> Result<(String, IdentityDescriptor)> {
    let (alias, descriptor) = conn
        .query_row(
            "SELECT alias, descriptor_cbor FROM contacts c
         WHERE c.contact_id = ?1 AND verified = 1 AND c.contact_id <> ?2
         AND EXISTS (SELECT 1 FROM dm_sessions WHERE contact_id = ?1)
         AND NOT EXISTS (SELECT 1 FROM blocked_dm_contacts WHERE contact_id = ?1)
         AND NOT EXISTS (SELECT 1 FROM removed_dm_contacts WHERE contact_id = ?1)
         AND NOT EXISTS (SELECT 1 FROM dm_retention WHERE contact_id = ?1)",
            params![contact, account],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?
        .ok_or_else(invalid)?;
    let peer = IdentityDescriptor::from_bytes(&descriptor).map_err(|_| invalid())?;
    if peer.account_id().to_wbg0_string() != contact || alias.len() > 512 {
        return Err(invalid());
    }
    Ok((alias, peer))
}

const ELIGIBLE: &str = "scope_kind = 'dm' AND scope_id = ?1 AND sender_id IN (?1, ?2)
         AND deleted = 0 AND body <> '' AND length(CAST(body AS BLOB)) <= ?3
         AND attachments_json IN ('', '[]') AND embed_json = ''
         AND NOT EXISTS (SELECT 1 FROM tombstones t WHERE t.message_id = m.message_id)
         AND NOT EXISTS (SELECT 1 FROM dm_expirations e WHERE e.message_id = m.message_id)";

// Only an owner-authorized contact or conversation export carries the
// override. Normal messages and peer identity checks keep the original alias.
fn linked_name(conn: &Connection, account: &str, contact: &str) -> Result<String> {
    let (alias, _) = verified_contact(conn, account, contact)?;
    Ok(VaultDb::display_name_in(conn, contact)?.unwrap_or(alias))
}

fn selected(conn: &Connection, account: &str, contact: &str) -> Result<History> {
    let alias = linked_name(conn, account, contact)?;
    let mut statement = conn.prepare(&format!(
        "SELECT sender_id, created_at_ms, body, message_id FROM messages m WHERE {ELIGIBLE}
         ORDER BY created_at_ms DESC, message_id DESC LIMIT ?4"
    ))?;
    let mut history = History {
        alias,
        contact: contact.to_owned(),
        messages: vec![],
        older: false,
        catch_up: None,
    };
    // Reserve room for the JSON wrapper, contact ID and escaped alias.
    let mut remaining = MAX_BYTES - 4096;
    let mut rows = statement.query(params![
        contact,
        account,
        i64::try_from(MAX_TEXT).map_err(|_| invalid())?,
        i64::try_from(MAX_MESSAGES).map_err(|_| invalid())?
    ])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(3)?;
        let item = HistoryText {
            tag: id
                .starts_with("dm-")
                .then(|| hex::encode(blake3::hash(id.as_bytes()).as_bytes())),
            outgoing: row.get::<_, String>(0)? == account,
            created_at_ms: u64::try_from(row.get::<_, i64>(1)?).map_err(|_| invalid())?,
            body: row.get(2)?,
        };
        let size = Zeroizing::new(serde_json::to_vec(&item).map_err(|_| invalid())?).len() + 1;
        if size > remaining {
            break;
        }
        remaining -= size;
        history.messages.push(item);
    }
    // An explicitly selected empty conversation clears previously copied
    // messages when its last eligible text has been deleted.
    history.messages.reverse();
    Ok(history)
}

fn validate(history: &History) -> Result<()> {
    let id = AccountId::from_wbg0_string(&history.contact).map_err(|_| invalid())?;
    if id.to_wbg0_string() != history.contact
        || history.alias.len() > 512
        || history.messages.len() > MAX_MESSAGES
        || history
            .messages
            .iter()
            .any(|m| m.body.is_empty() || m.body.len() > MAX_TEXT)
    {
        return Err(invalid());
    }
    Ok(())
}

fn parse(bytes: &[u8]) -> Result<History> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    let history = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    validate(&history)?;
    Ok(history)
}

fn decode_selection(bytes: &[u8], account: AccountId) -> Result<(Vec<History>, Vec<ContactLabel>)> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    let (histories, labels) = if let Some(body) = bytes.strip_prefix(MIXED) {
        let copy: MixedCopy = serde_json::from_slice(body).map_err(|_| invalid())?;
        if copy.names_only.is_empty() {
            return Err(invalid());
        }
        (copy.histories, copy.names_only)
    } else {
        let histories = match bytes.first() {
            None => return Ok((vec![], vec![])),
            Some(b'{') => vec![parse(bytes)?],
            Some(b'[') => serde_json::from_slice(bytes).map_err(|_| invalid())?,
            _ => return Err(invalid()),
        };
        (histories, Vec::new())
    };
    if histories.is_empty() || histories.len() + labels.len() > MAX_SELECTION {
        return Err(invalid());
    }
    let mut seen = std::collections::BTreeSet::new();
    for history in &histories {
        validate(history)?;
        if history.contact == account.to_wbg0_string() || !seen.insert(&history.contact) {
            return Err(invalid());
        }
    }
    if labels.iter().any(|label| !seen.insert(&label.contact)) {
        return Err(invalid());
    }
    Ok((histories, labels))
}

fn has_reply_origins(conn: &Connection, contact: &str) -> Result<bool> {
    Ok(has_table(conn, "device_history_other_replies")?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_history_other_replies WHERE contact=?1)",
            [contact],
            |r| r.get::<_, bool>(0),
        )?)
}

fn reconcile_origin(
    conn: &Connection,
    contact: &str,
    tag: &[u8; 32],
    text: Option<&HistoryText>,
) -> Result<()> {
    // Discard the marker on deletion, a change of direction or any edit.
    let stamp = text
        .filter(|t| t.outgoing)
        .map(|t| *reply_stamp(tag, t.created_at_ms, &t.body).as_bytes());
    conn.execute(
        "DELETE FROM device_history_other_replies WHERE contact=?1 AND tag=?2 AND stamp IS NOT ?3",
        params![contact, tag, stamp],
    )?;
    Ok(())
}

fn save_copy(conn: &Connection, history: &History) -> Result<()> {
    let has_texts = has_table(conn, "device_history_texts")?;
    let origins = has_reply_origins(conn, &history.contact)?;
    // A recent snapshot can supersede a live row. Retain its marker while
    // the text is still in the new snapshot or the indexed catch-up rows.
    if has_table(conn, "device_history_unopened")? {
        let old = conn
            .query_row(
                "SELECT snapshot FROM device_link_conversations WHERE contact=?1
                 AND (?2 OR EXISTS(SELECT 1 FROM device_history_unopened WHERE contact=?1))",
                params![history.contact, origins],
                |row| Ok(Zeroizing::new(row.get::<_, Vec<u8>>(0)?)),
            )
            .optional()?;
        if let Some(bytes) = old {
            let previous = parse(&bytes)?;
            for tag in previous.messages.iter().filter_map(|m| m.tag.as_ref()) {
                if !history.messages.iter().any(|m| m.tag.as_ref() == Some(tag)) {
                    let mut key = [0; 32];
                    hex::decode_to_slice(tag, &mut key).map_err(|_| invalid())?;
                    conn.execute(
                        "DELETE FROM device_history_unopened WHERE contact=?1 AND tag=?2
                         AND NOT EXISTS(SELECT 1 FROM device_history_texts WHERE contact=?1 AND tag=?2)",
                        params![history.contact, key],
                    )?;
                    if origins {
                        conn.execute(
                            "DELETE FROM device_history_other_replies WHERE contact=?1 AND tag=?2
                             AND NOT EXISTS(SELECT 1 FROM device_history_texts WHERE contact=?1 AND tag=?2)",
                            params![history.contact, key],
                        )?;
                    }
                }
            }
        }
    }
    for item in &history.messages {
        let Some(tag) = &item.tag else { continue };
        let mut key = [0u8; 32];
        hex::decode_to_slice(tag, &mut key).map_err(|_| invalid())?;
        if origins {
            reconcile_origin(conn, &history.contact, &key, Some(item))?;
        }
        super::chat::inbox::observed(conn, &history.contact, &key)?;
        if has_texts {
            finish_live_receipt(conn, &history.contact, &key)?;
            conn.execute(
                "DELETE FROM device_history_texts WHERE contact=?1 AND tag=?2",
                params![history.contact, key],
            )?;
        }
    }
    let bytes = Zeroizing::new(serde_json::to_vec(history).map_err(|_| invalid())?);
    // REPLACE assigns a fresh rowid, so history-show can open the most
    // recently refreshed conversation even if the wall clock moves back.
    conn.execute(
        "INSERT OR REPLACE INTO device_link_conversations(contact,alias,snapshot)
                  VALUES (?1,?2,?3)",
        params![history.contact, history.alias, bytes.as_slice()],
    )?;
    Ok(())
}

// Catch-up can overtake a lost live receipt. Once an authenticated history
// update has handled the tag, a delayed receipt must not overwrite an edit
// or restore a text that has since been removed.
pub(super) fn await_live_receipt(conn: &Connection, contact: &str, id: &str) -> Result<()> {
    catchup::local_tables(conn)?;
    // Only one packet can be in flight. Before replacing that slot, keep
    // any unresolved inbox deadline for reconciliation with signed history.
    // Never retain an expired packet, message body or permission to retry.
    if has_table(conn, "linked_inbox_reply_deadlines")? {
        conn.execute(
            "INSERT INTO device_history_unconfirmed(contact,tag,expires)
             SELECT w.contact,w.tag,d.expires FROM device_history_waiting w
             JOIN linked_inbox_reply_deadlines d USING(contact) WHERE w.contact=?1",
            [contact],
        )?;
    }
    conn.execute(
        "INSERT OR REPLACE INTO device_history_waiting VALUES (?1,?2)",
        params![contact, blake3::hash(id.as_bytes()).as_bytes()],
    )?;
    Ok(())
}

// A sealed reply is absent from local history until its receipt commits or
// the original sends it back. Only an exact, still-visible outgoing copy
// permits the user to stop retrying. A tombstone alone is insufficient.
pub(super) fn has_synced_reply(
    conn: &Connection,
    contact: &str,
    id: &str,
    sent_ms: u64,
    body: &str,
) -> Result<bool> {
    if !has_table(conn, "device_link_conversations")? || !has_table(conn, "device_history_texts")? {
        return Ok(false);
    }
    let tag = blake3::hash(id.as_bytes());
    if conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM device_history_texts
         WHERE contact=?1 AND tag=?2 AND outgoing=1 AND created=?3 AND body=?4)",
        params![
            contact,
            tag.as_bytes(),
            i64::try_from(sent_ms).map_err(|_| invalid())?,
            body
        ],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(true);
    }
    let snapshot = conn
        .query_row(
            "SELECT snapshot FROM device_link_conversations WHERE contact=?1",
            [contact],
            |row| Ok(Zeroizing::new(row.get::<_, Vec<u8>>(0)?)),
        )
        .optional()?;
    let Some(snapshot) = snapshot else {
        return Ok(false);
    };
    let copy = parse(&snapshot)?;
    let key = tag.to_hex();
    Ok(copy.contact == contact
        && copy.messages.iter().any(|text| {
            text.outgoing
                && text.tag.as_deref() == Some(key.as_str())
                && text.created_at_ms == sent_ms
                && text.body == body
        }))
}

fn finish_live_receipt(conn: &Connection, contact: &str, tag: &[u8; 32]) -> Result<bool> {
    if !has_table(conn, "device_history_waiting")? {
        return Ok(false);
    }
    // Only the current tag can authorize saving a live reply. Resolving an
    // older warning must never restore a deleted or superseded message.
    if has_table(conn, "device_history_unconfirmed")? {
        conn.execute(
            "DELETE FROM device_history_unconfirmed WHERE contact=?1 AND tag=?2",
            params![contact, tag],
        )?;
    }
    Ok(conn.execute(
        "DELETE FROM device_history_waiting WHERE contact=?1 AND tag=?2",
        params![contact, tag],
    )? == 1)
}

pub(super) fn save_live(
    conn: &Connection,
    contact: &str,
    id: &str,
    outgoing: bool,
    created: u64,
    body: &str,
) -> Result<()> {
    prepare_copies(conn)?;
    catchup::local_tables(conn)?;
    if outgoing && !finish_live_receipt(conn, contact, blake3::hash(id.as_bytes()).as_bytes())? {
        return Ok(());
    }
    insert_live_text(conn, contact, id, outgoing, created, body)
}

// Bind local attribution to the exact verified text. A subsequent edit by
// the original desktop can keep the same message tag and timestamp.
fn reply_stamp(tag: &[u8; 32], created: u64, body: &str) -> blake3::Hash {
    blake3::Hasher::new()
        .update(tag)
        .update(&created.to_le_bytes())
        .update(body.as_bytes())
        .finalize()
}

// Another device's verified reply must never resolve this device's
// pending packet or create an incoming unread reminder. A signed history
// update may have arrived first. Never restore a deleted or edited text.
pub(super) fn save_linked_reply(
    conn: &Connection,
    contact: &str,
    id: &str,
    created: u64,
    body: &str,
) -> Result<bool> {
    let tag = blake3::hash(id.as_bytes());
    let seen = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM linked_inbox_seen WHERE contact=?1 AND tag=?2)",
        params![contact, tag.as_bytes()],
        |r| r.get::<_, bool>(0),
    )?;
    if seen && !has_synced_reply(conn, contact, id, created, body)? {
        return Ok(false);
    }
    prepare_copies(conn)?;
    catchup::local_tables(conn)?;
    if !seen {
        insert_live_text(conn, contact, id, true, created, body)?;
        super::chat::inbox::observed(conn, contact, tag.as_bytes())?;
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_history_other_replies(
        contact TEXT NOT NULL, tag BLOB NOT NULL, stamp BLOB NOT NULL,
        PRIMARY KEY(contact,tag)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS device_history_unseen_replies(
        contact TEXT NOT NULL, tag BLOB NOT NULL,
        PRIMARY KEY(contact,tag),
        FOREIGN KEY(contact,tag) REFERENCES device_history_other_replies(contact,tag)
            ON DELETE CASCADE
    ) WITHOUT ROWID;",
    )?;
    conn.execute(
        "INSERT INTO device_history_other_replies VALUES (?1,?2,?3)
         ON CONFLICT(contact,tag) DO UPDATE SET stamp=excluded.stamp",
        params![
            contact,
            tag.as_bytes(),
            reply_stamp(tag.as_bytes(), created, body).as_bytes()
        ],
    )?;
    // Only new live copies need a reminder. Replays preserve the current
    // state, and a copy already known through history only gains attribution.
    if !seen {
        conn.execute(
            "INSERT INTO device_history_unseen_replies VALUES (?1,?2)",
            params![contact, tag.as_bytes()],
        )?;
    }
    Ok(!seen)
}

// A local name and the first live text may arrive in either order.
// Only the first writer creates the empty saved conversation.
fn create_live_copy(conn: &Connection, contact: &str) -> Result<bool> {
    if !conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM device_link_conversations WHERE contact=?1)",
        [contact],
        |r| r.get::<_, bool>(0),
    )? {
        if conn.query_row("SELECT count(*) FROM device_link_conversations", [], |r| {
            r.get::<_, i64>(0)
        })? >= MAX_SAVED
        {
            return Err(invalid());
        }
        save_copy(
            conn,
            &History {
                contact: contact.to_owned(),
                alias: contact.to_owned(),
                messages: vec![],
                older: false,
                catch_up: None,
            },
        )?;
        return Ok(true);
    }
    Ok(false)
}

fn insert_live_text(
    conn: &Connection,
    contact: &str,
    id: &str,
    outgoing: bool,
    created: u64,
    body: &str,
) -> Result<()> {
    create_live_copy(conn, contact)?;
    let tag = blake3::hash(id.as_bytes());
    conn.execute(
        "INSERT INTO device_history_texts VALUES (?1,?2,?3,?4,?5)",
        params![
            contact,
            tag.as_bytes(),
            outgoing,
            i64::try_from(created).map_err(|_| invalid())?,
            body
        ],
    )?;
    if !outgoing {
        conn.execute(
            "INSERT OR IGNORE INTO device_history_unopened VALUES (?1,?2)",
            params![contact, tag.as_bytes()],
        )?;
    }
    Ok(())
}

fn prepare_copies(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_link_conversations (
        contact TEXT NOT NULL UNIQUE, alias TEXT NOT NULL,
        snapshot BLOB NOT NULL CHECK(length(snapshot) <= 61440)
    );
    CREATE TABLE IF NOT EXISTS device_link_names (
        contact TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS device_history_last_opened (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), contact TEXT NOT NULL
    )",
    )?;
    // Move a legacy single copy transactionally, without changing the
    // one-time secret or the device-list checkpoint of a pending request.
    if has_table(conn, "device_link_history")? {
        let old = conn
            .query_row(
                "SELECT snapshot FROM device_link_history
            WHERE singleton=1 AND snapshot IS NOT NULL",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(bytes) = old {
            let history = parse(&Zeroizing::new(bytes))?;
            save_copy(conn, &history)?;
            conn.execute(
                "UPDATE device_link_history SET snapshot=NULL WHERE singleton=1",
                [],
            )?;
        }
    }
    Ok(())
}

fn selected_labels(
    conn: &Connection,
    account: &str,
    contacts: &[&str],
) -> Result<Vec<ContactLabel>> {
    if contacts.is_empty() || contacts.len() > MAX_SELECTION {
        return Err(invalid());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut labels = Vec::new();
    for &contact in contacts {
        if !seen.insert(contact) {
            return Err(invalid());
        }
        labels.push(ContactLabel {
            contact: contact.to_owned(),
            alias: linked_name(conn, account, contact)?,
        });
    }
    Ok(labels)
}

// A manual copy does not carry a per-name revision. If a signed history
// page overlaps its request, prefer that page for this contact only.
// The request's deletion also clears these IDs on replacement or import.
fn note_synced_name(conn: &Connection, contact: &str) -> Result<()> {
    if !has_table(conn, "device_history_request")?
        || !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_history_request WHERE code GLOB ?1)",
            [format!("{PREFIX}*")],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(());
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_history_synced_names (
            contact TEXT PRIMARY KEY,
            request INTEGER NOT NULL REFERENCES device_history_request(singleton) ON DELETE CASCADE
        )",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO device_history_synced_names(contact,request) VALUES (?1,1)",
        [contact],
    )?;
    Ok(())
}

fn import_contacts(
    conn: &Connection,
    account: AccountId,
    labels: &[ContactLabel],
) -> Result<(usize, usize)> {
    if labels.is_empty() || labels.len() > MAX_SELECTION {
        return Err(invalid());
    }
    prepare_copies(conn)?;
    let synced = has_table(conn, "device_history_synced_names")?;
    let mut kept = 0;
    let mut seen = std::collections::BTreeSet::new();
    for label in labels.iter().rev() {
        let id = AccountId::from_wbg0_string(&label.contact).map_err(|_| invalid())?;
        if id == account
            || id.to_wbg0_string() != label.contact
            || label.alias.len() > 512
            || !seen.insert(id.to_wbg0_string())
        {
            return Err(invalid());
        }
        if synced
            && conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_history_synced_names
             JOIN device_link_conversations USING(contact) WHERE contact=?1 AND alias<>?2)",
                params![label.contact, label.alias],
                |r| r.get::<_, bool>(0),
            )?
        {
            kept += 1;
            continue;
        }
        // Updating a label must never replace a snapshot, touch a receipt or
        // reset a catch-up cursor. A new contact starts with an empty view.
        if conn.execute(
            "UPDATE device_link_conversations SET alias=?1 WHERE contact=?2",
            params![label.alias, label.contact],
        )? == 0
        {
            save_copy(
                conn,
                &History {
                    contact: label.contact.clone(),
                    alias: label.alias.clone(),
                    messages: vec![],
                    older: false,
                    catch_up: None,
                },
            )?;
        }
    }
    Ok((labels.len() - kept, kept))
}

fn selected_histories(conn: &Connection, account: &str, contacts: &[&str]) -> Result<Vec<History>> {
    if contacts.len() > MAX_SELECTION {
        return Err(invalid());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut histories = Vec::new();
    for &contact in contacts {
        if !seen.insert(contact) {
            return Err(invalid());
        }
        let history = selected(conn, account, contact)?;
        validate(&history)?;
        histories.push(history);
    }
    Ok(histories)
}

fn copy_payload(value: &impl Serialize, prefix: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(prefix.to_vec());
    serde_json::to_writer(&mut *bytes, value).map_err(|_| invalid())?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    Ok(bytes)
}

// Both offline transfers and live replies must authenticate the one-time
// recipient, original account and most recently observed device list.
fn accept_snapshot<'a>(
    conn: &Connection,
    link: &Confirmed,
    secret: &[u8; 32],
    issued: u64,
    bytes: &'a [u8],
) -> Result<(roster::DeviceRoster, &'a [u8])> {
    let (signed, sig) = bytes.split_at(bytes.len().checked_sub(64).ok_or_else(invalid)?);
    let previous = roster::pin(conn, &link.device)?;
    let header = snapshot_header(
        link.account,
        &link.device,
        &public(secret),
        issued,
        &previous,
    );
    let payload = signed.strip_prefix(header.as_slice()).ok_or_else(invalid)?;
    verify(&link.owner_key, signed, sig)?;
    let (size, payload) = payload.split_first_chunk::<2>().ok_or_else(invalid)?;
    let (view, body) = payload
        .split_at_checked(usize::from(u16::from_be_bytes(*size)))
        .ok_or_else(invalid)?;
    Ok((roster::accept(conn, &link.device, view)?, body))
}

impl VaultDb {
    /// Issue a one-time request on a confirmed linked device. Replaces only
    /// the pending request and keeps the last successfully imported copy.
    ///
    /// # Errors
    /// Rejects unconfirmed or revoked links, invalid clocks and storage failure.
    pub fn request_linked_history(&self, now: u64) -> Result<String> {
        self.history_request(now, RequestKind::Recent)
    }

    /// Request the first page of an explicitly authorized full conversation,
    /// or resume a saved contact using its last committed checkpoint.
    ///
    /// # Errors
    /// Rejects unconfirmed links, unknown checkpoints and storage failure.
    pub fn request_linked_catchup(&self, contact: Option<&str>, now: u64) -> Result<String> {
        self.history_request(now, RequestKind::CatchUp(contact))
    }

    /// Request initial ongoing access to owner-selected chats in one transfer.
    ///
    /// # Errors
    /// Rejects revoked or unconfirmed links and invalid clocks.
    pub fn request_shared_histories(&self, now: u64) -> Result<String> {
        self.history_request(now, RequestKind::Shared)
    }

    fn history_request(&self, now: u64, kind: RequestKind<'_>) -> Result<String> {
        fresh(now, now)?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let link = confirmed(&tx)?;
        let seed = Zeroizing::new(tx.query_row(
            "SELECT seed FROM device_link_target WHERE singleton = 1",
            [],
            |r| r.get::<_, [u8; 32]>(0),
        )?);
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(secret.as_mut()).map_err(|_| invalid())?;
        let mut request = [link.device.as_slice(), &public(&secret), &now.to_be_bytes()].concat();
        let checkpoint = roster::pin(&tx, &link.device)?;
        request.extend_from_slice(&checkpoint);
        let (domain, prefix) = if matches!(kind, RequestKind::Shared) {
            catchup::begin(&tx, None)?;
            tx.execute("INSERT INTO device_history_batch VALUES (1)", [])?;
            (feed::BATCH_REQUEST, feed::BATCH_PREFIX)
        } else if let RequestKind::CatchUp(contact) = kind {
            request.extend_from_slice(&catchup::begin(&tx, contact)?);
            (catchup::REQUEST, catchup::PREFIX)
        } else {
            catchup::cancel(&tx)?;
            (REQUEST, PREFIX)
        };
        let sig = SigningKey::from_bytes(&seed)
            .sign(&[domain, link.account.as_bytes(), &request].concat());
        request.extend_from_slice(&sig.to_bytes());
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_link_history (
              singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
              secret BLOB CHECK(length(secret) = 32),
              issued INTEGER,
              snapshot BLOB CHECK(length(snapshot) <= 61440)
            );
            CREATE TABLE IF NOT EXISTS device_history_request (
              singleton INTEGER PRIMARY KEY REFERENCES device_link_history(singleton) ON DELETE CASCADE,
              code TEXT NOT NULL CHECK(length(code) BETWEEN 1 AND 300),
              contact TEXT,
              checkpoint BLOB NOT NULL CHECK(length(checkpoint) = 32)
            );
            CREATE TRIGGER IF NOT EXISTS clear_device_history_request
            AFTER UPDATE OF secret, issued ON device_link_history
            BEGIN
              DELETE FROM device_history_request WHERE singleton = NEW.singleton;
            END;",
        )?;
        tx.execute(
            "INSERT INTO device_link_history (singleton, secret, issued) VALUES (1, ?1, ?2)
             ON CONFLICT(singleton) DO UPDATE SET secret = excluded.secret, issued = excluded.issued",
            params![secret.as_slice(), i64::try_from(now).map_err(|_| invalid())?],
        )?;
        let code = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(request));
        let contact = match kind {
            RequestKind::CatchUp(id) => id,
            _ => None,
        };
        tx.execute(
            "INSERT INTO device_history_request VALUES (1, ?1, ?2, ?3)",
            params![code, contact, checkpoint.as_slice()],
        )?;
        tx.commit()?;
        Ok(code)
    }

    /// Show the original request without signing again or changing the
    /// outstanding transfer. Older profiles can still import without a record.
    ///
    /// # Errors
    /// Rejects unconfirmed or revoked links, changed checkpoints, expired or
    /// consumed requests, and missing records.
    pub fn pending_linked_update(&self, now: u64) -> Result<PendingUpdate> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let link = confirmed(&tx)?;
        if !has_table(&tx, "device_history_request")? {
            return Err(invalid());
        }
        let (code, contact, issued): (String, Option<String>, i64) = tx
            .query_row(
                "SELECT r.code, r.contact, h.issued FROM device_history_request r
                 JOIN device_link_history h USING(singleton)
                 WHERE r.singleton=1 AND h.secret IS NOT NULL AND r.checkpoint=?1",
                [roster::pin(&tx, &link.device)?],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or_else(invalid)?;
        // A previous build may have kept the request after a shared sync.
        // Verify its chat checkpoint as well as the signed device list.
        if let Some(id) = &contact
            && !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_history_progress
                 JOIN device_history_pending USING(token) WHERE contact=?1 AND singleton=1)",
                [id],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(invalid());
        }
        let issued = u64::try_from(issued).map_err(|_| invalid())?;
        fresh(issued, now)?;
        Ok(PendingUpdate {
            code,
            contact,
            expires_at: issued.checked_add(LIFETIME_SECONDS).ok_or_else(invalid)?,
        })
    }

    /// Seal the active device list and the selected verified conversations.
    /// Require continuity with the recipient's signed request.
    ///
    /// # Errors
    /// Refuses an unauthorized device, duplicate or ineligible contacts,
    /// an oversized selection, a bad signature or a sealing failure.
    pub fn export_linked_history(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        request: &str,
        contacts: &[&str],
        now: u64,
        seal: impl FnOnce(&[u8; 32], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        self.seal_history(
            signer,
            device,
            Selection::Recent(request, contacts),
            now,
            seal,
        )
    }

    /// Seal only selected verified names and IDs alongside the device list.
    ///
    /// # Errors
    /// Refuses empty, duplicate or ineligible selections and unapproved requests.
    pub fn export_linked_contacts(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        request: &str,
        contacts: &[&str],
        now: u64,
        seal: impl FnOnce(&[u8; 32], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        self.seal_history(
            signer,
            device,
            Selection::Contacts(request, contacts),
            now,
            seal,
        )
    }

    /// Send recent texts and names-only contacts in one signed, sealed update.
    ///
    /// # Errors
    /// Rejects empty or overlapping groups, invalid contacts, oversized
    /// selections and requests from unapproved or revoked devices.
    pub fn export_linked_mixed(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        request: &str,
        selection: MixedSelection<'_>,
        now: u64,
        seal: impl FnOnce(&[u8; 32], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let MixedSelection {
            conversations,
            names_only,
        } = selection;
        if conversations.is_empty()
            || names_only.is_empty()
            || conversations.len() + names_only.len() > MAX_SELECTION
            || conversations.iter().any(|id| names_only.contains(id))
        {
            return Err(invalid());
        }
        self.seal_history(
            signer,
            device,
            Selection::Mixed(request, selection),
            now,
            seal,
        )
    }

    /// Authorize one full-history page for one independently selected contact.
    ///
    /// # Errors
    /// Rejects recent-copy requests, stale or unrelated checkpoints and
    /// unauthorized contacts or devices.
    pub fn export_linked_catchup(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        request: &str,
        contact: &str,
        now: u64,
        seal: impl FnOnce(&[u8; 32], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        self.seal_history(
            signer,
            device,
            Selection::CatchUp(request, contact, None),
            now,
            seal,
        )
    }

    fn seal_history(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        selection: Selection<'_>,
        now: u64,
        seal: impl FnOnce(&[u8; 32], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let (raw, domain) = match selection {
            Selection::Recent(request, _)
            | Selection::Contacts(request, _)
            | Selection::Mixed(request, _) => (decode::<168>(request, PREFIX)?.to_vec(), REQUEST),
            Selection::Shared(request, ..) => (
                decode::<168>(request, feed::BATCH_PREFIX)?.to_vec(),
                feed::BATCH_REQUEST,
            ),
            Selection::Automatic(request) => (request.bytes().to_vec(), feed::DOMAIN),
            Selection::CatchUp(request, ..) => (
                decode::<200>(request, catchup::PREFIX)?.to_vec(),
                catchup::REQUEST,
            ),
        };
        let (raw, signature) = raw.split_at(raw.len() - 64);
        let previous = raw[72..104].try_into().map_err(|_| invalid())?;
        let recipient: [u8; 32] = raw[32..64].try_into().map_err(|_| invalid())?;
        let issued = u64::from_be_bytes(raw[64..72].try_into().map_err(|_| invalid())?);
        fresh(issued, now)?;
        if raw[..32] != *device {
            return Err(invalid());
        }
        let account = signer.account_id();
        verify(
            device,
            &[domain, account.as_bytes(), raw].concat(),
            signature,
        )?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let account_id = account.to_wbg0_string();
        if !has_table(&tx, "device_link_approvals")?
            || !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM local_account WHERE account_id = ?1)",
                [&account_id],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(invalid());
        }
        if revoked(&tx, device)? {
            let Selection::Automatic(request) = selection else {
                return Err(invalid());
            };
            request.claim_withdrawal(&tx, now, issued)?;
            let notice =
                super::owner_proof(signer, super::REVOKED_PREFIX, super::REVOCATION, device);
            let wire = seal(&recipient, notice.as_bytes())?;
            tx.commit()?;
            return Ok(wire);
        }
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_link_approvals WHERE device = ?1)",
            [device],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(invalid());
        }
        let view = roster::owner_view(self, &tx, account, &previous)?;
        if !view.approved.contains(device) {
            return Err(invalid());
        }
        let view = view.encode();
        let mut packet = Zeroizing::new(snapshot_header(
            account, device, &recipient, issued, &previous,
        ));
        packet.extend_from_slice(
            &u16::try_from(view.len())
                .map_err(|_| invalid())?
                .to_be_bytes(),
        );
        packet.extend_from_slice(&view);
        if let Selection::Shared(_, contacts, route) = selection {
            packet.extend_from_slice(&feed::export_batch(
                &tx,
                device,
                &account_id,
                contacts,
                route,
            )?);
        } else if let Selection::Contacts(_, contacts) = selection {
            let labels = selected_labels(&tx, &account_id, contacts)?;
            packet.extend_from_slice(&copy_payload(&labels, CONTACTS)?);
        } else if let Selection::Mixed(_, groups) = selection {
            let copy = MixedCopy {
                names_only: selected_labels(&tx, &account_id, groups.names_only)?,
                histories: selected_histories(&tx, &account_id, groups.conversations)?,
            };
            packet.extend_from_slice(&copy_payload(&copy, MIXED)?);
        } else if let Selection::Recent(_, contacts) = selection {
            if !contacts.is_empty() {
                // Retain the existing single-chat and multi-chat encodings.
                let histories = selected_histories(&tx, &account_id, contacts)?;
                let body = match histories.as_slice() {
                    [only] => copy_payload(only, &[])?,
                    _ => copy_payload(&histories, &[])?,
                };
                packet.extend_from_slice(&body);
            }
        } else {
            let cursor: [u8; 32] = raw[104..136].try_into().map_err(|_| invalid())?;
            let (contact, delivery) = match selection {
                Selection::CatchUp(_, contact, route) => (
                    contact.to_owned(),
                    catchup::Delivery::Offline(
                        route
                            .map(|route| feed::authorize(&tx, device, contact, route, &cursor))
                            .transpose()?,
                    ),
                ),
                Selection::Automatic(request) => (
                    request.authorized_contact(&tx, now)?,
                    catchup::Delivery::Tunnel,
                ),
                Selection::Recent(..)
                | Selection::Shared(..)
                | Selection::Contacts(..)
                | Selection::Mixed(..) => {
                    return Err(invalid());
                }
            };
            packet.extend_from_slice(catchup::RESPONSE);
            packet.extend_from_slice(&cursor);
            packet.extend_from_slice(&catchup::export(
                &tx,
                device,
                &account_id,
                &contact,
                &cursor,
                delivery,
            )?);
        }
        let sig = signer.sign(&packet);
        packet.extend_from_slice(&sig);
        let wire = seal(&recipient, &packet)?;
        tx.commit()?;
        Ok(wire)
    }

    /// Authenticate an encrypted snapshot and consume its one-time key in
    /// the same transaction. A failed import preserves the previous copy.
    ///
    /// # Errors
    /// Rejects replay, stale requests, unrelated envelopes or invalid signatures.
    pub fn import_linked_history(
        &self,
        now: u64,
        open: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>>,
    ) -> Result<LinkedUpdate> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let link = confirmed(&tx)?;
        let (secret, issued) = tx.query_row(
            "SELECT secret, issued FROM device_link_history WHERE singleton = 1 AND secret IS NOT NULL",
            [], |r| Ok((Zeroizing::new(r.get::<_, [u8; 32]>(0)?), r.get::<_, i64>(1)?)),
        ).optional()?.ok_or_else(invalid)?;
        let issued = u64::try_from(issued).map_err(|_| invalid())?;
        fresh(issued, now)?;
        let bytes = Zeroizing::new(open(&secret)?);
        let (roster, body) = accept_snapshot(&tx, &link, &secret, issued, &bytes)?;
        let (mut contacts_only, mut kept_names) = (0, 0);
        let mut copied_contacts = Vec::new();
        let histories = if let Some(prior) = catchup::pending(&tx)? {
            prepare_copies(&tx)?;
            catchup::local_tables(&tx)?;
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_history_batch)",
                [],
                |row| row.get::<_, bool>(0),
            )? {
                feed::import_batch(&tx, &link.account.to_wbg0_string(), body)?
            } else {
                let page = body
                    .strip_prefix(catchup::RESPONSE)
                    .and_then(|v| v.strip_prefix(prior.as_slice()))
                    .ok_or_else(invalid)?;
                vec![catchup::import(
                    &tx,
                    &link.account.to_wbg0_string(),
                    &prior,
                    page,
                    catchup::PageSource::Offline,
                )?]
            }
        } else if let Some(labels) = body.strip_prefix(CONTACTS) {
            if labels.len() > MAX_BYTES {
                return Err(invalid());
            }
            let labels: Vec<ContactLabel> =
                serde_json::from_slice(labels).map_err(|_| invalid())?;
            (contacts_only, kept_names) = import_contacts(&tx, link.account, &labels)?;
            if kept_names == 0 {
                copied_contacts = labels.iter().map(|label| label.contact.clone()).collect();
            }
            Vec::new()
        } else {
            let (histories, labels) = decode_selection(body, link.account)?;
            if !labels.is_empty() {
                (contacts_only, kept_names) = import_contacts(&tx, link.account, &labels)?;
            }
            if !histories.is_empty() {
                prepare_copies(&tx)?;
            }
            for history in histories.iter().rev() {
                if catchup::progress(&tx, &history.contact)?.is_some() {
                    return Err(invalid());
                }
                save_copy(&tx, history)?;
            }
            histories
        };
        catchup::cancel(&tx)?;
        if (contacts_only != 0 || !histories.is_empty())
            && tx.query_row("SELECT count(*) FROM device_link_conversations", [], |r| {
                r.get::<_, i64>(0)
            })? > MAX_SAVED
        {
            return Err(invalid());
        }
        tx.execute(
            "UPDATE device_link_history SET secret=NULL, issued=NULL WHERE singleton=1",
            [],
        )?;
        tx.commit()?;
        Ok(LinkedUpdate {
            roster,
            histories,
            contacts_only,
            copied_contacts,
            kept_names,
        })
    }

    /// Read the last successfully imported conversation on a confirmed device.
    ///
    /// # Errors
    /// Rejects revoked links, missing copies or invalid stored history.
    pub fn linked_history(&self) -> Result<History> {
        self.linked_history_for(None)
    }

    fn with_copies<T>(
        &self,
        action: impl FnOnce(&Connection, &Confirmed) -> Result<T>,
    ) -> Result<T> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let link = confirmed(&tx)?;
        prepare_copies(&tx)?;
        let result = action(&tx, &link)?;
        tx.commit()?;
        Ok(result)
    }

    /// Save a local name for an established inbox before its first message.
    /// No history grant, read marker or network exchange is created.
    ///
    /// # Errors
    /// Rejects changed links, stale access, an existing copy or an invalid name.
    pub fn name_linked_inbox(
        &self,
        account: &str,
        device: &str,
        contact: &str,
        expires_at: u64,
        name: &str,
        now: u64,
    ) -> Result<()> {
        use super::chat::inbox::SavedInbox;
        if !super::super::valid_display_name(name) {
            return Err(invalid());
        }
        self.with_copies(|conn, link| {
            if link.account.to_wbg0_string() != account || hex::encode(link.device) != device {
                return Err(invalid());
            }
            let until = match Self::saved_inbox_on(conn, link, contact, now)? {
                SavedInbox::Ready {
                    expires_at,
                    needs_reapproval: false,
                    ..
                }
                | SavedInbox::Pending {
                    expires_at,
                    needs_reapproval: false,
                    setup: None,
                    ..
                } => expires_at,
                _ => return Err(invalid()),
            };
            if until != expires_at || !create_live_copy(conn, contact)? {
                return Err(invalid());
            }
            conn.execute(
                "INSERT INTO device_link_names(contact,name) VALUES (?1,?2)",
                params![contact, name],
            )?;
            Ok(())
        })
    }

    /// Set a private name on this device, or clear it to show the latest
    /// imported label. Keep it outside the snapshots replaced by sync.
    ///
    /// # Errors
    /// Rejects an unconfirmed or changed link, missing chat, stale label or invalid name.
    pub fn name_linked_contact(
        &self,
        account: &str,
        device: &str,
        contact: &str,
        expected: &str,
        was_local: bool,
        name: &str,
    ) -> Result<()> {
        if !name.is_empty() && !super::super::valid_display_name(name) {
            return Err(invalid());
        }
        self.with_copies(|conn, link| {
            if link.account.to_wbg0_string() != account || hex::encode(link.device) != device {
                return Err(invalid());
            }
            let current: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_link_conversations c
                 LEFT JOIN device_link_names n USING(contact)
                 WHERE c.contact=?1 AND coalesce(n.name,c.alias)=?2 AND (n.name IS NOT NULL)=?3)",
                params![contact, expected, was_local],
                |row| row.get(0),
            )?;
            if !current {
                return Err(invalid());
            }
            if name.is_empty() {
                conn.execute("DELETE FROM device_link_names WHERE contact=?1", [contact])?;
            } else {
                conn.execute(
                    "INSERT OR REPLACE INTO device_link_names(contact,name) VALUES (?1,?2)",
                    params![contact, name],
                )?;
            }
            Ok(())
        })
    }

    /// List contact labels, IDs and transfer status without loading message bodies.
    ///
    /// # Errors
    /// Rejects revoked links and unreadable storage.
    pub fn linked_contacts(&self) -> Result<Vec<SavedContact>> {
        self.with_copies(|conn, _| {
            // Keep older and contacts-only vaults readable. A missing cursor
            // cannot imply an interrupted transfer or permission to sync.
            let mut unfinished = std::collections::BTreeSet::new();
            if has_table(conn, "device_history_progress")? {
                let mut progress =
                    conn.prepare("SELECT contact FROM device_history_progress WHERE more=1")?;
                for row in progress.query_map([], |r| r.get::<_, String>(0))? {
                    unfinished.insert(row?);
                }
            }
            let mut stmt = conn.prepare(if has_table(conn, "device_feed_local")? {
                "SELECT c.contact,coalesce(n.name,c.alias),f.contact IS NOT NULL,n.name IS NOT NULL
                 FROM device_link_conversations c LEFT JOIN device_link_names n USING(contact)
                 LEFT JOIN device_feed_local f ON c.contact=f.contact ORDER BY c.rowid DESC"
            } else {
                "SELECT c.contact,coalesce(n.name,c.alias),0,n.name IS NOT NULL
                 FROM device_link_conversations c LEFT JOIN device_link_names n USING(contact)
                 ORDER BY c.rowid DESC"
            })?;
            Ok(stmt
                .query_map([], |r| {
                    let contact: String = r.get(0)?;
                    Ok(SavedContact {
                        history_incomplete: unfinished.contains(&contact),
                        contact,
                        alias: r.get(1)?,
                        history_shared: r.get(2)?,
                        named_here: r.get(3)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Count incoming texts awaiting local display, without reading bodies.
    ///
    /// # Errors
    /// Rejects revoked links and inaccessible storage.
    pub fn linked_unopened_counts(&self) -> Result<std::collections::BTreeMap<String, i64>> {
        self.reminder_counts(false)
    }

    /// Count saved replies from other devices awaiting display on this device.
    ///
    /// # Errors
    /// Rejects revoked links and inaccessible storage.
    pub fn linked_unseen_reply_counts(&self) -> Result<std::collections::BTreeMap<String, i64>> {
        self.reminder_counts(true)
    }

    fn reminder_counts(&self, replies: bool) -> Result<std::collections::BTreeMap<String, i64>> {
        let conn = self.lock_conn()?;
        confirmed(&conn)?;
        let table = catchup::reminder_table(replies);
        if !has_table(&conn, table)? {
            return Ok(Default::default());
        }
        let mut stmt = conn.prepare(&format!(
            "SELECT contact,count(*) FROM {table} GROUP BY contact"
        ))?;
        Ok(stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Read the selected contact, or the first contact in the most recent transfer.
    ///
    /// # Errors
    /// Rejects revoked links, absent copies or an inconsistent contact ID.
    pub fn linked_history_for(&self, contact: Option<&str>) -> Result<History> {
        self.linked_history_page(contact, 0)
    }

    /// Read up to 50 saved texts, skipping the newest `offset` entries.
    ///
    /// # Errors
    /// Rejects unauthorized links, unknown contacts and unavailable pages.
    pub fn linked_history_page(&self, contact: Option<&str>, offset: u64) -> Result<History> {
        Ok(self
            .saved_page(contact, Some(offset), PageAccess::Inspect)?
            .history)
    }

    /// Find saved texts in one conversation, skipping the newest `offset`
    /// matches. Search never opens a page or advances local reminders.
    ///
    /// # Errors
    /// Rejects revoked links, unknown contacts, invalid queries and page offsets.
    pub fn search_linked_history(
        &self,
        contact: &str,
        query: &str,
        offset: u64,
    ) -> Result<SavedPage> {
        if query.len() > 256
            || query.trim().is_empty()
            || query.chars().any(char::is_control)
            || !offset.is_multiple_of(MAX_MESSAGES as u64)
        {
            return Err(invalid());
        }
        self.saved_page(
            Some(contact),
            Some(offset),
            PageAccess::Search(query.trim()),
        )
    }

    /// Open one page for display, clearing only that page's local reminders.
    /// This never sends a read receipt.
    ///
    /// # Errors
    /// Rejects unauthorized links, unknown contacts and unavailable pages.
    pub fn open_linked_history_page(&self, contact: Option<&str>, offset: u64) -> Result<History> {
        Ok(self.open_saved_page(contact, Some(offset))?.history)
    }

    /// Display a saved page. Omit the offset to start with the selected
    /// chat's oldest unopened text, including after a history refresh.
    ///
    /// # Errors
    /// Rejects unauthorized links, absent pages and stale new-text selections.
    pub fn open_saved_page(&self, contact: Option<&str>, offset: Option<u64>) -> Result<SavedPage> {
        if contact.is_none() && offset.is_none() {
            return Err(invalid());
        }
        self.saved_page(contact, offset, PageAccess::Display)
    }

    /// Open the page containing this chat's oldest unseen linked reply.
    ///
    /// # Errors
    /// Rejects revoked links, stale reminders and missing conversations.
    pub fn open_linked_reply_page(&self, contact: &str) -> Result<SavedPage> {
        self.saved_page(Some(contact), None, PageAccess::LinkedReply)
    }

    /// Open the oldest unseen linked reply only if no other chat has one.
    /// Incoming texts in other chats do not influence this choice.
    ///
    /// # Errors
    /// Rejects stale or ambiguous choices, revoked links and missing pages.
    pub fn open_only_linked_reply_chat(&self, contact: &str) -> Result<SavedPage> {
        self.saved_page(Some(contact), None, PageAccess::OnlyLinkedReplyChat)
    }

    /// Open the page containing the oldest new text only if this is still
    /// the sole chat with unread texts when the page is marked opened.
    ///
    /// # Errors
    /// Rejects ambiguous or stale choices, revoked links and missing pages.
    pub fn open_only_unread_chat(&self, contact: &str) -> Result<SavedPage> {
        self.saved_page(Some(contact), None, PageAccess::OnlyUnreadChat)
    }

    /// Open the oldest page with an unread text or an unseen linked reply
    /// only if this is still the sole chat with either kind of reminder.
    ///
    /// # Errors
    /// Rejects stale or ambiguous selections, revoked links and missing pages.
    pub fn open_only_activity_chat(&self, contact: &str) -> Result<SavedPage> {
        self.saved_page(Some(contact), None, PageAccess::OnlyActivityChat(None))
    }

    /// Open the oldest unread text or unseen linked reply in the sole
    /// matching chat among the explicitly selected inboxes.
    ///
    /// # Errors
    /// Rejects ambiguous, stale or unselected chats and revoked links.
    pub fn open_only_activity_in(&self, contact: &str, selected: &[&str]) -> Result<SavedPage> {
        // A single successful renewal can include a receive and read.
        Self::check_selection(contact, selected, 1)?;
        self.saved_page(
            Some(contact),
            None,
            PageAccess::OnlyActivityChat(Some(selected)),
        )
    }

    /// Open the oldest unread page only when this chat is the sole unread
    /// member of the explicitly selected group. Other chats stay private.
    ///
    /// # Errors
    /// Rejects stale, ambiguous or out-of-group choices and revoked links.
    pub fn open_only_unread_in(&self, contact: &str, selected: &[&str]) -> Result<SavedPage> {
        Self::check_selection(contact, selected, 2)?;
        self.saved_page(
            Some(contact),
            None,
            PageAccess::OnlyIn {
                selected,
                replies: false,
            },
        )
    }

    /// Open the oldest unseen linked reply in the sole matching selected chat.
    /// Other chats' incoming texts do not determine which page to show.
    ///
    /// # Errors
    /// Rejects stale, ambiguous or out-of-group choices and revoked links.
    pub fn open_only_linked_reply_in(&self, contact: &str, selected: &[&str]) -> Result<SavedPage> {
        Self::check_selection(contact, selected, 2)?;
        self.saved_page(
            Some(contact),
            None,
            PageAccess::OnlyIn {
                selected,
                replies: true,
            },
        )
    }

    fn check_selection(contact: &str, selected: &[&str], minimum: usize) -> Result<()> {
        if !(minimum..=feed::MAX_SHARED_CHATS).contains(&selected.len())
            || !selected.contains(&contact)
            || selected
                .iter()
                .enumerate()
                .any(|(i, id)| selected[..i].contains(id))
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Display the newest page of the last conversation opened on this device.
    /// A background arrival or snapshot refresh cannot change the selection.
    ///
    /// # Errors
    /// Rejects revoked links, absent selections and forgotten conversations.
    pub fn open_last_saved_chat(&self) -> Result<SavedPage> {
        self.saved_page(None, Some(0), PageAccess::LastChat)
    }

    fn saved_page(
        &self,
        contact: Option<&str>,
        requested: Option<u64>,
        access: PageAccess<'_>,
    ) -> Result<SavedPage> {
        self.with_copies(|conn, _| {
            // Never fall back to the latest transfer when no chat was opened.
            let last = if matches!(access, PageAccess::LastChat) {
                Some(
                    conn.query_row(
                        "SELECT contact FROM device_history_last_opened WHERE singleton=1",
                        [],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?
                    .ok_or_else(invalid)?,
                )
            } else {
                None
            };
            let contact = last.as_deref().or(contact);
            // Recheck under the same write lock as the reminder update.
            // The directory can be stale by the time the reader opens.
            let replies = matches!(
                access,
                PageAccess::LinkedReply
                    | PageAccess::OnlyLinkedReplyChat
                    | PageAccess::OnlyIn { replies: true, .. }
            );
            if matches!(
                access,
                PageAccess::OnlyUnreadChat | PageAccess::OnlyLinkedReplyChat
            ) && other_reminders(conn, contact.ok_or_else(invalid)?, replies)?
            {
                return Err(invalid());
            }
            if let PageAccess::OnlyIn { selected, .. } = access {
                if other_selected_reminders(conn, contact.ok_or_else(invalid)?, selected, replies)?
                {
                    return Err(invalid());
                }
            }
            let opening = !matches!(access, PageAccess::Inspect | PageAccess::Search(_));
            let (id, bytes, alias) = conn
                .query_row(
                    "SELECT c.contact,c.snapshot,coalesce(n.name,c.alias)
                     FROM device_link_conversations c LEFT JOIN device_link_names n USING(contact)
                     WHERE ?1 IS NULL OR c.contact=?1 ORDER BY c.rowid DESC LIMIT 1",
                    [contact],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            Zeroizing::new(r.get::<_, Vec<u8>>(1)?),
                            r.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()?
                .ok_or_else(invalid)?;
            let mut history = parse(&bytes)?;
            if history.contact != id || alias.len() > 512 {
                return Err(invalid());
            }
            history.alias = alias;
            history.catch_up = catchup::progress(conn, &id)?;
            let activity = matches!(access, PageAccess::OnlyActivityChat(_));
            let offset = match (requested, access) {
                (Some(offset), _) => offset,
                (None, PageAccess::OnlyActivityChat(selected)) => {
                    activity_offset(conn, &history, selected)?
                }
                (None, _) => catchup::first_unopened_offset(conn, &history, replies)?,
            };
            let markers = if let PageAccess::Search(query) = access {
                catchup::search(conn, &mut history, query, offset)?
            } else if has_table(conn, "device_history_texts")? {
                catchup::read(conn, &mut history, offset, opening)?
            } else if offset != 0 {
                return Err(invalid());
            } else {
                sort_messages(&mut history.messages);
                hide_tags(&mut history.messages);
                catchup::PageMarkers::default()
            };
            if (offset != 0
                && history.messages.is_empty()
                && !matches!(access, PageAccess::Search(_)))
                || (replies && markers.first_linked_reply.is_none())
                || (requested.is_none()
                    && !replies
                    && markers.new_positions.is_empty()
                    && !(activity && markers.first_linked_reply.is_some()))
            {
                return Err(invalid());
            }
            if opening && last.is_none() {
                conn.execute(
                    "INSERT OR REPLACE INTO device_history_last_opened VALUES (1,?1)",
                    [&id],
                )?;
            }
            Ok(SavedPage {
                history,
                offset,
                new_positions: markers.new_positions,
                other_device_positions: markers.other_device_positions,
                first_linked_reply: markers.first_linked_reply,
            })
        })
    }

    /// Remove a local copy and cancel any pending import that could bring it back.
    ///
    /// # Errors
    /// Rejects revoked links, storage errors and unknown contacts.
    pub fn forget_linked_history(&self, contact: &str) -> Result<()> {
        self.with_copies(|conn, _| {
            catchup::forget(conn, Some(contact))?;
            super::chat::forget_saved(conn, contact)?;
            conn.execute("DELETE FROM device_link_names WHERE contact=?1", [contact])?;
            if conn.execute(
                "DELETE FROM device_link_conversations WHERE contact=?1",
                [contact],
            )? != 1
            {
                return Err(invalid());
            }
            if has_table(conn, "device_link_history")? {
                conn.execute(
                    "UPDATE device_link_history SET secret=NULL, issued=NULL WHERE singleton=1",
                    [],
                )?;
            }
            Ok(())
        })
    }
}

#[test]
fn linked_search_merges_snapshot_and_live_matches_without_opening_them() -> Result<()> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch(
        "CREATE TABLE linked_inbox_seen(contact TEXT, tag BLOB, PRIMARY KEY(contact,tag));",
    )?;
    let id = AccountId([22; 32]).to_wbg0_string();
    save_linked_reply(&conn, &id, "old", 1, "Café %_")?;
    for n in 2..=100 {
        let body = if n % 2 == 0 { "CAFÉ %_" } else { "café xx" };
        insert_live_text(&conn, &id, &n.to_string(), false, n, body)?;
    }
    save_linked_reply(&conn, &id, "fresh", 102, "café %_")?;
    let find = |offset| -> Result<_> {
        let mut history = History {
            contact: id.clone(),
            alias: String::new(),
            messages: vec![HistoryText {
                outgoing: false,
                created_at_ms: 99,
                body: "Café %_ recent".into(),
                tag: None,
            }],
            older: false,
            catch_up: None,
        };
        let markers = catchup::search(&conn, &mut history, "cAfÉ %_", offset)?;
        assert!(markers.new_positions.is_empty() && markers.first_linked_reply.is_none());
        assert!(history.messages.iter().all(|m| m.tag.is_none()));
        Ok((history, markers.other_device_positions))
    };
    let (latest, replies) = find(0)?;
    assert!(latest.older);
    assert_eq!(latest.messages.len(), 50);
    assert_eq!(latest.messages[0].created_at_ms, 6);
    assert_eq!(latest.messages[47].body, "Café %_ recent");
    assert_eq!(replies, [49]);
    let (older, replies) = find(50)?;
    assert!(!older.older);
    assert_eq!(
        older
            .messages
            .iter()
            .map(|m| m.created_at_ms)
            .collect::<Vec<_>>(),
        [1, 2, 4]
    );
    assert_eq!(replies, [0]);
    assert!(find(100)?.0.messages.is_empty());
    for (table, expected) in [
        ("device_history_unopened", 99),
        ("device_history_unseen_replies", 2),
    ] {
        let count: i64 =
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        assert_eq!(count, expected);
    }
    Ok(())
}

#[test]
fn linked_reply_reminders_follow_the_displayed_page_and_verified_origin() -> Result<()> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE linked_inbox_seen(contact TEXT, tag BLOB, PRIMARY KEY(contact,tag));",
    )?;
    let contact = AccountId([17; 32]).to_wbg0_string();
    let empty = || History {
        contact: contact.clone(),
        alias: String::new(),
        messages: vec![],
        older: false,
        catch_up: None,
    };
    save_linked_reply(&conn, &contact, "early", 1, "older reply")?;
    for n in 2..=50 {
        insert_live_text(&conn, &contact, &n.to_string(), true, n, "local")?;
    }
    save_linked_reply(&conn, &contact, "late", 51, "newer reply")?;
    assert!(!other_reminders(&conn, &contact, true)?);
    let other = AccountId([18; 32]).to_wbg0_string();
    save_linked_reply(&conn, &other, "other", 52, "another chat")?;
    assert!(other_reminders(&conn, &contact, true)?);
    assert!(other_reminders(&conn, &other, true)?);
    assert!(activity_offset(&conn, &empty(), None).is_err());
    assert!(activity_offset(&conn, &empty(), Some(&[&other, &contact])).is_err());
    assert!(other_selected_reminders(
        &conn,
        &contact,
        &[&contact, &other],
        true
    )?);
    let third = AccountId([19; 32]).to_wbg0_string();
    assert_eq!(
        activity_offset(&conn, &empty(), Some(&[&third, &contact]))?,
        50
    );
    assert!(!other_selected_reminders(
        &conn,
        &contact,
        &[&third, &contact],
        true
    )?);
    reconcile_origin(&conn, &other, blake3::hash(b"other").as_bytes(), None)?;
    assert!(!other_reminders(&conn, &contact, true)?);
    let next = || catchup::first_unopened_offset(&conn, &empty(), true);
    insert_live_text(
        &conn,
        &contact,
        "incoming",
        false,
        53,
        "a later incoming text",
    )?;
    assert_eq!(activity_offset(&conn, &empty(), None)?, 50);
    assert_eq!(next()?, 50);
    let mut older = empty();
    let opened = catchup::read(&conn, &mut older, 50, true)?;
    assert_eq!(opened.first_linked_reply, Some(0));
    assert_eq!(older.messages[0].body, "older reply");
    assert_eq!(next()?, 0);
    assert_eq!(activity_offset(&conn, &empty(), None)?, 0);
    insert_live_text(&conn, &other, "other-new", false, 54, "another inbox")?;
    assert!(activity_offset(&conn, &empty(), None).is_err());
    assert!(activity_offset(&conn, &empty(), Some(&[&contact, &other])).is_err());
    assert_eq!(
        activity_offset(&conn, &empty(), Some(&[&contact, &third]))?,
        0
    );
    let mut elsewhere = empty();
    elsewhere.contact = other.clone();
    catchup::read(&conn, &mut elsewhere, 0, true)?;
    // An authenticated deletion removes the origin and its reminder together.
    reconcile_origin(&conn, &contact, blake3::hash(b"late").as_bytes(), None)?;
    assert!(next().is_err());
    assert_eq!(activity_offset(&conn, &empty(), None)?, 0);
    let mut latest = empty();
    catchup::read(&conn, &mut latest, 0, true)?;
    assert!(activity_offset(&conn, &empty(), None).is_err());
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM device_history_unseen_replies",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        0
    );
    Ok(())
}
