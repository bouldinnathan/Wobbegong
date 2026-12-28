//! Explicit one-contact catch-up. Only the original device records change
//! positions. A request carries an opaque checkpoint, never a contact ID.
//! Reconcile the eligible set at export time, including backdated arrivals,
//! edits, and messages that have since become ineligible.
use super::{
    History, HistoryText, MAX_BYTES, MAX_MESSAGES, MAX_TEXT, Result, has_table, invalid,
    linked_name, save_copy, validate,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub(super) const PREFIX: &str = "WBG-CATCHUP-1:";
pub(super) const REQUEST: &[u8] = b"wbg.v0.linked-catchup.request.v1\0";
pub(super) const RESPONSE: &[u8] = b"wbg.v0.linked-catchup.page.v1\0";
const MAX_CHANGES: usize = 256;

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Change {
    id: String,
    text: Option<HistoryText>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Page {
    contact: String,
    alias: String,
    next: String,
    more: bool,
    changes: Vec<Change>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    follow: Option<super::feed::Grant>,
}

pub(in super::super) fn owner_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_history_changes (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            device BLOB NOT NULL, contact TEXT NOT NULL, tag BLOB NOT NULL,
            message_id TEXT, digest BLOB,
            UNIQUE(device,contact,tag)
        );
        CREATE INDEX IF NOT EXISTS device_change_order ON device_history_changes(device,contact,seq);
        CREATE TABLE IF NOT EXISTS device_history_checkpoints (
            device BLOB NOT NULL, contact TEXT NOT NULL, seq INTEGER NOT NULL,
            token BLOB NOT NULL UNIQUE CHECK(length(token)=32),
            PRIMARY KEY(device,contact,seq)
        );"
    )?;
    Ok(())
}

pub(super) fn local_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_history_waiting (
            contact TEXT PRIMARY KEY, tag BLOB NOT NULL CHECK(length(tag)=32)
        );
        CREATE TABLE IF NOT EXISTS device_history_unconfirmed (
            contact TEXT NOT NULL, tag BLOB NOT NULL CHECK(length(tag)=32),
            expires INTEGER NOT NULL, PRIMARY KEY(contact,tag)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS device_history_unopened (
            contact TEXT NOT NULL, tag BLOB NOT NULL CHECK(length(tag)=32),
            PRIMARY KEY(contact,tag)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS device_history_pending (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), token BLOB NOT NULL CHECK(length(token)=32)
        );
        CREATE TABLE IF NOT EXISTS device_history_batch (
            singleton INTEGER PRIMARY KEY REFERENCES device_history_pending(singleton) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS device_history_progress (
            contact TEXT PRIMARY KEY, token BLOB NOT NULL UNIQUE CHECK(length(token)=32),
            more INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_history_followups (
            contact TEXT PRIMARY KEY REFERENCES device_history_progress(contact) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS device_history_texts (
            contact TEXT NOT NULL, tag BLOB NOT NULL, outgoing INTEGER NOT NULL,
            created INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY(contact,tag)
        );
        CREATE INDEX IF NOT EXISTS device_text_order ON device_history_texts(contact,created,tag);"
    )?;
    Ok(())
}

pub(super) fn cancel(conn: &Connection) -> Result<()> {
    if has_table(conn, "device_history_pending")? {
        conn.execute("DELETE FROM device_history_pending", [])?;
    }
    Ok(())
}

pub(super) fn begin(conn: &Connection, contact: Option<&str>) -> Result<[u8; 32]> {
    local_tables(conn)?;
    let token = match contact {
        Some(id) => conn
            .query_row(
                "SELECT token FROM device_history_progress WHERE contact=?1",
                [id],
                |r| r.get::<_, [u8; 32]>(0),
            )
            .optional()?
            .ok_or_else(invalid)?,
        None => [0; 32],
    };
    conn.execute(
        "INSERT OR REPLACE INTO device_history_pending VALUES (1,?1)",
        [token],
    )?;
    Ok(token)
}

pub(super) fn pending(conn: &Connection) -> Result<Option<[u8; 32]>> {
    if !has_table(conn, "device_history_pending")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT token FROM device_history_pending WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?)
}

pub(in super::super) fn forget(conn: &Connection, contact: Option<&str>) -> Result<()> {
    cancel(conn)?;
    super::feed::forget(conn, contact)?;
    if has_table(conn, "device_history_other_replies")? {
        conn.execute(
            "DELETE FROM device_history_other_replies WHERE ?1 IS NULL OR contact=?1",
            [contact],
        )?;
    }
    if has_table(conn, "device_history_unopened")? {
        conn.execute(
            "DELETE FROM device_history_unopened WHERE ?1 IS NULL OR contact=?1",
            [contact],
        )?;
    }
    if has_table(conn, "device_history_last_opened")? {
        conn.execute(
            "DELETE FROM device_history_last_opened WHERE ?1 IS NULL OR contact=?1",
            [contact],
        )?;
    }
    if has_table(conn, "device_history_waiting")? {
        conn.execute(
            "DELETE FROM device_history_waiting WHERE ?1 IS NULL OR contact=?1",
            [contact],
        )?;
    }
    if has_table(conn, "device_history_unconfirmed")? {
        conn.execute(
            "DELETE FROM device_history_unconfirmed WHERE ?1 IS NULL OR contact=?1",
            [contact],
        )?;
    }
    if has_table(conn, "device_history_progress")? {
        conn.execute(
            "DELETE FROM device_history_progress WHERE ?1 IS NULL OR contact=?1",
            [contact],
        )?;
        conn.execute(
            "DELETE FROM device_history_texts WHERE ?1 IS NULL OR contact=?1",
            [contact],
        )?;
    }
    Ok(())
}

pub(in super::super) fn revoke(conn: &Connection, device: &[u8; 32]) -> Result<()> {
    if has_table(conn, "device_history_checkpoints")? {
        conn.execute(
            "DELETE FROM device_history_checkpoints WHERE device=?1",
            [device],
        )?;
        conn.execute(
            "DELETE FROM device_history_changes WHERE device=?1",
            [device],
        )?;
    }
    Ok(())
}

fn json<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(
        serde_json::to_vec(value).map_err(|_| invalid())?,
    ))
}

// A verified live copy can already be visible on its originating device.
// Include it in the prior set even if it disappears before the next export.
pub(in super::super) fn remember_live(
    conn: &Connection,
    device: &[u8; 32],
    mut saved: crate::MessageRecord,
    outgoing: bool,
) -> Result<()> {
    owner_tables(conn)?;
    let text = HistoryText {
        tag: None,
        outgoing,
        created_at_ms: saved.created_at_ms,
        body: std::mem::take(&mut saved.body),
    };
    conn.execute(
        "INSERT OR IGNORE INTO device_history_changes
         (device,contact,tag,message_id,digest) VALUES (?1,?2,?3,?4,?5)",
        params![
            device,
            saved.scope_id,
            blake3::hash(saved.message_id.as_bytes()).as_bytes(),
            saved.message_id,
            blake3::hash(&json(&text)?).as_bytes()
        ],
    )?;
    Ok(())
}

// Do not use wall-clock order or SQLite rowids from the message table as
// receipt positions. Either can change independently of message delivery.
fn reconcile(conn: &Connection, device: &[u8; 32], account: &str, contact: &str) -> Result<()> {
    let mut prior = conn
        .prepare(
            "SELECT tag,digest FROM device_history_changes
        WHERE device=?1 AND contact=?2 AND digest IS NOT NULL",
        )?
        .query_map(params![device, contact], |r| {
            Ok((r.get::<_, [u8; 32]>(0)?, r.get::<_, [u8; 32]>(1)?))
        })?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
    let mut source = conn.prepare(&format!(
        "SELECT message_id,sender_id,created_at_ms,body FROM messages m
        WHERE {} ORDER BY created_at_ms DESC,message_id DESC",
        super::ELIGIBLE
    ))?;
    let mut rows = source.query(params![
        contact,
        account,
        i64::try_from(MAX_TEXT).map_err(|_| invalid())?
    ])?;
    let mut update = conn.prepare(
        "INSERT OR REPLACE INTO device_history_changes
        (device,contact,tag,message_id,digest) VALUES (?1,?2,?3,?4,?5)",
    )?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let tag = *blake3::hash(id.as_bytes()).as_bytes();
        let text = HistoryText {
            tag: None,
            outgoing: row.get::<_, String>(1)? == account,
            created_at_ms: u64::try_from(row.get::<_, i64>(2)?).map_err(|_| invalid())?,
            body: row.get(3)?,
        };
        let digest = *blake3::hash(&json(&text)?).as_bytes();
        if prior.remove(&tag) != Some(digest) {
            update.execute(params![device, contact, tag, id, digest])?;
        }
    }
    for tag in prior.keys() {
        // Keep only the opaque deletion marker, never the old text or digest.
        update.execute(params![
            device,
            contact,
            tag,
            None::<String>,
            None::<Vec<u8>>
        ])?;
    }
    Ok(())
}

pub(super) enum Delivery {
    Offline(Option<super::feed::Grant>),
    Batch(super::feed::Grant),
    Tunnel,
}

pub(super) fn export(
    conn: &Connection,
    device: &[u8; 32],
    account: &str,
    contact: &str,
    prior: &[u8; 32],
    delivery: Delivery,
) -> Result<Zeroizing<Vec<u8>>> {
    let alias = linked_name(conn, account, contact)?;
    owner_tables(conn)?;
    let start: i64 = if *prior == [0; 32] {
        0
    } else {
        conn.query_row(
            "SELECT seq FROM device_history_checkpoints
             WHERE device=?1 AND contact=?2 AND token=?3",
            params![device, contact, prior],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(invalid)?
    };
    if super::feed::needs_refresh(conn, device, contact)? {
        reconcile(conn, device, account, contact)?;
    }
    let compact = !matches!(delivery, Delivery::Offline(_));
    let mut page = Page {
        contact: contact.to_owned(),
        alias,
        next: String::new(),
        more: false,
        changes: vec![],
        follow: match delivery {
            Delivery::Offline(grant) => grant,
            Delivery::Batch(grant) => Some(grant),
            Delivery::Tunnel => None,
        },
    };
    let mut end = start;
    // The sealed page must fit the 16 KiB bucket so the terminal and
    // router layers can each add one bucket. CBOR keeps even a single
    // 8192-byte text containing control characters within that budget.
    let mut remaining = if compact { 12 * 1024 } else { MAX_BYTES - 4096 };
    let mut changes = conn.prepare(
        "SELECT c.seq,c.tag,c.message_id,m.sender_id,m.created_at_ms,m.body
        FROM device_history_changes c LEFT JOIN messages m ON c.message_id=m.message_id
        WHERE c.device=?1 AND c.contact=?2 AND c.seq>?3 ORDER BY c.seq",
    )?;
    let mut rows = changes.query(params![device, contact, start])?;
    while let Some(row) = rows.next()? {
        let tag: [u8; 32] = row.get(1)?;
        let text = if row.get::<_, Option<String>>(2)?.is_some() {
            Some(HistoryText {
                tag: None,
                outgoing: row.get::<_, String>(3)? == account,
                created_at_ms: u64::try_from(row.get::<_, i64>(4)?).map_err(|_| invalid())?,
                body: row.get(5)?,
            })
        } else {
            None
        };
        let change = Change {
            id: URL_SAFE_NO_PAD.encode(tag),
            text,
        };
        let size = if compact {
            Zeroizing::new(wbg_crypto::encode_wbg0_cbor(&change).map_err(|_| invalid())?).len()
        } else {
            json(&change)?.len() + 1
        };
        if size > remaining || page.changes.len() >= MAX_CHANGES {
            if page.changes.is_empty() {
                return Err(invalid());
            }
            page.more = true;
            break;
        }
        remaining -= size;
        end = row.get(0)?;
        page.changes.push(change);
    }
    // Only the next signed request acknowledges a page. Failed exports,
    // interrupted handoffs and retries must leave the previous token usable.
    conn.execute(
        "DELETE FROM device_history_checkpoints WHERE device=?1 AND contact=?2 AND seq<?3",
        params![device, contact, start],
    )?;
    // Older checkpoints have just been retired. No remaining continuation
    // can need a deletion that this device has already acknowledged.
    conn.execute(
        "DELETE FROM device_history_changes
         WHERE device=?1 AND contact=?2 AND seq<=?3 AND digest IS NULL",
        params![device, contact, start],
    )?;
    let mut token = [0; 32];
    getrandom::getrandom(&mut token).map_err(|_| invalid())?;
    conn.execute(
        "INSERT INTO device_history_checkpoints VALUES (?1,?2,?3,?4)
        ON CONFLICT(device,contact,seq) DO NOTHING",
        params![device, contact, end, token],
    )?;
    let next: [u8; 32] = conn.query_row(
        "SELECT token FROM device_history_checkpoints WHERE device=?1 AND contact=?2 AND seq=?3",
        params![device, contact, end],
        |r| r.get(0),
    )?;
    page.next = URL_SAFE_NO_PAD.encode(next);
    let bytes = if compact {
        Zeroizing::new(wbg_crypto::encode_wbg0_cbor(&page).map_err(|_| invalid())?)
    } else {
        json(&page)?
    };
    if bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    Ok(bytes)
}

pub(super) fn progress(conn: &Connection, contact: &str) -> Result<Option<bool>> {
    if !has_table(conn, "device_history_progress")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT more FROM device_history_progress WHERE contact=?1",
            [contact],
            |r| r.get(0),
        )
        .optional()?)
}

// Only these two local tables can supply a reminder query.
pub(super) fn reminder_table(replies: bool) -> &'static str {
    if replies {
        "device_history_unseen_replies"
    } else {
        "device_history_unopened"
    }
}

// Resolve the page in the same transaction that displays it. The full
// history index supplies timestamps and tags only. A recent snapshot
// holds at most one page and may now contain a formerly live text.
pub(super) fn first_unopened_offset(
    conn: &Connection,
    history: &History,
    replies: bool,
) -> Result<u64> {
    let table = reminder_table(replies);
    if !has_table(conn, table)? {
        return Err(invalid());
    }
    let mut first = conn
        .query_row(
            &format!(
                "SELECT t.created,t.tag FROM {table} u
             JOIN device_history_texts t ON t.contact=u.contact AND t.tag=u.tag
             WHERE u.contact=?1 ORDER BY t.created,t.tag LIMIT 1"
            ),
            [&history.contact],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, [u8; 32]>(1)?)),
        )
        .optional()?;
    let mut pending = conn.prepare(&format!(
        "SELECT EXISTS(SELECT 1 FROM {table} WHERE contact=?1 AND tag=?2)"
    ))?;
    for message in &history.messages {
        let Some(tag) = &message.tag else { continue };
        let mut key = [0; 32];
        hex::decode_to_slice(tag, &mut key).map_err(|_| invalid())?;
        let created = i64::try_from(message.created_at_ms).map_err(|_| invalid())?;
        if first.is_none_or(|oldest| (created, key) < oldest)
            && pending.query_row(params![history.contact, key], |r| r.get::<_, bool>(0))?
        {
            first = Some((created, key));
        }
    }
    let (created, tag) = first.ok_or_else(invalid)?;
    let newer: i64 = conn.query_row(
        "SELECT count(*) FROM device_history_texts WHERE contact=?1 AND (created,tag)>(?2,?3)",
        params![history.contact, created, tag],
        |r| r.get(0),
    )?;
    let created = u64::try_from(created).map_err(|_| invalid())?;
    let tag = hex::encode(tag);
    let recent = history
        .messages
        .iter()
        .filter(|m| (m.created_at_ms, m.tag.as_deref()) > (created, Some(tag.as_str())))
        .count();
    let rank = u64::try_from(newer).map_err(|_| invalid())? + recent as u64;
    Ok(rank - rank % MAX_MESSAGES as u64)
}

#[derive(Default)]
pub(super) struct PageMarkers {
    pub new_positions: Vec<usize>,
    pub other_device_positions: Vec<usize>,
    pub first_linked_reply: Option<usize>,
}

// Merge the small recent copy with the ordered live/catch-up rows. Skip
// matches, not raw rows. Keep only a page, one lookahead and the snapshot
// in memory. Neither the query nor a plaintext index is written to storage.
pub(super) fn search(
    conn: &Connection,
    history: &mut History,
    query: &str,
    mut skip: u64,
) -> Result<PageMarkers> {
    let needle = Zeroizing::new(query.to_lowercase());
    let matches = |body: &str| Zeroizing::new(body.to_lowercase()).contains(needle.as_str());
    let mut recent = std::mem::take(&mut history.messages);
    recent.retain(|message| matches(&message.body));
    super::sort_messages(&mut recent);
    let mut push = |text| {
        if skip != 0 {
            skip -= 1;
        } else if history.messages.len() <= MAX_MESSAGES {
            history.messages.push(text);
        }
        history.messages.len() > MAX_MESSAGES
    };
    if has_table(conn, "device_history_texts")? {
        let mut stmt = conn.prepare(
            "SELECT outgoing,created,body,tag FROM device_history_texts
             WHERE contact=?1 ORDER BY created DESC,tag DESC",
        )?;
        let mut rows = stmt.query([&history.contact])?;
        'scan: while let Some(row) = rows.next()? {
            let body = row.get_ref(2)?.as_str().map_err(|_| invalid())?;
            if !matches(body) {
                continue;
            }
            let created_at_ms = u64::try_from(row.get::<_, i64>(1)?).map_err(|_| invalid())?;
            let tag = hex::encode(row.get::<_, [u8; 32]>(3)?);
            while recent.last().is_some_and(|m| {
                (m.created_at_ms, m.tag.as_deref()) > (created_at_ms, Some(tag.as_str()))
            }) {
                if push(recent.pop().ok_or_else(invalid)?) {
                    break 'scan;
                }
            }
            if push(HistoryText {
                tag: Some(tag),
                outgoing: row.get(0)?,
                created_at_ms,
                body: body.to_owned(),
            }) {
                break;
            }
        }
    }
    for text in recent.into_iter().rev() {
        if push(text) {
            break;
        }
    }
    history.older = history.messages.len() > MAX_MESSAGES;
    history.messages.truncate(MAX_MESSAGES);
    history.messages.reverse();
    page_origins(conn, history, false, vec![])
}

pub(super) fn read(
    conn: &Connection,
    history: &mut History,
    offset: u64,
    opening: bool,
) -> Result<PageMarkers> {
    // At most one small recent snapshot can overlap the indexed live rows.
    // Skip only rows guaranteed to precede this page, then merge by time.
    let recent = history.messages.len();
    let skip = offset.saturating_sub(u64::try_from(recent).map_err(|_| invalid())?);
    let mut stmt = conn.prepare(
        "SELECT outgoing,created,body,tag FROM device_history_texts
        WHERE contact=?1 ORDER BY created DESC,tag DESC LIMIT ?2 OFFSET ?3",
    )?;
    let mut rows = stmt.query(params![
        history.contact,
        i64::try_from(MAX_MESSAGES + recent + 1).map_err(|_| invalid())?,
        i64::try_from(skip).map_err(|_| invalid())?
    ])?;
    while let Some(row) = rows.next()? {
        history.messages.push(HistoryText {
            tag: if recent == 0 && !opening {
                None
            } else {
                Some(hex::encode(row.get::<_, [u8; 32]>(3)?))
            },
            outgoing: row.get(0)?,
            created_at_ms: u64::try_from(row.get::<_, i64>(1)?).map_err(|_| invalid())?,
            body: row.get(2)?,
        });
    }
    // The index already orders a live-only page. For a mixed page, merge
    // using the same tag order before applying the page boundary.
    if recent != 0 {
        super::sort_messages(&mut history.messages);
        history.messages.reverse();
    }
    let start = usize::try_from(offset - skip).map_err(|_| invalid())?;
    history.messages.drain(..start);
    history.older = history.messages.len() > MAX_MESSAGES;
    history.messages.truncate(MAX_MESSAGES);
    history.messages.reverse();
    // Mark only rows in this page, after merging and truncating. Internal
    // reads for catch-up and group checks leave every reminder in place.
    let mut new_positions = Vec::new();
    if opening && has_table(conn, "device_history_unopened")? {
        let mut clear =
            conn.prepare("DELETE FROM device_history_unopened WHERE contact=?1 AND tag=?2")?;
        for (position, message) in history.messages.iter().enumerate() {
            let Some(tag) = &message.tag else { continue };
            let mut key = [0; 32];
            hex::decode_to_slice(tag, &mut key).map_err(|_| invalid())?;
            if clear.execute(params![history.contact, key])? == 1 {
                new_positions.push(position);
            }
        }
    }
    if !opening {
        super::hide_tags(&mut history.messages);
        validate(history)?;
        return Ok(PageMarkers::default());
    }
    page_origins(conn, history, true, new_positions)
}

fn page_origins(
    conn: &Connection,
    history: &mut History,
    opening: bool,
    new_positions: Vec<usize>,
) -> Result<PageMarkers> {
    let mut other_device_positions = Vec::new();
    let mut first_linked_reply = None;
    if super::has_reply_origins(conn, &history.contact)? {
        let mut clear = (opening && has_table(conn, "device_history_unseen_replies")?)
            .then(|| {
                conn.prepare(
                    "DELETE FROM device_history_unseen_replies WHERE contact=?1 AND tag=?2",
                )
            })
            .transpose()?;
        let mut matches = conn.prepare(
            "SELECT EXISTS(SELECT 1 FROM device_history_other_replies
             WHERE contact=?1 AND tag=?2 AND stamp=?3)",
        )?;
        for (position, message) in history.messages.iter().enumerate() {
            if !message.outgoing {
                continue;
            }
            let Some(tag) = &message.tag else { continue };
            let mut key = [0; 32];
            hex::decode_to_slice(tag, &mut key).map_err(|_| invalid())?;
            let stamp = super::reply_stamp(&key, message.created_at_ms, &message.body);
            if matches.query_row(params![history.contact, key, stamp.as_bytes()], |r| {
                r.get::<_, bool>(0)
            })? {
                other_device_positions.push(position);
                if let Some(clear) = &mut clear
                    && clear.execute(params![history.contact, key])? == 1
                {
                    first_linked_reply.get_or_insert(position);
                }
            }
        }
    }
    super::hide_tags(&mut history.messages);
    validate(history)?;
    Ok(PageMarkers {
        new_positions,
        other_device_positions,
        first_linked_reply,
    })
}

fn key(value: &str) -> Result<[u8; 32]> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())
}

pub(super) enum PageSource {
    Offline,
    Batch,
    Tunnel,
}

// A recent copy can contain texts that a later full export has not reached
// yet. Carry only those with stable IDs. Never match by body or timestamp.
fn keep_unmatched_recent(
    conn: &Connection,
    history: &mut History,
    seen: &mut BTreeSet<[u8; 32]>,
) -> Result<()> {
    let snapshot = conn
        .query_row(
            "SELECT snapshot FROM device_link_conversations WHERE contact=?1",
            [&history.contact],
            |r| Ok(Zeroizing::new(r.get::<_, Vec<u8>>(0)?)),
        )
        .optional()?;
    let Some(bytes) = snapshot else {
        return Ok(());
    };
    let mut previous = super::parse(&bytes)?;
    if previous.contact != history.contact {
        return Err(invalid());
    }
    for message in previous.messages.drain(..) {
        let Some(id) = &message.tag else { continue };
        let mut tag = [0; 32];
        hex::decode_to_slice(id, &mut tag).map_err(|_| invalid())?;
        // An edit or deletion on this page takes precedence immediately.
        if seen.insert(tag) {
            history.messages.push(message);
        }
    }
    Ok(())
}

pub(super) fn import(
    conn: &Connection,
    account: &str,
    prior: &[u8; 32],
    body: &[u8],
    source: PageSource,
) -> Result<History> {
    if body.len() > MAX_BYTES {
        return Err(invalid());
    }
    let mut page: Page = if matches!(source, PageSource::Offline) {
        serde_json::from_slice(body).map_err(|_| invalid())?
    } else {
        let page: Page = wbg_crypto::decode_wbg0_cbor(body).map_err(|_| invalid())?;
        if page.follow.is_some() != matches!(source, PageSource::Batch) {
            return Err(invalid());
        }
        page
    };
    let next = key(&page.next)?;
    if next == [0; 32]
        || page.contact == account
        || page.changes.len() > MAX_CHANGES
        || (page.more && page.changes.is_empty())
    {
        return Err(invalid());
    }
    // A tunnel can resume a subscription from an older build without
    // creating a new manual request. Upgrade its local tables here too.
    if !has_table(conn, "device_history_followups")? {
        local_tables(conn)?;
    }
    // Keep initial history quiet across every page. Once the first sync
    // finishes, remember that later pages are updates even across restarts.
    let saved: Option<([u8; 32], bool)> = conn
        .query_row(
            "SELECT token, more=0 OR EXISTS(
                SELECT 1 FROM device_history_followups WHERE contact=?1
             ) FROM device_history_progress WHERE contact=?1",
            [&page.contact],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (cursor, following) = saved.unwrap_or_default();
    if cursor != *prior {
        return Err(invalid());
    }
    let mut history = History {
        contact: std::mem::take(&mut page.contact),
        alias: std::mem::take(&mut page.alias),
        messages: vec![],
        older: false,
        catch_up: None,
    };
    validate(&history)?;
    let mut seen = BTreeSet::new();
    let origins = super::has_reply_origins(conn, &history.contact)?;
    for change in &page.changes {
        let tag = key(&change.id)?;
        super::finish_live_receipt(conn, &history.contact, &tag)?;
        super::super::chat::inbox::observed(conn, &history.contact, &tag)?;
        if !seen.insert(tag) {
            return Err(invalid());
        }
        if origins {
            super::reconcile_origin(conn, &history.contact, &tag, change.text.as_ref())?;
        }
        if let Some(text) = &change.text {
            if text.body.is_empty() || text.body.len() > MAX_TEXT {
                return Err(invalid());
            }
            // An edit or an overlapping live delivery keeps its current
            // read state. Send times can be backdated, so use the stable tag.
            if following && !text.outgoing {
                conn.execute(
                    "INSERT OR IGNORE INTO device_history_unopened(contact,tag)
                     SELECT ?1,?2 WHERE NOT EXISTS(
                        SELECT 1 FROM device_history_texts WHERE contact=?1 AND tag=?2
                     )",
                    params![history.contact, tag],
                )?;
            }
            conn.execute(
                "INSERT OR REPLACE INTO device_history_texts VALUES (?1,?2,?3,?4,?5)",
                params![
                    history.contact,
                    tag,
                    text.outgoing,
                    i64::try_from(text.created_at_ms).map_err(|_| invalid())?,
                    text.body
                ],
            )?;
        } else {
            conn.execute(
                "DELETE FROM device_history_unopened WHERE contact=?1 AND tag=?2",
                params![history.contact, tag],
            )?;
            conn.execute(
                "DELETE FROM device_history_texts WHERE contact=?1 AND tag=?2",
                params![history.contact, tag],
            )?;
        }
    }
    conn.execute(
        "INSERT OR REPLACE INTO device_history_progress VALUES (?1,?2,?3)",
        params![history.contact, next, page.more],
    )?;
    // Replacing the cursor removes the old continuation marker by cascade.
    if following && page.more {
        conn.execute(
            "INSERT INTO device_history_followups VALUES (?1)",
            [&history.contact],
        )?;
    }
    // Once the initial transfer completes, the index is authoritative.
    // Drop any leftovers, including texts removed before the first export.
    if !following && page.more {
        keep_unmatched_recent(conn, &mut history, &mut seen)?;
    }
    save_copy(conn, &history)?;
    if let Some(grant) = &page.follow {
        super::feed::remember(conn, &history.contact, grant)?;
    }
    history.catch_up = Some(page.more);
    read(conn, &mut history, 0, false)?;
    Ok(history)
}
