//! Copies of an outgoing reply for the sender's other opted-in inboxes.
//! The contact queues a reference, never another plaintext history. A
//! recipient verifies both the original's grant and the sending device's
//! signature before displaying anything as its own account's message.
use super::super::{GRANT, InboxDuration, Result, Window, parse_request, roster, signed_body};
use super::{DEVICE, Exchange, Note, history, invalid, verify};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct LinkedReply {
    device: [u8; 32],
    // Signed public request and approval, never session or secret key data.
    grant: Vec<u8>,
    note: Note,
    proof: Vec<u8>,
}

pub(in super::super) fn register(
    conn: &Connection,
    grant: &[u8],
    checkpoint: &[u8; 32],
) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_reply_grants(
            grant_id BLOB PRIMARY KEY REFERENCES device_inbox_grants(grant_id) ON DELETE CASCADE,
            checkpoint BLOB NOT NULL, signed_grant BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_reply_copies(
            seq INTEGER PRIMARY KEY REFERENCES device_inbox_queue(seq) ON DELETE CASCADE,
            source BLOB NOT NULL REFERENCES device_reply_grants(grant_id) ON DELETE CASCADE,
            nonce BLOB NOT NULL, proof BLOB NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS device_reply_withdraw AFTER DELETE ON device_reply_copies
        BEGIN DELETE FROM device_inbox_queue WHERE seq=OLD.seq; END;",
    )?;
    conn.execute(
        "INSERT INTO device_reply_grants VALUES (?1,?2,?3)",
        params![blake3::hash(grant).as_bytes(), checkpoint, grant],
    )?;
    Ok(())
}

pub(super) fn enqueue(exchange: &Exchange<'_>, note: &Note, proof: &[u8]) -> Result<()> {
    let conn = exchange.conn;
    let mut stmt = conn.prepare(
        "SELECT dst.grant_id FROM device_inbox_grants src
         JOIN device_reply_grants a ON a.grant_id=src.grant_id
         JOIN device_inbox_grants dst ON dst.contact=src.contact AND dst.relay=src.relay
         JOIN device_reply_grants b ON b.grant_id=dst.grant_id AND b.checkpoint=a.checkpoint
         JOIN linked_text_sessions s ON s.contact=dst.contact AND s.device=dst.device AND s.issued=dst.issued
         LEFT JOIN linked_inbox_days d ON d.contact=dst.contact AND d.device=dst.device AND d.issued=dst.issued
         LEFT JOIN linked_inbox_days_with_setup e ON e.contact=dst.contact AND e.device=dst.device AND e.issued=dst.issued
         WHERE src.grant_id=?1 AND src.device<>dst.device AND dst.issued<=?2
           AND s.state IS NOT NULL AND s.observed<=?3
           AND dst.issued>?3-CASE WHEN e.issued IS NOT NULL THEN ?6 WHEN d.issued IS NOT NULL THEN ?5 ELSE ?4 END",
    )?;
    let recipients = stmt.query_map(
        params![
            note.grant,
            i64::try_from(note.sent_ms / 1000).map_err(|_| invalid())?,
            i64::try_from(exchange.time.as_secs()).map_err(|_| invalid())?,
            InboxDuration::Preview.sql_seconds()?,
            InboxDuration::OneDay.sql_seconds()?,
            InboxDuration::DayWithSetup.sql_seconds()?
        ],
        |row| row.get::<_, [u8; 32]>(0),
    )?;
    for grant in recipients {
        let seq: i64 = conn.query_row(
            "INSERT INTO device_inbox_queue(grant_id,message) VALUES (?1,?2) RETURNING seq",
            params![grant?, note.id()],
            |row| row.get(0),
        )?;
        conn.execute(
            "INSERT INTO device_reply_copies VALUES (?1,?2,?3,?4)",
            params![seq, note.grant, note.nonce, proof],
        )?;
    }
    Ok(())
}

// The original may delete a reply before an opted-in sibling requests
// its first history page. Track all possible recipients so that catch-up
// can remove that live copy even when no earlier export contained it.
pub(super) fn remember_destinations(
    conn: &Connection,
    note: &Note,
    saved: &crate::MessageRecord,
) -> Result<()> {
    if !super::has_table(conn, "device_sync_reply_inboxes")? {
        return Ok(());
    }
    let mut stmt = conn.prepare(
        "SELECT DISTINCT dst.device FROM device_sync_grants src
         JOIN device_sync_reply_inboxes a ON a.grant_id=src.grant_id
         JOIN device_sync_grants dst ON dst.contact=src.contact AND dst.relay=src.relay
         JOIN device_sync_reply_inboxes b ON b.grant_id=dst.grant_id AND b.checkpoint=a.checkpoint
         LEFT JOIN device_sync_days d ON d.grant_id=dst.grant_id
         LEFT JOIN device_sync_days_with_setup e ON e.grant_id=dst.grant_id
         WHERE src.grant_id=?1 AND src.device<>dst.device AND dst.issued<=?2
           AND dst.issued>?2-CASE WHEN e.grant_id IS NOT NULL THEN ?5 WHEN d.grant_id IS NOT NULL THEN ?4 ELSE ?3 END",
    )?;
    let devices = stmt
        .query_map(
            params![
                note.grant,
                i64::try_from(note.sent_ms / 1000).map_err(|_| invalid())?,
                InboxDuration::Preview.sql_seconds()?,
                InboxDuration::OneDay.sql_seconds()?,
                InboxDuration::DayWithSetup.sql_seconds()?
            ],
            |row| row.get::<_, [u8; 32]>(0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for device in devices {
        history::catchup::remember_live(conn, &device, saved.clone(), true)?;
    }
    Ok(())
}

impl LinkedReply {
    pub(in super::super) fn queued(
        conn: &Connection,
        seq: i64,
        destination: &[u8; 32],
        now: u64,
        id: &str,
        body: String,
        sent_ms: u64,
    ) -> Result<Self> {
        let (copy, contact) = conn.query_row(
            "SELECT src.device,a.signed_grant,c.source,c.nonce,c.proof,src.contact
             FROM device_reply_copies c JOIN device_inbox_queue q USING(seq)
             JOIN device_reply_grants a ON a.grant_id=c.source
             JOIN device_reply_grants b ON b.grant_id=q.grant_id AND b.checkpoint=a.checkpoint
             JOIN device_inbox_grants src ON src.grant_id=c.source
             JOIN device_inbox_grants dst ON dst.grant_id=q.grant_id AND dst.contact=src.contact
                  AND dst.device<>src.device AND dst.relay=src.relay
             WHERE c.seq=?1 AND q.grant_id=?2",
            params![seq, destination],
            |r| {
                Ok((
                    Self {
                        device: r.get(0)?,
                        grant: r.get(1)?,
                        note: Note {
                            grant: r.get(2)?,
                            nonce: r.get(3)?,
                            from_device: true,
                            body,
                            sent_ms,
                        },
                        proof: r.get(4)?,
                    },
                    r.get::<_, String>(5)?,
                ))
            },
        )?;
        // A retry may outlive the source even when the destination still
        // has access. Recheck the exact current grant before reusing a wire.
        let (window, source) =
            super::super::load_session(conn, &contact, &copy.device, now)?.ok_or_else(invalid)?;
        if !window.duration.shares_replies() || source.grant != copy.grant {
            return Err(invalid());
        }
        copy.note.check(window, now)?;
        if copy.note.id() != id || *blake3::hash(&copy.grant).as_bytes() != copy.note.grant {
            return Err(invalid());
        }
        Ok(copy)
    }

    pub(in super::super) fn sent_ms(&self) -> u64 {
        self.note.sent_ms
    }

    pub(in super::super) fn save(
        &self,
        exchange: &Exchange<'_>,
        checkpoint: Option<[u8; 32]>,
    ) -> Result<bool> {
        let link = history::confirmed(exchange.conn)?;
        let signed = signed_body(&self.grant, GRANT, &link.owner_key)?;
        let offer = parse_request(signed, link.account, exchange.contact, &self.device)?;
        if !offer.duration.shares_replies()
            || !exchange.window.duration.shares_replies()
            || self.device == link.device
            || Some(offer.checkpoint) != checkpoint
            || !offer
                .live
                .is_some_and(|live| live.relay == exchange.relay && live.inbox && live.save)
            || !self.note.from_device
            || *blake3::hash(&self.grant).as_bytes() != self.note.grant
        {
            return Err(invalid());
        }
        let source = Window {
            issued: offer.issued,
            duration: offer.duration,
        };
        let now = exchange.time.as_secs();
        self.note.check(source, now)?;
        self.note.check(exchange.window, now)?;
        verify(&self.device, &self.note.transcript(DEVICE)?, &self.proof)?;
        // A delayed, authenticated frame can arrive after a roster update
        // or the source deadline. Acknowledge and discard it so the next
        // ordinary text is not blocked behind an obsolete copy.
        if source.check(now).is_err()
            || roster::pin(exchange.conn, &link.device)? != offer.checkpoint
        {
            return Ok(false);
        }
        let contact = exchange.contact.to_wbg0_string();
        history::save_linked_reply(
            exchange.conn,
            &contact,
            &self.note.id(),
            self.note.sent_ms,
            &self.note.body,
        )
    }
}
