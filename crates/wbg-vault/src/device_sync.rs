//! A synced exchange requires explicit three-way consent. The original
//! accepts only a text witnessed by both its device and the verified peer.
//! A sealed, retryable copy never consumes the ordinary contact ratchet.
use super::super::{has_table, history};
use super::{
    Endpoint, Handoff, InboxDuration, Offer, Result, VaultDb, Window, check_owner, invalid,
    revoked, setup, verified_contact, verify,
};
use crate::{MessageRecord, MessageScopeKind, OutboxEntry, ReceiptState};
use ed25519_dalek::{Signer, SigningKey};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use wbg_crypto::{AccountId, IdentityKeyPair, decode_wbg0_cbor, encode_wbg0_cbor};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DEVICE: &[u8] = b"wbg.v0.saved-device-text.device.v1\0";
const PEER: &[u8] = b"wbg.v0.saved-device-text.contact.v1\0";
const SYNC: &[u8] = b"wbg.v0.saved-device-text.sync.v1\0";

#[path = "device_notice.rs"]
mod notice;
#[path = "device_replies.rs"]
pub(super) mod replies;

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct Note {
    grant: [u8; 32],
    nonce: [u8; 32],
    from_device: bool,
    pub(super) sent_ms: u64,
    pub(super) body: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct CopyText {
    note: Note,
    device_proof: Vec<u8>,
    peer_proof: Vec<u8>,
    receipt: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Receiver {
    Desktop,
    PhoneOwner,
    PhoneRouterOnly,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
enum Packet {
    Copy(CopyText),
    Received([u8; 32]),
    Revoked(notice::Notice),
    NoticeReceived([u8; 32]),
    CheckRevocation(notice::Check),
    Recall(notice::Recall),
    Recovered(notice::Record),
    RenewalApproval {
        owner: String,
        device: [u8; 32],
        wire: Vec<u8>,
    },
    InitialApproval {
        owner: String,
        device: [u8; 32],
        wire: Vec<u8>,
    },
}

fn open(codec: &impl Handoff, identity: &IdentityKeyPair, wire: &[u8]) -> Result<Packet> {
    if wire.len() > 65536 {
        return Err(invalid());
    }
    let payload = codec.open(identity, wire)?;
    decode_wbg0_cbor(payload.strip_prefix(SYNC).ok_or_else(invalid)?).map_err(|_| invalid())
}

fn random() -> Result<[u8; 32]> {
    let mut value = [0; 32];
    getrandom::getrandom(&mut value).map_err(|_| invalid())?;
    Ok(value)
}

fn seal(codec: &impl Handoff, recipient: &[u8; 32], packet: &Packet) -> Result<Vec<u8>> {
    let encoded = Zeroizing::new(encode_wbg0_cbor(packet).map_err(|_| invalid())?);
    let bytes = Zeroizing::new([SYNC, encoded.as_slice()].concat());
    codec.seal(recipient, &bytes)
}

impl Note {
    pub(super) fn id(&self) -> String {
        let mut hash = blake3::Hasher::new();
        hash.update(SYNC)
            .update(&self.grant)
            .update(&self.nonce)
            .update(&[u8::from(self.from_device)]);
        format!("dm-device-{}", hash.finalize().to_hex())
    }

    fn transcript(&self, domain: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = Zeroizing::new(encode_wbg0_cbor(self).map_err(|_| invalid())?);
        Ok(Zeroizing::new([domain, bytes.as_slice()].concat()))
    }

    fn check(&self, window: Window, now: u64) -> Result<()> {
        window.check(self.sent_ms / 1000)?;
        if self.sent_ms / 1000 > now
            || self.body.trim().is_empty()
            || self.body.len() > super::MAX_TEXT
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn persist(
        &self,
        conn: &Connection,
        identity: &IdentityKeyPair,
        contact: &str,
        local_sender: bool,
    ) -> Result<MessageRecord> {
        let account = check_owner(conn, identity)?.to_wbg0_string();
        let (alias, _) = verified_contact(conn, &account, contact)?;
        let (sender_id, sender_alias) = if local_sender {
            (
                account,
                conn.query_row(
                    "SELECT alias FROM local_account WHERE singleton_id=1",
                    [],
                    |r| r.get(0),
                )?,
            )
        } else {
            (contact.to_owned(), alias)
        };
        let id = self.id();
        VaultDb::require_new_message_id(conn, &id)?;
        let record = MessageRecord {
            message_id: id,
            scope_kind: MessageScopeKind::Dm,
            scope_id: contact.to_owned(),
            sender_id,
            sender_alias,
            body: self.body.clone(),
            created_at_ms: self.sent_ms,
            receipt_state: ReceiptState::DeliveredToRecipient,
            thread_root_id: None,
            reply_to_id: None,
            attachments_json: "[]".into(),
            embed_json: String::new(),
            deleted: false,
            edited_at_ms: None,
        };
        if !VaultDb::write_message(conn, &record)? {
            return Err(invalid());
        }
        Ok(record)
    }
}

pub(super) fn grant_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_sync_grants(
            grant_id BLOB PRIMARY KEY, contact TEXT NOT NULL, device BLOB NOT NULL, relay BLOB NOT NULL, issued INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_sync_days(
            grant_id BLOB PRIMARY KEY REFERENCES device_sync_grants(grant_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS device_sync_days_with_setup(
            grant_id BLOB PRIMARY KEY REFERENCES device_sync_grants(grant_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS device_sync_preview_inboxes(
            grant_id BLOB PRIMARY KEY REFERENCES device_sync_grants(grant_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS device_sync_reply_inboxes(
            grant_id BLOB PRIMARY KEY REFERENCES device_sync_grants(grant_id) ON DELETE CASCADE,
            checkpoint BLOB NOT NULL
        );",
    )?;
    Ok(())
}

fn tables(conn: &Connection) -> Result<()> {
    setup(conn)?;
    grant_tables(conn)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_sync_seen(message_id TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS device_sync_pending(
            entry TEXT PRIMARY KEY REFERENCES outbox_journal(entry_id) ON DELETE CASCADE,
            contact TEXT NOT NULL, device BLOB NOT NULL, relay BLOB NOT NULL,
            message TEXT NOT NULL UNIQUE, receipt BLOB NOT NULL UNIQUE
        );
        CREATE TRIGGER IF NOT EXISTS device_sync_cancel AFTER DELETE ON device_sync_pending
        BEGIN DELETE FROM outbox_journal WHERE entry_id=OLD.entry; END;
        CREATE TRIGGER IF NOT EXISTS device_sync_remove AFTER DELETE ON messages
        BEGIN DELETE FROM device_sync_pending WHERE message=OLD.message_id; END;
        CREATE TRIGGER IF NOT EXISTS device_sync_update AFTER UPDATE OF body,edited_at_ms,deleted ON messages
        WHEN NEW.deleted=1 OR NEW.body<>OLD.body OR NEW.edited_at_ms IS NOT OLD.edited_at_ms
        BEGIN DELETE FROM device_sync_pending WHERE message=OLD.message_id; END;
        CREATE TRIGGER IF NOT EXISTS device_sync_revoke AFTER INSERT ON linked_text_revocations
        BEGIN DELETE FROM device_sync_pending WHERE contact=NEW.contact AND device=NEW.device; END;"
    )?;
    notice::tables(conn)?;
    for (name, change, contact) in [
        (
            "block",
            "AFTER INSERT ON blocked_dm_contacts",
            "NEW.contact_id",
        ),
        (
            "remove_contact",
            "AFTER INSERT ON removed_dm_contacts",
            "NEW.contact_id",
        ),
        ("timer", "AFTER INSERT ON dm_retention", "NEW.contact_id"),
        (
            "unverify",
            "AFTER UPDATE ON contacts WHEN NEW.verified=0 OR OLD.descriptor_cbor<>NEW.descriptor_cbor",
            "OLD.contact_id",
        ),
        ("forget", "AFTER DELETE ON contacts", "OLD.contact_id"),
    ] {
        conn.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS device_sync_{name} {change}
            BEGIN DELETE FROM device_sync_pending WHERE contact={contact};
            DELETE FROM device_sync_grants WHERE contact={contact}; END;
            CREATE TRIGGER IF NOT EXISTS device_notice_{name} {change}
            BEGIN DELETE FROM device_notice_targets WHERE contact={contact}; END;
            CREATE TRIGGER IF NOT EXISTS device_witness_{name} {change}
            BEGIN DELETE FROM device_notice_witnesses WHERE contact={contact}; END;"
        ))?;
    }
    Ok(())
}

pub(in super::super) fn capture_notice_targets(conn: &Connection, device: &[u8; 32]) -> Result<()> {
    // Approval deletion also withdraws saved grants from older profiles.
    if has_table(conn, "device_sync_grants")? {
        tables(conn)?;
        conn.execute(
            "INSERT OR IGNORE INTO device_notice_targets(contact,device,relay)
             SELECT contact,device,relay FROM device_sync_grants WHERE device=?1",
            [device],
        )?;
    }
    Ok(())
}

// The signed grant identifies the exact request, even for two requests issued
// in the same second. A resend must never insert a new grant or notice target.
pub(super) fn require_existing_approval(
    conn: &Connection,
    grant: &[u8],
    offer: &Offer,
) -> Result<()> {
    let live = offer
        .live
        .as_ref()
        .filter(|live| live.save && live.inbox)
        .ok_or_else(invalid)?;
    if !has_table(conn, "device_sync_grants")?
        || !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_sync_grants
             WHERE grant_id=?1 AND contact=?2 AND device=?3 AND relay=?4 AND issued=?5)",
            params![
                blake3::hash(grant).as_bytes(),
                offer.peer.to_wbg0_string(),
                offer.device,
                live.relay,
                i64::try_from(offer.issued).map_err(|_| invalid())?
            ],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn authorize(conn: &Connection, grant: &[u8], offer: &Offer) -> Result<()> {
    tables(conn)?;
    let live = offer.live.as_ref().ok_or_else(invalid)?;
    conn.execute(
        "INSERT OR IGNORE INTO device_notice_targets(contact,device,relay) VALUES (?1,?2,?3)",
        params![offer.peer.to_wbg0_string(), offer.device, live.relay],
    )?;
    if !live.save {
        return Ok(());
    }
    conn.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS device_sync_withdraw AFTER DELETE ON device_link_approvals
            BEGIN DELETE FROM device_sync_grants WHERE device=OLD.device; END;",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO device_sync_grants VALUES (?1,?2,?3,?4,?5)",
        params![
            blake3::hash(grant).as_bytes(),
            offer.peer.to_wbg0_string(),
            offer.device,
            live.relay,
            i64::try_from(offer.issued).map_err(|_| invalid())?
        ],
    )?;
    if offer.duration.shares_replies() {
        conn.execute(
            "INSERT OR IGNORE INTO device_sync_reply_inboxes VALUES (?1,?2)",
            params![blake3::hash(grant).as_bytes(), offer.checkpoint],
        )?;
    }
    let insert = match offer.duration {
        InboxDuration::Preview | InboxDuration::PreviewWithReplies if live.inbox => {
            "INSERT OR IGNORE INTO device_sync_preview_inboxes VALUES (?1)"
        }
        InboxDuration::OneDay | InboxDuration::OneDayWithReplies => {
            "INSERT OR IGNORE INTO device_sync_days VALUES (?1)"
        }
        InboxDuration::DayWithSetup | InboxDuration::DayWithSetupAndReplies => {
            "INSERT OR IGNORE INTO device_sync_days_with_setup VALUES (?1)"
        }
        InboxDuration::Preview | InboxDuration::PreviewWithReplies => return Ok(()),
    };
    conn.execute(insert, [blake3::hash(grant).as_bytes()])?;
    Ok(())
}

pub(super) struct Exchange<'a> {
    pub(super) conn: &'a Connection,
    pub(super) local: Endpoint<'a>,
    pub(super) contact: AccountId,
    pub(super) window: Window,
    pub(super) time: std::time::Duration,
    pub(super) relay: [u8; 32],
}

impl Exchange<'_> {
    pub(super) fn note(&self, grant: &[u8], body: &str, previous_ms: u64) -> Result<Note> {
        // Retain causal order for a rapid reply inside the same grant-clock
        // second, even when the desktop receives the copies in reverse order.
        let now_ms = u64::try_from(self.time.as_millis()).map_err(|_| invalid())?;
        let last_ms = (now_ms - now_ms % 1000).saturating_add(999);
        let note = Note {
            grant: *blake3::hash(grant).as_bytes(),
            nonce: random()?,
            sent_ms: now_ms.max(previous_ms.saturating_add(1)).min(last_ms),
            from_device: matches!(self.local, Endpoint::Linked),
            body: body.to_owned(),
        };
        note.check(self.window, self.time.as_secs())?;
        if note.from_device {
            history::await_live_receipt(self.conn, &self.contact.to_wbg0_string(), &note.id())?;
        }
        Ok(note)
    }

    pub(super) fn proof(&self, note: &Note) -> Result<Vec<u8>> {
        if !matches!(self.local, Endpoint::Linked) {
            return Ok(vec![]);
        }
        let seed = Zeroizing::new(self.conn.query_row(
            "SELECT seed FROM device_link_target WHERE singleton=1",
            [],
            |r| r.get::<_, [u8; 32]>(0),
        )?);
        Ok(SigningKey::from_bytes(&seed)
            .sign(&note.transcript(DEVICE)?)
            .to_bytes()
            .to_vec())
    }

    pub(super) fn store(
        &self,
        grant: &[u8],
        note: &Note,
        outgoing: bool,
        proof: &[u8],
        codec: &impl Handoff,
    ) -> Result<()> {
        note.check(self.window, self.time.as_secs())?;
        if note.grant != *blake3::hash(grant).as_bytes()
            || note.from_device != (outgoing == matches!(self.local, Endpoint::Linked))
        {
            return Err(invalid());
        }
        let contact = self.contact.to_wbg0_string();
        let id = note.id();
        let Endpoint::Peer(identity, device) = self.local else {
            if !proof.is_empty() {
                return Err(invalid());
            }
            return history::save_live(
                self.conn,
                &contact,
                &id,
                outgoing,
                note.sent_ms,
                &note.body,
            );
        };
        verify(&device, &note.transcript(DEVICE)?, proof)?;
        let (_, owner) =
            verified_contact(self.conn, &identity.account_id().to_wbg0_string(), &contact)?;
        tables(self.conn)?;
        note.persist(self.conn, identity, &contact, outgoing)?;
        if !outgoing && self.window.duration.shares_replies() {
            replies::enqueue(self, note, proof)?;
        }
        let receipt = Zeroizing::new(random()?);
        let packet = Packet::Copy(CopyText {
            note: note.clone(),
            device_proof: proof.to_vec(),
            peer_proof: identity.sign(&note.transcript(PEER)?).to_vec(),
            receipt: *receipt,
        });
        let wire = seal(codec, &owner.x25519_pk, &packet)?;
        let time = self.time.as_secs().saturating_mul(1000);
        let entry = OutboxEntry {
            entry_id: format!("device-sync:{id}"),
            target_id: contact.clone(),
            packet_bytes: codec.sync_task(&contact, wire)?,
            attempts: 0,
            next_retry_ms: time,
            created_at_ms: time,
        };
        VaultDb::write_outbox_entry(self.conn, &entry)?;
        self.conn.execute(
            "INSERT INTO device_sync_pending VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                entry.entry_id,
                contact,
                device,
                self.relay,
                id,
                blake3::hash(receipt.as_slice()).as_bytes()
            ],
        )?;
        Ok(())
    }
}

/// Replies to authenticated packets never choose a new router.
pub enum Reply {
    /// A sealed acknowledgement or returned proof for the verified contact's ordinary inbox.
    Receipt(Vec<u8>),
    /// Deliver just one pending withdrawal to a short-lived chat tunnel.
    PendingNotice {
        /// A local notice journal key selected by the original account.
        entry: String,
        /// An ephemeral tunnel key signed by the verified contact.
        hop: [u8; 32],
    },
}

/// One verified sync result. Only a newly inserted message should be displayed.
pub struct ReturnCopy {
    /// The local account's verified contact.
    pub contact: String,
    /// The only permitted router.
    pub relay: [u8; 32],
    /// The only response authorized by this packet.
    pub reply: Reply,
    /// Present on the first successful insert.
    pub message_id: Option<String>,
}

impl VaultDb {
    /// Sign a received proposal after owner consent. Return the private code's
    /// sealed bytes and a separate envelope for the same verified contact.
    ///
    /// # Errors
    /// Rejects a missing, expired, withdrawn or mismatched shared request.
    pub fn forward_received_proposal(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        route: (
            history::feed::Route,
            InboxDuration,
            super::InboxProposal,
            Option<u64>,
        ),
        now: u64,
        codec: &impl Handoff,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let kind = route.2;
        let wire = self.approve_received_proposal(signer, device, peer, route, now, codec)?;
        self.wrap_inbox_approval(signer, device, peer, wire, kind, codec)
    }

    /// Approve a privately transferred request and seal the approval for
    /// its verified contact. Keep the same grant as a private fallback.
    ///
    /// # Errors
    /// Rejects stale or mismatched requests and unapproved devices.
    pub fn forward_inbox_code(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        request: (&[u8], [u8; 32], InboxDuration),
        now: u64,
        codec: &impl Handoff,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        self.forward_reviewed_inbox_code(
            signer,
            device,
            peer,
            (request.0, request.1, request.2, None),
            now,
            codec,
        )
    }

    /// With a reviewed deadline, only resend an existing approval for that request.
    ///
    /// # Errors
    /// Rejects stale, mismatched or unapproved requests on a resend.
    pub fn forward_reviewed_inbox_code(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        request: (&[u8], [u8; 32], InboxDuration, Option<u64>),
        now: u64,
        codec: &impl Handoff,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let source = match request.3 {
            Some(reviewed_until) => super::RequestSource::RetryCode {
                wire: request.0,
                reviewed_until,
            },
            None => super::RequestSource::Code(request.0),
        };
        let (wire, kind) = self.authorize_chat(
            signer,
            device,
            peer,
            (source, Some(request.1), true, Some(request.2)),
            now,
            codec,
        )?;
        self.wrap_inbox_approval(signer, device, peer, wire, kind, codec)
    }

    fn wrap_inbox_approval(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        wire: Vec<u8>,
        kind: super::InboxProposal,
        codec: &impl Handoff,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let conn = self.lock_conn()?;
        let owner = check_owner(&conn, signer)?.to_wbg0_string();
        let (_, recipient) = verified_contact(&conn, &owner, &peer.to_wbg0_string())?;
        if revoked(&conn, device)? {
            return Err(invalid());
        }
        let packet = match kind {
            super::InboxProposal::Initial => Packet::InitialApproval {
                owner,
                device: *device,
                wire: wire.clone(),
            },
            super::InboxProposal::Renewal => Packet::RenewalApproval {
                owner,
                device: *device,
                wire: wire.clone(),
            },
        };
        Ok((wire, seal(codec, &recipient.x25519_pk, &packet)?))
    }

    /// Did this vault accept this outgoing DM as a signed account copy?
    /// Only the original account records accepted copies. A contact saves
    /// the same message ID, so the ID format alone cannot identify its origin.
    ///
    /// # Errors
    /// Returns a vault error if local delivery records cannot be read.
    pub fn sent_from_linked_device(&self, message: &MessageRecord) -> Result<bool> {
        if message.deleted
            || message.scope_kind != MessageScopeKind::Dm
            || message.sender_id == message.scope_id
            || !message.message_id.starts_with("dm-device-")
        {
            return Ok(false);
        }
        let conn = self.lock_conn()?;
        if !has_table(&conn, "device_sync_seen")? {
            return Ok(false);
        }
        Ok(conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM device_sync_seen s JOIN messages m ON m.message_id=s.message_id
                WHERE m.message_id=?1 AND m.scope_kind='dm' AND m.scope_id=?2 AND m.deleted=0
                AND m.sender_id=?3 AND m.sender_id=(SELECT account_id FROM local_account WHERE singleton_id=1)
            )",
            params![message.message_id, message.scope_id, message.sender_id],
            |r| r.get(0),
        )?)
    }

    /// Recheck consent and the pinned relay before retrying an owner copy.
    ///
    /// # Errors
    /// Refuses a withdrawn contact or unreadable queue.
    pub fn device_sync_relay(&self, entry: &str, contact: &str) -> Result<Option<[u8; 32]>> {
        let conn = self.lock_conn()?;
        if entry.starts_with("device-notice:") {
            return notice::relay(&conn, entry, contact);
        }
        if !has_table(&conn, "device_sync_pending")? {
            return Ok(None);
        }
        Ok(conn
            .query_row(
                "SELECT relay FROM device_sync_pending WHERE entry=?1 AND contact=?2",
                params![entry, contact],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Authenticate account copies, withdrawals, active checks and receipts.
    /// The caller enforces the local router policy before sending any reply.
    ///
    /// # Errors
    /// Rejects unknown grants, removed contacts, revoked devices, incorrect
    /// authorship, expired creation times, collisions and unsolicited receipts.
    pub fn receive_device_sync(
        &self,
        identity: &IdentityKeyPair,
        wire: &[u8],
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Option<ReturnCopy>> {
        self.receive_device_sync_on(identity, wire, &[], now, codec)
    }

    /// Receive a sealed device packet with the current local router pins.
    /// A renewal must match the active inbox or await explicit consent
    /// to start delivery when there is no active inbox.
    ///
    /// # Errors
    /// Rejects invalid device packets and renewals without an active pin.
    pub fn receive_device_sync_on(
        &self,
        identity: &IdentityKeyPair,
        wire: &[u8],
        pins: &[[u8; 32]],
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Option<ReturnCopy>> {
        self.receive_device_packet(identity, wire, pins, now, codec, Receiver::Desktop)
    }

    /// Receive a jointly signed text or a pending withdrawal receipt for
    /// the original mobile account. Both require their approved live pin.
    ///
    /// # Errors
    /// Rejects other packet types, invalid copies and grants without a live pin.
    pub fn receive_owner_copy_on(
        &self,
        identity: &IdentityKeyPair,
        wire: &[u8],
        pins: &[[u8; 32]],
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Option<ReturnCopy>> {
        self.receive_device_packet(identity, wire, pins, now, codec, Receiver::PhoneOwner)
    }

    /// On a Router only phone, also stage signed approvals for review,
    /// process withdrawals and accept receipts for account copies.
    ///
    /// # Errors
    /// Rejects approvals and notices without a live pin and unrelated receipts.
    pub fn receive_phone_sync_on(
        &self,
        identity: &IdentityKeyPair,
        wire: &[u8],
        pins: &[[u8; 32]],
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Option<ReturnCopy>> {
        self.receive_device_packet(identity, wire, pins, now, codec, Receiver::PhoneRouterOnly)
    }

    fn receive_device_packet(
        &self,
        identity: &IdentityKeyPair,
        wire: &[u8],
        pins: &[[u8; 32]],
        now: u64,
        codec: &impl Handoff,
        receiver: Receiver,
    ) -> Result<Option<ReturnCopy>> {
        let packet = open(codec, identity, wire)?;
        let mobile = receiver != Receiver::Desktop;
        if mobile {
            match &packet {
                Packet::Copy(_) | Packet::NoticeReceived(_) => {}
                Packet::Received(_)
                | Packet::InitialApproval { .. }
                | Packet::RenewalApproval { .. }
                    if receiver == Receiver::PhoneRouterOnly => {}
                Packet::Revoked(notice)
                    if receiver == Receiver::PhoneRouterOnly && pins.contains(&notice.relay) => {}
                _ => return Err(invalid()),
            }
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let account = check_owner(&tx, identity)?;
        let response = match &packet {
            Packet::InitialApproval {
                owner,
                device,
                wire,
            }
            | Packet::RenewalApproval {
                owner,
                device,
                wire,
            } => {
                let context = super::renewal::Context {
                    db: self,
                    conn: &tx,
                    contact: AccountId::from_wbg0_string(owner).map_err(|_| invalid())?,
                    device: *device,
                    now,
                    codec,
                };
                let kind = if matches!(&packet, Packet::InitialApproval { .. }) {
                    super::InboxProposal::Initial
                } else {
                    super::InboxProposal::Renewal
                };
                context.stage_approval(identity, wire, pins, kind)?;
                None
            }
            Packet::Recall(check) => check.answer(&tx, account, now)?,
            Packet::Recovered(record) => {
                record.apply(self, &tx, identity, now)?;
                None
            }
            Packet::CheckRevocation(check) => check.answer(&tx, account, now)?,
            Packet::Revoked(notice) => Some(notice.accept(self, &tx, account, codec, None)?),
            Packet::NoticeReceived(receipt) => {
                notice::acknowledge(&tx, receipt, mobile.then_some(pins))?;
                None
            }
            Packet::Received(receipt) => {
                let digest = blake3::hash(receipt);
                if mobile {
                    let relay: [u8; 32] = tx.query_row(
                        "SELECT relay FROM device_sync_pending WHERE receipt=?1",
                        [digest.as_bytes()],
                        |row| row.get(0),
                    )?;
                    if !pins.contains(&relay) {
                        return Err(invalid());
                    }
                }
                if tx.execute(
                    "DELETE FROM device_sync_pending WHERE receipt=?1",
                    [digest.as_bytes()],
                )? != 1
                {
                    return Err(invalid());
                }
                None
            }
            Packet::Copy(copy) => {
                let note = &copy.note;
                let (contact,device,relay,issued):(String,[u8;32],[u8;32],i64)=tx.query_row(
                    "SELECT contact,device,relay,issued FROM device_sync_grants WHERE grant_id=?1",
                    [note.grant],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
                if mobile && !pins.contains(&relay) {
                    return Err(invalid());
                }
                // Late copies are allowed, but only for texts created within
                // the exact grant the owner signed, even after renewal.
                let duration = if has_table(&tx, "device_sync_days_with_setup")?
                    && tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM device_sync_days_with_setup WHERE grant_id=?1)",
                        [note.grant],
                        |r| r.get::<_, bool>(0),
                    )? {
                    InboxDuration::DayWithSetup
                } else if has_table(&tx, "device_sync_days")?
                    && tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM device_sync_days WHERE grant_id=?1)",
                        [note.grant],
                        |r| r.get::<_, bool>(0),
                    )? {
                    InboxDuration::OneDay
                } else {
                    InboxDuration::Preview
                };
                note.check(
                    Window {
                        issued: u64::try_from(issued).map_err(|_| invalid())?,
                        duration,
                    },
                    now,
                )?;
                if revoked(&tx, &device)? || !self.local_approvals(&tx)?.contains(&device) {
                    return Err(invalid());
                }
                let (_, peer) = verified_contact(&tx, &account.to_wbg0_string(), &contact)?;
                verify(&device, &note.transcript(DEVICE)?, &copy.device_proof)?;
                verify(&peer.ed25519_pk, &note.transcript(PEER)?, &copy.peer_proof)?;
                let id = note.id();
                let inserted =
                    tx.execute("INSERT OR IGNORE INTO device_sync_seen VALUES (?1)", [&id])? == 1;
                if inserted {
                    let saved = note.persist(&tx, identity, &contact, note.from_device)?;
                    if note.from_device {
                        replies::remember_destinations(&tx, note, &saved)?;
                    }
                    history::catchup::remember_live(&tx, &device, saved, note.from_device)?;
                }
                let receipt = seal(codec, &peer.x25519_pk, &Packet::Received(copy.receipt))?;
                Some(ReturnCopy {
                    contact,
                    relay,
                    reply: Reply::Receipt(receipt),
                    message_id: inserted.then_some(id),
                })
            }
        };
        tx.commit()?;
        Ok(response)
    }
}
