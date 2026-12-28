//! A live grant authenticates the relay pin and the linked tunnel key.
//! The peer returns its own tunnel key inside a ratcheted setup frame or text.
//! Neither tunnel key grants access to a vault or an ordinary conversation.
use super::{Endpoint, Handoff, Result, Session, Text, inbox, invalid, sync};
use serde::{Deserialize, Serialize};
use wbg_crypto::{decode_wbg0_cbor, encode_wbg0_cbor};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The only live inputs. A relay never supplies a destination address.
#[derive(Clone, Copy)]
pub enum Operation<'a> {
    /// Resume the session and return any unacknowledged sealed text.
    Poll,
    /// Queue a text if the previous one has been acknowledged.
    Send(&'a str),
    /// Save the first linked reply locally without preparing a packet.
    Stage(&'a str),
    /// Seal the current local reply after connecting for a confirmed check.
    ReleaseQueued([u8; 32]),
    /// Append locally only if the reviewed pending queue is still current.
    Queue(&'a str, [u8; 32]),
    /// Read just this linked inbox's pending replies without a retry.
    ReviewQueue,
    /// Retire a reviewed retry already present in signed desktop history.
    StopSyncedRetry([u8; 32]),
    /// Remove a reviewed reply only while it has no packet.
    RemoveQueued(usize, [u8; 32]),
    /// Replace a reviewed unsent reply, keeping its queue position.
    EditQueued(usize, [u8; 32], &'a str),
    /// Authenticate a packet or return a previously committed receipt.
    Receive(&'a [u8]),
    /// Receive on a linked inbox without sealing the next queued draft
    /// when a previously sent reply is acknowledged.
    ReceiveOnly(&'a [u8]),
    /// Authenticate a non-consuming background copy with receive-only rules.
    ImportCopy(&'a [u8]),
    /// Retire this grant's local reminder after a completed foreground check.
    FinishCopyReview(u64),
}

/// Private output to a dedicated transport, never serializable or logged.
pub struct Update {
    /// The linked profile is waiting for the contact's replacement receipt.
    pub renewing: bool,
    /// Exclusive expiry in Unix seconds, measured from the signed request.
    pub expires_at: u64,
    /// This inbox opted in to exchanging copies with other linked devices.
    pub share_replies: bool,
    /// Local membership changed since this sharing grant was approved.
    pub needs_reapproval: bool,
    /// One ephemeral tunnel per grant, retained across restarts until expiry.
    pub tunnel_secret: Zeroizing<[u8; 32]>,
    /// A tunnel public key authenticated by the grant or the ratchet.
    pub remote: Option<[u8; 32]>,
    /// Fully sealed message, retry or receipt.
    pub outbound: Option<Vec<u8>>,
    /// One newly committed incoming text.
    pub incoming: Option<Text>,
    /// Newly saved outgoing copy from another device, never an unread text.
    pub linked_reply: bool,
    /// A sealed import still needs a foreground check. Never a delivery claim.
    pub copy_review: bool,
    /// The peer acknowledged this session's outstanding packet.
    pub delivered: bool,
    /// Outstanding linked replies including the one awaiting a receipt.
    pub reply_count: usize,
    /// The first reply is still local and may be edited or removed.
    pub first_unsent: bool,
    /// Local revision for a conditional queue change.
    pub queue_after: Option<[u8; 32]>,
    /// Available only on an explicit local review or removal.
    pub reviewed_replies: Option<Zeroizing<Vec<String>>>,
    /// The reviewed head matches an outgoing copy from the original.
    pub synced_retry: bool,
    /// An authenticated linked reply newly saved to the contact's regular DM.
    pub message_id: Option<String>,
}

// Retain the exact old encoding (omitted or true) for existing grants.
// Older readers reject the new value instead of silently losing receipts.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(untagged)]
pub(super) enum ReceiptWindow {
    Legacy(bool),
    Extended(ExtendedWindow),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub(super) enum ExtendedWindow {
    Four,
}

impl Default for ReceiptWindow {
    fn default() -> Self {
        Self::Legacy(false)
    }
}

impl ReceiptWindow {
    pub(super) fn day() -> Self {
        if cfg!(feature = "four-inbox-receipts") {
            Self::Extended(ExtendedWindow::Four)
        } else {
            Self::Legacy(true)
        }
    }

    pub(super) fn single(&self) -> bool {
        *self == Self::Legacy(false)
    }

    pub(super) fn four(self) -> bool {
        self == Self::Extended(ExtendedWindow::Four)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Offer {
    pub(super) relay: [u8; 32],
    hop: [u8; 32],
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) save: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) inbox: bool,
    // Signed by the device. Absent on existing requests and short previews.
    #[serde(
        default,
        rename = "paired",
        skip_serializing_if = "ReceiptWindow::single"
    )]
    pub(super) receipts: ReceiptWindow,
}

// Vault-only. Preserve the original representation of a sealed note so that
// existing retries remain readable and can never be mistaken for drafts.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(untagged, deny_unknown_fields)]
enum ReplyHead {
    Sealed(sync::Note),
    Local { ticket: [u8; 32], body: String },
}

impl ReplyHead {
    fn local(body: &str) -> Result<Self> {
        let mut ticket = [0; 32];
        getrandom::getrandom(&mut ticket).map_err(|_| invalid())?;
        Ok(Self::Local {
            ticket,
            body: body.to_owned(),
        })
    }
}

#[derive(Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct State {
    pub(super) relay: [u8; 32],
    pub(super) secret: [u8; 32],
    pub(super) remote: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) inbox: bool,
    // Stored only in the encrypted session. Replacing the grant starts
    // clean, and opening an unread page never changes this reminder.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    copy_review: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) host: Option<[u8; 32]>,
    received: Option<[u8; 32]>,
    receipt: Vec<u8>,
    #[serde(
        default,
        rename = "paired",
        skip_serializing_if = "ReceiptWindow::single"
    )]
    pub(super) receipts: ReceiptWindow,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_receipt: Option<([u8; 32], Vec<u8>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    older_receipts: Vec<([u8; 32], Vec<u8>)>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) save: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<ReplyHead>,
    // Inside the encrypted session only. These bodies have no packet,
    // timestamp or history entry until the preceding receipt commits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    followups: Vec<String>,
    // Keep the existing session field readable by older builds. Both
    // removals and in-place edits invalidate earlier queue reviews.
    #[serde(default, rename = "removals", skip_serializing_if = "Option::is_none")]
    queue_changes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_ms: Option<u64>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Frame {
    hop: [u8; 32],
    content: Content,
}

#[derive(Serialize, Deserialize, Zeroize)]
enum Content {
    Text(String),
    Delivered([u8; 32]),
    Saved(sync::Note, Vec<u8>),
    SavedReceipt([u8; 32], Vec<u8>),
    Ordinary(inbox::Ordinary),
    InboxReady,
    LinkedReply(sync::replies::LinkedReply),
}

pub(super) enum InboxText {
    Ordinary(inbox::Ordinary),
    LinkedReply(sync::replies::LinkedReply),
}

impl State {
    pub(super) fn new(relay: [u8; 32], save: bool, inbox: bool) -> Result<Self> {
        if inbox && !save {
            return Err(invalid());
        }
        let mut state = Self::default();
        state.inbox = inbox;
        state.relay = relay;
        state.save = save;
        getrandom::getrandom(&mut state.secret).map_err(|_| invalid())?;
        state.validate(relay)?;
        Ok(state)
    }

    pub(super) fn hop(&self) -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(self.secret)).to_bytes()
    }

    fn validate(&self, key: [u8; 32]) -> Result<()> {
        if key == self.hop()
            || !StaticSecret::from(self.secret)
                .diffie_hellman(&PublicKey::from(key))
                .was_contributory()
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn offer(&self) -> Offer {
        Offer {
            relay: self.relay,
            hop: self.hop(),
            save: self.save,
            inbox: self.inbox,
            receipts: self.receipts,
        }
    }

    fn bind(&mut self, hop: [u8; 32]) -> Result<()> {
        if hop == self.relay || self.remote.is_some_and(|key| key != hop) {
            return Err(invalid());
        }
        self.validate(hop)?;
        self.remote = Some(hop);
        Ok(())
    }

    pub(super) fn accept(offer: &Offer) -> Result<Self> {
        let mut state = Self::new(offer.relay, offer.save, offer.inbox)?;
        state.receipts = offer.receipts;
        state.bind(offer.hop)?;
        Ok(state)
    }

    pub(super) fn inbox_packet(
        &mut self,
        session: &mut Session,
        host: [u8; 32],
        text: Option<InboxText>,
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        if !self.inbox
            || self.host.is_some_and(|key| key != host)
            || self.remote == Some(host)
            || self.relay == host
        {
            return Err(invalid());
        }
        let content = match text {
            Some(InboxText::Ordinary(text)) => {
                self.latest_ms = Some(text.sent_ms.max(self.latest_ms.unwrap_or_default()));
                Content::Ordinary(text)
            }
            Some(InboxText::LinkedReply(copy)) if session.reply_checkpoint.is_some() => {
                self.latest_ms = Some(copy.sent_ms().max(self.latest_ms.unwrap_or_default()));
                Content::LinkedReply(copy)
            }
            None if self.host.is_none() => Content::InboxReady,
            _ => return Err(invalid()),
        };
        self.host = Some(host);
        self.packet(session, content, codec)
    }

    fn packet(
        &self,
        session: &mut Session,
        content: Content,
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        let frame = Frame {
            hop: self.host.unwrap_or_else(|| self.hop()),
            content,
        };
        let bytes = Zeroizing::new(encode_wbg0_cbor(&frame).map_err(|_| invalid())?);
        session.encrypt(&bytes, codec)
    }

    fn confirm(
        &mut self,
        session: &mut Session,
        receipt: &Content,
        exchange: &sync::Exchange<'_>,
        codec: &impl Handoff,
    ) -> Result<()> {
        let (Content::Delivered(id) | Content::SavedReceipt(id, _)) = receipt else {
            return Err(invalid());
        };
        if session.last_sent.is_empty() || blake3::hash(&session.last_sent).as_bytes() != id {
            return Err(invalid());
        }
        match (receipt, self.save) {
            (Content::SavedReceipt(_, proof), true) => {
                let head = self.pending.take().ok_or_else(invalid)?;
                let ReplyHead::Sealed(note) = &head else {
                    return Err(invalid());
                };
                exchange.store(&session.grant, note, true, proof, codec)?;
            }
            (Content::Delivered(_), false) => {}
            _ => return Err(invalid()),
        }
        session.last_sent.zeroize();
        Ok(())
    }

    fn send(
        &mut self,
        session: &mut Session,
        body: &str,
        exchange: &sync::Exchange<'_>,
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        if self.remote.is_none() || self.pending.is_some() || !session.last_sent.is_empty() {
            return Err(invalid());
        }
        let content = if self.save {
            let note = exchange.note(&session.grant, body, self.latest_ms.unwrap_or_default())?;
            if self.inbox && matches!(exchange.local, Endpoint::Linked) {
                inbox::track_reply(exchange)?;
            }
            self.latest_ms = Some(note.sent_ms);
            let proof = exchange.proof(&note)?;
            self.pending = Some(ReplyHead::Sealed(note.clone()));
            Content::Saved(note, proof)
        } else {
            session.record(true, body)?;
            Content::Text(body.to_owned())
        };
        session.last_sent = self.packet(session, content, codec)?;
        Ok(session.last_sent.clone())
    }

    fn hold_followups(&mut self) -> Result<()> {
        self.queue_changes = None;
        self.pending = if self.followups.is_empty() {
            None
        } else {
            let next = Zeroizing::new(self.followups.remove(0));
            Some(ReplyHead::local(&next)?)
        };
        Ok(())
    }

    pub(super) fn first_unsent(&self) -> bool {
        matches!(&self.pending, Some(ReplyHead::Local { .. }))
    }

    pub(super) fn queued_count(&self) -> usize {
        usize::from(self.pending.is_some()) + self.followups.len()
    }

    pub(super) fn has_drafts(&self) -> bool {
        self.first_unsent() || !self.followups.is_empty()
    }

    pub(super) fn unsent_review(&self, session: &Session) -> Option<[u8; 32]> {
        self.first_unsent()
            .then(|| self.reply_queue(session, Endpoint::Linked).1)
            .flatten()
    }

    // Only unsent bodies cross into a freshly approved session. Rotate the
    // review ticket even if the original queue has never been edited.
    pub(super) fn keep_unsent(&mut self, old: &Self) -> Result<()> {
        let Some(ReplyHead::Local { body, .. }) = &old.pending else {
            return Err(invalid());
        };
        self.pending = Some(ReplyHead::local(body)?);
        self.followups.clone_from(&old.followups);
        self.queue_changes = None;
        Ok(())
    }

    fn reply_queue(&self, session: &Session, local: Endpoint<'_>) -> (usize, Option<[u8; 32]>) {
        if !self.inbox || !self.save || !matches!(local, Endpoint::Linked) {
            return (0, None);
        }
        let count = self.queued_count();
        // Appends change the count and receipts change the head. Edits and
        // removals must invalidate old reviews even at the same count.
        let mut hash = blake3::Hasher::new_derive_key("Wobbegong linked reply queue v1");
        match &self.pending {
            Some(ReplyHead::Local { ticket, .. }) if session.last_sent.is_empty() => {
                hash.update(b"local");
                hash.update(ticket);
            }
            Some(ReplyHead::Sealed(_))
                if self.remote.is_some() && !session.last_sent.is_empty() =>
            {
                hash.update(&session.last_sent);
            }
            _ => return (0, None),
        }
        hash.update(&[count as u8]);
        if let Some(changes) = self.queue_changes {
            hash.update(&changes.to_be_bytes());
        }
        (count, Some(*hash.finalize().as_bytes()))
    }

    pub(super) fn apply(
        &mut self,
        session: &mut Session,
        operation: Operation<'_>,
        codec: &impl Handoff,
        exchange: &sync::Exchange<'_>,
        decrypt: impl FnOnce(&mut Session, &[u8]) -> Result<Zeroizing<Vec<u8>>>,
    ) -> Result<Update> {
        let mut incoming = None;
        let mut linked_reply = false;
        let mut delivered = false;
        let mut message_id = None;
        let mut reviewed_replies = None;
        let mut synced_retry = false;
        // A contact may not yet know about a revoked sibling. Until the
        // grant is replaced, never hand out a new reply or a sealed retry.
        // Inbound texts and receipts can still advance their own queues.
        let needs_reapproval = if matches!(exchange.local, Endpoint::Linked)
            && exchange.window.duration.shares_replies()
        {
            let link = super::confirmed(exchange.conn)?;
            session.reply_checkpoint != Some(super::roster::pin(exchange.conn, &link.device)?)
        } else {
            false
        };
        let outbound = match operation {
            Operation::Poll if needs_reapproval => None,
            Operation::Send(_)
            | Operation::ReleaseQueued(_)
            | Operation::Stage(_)
            | Operation::Queue(..)
                if needs_reapproval =>
            {
                return Err(invalid());
            }
            Operation::Poll => (!session.last_sent.is_empty()).then(|| session.last_sent.clone()),
            Operation::Send(body) => Some(self.send(session, body, exchange, codec)?),
            Operation::Stage(body) => {
                if !matches!(exchange.local, Endpoint::Linked)
                    || !self.inbox
                    || !self.save
                    || self.remote.is_none()
                    || !session.last_sent.is_empty()
                    || self.pending.is_some()
                    || !self.followups.is_empty()
                    || body.trim().is_empty()
                    || body.len() > super::MAX_TEXT
                {
                    return Err(invalid());
                }
                self.pending = Some(ReplyHead::local(body)?);
                self.queue_changes = None;
                None
            }
            Operation::ReleaseQueued(after) => {
                if self.reply_queue(session, exchange.local).1 != Some(after) {
                    return Err(invalid());
                }
                let head = self.pending.take().ok_or_else(invalid)?;
                let ReplyHead::Local { body, .. } = &head else {
                    return Err(invalid());
                };
                self.queue_changes = None;
                Some(self.send(session, body, exchange, codec)?)
            }
            Operation::Queue(body, after) => {
                if body.trim().is_empty()
                    || body.len() > super::MAX_TEXT
                    || self.followups.len() >= 7
                    || self.reply_queue(session, exchange.local).1 != Some(after)
                {
                    return Err(invalid());
                }
                self.followups.push(body.to_owned());
                None
            }
            Operation::ReviewQueue
            | Operation::StopSyncedRetry(_)
            | Operation::RemoveQueued(..)
            | Operation::EditQueued(..) => {
                let (_, revision) = self.reply_queue(session, exchange.local);
                let current = revision.ok_or_else(invalid)?;
                if let Some(ReplyHead::Sealed(note)) = &self.pending {
                    synced_retry = super::super::history::has_synced_reply(
                        exchange.conn,
                        &exchange.contact.to_wbg0_string(),
                        &note.id(),
                        note.sent_ms,
                        &note.body,
                    )?;
                }
                if let Operation::StopSyncedRetry(after) = operation {
                    if current != after || !synced_retry {
                        return Err(invalid());
                    }
                    // Local cancellation only. Never report a receipt, advance
                    // the ratchet or release the next draft on history evidence.
                    session.last_sent.zeroize();
                    self.hold_followups()?;
                    synced_retry = false;
                }
                if let Operation::RemoveQueued(position, after)
                | Operation::EditQueued(position, after, _) = operation
                {
                    if current != after
                        || (position == 0 && !self.first_unsent())
                        || position > self.followups.len()
                    {
                        return Err(invalid());
                    }
                    let next = self
                        .queue_changes
                        .unwrap_or_default()
                        .checked_add(1)
                        .ok_or_else(invalid)?;
                    self.queue_changes = Some(next);
                    if let Operation::EditQueued(_, _, text) = operation {
                        if text.trim().is_empty() || text.len() > super::MAX_TEXT {
                            return Err(invalid());
                        }
                        let previous = if position == 0 {
                            let Some(ReplyHead::Local { body, .. }) = &mut self.pending else {
                                return Err(invalid());
                            };
                            body
                        } else {
                            &mut self.followups[position - 1]
                        };
                        previous.zeroize();
                        previous.push_str(text);
                    } else if position == 0 {
                        if self.followups.is_empty() {
                            self.pending = None;
                            self.queue_changes = None;
                        } else if let Some(ReplyHead::Local { body, .. }) = &mut self.pending {
                            body.zeroize();
                            *body = self.followups.remove(0);
                        }
                    } else {
                        self.followups.remove(position - 1).zeroize();
                    }
                }
                let rows = self
                    .pending
                    .iter()
                    .map(|head| match head {
                        ReplyHead::Local { body, .. } => body,
                        ReplyHead::Sealed(note) => &note.body,
                    })
                    .chain(&self.followups)
                    .cloned()
                    .collect();
                reviewed_replies = Some(Zeroizing::new(rows));
                None
            }
            Operation::FinishCopyReview(deadline) => {
                if !self.inbox
                    || !self.save
                    || !matches!(exchange.local, Endpoint::Linked)
                    || self.remote.is_none()
                    || needs_reapproval
                    || !self.copy_review
                    || exchange
                        .window
                        .issued
                        .checked_add(exchange.window.duration.seconds())
                        != Some(deadline)
                {
                    return Err(invalid());
                }
                self.copy_review = false;
                None
            }
            Operation::Receive(wire)
            | Operation::ReceiveOnly(wire)
            | Operation::ImportCopy(wire) => {
                let receive_only = !matches!(operation, Operation::Receive(_));
                if wire.len() > 65536
                    || (receive_only
                        && !(self.inbox && self.save && matches!(exchange.local, Endpoint::Linked)))
                {
                    return Err(invalid());
                }
                let digest = *blake3::hash(wire).as_bytes();
                // A locked check cannot acknowledge a copy. Return the exact
                // committed receipt on retry, without replaying the text.
                let retain = !self.receipts.single()
                    && self.inbox
                    && matches!(exchange.local, Endpoint::Linked);
                if self.received == Some(digest) {
                    Some(self.receipt.clone())
                } else if let Some((_, receipt)) = self
                    .previous_receipt
                    .iter()
                    .chain(self.older_receipts.iter().filter(|_| self.receipts.four()))
                    .find(|(id, _)| retain && *id == digest)
                {
                    Some(receipt.clone())
                } else {
                    let bytes = decrypt(session, wire)?;
                    let frame: Frame = decode_wbg0_cbor(&bytes).map_err(|_| invalid())?;
                    let first = self.remote.is_none();
                    self.bind(frame.hop)?;
                    match &frame.content {
                        Content::Delivered(id)
                            if self.inbox && matches!(exchange.local, Endpoint::Peer(..)) =>
                        {
                            delivered = inbox::ack(exchange.conn, &session.grant, id)?;
                            None
                        }
                        Content::Delivered(_) | Content::SavedReceipt(..) => {
                            self.confirm(session, &frame.content, exchange, codec)?;
                            self.queue_changes = None;
                            delivered = true;
                            if self.followups.is_empty() {
                                None
                            } else if receive_only || needs_reapproval {
                                // The old receipt is valid. Its successor is still
                                // editable, with a fresh queue revision and no packet.
                                self.hold_followups()?;
                                None
                            } else {
                                let next = Zeroizing::new(self.followups.remove(0));
                                Some(self.send(session, &next, exchange, codec)?)
                            }
                        }
                        content => {
                            let receipt = match (content, self.save) {
                                // The signed grant and first ratcheted frame bind
                                // the peer's route without creating a chat entry.
                                (Content::InboxReady, true)
                                    if first
                                        && self.inbox
                                        && matches!(exchange.local, Endpoint::Linked) =>
                                {
                                    Content::Delivered(digest)
                                }
                                (Content::Text(body), false) => {
                                    session.record(false, body)?;
                                    incoming = session.messages.last().cloned();
                                    Content::Delivered(digest)
                                }
                                (Content::LinkedReply(copy), true)
                                    if self.inbox && matches!(exchange.local, Endpoint::Linked) =>
                                {
                                    if copy.save(exchange, session.reply_checkpoint)? {
                                        linked_reply = true;
                                        self.latest_ms = Some(
                                            copy.sent_ms().max(self.latest_ms.unwrap_or_default()),
                                        );
                                    }
                                    Content::Delivered(digest)
                                }
                                (Content::Ordinary(text), true)
                                    if self.inbox && matches!(exchange.local, Endpoint::Linked) =>
                                {
                                    if text.save(exchange)? {
                                        incoming = Some(Text {
                                            outgoing: false,
                                            body: text.body.clone(),
                                        });
                                    }
                                    self.latest_ms =
                                        Some(text.sent_ms.max(self.latest_ms.unwrap_or_default()));
                                    Content::Delivered(digest)
                                }
                                (Content::Saved(note, proof), true)
                                    if !self.inbox
                                        || matches!(exchange.local, Endpoint::Peer(..)) =>
                                {
                                    exchange.store(&session.grant, note, false, proof, codec)?;
                                    if self.inbox {
                                        message_id = Some(note.id());
                                    }
                                    self.latest_ms =
                                        Some(note.sent_ms.max(self.latest_ms.unwrap_or_default()));
                                    incoming = Some(Text {
                                        outgoing: false,
                                        body: note.body.clone(),
                                    });
                                    Content::SavedReceipt(digest, exchange.proof(note)?)
                                }
                                _ => return Err(invalid()),
                            };
                            if retain {
                                if self.receipts.four()
                                    && let Some(old) = self.previous_receipt.take()
                                {
                                    if self.older_receipts.len() == 2 {
                                        self.older_receipts.remove(0);
                                    }
                                    self.older_receipts.push(old);
                                }
                                self.previous_receipt = self
                                    .received
                                    .map(|id| (id, std::mem::take(&mut self.receipt)));
                            }
                            self.received = Some(digest);
                            self.receipt = self.packet(session, receipt, codec)?;
                            Some(self.receipt.clone())
                        }
                    }
                }
            }
        };
        if matches!(operation, Operation::ImportCopy(_)) && (incoming.is_some() || linked_reply) {
            self.copy_review = true;
        }
        let (reply_count, queue_after) = self.reply_queue(session, exchange.local);
        Ok(Update {
            copy_review: self.copy_review,
            first_unsent: self.first_unsent(),
            reviewed_replies,
            synced_retry,
            reply_count,
            queue_after: queue_after.filter(|_| {
                self.first_unsent()
                    || reply_count < 8
                    || matches!(
                        operation,
                        Operation::ReviewQueue
                            | Operation::RemoveQueued(..)
                            | Operation::EditQueued(..)
                    )
            }),
            renewing: false,
            share_replies: exchange.window.duration.shares_replies(),
            needs_reapproval,
            expires_at: exchange
                .window
                .issued
                .saturating_add(exchange.window.duration.seconds()),
            tunnel_secret: Zeroizing::new(self.secret),
            remote: self.remote,
            outbound,
            incoming,
            linked_reply,
            delivered,
            message_id,
        })
    }
}
