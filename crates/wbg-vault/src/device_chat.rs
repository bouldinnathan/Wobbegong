//! Explicit, short-lived device text exchange. A verified contact opts in to
//! a specific device, independently of the existing account-to-account ratchet.
//! A cached list of approved devices never creates a session by itself.

use super::{
    LIFETIME_SECONDS, REVOCATION, REVOKED_PREFIX, Result, VaultDb,
    history::{confirmed, fresh, verified_contact},
    invalid, revoked, roster, verify, verify_owner,
};
use ed25519_dalek::{Signer, SigningKey};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use wbg_crypto::{
    AccountId, DoubleRatchetSession, IdentityKeyPair, PreKeyBundle, RatchetMessage,
    SignedPreKeyPair, X3dhHeader, X3dhRecipientKeys, decode_wbg0_cbor, encode_wbg0_cbor,
    x3dh_initiate, x3dh_respond,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const REQUEST: &[u8] = b"wbg.v0.device-text.request.v1\0";
const GRANT: &[u8] = b"wbg.v0.device-text.grant.v1\0";
const CONTEXT: &[u8] = b"wbg.v0.device-text.ratchet.v1\0";
const FRAME: &[u8] = b"wbg.v0.device-text.frame.v1\0";
const MAX_TEXT: usize = 2048;
const MAX_MESSAGES: usize = 50;

/// The lifetime signed by the device and original, then selected independently
/// by the contact. Approval and acceptance always use the short setup window.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxDuration {
    /// The original 15-minute preview. Omitted on the wire for compatibility.
    #[default]
    Preview,
    /// Fifteen minutes with separately approved copies of linked replies.
    /// All three profiles must select this exact preset for each device.
    PreviewWithReplies,
    /// Explicit permission for 24 hours from the device's request.
    OneDay,
    /// A full day beyond the 15-minute setup deadline. All three profiles
    /// must select this separately, including on renewal.
    DayWithSetup,
    /// Copy linked replies for 24 hours from the request.
    OneDayWithReplies,
    /// Copy linked replies for a full day beyond the setup deadline.
    DayWithSetupAndReplies,
}

impl InboxDuration {
    #[expect(clippy::trivially_copy_pass_by_ref, reason = "Serde skip predicate")]
    fn is_preview(&self) -> bool {
        *self == Self::Preview
    }

    fn sql_seconds(self) -> Result<i64> {
        i64::try_from(self.seconds()).map_err(|_| invalid())
    }

    fn seconds(self) -> u64 {
        match self {
            Self::Preview | Self::PreviewWithReplies => LIFETIME_SECONDS,
            Self::OneDay | Self::OneDayWithReplies => 24 * 60 * 60,
            Self::DayWithSetup | Self::DayWithSetupAndReplies => 24 * 60 * 60 + LIFETIME_SECONDS,
        }
    }

    fn shares_replies(self) -> bool {
        matches!(
            self,
            Self::PreviewWithReplies | Self::OneDayWithReplies | Self::DayWithSetupAndReplies
        )
    }

    // Earlier sharing sessions only stored a checkpoint, always for 15 minutes.
    // A day marker alone must never lengthen one of those sessions.
    fn restore(self, checkpoint: bool, signed: Option<Self>) -> Result<Self> {
        match (checkpoint, signed) {
            (false, None) => Ok(self),
            (true, None) if self == Self::Preview => Ok(Self::PreviewWithReplies),
            (true, Some(choice))
                if choice.shares_replies() && choice.seconds() == self.seconds() =>
            {
                Ok(choice)
            }
            _ => Err(invalid()),
        }
    }
}

#[derive(Clone, Copy)]
struct Window {
    issued: u64,
    duration: InboxDuration,
}

impl Window {
    fn check(self, timestamp: u64) -> Result<()> {
        if self.issued == 0
            || timestamp < self.issued
            || timestamp - self.issued >= self.duration.seconds()
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[path = "device_inbox.rs"]
pub mod inbox;
#[path = "device_live.rs"]
pub mod live;
#[path = "device_renewal.rs"]
mod renewal;
pub use renewal::{InboxProposal, InboxReview, ROUTED_REQUEST, RetriedInbox};
#[path = "device_sync.rs"]
pub mod sync;

/// The daemon supplies its existing padded envelope implementation. The vault
/// never releases a plaintext packet or a ratchet to the file transport.
pub trait Handoff {
    /// Seal directly to the intended endpoint.
    ///
    /// # Errors
    /// Refuses invalid routes or oversized frames.
    fn seal(&self, recipient: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>>;
    /// Open one bounded encrypted packet.
    ///
    /// # Errors
    /// Refuses malformed, oversized or unauthenticated envelopes.
    fn open(&self, identity: &IdentityKeyPair, wire: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
    /// Wrap opaque owner ciphertext for the ordinary daemon retry journal.
    ///
    /// # Errors
    /// Rejects malformed or oversized envelopes.
    fn sync_task(&self, contact: &str, wire: Vec<u8>) -> Result<Vec<u8>>;
}

/// The current installation. Only a contact's stopped original vault may
/// accept a delegated session. A linked store holds no account signing key.
#[derive(Clone, Copy)]
pub enum Endpoint<'a> {
    /// The linked device.
    Linked,
    /// The verified contact, selecting one remote device independently.
    Peer(&'a IdentityKeyPair, [u8; 32]),
}

/// Explicit actions, never deserialized from untrusted packet data.
#[derive(Clone, Copy)]
pub enum Action<'a> {
    /// Request a new, device-specific authorization.
    Request,
    /// Request a separate session bound to one pinned relay.
    RequestLive([u8; 32]),
    /// Request a live session with persistent conversation copies.
    RequestSync([u8; 32]),
    /// Request future ordinary DM texts from a verified contact's client.
    RequestInbox([u8; 32], InboxDuration),
    /// Reuse only the initial request with this pin, duration and approval deadline.
    RetryRequestInbox([u8; 32], InboxDuration, u64),
    /// Prepare a successor. The current inbox can still receive and acknowledge.
    RenewInbox([u8; 32], InboxDuration),
    /// Re-seal only the reviewed successor, even if the old inbox expired.
    RetryRenewalInbox([u8; 32], InboxDuration, u64),
    /// Keep exactly the reviewed, never-sent replies if confirmed before expiry.
    RenewQueuedInbox([u8; 32], InboxDuration, [u8; 32]),
    /// Explicitly accept a successor, returning a sealed confirmation.
    ReplaceInbox(&'a [u8], [u8; 32], InboxDuration),
    /// Also deliver that same confirmation to the signed successor tunnel.
    DeliverInbox(&'a [u8], [u8; 32], InboxDuration),
    /// Explicitly accept a routed approval for this contact's current inbox.
    AcceptReceivedInbox([u8; 32], InboxDuration, Option<u64>),
    /// Start delivery from a reviewed renewal when no inbox is active.
    AcceptMissedSetup([u8; 32], InboxDuration, u64),
    /// Switch the linked device to the contact-confirmed successor.
    FinishInbox(&'a [u8], [u8; 32]),
    /// Abandon a draft the contact has not accepted.
    CancelInbox([u8; 32]),
    /// Allow that contact's regular client to copy new texts for this grant.
    AcceptInbox(&'a [u8], [u8; 32], InboxDuration),
    /// Accept an initial approval, optionally bound to its reviewed setup deadline.
    AcceptRequestInbox([u8; 32], InboxDuration, Option<u64>),
    /// Run the linked end of an ordinary DM session.
    Inbox([u8; 32], live::Operation<'a>),
    /// Work only on the local reply queue of the reviewed inbox window.
    LocalQueue(u64, live::Operation<'a>),
    /// Accept a grant explicitly allowing saved copies on both accounts.
    AcceptSync(&'a [u8], [u8; 32]),
    /// Exchange texts with persistent conversation sync enabled.
    Sync([u8; 32], live::Operation<'a>),
    /// Accept only a live grant for the locally selected relay.
    AcceptLive(&'a [u8], [u8; 32]),
    /// Drive an already authorized live session.
    Live([u8; 32], live::Operation<'a>),
    /// Accept an owner-signed grant and initialize the independent session.
    Accept(&'a [u8]),
    /// Advance the sending chain and cache the exact encrypted result.
    Send(&'a str),
    /// Authenticate and record one incoming message.
    Read(&'a [u8]),
    /// Re-export the last encrypted message without advancing the chain.
    Retry,
    /// Read recent local texts in the active session.
    Show,
}

impl Action<'_> {
    fn idle_poll(self) -> bool {
        matches!(
            self,
            Self::Live(_, live::Operation::Poll)
                | Self::Sync(_, live::Operation::Poll)
                | Self::Inbox(_, live::Operation::Poll)
        )
    }

    fn check_mode(self, state: &Session) -> Result<()> {
        let live = state.live.as_ref();
        if !matches!(self, Self::Show)
            && (live.map(|s| s.relay) != self.relay()
                || live.is_some_and(|s| s.save) != self.saves_history()
                || live.is_some_and(|s| s.inbox) != self.inbox())
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn duration(self) -> InboxDuration {
        match self {
            Self::RequestInbox(_, duration)
            | Self::AcceptInbox(_, _, duration)
            | Self::RenewInbox(_, duration)
            | Self::ReplaceInbox(_, _, duration)
            | Self::DeliverInbox(_, _, duration)
            | Self::AcceptReceivedInbox(_, duration, _) => duration,
            _ => InboxDuration::Preview,
        }
    }

    fn saves_history(self) -> bool {
        matches!(
            self,
            Self::RequestSync(_)
                | Self::AcceptSync(..)
                | Self::Sync(..)
                | Self::RequestInbox(..)
                | Self::RenewInbox(..)
                | Self::AcceptInbox(..)
                | Self::Inbox(..)
        )
    }

    fn inbox(self) -> bool {
        matches!(
            self,
            Self::RequestInbox(..) | Self::RenewInbox(..) | Self::AcceptInbox(..) | Self::Inbox(..)
        )
    }

    fn relay(self) -> Option<[u8; 32]> {
        match self {
            Self::RequestSync(key)
            | Self::RequestInbox(key, _)
            | Self::RenewInbox(key, _)
            | Self::AcceptInbox(_, key, _)
            | Self::Inbox(key, _)
            | Self::AcceptSync(_, key)
            | Self::Sync(key, _)
            | Self::RequestLive(key)
            | Self::AcceptLive(_, key)
            | Self::Live(key, _) => Some(key),
            _ => None,
        }
    }
}

/// One locally stored message. Never printed to logs.
#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct Text {
    /// True if sent by the local endpoint.
    pub outgoing: bool,
    /// User-entered text, untrusted on receipt.
    pub body: String,
}

/// Private terminal results. No identifiers or state are written to carriers.
pub enum Outcome {
    /// Opaque envelope for a private handoff.
    Sealed(Vec<u8>),
    /// Peer accepted the offer.
    Accepted,
    /// Peer recorded a signed device revocation.
    Revoked,
    /// Newly received or previously saved texts.
    Messages(Vec<Text>),
    /// Delivered texts are read from saved history, never from a second session log.
    SavedHistory,
    /// Private routing information and an optional sealed packet.
    Live(Box<live::Update>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    owner: AccountId,
    peer: AccountId,
    device: [u8; 32],
    checkpoint: [u8; 32],
    issued: u64,
    #[serde(default, skip_serializing_if = "InboxDuration::is_preview")]
    duration: InboxDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaces: Option<[u8; 32]>,
    bundle: PreKeyBundle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    live: Option<live::Offer>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    grant: Vec<u8>,
    header: X3dhHeader,
    message: RatchetMessage,
}

#[derive(Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Session {
    // Present only for the explicit linked-reply preset on both endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply_checkpoint: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    reply_duration: Option<InboxDuration>,
    request: Vec<u8>,
    grant: Vec<u8>,
    header: Vec<u8>,
    // Only the linked store has a distinct transport identity and prekey.
    identity: Vec<u8>,
    prekey: Option<[u8; 32]>,
    route: [u8; 32],
    ratchet: Vec<u8>,
    last_sent: Vec<u8>,
    messages: Vec<Text>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    live: Option<live::State>,
}

fn setup(conn: &Connection) -> Result<()> {
    // Keep an invalidated row until expiry so a blocked, then unblocked
    // contact cannot replay an earlier introduction to reset the ratchet.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS linked_text_sessions (
            contact TEXT NOT NULL, device BLOB NOT NULL CHECK(length(device)=32),
            issued INTEGER NOT NULL, observed INTEGER NOT NULL, state BLOB,
            PRIMARY KEY(contact,device)
        );
        CREATE TABLE IF NOT EXISTS linked_text_revocations (
            contact TEXT NOT NULL, device BLOB NOT NULL CHECK(length(device)=32),
            PRIMARY KEY(contact,device)
        );
        CREATE TRIGGER IF NOT EXISTS linked_text_block AFTER INSERT ON blocked_dm_contacts
        BEGIN UPDATE linked_text_sessions SET state=NULL WHERE contact=NEW.contact_id; END;
        CREATE TRIGGER IF NOT EXISTS linked_text_remove AFTER INSERT ON removed_dm_contacts
        BEGIN UPDATE linked_text_sessions SET state=NULL WHERE contact=NEW.contact_id; END;
        CREATE TRIGGER IF NOT EXISTS linked_text_timer AFTER INSERT ON dm_retention
        BEGIN UPDATE linked_text_sessions SET state=NULL WHERE contact=NEW.contact_id; END;
        CREATE TRIGGER IF NOT EXISTS linked_text_unverify AFTER UPDATE ON contacts
        WHEN NEW.verified=0 OR OLD.descriptor_cbor <> NEW.descriptor_cbor
        BEGIN UPDATE linked_text_sessions SET state=NULL WHERE contact=OLD.contact_id; END;
        CREATE TRIGGER IF NOT EXISTS linked_text_forget AFTER DELETE ON contacts
        BEGIN UPDATE linked_text_sessions SET state=NULL WHERE contact=OLD.contact_id; END;",
    )?;
    Ok(())
}

fn ban_device(db: &VaultDb, conn: &Connection, contact: &str, device: &[u8; 32]) -> Result<()> {
    setup(conn)?;
    let first = conn.execute(
        "INSERT OR IGNORE INTO linked_text_revocations VALUES (?1,?2)",
        params![contact, device],
    )?;
    if first == 1 {
        db.guard_peer_sessions(conn)?;
        // A signed withdrawal must still be recorded after emergency
        // retirement. Only fresh consent may enroll replacement storage.
        if !VaultDb::peer_permission_retired(conn)? {
            db.rotate_peer_permission(conn)?;
        }
    }
    conn.execute(
        "DELETE FROM linked_text_sessions WHERE contact=?1 AND device=?2",
        params![contact, device],
    )?;
    Ok(())
}

fn session_device(
    db: &VaultDb,
    conn: &Connection,
    local: Endpoint<'_>,
    id: &str,
) -> Result<[u8; 32]> {
    let Endpoint::Peer(peer, key) = local else {
        return Ok(confirmed(conn)?.device);
    };
    let account = check_owner(conn, peer)?;
    verified_contact(conn, &account.to_wbg0_string(), id)?;
    let banned = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM linked_text_revocations WHERE contact=?1 AND device=?2)",
        params![id, key],
        |r| r.get::<_, bool>(0),
    )?;
    if banned {
        return Err(invalid());
    }
    db.guard_peer_sessions(conn)?;
    Ok(key)
}

fn check_owner(conn: &Connection, owner: &IdentityKeyPair) -> Result<AccountId> {
    let account = owner.account_id();
    if !conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM local_account WHERE account_id=?1)",
        [account.to_wbg0_string()],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(invalid());
    }
    Ok(account)
}

fn signed_body<'a>(bytes: &'a [u8], domain: &[u8], key: &[u8; 32]) -> Result<&'a [u8]> {
    let (signed, signature) = bytes.split_at(bytes.len().checked_sub(64).ok_or_else(invalid)?);
    let body = signed.strip_prefix(domain).ok_or_else(invalid)?;
    verify(key, signed, signature)?;
    Ok(body)
}

fn parse_request(
    bytes: &[u8],
    owner: AccountId,
    peer: AccountId,
    device: &[u8; 32],
) -> Result<Offer> {
    let offer: Offer =
        decode_wbg0_cbor(signed_body(bytes, REQUEST, device)?).map_err(|_| invalid())?;
    if owner == peer
        || offer.checkpoint == roster::EMPTY
        || offer.owner != owner
        || offer.peer != peer
        || offer.device != *device
        || (offer.live.as_ref().is_some_and(|o| !o.receipts.single())
            && offer.duration.seconds() <= LIFETIME_SECONDS)
        || ((!offer.duration.is_preview() || offer.replaces.is_some())
            && !offer.live.as_ref().is_some_and(|o| o.inbox && o.save))
        || offer.bundle.one_time_prekey.is_some()
        || offer.bundle.signed_prekey_id != 1
    {
        return Err(invalid());
    }
    offer.bundle.verify().map_err(|_| invalid())?;
    Ok(offer)
}

fn context(grant: &[u8]) -> Vec<u8> {
    [CONTEXT, blake3::hash(grant).as_bytes()].concat()
}

impl Session {
    // A request cannot be upgraded by retrying it. Keep the original keys
    // for late setup or confirmation, but never re-send a stale proposal.
    fn check_request_list(&self, conn: &Connection, device: &[u8; 32]) -> Result<()> {
        if let Some(checkpoint) = self.reply_checkpoint
            && checkpoint != roster::pin(conn, device)?
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn for_offer(offer: &Offer) -> Self {
        let mut state = Self::default();
        if offer.duration.shares_replies() {
            state.reply_checkpoint = Some(offer.checkpoint);
            if offer.duration != InboxDuration::PreviewWithReplies {
                state.reply_duration = Some(offer.duration);
            }
        }
        state
    }

    fn start(
        conn: &Connection,
        local: Endpoint<'_>,
        contact: AccountId,
        action: Action<'_>,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<(Window, Self)> {
        match (local, action) {
            (
                Endpoint::Linked,
                Action::Request
                | Action::RequestLive(_)
                | Action::RequestSync(_)
                | Action::RequestInbox(..),
            ) => Ok((
                Window {
                    issued: now,
                    duration: action.duration(),
                },
                Self::request(conn, contact, now, action, None)?,
            )),
            (
                Endpoint::Peer(peer, device),
                Action::Accept(wire)
                | Action::AcceptLive(wire, _)
                | Action::AcceptSync(wire, _)
                | Action::AcceptInbox(wire, _, _),
            ) => {
                let (_, owner) = verified_contact(
                    conn,
                    &peer.account_id().to_wbg0_string(),
                    &contact.to_wbg0_string(),
                )?;
                let grant = codec.open(peer, wire)?;
                let request = signed_body(&grant, GRANT, &owner.ed25519_pk)?;
                let offer = parse_request(request, contact, peer.account_id(), &device)?;
                fresh(offer.issued, now)?;
                if offer.duration != action.duration() || offer.replaces.is_some() {
                    return Err(invalid());
                }
                Ok((
                    Window {
                        issued: offer.issued,
                        duration: offer.duration,
                    },
                    Self::accept(peer, &offer, &grant)?,
                ))
            }
            _ => Err(invalid()),
        }
    }

    fn request(
        conn: &Connection,
        peer: AccountId,
        now: u64,
        action: Action<'_>,
        replaces: Option<[u8; 32]>,
    ) -> Result<Self> {
        let link = confirmed(conn)?;
        fresh(now, now)?;
        if link.account == peer {
            return Err(invalid());
        }
        let identity = IdentityKeyPair::generate().map_err(|_| invalid())?;
        let prekey = SignedPreKeyPair::generate(&identity, 1).map_err(|_| invalid())?;
        let checkpoint = roster::pin(conn, &link.device)?;
        if checkpoint == roster::EMPTY {
            return Err(invalid());
        }
        let mut live = action
            .relay()
            .map(|key| live::State::new(key, action.saves_history(), action.inbox()))
            .transpose()?;
        if let Some(live) = &mut live
            && live.inbox
            && action.duration().seconds() > LIFETIME_SECONDS
        {
            live.receipts = live::ReceiptWindow::day();
        }
        let offer = Offer {
            live: live.as_ref().map(live::State::offer),
            owner: link.account,
            peer,
            device: link.device,
            checkpoint,
            issued: now,
            duration: action.duration(),
            replaces,
            bundle: PreKeyBundle::new(identity.descriptor(), &prekey, None),
        };
        let mut request = [REQUEST, &encode_wbg0_cbor(&offer).map_err(|_| invalid())?].concat();
        let seed = Zeroizing::new(conn.query_row(
            "SELECT seed FROM device_link_target WHERE singleton=1",
            [],
            |r| r.get::<_, [u8; 32]>(0),
        )?);
        let signature = SigningKey::from_bytes(&seed).sign(&request);
        request.extend_from_slice(&signature.to_bytes());
        let mut state = Self::for_offer(&offer);
        state.request = request;
        state.live = live;
        state.identity = identity.to_secret_bytes().to_vec();
        state.prekey = Some(*prekey.secret_bytes());
        Ok(state)
    }

    fn accept(identity: &IdentityKeyPair, offer: &Offer, grant: &[u8]) -> Result<Self> {
        let (root, header) = x3dh_initiate(identity, &offer.bundle).map_err(|_| invalid())?;
        let session = DoubleRatchetSession::new_initiator(
            &root,
            offer.bundle.signed_prekey_x25519,
            context(grant),
        )
        .map_err(|_| invalid())?;
        let mut state = Self::for_offer(offer);
        state.route = offer.bundle.identity.x25519_pk;
        state.live = offer.live.as_ref().map(live::State::accept).transpose()?;
        state.header = header.to_bytes().map_err(|_| invalid())?;
        state.grant = grant.to_vec();
        state.ratchet = session.to_bytes().map_err(|_| invalid())?;
        Ok(state)
    }

    fn identity(&self) -> Result<IdentityKeyPair> {
        Ok(IdentityKeyPair::from_secret_bytes(
            self.identity.as_slice().try_into().map_err(|_| invalid())?,
        ))
    }

    fn start_responder(
        &mut self,
        conn: &Connection,
        contact: AccountId,
        packet: &Packet,
        now: u64,
    ) -> Result<()> {
        let link = confirmed(conn)?;
        let request = signed_body(&packet.grant, GRANT, &link.owner_key)?;
        if request != self.request || packet.header.sender_identity.account_id() != contact {
            return Err(invalid());
        }
        // Approval and acceptance happened within the setup window. The first
        // text can arrive later, but only for this exact signed local request.
        let offer = parse_request(request, link.account, contact, &link.device)?;
        Window {
            issued: offer.issued,
            duration: offer.duration,
        }
        .check(now)?;
        let identity = self.identity()?;
        let secret = Zeroizing::new(self.prekey.take().ok_or_else(invalid)?);
        let prekey = SignedPreKeyPair::from_secret_bytes(&identity, 1, *secret);
        if offer.bundle.identity != identity.descriptor()
            || offer.bundle.signed_prekey_x25519 != prekey.public_bytes()
        {
            return Err(invalid());
        }
        let root = x3dh_respond(
            &X3dhRecipientKeys {
                identity: &identity,
                signed_prekey: &prekey,
                one_time_prekey: None,
            },
            &packet.header.sender_identity,
            &packet.header,
        )
        .map_err(|_| invalid())?;
        let session = DoubleRatchetSession::new_responder(&root, &prekey, context(&packet.grant));
        self.route = packet.header.sender_identity.x25519_pk;
        self.ratchet = session.to_bytes().map_err(|_| invalid())?;
        self.grant.clone_from(&packet.grant);
        self.header = packet.header.to_bytes().map_err(|_| invalid())?;
        Ok(())
    }

    fn record(&mut self, outgoing: bool, body: &str) -> Result<()> {
        if body.trim().is_empty() || body.len() > MAX_TEXT {
            return Err(invalid());
        }
        if self.messages.len() >= MAX_MESSAGES {
            self.messages.remove(0);
        }
        self.messages.push(Text {
            outgoing,
            body: body.to_owned(),
        });
        Ok(())
    }

    fn save_ratchet(&mut self, ratchet: &DoubleRatchetSession) -> Result<()> {
        self.ratchet.zeroize();
        self.ratchet = ratchet.to_bytes().map_err(|_| invalid())?;
        Ok(())
    }

    fn send(&mut self, body: &str, codec: &impl Handoff) -> Result<Outcome> {
        self.record(true, body)?;
        self.last_sent = self.encrypt(body.as_bytes(), codec)?;
        Ok(Outcome::Sealed(self.last_sent.clone()))
    }

    fn encrypt(&mut self, bytes: &[u8], codec: &impl Handoff) -> Result<Vec<u8>> {
        let mut ratchet = DoubleRatchetSession::from_bytes(&self.ratchet).map_err(|_| invalid())?;
        let packet = Packet {
            grant: self.grant.clone(),
            header: X3dhHeader::from_bytes(&self.header).map_err(|_| invalid())?,
            message: ratchet.encrypt(bytes).map_err(|_| invalid())?,
        };
        let payload = [FRAME, &encode_wbg0_cbor(&packet).map_err(|_| invalid())?].concat();
        self.save_ratchet(&ratchet)?;
        codec.seal(&self.route, &payload)
    }

    fn decrypt(
        &mut self,
        conn: &Connection,
        contact: AccountId,
        payload: &[u8],
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let packet: Packet = decode_wbg0_cbor(payload.strip_prefix(FRAME).ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        if self.ratchet.is_empty() {
            self.start_responder(conn, contact, &packet, now)?;
        }
        if self.grant != packet.grant
            || self.header != packet.header.to_bytes().map_err(|_| invalid())?
        {
            return Err(invalid());
        }
        let mut ratchet = DoubleRatchetSession::from_bytes(&self.ratchet).map_err(|_| invalid())?;
        let bytes = Zeroizing::new(ratchet.decrypt(&packet.message).map_err(|_| invalid())?);
        self.save_ratchet(&ratchet)?;
        Ok(bytes)
    }
}

// Expiration must survive a refused read, retry or send. Keep a timestamp
// after dropping the session so rewinding the clock cannot revive its grant.
fn expire_sessions(conn: &Connection, now: u64) -> Result<()> {
    if super::has_table(conn, "linked_text_sessions")? {
        inbox::ensure_windows(conn)?;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        renewal::expire(conn, clock)?;
        conn.execute(
            "UPDATE linked_text_sessions SET state=NULL,observed=?1
             WHERE state IS NOT NULL AND issued<=?1-?2
             AND NOT EXISTS (
                 SELECT 1 FROM linked_inbox_days d
                 WHERE d.contact=linked_text_sessions.contact AND d.device=linked_text_sessions.device
                 AND d.issued=linked_text_sessions.issued AND d.issued>?1-?3)
             AND NOT EXISTS (
                 SELECT 1 FROM linked_inbox_days_with_setup d
                 WHERE d.contact=linked_text_sessions.contact AND d.device=linked_text_sessions.device
                 AND d.issued=linked_text_sessions.issued AND d.issued>?1-?4)",
            params![clock, InboxDuration::Preview.sql_seconds()?, InboxDuration::OneDay.sql_seconds()?,
                InboxDuration::DayWithSetup.sql_seconds()?],
        )?;
    }
    Ok(())
}

pub(super) fn forget_saved(conn: &Connection, contact: &str) -> Result<()> {
    if !super::has_table(conn, "linked_text_sessions")? {
        return Ok(());
    }
    let device = confirmed(conn)?.device;
    renewal::forget(conn, contact, &device)?;
    let data=conn.query_row("SELECT state FROM linked_text_sessions WHERE contact=?1 AND device=?2 AND state IS NOT NULL",
        params![contact,device],|r|r.get::<_,Vec<u8>>(0).map(Zeroizing::new)).optional()?;
    if let Some(data) = data
        && decode_wbg0_cbor::<Session>(&data)
            .map_err(|_| invalid())?
            .live
            .as_ref()
            .is_some_and(|s| s.save)
    {
        conn.execute(
            "UPDATE linked_text_sessions SET state=NULL WHERE contact=?1 AND device=?2",
            params![contact, device],
        )?;
    }
    Ok(())
}

fn load_session(
    conn: &Connection,
    id: &str,
    device: &[u8; 32],
    now: u64,
) -> Result<Option<(Window, Session)>> {
    let row = conn
        .query_row(
            "SELECT issued,observed,state FROM linked_text_sessions WHERE contact=?1 AND device=?2",
            params![id, device],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?.map(Zeroizing::new),
                ))
            },
        )
        .optional()?;
    let Some((start, last, data)) = row else {
        return Ok(None);
    };
    let issued = u64::try_from(start).map_err(|_| invalid())?;
    if u64::try_from(last).map_err(|_| invalid())? > now || issued > now {
        return Err(invalid());
    }
    let duration = inbox::duration(conn, id, device, issued)?;
    if now - issued >= duration.seconds() {
        return Ok(None);
    }
    let state = decode_wbg0_cbor::<Session>(&data.ok_or_else(invalid)?).map_err(|_| invalid())?;
    let duration = duration.restore(state.reply_checkpoint.is_some(), state.reply_duration)?;
    if !duration.is_preview() && !state.live.as_ref().is_some_and(|s| s.inbox && s.save) {
        return Err(invalid());
    }
    Ok(Some((Window { issued, duration }, state)))
}

fn store_session(
    conn: &Connection,
    id: &str,
    device: &[u8; 32],
    window: Window,
    state: &Session,
    clock: i64,
    is_new: bool,
) -> Result<()> {
    let data = Zeroizing::new(encode_wbg0_cbor(state).map_err(|_| invalid())?);
    conn.execute("INSERT INTO linked_text_sessions VALUES (?1,?2,?3,?4,?5)
        ON CONFLICT(contact,device) DO UPDATE SET issued=excluded.issued,observed=excluded.observed,state=excluded.state",
        params![id,device,i64::try_from(window.issued).map_err(|_|invalid())?,clock,data.as_slice()])?;
    if is_new {
        inbox::set_duration(conn, id, device, window)?;
    }
    Ok(())
}

/// Bind each reviewed ID to its source. Never reinterpret an outdated
/// saved-contact selection as new IDs or silently import a new contact.
pub enum PrivateInboxContacts<'a> {
    Saved(&'a [AccountId]),
    Entered(&'a [AccountId]),
    Mixed {
        contacts: &'a [AccountId],
        saved: &'a [bool],
    },
}

/// Fresh, separately sealed requests in the order the user selected them.
pub struct PrivateInboxRenewals {
    pub expires_at: u64,
    pub setup: inbox::RenewalSetup,
    pub packets: Vec<Vec<u8>>,
}

#[derive(Clone, Copy)]
enum SharedInboxRequest {
    Initial,
    Renewal,
    MissedSetup(u64),
}

enum RequestSource<'a> {
    Code(&'a [u8]),
    RetryCode {
        wire: &'a [u8],
        reviewed_until: u64,
    },
    Received {
        owner_hop: [u8; 32],
        kind: InboxProposal,
        reviewed_until: Option<u64>,
    },
}

impl VaultDb {
    /// Issue a short authorization for one requesting device and one verified contact.
    /// Authorization expires 15 minutes from the device request, even on a retry.
    ///
    /// # Errors
    /// Rejects stale or conflicting device lists, unauthorized keys, wrong contacts,
    /// invalid signatures, expired requests and disallowed conversations.
    pub fn authorize_device_text(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        wire: &[u8],
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        self.authorize_text_request(signer, device, peer, (wire, None), now, codec)
    }

    /// Approve only the selected transport and relay in a signed request.
    ///
    /// # Errors
    /// Rejects mismatched consent and all failures of offline authorization.
    pub fn authorize_text_request(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        request: (&[u8], Option<[u8; 32]>),
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        self.authorize_chat(
            signer,
            device,
            peer,
            (RequestSource::Code(request.0), request.1, false, None),
            now,
            codec,
        )
        .map(|(wire, _)| wire)
    }

    /// Approve a live exchange with persistent device and account history.
    ///
    /// # Errors
    /// Refuses grant substitution, missing consent and invalid device credentials.
    pub fn authorize_synced_text(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        request: (&[u8], [u8; 32]),
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        self.authorize_chat(
            signer,
            device,
            peer,
            (RequestSource::Code(request.0), Some(request.1), true, None),
            now,
            codec,
        )
        .map(|(wire, _)| wire)
    }

    /// Allow a verified peer to send ordinary text copies to a linked device.
    ///
    /// # Errors
    /// Rejects other grant modes, stale approvals, wrong contacts and pins.
    pub fn authorize_inbox_text(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        request: (&[u8], [u8; 32], InboxDuration),
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        self.authorize_chat(
            signer,
            device,
            peer,
            (
                RequestSource::Code(request.0),
                Some(request.1),
                true,
                Some(request.2),
            ),
            now,
            codec,
        )
        .map(|(wire, _)| wire)
    }

    fn authorize_chat(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        request: (
            RequestSource<'_>,
            Option<[u8; 32]>,
            bool,
            Option<InboxDuration>,
        ),
        now: u64,
        codec: &impl Handoff,
    ) -> Result<(Vec<u8>, InboxProposal)> {
        let (source, relay, save, inbox) = request;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let account = check_owner(&tx, signer)?;
        let request = match source {
            RequestSource::Code(wire) | RequestSource::RetryCode { wire, .. } => {
                codec.open(signer, wire)?
            }
            RequestSource::Received { owner_hop, .. } => renewal::received(
                &tx,
                device,
                peer,
                relay.ok_or_else(invalid)?,
                owner_hop,
                now,
            )?,
        };
        let offer = parse_request(&request, account, peer, device)?;
        fresh(offer.issued, now)?;
        if matches!(source, RequestSource::Received { kind, reviewed_until, .. }
            if (kind == InboxProposal::Renewal) != offer.replaces.is_some()
                || reviewed_until.is_some_and(|end| offer.issued.checked_add(LIFETIME_SECONDS) != Some(end)))
            || offer.live.as_ref().map(|o| o.relay) != relay
            || offer.live.as_ref().is_some_and(|o| o.save) != save
            || offer.live.as_ref().is_some_and(|o| o.inbox) != inbox.is_some()
            || offer.duration != inbox.unwrap_or_default()
        {
            return Err(invalid());
        }
        let (_, descriptor) =
            verified_contact(&tx, &account.to_wbg0_string(), &peer.to_wbg0_string())?;
        let roster = roster::owner_view(self, &tx, account, &offer.checkpoint)?;
        if revoked(&tx, device)?
            || !roster.approved.contains(device)
            || (offer.duration.shares_replies() && roster.checkpoint() != &offer.checkpoint)
        {
            return Err(invalid());
        }
        let mut grant = [GRANT, request.as_slice()].concat();
        let sig = signer.sign(&grant);
        grant.extend_from_slice(&sig);
        if let RequestSource::RetryCode { reviewed_until, .. } = source {
            if offer.issued.checked_add(LIFETIME_SECONDS) != Some(reviewed_until) {
                return Err(invalid());
            }
            sync::require_existing_approval(&tx, &grant, &offer)?;
        } else if offer.live.is_some() {
            sync::authorize(&tx, &grant, &offer)?;
        }
        let encrypted = codec.seal(&descriptor.x25519_pk, &grant)?;
        tx.commit()?;
        // Derive the packet type from the same validated, signed request.
        let kind = if offer.replaces.is_some() {
            InboxProposal::Renewal
        } else {
            InboxProposal::Initial
        };
        Ok((encrypted, kind))
    }

    /// Apply an existing owner's signed notice at a peer even if the peer has
    /// not yet accepted the device. Replaying an earlier grant cannot undo it.
    ///
    /// # Errors
    /// Rejects a mismatched account, device, notice or unusable local vault.
    pub fn revoke_peer_device_text(
        &self,
        signer: &IdentityKeyPair,
        owner: AccountId,
        device: &[u8; 32],
        notice: &str,
    ) -> Result<()> {
        if verify_owner(notice, REVOKED_PREFIX, REVOCATION, device)? != owner {
            return Err(invalid());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_owner(&tx, signer)?;
        ban_device(self, &tx, &owner.to_wbg0_string(), device)?;
        tx.commit()?;
        Ok(())
    }

    /// Prepare private codes for saved contacts without shared history.
    /// A reviewed deadline requires existing requests for the whole selection.
    /// Return their common expiry and envelopes in order without sending.
    ///
    /// # Errors
    /// Reject missing, repeated, stale or mismatched requests, renewals,
    /// established sessions and failures to seal any envelope.
    pub fn request_private_inboxes(
        &self,
        contacts: &[AccountId],
        pin: [u8; 32],
        duration: InboxDuration,
        reviewed_until: Option<u64>,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<(u64, Vec<Vec<u8>>)> {
        self.request_private_inbox_batch(
            PrivateInboxContacts::Saved(contacts),
            pin,
            duration,
            reviewed_until,
            now,
            codec,
        )
    }

    /// Create separate private requests atomically without importing history.
    /// The original owner and each contact still approve independently.
    ///
    /// # Errors
    /// Reject inconsistent or stale selections, shared chats, duplicate IDs, active
    /// sessions, or a retry outside the original signed approval window.
    pub fn request_private_inbox_batch(
        &self,
        selection: PrivateInboxContacts<'_>,
        pin: [u8; 32],
        duration: InboxDuration,
        reviewed_until: Option<u64>,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<(u64, Vec<Vec<u8>>)> {
        let contacts = match selection {
            PrivateInboxContacts::Saved(ids) | PrivateInboxContacts::Entered(ids) => ids,
            PrivateInboxContacts::Mixed { contacts, saved } => {
                if saved.len() != contacts.len()
                    || !saved.contains(&true)
                    || !saved.contains(&false)
                {
                    return Err(invalid());
                }
                contacts
            }
        };
        if !(2..=super::history::feed::MAX_SHARED_CHATS).contains(&contacts.len()) {
            return Err(invalid());
        }
        let mut conn = self.lock_conn()?;
        expire_sessions(&conn, now)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        setup(&tx)?;
        let link = confirmed(&tx)?;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        let issued = match reviewed_until {
            Some(until) => until.checked_sub(LIFETIME_SECONDS).ok_or_else(invalid)?,
            None => now,
        };
        fresh(issued, now)?;
        let deadline = issued.checked_add(duration.seconds()).ok_or_else(invalid)?;
        i64::try_from(deadline).map_err(|_| invalid())?;
        let has_feed = super::has_table(&tx, "device_feed_local")?;
        let has_chats = super::has_table(&tx, "device_link_conversations")?;
        let mut codes = Vec::with_capacity(contacts.len());
        for (index, &contact) in contacts.iter().enumerate() {
            let id = contact.to_wbg0_string();
            let saved = has_chats
                && tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM device_link_conversations WHERE contact=?1)",
                    [&id],
                    |row| row.get::<_, bool>(0),
                )?;
            let shared = has_feed
                && tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM device_feed_local WHERE contact=?1)",
                    [&id],
                    |row| row.get::<_, bool>(0),
                )?;
            let expect_saved = match selection {
                PrivateInboxContacts::Saved(_) => true,
                PrivateInboxContacts::Entered(_) => false,
                PrivateInboxContacts::Mixed { saved, .. } => saved[index],
            };
            if saved != expect_saved
                || shared
                || contact == link.account
                || contacts[..index].contains(&contact)
            {
                return Err(invalid());
            }
            let action = Action::RequestInbox(pin, duration);
            let context = renewal::Context {
                db: self,
                conn: &tx,
                contact,
                device: link.device,
                now,
                codec,
            };
            let existing = load_session(&tx, &id, &link.device, now)?;
            context.restrict_replies(Endpoint::Linked, action, existing.is_some())?;
            let (window, state) = match (reviewed_until, existing) {
                (None, None) => Session::start(&tx, Endpoint::Linked, contact, action, now, codec)?,
                (Some(until), Some((window, state))) => {
                    if !state.ratchet.is_empty()
                        || window.duration != duration
                        || !matches!(
                            inbox::setup_hint(&tx, &link, &id, window, &state.request, pin)?,
                            inbox::InboxSetup::Requested { approve_by, shared_route: false, .. } if approve_by == until
                        )
                    {
                        return Err(invalid());
                    }
                    (window, state)
                }
                _ => return Err(invalid()),
            };
            action.check_mode(&state)?;
            state.check_request_list(&tx, &link.device)?;
            codes.push(codec.seal(&link.owner_route, &state.request)?);
            if reviewed_until.is_some() {
                context.observe()?;
            } else {
                inbox::begin(&tx, &id)?;
                store_session(&tx, &id, &link.device, window, &state, clock, true)?;
            }
        }
        tx.commit()?;
        Ok((deadline, codes))
    }

    /// Prepare fresh renewals without a shared history route. The old inboxes
    /// remain active until each contact confirms its own replacement.
    ///
    /// # Errors
    /// Refuse the entire selection if any inbox is unestablished, busy,
    /// already renewing, pinned to a different router or cannot be sealed.
    pub fn renew_private_inboxes(
        &self,
        contacts: &[AccountId],
        pin: [u8; 32],
        duration: InboxDuration,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<PrivateInboxRenewals> {
        self.prepare_private_renewals(contacts, pin, duration, None, now, codec)
    }

    /// With a missed deadline, replace only matching, unestablished private
    /// requests. Without one, require established inboxes as usual.
    ///
    /// # Errors
    /// Reject the entire selection if any request changed, is still open,
    /// expired, has a shared history route or already has a renewal pending.
    pub fn prepare_private_renewals(
        &self,
        contacts: &[AccountId],
        pin: [u8; 32],
        duration: InboxDuration,
        missed_until: Option<u64>,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<PrivateInboxRenewals> {
        if !(2..=super::history::feed::MAX_SHARED_CHATS).contains(&contacts.len())
            || missed_until.is_some_and(|until| until > now)
        {
            return Err(invalid());
        }
        let mut conn = self.lock_conn()?;
        expire_sessions(&conn, now)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        setup(&tx)?;
        let link = confirmed(&tx)?;
        let expires_at = now.checked_add(duration.seconds()).ok_or_else(invalid)?;
        let approve_by = now.checked_add(LIFETIME_SECONDS).ok_or_else(invalid)?;
        let setup = inbox::RenewalSetup {
            approve_by: i64::try_from(approve_by).map_err(|_| invalid())?,
            duration,
            needs_reapproval: false,
        };
        let mut missed_duration = None;
        let check_history = missed_until.is_some() && super::has_table(&tx, "device_feed_local")?;
        let mut packets = Vec::with_capacity(contacts.len());
        for (index, &contact) in contacts.iter().enumerate() {
            if contact == link.account || contacts[..index].contains(&contact) {
                return Err(invalid());
            }
            let id = contact.to_wbg0_string();
            let saved = load_session(&tx, &id, &link.device, now)?;
            let renewal = renewal::Context {
                db: self,
                conn: &tx,
                contact,
                device: link.device,
                now,
                codec,
            };
            if renewal.pending()? {
                return Err(invalid());
            }
            let (window, active) = saved.as_ref().ok_or_else(invalid)?;
            let established = active.live.as_ref().and_then(|live| live.remote).is_some();
            if let Some(until) = missed_until {
                // A history route on another pin must not silently turn a
                // shared request into a private one during recovery.
                if established
                    || !active.ratchet.is_empty()
                    || *missed_duration.get_or_insert(window.duration) != window.duration
                    || (check_history
                        && tx.query_row(
                            "SELECT EXISTS(SELECT 1 FROM device_feed_local WHERE contact=?1)",
                            [&id],
                            |row| row.get::<_, bool>(0),
                        )?)
                    || !matches!(inbox::setup_hint(&tx, &link, &id, *window, &active.request, pin)?,
                        inbox::InboxSetup::Requested { approve_by, shared_route: false, .. } if approve_by == until)
                {
                    return Err(invalid());
                }
                active.check_request_list(&tx, &link.device)?;
            } else if !established {
                return Err(invalid());
            }
            let draft = renewal.prepare_request(saved.as_ref(), pin, duration, None)?;
            packets.push(codec.seal(&link.owner_route, &draft.request)?);
            renewal.observe()?;
        }
        Self::remember_renewal_group(&tx, contacts, link.device)?;
        tx.commit()?;
        Ok(PrivateInboxRenewals {
            expires_at,
            setup,
            packets,
        })
    }

    /// Prepare separate first-time inbox requests for selected shared chats.
    /// Commit the full selection before any proposal can leave the device.
    /// Returns their common access deadline. Retry an existing request alone.
    ///
    /// # Errors
    /// Rejects a stale selection, active session, pending renewal, unconfirmed
    /// link, missing sharing permission or different router without partial setup.
    pub fn request_shared_inboxes(
        &self,
        contacts: &[AccountId],
        pin: [u8; 32],
        duration: InboxDuration,
        now: u64,
    ) -> Result<u64> {
        self.prepare_shared_inboxes(contacts, pin, duration, now, SharedInboxRequest::Initial)
    }

    /// Prepare new renewal drafts together. The current grants remain active
    /// until each contact's confirmation is separately verified.
    ///
    /// # Errors
    /// Rejects the whole group if any chat lacks a ready inbox or shared
    /// route, has a pending reply or already has a renewal in progress.
    pub fn renew_shared_inboxes(
        &self,
        contacts: &[AccountId],
        pin: [u8; 32],
        duration: InboxDuration,
        now: u64,
    ) -> Result<u64> {
        self.prepare_shared_inboxes(contacts, pin, duration, now, SharedInboxRequest::Renewal)
    }

    /// Request fresh approvals for a reviewed set of unestablished inboxes.
    /// Each existing window remains unchanged until its confirmation arrives.
    ///
    /// # Errors
    /// Rejects the entire group if any original request is still open, has
    /// changed, expired or established, or no longer shares the approved route.
    pub fn renew_missed_inboxes(
        &self,
        contacts: &[AccountId],
        pin: [u8; 32],
        duration: InboxDuration,
        missed_until: u64,
        now: u64,
    ) -> Result<u64> {
        if missed_until > now {
            return Err(invalid());
        }
        self.prepare_shared_inboxes(
            contacts,
            pin,
            duration,
            now,
            SharedInboxRequest::MissedSetup(missed_until),
        )
    }

    fn prepare_shared_inboxes(
        &self,
        contacts: &[AccountId],
        pin: [u8; 32],
        duration: InboxDuration,
        now: u64,
        kind: SharedInboxRequest,
    ) -> Result<u64> {
        if !(2..=super::history::feed::MAX_SHARED_CHATS).contains(&contacts.len()) {
            return Err(invalid());
        }
        let mut conn = self.lock_conn()?;
        expire_sessions(&conn, now)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        setup(&tx)?;
        let link = confirmed(&tx)?;
        let device = link.device;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        let deadline = clock
            .checked_add(duration.sql_seconds()?)
            .ok_or_else(invalid)?;
        if !super::has_table(&tx, "device_feed_local")? {
            return Err(invalid());
        }
        let mut route_owner = None;
        let mut missed_duration = None;
        for &contact in contacts {
            let id = contact.to_wbg0_string();
            let owner: [u8; 32] = tx
                .query_row(
                    "SELECT owner FROM device_feed_local WHERE contact=?1 AND relay=?2",
                    params![id, pin],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or_else(invalid)?;
            if *route_owner.get_or_insert(owner) != owner {
                return Err(invalid());
            }
            let saved = load_session(&tx, &id, &device, now)?;
            let renewal = renewal::Context {
                db: self,
                conn: &tx,
                contact,
                device,
                now,
                codec: &(),
            };
            // A subsequent entry must never reuse an earlier draft, even
            // if the same contact was selected twice in this transaction.
            if renewal.pending()? {
                return Err(invalid());
            }
            if !matches!(kind, SharedInboxRequest::Initial) {
                let (window, active) = saved.as_ref().ok_or_else(invalid)?;
                let established = active.live.as_ref().and_then(|live| live.remote).is_some();
                if let SharedInboxRequest::MissedSetup(until) = kind {
                    if established
                        || !active.ratchet.is_empty()
                        || *missed_duration.get_or_insert(window.duration) != window.duration
                        || !matches!(inbox::setup_hint(&tx, &link, &id, *window, &active.request, pin)?,
                            inbox::InboxSetup::Requested { approve_by, shared_route: true, .. } if approve_by == until)
                    {
                        return Err(invalid());
                    }
                } else if !established {
                    return Err(invalid());
                }
                renewal.prepare_request(saved.as_ref(), pin, duration, None)?;
                renewal.observe()?;
                continue;
            }
            if saved.is_some() {
                return Err(invalid());
            }
            let state =
                Session::request(&tx, contact, now, Action::RequestInbox(pin, duration), None)?;
            inbox::begin(&tx, &id)?;
            let window = Window {
                issued: now,
                duration,
            };
            store_session(&tx, &id, &device, window, &state, clock, true)?;
        }
        if !matches!(kind, SharedInboxRequest::Initial) {
            Self::remember_renewal_group(&tx, contacts, device)?;
        }
        tx.commit()?;
        u64::try_from(deadline).map_err(|_| invalid())
    }

    fn remember_renewal_group(
        tx: &Connection,
        contacts: &[AccountId],
        device: [u8; 32],
    ) -> Result<()> {
        // Preserve only the selection validated together above. A
        // confirmation can outlive the old inbox or its saved address.
        // Removing a renewal also removes its membership, so a later
        // request for the same contact cannot inherit this shortcut.
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS linked_renewal_groups(
                contact TEXT NOT NULL, device BLOB NOT NULL, batch BLOB NOT NULL,
                PRIMARY KEY(contact,device),
                FOREIGN KEY(contact,device) REFERENCES linked_inbox_renewals(contact,device) ON DELETE CASCADE
            );",
        )?;
        let batch: [u8; 16] = tx.query_row("SELECT randomblob(16)", [], |row| row.get(0))?;
        for contact in contacts {
            tx.execute(
                "INSERT INTO linked_renewal_groups(contact,device,batch) VALUES (?1,?2,?3)",
                params![contact.to_wbg0_string(), device, batch],
            )?;
        }
        Ok(())
    }

    /// Run a consented action under an exclusive transaction. Failure never
    /// consumes a message key, resets another device or changes a normal DM.
    ///
    /// # Errors
    /// Refuses unverified, blocked, expired, revoked, misdirected or replayed
    /// exchanges, invalid credentials and storage failures.
    pub fn device_text(
        &self,
        local: Endpoint<'_>,
        contact: AccountId,
        action: Action<'_>,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Outcome> {
        self.device_text_at(
            local,
            contact,
            action,
            std::time::Duration::from_secs(now),
            codec,
        )
    }

    /// Run a device action at the supplied time since the Unix epoch.
    /// Retain milliseconds for newly sent texts. Grant checks and the
    /// rollback guard use whole seconds from the same clock sample.
    ///
    /// # Errors
    /// Rejects the same invalid exchanges as [`Self::device_text`].
    pub fn device_text_at(
        &self,
        local: Endpoint<'_>,
        contact: AccountId,
        action: Action<'_>,
        time: std::time::Duration,
        codec: &impl Handoff,
    ) -> Result<Outcome> {
        let now = time.as_secs();
        let mut conn = self.lock_conn()?;
        expire_sessions(&conn, now)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        setup(&tx)?;
        let id = contact.to_wbg0_string();
        let device = session_device(self, &tx, local, &id)?;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        let saved = load_session(&tx, &id, &device, now)?;
        // Resolve the pin inside the same transaction as the queue operation.
        // A missing address must never authorize a poll, release or exchange.
        let action = if let Action::LocalQueue(until, op) = action {
            use live::Operation;
            let (window, state) = saved.as_ref().ok_or_else(invalid)?;
            if !matches!(local, Endpoint::Linked)
                || window.issued.checked_add(window.duration.seconds()) != Some(until)
                || !matches!(
                    op,
                    Operation::Stage(_)
                        | Operation::Queue(..)
                        | Operation::ReviewQueue
                        | Operation::EditQueued(..)
                        | Operation::RemoveQueued(..)
                        | Operation::StopSyncedRetry(_)
                )
            {
                return Err(invalid());
            }
            let live = state.live.as_ref().ok_or_else(invalid)?;
            Action::Inbox(live.relay, op)
        } else {
            action
        };
        let renewal = renewal::Context {
            db: self,
            conn: &tx,
            contact,
            device,
            now,
            codec,
        };
        // Resolve a reviewed retry under the same lock as the re-seal. It must
        // never fall through to Session::start if the old request expired.
        let action = if let Action::RetryRequestInbox(pin, duration, until) = action {
            let (window, state) = saved.as_ref().ok_or_else(invalid)?;
            if !matches!(local, Endpoint::Linked) || window.duration != duration {
                return Err(invalid());
            }
            let link = confirmed(&tx)?;
            let setup = inbox::setup_hint(&tx, &link, &id, *window, &state.request, pin)?;
            if !matches!(setup, inbox::InboxSetup::Requested { approve_by, .. } if approve_by == until)
            {
                return Err(invalid());
            }
            Action::RequestInbox(pin, duration)
        } else {
            action
        };
        // Reuse private-code validation inside the same acceptance transaction.
        let staged;
        let action = if let Action::AcceptRequestInbox(pin, duration, reviewed_until) = action {
            if !matches!(local, Endpoint::Peer(..)) || saved.is_some() {
                return Err(invalid());
            }
            staged = renewal.initial_approval(reviewed_until)?;
            Action::AcceptInbox(&staged, pin, duration)
        } else {
            action
        };
        if let Some(result) = renewal.handle(local, action, saved.as_ref())? {
            tx.commit()?;
            return Ok(result);
        }
        let renewing = renewal.restrict_replies(local, action, saved.is_some())?;
        let is_new = saved.is_none();
        let (window, mut state) = if let Some(existing) = saved {
            existing
        } else {
            Session::start(&tx, local, contact, action, now, codec)?
        };
        action.check_mode(&state)?;
        let decrypt = |session: &mut Session, wire: &[u8]| {
            let payload = match local {
                Endpoint::Linked => codec.open(&session.identity()?, wire)?,
                Endpoint::Peer(peer, _) => codec.open(peer, wire)?,
            };
            session.decrypt(&tx, contact, &payload, now)
        };
        let result = match action {
            Action::Request
            | Action::RequestLive(_)
            | Action::RequestSync(_)
            | Action::RequestInbox(..)
                if matches!(local, Endpoint::Linked) && state.ratchet.is_empty() =>
            {
                fresh(window.issued, now)?;
                if window.duration != action.duration() {
                    return Err(invalid());
                }
                if is_new && action.inbox() {
                    inbox::begin(&tx, &id)?;
                }
                let link = confirmed(&tx)?;
                state.check_request_list(&tx, &link.device)?;
                Outcome::Sealed(codec.seal(&link.owner_route, &state.request)?)
            }
            Action::AcceptInbox(..) if matches!(local, Endpoint::Peer(..)) && is_new => {
                inbox::register(&tx, &id, &device, &state, window.issued, now)?;
                renewal.forget_initial()?;
                Outcome::Accepted
            }
            Action::Accept(_) | Action::AcceptLive(..) | Action::AcceptSync(..)
                if matches!(local, Endpoint::Peer(..)) && is_new =>
            {
                Outcome::Accepted
            }
            Action::Inbox(..) if !matches!(local, Endpoint::Linked) => return Err(invalid()),
            Action::Live(_, op) | Action::Sync(_, op) | Action::Inbox(_, op) => {
                let mut live = state.live.take().ok_or_else(invalid)?;
                let context = sync::Exchange {
                    conn: &tx,
                    local,
                    contact,
                    window,
                    time,
                    relay: live.relay,
                };
                let mut update = live.apply(&mut state, op, codec, &context, decrypt)?;
                update.renewing = renewing;
                state.live = Some(live);
                Outcome::Live(Box::new(update))
            }
            Action::Send(body) => state.send(body, codec)?,
            Action::Read(wire) => {
                let bytes = decrypt(&mut state, wire)?;
                state.record(false, std::str::from_utf8(&bytes).map_err(|_| invalid())?)?;
                Outcome::Messages(vec![state.messages.last().ok_or_else(invalid)?.clone()])
            }
            Action::Retry if !state.last_sent.is_empty() => {
                Outcome::Sealed(state.last_sent.clone())
            }
            Action::Show if state.live.as_ref().is_some_and(|s| s.save) => Outcome::SavedHistory,
            Action::Show => Outcome::Messages(state.messages.clone()),
            _ => return Err(invalid()),
        };
        // Idle tunnel polls only advance the clock rollback guard.
        if action.idle_poll() {
            renewal.observe()?;
        } else {
            store_session(&tx, &id, &device, window, &state, clock, is_new)?;
            if is_new && matches!(local, Endpoint::Peer(..)) {
                self.rotate_peer_permission(&tx)?;
            }
        }
        tx.commit()?;
        Ok(result)
    }
}
