//! Multi-hop `SafetyRoute` + `PrivateRoute` concentric onion routing over `SealedEnvelope`.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::envelope::{SUITE_TAG, SealedEnvelope, decode_cbor, encode_cbor, fill_random};
use crate::error::{OverlayError, Result};

/// Maximum permitted hops in a composed `SafetyRoute` + `PrivateRoute` path.
pub const MAX_ROUTE_HOPS: usize = 8;

/// Maximum relay connection specs advertised in a single gossip reply.
pub const MAX_GOSSIPED_RELAYS: usize = 16;

/// Prefix used on terminal `RouteHop.addr` entries delivered over a persistent
/// outbound NAT-traversing relay tunnel (`"tunnel://<64-hex-hop-pk>"`).
pub const TUNNEL_ADDR_PREFIX: &str = "tunnel://";

/// Forwarding-only selector. An already bound router stream supplies the
/// endpoint, and the existing next-hop key selects its authenticated identity.
pub(crate) const ROUTER_SESSION_ADDR: &str = "router://bound";

const TUNNEL_KDF_CONTEXT: &str = "wbg.v0.relay-tunnel-bind-v2";
const TUNNEL_MAC_DOMAIN: &[u8] = b"WBG0-TUNNEL-BIND-V2\0";
const RELAY_ANNOUNCE_KDF_CONTEXT: &str = "wbg.v0.relay-directory-announce-v1";
const RELAY_ANNOUNCE_MAC_DOMAIN: &[u8] = b"WBG0-RELAY-ANNOUNCE\0";

/// Single carrier hop along an outbound `SafetyRoute` or inbound `PrivateRoute`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct RouteHop {
    /// Carrier socket endpoint or forwarding selector.
    pub addr: String,
    /// Hop `X25519` public key used to seal this hop's concentric onion layer.
    pub hop_pk: [u8; 32],
}

impl RouteHop {
    /// Creates a `RouteHop` for `addr` and `hop_pk`.
    #[must_use]
    pub fn new(addr: impl Into<String>, hop_pk: [u8; 32]) -> Self {
        Self {
            addr: addr.into(),
            hop_pk,
        }
    }

    /// Select this router's approved, live session at a preceding relay.
    /// Use only on a temporary forwarding route. This cannot be dialed.
    #[must_use]
    pub fn router_session(&self) -> Self {
        Self::new(ROUTER_SESSION_ADDR, self.hop_pk)
    }

    /// Formats this hop as `"host:port#<b64url_hop_pk>"`.
    #[must_use]
    pub fn to_peer_spec(&self) -> String {
        format!("{}#{}", self.addr, URL_SAFE_NO_PAD.encode(self.hop_pk))
    }

    /// Parses `"host:port#<hop_pk_b64>"` into a [`RouteHop`].
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::InvalidPeerAddress`] if no `#<hop_pk>` suffix is present
    /// or key decoding fails.
    pub fn from_peer_spec(spec: &str) -> Result<Self> {
        let (addr, pk_opt) = parse_peer_spec(spec)?;
        let hop_pk = pk_opt.ok_or(OverlayError::InvalidPeerAddress)?;
        Ok(Self { addr, hop_pk })
    }
}

impl fmt::Debug for RouteHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteHop")
            .field("addr", &"[REDACTED]")
            .field("hop_pk", &"[REDACTED]")
            .finish()
    }
}

/// Sender-chosen outbound relay shield prepended before a recipient's `PrivateRoute`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct SafetyRoute {
    /// Ordered outbound relay hops (`Guard -> ... -> LastSafetyRelay`).
    pub hops: Vec<RouteHop>,
}

impl SafetyRoute {
    /// Creates a `SafetyRoute` from ordered outbound relay hops.
    #[must_use]
    pub const fn new(hops: Vec<RouteHop>) -> Self {
        Self { hops }
    }

    /// Creates an empty 0-hop `SafetyRoute`.
    #[must_use]
    pub const fn empty() -> Self {
        Self { hops: Vec::new() }
    }
}

impl fmt::Debug for SafetyRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafetyRoute")
            .field("hop_count", &self.hops.len())
            .field("hops", &"[REDACTED]")
            .finish()
    }
}

/// Recipient-published inbound route ending at `target_pk` with opaque `route_id`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct PrivateRoute {
    /// Ordered inbound hops (`EntryRelay -> ... -> Target`), ending at the target hop.
    pub hops: Vec<RouteHop>,
    /// Terminal recipient `X25519` hop public key.
    pub target_pk: [u8; 32],
    /// Opaque 16-byte route identifier delivered to the recipient on terminal peel.
    pub route_id: [u8; 16],
}

impl PrivateRoute {
    /// Allocates a direct 1-hop `PrivateRoute` terminating at `(addr, target_pk)`.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Csprng`] if random `route_id` generation fails.
    pub fn direct(addr: impl Into<String>, target_pk: [u8; 32]) -> Result<Self> {
        let mut route_id = [0u8; 16];
        fill_random(&mut route_id)?;
        Ok(Self {
            hops: vec![RouteHop::new(addr, target_pk)],
            target_pk,
            route_id,
        })
    }

    /// Allocates a multi-hop `PrivateRoute` traversing `inbound_relays` before `target_hop`.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Csprng`] if random `route_id` generation fails.
    pub fn with_relays(mut inbound_relays: Vec<RouteHop>, target_hop: RouteHop) -> Result<Self> {
        let mut route_id = [0u8; 16];
        fill_random(&mut route_id)?;
        let target_pk = target_hop.hop_pk;
        inbound_relays.push(target_hop);
        Ok(Self {
            hops: inbound_relays,
            target_pk,
            route_id,
        })
    }

    /// Serializes this `PrivateRoute` to canonical `WBG0`-prefixed CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Serialization`] if CBOR encoding fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let cbor = encode_cbor(self)?;
        let mut out = Vec::with_capacity(SUITE_TAG.len() + cbor.len());
        out.extend_from_slice(&SUITE_TAG);
        out.extend_from_slice(&cbor);
        Ok(out)
    }

    /// Deserializes a `PrivateRoute` from `WBG0`-prefixed (or raw) CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Serialization`] if decoding fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let body = if bytes.len() >= 4 && bytes[0..4] == SUITE_TAG {
            &bytes[4..]
        } else {
            bytes
        };
        decode_cbor(body)
    }

    /// Encodes this `PrivateRoute` as `"WBG0:<base64url_no_pad>"`.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Serialization`] if CBOR encoding fails.
    pub fn to_token(&self) -> Result<String> {
        let cbor = encode_cbor(self)?;
        Ok(format!("WBG0:{}", URL_SAFE_NO_PAD.encode(cbor)))
    }

    /// Decodes a `PrivateRoute` from `"WBG0:<base64url_no_pad>"`.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Serialization`] if prefix or CBOR decoding fails.
    pub fn from_token(token: &str) -> Result<Self> {
        let rest = token
            .strip_prefix("WBG0:")
            .ok_or(OverlayError::Serialization("missing WBG0: prefix"))?;
        let raw = URL_SAFE_NO_PAD
            .decode(rest)
            .map_err(|_| OverlayError::Serialization("invalid base64url"))?;
        decode_cbor(&raw)
    }
}

impl fmt::Debug for PrivateRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateRoute")
            .field("hop_count", &self.hops.len())
            .field("target_pk", &"[REDACTED]")
            .field("route_id", &"[REDACTED]")
            .finish()
    }
}

/// A single-attempt request for a mailbox write report. Only the final
/// relay sees the unpredictable value it must return after a durable write.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageRequest {
    pub(crate) ticket: [u8; 16],
    pub(crate) reply_pk: [u8; 32],
    pub(crate) confirmation: Option<[u8; 32]>,
}

/// Result of peeling a single concentric onion layer on a carrier/endpoint node.
#[derive(Clone, PartialEq, Eq)]
pub enum PeelOutcome {
    /// Intermediate blind relay directive: forward the inner `SealedEnvelope` to `next_addr`.
    Forward {
        /// Next carrier socket address (`"host:port"` or `"tunnel://<hex_pk>"`).
        next_addr: String,
        /// Relay link key for a numeric hop or a bound router session.
        /// Older layers omitted this field.
        next_hop_pk: Option<[u8; 32]>,
        /// Optional mailbox response on this same connection.
        storage: Option<StorageRequest>,
        /// Inner `SealedEnvelope` sealed to the next hop's `X25519` public key.
        envelope: SealedEnvelope,
    },
    /// Terminal endpoint delivery: payload reached its final destination.
    DeliverLocal {
        /// Optional `PrivateRoute` identifier bound to the terminal layer.
        route_id: Option<[u8; 16]>,
        /// Decrypted application packet bytes (`OverlayPacket` CBOR or raw test payload).
        payload: Vec<u8>,
    },
    /// Cryptographically authenticated outbound NAT-tunnel registration from a client hop.
    TunnelBind {
        /// Authenticated client `X25519` hop public key (`X25519(client_sk, relay_pk)` verified).
        client_hop_pk: [u8; 32],
        /// Random 16-byte challenge echoed in [`PeelOutcome::TunnelKeepalive`].
        challenge: [u8; 16],
        /// Fresh challenge issued by the relay for this stream.
        relay_challenge: [u8; 16],
        /// Authenticated opt-in to mailbox receipts on this tunnel.
        mailbox_receipts: bool,
    },
    /// Sealed NAT-tunnel liveness / bind-confirmation frame.
    TunnelKeepalive {
        /// Echoed 16-byte challenge or keepalive nonce.
        echo_challenge: [u8; 16],
    },
    /// End-of-batch nonce sent by a relay and echoed by the bound receiver.
    TunnelMailboxReceipt {
        /// One-use nonce identifying this queued batch on its tunnel.
        nonce: [u8; 16],
        /// Confidential client nonce from this tunnel's completed bind.
        bind_nonce: [u8; 16],
    },
    /// A bounded group of opaque mailbox frames follows on this tunnel.
    TunnelMailboxWindow {
        /// Confidential client nonce from this tunnel's completed bind.
        bind_nonce: [u8; 16],
        /// Number of framed ciphertexts in the window.
        frames: u8,
    },
    /// One sealed possession proof. It is never dispatched as a tunnel registration.
    MailboxCheck {
        /// Only a single one-use proof for this connection is accepted.
        proof: SealedEnvelope,
    },
    /// A snapshot of this device's opaque queue, without counts or content.
    MailboxActivity {
        /// Echo of the client's fresh confidential challenge.
        nonce: [u8; 16],
        /// Whether unexpired envelopes may be waiting on this router.
        waiting: bool,
    },
    /// An independently enabled request for a non-consuming sealed copy.
    MailboxCopyRequest {
        /// One-time device possession proof for this connection.
        proof: SealedEnvelope,
    },
    /// A bounded prefix of still-sealed envelopes for the requesting device.
    MailboxCopyReply {
        /// Echo of the confidential request nonce.
        nonce: [u8; 16],
        /// True even when the first frame is too large to copy.
        waiting: bool,
        /// Original opaque frames, without any delivery acknowledgement.
        frames: Vec<u8>,
    },
    /// Sealed transport query requesting up to [`MAX_GOSSIPED_RELAYS`] known `relay_capable` peer specs.
    RelayDirectoryQuery {
        /// Random 16-byte correlation nonce echoed in [`PeelOutcome::RelayDirectoryReply`].
        nonce: [u8; 16],
        /// One-shot ephemeral `X25519` public key for sealing the directory reply.
        reply_pk: [u8; 32],
        /// Optional cryptographically authenticated relay peer spec announced by a peer relay.
        verified_sender_relay_spec: Option<String>,
    },
    /// Sealed transport response carrying advertised `"ip:port#<hop_pk_b64url>"` relay specs.
    RelayDirectoryReply {
        /// Echoed 16-byte correlation nonce from [`PeelOutcome::RelayDirectoryQuery`].
        nonce: [u8; 16],
        /// Advertised relay connection specs (bounded to [`MAX_GOSSIPED_RELAYS`]).
        relay_specs: Vec<String>,
    },
}

impl fmt::Debug for PeelOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forward { envelope, .. } => f
                .debug_struct("PeelOutcome::Forward")
                .field("next_addr", &"[REDACTED]")
                .field("envelope_bucket", &envelope.bucket_size())
                .finish(),
            Self::DeliverLocal { payload, .. } => f
                .debug_struct("PeelOutcome::DeliverLocal")
                .field("route_id", &"[REDACTED]")
                .field("payload_len", &payload.len())
                .finish(),
            Self::TunnelBind { .. } => f
                .debug_struct("PeelOutcome::TunnelBind")
                .field("client_hop_pk", &"[REDACTED]")
                .finish(),
            Self::TunnelKeepalive { .. } => f
                .debug_struct("PeelOutcome::TunnelKeepalive")
                .finish_non_exhaustive(),
            Self::RelayDirectoryQuery { .. } => f
                .debug_struct("PeelOutcome::RelayDirectoryQuery")
                .field("reply_pk", &"[REDACTED]")
                .finish(),
            Self::TunnelMailboxReceipt { .. } => f
                .debug_struct("PeelOutcome::TunnelMailboxReceipt")
                .finish_non_exhaustive(),
            Self::TunnelMailboxWindow { .. } => f
                .debug_struct("PeelOutcome::TunnelMailboxWindow")
                .finish_non_exhaustive(),
            Self::MailboxCheck { .. }
            | Self::MailboxActivity { .. }
            | Self::MailboxCopyRequest { .. }
            | Self::MailboxCopyReply { .. } => f
                .debug_struct("PeelOutcome::MailboxControl")
                .finish_non_exhaustive(),
            Self::RelayDirectoryReply { relay_specs, .. } => f
                .debug_struct("PeelOutcome::RelayDirectoryReply")
                .field("relay_count", &relay_specs.len())
                .finish(),
        }
    }
}

#[derive(Serialize, Deserialize)]
enum OnionLayer {
    Forward {
        next_addr: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_hop_pk: Option<[u8; 32]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        storage: Option<StorageRequest>,
        #[serde(with = "crate::byte_serde")]
        inner_wire_bytes: Vec<u8>,
    },
    Deliver {
        route_id: Option<[u8; 16]>,
        #[serde(with = "crate::byte_serde")]
        payload: Vec<u8>,
    },
    TunnelBind {
        client_hop_pk: [u8; 32],
        challenge: [u8; 16],
        relay_challenge: [u8; 16],
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        mailbox_receipts: bool,
        auth_tag: [u8; 32],
    },
    TunnelKeepalive {
        echo_challenge: [u8; 16],
    },
    TunnelMailboxReceipt {
        nonce: [u8; 16],
        bind_nonce: [u8; 16],
    },
    TunnelMailboxWindow {
        bind_nonce: [u8; 16],
        frames: u8,
    },
    RelayDirectoryQuery {
        nonce: [u8; 16],
        reply_pk: [u8; 32],
        #[serde(default)]
        announce_spec: Option<String>,
        #[serde(default)]
        announce_tag: Option<[u8; 32]>,
    },
    RelayDirectoryReply {
        nonce: [u8; 16],
        relay_specs: Vec<String>,
    },
    MailboxCheck {
        #[serde(with = "crate::byte_serde")]
        proof: Vec<u8>,
    },
    MailboxActivity {
        nonce: [u8; 16],
        waiting: bool,
    },
    MailboxCopyRequest {
        #[serde(with = "crate::byte_serde")]
        proof: Vec<u8>,
    },
    MailboxCopyReply {
        nonce: [u8; 16],
        waiting: bool,
        #[serde(with = "crate::byte_serde")]
        frames: Vec<u8>,
    },
}

/// Formats a NAT-traversing relay tunnel hop address (`"tunnel://<64-hex-hop-pk>"`).
#[must_use]
pub fn format_tunnel_addr(hop_pk: &[u8; 32]) -> String {
    format!("{TUNNEL_ADDR_PREFIX}{}", hex::encode(hop_pk))
}

/// Parses `"tunnel://<64-hex-hop-pk>"` into a 32-byte `X25519` public key if valid.
#[must_use]
pub fn parse_tunnel_addr(addr: &str) -> Option<[u8; 32]> {
    let hex_part = addr.trim().strip_prefix(TUNNEL_ADDR_PREFIX)?;
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let decoded = hex::decode(hex_part).ok()?;
    <[u8; 32]>::try_from(decoded.as_slice()).ok()
}

fn compute_tunnel_bind_tag(
    shared_dh: &[u8; 32],
    client_hop_pk: &[u8; 32],
    relay_hop_pk: &[u8; 32],
    challenge: &[u8; 16],
    relay_challenge: &[u8; 16],
    mailbox_receipts: bool,
) -> [u8; 32] {
    let mac_key = Zeroizing::new(blake3::derive_key(TUNNEL_KDF_CONTEXT, shared_dh));
    let mut hasher = blake3::Hasher::new_keyed(&mac_key);
    hasher.update(TUNNEL_MAC_DOMAIN);
    hasher.update(client_hop_pk);
    hasher.update(relay_hop_pk);
    hasher.update(challenge);
    hasher.update(relay_challenge);
    if mailbox_receipts {
        hasher.update(b"mailbox-receipts-v1");
    }
    *hasher.finalize().as_bytes()
}

/// Seals a `WBG0` `SealedEnvelope` proving ownership of `client_secret` (`client_public`) to `relay_pk`
/// so the relay can bind this outbound TCP stream as `"tunnel://<client_pk_hex>"`.
/// The proof covers the client's acknowledgement nonce and the relay's stream challenge.
///
/// # Errors
///
/// Returns [`OverlayError::AuthenticationFailed`] if `relay_pk` is a low-order point, or
/// [`OverlayError::Serialization`] / [`OverlayError::Csprng`] if sealing fails.
pub fn seal_tunnel_bind(
    client_secret: &[u8; 32],
    client_public: &[u8; 32],
    relay_pk: &[u8; 32],
    challenge: &[u8; 16],
    relay_challenge: &[u8; 16],
    mailbox_receipts: bool,
) -> Result<SealedEnvelope> {
    let sk = StaticSecret::from(*client_secret);
    let shared = sk.diffie_hellman(&PublicKey::from(*relay_pk));
    if bool::from(shared.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(OverlayError::AuthenticationFailed);
    }
    let auth_tag = compute_tunnel_bind_tag(
        shared.as_bytes(),
        client_public,
        relay_pk,
        challenge,
        relay_challenge,
        mailbox_receipts,
    );
    let cbor = encode_cbor(&OnionLayer::TunnelBind {
        client_hop_pk: *client_public,
        challenge: *challenge,
        relay_challenge: *relay_challenge,
        mailbox_receipts,
        auth_tag,
    })?;
    SealedEnvelope::seal_to_x25519(relay_pk, &cbor)
}

/// Seals a `WBG0` `SealedEnvelope` keepalive / tunnel-bind acknowledgement to `target_pk`.
///
/// # Errors
///
/// Returns an error if CBOR serialization or `SealedEnvelope` sealing fails.
pub fn seal_tunnel_keepalive(
    target_pk: &[u8; 32],
    echo_challenge: &[u8; 16],
) -> Result<SealedEnvelope> {
    let cbor = encode_cbor(&OnionLayer::TunnelKeepalive {
        echo_challenge: *echo_challenge,
    })?;
    SealedEnvelope::seal_to_x25519(target_pk, &cbor)
}

pub(crate) fn seal_tunnel_mailbox_receipt(
    target_pk: &[u8; 32],
    nonce: [u8; 16],
    bind_nonce: [u8; 16],
) -> Result<SealedEnvelope> {
    let cbor = encode_cbor(&OnionLayer::TunnelMailboxReceipt { nonce, bind_nonce })?;
    SealedEnvelope::seal_to_x25519(target_pk, &cbor)
}

pub(crate) fn seal_tunnel_mailbox_window(
    target_pk: &[u8; 32],
    bind_nonce: [u8; 16],
    frames: u8,
) -> Result<SealedEnvelope> {
    let cbor = encode_cbor(&OnionLayer::TunnelMailboxWindow { bind_nonce, frames })?;
    SealedEnvelope::seal_to_x25519(target_pk, &cbor)
}

// Wrap the existing proof in a distinct sealed request. Older routers
// reject the outer variant and never see a top-level bind.
pub(crate) fn seal_mailbox_check(
    relay_pk: &[u8; 32],
    proof: SealedEnvelope,
) -> Result<SealedEnvelope> {
    let cbor = encode_cbor(&OnionLayer::MailboxCheck {
        proof: proof.into_wire_bytes(),
    })?;
    SealedEnvelope::seal_to_x25519(relay_pk, &cbor)
}

pub(crate) fn seal_mailbox_activity(
    client_pk: &[u8; 32],
    nonce: [u8; 16],
    waiting: bool,
) -> Result<SealedEnvelope> {
    let cbor = encode_cbor(&OnionLayer::MailboxActivity { nonce, waiting })?;
    SealedEnvelope::seal_to_x25519(client_pk, &cbor)
}

pub(crate) fn seal_mailbox_copy_request(
    relay_pk: &[u8; 32],
    proof: SealedEnvelope,
) -> Result<SealedEnvelope> {
    let cbor = encode_cbor(&OnionLayer::MailboxCopyRequest {
        proof: proof.into_wire_bytes(),
    })?;
    SealedEnvelope::seal_to_x25519(relay_pk, &cbor)
}

pub(crate) fn seal_mailbox_copy_reply(
    client_pk: &[u8; 32],
    nonce: [u8; 16],
    waiting: bool,
    frames: Vec<u8>,
) -> Result<SealedEnvelope> {
    let cbor = encode_cbor(&OnionLayer::MailboxCopyReply {
        nonce,
        waiting,
        frames,
    })?;
    SealedEnvelope::seal_to_x25519(client_pk, &cbor)
}

fn compute_relay_announce_tag(
    shared_dh: &[u8; 32],
    sender_hop_pk: &[u8; 32],
    relay_hop_pk: &[u8; 32],
    nonce: &[u8; 16],
    spec: &str,
) -> [u8; 32] {
    let mac_key = Zeroizing::new(blake3::derive_key(RELAY_ANNOUNCE_KDF_CONTEXT, shared_dh));
    let mut hasher = blake3::Hasher::new_keyed(&mac_key);
    hasher.update(RELAY_ANNOUNCE_MAC_DOMAIN);
    hasher.update(sender_hop_pk);
    hasher.update(relay_hop_pk);
    hasher.update(nonce);
    hasher.update(spec.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Seals a `WBG0` `SealedEnvelope` querying `relay_pk` for its known `relay_capable` peer specs.
///
/// # Errors
///
/// Returns an error if CBOR serialization or `SealedEnvelope` sealing fails.
pub fn seal_relay_directory_query(
    relay_pk: &[u8; 32],
    nonce: &[u8; 16],
    reply_pk: &[u8; 32],
) -> Result<SealedEnvelope> {
    let cbor = encode_cbor(&OnionLayer::RelayDirectoryQuery {
        nonce: *nonce,
        reply_pk: *reply_pk,
        announce_spec: None,
        announce_tag: None,
    })?;
    SealedEnvelope::seal_to_x25519(relay_pk, &cbor)
}

/// Seals a `RelayDirectoryQuery` that also authenticates `sender_spec` (`"host:port#<sender_pk>"`)
/// to `relay_pk` so two connected relays mutually learn each other's relay spec.
pub(crate) fn seal_relay_directory_query_with_announce(
    sender_secret: &[u8; 32],
    sender_public: &[u8; 32],
    sender_spec: &str,
    relay_pk: &[u8; 32],
    nonce: &[u8; 16],
    reply_pk: &[u8; 32],
) -> Result<SealedEnvelope> {
    let sk = StaticSecret::from(*sender_secret);
    let shared = sk.diffie_hellman(&PublicKey::from(*relay_pk));
    if bool::from(shared.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(OverlayError::AuthenticationFailed);
    }
    let tag = compute_relay_announce_tag(
        shared.as_bytes(),
        sender_public,
        relay_pk,
        nonce,
        sender_spec,
    );
    let cbor = encode_cbor(&OnionLayer::RelayDirectoryQuery {
        nonce: *nonce,
        reply_pk: *reply_pk,
        announce_spec: Some(sender_spec.to_string()),
        announce_tag: Some(tag),
    })?;
    SealedEnvelope::seal_to_x25519(relay_pk, &cbor)
}

/// Seals a `WBG0` `SealedEnvelope` carrying up to [`MAX_GOSSIPED_RELAYS`] relay specs to `reply_pk`.
///
/// # Errors
///
/// Returns an error if CBOR serialization or `SealedEnvelope` sealing fails.
pub fn seal_relay_directory_reply(
    reply_pk: &[u8; 32],
    nonce: &[u8; 16],
    mut relay_specs: Vec<String>,
) -> Result<SealedEnvelope> {
    relay_specs.truncate(MAX_GOSSIPED_RELAYS);
    let cbor = encode_cbor(&OnionLayer::RelayDirectoryReply {
        nonce: *nonce,
        relay_specs,
    })?;
    SealedEnvelope::seal_to_x25519(reply_pk, &cbor)
}

/// Composes an optional sender `SafetyRoute` with a recipient `PrivateRoute`,
/// collapsing an adjacent duplicate relay hop at the join boundary if both share
/// the same `(addr, hop_pk)`.
///
/// # Errors
///
/// Returns [`OverlayError::InvalidRouteLength`] if the combined route is empty
/// or exceeds [`MAX_ROUTE_HOPS`], or [`OverlayError::InvalidPeerAddress`] if
/// a hop key repeats after joining the routes.
pub fn compose_route_hops(
    safety: Option<&SafetyRoute>,
    private_route: &PrivateRoute,
) -> Result<Vec<RouteHop>> {
    if private_route.hops.is_empty() {
        return Err(OverlayError::InvalidRouteLength(0));
    }

    let outbound = safety.map_or(&[][..], |route| route.hops.as_slice());
    let overlap = usize::from(outbound.last() == private_route.hops.first());
    let inbound = &private_route.hops[overlap..];
    let count = outbound.len() + inbound.len();
    if count > MAX_ROUTE_HOPS {
        return Err(OverlayError::InvalidRouteLength(count));
    }

    let combined = [outbound, inbound].concat();
    reject_repeated_hops(&combined)?;
    Ok(combined)
}

fn reject_repeated_hops(hops: &[RouteHop]) -> Result<()> {
    // The same router can appear under several addresses or a session selector.
    for (index, hop) in hops.iter().enumerate() {
        if hops[..index].iter().any(|prev| prev.hop_pk == hop.hop_pk) {
            return Err(OverlayError::InvalidPeerAddress);
        }
    }
    Ok(())
}

/// Wraps `terminal_payload` in concentric `X25519` + `BLAKE3` + `XChaCha20-Poly1305`
/// `SealedEnvelope` layers from `hops.last()` (destination) outward to `hops[0]` (entry).
///
/// # Errors
///
/// Returns [`OverlayError::InvalidRouteLength`], [`OverlayError::InvalidPeerAddress`],
/// or [`OverlayError::PayloadTooLarge`] if route bounds or bucket limits fail.
pub fn build_onion_envelope(hops: &[RouteHop], terminal_payload: &[u8]) -> Result<SealedEnvelope> {
    build_onion_envelope_with_route_id(hops, None, terminal_payload)
}

/// Wraps `terminal_payload` and optional `route_id` in concentric `SealedEnvelope` layers.
///
/// # Errors
///
/// Returns an error if `hops` is empty, exceeds [`MAX_ROUTE_HOPS`], repeats a key, contains an empty
/// address on a forwarding target, or exceeds [`crate::ENVELOPE_BUCKETS`].
pub fn build_onion_envelope_with_route_id(
    hops: &[RouteHop],
    route_id: Option<[u8; 16]>,
    terminal_payload: &[u8],
) -> Result<SealedEnvelope> {
    build_with_storage(hops, route_id, terminal_payload, None)
}

pub(crate) fn build_with_storage(
    hops: &[RouteHop],
    route_id: Option<[u8; 16]>,
    terminal_payload: &[u8],
    request: Option<StorageRequest>,
) -> Result<SealedEnvelope> {
    if hops.is_empty() || hops.len() > MAX_ROUTE_HOPS {
        return Err(OverlayError::InvalidRouteLength(hops.len()));
    }
    reject_repeated_hops(hops)?;
    for hop in hops {
        if hop.addr.trim().is_empty() {
            return Err(OverlayError::InvalidPeerAddress);
        }
    }

    let dest = &hops[hops.len() - 1];
    let deliver_cbor = encode_cbor(&OnionLayer::Deliver {
        route_id,
        payload: terminal_payload.to_vec(),
    })?;
    let mut current_envelope = SealedEnvelope::seal_to_x25519(&dest.hop_pk, &deliver_cbor)?;

    for idx in (0..hops.len() - 1).rev() {
        let relay_hop = &hops[idx];
        let next_hop = &hops[idx + 1];
        let storage = request.map(|mut report| {
            if idx + 2 != hops.len() {
                report.confirmation = None;
            }
            if idx > 0 {
                report.reply_pk = hops[idx - 1].hop_pk;
            }
            report
        });
        let forward_cbor = encode_cbor(&OnionLayer::Forward {
            storage,
            next_addr: next_hop.addr.clone(),
            next_hop_pk: (!next_hop.addr.starts_with(TUNNEL_ADDR_PREFIX))
                .then_some(next_hop.hop_pk),
            inner_wire_bytes: current_envelope.into_wire_bytes(),
        })?;
        current_envelope = SealedEnvelope::seal_to_x25519(&relay_hop.hop_pk, &forward_cbor)?;
    }

    Ok(current_envelope)
}

/// Builds a split-route concentric onion envelope across `safety` + `private_route`,
/// returning `(entry_hop_addr, outer_envelope)`.
///
/// # Errors
///
/// Returns an error if route composition or envelope sealing fails.
pub fn build_private_route_envelope(
    safety: Option<&SafetyRoute>,
    private_route: &PrivateRoute,
    terminal_payload: &[u8],
) -> Result<(String, SealedEnvelope)> {
    let hops = compose_route_hops(safety, private_route)?;
    let entry_addr = hops[0].addr.clone();
    let env =
        build_onion_envelope_with_route_id(&hops, Some(private_route.route_id), terminal_payload)?;
    Ok((entry_addr, env))
}

/// Peels one concentric onion layer from `envelope` using `node_hop_sk`.
///
/// Blind relays learn ONLY `(prev_socket, next_addr, inner_sealed_envelope)` and
/// zero information about sender/recipient identities, `route_id`, or `payload`.
///
/// # Errors
///
/// Returns [`OverlayError::AuthenticationFailed`] or validation errors if the outer
/// AEAD layer or inner `SealedEnvelope` wire invariants fail.
pub fn peel_onion_layer(node_hop_sk: &[u8; 32], envelope: &SealedEnvelope) -> Result<PeelOutcome> {
    let decrypted_cbor = envelope.open_with_x25519(node_hop_sk)?;
    let layer: OnionLayer =
        decode_cbor(&decrypted_cbor).map_err(|_| OverlayError::MalformedInnerFraming)?;

    match layer {
        OnionLayer::Forward {
            next_addr,
            next_hop_pk,
            storage,
            inner_wire_bytes,
        } => {
            if next_addr.trim().is_empty() {
                return Err(OverlayError::InvalidPeerAddress);
            }
            // Each peel consumes at least one wire bucket, bounding transit
            // depth even for a route constructed outside this implementation.
            if inner_wire_bytes.len() >= envelope.bucket_size() {
                return Err(OverlayError::MalformedInnerFraming);
            }
            let inner_env = SealedEnvelope::from_wire_bytes(inner_wire_bytes)?;
            Ok(PeelOutcome::Forward {
                next_addr,
                next_hop_pk,
                storage,
                envelope: inner_env,
            })
        }
        OnionLayer::Deliver { route_id, payload } => {
            Ok(PeelOutcome::DeliverLocal { route_id, payload })
        }
        OnionLayer::TunnelBind {
            client_hop_pk,
            challenge,
            relay_challenge,
            mailbox_receipts,
            auth_tag,
        } => {
            let local_secret = StaticSecret::from(*node_hop_sk);
            let local_public = PublicKey::from(&local_secret).to_bytes();
            let shared = local_secret.diffie_hellman(&PublicKey::from(client_hop_pk));
            if bool::from(shared.as_bytes().ct_eq(&[0u8; 32])) {
                return Err(OverlayError::AuthenticationFailed);
            }
            let expected = compute_tunnel_bind_tag(
                shared.as_bytes(),
                &client_hop_pk,
                &local_public,
                &challenge,
                &relay_challenge,
                mailbox_receipts,
            );
            if !bool::from(expected.ct_eq(&auth_tag)) {
                return Err(OverlayError::AuthenticationFailed);
            }
            Ok(PeelOutcome::TunnelBind {
                client_hop_pk,
                challenge,
                relay_challenge,
                mailbox_receipts,
            })
        }
        OnionLayer::TunnelKeepalive { echo_challenge } => {
            Ok(PeelOutcome::TunnelKeepalive { echo_challenge })
        }
        OnionLayer::TunnelMailboxReceipt { nonce, bind_nonce } => {
            Ok(PeelOutcome::TunnelMailboxReceipt { nonce, bind_nonce })
        }
        OnionLayer::TunnelMailboxWindow { bind_nonce, frames } => {
            Ok(PeelOutcome::TunnelMailboxWindow { bind_nonce, frames })
        }
        OnionLayer::MailboxCheck { proof } => {
            let proof = SealedEnvelope::from_wire_bytes(proof)?;
            if proof.bucket_code() != 0 {
                return Err(OverlayError::AuthenticationFailed);
            }
            Ok(PeelOutcome::MailboxCheck { proof })
        }
        OnionLayer::MailboxActivity { nonce, waiting } => {
            Ok(PeelOutcome::MailboxActivity { nonce, waiting })
        }
        OnionLayer::MailboxCopyRequest { proof } => {
            let proof = SealedEnvelope::from_wire_bytes(proof)?;
            if proof.bucket_code() != 0 {
                return Err(OverlayError::AuthenticationFailed);
            }
            Ok(PeelOutcome::MailboxCopyRequest { proof })
        }
        OnionLayer::MailboxCopyReply {
            nonce,
            waiting,
            frames,
        } => {
            if !waiting && !frames.is_empty() || frames.len() > crate::MAX_MAILBOX_COPY_BYTES {
                return Err(OverlayError::AuthenticationFailed);
            }
            Ok(PeelOutcome::MailboxCopyReply {
                nonce,
                waiting,
                frames,
            })
        }
        OnionLayer::RelayDirectoryQuery {
            nonce,
            reply_pk,
            announce_spec,
            announce_tag,
        } => {
            let verified_sender_relay_spec = match (announce_spec, announce_tag) {
                (Some(spec), Some(tag)) => verify_relay_announce(node_hop_sk, &nonce, &spec, &tag)?,
                (None, None) => None,
                _ => return Err(OverlayError::AuthenticationFailed),
            };
            Ok(PeelOutcome::RelayDirectoryQuery {
                nonce,
                reply_pk,
                verified_sender_relay_spec,
            })
        }
        OnionLayer::RelayDirectoryReply {
            nonce,
            mut relay_specs,
        } => {
            relay_specs.truncate(MAX_GOSSIPED_RELAYS);
            Ok(PeelOutcome::RelayDirectoryReply { nonce, relay_specs })
        }
    }
}

fn verify_relay_announce(
    node_hop_sk: &[u8; 32],
    nonce: &[u8; 16],
    spec: &str,
    tag: &[u8; 32],
) -> Result<Option<String>> {
    let hop = RouteHop::from_peer_spec(spec)?;
    let local_secret = StaticSecret::from(*node_hop_sk);
    let local_public = PublicKey::from(&local_secret).to_bytes();
    let shared = local_secret.diffie_hellman(&PublicKey::from(hop.hop_pk));
    if bool::from(shared.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(OverlayError::AuthenticationFailed);
    }
    let expected =
        compute_relay_announce_tag(shared.as_bytes(), &hop.hop_pk, &local_public, nonce, spec);
    if !bool::from(expected.ct_eq(tag)) {
        return Err(OverlayError::AuthenticationFailed);
    }
    Ok(Some(hop.to_peer_spec()))
}

/// Parses `"host:port"` or `"host:port#<hop_pk_b64_or_hex>"` into `(host_port, Option<[u8; 32]>)`.
///
/// # Errors
///
/// Returns [`OverlayError::InvalidPeerAddress`] if the address is empty or `#<pk>` is malformed.
pub fn parse_peer_spec(spec: &str) -> Result<(String, Option<[u8; 32]>)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.contains('?') || trimmed.starts_with("router://") {
        return Err(OverlayError::InvalidPeerAddress);
    }

    if let Some((addr_part, key_part)) = trimmed.split_once('#') {
        let addr = addr_part.trim();
        let key_str = key_part.trim();
        if addr.is_empty() || key_str.is_empty() {
            return Err(OverlayError::InvalidPeerAddress);
        }
        let pk = decode_hop_pk_str(key_str)?;
        Ok((addr.to_string(), Some(pk)))
    } else {
        Ok((trimmed.to_string(), None))
    }
}

fn decode_hop_pk_str(s: &str) -> Result<[u8; 32]> {
    let raw_str = s.strip_prefix("WBG0:").unwrap_or(s);

    let decoded = if raw_str.len() == 64 && raw_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(raw_str).map_err(|_| OverlayError::InvalidPeerAddress)?
    } else {
        URL_SAFE_NO_PAD
            .decode(raw_str)
            .or_else(|_| URL_SAFE.decode(raw_str))
            .or_else(|_| STANDARD_NO_PAD.decode(raw_str))
            .or_else(|_| STANDARD.decode(raw_str))
            .map_err(|_| OverlayError::InvalidPeerAddress)?
    };

    if decoded.len() != 32 {
        return Err(OverlayError::InvalidPeerAddress);
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&decoded);
    Ok(pk)
}
