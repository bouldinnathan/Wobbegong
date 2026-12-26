//! Veilid-inspired opaque `SealedEnvelope` overlay transport, concentric `SafetyRoute` /
//! `PrivateRoute` onion router, blind relay forwarding, sealed bootstrap key discovery,
//! and `AppMessage` / `AppCall` RPC engine (`WBG0` suite).
//!
//! ## Wire & Security Invariants
//! - Every wire frame on TCP and `quinn` QUIC streams is a bucket-padded `WBG0`
//!   [`SealedEnvelope`] whose byte length is an exact member of [`ENVELOPE_BUCKETS`]
//!   (`[1024, 4096, 16384, 65536, 131072]`).
//! - Socket readers enforce a Hard Ingress Security Gate before dispatching: frames
//!   with non-bucket lengths, wrong magic, or failed outer AEAD authentication are
//!   immediately rejected and disconnected (`dropped_invalid_frames` incremented).
//! - Peer bootstrap discovery (`connect_peer("host:port")`) seals requests under
//!   `BLAKE3::derive_key("wbg.v0.bootstrap-hello", b"WBG0")` and seals replies to a
//!   fresh ephemeral `X25519` key. The reply proves possession of its advertised
//!   hop key. Every framed payload is a valid `WBG0` [`SealedEnvelope`];
//!   the fixed-key hello remains publicly constructible.
//! - Secret keys, route hops, capabilities, identities, and message payloads are
//!   redacted from `Debug` formatting and error displays.

#![forbid(unsafe_code)]

mod byte_serde;
pub mod envelope;
pub mod error;
mod mailbox;
pub use mailbox::{MAX_MAILBOX_COPY_BYTES, MAX_MAILBOX_COPY_FRAMES, mailbox_copy_frames};
pub mod node;
pub mod onion;
pub mod packet;
pub mod quic;

#[cfg(test)]
mod mesh_access_tests;
#[cfg(test)]
mod tests;

pub use envelope::{
    BOOTSTRAP_HELLO_DOMAIN, BootstrapHello, BootstrapReply, ENVELOPE_AEAD_TAG_LEN,
    ENVELOPE_BUCKETS, ENVELOPE_HEADER_LEN, ENVELOPE_LENGTH_PREFIX_LEN, ENVELOPE_OVERHEAD_BYTES,
    HOP_SEAL_KDF_DOMAIN, HopKeyPair, MAX_ENVELOPE_PAYLOAD_LEN, NodePublicDescriptor, SUITE_TAG,
    SealedEnvelope, is_valid_bucket_len, select_bucket,
};
pub use error::{OverlayError, Result};
pub use mailbox::MAX_TUNNEL_MAILBOXES;
#[cfg(target_os = "linux")]
pub use mailbox::{MailboxQueueInspection, inspect_mailbox_queue};
pub use node::{
    CallHandler, DEFAULT_IO_TIMEOUT, DEFAULT_MAX_CONNS_PER_IP, DEFAULT_MAX_FRAMES_PER_SEC_PER_CONN,
    DEFAULT_RPC_TIMEOUT, InboundAppMessage, MAX_TUNNEL_MAILBOX_DISK_BYTES,
    MAX_TUNNEL_MAILBOX_FRAMES, MeshAccess, OverlayConfig, OverlayNode, PeerEntry,
};
pub use onion::{
    MAX_GOSSIPED_RELAYS, MAX_ROUTE_HOPS, PeelOutcome, PrivateRoute, RouteHop, SafetyRoute,
    TUNNEL_ADDR_PREFIX, build_onion_envelope, build_onion_envelope_with_route_id,
    build_private_route_envelope, compose_route_hops, format_tunnel_addr, parse_peer_spec,
    parse_tunnel_addr, peel_onion_layer, seal_relay_directory_query, seal_relay_directory_reply,
    seal_tunnel_bind, seal_tunnel_keepalive,
};
pub use packet::{
    AppCall, AppMessage, AppReply, ForwardingStatus, OverlayPacket, ReplicaAvailability,
    ReplicaStageRefusal, ReplyRoute,
};
pub use quic::{QUIC_CARRIER_SNI, bind_quic_endpoint};
