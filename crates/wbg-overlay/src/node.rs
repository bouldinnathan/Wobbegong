//! Live async `OverlayNode` transport: framed TCP + optional `quinn` QUIC,
//! Hard Ingress Security Gate, sealed bootstrap discovery, blind relay forwarding,
//! and `AppMessage` / `AppCall` RPC engine.

use core::fmt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use quinn::Endpoint;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{
    Mutex, Notify, OwnedSemaphorePermit, RwLock, Semaphore, broadcast, mpsc, oneshot, watch,
};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::envelope::{
    BootstrapHello, BootstrapReply, ENVELOPE_BUCKETS, HopKeyPair, NodePublicDescriptor, SUITE_TAG,
    SealedEnvelope, fill_random,
};
use crate::error::{OverlayError, Result};
use crate::mailbox::TunnelMailboxStore;
pub use crate::mailbox::{MAX_TUNNEL_MAILBOX_DISK_BYTES, MAX_TUNNEL_MAILBOX_FRAMES};
use crate::onion::{
    MAX_GOSSIPED_RELAYS, PeelOutcome, PrivateRoute, ROUTER_SESSION_ADDR, RouteHop, SafetyRoute,
    TUNNEL_ADDR_PREFIX, build_onion_envelope_with_route_id, compose_route_hops, format_tunnel_addr,
    parse_peer_spec, parse_tunnel_addr, peel_onion_layer, seal_relay_directory_query,
    seal_relay_directory_query_with_announce, seal_relay_directory_reply, seal_tunnel_bind,
    seal_tunnel_keepalive, seal_tunnel_mailbox_receipt, seal_tunnel_mailbox_window,
};
use crate::packet::{AppCall, AppMessage, AppReply, ForwardingStatus, OverlayPacket, ReplyRoute};
use crate::quic::{QUIC_CARRIER_SNI, bind_quic_endpoint};

#[path = "mesh_access.rs"]
mod mesh_access;
#[path = "storage_report.rs"]
mod storage_report;
pub use mesh_access::MeshAccess;

/// Default socket frame read/write timeout.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(8);

/// Default correlated `AppCall` RPC timeout.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(15);

/// Retryable reply for a router whose stored-data read allowance is busy.
pub const RELAY_READ_BUSY: &str = "relay_read_busy";

/// Default maximum concurrent inbound connections per non-loopback `IpAddr`.
pub const DEFAULT_MAX_CONNS_PER_IP: usize = 64;

const DEFAULT_MAX_INBOUND_CONNECTIONS: usize = 256;

/// Default maximum frames per second accepted on a single untrusted inbound stream.
pub const DEFAULT_MAX_FRAMES_PER_SEC_PER_CONN: u32 = 500;

/// Bound opaque envelopes waiting for a relay write or mailbox operation.
const MAX_RELAY_FORWARD_JOBS: usize = 64;
const MAILBOX_WINDOW_FRAMES: u8 = 8;

/// Time available to check a configured safety relay for a downstream link.
const RELAY_FORWARD_CHECK_TIMEOUT: Duration = Duration::from_millis(500);
const RELAY_FORWARD_WAIT: Duration = Duration::from_secs(4);

/// Time allowed to complete tunnel registration after a bootstrap reply.
const RELAY_BIND_CHALLENGE_TTL: Duration = Duration::from_secs(30);

/// Bounded live push channel capacity per bound NAT-traversing relay tunnel.
const TUNNEL_CHANNEL_CAPACITY: usize = 1024;

/// Sealed NAT-state keepalive cadence on persistent outbound relay tunnels.
const TUNNEL_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// Allow missed keepalives before releasing a bound inbound tunnel.
const INBOUND_TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

// Binding, keepalives and status probes do not count as forwarding traffic.
const ACTIVE_PEER_SECONDS: u64 = 60;

/// Initial exponential reconnect backoff for persistent outbound relay tunnels.
const INITIAL_TUNNEL_RECONNECT_BACKOFF: Duration = Duration::from_millis(150);
const DISCOVERED_TUNNEL_RECONNECT_ATTEMPTS: u8 = 3;

/// Maximum gossiped mesh relay descriptors retained in local discovery cache.
const MAX_KNOWN_MESH_RELAYS: usize = 128;
pub(crate) const MAX_OUTBOUND_RELAY_TUNNELS: usize = 32;
pub(crate) const MAX_DISCOVERED_RELAY_TUNNELS: usize = 16;

/// Total negotiation time for each automatic discovery probe.
const RELAY_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum buffered inbound `AppMessage`s retained in the node queue.
const MAX_INBOUND_MESSAGE_QUEUE: usize = 4096;

/// Maximum concurrent multi-hop packet fragment reassembly entries.
const MAX_INFLIGHT_FRAGMENT_SETS: usize = 64;

/// Maximum fragments permitted in a multi-hop oversized packet split.
const MAX_PACKET_FRAGMENTS: u16 = 8;

/// Maximum total reassembled packet size in bytes.
const MAX_REASSEMBLED_PACKET_BYTES: usize = 262_144;

/// Fragment reassembly expiration window.
const FRAGMENT_REASSEMBLY_TTL: Duration = Duration::from_secs(15);

/// Chunk size used when splitting an oversized multi-hop packet so each fragment
/// fits comfortably in a `65_536` inner bucket and `131_072` across multi-hop relays.
const MULTIHOP_FRAGMENT_CHUNK_BYTES: usize = 49_152;

/// Async RPC handler signature installed on an [`OverlayNode`].
pub type CallHandler =
    Arc<dyn Fn(AppCall) -> Pin<Box<dyn Future<Output = AppReply> + Send>> + Send + Sync>;

/// Configuration for binding an [`OverlayNode`].
#[derive(Clone)]
pub struct OverlayConfig {
    /// Framed TCP bind address (e.g. `127.0.0.1:0`).
    pub listen_addr: SocketAddr,
    /// Optional Linux interface for inbound and outbound TCP, with numeric peer addresses.
    pub tcp_interface: Option<String>,
    /// Reachable relay TCP endpoint when a forwarder exposes a different address or port.
    pub relay_advertise_addr: Option<SocketAddr>,
    /// Suppress relay gossip in both directions. A pinned tunnel can still
    /// prove this router's own endpoint to its upstream for return forwarding.
    pub private_router_directory: bool,
    /// Optional per-profile admission policy for verified hop identities.
    pub mesh_access: MeshAccess,
    /// Whether to also bind a `quinn` QUIC UDP endpoint enforcing the same ingress gate.
    pub enable_quic: bool,
    /// Optional explicit UDP bind address for QUIC (defaults to `127.0.0.1:0` when `enable_quic` is true).
    pub quic_listen_addr: Option<SocketAddr>,
    /// Whether this node forwards intermediate `PeelOutcome::Forward` onion envelopes blindly.
    pub relay_enabled: bool,
    /// Answer one authenticated, non-consuming mailbox check on a fresh TCP stream.
    pub allow_mailbox_checks: bool,
    /// Also allow a bounded sealed prefix for offline unlock on the owning device.
    pub allow_mailbox_copies: bool,
    /// Start a relay with new forwarding paused. Existing mail remains readable.
    pub router_draining: bool,
    /// Allow RPC callers to direct replies onto a different socket or private route.
    pub allow_routed_rpc_replies: bool,
    /// Restrict outbound connections to numeric IPv4 127.0.0.1.
    pub loopback_only: bool,
    /// Optional persisted `X25519` hop keypair (generates a fresh keypair if `None`).
    pub hop_keypair: Option<HopKeyPair>,
    /// Optional directory for persisting queued `SealedEnvelope` tunnel mailboxes on a blind relay.
    pub mailbox_dir: Option<PathBuf>,
    /// Maximum concurrent inbound TCP and QUIC connections combined, including loopback.
    pub max_inbound_connections: usize,
    /// Additional concurrent inbound connection limit for each non-loopback `IpAddr`.
    pub max_conns_per_ip: usize,
    /// Maximum inbound frames permitted per second on an untrusted inbound connection.
    pub max_frames_per_sec_per_conn: u32,
    /// Optional relay-wide byte allowance for accepting forwarded envelopes per second.
    pub relay_forward_bytes_per_sec: Option<usize>,
    /// Aggregate allowance for replayed mail and stored data sent in stream replies.
    pub relay_serve_bytes_per_sec: Option<usize>,
    /// Per-frame socket I/O timeout.
    pub io_timeout: Duration,
    /// Correlated `AppCall` response timeout.
    pub rpc_timeout: Duration,
}

impl Default for OverlayConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            tcp_interface: None,
            relay_advertise_addr: None,
            private_router_directory: false,
            mesh_access: MeshAccess::default(),
            enable_quic: false,
            quic_listen_addr: None,
            relay_enabled: false,
            allow_mailbox_checks: false,
            allow_mailbox_copies: false,
            router_draining: false,
            allow_routed_rpc_replies: false,
            loopback_only: false,
            hop_keypair: None,
            mailbox_dir: None,
            max_inbound_connections: DEFAULT_MAX_INBOUND_CONNECTIONS,
            max_conns_per_ip: DEFAULT_MAX_CONNS_PER_IP,
            max_frames_per_sec_per_conn: DEFAULT_MAX_FRAMES_PER_SEC_PER_CONN,
            relay_forward_bytes_per_sec: None,
            relay_serve_bytes_per_sec: None,
            io_timeout: DEFAULT_IO_TIMEOUT,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
        }
    }
}

/// The mailbox trial is limited to loopback, private IPv4 and IPv6 ULA.
#[must_use]
pub fn mailbox_check_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
    }
}

/// Returns whether a numeric socket address can be shared as a relay endpoint.
#[must_use]
pub fn is_relay_advertise_addr(addr: SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
        && !matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
        && !matches!(addr, SocketAddr::V6(addr) if addr.scope_id() != 0)
}

impl fmt::Debug for OverlayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlayConfig")
            .field("enable_quic", &self.enable_quic)
            .field("relay_enabled", &self.relay_enabled)
            .field("private_router_directory", &self.private_router_directory)
            .field("allow_routed_rpc_replies", &self.allow_routed_rpc_replies)
            .field("has_mailbox_dir", &self.mailbox_dir.is_some())
            .field("max_inbound_connections", &self.max_inbound_connections)
            .field("max_conns_per_ip", &self.max_conns_per_ip)
            .field(
                "max_frames_per_sec_per_conn",
                &self.max_frames_per_sec_per_conn,
            )
            .field("hop_keypair", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Known peer metadata discovered via sealed `"wbg.v0.bootstrap-hello"` key exchange.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerEntry {
    /// Peer socket endpoint (`"host:port"`).
    pub addr: String,
    /// Peer `X25519` onion hop public key.
    pub hop_x25519_pk: [u8; 32],
    /// Whether the peer advertises blind onion relay capability.
    pub relay_capable: bool,
}

impl PeerEntry {
    /// Converts this peer entry into a [`RouteHop`].
    #[must_use]
    pub fn to_route_hop(&self) -> RouteHop {
        RouteHop::new(self.addr.clone(), self.hop_x25519_pk)
    }
}

impl fmt::Debug for PeerEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerEntry")
            .field("addr", &"[REDACTED]")
            .field("hop_x25519_pk", &"[REDACTED]")
            .field("relay_capable", &self.relay_capable)
            .finish()
    }
}

/// Delivered inbound `AppMessage` with optional `PrivateRoute` handle and return route.
#[derive(Clone, PartialEq, Eq)]
pub struct InboundAppMessage {
    /// Terminal `PrivateRoute` identifier if delivered via a `PrivateRoute`.
    pub route_id: Option<[u8; 16]>,
    /// Optional sealed return route supplied by the sender.
    pub return_route: Option<ReplyRoute>,
    /// Application message payload.
    pub message: AppMessage,
}

impl fmt::Debug for InboundAppMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundAppMessage")
            .field("route_id", &"[REDACTED]")
            .field("return_route", &"[REDACTED]")
            .field("message", &self.message)
            .finish()
    }
}

struct FragmentAssembly {
    created_at: Instant,
    total_fragments: u16,
    parts: HashMap<u16, Vec<u8>>,
    accumulated_bytes: usize,
}

struct ActiveTunnelWriter {
    id: u64,
    activity: Arc<AtomicU64>,
    sender: mpsc::Sender<LiveDelivery>,
    router: Option<(SocketAddr, mpsc::Sender<PendingRelayForward>)>,
    legacy_router: Option<SocketAddr>,
    abort: tokio::task::AbortHandle,
}

type TunnelSenderMap = HashMap<[u8; 32], ActiveTunnelWriter>;

#[derive(Default)]
struct ActiveConnections {
    total: usize,
    by_ip: HashMap<IpAddr, usize>,
}

/// Shared inbound connection budget with an additional per-address limit off loopback.
/// Addresses are never logged or included in `Debug` output.
pub(crate) struct IpConnLimiter {
    max_total: usize,
    max_conns_per_ip: usize,
    active: StdMutex<ActiveConnections>,
}

impl IpConnLimiter {
    pub(crate) fn new(max_total: usize, max_conns_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_conns_per_ip,
            active: StdMutex::new(ActiveConnections::default()),
        })
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, raw_ip: IpAddr) -> Option<IpConnGuard> {
        let ip = raw_ip.to_canonical();
        let tracked_ip = (!ip.is_loopback()).then_some(ip);
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if active.total >= self.max_total {
            return None;
        }
        if let Some(ip) = tracked_ip {
            let count = active.by_ip.get(&ip).copied().unwrap_or(0);
            if count >= self.max_conns_per_ip {
                return None;
            }
            active.by_ip.insert(ip, count + 1);
        }
        active.total += 1;
        Some(IpConnGuard {
            limiter: Arc::clone(self),
            tracked_ip,
        })
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn active_for_ip(&self, raw_ip: IpAddr) -> usize {
        let ip = raw_ip.to_canonical();
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_ip
            .get(&ip)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn tracked_ip_entries(&self) -> usize {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_ip
            .len()
    }
}

impl fmt::Debug for IpConnLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpConnLimiter")
            .field("max_total", &self.max_total)
            .field("max_conns_per_ip", &self.max_conns_per_ip)
            .field("active", &"[REDACTED]")
            .finish()
    }
}

/// RAII drop guard releasing inbound capacity on connection close.
pub(crate) struct IpConnGuard {
    limiter: Arc<IpConnLimiter>,
    tracked_ip: Option<IpAddr>,
}

impl fmt::Debug for IpConnGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpConnGuard")
            .field("tracked", &self.tracked_ip.is_some())
            .finish()
    }
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut active = self
            .limiter
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        active.total -= 1;
        if let Some(ip) = self.tracked_ip
            && let Some(count) = active.by_ip.get_mut(&ip)
        {
            *count -= 1;
            if *count == 0 {
                active.by_ip.remove(&ip);
            }
        }
    }
}

struct RateWindow {
    max_per_sec: u32,
    window_start: Instant,
    count_in_window: u32,
}

impl RateWindow {
    fn new(max_per_sec: u32) -> Self {
        Self {
            max_per_sec,
            window_start: Instant::now(),
            count_in_window: 0,
        }
    }

    fn try_take(&mut self) -> bool {
        if self.max_per_sec == 0 {
            return false;
        }
        let now = Instant::now();
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.count_in_window = 0;
        }
        if self.count_in_window >= self.max_per_sec {
            return false;
        }
        self.count_in_window = self.count_in_window.saturating_add(1);
        true
    }
}

#[derive(Clone, Copy)]
pub(crate) enum RelayDestination {
    Tunnel([u8; 32]),
    Tcp(SocketAddr),
    RouterSession,
}

impl RelayDestination {
    pub(crate) fn parse(next_addr: &str) -> Option<Self> {
        if next_addr == ROUTER_SESSION_ADDR {
            return Some(Self::RouterSession);
        }
        if let Some(key) = parse_tunnel_addr(next_addr) {
            return Some(Self::Tunnel(key));
        }
        numeric_relay_socket(next_addr).map(Self::Tcp)
    }

    fn matches_router(self, bound: SocketAddr) -> bool {
        match self {
            Self::Tcp(requested) => requested == bound,
            Self::RouterSession => true,
            Self::Tunnel(_) => false,
        }
    }
}

fn numeric_relay_socket(input: &str) -> Option<SocketAddr> {
    let mut addr: SocketAddr = input.parse().ok()?;
    if !is_relay_advertise_addr(addr) {
        return None;
    }
    addr.set_ip(addr.ip().to_canonical());
    Some(addr)
}

/// Canonical endpoint used to compare relay pins and connections.
///
/// Keep this separate from the dial address and contact domain.
#[must_use]
pub fn canonical_relay_endpoint(address: &str) -> String {
    match address.parse::<SocketAddr>() {
        Ok(SocketAddr::V6(addr)) if addr.scope_id() == 0 => match addr.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddrV4::new(ip, addr.port()).to_string(),
            None => addr.to_string(),
        },
        Ok(addr) => addr.to_string(),
        Err(_) => address.to_ascii_lowercase(),
    }
}

struct PendingRelayForward {
    envelope: SealedEnvelope,
    _permit: OwnedSemaphorePermit,
    _activity: Arc<()>,
}

// The live writer has its own bounded queue. Retain the activity marker
// without tying up a shared forwarding permit needed to flush old mail.
type LiveDelivery = (SealedEnvelope, Arc<()>);

struct OutboundRelayTunnel {
    slot: OutboundRelaySlot,
    // Keep signed-list recommendations distinct from ordinary gossip.
    from_directory: bool,
    activity: Arc<AtomicU64>,
    endpoint: String,
    numeric_addr: Option<SocketAddr>,
    // A discovered or unpinned dial cannot authorize key-only forwarding.
    pinned_session: bool,
    writer: watch::Receiver<Option<mpsc::Sender<PendingRelayForward>>>,
    task: JoinHandle<()>,
}

struct OutboundRelaySlot {
    _total: OwnedSemaphorePermit,
    discovery: Option<OwnedSemaphorePermit>,
}

enum OutboundRelayReservation {
    New(OutboundRelaySlot),
    Existing([u8; 32]),
}

impl OutboundRelayTunnel {
    fn temporary_recommendation(&self) -> bool {
        self.from_directory && self.slot.discovery.is_some()
    }

    fn live_writer(&self) -> Option<mpsc::Sender<PendingRelayForward>> {
        self.writer
            .borrow()
            .as_ref()
            .filter(|writer| !writer.is_closed())
            .cloned()
    }
}

// One fair queue for all sockets. Only its head sleeps and it holds no
// mailbox, forwarding or socket lock. Cancelling a waiter leaves no debt.
// Charge the sealed bucket and its frame prefix before each write.
struct ReadPacer {
    bytes_per_second: usize,
    next: Mutex<tokio::time::Instant>,
}

impl ReadPacer {
    fn new(bytes_per_second: usize) -> Self {
        Self {
            bytes_per_second,
            next: Mutex::new(tokio::time::Instant::now()),
        }
    }

    async fn admit(&self, envelope: &SealedEnvelope, wait: Duration) -> bool {
        if self.bytes_per_second == 0 {
            return false;
        }
        let bytes = envelope.as_wire_bytes().len() + size_of::<u32>();
        let nanos = (bytes as u64 * 1_000_000_000).div_ceil(self.bytes_per_second as u64);
        timeout(wait, async {
            let mut next = self.next.lock().await;
            if *next > tokio::time::Instant::now() {
                tokio::time::sleep_until(*next).await;
            }
            *next = tokio::time::Instant::now() + Duration::from_nanos(nanos);
        })
        .await
        .is_ok()
    }
}

struct ForwardBudget {
    allowance: usize,
    used: usize,
    since: Instant,
}

impl ForwardBudget {
    fn new(allowance: usize) -> Self {
        Self {
            allowance,
            used: 0,
            since: Instant::now(),
        }
    }

    fn take(&mut self, bytes: usize) -> bool {
        let now = Instant::now();
        if now.duration_since(self.since) >= Duration::from_secs(1) {
            self.since = now;
            self.used = 0;
        }
        if bytes > self.allowance - self.used {
            return false;
        }
        self.used += bytes;
        true
    }
}

// This is an in-memory filter for repeated ciphertext, not a history of
// contacts, messages or delivery. A genuine retry seals a new onion.
const FORWARD_REPLAY_SLOTS: usize = 8192;
const FORWARD_REPLAY_TTL: Duration = Duration::from_secs(10);

#[derive(Default)]
struct ForwardWindow {
    active: HashSet<blake3::Hash>,
    fifo: VecDeque<(Instant, blake3::Hash)>,
    budget: Option<ForwardBudget>,
    draining: bool,
    // One owner here and one handle moved with each admitted frame.
    activity: Arc<()>,
}

enum ForwardAdmission {
    Draining,
    Limited,
    Accepted(Arc<()>),
}

impl ForwardWindow {
    fn admit(&mut self, key: blake3::Hash, bytes: usize) -> ForwardAdmission {
        if self.draining {
            return ForwardAdmission::Draining;
        }
        let now = Instant::now();
        while self
            .fifo
            .front()
            .is_some_and(|(seen, _)| now.duration_since(*seen) >= FORWARD_REPLAY_TTL)
        {
            if let Some((_, old)) = self.fifo.pop_front() {
                self.active.remove(&old);
            }
        }
        if self.active.contains(&key) || self.budget.as_mut().is_some_and(|b| !b.take(bytes)) {
            return ForwardAdmission::Limited;
        }
        if self.fifo.len() >= FORWARD_REPLAY_SLOTS
            && let Some((_, old)) = self.fifo.pop_front()
        {
            self.active.remove(&old);
        }
        self.active.insert(key);
        self.fifo.push_back((now, key));
        ForwardAdmission::Accepted(Arc::clone(&self.activity))
    }
}

/// Aggregate sealed traffic since this overlay started. A socket write or
/// mailbox collection alone cannot confirm delivery to the recipient's app.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct RouterTraffic {
    /// Envelopes accepted by a live writer queue or a mailbox.
    pub accepted: u64,
    /// Successful envelope writes, including repeated mailbox attempts.
    pub forwarded: u64,
    /// Sealed bucket bytes written, excluding the frame prefix and controls.
    pub forwarded_bytes: u64,
    /// Forwarded envelopes written from mailbox storage.
    pub mailbox_written: u64,
    /// Stored envelopes removed after a matching receipt on the current bind.
    pub mailbox_collected: u64,
    /// Envelopes removed by idle mailbox expiry.
    pub expired: u64,
    /// Envelopes removed by mailbox capacity limits.
    pub evicted: u64,
}

/// Aggregate, local-only evidence from authenticated tunnels. Ages use the
/// monotonic process clock and reset at restart. No peer identifiers leave
/// the overlay in this snapshot.
#[derive(serde::Serialize)]
pub struct RouterActivity {
    uptime_seconds: u64,
    active_window_seconds: u64,
    active_peers: usize,
    idle_peers: usize,
    inbound_tunnels: usize,
    last_inbound_bind_seconds_ago: Option<u64>,
    last_outbound_bind_seconds_ago: Option<u64>,
    last_tunnel_write_seconds_ago: Option<u64>,
    /// Permitted outbound tunnels currently waiting for reconnection.
    pub reconnecting_tunnels: usize,
    reconnect_attempts_since_start: u64,
}

struct NodeState {
    started: Instant,
    last_inbound_bind: AtomicU64,
    last_outbound_bind: AtomicU64,
    last_tunnel_write: AtomicU64,
    last_local_packet: AtomicU64,
    reconnect_attempts: AtomicU64,
    mesh_access: watch::Sender<MeshAccess>,
    mesh_update: Mutex<()>,
    local_addr: SocketAddr,
    relay_advertise_addr: Option<SocketAddr>,
    private_router_directory: bool,
    quic_addr: Option<SocketAddr>,
    quic_endpoint: Option<Endpoint>,
    relay_enabled: bool,
    allow_mailbox_checks: bool,
    allow_mailbox_copies: bool,
    allow_routed_rpc_replies: bool,
    loopback_only: bool,
    tcp_interface: Option<String>,
    hop_keypair: HopKeyPair,
    max_frames_per_sec_per_conn: u32,
    ip_limiter: Arc<IpConnLimiter>,
    forward_slots: Arc<Semaphore>,
    mailbox_slots: Arc<Semaphore>,
    forward_window: StdMutex<ForwardWindow>,
    read_pacer: Option<ReadPacer>,
    link_forward_limit: Option<usize>,
    io_timeout: Duration,
    rpc_timeout: Duration,
    dropped_invalid_frames: AtomicU64,
    dropped_disallowed_relays: AtomicU64,
    dropped_rate_limited: AtomicU64,
    traffic: StdMutex<RouterTraffic>,
    delivered_local_envelopes: AtomicU64,
    bootstrap_handshakes: AtomicU64,
    tunnel_bind_tx: watch::Sender<u64>,
    tunnel_loss_tx: watch::Sender<()>,
    peers: RwLock<Vec<PeerEntry>>,
    gossiped_relays: RwLock<Vec<RouteHop>>,
    default_safety_route: RwLock<Option<SafetyRoute>>,
    local_route_ids: RwLock<Vec<[u8; 16]>>,
    inbound_queue: Mutex<VecDeque<InboundAppMessage>>,
    inbound_notify: Notify,
    message_broadcast: broadcast::Sender<InboundAppMessage>,
    pending_calls: Mutex<HashMap<u64, oneshot::Sender<AppReply>>>,
    storage_reports: storage_report::Pending,
    call_handler: RwLock<Option<CallHandler>>,
    fragments: Mutex<HashMap<[u8; 16], FragmentAssembly>>,
    next_tunnel_conn_id: AtomicU64,
    tunnel_senders: Mutex<TunnelSenderMap>,
    inbound_router_pins: RwLock<Vec<RouteHop>>,
    forwarding_changed: Notify,
    forwarding_waiters: Semaphore,
    mailbox_incomplete_queues_at_startup: usize,
    tunnel_mailboxes: Arc<Mutex<TunnelMailboxStore>>,
    relay_bind_gates: StdMutex<HashMap<[u8; 32], Weak<Mutex<()>>>>,
    relay_selection: Mutex<()>,
    outbound_relay_slots: Arc<Semaphore>,
    discovered_relay_slots: Arc<Semaphore>,
    outbound_tunnels: Mutex<HashMap<[u8; 32], OutboundRelayTunnel>>,
    shutdown_tx: watch::Sender<bool>,
}

fn tcp_socket_on_interface(address: SocketAddr, interface: &str) -> Result<TcpSocket> {
    #[cfg(target_os = "linux")]
    {
        if interface.is_empty() || interface.as_bytes().contains(&0) || interface.len() >= 16 {
            return Err(OverlayError::Transport("invalid TCP interface name"));
        }
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .map_err(|_| OverlayError::Transport("tcp socket creation failed"))?;
        socket
            .bind_device(Some(interface.as_bytes()))
            .map_err(|_| OverlayError::Transport("tcp interface bind failed"))?;
        Ok(socket)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (address, interface);
        Err(OverlayError::Transport(
            "tcp interface binding requires Linux",
        ))
    }
}

impl NodeState {
    fn forward_window(&self) -> std::sync::MutexGuard<'_, ForwardWindow> {
        self.forward_window
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn router_draining(&self) -> bool {
        self.forward_window().draining
    }

    async fn admit_read(&self, envelope: &SealedEnvelope) -> bool {
        let Some(pacer) = &self.read_pacer else {
            return true;
        };
        let wait = (self.io_timeout / 2).min(Duration::from_secs(4));
        if pacer.admit(envelope, wait).await {
            return true;
        }
        self.dropped_rate_limited.fetch_add(1, Ordering::Relaxed);
        false
    }

    // One-based seconds distinguish an event in the startup second from
    // no event. Concurrent writers can only advance the recorded time.
    fn mark(&self, event: &AtomicU64) {
        event.fetch_max(self.started.elapsed().as_secs() + 1, Ordering::Relaxed);
    }

    // Keep each event and snapshot coherent across counters. Never hold
    // this guard across I/O or an await.
    fn traffic(&self) -> std::sync::MutexGuard<'_, RouterTraffic> {
        self.traffic.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // Return the original item if the queue is closed or full.
    fn queue_forward<T>(&self, sender: &mpsc::Sender<T>, item: T) -> Option<T> {
        let mut traffic = self.traffic();
        if let Err(error) = sender.try_send(item) {
            return Some(error.into_inner());
        }
        traffic.accepted = traffic.accepted.saturating_add(1);
        None
    }

    fn record_mailbox_acceptance(&self) {
        let mut traffic = self.traffic();
        traffic.accepted = traffic.accepted.saturating_add(1);
    }

    fn record_tunnel_write(&self, activity: &AtomicU64, envelope: &SealedEnvelope, mailbox: bool) {
        self.mark(activity);
        self.mark(&self.last_tunnel_write);
        let mut traffic = self.traffic();
        traffic.forwarded = traffic.forwarded.saturating_add(1);
        traffic.forwarded_bytes = traffic
            .forwarded_bytes
            .saturating_add(envelope.bucket_size() as u64);
        if mailbox {
            traffic.mailbox_written = traffic.mailbox_written.saturating_add(1);
        }
    }

    async fn reserve_outbound_relay(
        &self,
        key: &[u8; 32],
        mode: TcpPeerDial,
        replacement_endpoint: Option<&str>,
    ) -> Result<OutboundRelayReservation> {
        {
            let tunnels = self.outbound_tunnels.lock().await;
            if tunnels.contains_key(key) {
                return Ok(OutboundRelayReservation::Existing(*key));
            }
            if let Some(endpoint) = replacement_endpoint
                && let Some((previous, _)) = tunnels
                    .iter()
                    .find(|(_, tunnel)| tunnel.endpoint == endpoint)
            {
                return Ok(OutboundRelayReservation::Existing(*previous));
            }
        }
        let discovery = if mode.discovered() {
            Some(
                Arc::clone(&self.discovered_relay_slots)
                    .try_acquire_owned()
                    .map_err(|_| OverlayError::OutboundRelayLimit)?,
            )
        } else {
            None
        };
        let total = Arc::clone(&self.outbound_relay_slots)
            .try_acquire_owned()
            .map_err(|_| OverlayError::OutboundRelayLimit)?;
        Ok(OutboundRelayReservation::New(OutboundRelaySlot {
            _total: total,
            discovery,
        }))
    }

    async fn relay_forward_writer(
        &self,
        destination: RelayDestination,
        key: &[u8; 32],
    ) -> Option<mpsc::Sender<PendingRelayForward>> {
        if !self.relay_enabled || !self.router_allowed(key) {
            return None;
        }
        if let Some(writer) = self
            .outbound_tunnels
            .lock()
            .await
            .get(key)
            .filter(|tunnel| match destination {
                RelayDestination::Tcp(addr) => tunnel.numeric_addr == Some(addr),
                RelayDestination::RouterSession => {
                    tunnel.pinned_session
                        && (tunnel.slot.discovery.is_none() || self.private_router_directory)
                }
                RelayDestination::Tunnel(_) => false,
            })
            .and_then(OutboundRelayTunnel::live_writer)
        {
            return Some(writer);
        }
        // Never dial an advertised address. A return path is valid only on
        // this router's authenticated, currently bound stream.
        let (bound, writer) = {
            let senders = self.tunnel_senders.lock().await;
            senders.get(key)?.router.clone()?
        };
        if !destination.matches_router(bound) || !self.inbound_router_allowed(bound, key).await {
            return None;
        }
        (!writer.is_closed()).then_some(writer)
    }

    async fn inbound_router_allowed(&self, addr: SocketAddr, key: &[u8; 32]) -> bool {
        let pins = self.inbound_router_pins.read().await;
        self.router_allowed(key)
            && pins
                .iter()
                .any(|hop| hop.hop_pk == *key && numeric_relay_socket(&hop.addr) == Some(addr))
    }

    async fn retire_disconnected_discovery_tunnel(
        &self,
        key: [u8; 32],
        writer: &watch::Receiver<Option<mpsc::Sender<PendingRelayForward>>>,
    ) -> bool {
        let _bind = self.relay_bind_gate(key).lock_owned().await;
        let mut peers = self.peers.write().await;
        let mut tunnels = self.outbound_tunnels.lock().await;
        let Some(tunnel) = tunnels
            .get(&key)
            .filter(|tunnel| tunnel.writer.same_channel(writer))
        else {
            return true;
        };
        if tunnel.slot.discovery.is_none() {
            return false;
        }
        peers.retain(|peer| {
            peer.hop_x25519_pk != key || canonical_relay_endpoint(&peer.addr) != tunnel.endpoint
        });
        tunnels.remove(&key);
        self.tunnel_loss_tx.send_replace(());
        true
    }

    fn android_loopback_submission(&self, first: &RouteHop) -> bool {
        // Router only can pin either a LAN router or a local ADB mapping.
        // Scope the workaround to the numeric loopback destination itself.
        cfg!(target_os = "android")
            && !self.restricted()
            && matches!(first.addr.parse::<SocketAddr>(), Ok(SocketAddr::V4(ip))
                if *ip.ip() == std::net::Ipv4Addr::LOCALHOST)
    }

    fn check_outbound_target(&self, addr: Option<SocketAddr>) -> Result<()> {
        if self.loopback_only
            && !matches!(addr, Some(SocketAddr::V4(ip)) if *ip.ip() == std::net::Ipv4Addr::LOCALHOST)
        {
            return Err(OverlayError::InvalidPeerAddress);
        }
        Ok(())
    }

    async fn connect_tcp(&self, addr: &str) -> Result<TcpStream> {
        if addr.starts_with("router://") {
            return Err(OverlayError::InvalidPeerAddress);
        }
        let numeric = addr.parse().ok();
        self.check_outbound_target(numeric)?;
        timeout(self.io_timeout, async {
            let stream = match self.tcp_interface.as_deref() {
                Some(interface) => {
                    let address = numeric.ok_or(OverlayError::InvalidPeerAddress)?;
                    tcp_socket_on_interface(address, interface)?
                        .connect(address)
                        .await
                }
                None => match numeric {
                    Some(address) => TcpStream::connect(address).await,
                    None => TcpStream::connect(addr).await,
                },
            };
            stream.map_err(|error| OverlayError::TcpConnect(error.kind()))
        })
        .await
        .map_err(|_| OverlayError::TransportTimeout)?
    }

    fn record_tunnel_bind_ack(&self) {
        self.mark(&self.last_outbound_bind);
        self.forwarding_changed.notify_waiters();
        self.tunnel_bind_tx
            .send_modify(|epoch| *epoch = epoch.saturating_add(1));
    }

    fn relay_bind_gate(&self, public_key: [u8; 32]) -> Arc<Mutex<()>> {
        let mut gates = self
            .relay_bind_gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        gates.retain(|_, gate| gate.strong_count() != 0);
        if let Some(gate) = gates.get(&public_key).and_then(Weak::upgrade) {
            return gate;
        }
        let gate = Arc::new(Mutex::new(()));
        gates.insert(public_key, Arc::downgrade(&gate));
        gate
    }
}

/// Live `WBG0` overlay transport node enforcing the `SealedEnvelope` Hard Ingress Security Gate.
#[derive(Clone)]
pub struct OverlayNode {
    state: Arc<NodeState>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TcpPeerDial {
    AnyPeer,
    Relay,
    SavedRelay,
    DiscoveredRelay,
    DirectoryRelay,
    Selected { require_relay: bool },
}

impl TcpPeerDial {
    fn discovered(self) -> bool {
        matches!(self, Self::DiscoveredRelay | Self::DirectoryRelay)
    }
}

impl fmt::Debug for OverlayNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlayNode")
            .field("relay_enabled", &self.state.relay_enabled)
            .field("dropped_invalid_frames", &self.dropped_invalid_frames())
            .field("dropped_rate_limited", &self.dropped_rate_limited())
            .field("relayed_envelopes", &self.relayed_envelopes())
            .field("tunnel_bind_epoch", &self.tunnel_bind_epoch())
            .field("identity", &"[REDACTED]")
            .finish()
    }
}

impl OverlayNode {
    /// Binds a live framed TCP listener (and optional `quinn` QUIC endpoint) using `config`.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Transport`] or [`OverlayError::Csprng`] if socket binding,
    /// mailbox directory initialization, or key generation fails, or
    /// [`OverlayError::InvalidPeerAddress`] for an invalid relay advertisement.
    pub async fn bind(config: OverlayConfig) -> Result<Self> {
        if (config.allow_mailbox_checks || config.allow_mailbox_copies)
            && (!config.relay_enabled
                || !mailbox_check_ip(config.listen_addr.ip())
                || config
                    .relay_advertise_addr
                    .is_some_and(|a| !mailbox_check_ip(a.ip())))
        {
            return Err(OverlayError::InvalidPeerAddress);
        }
        if config.relay_advertise_addr.is_some_and(|addr| {
            !config.relay_enabled
                || !is_relay_advertise_addr(addr)
                || (config.loopback_only && addr.ip() != IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        }) {
            return Err(OverlayError::InvalidPeerAddress);
        }
        let hop_keypair = match config.hop_keypair {
            Some(kp) => kp,
            None => HopKeyPair::generate()?,
        };

        let listener = if let Some(interface) = config.tcp_interface.as_deref() {
            let socket = tcp_socket_on_interface(config.listen_addr, interface)?;
            socket
                .set_reuseaddr(true)
                .and_then(|()| socket.bind(config.listen_addr))
                .and_then(|()| socket.listen(1024))
        } else {
            TcpListener::bind(config.listen_addr).await
        };
        let tcp_listener =
            listener.map_err(|_| OverlayError::Transport("tcp listener bind failed"))?;
        let local_addr = tcp_listener
            .local_addr()
            .map_err(|_| OverlayError::Transport("tcp local_addr lookup failed"))?;

        let (quic_endpoint, quic_addr) = if config.enable_quic {
            let bind_target = config
                .quic_listen_addr
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
            let ep = bind_quic_endpoint(bind_target)?;
            let addr = ep
                .local_addr()
                .map_err(|_| OverlayError::Transport("quic local_addr lookup failed"))?;
            (Some(ep), Some(addr))
        } else {
            (None, None)
        };

        // Reload compacts damaged queues. A port conflict must leave them
        // untouched so the running router can report incomplete recovery.
        // No accept loop starts until the store is ready.
        let mut mailbox_store = TunnelMailboxStore::open(config.mailbox_dir, config.relay_enabled)?;
        let (_, evicted, expired) = mailbox_store.maintenance(std::time::SystemTime::now());

        let (message_broadcast, _) = broadcast::channel(1024);
        let (tunnel_bind_tx, _) = watch::channel(0u64);
        let (tunnel_loss_tx, _) = watch::channel(());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let state = Arc::new(NodeState {
            started: Instant::now(),
            last_inbound_bind: AtomicU64::new(0),
            last_outbound_bind: AtomicU64::new(0),
            last_tunnel_write: AtomicU64::new(0),
            last_local_packet: AtomicU64::new(0),
            reconnect_attempts: AtomicU64::new(0),
            local_addr,
            relay_advertise_addr: config.relay_advertise_addr,
            private_router_directory: config.private_router_directory,
            mesh_update: Mutex::new(()),
            mesh_access: watch::channel(
                config
                    .mesh_access
                    .for_node(&hop_keypair.public_key(), config.relay_enabled),
            )
            .0,
            quic_addr,
            quic_endpoint: quic_endpoint.clone(),
            relay_enabled: config.relay_enabled,
            allow_mailbox_checks: config.relay_enabled
                && (config.allow_mailbox_checks || config.allow_mailbox_copies),
            allow_mailbox_copies: config.relay_enabled && config.allow_mailbox_copies,
            allow_routed_rpc_replies: config.allow_routed_rpc_replies,
            loopback_only: config.loopback_only,
            tcp_interface: config.tcp_interface,
            hop_keypair,
            max_frames_per_sec_per_conn: config.max_frames_per_sec_per_conn,
            ip_limiter: IpConnLimiter::new(config.max_inbound_connections, config.max_conns_per_ip),
            forward_slots: Arc::new(Semaphore::new(MAX_RELAY_FORWARD_JOBS)),
            // Slow reads must not consume the permits used by live DMs.
            mailbox_slots: Arc::new(Semaphore::new(MAX_RELAY_FORWARD_JOBS)),
            read_pacer: config.relay_serve_bytes_per_sec.map(ReadPacer::new),
            forward_window: StdMutex::new(ForwardWindow {
                budget: config.relay_forward_bytes_per_sec.map(ForwardBudget::new),
                draining: config.relay_enabled && config.router_draining,
                ..ForwardWindow::default()
            }),
            // Leave capacity for concurrent links without making an otherwise
            // valid single forward larger than its per-link allowance.
            link_forward_limit: config
                .relay_forward_bytes_per_sec
                .map(|limit| (limit - limit / 4).max(64 * 1024).min(limit)),
            io_timeout: config.io_timeout,
            rpc_timeout: config.rpc_timeout,
            dropped_invalid_frames: AtomicU64::new(0),
            dropped_disallowed_relays: AtomicU64::new(0),
            dropped_rate_limited: AtomicU64::new(0),
            traffic: StdMutex::new(RouterTraffic {
                evicted,
                expired,
                ..RouterTraffic::default()
            }),
            delivered_local_envelopes: AtomicU64::new(0),
            bootstrap_handshakes: AtomicU64::new(0),
            tunnel_bind_tx,
            tunnel_loss_tx,
            peers: RwLock::new(Vec::new()),
            gossiped_relays: RwLock::new(Vec::new()),
            default_safety_route: RwLock::new(None),
            local_route_ids: RwLock::new(Vec::new()),
            inbound_queue: Mutex::new(VecDeque::new()),
            inbound_notify: Notify::new(),
            message_broadcast,
            pending_calls: Mutex::new(HashMap::new()),
            storage_reports: storage_report::Pending::default(),
            call_handler: RwLock::new(None),
            fragments: Mutex::new(HashMap::new()),
            next_tunnel_conn_id: AtomicU64::new(1),
            tunnel_senders: Mutex::new(HashMap::new()),
            inbound_router_pins: RwLock::new(Vec::new()),
            forwarding_changed: Notify::new(),
            forwarding_waiters: Semaphore::new(8),
            mailbox_incomplete_queues_at_startup: mailbox_store.incomplete_queues_at_startup,
            tunnel_mailboxes: Arc::new(Mutex::new(mailbox_store)),
            relay_bind_gates: StdMutex::new(HashMap::new()),
            relay_selection: Mutex::new(()),
            outbound_relay_slots: Arc::new(Semaphore::new(MAX_OUTBOUND_RELAY_TUNNELS)),
            discovered_relay_slots: Arc::new(Semaphore::new(MAX_DISCOVERED_RELAY_TUNNELS)),
            outbound_tunnels: Mutex::new(HashMap::new()),
            shutdown_tx,
        });

        spawn_tcp_accept_loop(Arc::clone(&state), tcp_listener, shutdown_rx.clone());
        if let Some(endpoint) = quic_endpoint {
            spawn_quic_accept_loop(Arc::clone(&state), endpoint, shutdown_rx);
        }

        Ok(Self { state })
    }

    /// Convenience helper binding a `127.0.0.1:0` loopback `OverlayNode`.
    ///
    /// # Errors
    ///
    /// Returns an error if loopback socket binding fails.
    pub async fn bind_loopback(relay_enabled: bool) -> Result<Self> {
        Self::bind(OverlayConfig {
            relay_enabled,
            ..OverlayConfig::default()
        })
        .await
    }

    /// Returns the bound TCP `SocketAddr`.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.state.local_addr
    }

    /// Returns `"ip:port"` for the bound TCP listener.
    #[must_use]
    pub fn listen_addr_string(&self) -> String {
        self.state.local_addr.to_string()
    }

    /// Returns the bound UDP `SocketAddr` if `enable_quic` was enabled.
    #[must_use]
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.state.quic_addr
    }

    /// Returns this node's 32-byte `X25519` onion hop public key.
    #[must_use]
    pub fn hop_public_key(&self) -> [u8; 32] {
        self.state.hop_keypair.public_key()
    }

    /// Returns this node's public transport descriptor.
    #[must_use]
    pub fn public_descriptor(&self) -> NodePublicDescriptor {
        NodePublicDescriptor {
            hop_x25519_pk: self.hop_public_key(),
            relay_capable: self.state.relay_enabled,
        }
    }

    /// Returns a direct [`RouteHop`] pointing to this node's TCP listener.
    #[must_use]
    pub fn local_route_hop(&self) -> RouteHop {
        RouteHop::new(self.listen_addr_string(), self.hop_public_key())
    }

    /// Formats `"host:port#<hop_pk_b64url>"` using the configured relay
    /// endpoint, when set, or the bound listener address.
    #[must_use]
    pub fn peer_spec(&self) -> String {
        let addr = self
            .state
            .relay_advertise_addr
            .unwrap_or(self.state.local_addr);
        self.public_descriptor().format_peer_spec(&addr.to_string())
    }

    /// Returns a pinned peer spec when this relay has a concrete shareable endpoint.
    #[must_use]
    pub fn relay_peer_spec(&self) -> Option<String> {
        let address = self
            .state
            .relay_advertise_addr
            .unwrap_or(self.state.local_addr);
        (self.state.relay_enabled && is_relay_advertise_addr(address)).then(|| self.peer_spec())
    }

    /// Returns the count of invalid/unauthenticated frames rejected and dropped at socket ingress.
    #[must_use]
    pub fn dropped_invalid_frames(&self) -> u64 {
        self.state.dropped_invalid_frames.load(Ordering::SeqCst)
    }

    /// Returns the count of forwards rejected by relay mode or destination policy.
    #[must_use]
    pub fn dropped_disallowed_relays(&self) -> u64 {
        self.state.dropped_disallowed_relays.load(Ordering::SeqCst)
    }

    /// Returns the count of sealed envelopes admitted to blind forwarding.
    #[must_use]
    pub fn relayed_envelopes(&self) -> u64 {
        self.router_traffic().accepted
    }

    /// Local per-boot totals. Expiry and eviction reflect the latest mailbox
    /// maintenance snapshot taken at startup or by calling [Self::mailbox_counts].
    #[must_use]
    pub fn router_traffic(&self) -> RouterTraffic {
        *self.state.traffic()
    }

    /// Returns the count of terminal `DeliverLocal` onion envelopes processed locally.
    #[must_use]
    pub fn delivered_local_envelopes(&self) -> u64 {
        self.state.delivered_local_envelopes.load(Ordering::SeqCst)
    }

    /// Returns the count of sealed `"wbg.v0.bootstrap-hello"` handshakes served.
    #[must_use]
    pub fn bootstrap_handshakes(&self) -> u64 {
        self.state.bootstrap_handshakes.load(Ordering::SeqCst)
    }

    /// Returns the count of connections or frames dropped by ingress or forwarding limits.
    #[must_use]
    pub fn dropped_rate_limited(&self) -> u64 {
        self.state.dropped_rate_limited.load(Ordering::SeqCst)
    }

    /// Stop or resume new forwarding without interrupting accepted writes,
    /// mailbox collection or control traffic on existing connections.
    pub fn set_router_draining(&self, draining: bool) {
        self.state.forward_window().draining = self.state.relay_enabled && draining;
        self.state.forwarding_changed.notify_waiters();
    }

    /// Whether this relay is refusing new forwarding work.
    #[must_use]
    pub fn router_draining(&self) -> bool {
        self.state.router_draining()
    }

    /// Admitted envelopes still being processed, queued for a live writer or
    /// handed to the mailbox. Stored mail and control receipts are separate.
    #[must_use]
    pub fn active_forwards(&self) -> usize {
        Arc::strong_count(&self.state.forward_window().activity) - 1
    }

    /// Returns the monotonic epoch incremented every time an outbound relay `TunnelBind`
    /// receives a verified `TunnelKeepalive` acknowledgement (initial bind and reconnects).
    #[must_use]
    pub fn tunnel_bind_epoch(&self) -> u64 {
        *self.state.tunnel_bind_tx.borrow()
    }

    /// Subscribes to monotonic `tunnel_bind_epoch` updates so callers can re-publish DHT
    /// records and flush queued outboxes automatically after a relay reconnect.
    #[must_use]
    pub fn subscribe_tunnel_binds(&self) -> watch::Receiver<u64> {
        self.state.tunnel_bind_tx.subscribe()
    }

    /// Signals when an outbound TCP tunnel stops carrying traffic and may be reconnecting.
    #[must_use]
    pub fn subscribe_tunnel_losses(&self) -> watch::Receiver<()> {
        self.state.tunnel_loss_tx.subscribe()
    }

    /// Queue files with unparsed trailing bytes at this startup. No estimate of
    /// message loss is possible from an incomplete or invalid suffix.
    #[must_use]
    pub fn mailbox_incomplete_queues_at_startup(&self) -> usize {
        self.state.mailbox_incomplete_queues_at_startup
    }

    /// On Linux a replaced or inaccessible mailbox directory suspends disk
    /// writes until the original is restored and the process is restarted.
    pub async fn mailbox_directory_detached(&self) -> bool {
        self.state
            .tunnel_mailboxes
            .lock()
            .await
            .directory_detached()
    }

    /// Pending envelopes, capacity evictions and idle expirations since startup.
    pub async fn mailbox_counts(&self) -> (usize, u64, u64) {
        let counts = self
            .state
            .tunnel_mailboxes
            .lock()
            .await
            .maintenance(std::time::SystemTime::now());
        // Another reader may have published a newer sweep in the meantime.
        let mut traffic = self.state.traffic();
        traffic.evicted = traffic.evicted.max(counts.1);
        traffic.expired = traffic.expired.max(counts.2);
        counts
    }

    #[cfg(test)]
    pub(crate) async fn mailbox_stats(&self, target_hop_pk: &[u8; 32]) -> (usize, usize) {
        let store = self.state.tunnel_mailboxes.lock().await;
        (store.hop_len(target_hop_pk), store.total_bytes())
    }

    #[cfg(test)]
    pub(crate) async fn interrupt_mailbox_transfer(
        &self,
        receiver: &HopKeyPair,
        frame_count: usize,
    ) -> Result<()> {
        let mut stream = self.state.connect_tcp(&self.listen_addr_string()).await?;
        let io_timeout = self.state.io_timeout;
        let reply =
            perform_bootstrap_client_handshake_full(&mut stream, io_timeout, self.state.managed())
                .await?;
        assert!(reply.mailbox_receipts);
        let bind_nonce = perform_client_tunnel_bind(
            &mut stream,
            receiver,
            &self.hop_public_key(),
            reply.relay_bind_challenge,
            true,
            io_timeout,
        )
        .await?
        .unwrap();
        let mut received = 0;
        while received < frame_count {
            let start = read_client_envelope_frame(&mut stream, io_timeout).await?;
            let PeelOutcome::TunnelMailboxWindow {
                bind_nonce: marker_nonce,
                frames,
            } = peel_onion_layer(receiver.secret_bytes(), &start)?
            else {
                panic!("expected a mailbox window");
            };
            assert!(marker_nonce == bind_nonce && frames > 0);
            for _ in 0..frames {
                read_client_envelope_frame(&mut stream, io_timeout).await?;
                received += 1;
            }
        }
        assert_eq!(received, frame_count);
        let end = read_client_envelope_frame(&mut stream, io_timeout).await?;
        assert!(matches!(
            peel_onion_layer(receiver.secret_bytes(), &end)?,
            PeelOutcome::TunnelMailboxReceipt { .. }
        ));
        // The fixture disconnects before confirming receipt to the relay.
        Ok(())
    }

    /// Installs an async `AppCall` RPC request handler.
    pub async fn set_call_handler(&self, handler: CallHandler) {
        let mut guard = self.state.call_handler.write().await;
        *guard = Some(handler);
    }

    /// Installs a synchronous closure to handle incoming `AppCall` RPC requests.
    pub async fn set_sync_call_handler<F>(&self, handler: F)
    where
        F: Fn(AppCall) -> AppReply + Send + Sync + 'static,
    {
        let arc_fn = Arc::new(handler);
        let async_handler: CallHandler = Arc::new(move |req: AppCall| {
            let f = Arc::clone(&arc_fn);
            Box::pin(async move { f(req) })
        });
        self.set_call_handler(async_handler).await;
    }

    /// Sets or clears this node's default outbound `SafetyRoute`.
    pub async fn set_default_safety_route(&self, safety: Option<SafetyRoute>) {
        let mut guard = self.state.default_safety_route.write().await;
        *guard = safety;
    }

    /// Allocates and registers an inbound `PrivateRoute` terminating at this node.
    ///
    /// When `inbound_relays` ends at a relay with a registered persistent outbound tunnel
    /// from this node, the terminal hop uses `"tunnel://<hop_pk_hex>"` so inbound frames
    /// traverse NAT/CGNAT over the outbound TCP tunnel without inbound port forwarding.
    ///
    /// # Errors
    ///
    /// Returns an error if a relay is denied or random `route_id` generation fails.
    pub async fn allocate_private_route(
        &self,
        inbound_relays: Vec<RouteHop>,
    ) -> Result<PrivateRoute> {
        let use_tunnel = if let Some(last_relay) = inbound_relays.last() {
            self.state
                .outbound_tunnels
                .lock()
                .await
                .contains_key(&last_relay.hop_pk)
        } else {
            false
        };
        let terminal_hop = if use_tunnel {
            RouteHop::new(
                format_tunnel_addr(&self.hop_public_key()),
                self.hop_public_key(),
            )
        } else {
            self.local_route_hop()
        };
        for hop in &inbound_relays {
            self.state.check_router(Some(&hop.hop_pk))?;
        }
        let route = PrivateRoute::with_relays(inbound_relays, terminal_hop)?;
        self.state
            .local_route_ids
            .write()
            .await
            .push(route.route_id);
        Ok(route)
    }

    /// Returns `true` if `route_id` matches an inbound `PrivateRoute` allocated by this node.
    pub async fn has_local_route_id(&self, route_id: &[u8; 16]) -> bool {
        let ids = self.state.local_route_ids.read().await;
        ids.iter()
            .any(|existing| bool::from(existing.ct_eq(route_id)))
    }

    /// Subscribes to live inbound `AppMessage` broadcasts.
    #[must_use]
    pub fn subscribe_messages(&self) -> broadcast::Receiver<InboundAppMessage> {
        self.state.message_broadcast.subscribe()
    }

    /// Awaits the next buffered inbound `AppMessage` without losing messages that arrived earlier.
    pub async fn recv_message(&self) -> InboundAppMessage {
        loop {
            let notified = self.state.inbound_notify.notified();
            {
                let mut queue = self.state.inbound_queue.lock().await;
                if let Some(msg) = queue.pop_front() {
                    return msg;
                }
            }
            notified.await;
        }
    }

    /// Awaits the next buffered inbound `AppMessage` up to `max_wait`.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::RpcTimeout`] if `max_wait` elapses before a message arrives.
    pub async fn recv_message_timeout(&self, max_wait: Duration) -> Result<InboundAppMessage> {
        timeout(max_wait, self.recv_message())
            .await
            .map_err(|_| OverlayError::RpcTimeout)
    }

    /// Performs a sealed `"wbg.v0.bootstrap-hello"` key exchange over TCP with `"host:port"`
    /// or `"host:port#<hop_pk_b64>"` so 100% of wire bytes are valid `WBG0` `SealedEnvelope`s.
    ///
    /// When the remote peer advertises `relay_capable == true`, this also binds a persistent
    /// outbound NAT-traversing relay tunnel on the same authenticated TCP connection so inbound
    /// `PrivateRoute` envelopes arrive without inbound port forwarding.
    ///
    /// # Errors
    ///
    /// Returns an error if the address is invalid, TCP connection fails, outer `SealedEnvelope`
    /// verification fails, or a pinned `#<hop_pk>` mismatches the peer's descriptor.
    pub async fn connect_peer(&self, peer_spec: &str) -> Result<PeerEntry> {
        self.connect_tcp_peer(peer_spec, TcpPeerDial::AnyPeer, |_| Ok(()))
            .await
    }

    /// Opens a TCP relay tunnel and adds the peer after it confirms relay service and the bind.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint does not offer relay service, a supplied
    /// key pin does not match, or the relay tunnel handshake fails.
    pub async fn connect_relay(&self, peer_spec: &str) -> Result<PeerEntry> {
        self.connect_tcp_peer(peer_spec, TcpPeerDial::Relay, |_| Ok(()))
            .await
    }

    /// Connects a discovered relay using its advertised key and a short probe deadline.
    ///
    /// # Errors
    ///
    /// Returns an error if the relay key is missing or different, the peer does not
    /// offer relay service, or the sealed tunnel handshake fails or times out.
    pub async fn connect_discovered_relay(&self, peer_spec: &str) -> Result<PeerEntry> {
        self.connect_discovered_relay_checked(peer_spec, |_| Ok(()))
            .await
    }

    /// Negotiates a pinned relay using the discovery deadline, then checks local
    /// admission before installing its tunnel.
    ///
    /// # Errors
    ///
    /// Returns a handshake, timeout, or local admission error.
    pub async fn connect_discovered_relay_checked<E: From<OverlayError>>(
        &self,
        peer_spec: &str,
        check: impl FnOnce(&PeerEntry) -> std::result::Result<(), E>,
    ) -> std::result::Result<PeerEntry, E> {
        self.connect_tcp_peer(peer_spec, TcpPeerDial::DiscoveredRelay, check)
            .await
    }

    /// Connect a temporary signed-list recommendation. Recheck the current
    /// directory in `check` before the discovered tunnel is installed.
    ///
    /// # Errors
    /// Returns a handshake, timeout, capacity, or local admission error.
    pub async fn connect_recommended_relay_checked<E: From<OverlayError>>(
        &self,
        peer_spec: &str,
        check: impl FnOnce(&PeerEntry) -> std::result::Result<(), E>,
    ) -> std::result::Result<PeerEntry, E> {
        self.connect_tcp_peer(peer_spec, TcpPeerDial::DirectoryRelay, check)
            .await
    }

    /// Reconnects a relay pinned by the operator using the automatic probe deadline.
    ///
    /// # Errors
    /// Returns a handshake, timeout, capacity, or local admission error.
    pub async fn connect_saved_relay_checked<E: From<OverlayError>>(
        &self,
        peer_spec: &str,
        check: impl FnOnce(&PeerEntry) -> std::result::Result<(), E>,
    ) -> std::result::Result<PeerEntry, E> {
        self.connect_tcp_peer(peer_spec, TcpPeerDial::SavedRelay, check)
            .await
    }

    /// Opens an authenticated TCP connection and runs the caller's local
    /// check before adding this peer or making its tunnel available to routes.
    ///
    /// # Errors
    ///
    /// Returns the handshake or local check error. A failed check closes the
    /// negotiated connection without installing it locally.
    pub async fn connect_peer_checked<E: From<OverlayError>>(
        &self,
        peer_spec: &str,
        require_relay: bool,
        check: impl FnOnce(&PeerEntry) -> std::result::Result<(), E>,
    ) -> std::result::Result<PeerEntry, E> {
        let mode = if require_relay {
            TcpPeerDial::Relay
        } else {
            TcpPeerDial::AnyPeer
        };
        self.connect_tcp_peer(peer_spec, mode, check).await
    }

    /// Selects a peer and persists its local admission before installing it.
    ///
    /// With an explicit key pin, a relay may replace an older tunnel at the
    /// same endpoint using that tunnel's slot.
    ///
    /// # Errors
    ///
    /// Returns a handshake, capacity, or local admission error. A failed
    /// replacement keeps the previous tunnel.
    pub async fn select_peer_checked<E: From<OverlayError>>(
        &self,
        peer_spec: &str,
        require_relay: bool,
        persist: impl FnOnce(&PeerEntry) -> std::result::Result<(), E>,
    ) -> std::result::Result<PeerEntry, E> {
        let _selection = self.state.relay_selection.lock().await;
        self.connect_tcp_peer(peer_spec, TcpPeerDial::Selected { require_relay }, persist)
            .await
    }

    async fn connect_tcp_peer<E: From<OverlayError>>(
        &self,
        peer_spec: &str,
        mode: TcpPeerDial,
        check: impl FnOnce(&PeerEntry) -> std::result::Result<(), E>,
    ) -> std::result::Result<PeerEntry, E> {
        let (addr, pinned_pk_opt) = parse_peer_spec(peer_spec)?;
        self.state.check_router(pinned_pk_opt.as_ref())?;
        let managed = self.state.managed();
        // A private managed router may offer its own return path to a
        // signed-list peer. Ordinary recommendations remain client-only.
        let offer_return_path = pinned_pk_opt.is_some()
            && (!mode.discovered() || self.state.private_router_directory || managed);
        let endpoint = canonical_relay_endpoint(&addr);
        let selected = matches!(mode, TcpPeerDial::Selected { .. });
        let replacement_endpoint =
            (selected && pinned_pk_opt.is_some()).then_some(endpoint.as_str());
        let automatic_probe = mode == TcpPeerDial::SavedRelay || mode.discovered();
        if automatic_probe {
            let key = pinned_pk_opt.ok_or(OverlayError::InvalidPeerAddress)?;
            let no_slot = self.state.outbound_relay_slots.available_permits() == 0
                || (mode.discovered()
                    && self.state.discovered_relay_slots.available_permits() == 0);
            if no_slot && !self.state.outbound_tunnels.lock().await.contains_key(&key) {
                return Err(OverlayError::OutboundRelayLimit.into());
            }
        }

        let negotiate = async {
            let mut stream = self.state.connect_tcp(&addr).await?;
            let reply = perform_bootstrap_client_handshake_full(
                &mut stream,
                self.state.io_timeout,
                managed,
            )
            .await?;
            let descriptor = reply.descriptor;
            self.state
                .check_router_session(&descriptor.hop_x25519_pk, managed)?;
            if self.mesh_restricted() && reply.submission_challenge.is_none() {
                return Err(OverlayError::MeshAccessDenied);
            }
            if let Some(expected_pk) = pinned_pk_opt
                && !bool::from(descriptor.hop_x25519_pk.ct_eq(&expected_pk))
            {
                return Err(OverlayError::BootstrapVerificationFailed);
            }

            let entry = PeerEntry {
                addr,
                hop_x25519_pk: descriptor.hop_x25519_pk,
                relay_capable: descriptor.relay_capable,
            };
            let remote_relay = entry.relay_capable
                && !bool::from(entry.hop_x25519_pk.ct_eq(&self.hop_public_key()));
            if managed && !remote_relay {
                return Err(OverlayError::MeshAccessDenied.into());
            }
            if !matches!(
                mode,
                TcpPeerDial::AnyPeer
                    | TcpPeerDial::Selected {
                        require_relay: false
                    }
            ) && !remote_relay
            {
                return Err(OverlayError::RelayDisabled);
            }
            if !remote_relay {
                return Ok((entry, stream, reply.known_relays, None));
            }

            // Reserve before registering with the relay and hold the key gate until installation.
            let bind_guard = self
                .state
                .relay_bind_gate(entry.hop_x25519_pk)
                .lock_owned()
                .await;
            let slot = self
                .state
                .reserve_outbound_relay(&entry.hop_x25519_pk, mode, replacement_endpoint)
                .await?;
            self.state
                .check_router_session(&entry.hop_x25519_pk, managed)?;
            if self.state.relay_enabled {
                let _ = announce_and_query_relay_directory(
                    &mut stream,
                    &self.state,
                    &entry.hop_x25519_pk,
                    &entry.addr,
                    reply.relay_bind_challenge.filter(|_| offer_return_path),
                )
                .await;
            }
            self.state
                .check_router_session(&entry.hop_x25519_pk, managed)?;
            let mailbox_nonce = perform_client_tunnel_bind(
                &mut stream,
                &self.state.hop_keypair,
                &entry.hop_x25519_pk,
                reply.relay_bind_challenge,
                reply.mailbox_receipts,
                self.state.io_timeout,
            )
            .await?;
            Ok((
                entry,
                stream,
                reply.known_relays,
                Some((bind_guard, mailbox_nonce, slot)),
            ))
        };
        let (entry, stream, known_relays, bind_guard) = if automatic_probe {
            timeout(RELAY_DISCOVERY_TIMEOUT, negotiate)
                .await
                .map_err(|_| OverlayError::TransportTimeout)??
        } else {
            negotiate.await?
        };

        if let Some((_bind_guard, mailbox_nonce, reservation)) = bind_guard {
            let retired = {
                let mut peers = self.state.peers.write().await;
                let mut tunnels = self.state.outbound_tunnels.lock().await;
                // Confirm the slot and persist the pin before removing any
                // live state. No await separates persistence and installation.
                self.state
                    .check_router_session(&entry.hop_x25519_pk, managed)?;
                let (mut slot, previous) = match reservation {
                    OutboundRelayReservation::New(slot) => {
                        check(&entry)?;
                        (slot, None)
                    }
                    OutboundRelayReservation::Existing(key) => {
                        let std::collections::hash_map::Entry::Occupied(old) = tunnels.entry(key)
                        else {
                            return Err(OverlayError::OutboundRelayLimit.into());
                        };
                        if key != entry.hop_x25519_pk && old.get().endpoint != endpoint {
                            return Err(OverlayError::OutboundRelayLimit.into());
                        }
                        check(&entry)?;
                        let previous = old.remove();
                        previous.task.abort();
                        (previous.slot, Some(previous.task))
                    }
                };
                let mut retired = if selected {
                    Self::retire_other_relay_tunnels(
                        &mut peers,
                        &mut tunnels,
                        &endpoint,
                        entry.hop_x25519_pk,
                    )
                } else {
                    Vec::new()
                };
                retired.extend(previous);
                if !mode.discovered() {
                    slot.discovery = None;
                }
                let (sender, pending) = mpsc::channel(MAX_RELAY_FORWARD_JOBS);
                let (live_writer, writer) = watch::channel(Some(sender));
                let activity = Arc::new(AtomicU64::new(0));
                let task = spawn_outbound_relay_tunnel_task(
                    Arc::clone(&self.state),
                    entry.addr.clone(),
                    entry.hop_x25519_pk,
                    stream,
                    mailbox_nonce,
                    pending,
                    live_writer,
                    offer_return_path,
                    Arc::clone(&activity),
                );
                let tunnel = OutboundRelayTunnel {
                    slot,
                    from_directory: mode == TcpPeerDial::DirectoryRelay,
                    activity,
                    endpoint,
                    numeric_addr: numeric_relay_socket(&entry.addr),
                    pinned_session: offer_return_path,
                    writer,
                    task,
                };
                tunnels.insert(entry.hop_x25519_pk, tunnel);
                Self::upsert_peer(&mut peers, &entry);
                retired
            };
            for task in retired {
                let _ = task.await;
            }
            ingest_gossiped_relays(
                &self.state,
                &entry.addr,
                &entry.hop_x25519_pk,
                &known_relays,
            )
            .await;
            self.state
                .check_router_session(&entry.hop_x25519_pk, managed)?;
            self.state.record_tunnel_bind_ack();
            return Ok(entry);
        }

        let mut peers = self.state.peers.write().await;
        self.state.check_router(Some(&entry.hop_x25519_pk))?;
        if self.state.managed() {
            return Err(OverlayError::MeshAccessDenied.into());
        }
        check(&entry)?;
        Self::upsert_peer(&mut peers, &entry);
        Ok(entry)
    }

    /// Withdraw a temporary recommendation without closing a tunnel the user
    /// has since promoted to a persistent pin, or another endpoint for this key.
    pub async fn retire_discovered_relay(&self, hop: &RouteHop) {
        let key = hop.hop_pk;
        let _bind = self.state.relay_bind_gate(key).lock_owned().await;
        let retired = {
            let mut peers = self.state.peers.write().await;
            let mut tunnels = self.state.outbound_tunnels.lock().await;
            let endpoint = canonical_relay_endpoint(&hop.addr);
            if !tunnels.get(&key).is_some_and(|tunnel| {
                tunnel.slot.discovery.is_some() && tunnel.endpoint == endpoint
            }) {
                return;
            }
            peers.retain(|peer| {
                peer.hop_x25519_pk != key || canonical_relay_endpoint(&peer.addr) != endpoint
            });
            tunnels.remove(&key)
        };
        if let Some(tunnel) = retired {
            tunnel.task.abort();
            let _ = tunnel.task.await;
            self.state.tunnel_loss_tx.send_replace(());
        }
    }

    /// Keeps reconnecting a live relay after its endpoint and key have been saved.
    pub async fn keep_relay_for_reconnect(&self, address: &str, key: [u8; 32]) {
        let endpoint = canonical_relay_endpoint(address);
        if let Some(tunnel) = self.state.outbound_tunnels.lock().await.get_mut(&key)
            && tunnel.endpoint == endpoint
        {
            tunnel.slot.discovery = None;
        }
    }

    /// Persist an exact live relay only if its source still matches the review.
    /// The synchronous callback runs before promotion under the tunnel lock.
    /// It must not reacquire that lock. Returns false if the connection changed.
    ///
    /// # Errors
    /// Propagates the caller's policy or storage error without promoting the relay.
    pub async fn keep_live_relay_checked<E>(
        &self,
        hop: &RouteHop,
        confirm_recommendation: bool,
        persist: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<bool, E> {
        let mut tunnels = self.state.outbound_tunnels.lock().await;
        let Some(tunnel) = tunnels.get_mut(&hop.hop_pk) else {
            return Ok(false);
        };
        if !self.mesh_router_allowed(&hop.hop_pk)
            || tunnel.endpoint != canonical_relay_endpoint(&hop.addr)
            || tunnel.temporary_recommendation() != confirm_recommendation
            || tunnel.live_writer().is_none()
        {
            return Ok(false);
        }
        persist()?;
        tunnel.slot.discovery = None;
        Ok(true)
    }

    /// Closes other relay tunnels at an explicitly selected endpoint.
    ///
    /// The replacement must already be installed. Call this after persisting
    /// the operator's pin, while serializing local relay selections.
    pub async fn retire_replaced_relay_tunnels(&self, address: &str, selected_key: [u8; 32]) {
        let endpoint = canonical_relay_endpoint(address);
        let retired = {
            let mut peers = self.state.peers.write().await;
            let mut tunnels = self.state.outbound_tunnels.lock().await;
            let Some(selected) = tunnels
                .get_mut(&selected_key)
                .filter(|tunnel| tunnel.endpoint == endpoint)
            else {
                return;
            };
            selected.slot.discovery = None;
            Self::retire_other_relay_tunnels(&mut peers, &mut tunnels, &endpoint, selected_key)
        };
        for task in retired {
            let _ = task.await;
        }
    }

    fn retire_other_relay_tunnels(
        peers: &mut Vec<PeerEntry>,
        tunnels: &mut HashMap<[u8; 32], OutboundRelayTunnel>,
        endpoint: &str,
        selected_key: [u8; 32],
    ) -> Vec<JoinHandle<()>> {
        peers.retain(|peer| {
            !peer.relay_capable
                || peer.hop_x25519_pk == selected_key
                || canonical_relay_endpoint(&peer.addr) != endpoint
        });
        tunnels
            .extract_if(|key, tunnel| *key != selected_key && tunnel.endpoint == endpoint)
            .map(|(_, tunnel)| {
                tunnel.task.abort();
                tunnel.task
            })
            .collect()
    }

    /// Performs a sealed `"wbg.v0.bootstrap-hello"` key exchange over `quinn` QUIC.
    ///
    /// # Errors
    ///
    /// Returns an error if QUIC is disabled, connection fails, or verification fails.
    pub async fn connect_peer_quic(&self, peer_spec: &str) -> Result<PeerEntry> {
        // Gated profiles currently support authenticated TCP streams only.
        self.state.check_mesh(None)?;
        let endpoint = self
            .state
            .quic_endpoint
            .as_ref()
            .ok_or(OverlayError::Transport("quic endpoint not enabled"))?;
        let (addr_str, pinned_pk_opt) = parse_peer_spec(peer_spec)?;
        self.state.check_router(pinned_pk_opt.as_ref())?;
        let remote_addr: SocketAddr = addr_str
            .parse()
            .map_err(|_| OverlayError::InvalidPeerAddress)?;
        self.state.check_outbound_target(Some(remote_addr))?;

        let connecting = endpoint
            .connect(remote_addr, QUIC_CARRIER_SNI)
            .map_err(|_| OverlayError::Transport("quic connect init failed"))?;
        let conn = timeout(self.state.io_timeout, connecting)
            .await
            .map_err(|_| OverlayError::Transport("quic handshake timeout"))?
            .map_err(|_| OverlayError::Transport("quic handshake failed"))?;

        let (mut send, mut recv) = timeout(self.state.io_timeout, conn.open_bi())
            .await
            .map_err(|_| OverlayError::Transport("quic open_bi timeout"))?
            .map_err(|_| OverlayError::Transport("quic open_bi failed"))?;

        let reply_eph = HopKeyPair::generate()?;
        let mut challenge = [0u8; 16];
        fill_random(&mut challenge)?;
        let hello_env = SealedEnvelope::seal_bootstrap_hello(&BootstrapHello {
            reply_ephemeral_pk: reply_eph.public_key(),
            challenge,
            managed_mesh: false,
        })?;
        write_envelope_frame(&mut send, &hello_env, self.state.io_timeout).await?;
        let _ = send.finish();

        let reply_env = read_client_envelope_frame(&mut recv, self.state.io_timeout).await?;
        let reply = reply_env.open_bootstrap_reply_full(reply_eph.secret_bytes(), &challenge)?;
        if reply.managed_mesh || self.mesh_restricted() {
            return Err(OverlayError::MeshAccessDenied);
        }
        let descriptor = reply.descriptor;

        if let Some(expected_pk) = pinned_pk_opt
            && !bool::from(descriptor.hop_x25519_pk.ct_eq(&expected_pk))
        {
            return Err(OverlayError::BootstrapVerificationFailed);
        }

        self.state.check_router(Some(&descriptor.hop_x25519_pk))?;
        ingest_gossiped_relays(
            &self.state,
            &addr_str,
            &descriptor.hop_x25519_pk,
            &reply.known_relays,
        )
        .await;

        let entry = PeerEntry {
            addr: addr_str,
            hop_x25519_pk: descriptor.hop_x25519_pk,
            relay_capable: descriptor.relay_capable,
        };
        let mut peers = self.state.peers.write().await;
        self.state.check_mesh(None)?;
        self.state.check_router(Some(&entry.hop_x25519_pk))?;
        Self::upsert_peer(&mut peers, &entry);
        Ok(entry)
    }

    fn upsert_peer(peers: &mut Vec<PeerEntry>, entry: &PeerEntry) {
        if let Some(existing) = peers.iter_mut().find(|p| {
            p.addr == entry.addr || bool::from(p.hop_x25519_pk.ct_eq(&entry.hop_x25519_pk))
        }) {
            *existing = entry.clone();
        } else {
            peers.push(entry.clone());
        }
    }

    /// Returns a snapshot of connected/bootstrapped peers.
    pub async fn peers(&self) -> Vec<PeerEntry> {
        self.state.peers.read().await.clone()
    }

    /// Returns the number of known peers.
    pub async fn peer_count(&self) -> usize {
        self.state.peers.read().await.len()
    }

    /// Returns peers whose tracked TCP relay tunnel is active, plus peers without a
    /// persistent tunnel (for example a directly bootstrapped non-relay peer).
    pub async fn available_peers(&self) -> Vec<PeerEntry> {
        let peers = self.state.peers.read().await;
        let tunnels = self.state.outbound_tunnels.lock().await;
        peers
            .iter()
            .filter(|peer| self.mesh_router_allowed(&peer.hop_x25519_pk))
            .filter(|peer| {
                tunnels
                    .get(&peer.hop_x25519_pk)
                    .is_none_or(|tunnel| tunnel.live_writer().is_some())
            })
            .cloned()
            .collect()
    }

    /// Returns currently available relay-capable peers as [`RouteHop`]s.
    pub async fn relay_peers(&self) -> Vec<RouteHop> {
        self.available_peers()
            .await
            .iter()
            .filter(|p| p.relay_capable)
            .map(PeerEntry::to_route_hop)
            .collect()
    }

    /// A peer can advertise relay support without a live TCP tunnel. Only
    /// a bound writer at the exact endpoint can carry a private return path.
    pub async fn has_live_relay_tunnel(&self, hop: &RouteHop) -> bool {
        self.live_relay_recommendation(hop).await.is_some()
    }

    /// Whether the exact live tunnel is a temporary directory recommendation.
    /// Returns None for an unavailable, excluded or mismatched endpoint.
    pub async fn live_relay_recommendation(&self, hop: &RouteHop) -> Option<bool> {
        let tunnels = self.state.outbound_tunnels.lock().await;
        let tunnel = tunnels.get(&hop.hop_pk)?;
        (self.mesh_router_allowed(&hop.hop_pk)
            && tunnel.endpoint == canonical_relay_endpoint(&hop.addr)
            && tunnel.live_writer().is_some())
        .then(|| tunnel.temporary_recommendation())
    }

    // A discovered tunnel can be promoted for reconnect without having been
    // pinned at handshake time. Require a new pinned session in that case.
    async fn require_control_tunnel(&self, peer: &RouteHop) -> Result<()> {
        self.state.check_router(Some(&peer.hop_pk))?;
        let tunnels = self.state.outbound_tunnels.lock().await;
        if !tunnels.get(&peer.hop_pk).is_some_and(|link| {
            link.pinned_session
                && link.slot.discovery.is_none()
                && link.endpoint == canonical_relay_endpoint(&peer.addr)
                && link.live_writer().is_some()
        }) {
            return Err(OverlayError::MeshAccessDenied);
        }
        Ok(())
    }

    /// Returns up to [`MAX_GOSSIPED_RELAYS`] validated `"host:port#<hop_pk_b64url>"` relay specs
    /// known to this node (from connected `relay_capable` peers and bootstrap/directory gossip,
    /// excluding loopback unless this node's listener is loopback).
    /// Private directories return an empty list. Live links remain available via [`Self::relay_peers`].
    pub async fn known_relay_specs(&self) -> Vec<String> {
        collect_known_relay_specs(&self.state, MAX_GOSSIPED_RELAYS).await
    }

    /// Queries up to [`MAX_GOSSIPED_RELAYS`] connected relays concurrently and
    /// returns the updated `"host:port#<hop_pk_b64url>"` list. Private directories skip discovery.
    pub async fn discover_mesh_relays(&self) -> Vec<String> {
        if self.state.private_router_directory || self.mesh_restricted() {
            return Vec::new();
        }
        let local_pk = self.hop_public_key();
        let mut probes = JoinSet::new();
        for target in self
            .relay_peers()
            .await
            .into_iter()
            .filter(|target| target.hop_pk != local_pk)
            .take(MAX_GOSSIPED_RELAYS)
        {
            let state = Arc::clone(&self.state);
            probes.spawn(async move {
                let _ = timeout(
                    RELAY_DISCOVERY_TIMEOUT,
                    query_remote_relay_directory(&state, &target),
                )
                .await;
            });
        }
        while probes.join_next().await.is_some() {}
        self.known_relay_specs().await
    }

    /// Sends a pre-built `SealedEnvelope` over framed TCP (`[len_u32_be | wire_bytes]`).
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Transport`] if connecting or writing the frame fails.
    pub async fn send_raw_envelope(&self, addr: &str, envelope: &SealedEnvelope) -> Result<()> {
        self.state.check_mesh(None)?;
        send_tcp_envelope(addr, envelope, &self.state).await
    }

    /// Sends a pre-built `SealedEnvelope` over a `quinn` QUIC bidirectional stream.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Transport`] if QUIC is disabled or writing fails.
    pub async fn send_raw_envelope_quic(
        &self,
        remote_addr: SocketAddr,
        envelope: &SealedEnvelope,
    ) -> Result<()> {
        if self.state.managed() {
            return Err(OverlayError::MeshAccessDenied);
        }
        self.state.check_outbound_target(Some(remote_addr))?;
        let endpoint = self
            .state
            .quic_endpoint
            .as_ref()
            .ok_or(OverlayError::Transport("quic endpoint not enabled"))?;
        let connecting = endpoint
            .connect(remote_addr, QUIC_CARRIER_SNI)
            .map_err(|_| OverlayError::Transport("quic connect init failed"))?;
        let conn = timeout(self.state.io_timeout, connecting)
            .await
            .map_err(|_| OverlayError::Transport("quic handshake timeout"))?
            .map_err(|_| OverlayError::Transport("quic handshake failed"))?;
        let (mut send, _recv) = timeout(self.state.io_timeout, conn.open_bi())
            .await
            .map_err(|_| OverlayError::Transport("quic open_bi timeout"))?
            .map_err(|_| OverlayError::Transport("quic open_bi failed"))?;
        write_envelope_frame(&mut send, envelope, self.state.io_timeout).await?;
        let _ = send.finish();
        // Wait briefly for peer stream finish/close so `conn` isn't dropped mid-flight.
        let _ = timeout(Duration::from_millis(250), send.stopped()).await;
        Ok(())
    }

    /// Pushes an `AppMessage` along an explicit multi-hop `RouteHop` slice.
    ///
    /// # Errors
    ///
    /// Returns an error if sealing or socket delivery fails.
    pub async fn send_message_hops(&self, hops: &[RouteHop], message: AppMessage) -> Result<()> {
        self.send_message_hops_with_return(hops, None, message)
            .await
    }

    /// Pushes an `AppMessage` along `hops` attaching an optional `ReplyRoute`.
    ///
    /// # Errors
    ///
    /// Returns an error if sealing or socket delivery fails.
    pub async fn send_message_hops_with_return(
        &self,
        hops: &[RouteHop],
        return_route: Option<ReplyRoute>,
        message: AppMessage,
    ) -> Result<()> {
        let packet = OverlayPacket::Message {
            return_route,
            message,
        };
        send_packet_along_hops(hops, None, &packet, &self.state).await
    }

    /// Pushes an `AppMessage` over `safety` (or node default `SafetyRoute`) + `dest` `PrivateRoute`.
    ///
    /// # Errors
    ///
    /// Returns an error if route composition, sealing, or socket delivery fails.
    pub async fn send_message_route(
        &self,
        safety: Option<&SafetyRoute>,
        dest: &PrivateRoute,
        message: AppMessage,
    ) -> Result<()> {
        self.send_message_route_report(safety, dest, message)
            .await
            .map(|_| ())
    }

    /// Returns true only when the destination relay confirmed persistence
    /// of this exact encrypted DM attempt. A live handoff skips storage.
    ///
    /// # Errors
    /// Returns a transport, sealing or route composition error.
    pub async fn send_message_route_report(
        &self,
        safety: Option<&SafetyRoute>,
        dest: &PrivateRoute,
        message: AppMessage,
    ) -> Result<bool> {
        let default_safety = self.state.default_safety_route.read().await.clone();
        let active_safety = safety.or(default_safety.as_ref());
        let hops = compose_route_hops(active_safety, dest)?;
        let packet = OverlayPacket::Message {
            return_route: None,
            message,
        };
        if let Some(stored) =
            storage_report::send(&self.state, &hops, dest.route_id, &packet).await?
        {
            return Ok(stored);
        }
        send_packet_along_hops(&hops, Some(dest.route_id), &packet, &self.state).await?;
        Ok(false)
    }

    /// Executes a direct 1-hop `AppCall` RPC over a single TCP stream using an ephemeral
    /// sealed return key (`ReplyRoute::StreamEphemeral`), requiring zero inbound dialback.
    ///
    /// A 64 KiB (`65_536` B + 16 B tag) encrypted chunk in `BlockPutChunk` or `BlockGetChunk`
    /// transfers inside a single `131_072`-byte `SealedEnvelope` bucket.
    ///
    /// # Errors
    ///
    /// Returns an error if TCP delivery, `SealedEnvelope` verification, or RPC correlation fails.
    pub async fn call_direct(&self, peer: &RouteHop, request: AppCall) -> Result<AppReply> {
        let control = matches!(request, AppCall::RouterControl { .. });
        if control {
            self.require_control_tunnel(peer).await?;
        }
        let call_id = OverlayPacket::random_call_id()?;
        let reply_eph = HopKeyPair::generate()?;
        let packet = OverlayPacket::Call {
            call_id,
            reply_to: Some(ReplyRoute::StreamEphemeral {
                reply_pk: reply_eph.public_key(),
            }),
            request,
        };
        let payload_bytes = packet.to_bytes()?;
        let outbound_env =
            build_onion_envelope_with_route_id(std::slice::from_ref(peer), None, &payload_bytes)?;

        let mut stream = self.state.submission_stream(peer).await?;
        if control {
            self.require_control_tunnel(peer).await?;
        }

        write_envelope_frame(&mut stream, &outbound_env, self.state.io_timeout).await?;

        let reply_env = read_client_envelope_frame(&mut stream, self.state.rpc_timeout).await?;
        self.state.check_router(Some(&peer.hop_pk))?;
        let reply_bytes = reply_env.open_with_x25519(reply_eph.secret_bytes())?;
        let decoded = OverlayPacket::from_bytes(&reply_bytes)?;
        match decoded {
            OverlayPacket::Reply {
                call_id: rx_id,
                response,
            } if rx_id == call_id => Ok(response),
            _ => Err(OverlayError::AuthenticationFailed),
        }
    }

    /// Replace local approvals for return paths. This never dials or advertises
    /// a pin. Withdrawal also applies to already connected routers.
    pub async fn set_inbound_router_pins(&self, mut pins: Vec<RouteHop>) {
        let mut current = self.state.inbound_router_pins.write().await;
        let policy = self.state.mesh_access.borrow();
        pins.retain(|hop| policy.permits_router_pin(&hop.hop_pk));
        if *current == pins {
            return;
        }
        *current = pins;
        drop(current);
        self.state.forwarding_changed.notify_waiters();
    }

    /// Sample the live maps, including links opened before the first query.
    /// Count a peer connected in both directions once, active in either.
    pub async fn router_activity(&self) -> RouterActivity {
        let mut peers = HashMap::new();
        let mut reconnecting_tunnels = 0;
        let uptime_seconds = self.state.started.elapsed().as_secs();
        let age = |event: &AtomicU64| {
            event
                .load(Ordering::Relaxed)
                .checked_sub(1)
                .map(|at| uptime_seconds.saturating_sub(at))
        };
        let active = |event: &AtomicU64| age(event).is_some_and(|s| s < ACTIVE_PEER_SECONDS);
        for (key, link) in self.state.tunnel_senders.lock().await.iter() {
            if !link.sender.is_closed() && self.mesh_allows(key) {
                peers.insert(*key, active(&link.activity));
            }
        }
        let inbound_tunnels = peers.len();
        for (key, link) in self.state.outbound_tunnels.lock().await.iter() {
            if !self.mesh_router_allowed(key) {
                continue;
            }
            if link.live_writer().is_some() {
                *peers.entry(*key).or_default() |= active(&link.activity);
            } else if !link.task.is_finished() {
                reconnecting_tunnels += 1;
            }
        }
        let active_peers = peers.values().filter(|&&active| active).count();
        RouterActivity {
            uptime_seconds,
            active_window_seconds: ACTIVE_PEER_SECONDS,
            active_peers,
            idle_peers: peers.len() - active_peers,
            inbound_tunnels,
            last_inbound_bind_seconds_ago: age(&self.state.last_inbound_bind),
            last_outbound_bind_seconds_ago: age(&self.state.last_outbound_bind),
            last_tunnel_write_seconds_ago: age(&self.state.last_tunnel_write),
            reconnecting_tunnels,
            reconnect_attempts_since_start: self.state.reconnect_attempts.load(Ordering::Relaxed),
        }
    }

    /// Check the local forwarding policy for a previously observed inbound
    /// router. Makes no connection and does not grant permission.
    pub async fn inbound_router_approved(&self, hop: &RouteHop) -> bool {
        let Some(addr) = numeric_relay_socket(&hop.addr) else {
            return false;
        };
        self.state.inbound_router_allowed(addr, &hop.hop_pk).await
    }

    /// Router roles proven on live streams, including those awaiting approval.
    /// This is operator-local information, never a list of dialing candidates.
    pub async fn inbound_router_links(&self) -> Vec<RouteHop> {
        let senders = self.state.tunnel_senders.lock().await;
        senders
            .iter()
            .filter_map(|(key, tunnel)| {
                let (addr, writer) = tunnel.router.as_ref()?;
                (!writer.is_closed() && self.mesh_router_allowed(key))
                    .then(|| RouteHop::new(addr.to_string(), *key))
            })
            .collect()
    }

    /// Connected routers that did not bind their role to this session.
    /// They cannot be approved for incoming forwarding.
    pub async fn legacy_router_links(&self) -> Vec<RouteHop> {
        self.state
            .tunnel_senders
            .lock()
            .await
            .iter()
            .filter_map(|(key, tunnel)| {
                let addr = tunnel.legacy_router?;
                (!tunnel.sender.is_closed()
                    && !self.state.managed()
                    && self.mesh_router_allowed(key))
                .then(|| RouteHop::new(addr.to_string(), *key))
            })
            .collect()
    }

    /// Checks for a matching endpoint and key or an approved bound router
    /// session. The relay rechecks its live writer when forwarding.
    pub async fn relay_can_forward(&self, safety: &RouteHop, next_hop: &RouteHop) -> bool {
        self.relay_forward_status(safety, next_hop, false).await == ForwardingStatus::Available
    }

    /// Verify a signed middle candidate over existing links. The client only
    /// connects to its own live first router, never to a suggested endpoint.
    pub async fn relay_can_forward_via(
        &self,
        first: &RouteHop,
        middle: &RouteHop,
        entry: &RouteHop,
    ) -> bool {
        let keys = [
            self.hop_public_key(),
            first.hop_pk,
            middle.hop_pk,
            entry.hop_pk,
        ];
        if keys
            .iter()
            .enumerate()
            .any(|(i, key)| keys[..i].contains(key))
            || !self.relay_peers().await.contains(first)
        {
            return false;
        }
        matches!(
            timeout(
                Duration::from_secs(2),
                storage_report::probe(&self.state, first, middle, entry)
            )
            .await,
            Ok(Ok(true))
        )
    }

    /// The optional wait is for background retries only. A pre-upgrade
    /// router's affirmative response still describes a usable outbound path.
    pub async fn relay_forward_status(
        &self,
        safety: &RouteHop,
        next_hop: &RouteHop,
        wait: bool,
    ) -> ForwardingStatus {
        if !self.mesh_router_allowed(&next_hop.hop_pk) {
            return ForwardingStatus::NoRoute;
        }
        let extra = if wait {
            RELAY_FORWARD_WAIT
        } else {
            Duration::ZERO
        };
        match timeout(
            RELAY_FORWARD_CHECK_TIMEOUT + extra,
            self.call_direct(
                safety,
                AppCall::RelayForwardCheck {
                    next_hop: next_hop.clone(),
                    wait,
                },
            ),
        )
        .await
        {
            Ok(Ok(AppReply::RelayForwardStatus {
                available: true, ..
            })) => ForwardingStatus::Available,
            Ok(Ok(AppReply::RelayForwardStatus {
                available: false,
                status: None,
            })) => ForwardingStatus::UpdateLocal,
            Ok(Ok(AppReply::RelayForwardStatus {
                status: Some(status),
                ..
            })) if status != ForwardingStatus::Available => status,
            Err(_) => ForwardingStatus::Timeout,
            _ => ForwardingStatus::NoRoute,
        }
    }

    /// Executes a correlated `AppCall` RPC across a multi-hop `RouteHop` slice,
    /// routing the `AppReply` back along `reply_route` (e.g. a multi-hop `PrivateRoute`).
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::RpcTimeout`] or transport errors if delivery or response fails.
    pub async fn call_hops(
        &self,
        hops: &[RouteHop],
        reply_route: ReplyRoute,
        request: AppCall,
    ) -> Result<AppReply> {
        let call_id = OverlayPacket::random_call_id()?;
        let (tx, rx) = oneshot::channel();
        self.state.pending_calls.lock().await.insert(call_id, tx);

        let packet = OverlayPacket::Call {
            call_id,
            reply_to: Some(reply_route),
            request,
        };

        if let Err(err) = send_packet_along_hops(hops, None, &packet, &self.state).await {
            self.state.pending_calls.lock().await.remove(&call_id);
            return Err(err);
        }

        if let Ok(Ok(reply)) = timeout(self.state.rpc_timeout, rx).await {
            Ok(reply)
        } else {
            self.state.pending_calls.lock().await.remove(&call_id);
            Err(OverlayError::RpcTimeout)
        }
    }

    /// Executes a correlated `AppCall` RPC over `safety` + `dest` `PrivateRoute`,
    /// routing the sealed `AppReply` back via `reply_route`.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::RpcTimeout`] or transport errors if delivery or response fails.
    pub async fn call_route(
        &self,
        safety: Option<&SafetyRoute>,
        dest: &PrivateRoute,
        reply_route: ReplyRoute,
        request: AppCall,
    ) -> Result<AppReply> {
        let default_safety = self.state.default_safety_route.read().await.clone();
        let active_safety = safety.or(default_safety.as_ref());
        let hops = compose_route_hops(active_safety, dest)?;

        let call_id = OverlayPacket::random_call_id()?;
        let (tx, rx) = oneshot::channel();
        self.state.pending_calls.lock().await.insert(call_id, tx);

        let packet = OverlayPacket::Call {
            call_id,
            reply_to: Some(reply_route),
            request,
        };

        if let Err(err) =
            send_packet_along_hops(&hops, Some(dest.route_id), &packet, &self.state).await
        {
            self.state.pending_calls.lock().await.remove(&call_id);
            return Err(err);
        }

        if let Ok(Ok(reply)) = timeout(self.state.rpc_timeout, rx).await {
            Ok(reply)
        } else {
            self.state.pending_calls.lock().await.remove(&call_id);
            Err(OverlayError::RpcTimeout)
        }
    }

    /// Close forwarding admission and stop only a quiet node. All locks are
    /// nonblocking so a busy connection, mailbox or queue defers the update.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn shutdown_if_idle(&self) -> bool {
        let state = &self.state;
        let (Ok(mut window), Ok(peers), Ok(tunnels), Ok(queue), Ok(calls), Ok(mut mail)) = (
            state.forward_window.try_lock(),
            state.tunnel_senders.try_lock(),
            state.outbound_tunnels.try_lock(),
            state.inbound_queue.try_lock(),
            state.pending_calls.try_lock(),
            state.tunnel_mailboxes.try_lock(),
        ) else {
            return false;
        };
        let uptime = state.started.elapsed().as_secs();
        let recent = |event: &AtomicU64| {
            event
                .load(Ordering::Relaxed)
                .checked_sub(1)
                .is_some_and(|at| uptime.saturating_sub(at) < ACTIVE_PEER_SECONDS)
        };
        if window.draining
            || Arc::strong_count(&window.activity) != 1
            || peers.values().any(|peer| !peer.sender.is_closed())
            || tunnels.values().any(|link| recent(&link.activity))
            || !queue.is_empty()
            || !calls.is_empty()
            || recent(&state.last_inbound_bind)
            || recent(&state.last_tunnel_write)
            || recent(&state.last_local_packet)
            || mail.maintenance(std::time::SystemTime::now()).0 != 0
        {
            return false;
        }
        window.draining = state.relay_enabled;
        self.shutdown();
        true
    }

    /// Gracefully stops background listener loops and outbound relay tunnels on this node.
    pub fn shutdown(&self) {
        let _ = self.state.shutdown_tx.send(true);
        if let Some(ep) = &self.state.quic_endpoint {
            ep.close(0u32.into(), b"shutdown");
        }
    }
}

fn spawn_tcp_accept_loop(
    state: Arc<NodeState>,
    listener: TcpListener,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer_addr)) => {
                            let peer_ip = peer_addr.ip().to_canonical();
                            let Some(ip_guard) = state.ip_limiter.try_acquire(peer_ip) else {
                                state.dropped_rate_limited.fetch_add(1, Ordering::SeqCst);
                                drop(stream);
                                continue;
                            };
                            let conn_state = Arc::clone(&state);
                            let mut conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _ip_guard = ip_guard;
                                let (mut reader, writer) = stream.into_split();
                                let writer_mutex = Arc::new(Mutex::new(writer));
                                tokio::select! {
                                    biased;
                                    _ = conn_shutdown.changed() => {}
                                    _ = process_inbound_stream(
                                        &conn_state,
                                        &mut reader,
                                        &writer_mutex,
                                        Some(peer_ip),
                                        None,
                                        None,
                                        true,
                                    ) => {}
                                }
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });
}

fn spawn_quic_accept_loop(
    state: Arc<NodeState>,
    endpoint: Endpoint,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                incoming_opt = endpoint.accept() => {
                    let Some(incoming) = incoming_opt else {
                        break;
                    };
                    if state.managed() {
                        incoming.refuse();
                        continue;
                    }
                    let peer_ip = incoming.remote_address().ip().to_canonical();
                    let Some(ip_guard) = state.ip_limiter.try_acquire(peer_ip) else {
                        state.dropped_rate_limited.fetch_add(1, Ordering::SeqCst);
                        incoming.refuse();
                        continue;
                    };
                    let conn_state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _ip_guard = ip_guard;
                        let Ok(Ok(conn)) = timeout(conn_state.io_timeout, incoming).await else {
                            return;
                        };
                        while let Ok((send, mut recv)) = conn.accept_bi().await {
                            if conn_state.managed() {
                                break;
                            }
                            let stream_state = Arc::clone(&conn_state);
                            let conn_handle = conn.clone();
                            tokio::spawn(async move {
                                let writer_mutex = Arc::new(Mutex::new(send));
                                if process_inbound_stream(
                                    &stream_state,
                                    &mut recv,
                                    &writer_mutex,
                                    Some(peer_ip),
                                    None,
                                    None,
                                    false,
                                )
                                .await
                                .is_err()
                                {
                                    conn_handle.close(1u32.into(), b"invalid_envelope");
                                } else {
                                    let mut guard = writer_mutex.lock().await;
                                    let _ = guard.finish();
                                }
                            });
                        }
                    });
                }
            }
        }
    });
}

enum VerifiedFrame {
    CleanEof,
    Bootstrap(BootstrapHello),
    Onion(PeelOutcome),
}

struct PendingRelayBind {
    challenge: [u8; 16],
    expires_at: Instant,
}

impl PendingRelayBind {
    fn issue() -> Result<Self> {
        let mut challenge = [0u8; 16];
        fill_random(&mut challenge)?;
        Ok(Self {
            challenge,
            expires_at: Instant::now() + RELAY_BIND_CHALLENGE_TTL,
        })
    }

    fn consume(pending: &mut Option<Self>, provided: &[u8; 16], now: Instant) -> bool {
        pending.take().is_some_and(|grant| {
            now < grant.expires_at && bool::from(grant.challenge.ct_eq(provided))
        })
    }
}

#[cfg(test)]
#[test]
fn relay_bind_challenge_is_stream_scoped_single_use_and_expires() {
    let issued_at = Instant::now();
    let expires_at = issued_at + RELAY_BIND_CHALLENGE_TTL;
    let challenge = [1; 16];
    let grant = || {
        Some(PendingRelayBind {
            challenge,
            expires_at,
        })
    };
    let mut issued = grant();
    assert!(PendingRelayBind::consume(
        &mut issued,
        &challenge,
        issued_at
    ));
    assert!(!PendingRelayBind::consume(
        &mut issued,
        &challenge,
        issued_at
    ));

    let mut another_stream = Some(PendingRelayBind {
        challenge: [2; 16],
        expires_at,
    });
    assert!(!PendingRelayBind::consume(
        &mut another_stream,
        &challenge,
        issued_at
    ));
    assert!(!PendingRelayBind::consume(
        &mut grant(),
        &challenge,
        expires_at
    ));
}

/// Hard Ingress Security Gate shared across TCP and QUIC streams.
///
/// Immediately increments `dropped_invalid_frames` and aborts the connection if:
/// 1. A partial frame is truncated (`1..3` length bytes or partial body),
/// 2. Incoming frame length is NOT an exact member of [`ENVELOPE_BUCKETS`],
/// 3. The first 4 bytes are NOT `b"WBG0"` or `bucket_code` mismatches frame length,
/// 4. Outer AEAD authentication fails for both `node_hop_sk` and `"wbg.v0.bootstrap-hello"`.
async fn read_hard_gated_frame<R: AsyncRead + Unpin>(
    state: &NodeState,
    reader: &mut R,
    idle_timeout: Option<Duration>,
) -> Result<VerifiedFrame> {
    let mut len_buf = [0u8; 4];

    // An idle accepted stream closes at a frame boundary, like a clean EOF.
    let first_byte = reader.read(&mut len_buf[0..1]);
    let first_read = if let Some(deadline) = idle_timeout {
        let Ok(result) = timeout(deadline, first_byte).await else {
            return Ok(VerifiedFrame::CleanEof);
        };
        result
    } else {
        first_byte.await
    };
    match first_read {
        Ok(0) | Err(_) => return Ok(VerifiedFrame::CleanEof),
        Ok(_) => {}
    }

    let Ok(Ok(_)) = timeout(state.io_timeout, reader.read_exact(&mut len_buf[1..4])).await else {
        state.dropped_invalid_frames.fetch_add(1, Ordering::SeqCst);
        return Err(OverlayError::InvalidBucketLength(1));
    };

    let frame_len = u32::from_be_bytes(len_buf) as usize;
    let Some(expected_bucket_code) = ENVELOPE_BUCKETS.iter().position(|&b| b == frame_len) else {
        state.dropped_invalid_frames.fetch_add(1, Ordering::SeqCst);
        return Err(OverlayError::InvalidBucketLength(frame_len));
    };

    let mut prefix = [0u8; 5];
    let Ok(Ok(_)) = timeout(state.io_timeout, reader.read_exact(&mut prefix)).await else {
        state.dropped_invalid_frames.fetch_add(1, Ordering::SeqCst);
        return Err(OverlayError::InvalidMagic);
    };

    if prefix[0..4] != SUITE_TAG || usize::from(prefix[4]) != expected_bucket_code {
        state.dropped_invalid_frames.fetch_add(1, Ordering::SeqCst);
        return Err(OverlayError::InvalidMagic);
    }

    let mut wire_bytes = vec![0u8; frame_len];
    wire_bytes[0..5].copy_from_slice(&prefix);
    let Ok(Ok(_)) = timeout(state.io_timeout, reader.read_exact(&mut wire_bytes[5..])).await else {
        state.dropped_invalid_frames.fetch_add(1, Ordering::SeqCst);
        return Err(OverlayError::InvalidBucketLength(frame_len));
    };

    let Ok(envelope) = SealedEnvelope::from_wire_bytes(wire_bytes) else {
        state.dropped_invalid_frames.fetch_add(1, Ordering::SeqCst);
        return Err(OverlayError::InvalidMagic);
    };

    if let Ok(outcome) = peel_onion_layer(state.hop_keypair.secret_bytes(), &envelope) {
        return Ok(VerifiedFrame::Onion(outcome));
    }

    if envelope.bucket_code() == 0
        && let Ok(hello) = envelope.open_bootstrap_hello()
    {
        return Ok(VerifiedFrame::Bootstrap(hello));
    }

    state.dropped_invalid_frames.fetch_add(1, Ordering::SeqCst);
    Err(OverlayError::AuthenticationFailed)
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct BoundInboundTunnel {
    hop_pk: [u8; 32],
    activity: Arc<AtomicU64>,
    id: u64,
    bind_nonce: [u8; 16],
    receipts: mpsc::Sender<[u8; 16]>,
    writer: AbortOnDrop,
}

async fn cleanup_bound_tunnel(state: &NodeState, bound: Option<BoundInboundTunnel>) {
    if let Some(bound) = bound {
        drop(bound.writer);
        let mut senders = state.tunnel_senders.lock().await;
        if senders
            .get(&bound.hop_pk)
            .is_some_and(|writer| writer.id == bound.id)
        {
            senders.remove(&bound.hop_pk);
        }
    }
}

async fn handle_inbound_tunnel_bind<W>(
    state: &Arc<NodeState>,
    writer_mutex: &Arc<Mutex<W>>,
    bound_tunnel: &mut Option<BoundInboundTunnel>,
    client_hop_pk: [u8; 32],
    challenge: [u8; 16],
    mailbox_receipts: bool,
    announcement: Option<(SocketAddr, bool)>,
) -> Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    if !state.relay_enabled {
        state
            .dropped_disallowed_relays
            .fetch_add(1, Ordering::SeqCst);
        return Err(OverlayError::RelayDisabled);
    }

    state.check_binding(&client_hop_pk, announcement)?;
    let router_addr = announcement
        .filter(|(_, current)| *current)
        .map(|(addr, _)| addr);
    let ack_env = seal_tunnel_keepalive(&client_hop_pk, &challenge)?;
    write_envelope_frame_shared(writer_mutex, &ack_env, state.io_timeout).await?;
    let (tx, mut rx) = mpsc::channel::<LiveDelivery>(TUNNEL_CHANNEL_CAPACITY);
    let (forward_tx, mut forwards) = mpsc::channel::<PendingRelayForward>(MAX_RELAY_FORWARD_JOBS);
    let (receipt_tx, mut receipt_rx) = mpsc::channel(1);
    let conn_id = state.next_tunnel_conn_id.fetch_add(1, Ordering::SeqCst);
    let writer_clone = Arc::clone(writer_mutex);
    let state_clone = Arc::clone(state);
    let io_timeout = state.io_timeout;
    let mut senders = state.tunnel_senders.lock().await;
    state.check_binding(&client_hop_pk, announcement)?;
    let activity = Arc::new(AtomicU64::new(0));
    let written = Arc::clone(&activity);
    let writer_task = tokio::spawn(async move {
        let receipts = mailbox_receipts.then_some((&mut receipt_rx, challenge));
        let mut undelivered = Vec::new();
        if flush_tunnel_mailbox(
            &state_clone,
            &writer_clone,
            client_hop_pk,
            conn_id,
            receipts,
            &written,
        )
        .await
        .is_ok()
        {
            loop {
                tokio::select! {
                    message = rx.recv() => {
                        let Some((env, activity)) = message else { break };
                        if !state_clone.device_allowed(&client_hop_pk)
                            || (state_clone.managed() && router_addr.is_some()) {
                            break;
                        }
                        if write_envelope_frame_shared(&writer_clone, &env, io_timeout).await.is_err() {
                            undelivered.push((env, activity));
                            break;
                        }
                        state_clone.record_tunnel_write(&written, &env, false);
                    }
                    Some(job) = forwards.recv(), if router_addr.is_some() => {
                        // Transit frames retain the shared forwarding permit and
                        // must never be stored in a router's client mailbox.
                        let Some(addr) = router_addr else { continue };
                        let mut writer = writer_clone.lock().await;
                        let current = state_clone.tunnel_senders.lock().await
                            .get(&client_hop_pk).is_some_and(|link| link.id == conn_id);
                        if !current || !state_clone.inbound_router_allowed(addr, &client_hop_pk).await {
                            continue;
                        }
                        if write_envelope_frame(&mut *writer, &job.envelope, io_timeout).await.is_err() {
                            break;
                        }
                        state_clone.record_tunnel_write(&written, &job.envelope, false);
                    }
                }
            }
        }
        rx.close();
        while let Some(env) = rx.recv().await {
            undelivered.push(env);
        }
        if !undelivered.is_empty() && state_clone.device_allowed(&client_hop_pk) {
            let (envelopes, _activity): (Vec<_>, Vec<_>) = undelivered.into_iter().unzip();
            state_clone
                .tunnel_mailboxes
                .lock()
                .await
                .enqueue_batch(client_hop_pk, envelopes);
        }
        let _ = writer_clone.lock().await.shutdown().await;
    });

    if let Some(previous) = senders.insert(
        client_hop_pk,
        ActiveTunnelWriter {
            id: conn_id,
            activity: Arc::clone(&activity),
            sender: tx,
            router: router_addr.map(|addr| (addr, forward_tx)),
            legacy_router: announcement
                .filter(|(_, current)| !current)
                .map(|(addr, _)| addr),
            abort: writer_task.abort_handle(),
        },
    ) {
        previous.abort.abort();
    }
    state.mark(&state.last_inbound_bind);
    if announcement.is_some() {
        state.forwarding_changed.notify_waiters();
    }
    *bound_tunnel = Some(BoundInboundTunnel {
        hop_pk: client_hop_pk,
        activity,
        id: conn_id,
        bind_nonce: challenge,
        receipts: receipt_tx,
        writer: AbortOnDrop(writer_task),
    });
    Ok(())
}

async fn flush_tunnel_mailbox<W: AsyncWrite + Unpin>(
    state: &Arc<NodeState>,
    writer: &Arc<Mutex<W>>,
    target: [u8; 32],
    conn_id: u64,
    receipts: Option<(&mut mpsc::Receiver<[u8; 16]>, [u8; 16])>,
    activity: &AtomicU64,
) -> Result<()> {
    if !state.device_allowed(&target) {
        return Ok(());
    }
    let Some(end) = state.tunnel_mailboxes.lock().await.batch_end(&target) else {
        return Ok(());
    };
    let mut after = 0;
    // A marker promises contiguous frames. Wait before the marker, never
    // inside the promised window or while holding a socket or mailbox lock.
    let window_size = if state.read_pacer.is_some() {
        1
    } else {
        MAILBOX_WINDOW_FRAMES
    };
    loop {
        let _window_slots = timeout(
            state.io_timeout,
            Arc::clone(&state.mailbox_slots).acquire_many_owned(u32::from(window_size)),
        )
        .await
        .map_err(|_| OverlayError::Transport("mailbox forwarding budget busy"))?
        .map_err(|_| OverlayError::Transport("mailbox forwarding stopped"))?;
        let window = state.tunnel_mailboxes.lock().await.batch_window(
            &target,
            after,
            end,
            usize::from(window_size),
        );
        if window.is_empty() {
            break;
        }
        if !state.admit_read(&window[0].1).await {
            // The batch remains unacknowledged for the next connection.
            return Err(OverlayError::Transport(RELAY_READ_BUSY));
        }
        let mut stream = writer.lock().await;
        if !state.device_allowed(&target)
            || !state
                .tunnel_senders
                .lock()
                .await
                .get(&target)
                .is_some_and(|link| link.id == conn_id)
        {
            return Err(OverlayError::MeshAccessDenied);
        }
        if let Some((_, bind_nonce)) = &receipts {
            let frames = u8::try_from(window.len())
                .map_err(|_| OverlayError::Transport("invalid mailbox window size"))?;
            let marker = seal_tunnel_mailbox_window(&target, *bind_nonce, frames)?;
            write_envelope_frame(&mut *stream, &marker, state.io_timeout).await?;
        }
        for (seq, envelope) in window {
            write_envelope_frame(&mut *stream, &envelope, state.io_timeout).await?;
            state.record_tunnel_write(activity, &envelope, true);
            after = seq;
        }
    }
    let requires_receipt = receipts.is_some();
    if let Some((receipts, bind_nonce)) = receipts {
        let mut nonce = [0; 16];
        fill_random(&mut nonce)?;
        let marker = seal_tunnel_mailbox_receipt(&target, nonce, bind_nonce)?;
        write_envelope_frame_shared(writer, &marker, state.io_timeout).await?;
        let acknowledged = timeout(state.io_timeout, async {
            while let Some(received) = receipts.recv().await {
                if bool::from(received.ct_eq(&nonce)) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        if !acknowledged {
            return Err(OverlayError::Transport("tunnel mailbox receipt missing"));
        }
    }
    let store = Arc::clone(&state.tunnel_mailboxes).lock_owned().await;
    let current = state
        .tunnel_senders
        .lock()
        .await
        .get(&target)
        .is_some_and(|writer| writer.id == conn_id);
    if !current {
        return Ok(());
    }
    // A replacement writer waits on the mailbox. Other live tunnels remain free during compaction.
    let disk_backed = store.disk_backed();
    let state = Arc::clone(state);
    let acknowledge = move || {
        let mut store = store;
        let removed = store.acknowledge_through(&target, after);
        // Legacy clients reclaim mail on write without confirming collection.
        if requires_receipt {
            let mut traffic = state.traffic();
            traffic.mailbox_collected = traffic.mailbox_collected.saturating_add(removed);
        }
    };
    if disk_backed {
        tokio::task::spawn_blocking(acknowledge)
            .await
            .map_err(|_| OverlayError::Transport("mailbox cleanup failed"))?;
    } else {
        acknowledge();
    }
    Ok(())
}
async fn send_bootstrap_reply<W: AsyncWrite + Unpin>(
    state: &NodeState,
    writer_mutex: &Arc<Mutex<W>>,
    hello: BootstrapHello,
    relay_bind_challenge: Option<[u8; 16]>,
    submission_challenge: Option<[u8; 16]>,
) -> Result<()> {
    state.bootstrap_handshakes.fetch_add(1, Ordering::SeqCst);
    let known_relays = if state.relay_enabled {
        collect_known_relay_specs(state, MAX_GOSSIPED_RELAYS).await
    } else {
        Vec::new()
    };
    let mut reply = BootstrapReply {
        descriptor: NodePublicDescriptor {
            hop_x25519_pk: state.hop_keypair.public_key(),
            relay_capable: state.relay_enabled,
        },
        challenge: hello.challenge,
        hop_proof: [0; 32],
        relay_bind_challenge,
        submission_challenge,
        managed_mesh: hello.managed_mesh,
        mailbox_receipts: relay_bind_challenge.is_some(),
        known_relays,
    };
    reply.prove_hop_key(&state.hop_keypair, &hello.reply_ephemeral_pk)?;
    let sealed_reply = SealedEnvelope::seal_bootstrap_reply(&hello.reply_ephemeral_pk, &reply)?;
    write_envelope_frame_shared(writer_mutex, &sealed_reply, state.io_timeout).await
}

// The proof is data, never another frame to dispatch. In particular, no
// valid or malformed check can register a writer, flush or acknowledge mail.
async fn mailbox_activity_reply(
    state: &NodeState,
    pending: &mut Option<PendingRelayBind>,
    proof: &SealedEnvelope,
    copy: bool,
) -> Result<SealedEnvelope> {
    let PeelOutcome::TunnelBind {
        client_hop_pk,
        challenge,
        relay_challenge,
        mailbox_receipts: false,
    } = peel_onion_layer(state.hop_keypair.secret_bytes(), proof)?
    else {
        return Err(OverlayError::AuthenticationFailed);
    };
    if !PendingRelayBind::consume(pending, &relay_challenge, Instant::now()) {
        return Err(OverlayError::AuthenticationFailed);
    }
    state.check_binding(&client_hop_pk, None)?;
    if copy {
        let (waiting, frames) = state
            .tunnel_mailboxes
            .lock()
            .await
            .sealed_copy(&client_hop_pk)
            .ok_or(OverlayError::Transport("mailbox activity unavailable"))?;
        let reply =
            crate::onion::seal_mailbox_copy_reply(&client_hop_pk, challenge, waiting, frames)?;
        // Charge the padded reply to the operator. Do not hold a mailbox lock
        // during pacing and recheck device access before sending.
        if !state.admit_read(&reply).await {
            return Err(OverlayError::Transport(RELAY_READ_BUSY));
        }
        state.check_binding(&client_hop_pk, None)?;
        return Ok(reply);
    }
    let waiting = state
        .tunnel_mailboxes
        .lock()
        .await
        .activity_waiting(&client_hop_pk)
        .ok_or(OverlayError::Transport("mailbox activity unavailable"))?;
    state.check_binding(&client_hop_pk, None)?;
    crate::onion::seal_mailbox_activity(&client_hop_pk, challenge, waiting)
}

async fn process_inbound_stream<R, W>(
    state: &Arc<NodeState>,
    reader: &mut R,
    writer_mutex: &Arc<Mutex<W>>,
    peer_ip: Option<IpAddr>,
    outbound_mailbox: Option<(&[u8; 32], &[u8; 16])>,
    outbound_activity: Option<&AtomicU64>,
    mut fresh_control_stream: bool,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut bound_tunnel: Option<BoundInboundTunnel> = None;
    let mut pending_bind = None;
    let mut pending_submission = None;
    let mut submission_key = None;
    let accepts_check =
        fresh_control_stream && state.allow_mailbox_checks && peer_ip.is_some_and(mailbox_check_ip);
    let mut frames_seen = 0u8;
    let mut access = state.mesh_access.subscribe();
    let initial_access = access.borrow().clone();
    let mut announced_router: Option<(RouteHop, bool)> = None;
    let mut rate_window = RateWindow::new(state.max_frames_per_sec_per_conn);
    let mut link_budget = state.link_forward_limit.map(ForwardBudget::new);

    let result = async {
        loop {
            let idle_timeout = peer_ip.map(|_| {
                if bound_tunnel.is_some() {
                    INBOUND_TUNNEL_IDLE_TIMEOUT
                } else {
                    state.io_timeout
                }
            });
            let peer = bound_tunnel
                .as_ref()
                .map(|t| t.hop_pk)
                .or_else(|| outbound_mailbox.map(|(pk, _)| *pk))
                .or(submission_key);
            let read = read_hard_gated_frame(state, reader, idle_timeout);
            // Never cancel a partial frame for an unrelated policy change.
            let frame = tokio::select! {
                biased;
                _ = access.wait_for(|policy| !policy.keeps_session(&initial_access, peer.as_ref())) => {
                    return Err(OverlayError::MeshAccessDenied);
                }
                frame = read => frame?,
            };
            if !access.borrow().keeps_session(&initial_access, peer.as_ref()) {
                return Err(OverlayError::MeshAccessDenied);
            }
            if matches!(frame, VerifiedFrame::CleanEof) {
                return Ok(());
            }
            if peer_ip.is_some() && !rate_window.try_take() {
                state.dropped_rate_limited.fetch_add(1, Ordering::SeqCst);
                return Err(OverlayError::Transport(
                    "inbound connection frame rate limit exceeded",
                ));
            }

            if matches!(
                frame,
                VerifiedFrame::Onion(
                    PeelOutcome::Forward { .. } | PeelOutcome::DeliverLocal { .. }
                )
            ) {
                state.check_mesh(peer.as_ref())?;
            }
            // Only a fresh TCP submission may carry a control request. The
            // restricted mesh handshake can precede its first packet.
            frames_seen = frames_seen.saturating_add(1);
            let first_submission = fresh_control_stream;
            fresh_control_stream = first_submission
                && matches!(
                    frame,
                    VerifiedFrame::Bootstrap(_)
                        | VerifiedFrame::Onion(PeelOutcome::TunnelBind { .. })
                )
                && state.restricted();
            match frame {
                VerifiedFrame::CleanEof => return Ok(()),
                VerifiedFrame::Bootstrap(hello) => {
                    if hello.managed_mesh != state.managed()
                        || (hello.managed_mesh && !state.router_allowed(&state.hop_keypair.public_key()))
                        || (state.restricted() && (peer.is_some() || peer_ip.is_none())) {
                        return Err(OverlayError::MeshAccessDenied);
                    }
                    announced_router = None;
                    pending_bind =
                        if state.relay_enabled && peer_ip.is_some() && bound_tunnel.is_none() {
                            Some(PendingRelayBind::issue()?)
                        } else {
                            None
                        };
                    let challenge = pending_bind.as_ref().map(|grant| grant.challenge);
                    pending_submission = if state.restricted() {
                        Some(PendingRelayBind::issue()?)
                    } else {
                        None
                    };
                    send_bootstrap_reply(
                        state,
                        writer_mutex,
                        hello,
                        challenge,
                        pending_submission.as_ref().map(|grant| grant.challenge),
                    )
                    .await?;
                }
                VerifiedFrame::Onion(control @ (PeelOutcome::MailboxCheck { .. } | PeelOutcome::MailboxCopyRequest { .. })) => {
                    // A single bootstrap must be the only prior frame.
                    if !accepts_check || frames_seen != 2 || pending_bind.is_none()
                        || bound_tunnel.is_some() || announced_router.is_some() || peer.is_some()
                    {
                        return Err(OverlayError::AuthenticationFailed);
                    }
                    let (proof, copy) = match control {
                        PeelOutcome::MailboxCheck { proof } => (proof, false),
                        PeelOutcome::MailboxCopyRequest { proof } if state.allow_mailbox_copies => (proof, true),
                        _ => return Err(OverlayError::AuthenticationFailed),
                    };
                    let _slot = if copy {
                        Some(state.mailbox_slots.try_acquire()
                            .map_err(|_| OverlayError::Transport(RELAY_READ_BUSY))?)
                    } else {
                        None
                    };
                    let reply = mailbox_activity_reply(state, &mut pending_bind, &proof, copy).await?;
                    return write_envelope_frame_shared(writer_mutex, &reply, state.io_timeout).await;
                }
                VerifiedFrame::Onion(PeelOutcome::MailboxActivity { .. } | PeelOutcome::MailboxCopyReply { .. }) => {
                    return Err(OverlayError::AuthenticationFailed);
                }
                VerifiedFrame::Onion(PeelOutcome::TunnelBind {
                    client_hop_pk,
                    challenge,
                    relay_challenge,
                    mailbox_receipts,
                }) => {
                    state.check_mesh(Some(&client_hop_pk))?;
                    if state.restricted() && (peer.is_some() || peer_ip.is_none()) {
                        return Err(OverlayError::MeshAccessDenied);
                    }
                    // The existing possession proof covers the issued nonce.
                    // A submission nonce cannot register a mailbox tunnel or
                    // obtain its queued frames, even on this same connection.
                    if PendingRelayBind::consume(
                        &mut pending_submission,
                        &relay_challenge,
                        Instant::now(),
                    ) {
                        if mailbox_receipts {
                            return Err(OverlayError::AuthenticationFailed);
                        }
                        pending_bind = None;
                        announced_router = None;
                        submission_key = Some(client_hop_pk);
                        let ack = seal_tunnel_keepalive(&client_hop_pk, &challenge)?;
                        write_envelope_frame_shared(writer_mutex, &ack, state.io_timeout).await?;
                        continue;
                    }
                    if state.relay_enabled
                        && !PendingRelayBind::consume(
                            &mut pending_bind,
                            &relay_challenge,
                            Instant::now(),
                        )
                    {
                        state.dropped_invalid_frames.fetch_add(1, Ordering::SeqCst);
                        return Err(OverlayError::AuthenticationFailed);
                    }
                    handle_inbound_tunnel_bind(
                        state,
                        writer_mutex,
                        &mut bound_tunnel,
                        client_hop_pk,
                        challenge,
                        mailbox_receipts,
                        announced_router
                            .take()
                            .filter(|(hop, _)| hop.hop_pk == client_hop_pk)
                            .and_then(|(hop, current)| {
                                numeric_relay_socket(&hop.addr).map(|addr| (addr, current))
                            }),
                    )
                    .await?;
                }
                VerifiedFrame::Onion(PeelOutcome::TunnelMailboxWindow { bind_nonce, frames }) => {
                    if state.managed() && !state.device_allowed(&state.hop_keypair.public_key()) {
                        return Err(OverlayError::MeshAccessDenied);
                    }
                    if let Some((_, expected)) = outbound_mailbox
                        && bool::from(expected.ct_eq(&bind_nonce))
                    {
                        receive_mailbox_window(state, reader, writer_mutex, frames).await?;
                    }
                }
                VerifiedFrame::Onion(PeelOutcome::TunnelMailboxReceipt { nonce, bind_nonce }) => {
                    if let Some((relay_pk, expected)) = outbound_mailbox
                        && bool::from(expected.ct_eq(&bind_nonce))
                    {
                        let receipt = seal_tunnel_mailbox_receipt(relay_pk, nonce, bind_nonce)?;
                        write_envelope_frame_shared(writer_mutex, &receipt, state.io_timeout)
                            .await?;
                    } else if let Some(bound) = &bound_tunnel
                        && bool::from(bound.bind_nonce.ct_eq(&bind_nonce))
                    {
                        let _ = bound.receipts.try_send(nonce);
                    }
                }
                VerifiedFrame::Onion(
                    PeelOutcome::TunnelKeepalive { .. } | PeelOutcome::RelayDirectoryReply { .. },
                ) => {}
                VerifiedFrame::Onion(PeelOutcome::RelayDirectoryQuery {
                    nonce,
                    reply_pk,
                    verified_sender_relay_spec,
                }) => {
                    if state.managed() {
                        announced_router = None;
                    }
                    if state.relay_enabled
                        && let Some(sender_spec) = verified_sender_relay_spec
                    {
                        if let Ok(hop) = RouteHop::from_peer_spec(&sender_spec) {
                            state.check_router(Some(&hop.hop_pk))?;
                        }
                        // The existing authenticated announcement covers both the
                        // endpoint and nonce. Only the fresh challenge on this
                        // stream grants a role, never gossip or an old proof.
                        if let Some(grant) = &pending_bind {
                            announced_router = sanitize_relay_spec(
                                &sender_spec,
                                state.local_addr.ip().to_canonical().is_loopback()
                                    && peer_ip.is_some_and(|ip| ip.to_canonical().is_loopback()),
                                &state.hop_keypair.public_key(),
                            )
                            .filter(|hop| state.router_allowed(&hop.hop_pk))
                            .map(|hop| (hop, grant.challenge == nonce));
                        }
                        if !state.private_router_directory && !state.restricted() {
                            accept_verified_relay_announcement(state, peer_ip, &sender_spec).await;
                        }
                    }
                    if state.managed() && !matches!(announced_router, Some((_, true))) {
                        return Err(OverlayError::MeshAccessDenied);
                    }
                    let specs = if state.relay_enabled {
                        collect_known_relay_specs(state, MAX_GOSSIPED_RELAYS).await
                    } else {
                        Vec::new()
                    };
                    let reply_env = seal_relay_directory_reply(&reply_pk, &nonce, specs)?;
                    write_envelope_frame_shared(writer_mutex, &reply_env, state.io_timeout).await?;
                }
                VerifiedFrame::Onion(PeelOutcome::Forward {
                    next_addr,
                    next_hop_pk,
                    storage,
                    envelope,
                }) => {
                    if !state.relay_enabled {
                        state
                            .dropped_disallowed_relays
                            .fetch_add(1, Ordering::SeqCst);
                        return Err(OverlayError::RelayDisabled);
                    }
                    let Some(destination) = RelayDestination::parse(&next_addr) else {
                        state
                            .dropped_disallowed_relays
                            .fetch_add(1, Ordering::SeqCst);
                        continue;
                    };
                    let submitting_peer = peer;
                    // Devices submit on a fresh authenticated stream. Only a
                    // bound router may carry transit traffic on a persistent link.
                    if state.managed() && submission_key.is_none()
                        && !peer.is_some_and(|key| state.router_allowed(&key))
                    {
                        return Err(OverlayError::MeshAccessDenied);
                    }
                    let target = match destination {
                        RelayDestination::Tunnel(key) => state.device_allowed(&key).then_some(key),
                        RelayDestination::Tcp(_) | RelayDestination::RouterSession => {
                            next_hop_pk.filter(|key| state.router_allowed(key))
                        }
                    };
                    if target.is_none()
                        || target == Some(state.hop_keypair.public_key())
                        || target == submitting_peer
                    {
                        state
                            .dropped_disallowed_relays
                            .fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                    // Incoming streams have already paid the per-frame cost.
                    // Apply it to transit on outgoing links too, without
                    // charging local delivery, mailbox acknowledgments or replies.
                    let bytes = envelope.bucket_size();
                    if (peer_ip.is_none() && !rate_window.try_take())
                        || link_budget
                            .as_mut()
                            .is_some_and(|budget| !budget.take(bytes))
                    {
                        state.dropped_rate_limited.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&state.forward_slots).try_acquire_owned() else {
                        state.dropped_rate_limited.fetch_add(1, Ordering::SeqCst);
                        continue;
                    };
                    // Replies never open a connection. On a persistent link
                    // they must be sealed for the actual bound peer. A bad
                    // reply key must not tear down an unrelated router link.
                    let standalone =
                        peer_ip.is_some() && bound_tunnel.is_none() && pending_bind.is_none();
                    let request =
                        storage.filter(|r| standalone || submitting_peer == Some(r.reply_pk));
                    let digest = blake3::hash(envelope.as_wire_bytes());
                    let admission = state.forward_window().admit(digest, bytes);
                    let activity = match admission {
                        ForwardAdmission::Accepted(activity) => activity,
                        ForwardAdmission::Limited => {
                            state.dropped_rate_limited.fetch_add(1, Ordering::SeqCst);
                            continue;
                        }
                        ForwardAdmission::Draining => {
                            drop(permit);
                            state.dropped_disallowed_relays.fetch_add(1, Ordering::SeqCst);
                            if let Some(report) = request {
                                storage_report::reply(writer_mutex, report, None, state.io_timeout)
                                    .await?;
                            }
                            continue;
                        }
                    };
                    match destination {
                        RelayDestination::Tunnel(target) => {
                            // Queue in stream order. Spawning one task per
                            // envelope lets later DMs win the mailbox lock.
                            let request = request.filter(|r| r.confirmation.is_some());
                            let stored = forward_to_tunnel(
                                state, target, (envelope, activity), request.is_some(),
                            ).await;
                            if let Some(report) = request {
                                let confirmation = report.confirmation.filter(|_| stored);
                                storage_report::reply(
                                    writer_mutex,
                                    report,
                                    confirmation,
                                    state.io_timeout,
                                )
                                .await?;
                            }
                        }
                        RelayDestination::Tcp(_) | RelayDestination::RouterSession => {
                            let pending = PendingRelayForward { envelope, _permit: permit, _activity: activity };
                            let writer = match next_hop_pk {
                                Some(key) => state.relay_forward_writer(destination, &key).await,
                                None => None,
                            };
                            let Some(writer) = writer else {
                                state
                                    .dropped_disallowed_relays
                                    .fetch_add(1, Ordering::SeqCst);
                                continue;
                            };
                            // Never wait while reading a router tunnel. Its
                            // reader may itself be needed to return the report.
                            let waiter = request.and_then(|r| {
                                state
                                    .storage_reports
                                    .reserve(r, next_hop_pk?)
                                    .map(|wait| (r, wait))
                            });
                            if state.queue_forward(&writer, pending).is_some() {
                                state.dropped_rate_limited.fetch_add(1, Ordering::SeqCst);
                                continue;
                            }
                            if let Some((report, wait)) = waiter {
                                let relay = wait.forward(
                                    Arc::clone(writer_mutex),
                                    report,
                                    standalone,
                                    state.io_timeout,
                                );
                                if standalone {
                                    relay.await?;
                                } else {
                                    tokio::spawn(relay);
                                }
                            }
                        }
                    }
                    if let Some(activity) = bound_tunnel
                        .as_ref()
                        .map(|link| link.activity.as_ref())
                        .or(outbound_activity)
                    {
                        state.mark(activity);
                    }
                }
                VerifiedFrame::Onion(PeelOutcome::DeliverLocal { route_id, payload }) => {
                    state
                        .delivered_local_envelopes
                        .fetch_add(1, Ordering::SeqCst);
                    if let Ok(packet) = OverlayPacket::from_bytes(&payload) {
                        if let OverlayPacket::TransitCheck {
                            next_key,
                            ticket,
                            confirmation,
                        } = packet
                        {
                            let origin = bound_tunnel
                                .as_ref()
                                .map(|t| t.hop_pk)
                                .or_else(|| outbound_mailbox.map(|(pk, _)| *pk));
                            if let Some(origin) = origin
                                && route_id.is_none()
                                && state.relay_enabled
                                && state
                                    .relay_forward_writer(RelayDestination::RouterSession, &origin)
                                    .await
                                    .is_some()
                            {
                                let allowed = next_key != origin
                                    && next_key != state.hop_keypair.public_key()
                                    && state
                                        .relay_forward_writer(
                                            RelayDestination::RouterSession,
                                            &next_key,
                                        )
                                        .await
                                        .is_some()
                                    && !state.router_draining();
                                let request = crate::onion::StorageRequest {
                                    ticket,
                                    reply_pk: origin,
                                    confirmation: None,
                                };
                                storage_report::reply(
                                    writer_mutex,
                                    request,
                                    allowed.then_some(confirmation),
                                    state.io_timeout,
                                )
                                .await?;
                            }
                            continue;
                        }
                        if let OverlayPacket::StorageResult {
                            ticket,
                            confirmation,
                        } = packet
                        {
                            let peer = bound_tunnel
                                .as_ref()
                                .map(|t| t.hop_pk)
                                .or_else(|| outbound_mailbox.map(|(pk, _)| *pk));
                            if let Some(peer) = peer
                                && route_id.is_none()
                                && state.router_allowed(&peer)
                            {
                                state.storage_reports.resolve(peer, ticket, confirmation);
                            }
                            continue;
                        }
                        let control_submission = first_submission
                            && matches!(packet, OverlayPacket::Call { request: AppCall::RouterControl { .. }, .. })
                            && state.relay_enabled
                            && bound_tunnel.is_none()
                            && pending_bind.is_none()
                            && (!state.managed()
                                || submission_key.as_ref().is_some_and(|key| state.device_allowed(key)));
                        dispatch_local_packet(state, route_id, packet, writer_mutex, control_submission).await?;
                        if control_submission {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
    .await;

    cleanup_bound_tunnel(state, bound_tunnel).await;
    result
}

async fn receive_mailbox_window<R, W>(
    state: &Arc<NodeState>,
    reader: &mut R,
    writer: &Arc<Mutex<W>>,
    frames: u8,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if !(1..=MAILBOX_WINDOW_FRAMES).contains(&frames) {
        return Err(OverlayError::Transport("invalid tunnel mailbox window"));
    }
    for _ in 0..frames {
        let envelope = read_client_envelope_frame(reader, state.io_timeout).await?;
        // A relay queues opaque bytes. A malformed inner envelope must not
        // prevent the rest of a well-framed mailbox from being read.
        let Ok(PeelOutcome::DeliverLocal { route_id, payload }) =
            peel_onion_layer(state.hop_keypair.secret_bytes(), &envelope)
        else {
            state.dropped_invalid_frames.fetch_add(1, Ordering::SeqCst);
            continue;
        };
        if let Ok(packet) = OverlayPacket::from_bytes(&payload) {
            state
                .delivered_local_envelopes
                .fetch_add(1, Ordering::SeqCst);
            let _ = dispatch_local_packet(state, route_id, packet, writer, false).await;
        }
    }
    Ok(())
}

async fn forward_to_tunnel(
    state: &Arc<NodeState>,
    target_hop_pk: [u8; 32],
    delivery: LiveDelivery,
    request_storage: bool,
) -> bool {
    if !state.device_allowed(&target_hop_pk) {
        return false;
    }
    // A slow disk must not hold up live tunnels. Check again after waiting
    // for the mailbox so a newly registered tunnel cannot miss the frame.
    let try_live = |senders: &TunnelSenderMap, env| match senders.get(&target_hop_pk) {
        Some(tunnel) if !state.managed() || tunnel.router.is_none() => {
            state.queue_forward(&tunnel.sender, env)
        }
        _ => Some(env),
    };
    let Some(delivery) = try_live(&*state.tunnel_senders.lock().await, delivery) else {
        return false;
    };
    let mut store = Arc::clone(&state.tunnel_mailboxes).lock_owned().await;
    if !state.device_allowed(&target_hop_pk) {
        return false;
    }
    let Some((envelope, activity)) = try_live(&*state.tunnel_senders.lock().await, delivery) else {
        return false;
    };
    if request_storage {
        // The owned lock bounds disk work to one job. A new tunnel's
        // initial flush waits for that job even if this stream closes.
        let state = Arc::clone(state);
        return tokio::task::spawn_blocking(move || {
            let _activity = activity;
            let durable = store.enqueue_with_receipt(target_hop_pk, envelope);
            // Even a failed durable write leaves the new frame in memory.
            state.record_mailbox_acceptance();
            durable
        })
        .await
        .unwrap_or(false);
    }
    store.enqueue(target_hop_pk, envelope);
    state.record_mailbox_acceptance();
    false
}

async fn dispatch_local_packet<W: AsyncWrite + Unpin>(
    state: &Arc<NodeState>,
    route_id: Option<[u8; 16]>,
    packet: OverlayPacket,
    stream_writer: &Arc<Mutex<W>>,
    control_submission: bool,
) -> Result<()> {
    // Include fragments and RPCs, even while their handlers are still running.
    state.mark(&state.last_local_packet);
    let resolved_packet = match packet {
        OverlayPacket::Fragment {
            transfer_id,
            fragment_index,
            total_fragments,
            chunk,
        } => {
            let Some(full_bytes) =
                reassemble_fragment(state, transfer_id, fragment_index, total_fragments, chunk)
                    .await
            else {
                return Ok(());
            };
            let inner = OverlayPacket::from_bytes(&full_bytes)?;
            if matches!(inner, OverlayPacket::Fragment { .. }) {
                return Ok(());
            }
            inner
        }
        other => other,
    };

    match resolved_packet {
        // Only unfragmented replies on a live router link can satisfy a wait.
        OverlayPacket::StorageResult { .. } | OverlayPacket::TransitCheck { .. } => {}
        OverlayPacket::Message {
            return_route,
            message,
        } => {
            if state.managed() && !state.device_allowed(&state.hop_keypair.public_key()) {
                return Err(OverlayError::MeshAccessDenied);
            }
            let inbound = InboundAppMessage {
                route_id,
                return_route,
                message,
            };
            {
                let mut queue = state.inbound_queue.lock().await;
                if *state.shutdown_tx.borrow() {
                    return Err(OverlayError::Transport("node shutting down"));
                }
                let _ = state.message_broadcast.send(inbound.clone());
                if queue.len() >= MAX_INBOUND_MESSAGE_QUEUE {
                    queue.pop_front();
                }
                queue.push_back(inbound);
            }
            state.inbound_notify.notify_one();
        }
        // Direct calls consume their own replies on the submitting stream.
        OverlayPacket::Reply {
            response: AppReply::RouterControl { .. },
            ..
        } => {}
        OverlayPacket::Reply { call_id, response } => {
            if let Some(tx) = state.pending_calls.lock().await.remove(&call_id) {
                let _ = tx.send(response);
            }
        }
        OverlayPacket::Call {
            call_id,
            reply_to,
            request,
        } => {
            // Fragments and mailbox deliveries never receive submission status.
            if matches!(request, AppCall::RouterControl { .. })
                && (!control_submission
                    || route_id.is_some()
                    || !matches!(reply_to, Some(ReplyRoute::StreamEphemeral { .. })))
            {
                return Ok(());
            }
            if state.managed() && !state.router_allowed(&state.hop_keypair.public_key()) {
                return Err(OverlayError::MeshAccessDenied);
            }
            if !state.allow_routed_rpc_replies
                && matches!(
                    reply_to,
                    Some(ReplyRoute::Direct(_) | ReplyRoute::Private(_))
                )
            {
                return Ok(());
            }
            let response = execute_call_handler(state, request).await;
            if let Some(reply_route) = reply_to {
                send_call_reply(state, call_id, response, reply_route, stream_writer).await?;
            }
        }
        OverlayPacket::Fragment { .. } => {}
    }

    Ok(())
}

async fn forwarding_status(state: &NodeState, hop: &RouteHop) -> ForwardingStatus {
    if state.router_draining() || !state.router_allowed(&hop.hop_pk) {
        return ForwardingStatus::NoRoute;
    }
    let Some(destination) = RelayDestination::parse(&hop.addr) else {
        return ForwardingStatus::NoRoute;
    };
    if state
        .relay_forward_writer(destination, &hop.hop_pk)
        .await
        .is_some()
    {
        return ForwardingStatus::Available;
    }
    let senders = state.tunnel_senders.lock().await;
    if let Some(sender) = senders.get(&hop.hop_pk) {
        if !sender.sender.is_closed()
            && sender
                .legacy_router
                .is_some_and(|addr| destination.matches_router(addr))
        {
            return ForwardingStatus::UpdateRemote;
        }
        if sender.router.as_ref().is_some_and(|(bound, writer)| {
            destination.matches_router(*bound) && !writer.is_closed()
        }) {
            return ForwardingStatus::ApprovalRequired;
        }
    }
    ForwardingStatus::NoRoute
}

async fn execute_call_handler(state: &NodeState, request: AppCall) -> AppReply {
    if let AppCall::RelayForwardCheck { next_hop, wait } = request {
        // Register before checking to avoid missing an approval or reconnect.
        // One bounded wait holds no forwarding, mailbox or session lock.
        let changed = state.forwarding_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let mut status = forwarding_status(state, &next_hop).await;
        if wait
            && state.relay_enabled
            && !state.router_draining()
            && matches!(
                status,
                ForwardingStatus::NoRoute | ForwardingStatus::ApprovalRequired
            )
            && let Ok(_slot) = state.forwarding_waiters.try_acquire()
            && timeout(RELAY_FORWARD_WAIT, changed).await.is_ok()
        {
            status = forwarding_status(state, &next_hop).await;
        }
        if state.router_draining() {
            status = ForwardingStatus::NoRoute;
        }
        return AppReply::RelayForwardStatus {
            available: status == ForwardingStatus::Available,
            status: Some(status),
        };
    }
    let custom_opt = state.call_handler.read().await.clone();
    if let Some(handler) = custom_opt {
        handler(request).await
    } else {
        match request {
            AppCall::Ping { nonce } => AppReply::Pong {
                nonce,
                relay_capable: state.relay_enabled,
            },
            _ => AppReply::Error {
                message: "no RPC call handler configured on node".to_string(),
            },
        }
    }
}

async fn send_call_reply<W: AsyncWrite + Unpin>(
    state: &Arc<NodeState>,
    call_id: u64,
    response: AppReply,
    reply_route: ReplyRoute,
    stream_writer: &Arc<Mutex<W>>,
) -> Result<()> {
    let stored_read = matches!(
        &response,
        AppReply::BlockGetChunkResult { .. }
            | AppReply::ReplicaGetChunkResult { .. }
            | AppReply::DhtGetResult { .. }
            | AppReply::DhtGetSinceResult { .. }
            | AppReply::RouteDescriptorResult { .. }
    );
    let reply_packet = OverlayPacket::Reply { call_id, response };
    match reply_route {
        ReplyRoute::StreamEphemeral { reply_pk } => {
            let reply_bytes = reply_packet.to_bytes()?;
            let mut env = SealedEnvelope::seal_to_x25519(&reply_pk, &reply_bytes)?;
            if stored_read && !state.admit_read(&env).await {
                let busy = OverlayPacket::Reply {
                    call_id,
                    response: AppReply::Error {
                        message: RELAY_READ_BUSY.into(),
                    },
                };
                env = SealedEnvelope::seal_to_x25519(&reply_pk, &busy.to_bytes()?)?;
            }
            write_envelope_frame_shared(stream_writer, &env, state.io_timeout).await
        }
        ReplyRoute::Direct(hop) => {
            let state = Arc::clone(state);
            tokio::spawn(async move {
                let _ =
                    send_packet_along_hops(std::slice::from_ref(&hop), None, &reply_packet, &state)
                        .await;
            });
            Ok(())
        }
        ReplyRoute::Private(private_route) => {
            let default_safety = state.default_safety_route.read().await.clone();
            let hops = compose_route_hops(default_safety.as_ref(), &private_route)?;
            let route_id = private_route.route_id;
            let state = Arc::clone(state);
            tokio::spawn(async move {
                let _ = send_packet_along_hops(&hops, Some(route_id), &reply_packet, &state).await;
            });
            Ok(())
        }
    }
}

async fn reassemble_fragment(
    state: &NodeState,
    transfer_id: [u8; 16],
    fragment_index: u16,
    total_fragments: u16,
    chunk: Vec<u8>,
) -> Option<Vec<u8>> {
    if !(2..=MAX_PACKET_FRAGMENTS).contains(&total_fragments) || fragment_index >= total_fragments {
        return None;
    }

    let now = Instant::now();
    let mut map = state.fragments.lock().await;
    map.retain(|_, entry| now.duration_since(entry.created_at) < FRAGMENT_REASSEMBLY_TTL);

    if !map.contains_key(&transfer_id) && map.len() >= MAX_INFLIGHT_FRAGMENT_SETS {
        return None;
    }

    let entry = map.entry(transfer_id).or_insert_with(|| FragmentAssembly {
        created_at: now,
        total_fragments,
        parts: HashMap::new(),
        accumulated_bytes: 0,
    });

    if entry.total_fragments != total_fragments {
        map.remove(&transfer_id);
        return None;
    }

    if !entry.parts.contains_key(&fragment_index) {
        if entry.accumulated_bytes.saturating_add(chunk.len()) > MAX_REASSEMBLED_PACKET_BYTES {
            map.remove(&transfer_id);
            return None;
        }
        entry.accumulated_bytes += chunk.len();
        entry.parts.insert(fragment_index, chunk);
    }

    if entry.parts.len() == usize::from(total_fragments) {
        let completed = map.remove(&transfer_id)?;
        let mut combined = Vec::with_capacity(completed.accumulated_bytes);
        for idx in 0..total_fragments {
            let part = completed.parts.get(&idx)?;
            combined.extend_from_slice(part);
        }
        Some(combined)
    } else {
        None
    }
}

async fn send_packet_along_hops(
    hops: &[RouteHop],
    route_id: Option<[u8; 16]>,
    packet: &OverlayPacket,
    state: &NodeState,
) -> Result<()> {
    if matches!(
        packet,
        OverlayPacket::Call {
            request: AppCall::RouterControl { .. },
            ..
        } | OverlayPacket::Reply {
            response: AppReply::RouterControl { .. },
            ..
        }
    ) {
        return Err(OverlayError::MeshAccessDenied);
    }
    let serialized = packet.to_bytes()?;
    let first = hops.first().ok_or(OverlayError::InvalidRouteLength(0))?;
    state.check_route(hops, packet)?;

    // Each DM uses its own first-hop connection. Wait for the
    // first relay to finish reading it before advancing the same journal.
    // EOF is a sequencing barrier only, never a storage or delivery receipt.
    let ordered = hops.len() >= 2
        && matches!(
            packet,
            OverlayPacket::Message {
                message: AppMessage::DmRatchetFrame { .. },
                ..
            }
        );
    let send = async |envelope: &SealedEnvelope| {
        let mut stream = state.submission_stream(first).await?;
        state.check_route(hops, packet)?;
        write_envelope_frame(&mut stream, envelope, state.io_timeout).await?;
        // ADB reverse can discard a final one-way write even on half-close.
        // A challenge on this same stream keeps it open until the pinned
        // loopback router reads the preceding frame. Only a signed receipt
        // can clear a reply or an authenticated history page advance sync.
        if state.android_loopback_submission(first)
            && hops.len() == 2
            && let OverlayPacket::Message { message, .. } = packet
            && match message {
                AppMessage::DeviceHistory { .. } | AppMessage::DeviceText { .. }
                    if state.private_router_directory =>
                {
                    true
                }
                // An original Android account also returns history pages
                // to a linked device's ephemeral tunnel. Confirm the router
                // read those frames just as for setup, texts and receipts.
                AppMessage::DmRatchetFrame { .. }
                | AppMessage::DmReceiptAck { .. }
                | AppMessage::DeviceHistory { .. }
                | AppMessage::DeviceText { .. }
                | AppMessage::DeviceSync { .. }
                | AppMessage::InviteHandshake { .. }
                | AppMessage::DmRouteUpdate { .. } => {
                    parse_tunnel_addr(&hops[1].addr) == Some(hops[1].hop_pk)
                }
                _ => false,
            }
        {
            let reply = timeout(
                state.io_timeout.min(Duration::from_secs(2)),
                perform_bootstrap_client_handshake_full(&mut stream, state.io_timeout, false),
            )
            .await
            .map_err(|_| OverlayError::TransportTimeout)??;
            if !reply.descriptor.relay_capable || reply.descriptor.hop_x25519_pk != first.hop_pk {
                return Err(OverlayError::BootstrapVerificationFailed);
            }
            state.check_route(hops, packet)?;
            return Ok(());
        }
        if !ordered {
            return Ok(());
        }
        timeout(state.io_timeout, async {
            stream.shutdown().await.map_err(frame_io_error)?;
            if stream.read(&mut [0u8; 1]).await.map_err(frame_io_error)? != 0 {
                return Err(OverlayError::Transport("unexpected first-hop response"));
            }
            Ok(())
        })
        .await
        .map_err(|_| OverlayError::TransportTimeout)?
    };
    match build_onion_envelope_with_route_id(hops, route_id, &serialized) {
        Ok(env) => send(&env).await,
        Err(OverlayError::PayloadTooLarge(_)) if hops.len() >= 2 => {
            // Each enclosing relay needs one larger bucket. Reserve room in
            // the terminal bucket for the fragment header and serialization.
            let bucket = ENVELOPE_BUCKETS
                .len()
                .checked_sub(hops.len())
                .ok_or(OverlayError::PayloadTooLarge(serialized.len()))?;
            let chunk_size = (ENVELOPE_BUCKETS[bucket] * 3 / 4).min(MULTIHOP_FRAGMENT_CHUNK_BYTES);
            let chunks: Vec<&[u8]> = serialized.chunks(chunk_size).collect();
            let total_u16 = u16::try_from(chunks.len())
                .map_err(|_| OverlayError::PayloadTooLarge(serialized.len()))?;
            if !(2..=MAX_PACKET_FRAGMENTS).contains(&total_u16) {
                return Err(OverlayError::PayloadTooLarge(serialized.len()));
            }
            let mut transfer_id = [0u8; 16];
            fill_random(&mut transfer_id)?;

            for (idx, slice) in chunks.into_iter().enumerate() {
                let frag_idx = u16::try_from(idx)
                    .map_err(|_| OverlayError::PayloadTooLarge(serialized.len()))?;
                let frag_packet = OverlayPacket::Fragment {
                    transfer_id,
                    fragment_index: frag_idx,
                    total_fragments: total_u16,
                    chunk: slice.to_vec(),
                };
                let frag_bytes = frag_packet.to_bytes()?;
                let env = build_onion_envelope_with_route_id(hops, route_id, &frag_bytes)?;
                send(&env).await?;
            }
            Ok(())
        }
        Err(err) => Err(err),
    }
}

async fn send_tcp_envelope(addr: &str, envelope: &SealedEnvelope, state: &NodeState) -> Result<()> {
    let mut stream = state.connect_tcp(addr).await?;
    write_envelope_frame(&mut stream, envelope, state.io_timeout).await
}

/// Inspect one user-selected relay without binding a tunnel, advertising a
/// client identity, retaining gossip, or adding a peer to any routing table.
///
/// # Errors
/// Returns an error on timeout, invalid proof, or a non-relay endpoint.
pub async fn preview_relay_key(addr: &str) -> Result<[u8; 32]> {
    preview_relay(addr, false).await
}

/// Inspect a pre-authorized router requiring managed membership on both ends.
///
/// # Errors
/// Rejects an ordinary or v1 service, invalid proof, or unavailable router.
pub async fn preview_managed_relay_key(addr: &str) -> Result<[u8; 32]> {
    preview_relay(addr, true).await
}

async fn preview_relay(addr: &str, managed: bool) -> Result<[u8; 32]> {
    if addr.starts_with("router://") {
        return Err(OverlayError::InvalidPeerAddress);
    }
    timeout(DEFAULT_IO_TIMEOUT, async {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|error| OverlayError::TcpConnect(error.kind()))?;
        let reply =
            perform_bootstrap_client_handshake_full(&mut stream, DEFAULT_IO_TIMEOUT, managed)
                .await?;
        if !reply.descriptor.relay_capable {
            return Err(OverlayError::RelayDisabled);
        }
        Ok(reply.descriptor.hop_x25519_pk)
    })
    .await
    .map_err(|_| OverlayError::TransportTimeout)?
}

/// Ask one previously approved private router about this device's opaque
/// queue. Callers must enforce local policy and obtain opt-in before use.
/// This does not advertise a route, bind a tunnel, collect mail or retry.
/// A positive report does not imply an unread DM or durable storage.
///
/// # Errors
/// Any error means unknown, including a disabled or older router. Never
/// use a regular tunnel as a fallback for a background check.
pub async fn check_mailbox_activity(
    router: &RouteHop,
    device: &HopKeyPair,
    managed_mesh: bool,
) -> Result<bool> {
    check_mailbox_activity_via(router, device, managed_mesh, TcpStream::connect).await
}

/// Run the same one-shot exchange over a caller-selected transport. A phone
/// can bind that transport to the user's approved network. The connector
/// receives only the validated endpoint, never the device key.
///
/// # Errors
/// Caller transport failures and unverified responses mean unknown. Never
/// fall back to a different network or collect mail on a check connection.
pub async fn check_mailbox_activity_via<S, F>(
    router: &RouteHop,
    device: &HopKeyPair,
    managed_mesh: bool,
    connect: impl FnOnce(SocketAddr) -> F,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = std::io::Result<S>>,
{
    mailbox_request(router, device, managed_mesh, connect, false)
        .await
        .map(|(waiting, _)| waiting)
}

/// Copy a bounded prefix of sealed mail without registering a tunnel or
/// acknowledging delivery. A positive result may have no frames when the
/// first envelope is too large.
///
/// # Errors
/// Unavailable, unverified or incompatible routers provide no new copy.
pub async fn copy_mailbox_via<S, F>(
    router: &RouteHop,
    device: &HopKeyPair,
    connect: impl FnOnce(SocketAddr) -> F,
) -> Result<(bool, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = std::io::Result<S>>,
{
    mailbox_request(router, device, false, connect, true).await
}

async fn mailbox_request<S, F>(
    router: &RouteHop,
    device: &HopKeyPair,
    managed_mesh: bool,
    connect: impl FnOnce(SocketAddr) -> F,
    copy: bool,
) -> Result<(bool, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = std::io::Result<S>>,
{
    let addr = router
        .addr
        .parse::<SocketAddr>()
        .map_err(|_| OverlayError::InvalidPeerAddress)?;
    if !mailbox_check_ip(addr.ip())
        || !is_relay_advertise_addr(addr)
        || router.hop_pk == device.public_key()
    {
        return Err(OverlayError::InvalidPeerAddress);
    }
    timeout(DEFAULT_IO_TIMEOUT, async {
        let mut stream = connect(addr)
            .await
            .map_err(|error| OverlayError::TcpConnect(error.kind()))?;
        let reply =
            perform_bootstrap_client_handshake_full(&mut stream, DEFAULT_IO_TIMEOUT, managed_mesh)
                .await?;
        // Verify the exact router before revealing even the device hop identity.
        if !reply.descriptor.relay_capable || reply.descriptor.hop_x25519_pk != router.hop_pk {
            return Err(OverlayError::BootstrapVerificationFailed);
        }
        let challenge = reply
            .relay_bind_challenge
            .ok_or(OverlayError::RelayUpgradeRequired)?;
        let mut nonce = [0u8; 16];
        fill_random(&mut nonce)?;
        let proof = seal_tunnel_bind(
            device.secret_bytes(),
            &device.public_key(),
            &router.hop_pk,
            &nonce,
            &challenge,
            false,
        )?;
        let query = if copy {
            crate::onion::seal_mailbox_copy_request(&router.hop_pk, proof)?
        } else {
            crate::onion::seal_mailbox_check(&router.hop_pk, proof)?
        };
        write_envelope_frame(&mut stream, &query, DEFAULT_IO_TIMEOUT).await?;
        let response = read_client_envelope_frame(&mut stream, DEFAULT_IO_TIMEOUT).await?;
        match peel_onion_layer(device.secret_bytes(), &response)? {
            PeelOutcome::MailboxActivity {
                nonce: echo,
                waiting,
            } if !copy && bool::from(echo.ct_eq(&nonce)) => Ok((waiting, Vec::new())),
            PeelOutcome::MailboxCopyReply {
                nonce: echo,
                waiting,
                frames,
            } if copy && bool::from(echo.ct_eq(&nonce)) => {
                crate::mailbox_copy_frames(&frames)?;
                Ok((waiting, frames))
            }
            _ => Err(OverlayError::AuthenticationFailed),
        }
    })
    .await
    .map_err(|_| OverlayError::TransportTimeout)?
}

async fn perform_bootstrap_client_handshake_full(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    io_timeout: Duration,
    managed_mesh: bool,
) -> Result<BootstrapReply> {
    let reply_eph = HopKeyPair::generate()?;
    let mut challenge = [0u8; 16];
    fill_random(&mut challenge)?;

    let hello_env = SealedEnvelope::seal_bootstrap_hello(&BootstrapHello {
        reply_ephemeral_pk: reply_eph.public_key(),
        challenge,
        managed_mesh,
    })?;

    write_envelope_frame(stream, &hello_env, io_timeout).await?;
    let reply_env = read_client_envelope_frame(stream, io_timeout).await?;
    let reply = reply_env.open_bootstrap_reply_full(reply_eph.secret_bytes(), &challenge)?;
    if reply.managed_mesh != managed_mesh
        || (managed_mesh
            && (!reply.descriptor.relay_capable
                || !reply.mailbox_receipts
                || reply.relay_bind_challenge.is_none()
                || reply.submission_challenge.is_none()))
    {
        return Err(OverlayError::MeshAccessDenied);
    }
    Ok(reply)
}

fn is_loopback_host_port(addr: &str) -> bool {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return sock.ip().to_canonical().is_loopback();
    }
    addr.rsplit_once(':')
        .is_some_and(|(host, _)| is_loopback_hostname(host))
}

fn is_loopback_hostname(host: &str) -> bool {
    host.strip_suffix('.')
        .unwrap_or(host)
        .rsplit('.')
        .next()
        .is_some_and(|label| label.eq_ignore_ascii_case("localhost"))
}

pub(crate) fn sanitize_relay_spec(
    spec: &str,
    allow_loopback: bool,
    local_hop_pk: &[u8; 32],
) -> Option<RouteHop> {
    let mut hop = RouteHop::from_peer_spec(spec).ok()?;
    if bool::from(hop.hop_pk.ct_eq(local_hop_pk)) {
        return None;
    }
    if hop.addr.len() > 255
        || hop.addr.starts_with(TUNNEL_ADDR_PREFIX)
        || hop
            .addr
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }

    if let Ok(mut sock) = hop.addr.parse::<SocketAddr>() {
        sock.set_ip(sock.ip().to_canonical());
        if !is_relay_advertise_addr(sock) {
            return None;
        }
        if !allow_loopback && sock.ip().is_loopback() {
            return None;
        }
        hop.addr = sock.to_string();
        return Some(hop);
    }

    let (host, port_str) = hop.addr.rsplit_once(':')?;
    let labels = host.strip_suffix('.').unwrap_or(host);
    if (!allow_loopback && is_loopback_hostname(host))
        || !labels.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    hop.addr = format!("{}:{port}", host.to_ascii_lowercase());
    Some(hop)
}

async fn insert_gossiped_hop(state: &NodeState, source: &[u8; 32], hop: RouteHop) {
    if state.check_outbound_target(hop.addr.parse().ok()).is_err() {
        return;
    }
    let mut guard = state.gossiped_relays.write().await;
    // Recheck both identities under the cache lock. An in-flight directory
    // reply must not reinsert a locally excluded peer after retirement.
    if state.restricted() || !state.router_allowed(source) || !state.router_allowed(&hop.hop_pk) {
        return;
    }
    if let Some(existing) = guard
        .iter_mut()
        .find(|h| bool::from(h.hop_pk.ct_eq(&hop.hop_pk)) || h.addr == hop.addr)
    {
        *existing = hop;
        return;
    }
    if guard.len() >= MAX_KNOWN_MESH_RELAYS {
        guard.remove(0);
    }
    guard.push(hop);
}

async fn ingest_gossiped_relays(
    state: &NodeState,
    peer_addr: &str,
    source: &[u8; 32],
    specs: &[String],
) {
    if state.private_router_directory || state.restricted() || specs.is_empty() {
        return;
    }
    let allow_loopback =
        state.local_addr.ip().to_canonical().is_loopback() && is_loopback_host_port(peer_addr);
    let self_pk = state.hop_keypair.public_key();
    for spec in specs.iter().take(MAX_GOSSIPED_RELAYS) {
        if let Some(hop) = sanitize_relay_spec(spec, allow_loopback, &self_pk) {
            insert_gossiped_hop(state, source, hop).await;
        }
    }
}

async fn accept_verified_relay_announcement(
    state: &NodeState,
    peer_ip: Option<IpAddr>,
    sender_spec: &str,
) {
    let allow_loopback = state.local_addr.ip().to_canonical().is_loopback()
        && peer_ip.is_some_and(|ip| ip.to_canonical().is_loopback());
    let self_pk = state.hop_keypair.public_key();
    let Some(hop) = sanitize_relay_spec(sender_spec, allow_loopback, &self_pk) else {
        return;
    };
    let (Some(actual_ip), Ok(claimed_sock)) = (peer_ip, hop.addr.parse::<SocketAddr>()) else {
        return;
    };
    if claimed_sock.ip().to_canonical() != actual_ip.to_canonical() {
        return;
    }
    let source = hop.hop_pk;
    insert_gossiped_hop(state, &source, hop).await;
}

async fn collect_known_relay_specs(state: &NodeState, limit: usize) -> Vec<String> {
    // Bootstrap and directory replies share this boundary. Connected peers
    // are private too, even if no gossip was ever cached.
    if state.private_router_directory || state.restricted() {
        return Vec::new();
    }
    let allow_loopback = state.local_addr.ip().to_canonical().is_loopback();
    let self_pk = state.hop_keypair.public_key();
    let mut hops: Vec<RouteHop> = Vec::with_capacity(limit);

    for peer in state.peers.read().await.iter().filter(|p| p.relay_capable) {
        let candidate = peer.to_route_hop().to_peer_spec();
        if let Some(valid) = sanitize_relay_spec(&candidate, allow_loopback, &self_pk)
            && !hops
                .iter()
                .any(|h| bool::from(h.hop_pk.ct_eq(&valid.hop_pk)) || h.addr == valid.addr)
        {
            hops.push(valid);
            if hops.len() >= limit {
                break;
            }
        }
    }

    if hops.len() < limit {
        for gossiped in state.gossiped_relays.read().await.iter() {
            let candidate = gossiped.to_peer_spec();
            if let Some(valid) = sanitize_relay_spec(&candidate, allow_loopback, &self_pk)
                && !hops
                    .iter()
                    .any(|h| bool::from(h.hop_pk.ct_eq(&valid.hop_pk)) || h.addr == valid.addr)
            {
                hops.push(valid);
                if hops.len() >= limit {
                    break;
                }
            }
        }
    }

    let policy = state.mesh_access.borrow();
    hops.into_iter()
        .filter(|hop| !policy.is_restricted() && policy.allows_router(&hop.hop_pk))
        .map(|h| h.to_peer_spec())
        .collect()
}

pub(crate) fn relay_advertisement_addr(
    listener: SocketAddr,
    mut outbound: SocketAddr,
) -> Option<SocketAddr> {
    if !listener.ip().is_unspecified() {
        return Some(listener);
    }
    if listener.is_ipv4() != outbound.is_ipv4() {
        return None;
    }
    // Keep the port of the listener and use the concrete interface for this peer.
    outbound.set_port(listener.port());
    Some(outbound)
}

async fn announce_and_query_relay_directory(
    stream: &mut TcpStream,
    state: &NodeState,
    target_relay_pk: &[u8; 32],
    peer_addr: &str,
    bind_challenge: Option<[u8; 16]>,
) -> Result<()> {
    // Only a pinned, non-discovery connection offers a return-path challenge.
    if (state.private_router_directory || state.restricted()) && bind_challenge.is_none() {
        return Ok(());
    }
    state.check_router(Some(target_relay_pk))?;
    let reply_eph = HopKeyPair::generate()?;
    let mut nonce = bind_challenge.unwrap_or_default();
    if bind_challenge.is_none() {
        fill_random(&mut nonce)?;
    }
    let advertise_addr = state.relay_advertise_addr.or_else(|| {
        stream
            .local_addr()
            .ok()
            .and_then(|outbound| relay_advertisement_addr(state.local_addr, outbound))
    });
    let query_env = if let Some(addr) = advertise_addr {
        let public_key = state.hop_keypair.public_key();
        let spec = RouteHop::new(addr.to_string(), public_key).to_peer_spec();
        seal_relay_directory_query_with_announce(
            state.hop_keypair.secret_bytes(),
            &public_key,
            &spec,
            target_relay_pk,
            &nonce,
            &reply_eph.public_key(),
        )?
    } else {
        seal_relay_directory_query(target_relay_pk, &nonce, &reply_eph.public_key())?
    };
    write_envelope_frame(stream, &query_env, state.io_timeout).await?;
    let reply_env = read_client_envelope_frame(stream, state.io_timeout).await?;
    if let PeelOutcome::RelayDirectoryReply {
        nonce: rx_nonce,
        relay_specs,
    } = peel_onion_layer(reply_eph.secret_bytes(), &reply_env)?
        && bool::from(rx_nonce.ct_eq(&nonce))
    {
        ingest_gossiped_relays(state, peer_addr, target_relay_pk, &relay_specs).await;
    }
    Ok(())
}

async fn query_remote_relay_directory(state: &NodeState, target: &RouteHop) -> Result<()> {
    state.check_mesh(None)?;
    state.check_router(Some(&target.hop_pk))?;
    let mut stream = state.connect_tcp(&target.addr).await?;
    state.check_router(Some(&target.hop_pk))?;
    let reply_eph = HopKeyPair::generate()?;
    let mut nonce = [0u8; 16];
    fill_random(&mut nonce)?;
    let query_env = seal_relay_directory_query(&target.hop_pk, &nonce, &reply_eph.public_key())?;
    write_envelope_frame(&mut stream, &query_env, state.io_timeout).await?;
    let reply_env = read_client_envelope_frame(&mut stream, state.io_timeout).await?;
    if let PeelOutcome::RelayDirectoryReply {
        nonce: rx_nonce,
        relay_specs,
    } = peel_onion_layer(reply_eph.secret_bytes(), &reply_env)?
        && bool::from(rx_nonce.ct_eq(&nonce))
    {
        ingest_gossiped_relays(state, &target.addr, &target.hop_pk, &relay_specs).await;
    }
    Ok(())
}

async fn perform_client_tunnel_bind(
    stream: &mut TcpStream,
    client_hop_kp: &HopKeyPair,
    relay_hop_pk: &[u8; 32],
    relay_challenge: Option<[u8; 16]>,
    mailbox_receipts: bool,
    io_timeout: Duration,
) -> Result<Option<[u8; 16]>> {
    let relay_challenge = relay_challenge.ok_or(OverlayError::RelayUpgradeRequired)?;
    let mut challenge = [0u8; 16];
    fill_random(&mut challenge)?;
    let bind_env = seal_tunnel_bind(
        client_hop_kp.secret_bytes(),
        &client_hop_kp.public_key(),
        relay_hop_pk,
        &challenge,
        &relay_challenge,
        mailbox_receipts,
    )?;
    write_envelope_frame(stream, &bind_env, io_timeout).await?;

    let ack_env = read_client_envelope_frame(stream, io_timeout).await?;
    match peel_onion_layer(client_hop_kp.secret_bytes(), &ack_env)? {
        PeelOutcome::TunnelKeepalive { echo_challenge }
            if bool::from(echo_challenge.ct_eq(&challenge)) =>
        {
            Ok(mailbox_receipts.then_some(challenge))
        }
        _ => Err(OverlayError::AuthenticationFailed),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_outbound_relay_tunnel_task(
    state: Arc<NodeState>,
    relay_addr: String,
    relay_hop_pk: [u8; 32],
    initial_stream: TcpStream,
    initial_mailbox_nonce: Option<[u8; 16]>,
    initial_pending: mpsc::Receiver<PendingRelayForward>,
    live_writer: watch::Sender<Option<mpsc::Sender<PendingRelayForward>>>,
    offer_return_path: bool,
    activity: Arc<AtomicU64>,
) -> JoinHandle<()> {
    let mut shutdown_rx = state.shutdown_tx.subscribe();
    tokio::spawn(async move {
        let should_stop = run_active_client_tunnel(
            &state,
            &relay_hop_pk,
            initial_stream,
            initial_mailbox_nonce,
            initial_pending,
            &mut shutdown_rx,
            &activity,
        )
        .await;
        live_writer.send_replace(None);
        state.tunnel_loss_tx.send_replace(());
        if should_stop {
            return;
        }

        let mut backoff = INITIAL_TUNNEL_RECONNECT_BACKOFF;
        let mut reconnect_attempts: u8 = 0;
        loop {
            if *shutdown_rx.borrow() {
                return;
            }
            // Only the daemon can revalidate the current signed directory.
            // Return its temporary slot before attempting another dial.
            if (state.private_router_directory
                || reconnect_attempts == DISCOVERED_TUNNEL_RECONNECT_ATTEMPTS)
                && state
                    .retire_disconnected_discovery_tunnel(relay_hop_pk, &live_writer.subscribe())
                    .await
            {
                return;
            }
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
                // Independent jitter avoids synchronizing every client after a relay outage.
                () = tokio::time::sleep(backoff.mul_f64(0.75 + 0.25 * rand::random::<f64>())) => {}
            }

            reconnect_attempts = reconnect_attempts.saturating_add(1);
            if !state.router_allowed(&relay_hop_pk) {
                return;
            }
            let managed = state.managed();
            state.reconnect_attempts.fetch_add(1, Ordering::Relaxed);
            let Ok(mut stream) = state.connect_tcp(&relay_addr).await else {
                backoff = (backoff * 2).min(Duration::from_secs(5));
                continue;
            };

            let Ok(reply) =
                perform_bootstrap_client_handshake_full(&mut stream, state.io_timeout, managed)
                    .await
            else {
                backoff = (backoff * 2).min(Duration::from_secs(5));
                continue;
            };
            let desc = reply.descriptor;
            if !bool::from(desc.hop_x25519_pk.ct_eq(&relay_hop_pk))
                || !desc.relay_capable
                || (state.restricted() && reply.submission_challenge.is_none())
                || state.check_router_session(&relay_hop_pk, managed).is_err()
            {
                backoff = (backoff * 2).min(Duration::from_secs(5));
                continue;
            }
            if state.relay_enabled {
                let _ = announce_and_query_relay_directory(
                    &mut stream,
                    &state,
                    &relay_hop_pk,
                    &relay_addr,
                    reply.relay_bind_challenge.filter(|_| offer_return_path),
                )
                .await;
            }

            let (pending, mailbox_nonce) = {
                let _bind_guard = state.relay_bind_gate(relay_hop_pk).lock_owned().await;
                if state.check_router_session(&relay_hop_pk, managed).is_err() {
                    return;
                }
                let Ok(mailbox_nonce) = perform_client_tunnel_bind(
                    &mut stream,
                    &state.hop_keypair,
                    &relay_hop_pk,
                    reply.relay_bind_challenge,
                    reply.mailbox_receipts,
                    state.io_timeout,
                )
                .await
                else {
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                    continue;
                };
                ingest_gossiped_relays(&state, &relay_addr, &relay_hop_pk, &reply.known_relays)
                    .await;
                if state.check_router_session(&relay_hop_pk, managed).is_err() {
                    return;
                }
                let (sender, pending) = mpsc::channel(MAX_RELAY_FORWARD_JOBS);
                activity.store(0, Ordering::Relaxed);
                live_writer.send_replace(Some(sender));
                state.record_tunnel_bind_ack();
                (pending, mailbox_nonce)
            };

            reconnect_attempts = 0;
            backoff = INITIAL_TUNNEL_RECONNECT_BACKOFF;
            let should_stop = run_active_client_tunnel(
                &state,
                &relay_hop_pk,
                stream,
                mailbox_nonce,
                pending,
                &mut shutdown_rx,
                &activity,
            )
            .await;
            live_writer.send_replace(None);
            state.tunnel_loss_tx.send_replace(());
            if should_stop {
                return;
            }
        }
    })
}

/// Runs the active client side of a bound outbound relay tunnel until either the node shuts down
/// (`returns true`) or the socket closes/errors (`returns false` so caller can reconnect).
async fn run_active_client_tunnel(
    state: &Arc<NodeState>,
    relay_hop_pk: &[u8; 32],
    stream: TcpStream,
    mailbox_nonce: Option<[u8; 16]>,
    mut pending: mpsc::Receiver<PendingRelayForward>,
    shutdown_rx: &mut watch::Receiver<bool>,
    activity: &AtomicU64,
) -> bool {
    let (mut reader, writer) = stream.into_split();
    let writer_mutex = Arc::new(Mutex::new(writer));

    let target_relay_pk = *relay_hop_pk;
    let io_timeout = state.io_timeout;
    let outgoing = async {
        let mut ticker = tokio::time::interval(TUNNEL_KEEPALIVE_INTERVAL);
        ticker.tick().await;
        loop {
            let written = tokio::select! {
                biased;
                _ = ticker.tick() => {
                    let mut challenge = [0u8; 16];
                    if fill_random(&mut challenge).is_err() {
                        break;
                    }
                    let Ok(env) = seal_tunnel_keepalive(&target_relay_pk, &challenge) else {
                        break;
                    };
                    write_envelope_frame_shared(&writer_mutex, &env, io_timeout).await
                }
                job = pending.recv() => {
                    let Some(job) = job else { break };
                    let result = write_envelope_frame_shared(&writer_mutex, &job.envelope, io_timeout).await;
                    if result.is_ok() {
                        state.record_tunnel_write(activity, &job.envelope, false);
                    }
                    result
                }
            };
            if written.is_err() {
                break;
            }
        }
    };

    let mailbox_binding = mailbox_nonce.as_ref().map(|nonce| (relay_hop_pk, nonce));
    tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            changed.is_err() || *shutdown_rx.borrow()
        }
        _ = process_inbound_stream(state, &mut reader, &writer_mutex, None, mailbox_binding, Some(activity), false) => {
            *shutdown_rx.borrow()
        }
        () = outgoing => *shutdown_rx.borrow(),
    }
}

async fn write_envelope_frame_shared<W: AsyncWrite + Unpin>(
    writer_mutex: &Arc<Mutex<W>>,
    envelope: &SealedEnvelope,
    io_timeout: Duration,
) -> Result<()> {
    let mut guard = writer_mutex.lock().await;
    write_envelope_frame(&mut *guard, envelope, io_timeout).await
}

async fn write_envelope_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    envelope: &SealedEnvelope,
    io_timeout: Duration,
) -> Result<()> {
    let wire = envelope.as_wire_bytes();
    let len_u32 =
        u32::try_from(wire.len()).map_err(|_| OverlayError::InvalidBucketLength(wire.len()))?;

    timeout(io_timeout, async {
        writer.write_all(&len_u32.to_be_bytes()).await?;
        writer.write_all(wire).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| OverlayError::TransportTimeout)?
    .map_err(frame_io_error)
}

fn frame_io_error(error: std::io::Error) -> OverlayError {
    if error.kind() == std::io::ErrorKind::TimedOut {
        OverlayError::TransportTimeout
    } else {
        OverlayError::FrameInterrupted
    }
}

async fn read_client_envelope_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    io_timeout: Duration,
) -> Result<SealedEnvelope> {
    let mut len_buf = [0u8; 4];
    timeout(io_timeout, reader.read_exact(&mut len_buf))
        .await
        .map_err(|_| OverlayError::TransportTimeout)?
        .map_err(frame_io_error)?;

    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if !ENVELOPE_BUCKETS.contains(&frame_len) {
        return Err(OverlayError::InvalidBucketLength(frame_len));
    }

    let mut wire = vec![0u8; frame_len];
    timeout(io_timeout, reader.read_exact(&mut wire))
        .await
        .map_err(|_| OverlayError::TransportTimeout)?
        .map_err(frame_io_error)?;

    SealedEnvelope::from_wire_bytes(wire)
}
