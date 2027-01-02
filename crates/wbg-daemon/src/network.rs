//! Local routing preferences and best-effort router selection. LAN replies
//! are UI suggestions only. Only independently authorized pins can be dialed.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify, broadcast, watch};
use tokio::task::JoinHandle;
use wbg_overlay::{ForwardingStatus, PrivateRoute, RouteHop, SafetyRoute};

use super::{
    DaemonCore, RelayRetries, during_vault_session, relay_pin_address, require_vault_session,
};
use crate::config::{
    NETWORK_PREFERENCES_FILENAME as SETTINGS, open_local_setting_for_read, read_saved_relays,
    write_atomic_0600,
};
use crate::router_directory::{self, Directory};
use crate::{DaemonConfig, DaemonError, Result, lan_discovery};

const MAX_SETTINGS: u64 = 512;
const SCAN_INTERVAL: Duration = Duration::from_secs(45);
const MIN_SCAN_INTERVAL: Duration = Duration::from_secs(5);
const RECHECK: Duration = Duration::from_secs(5);
const MAX_PATH_WATCHES: usize = 4;
const MAX_CONCURRENT_TRANSIT_CHECKS: usize = 2;

#[derive(Clone)]
struct PathWatch {
    target: String,
    route: PrivateRoute,
    session: watch::Receiver<()>,
}

#[derive(Default)]
struct Diagnostics {
    scores: super::delivery_paths::ForwardingScores,
    // Match the authenticated first hop, including its key. Only the status
    // and the live router's address are exposed in the client response.
    paths: HashMap<String, ForwardingStatus>,
    // Last failed automatic dial for each current pin. Never return the pins.
    directory_failures: HashMap<String, &'static str>,
    stalled: HashSet<([u8; 32], [u8; 32])>,
    last_success: Option<u64>,
    failure: Option<(u64, ForwardingStatus)>,
    last_shared_router_hold_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Mode {
    #[default]
    Automatic,
    SavedOnly,
    RelayOnly,
    Offline,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Preferences {
    mode: Mode,
    strict: bool,
}

fn read_preferences(dir: &Path) -> Result<Preferences> {
    let file = match open_local_setting_for_read(&dir.join(SETTINGS), MAX_SETTINGS) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Preferences::default()),
        Err(error) => return Err(error.into()),
    };
    let mut data = Vec::new();
    file.take(MAX_SETTINGS + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_SETTINGS {
        return Err(DaemonError::Io);
    }
    Ok(serde_json::from_slice(&data)?)
}

// Only an Android lab engine can add one exact router. The normal
// device_relay checks still require canonical private IPv4 and a nonzero key.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn android_lab_router() -> Option<&'static str> {
    if cfg!(all(
        target_os = "android",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "android-inbox-lab"
    )) {
        option_env!("WBG_ANDROID_INBOX_LAB_ROUTER")
    } else {
        None
    }
}

#[cfg(any(test, feature = "android-inbox-lab"))]
fn lab_invitation(spec: &str) -> Result<RouteHop> {
    let forbidden = || DaemonError::RemoteTransportDisabled;
    let router = RouteHop::from_peer_spec(spec).map_err(|_| forbidden())?;
    let addr = router
        .addr
        .parse::<std::net::SocketAddrV4>()
        .map_err(|_| forbidden())?;
    if !addr.ip().is_private()
        || addr.port() == 0
        || router.hop_pk == [0; 32]
        || router.to_peer_spec() != spec
    {
        return Err(forbidden());
    }
    Ok(router)
}

#[cfg(feature = "android-inbox-lab")]
pub(super) fn linked_mail_router(dir: &Path) -> Result<RouteHop> {
    let spec = android_lab_router().ok_or(DaemonError::RemoteTransportDisabled)?;
    phone_inbox_router(dir, spec)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn require_unmanaged_client(dir: &Path) -> Result<()> {
    use crate::{config, mesh_access};
    let forbidden = || DaemonError::RemoteTransportDisabled;
    match open_local_setting_for_read(&dir.join(config::PROFILE_ROLE_FILENAME), 16) {
        Ok(file) => {
            let mut role = String::new();
            file.take(17).read_to_string(&mut role)?;
            if role != "client\n" {
                return Err(forbidden());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    for name in [mesh_access::FILE, mesh_access::REQUIRED] {
        if !matches!(std::fs::symlink_metadata(dir.join(name)), Err(e) if e.kind()==io::ErrorKind::NotFound)
        {
            return Err(forbidden());
        }
    }
    Ok(())
}

/// A live device grant only authorizes one manually pinned, numeric router.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn device_relay(dir: &Path, spec: &str) -> Result<RouteHop> {
    use crate::config;
    use std::net::{Ipv4Addr, SocketAddrV4};
    require_unmanaged_client(dir)?;
    let forbidden = || DaemonError::RemoteTransportDisabled;
    let prefs = read_preferences(dir)?;
    let relay = RouteHop::from_peer_spec(spec)?;
    let addr = relay
        .addr
        .parse::<SocketAddrV4>()
        .map_err(|_| forbidden())?;
    let saved = read_saved_relays(dir)?;
    if prefs.strict
        || prefs.mode == Mode::Offline
        || relay.hop_pk == [0; 32]
        || addr.port() == 0
        || spec != relay.to_peer_spec()
        || !(*addr.ip() == Ipv4Addr::LOCALHOST
            || (addr.ip().is_private()
                && (cfg!(all(target_os = "linux", feature = "experimental-remote"))
                    || android_lab_router() == Some(spec))))
        || (prefs.mode != Mode::Automatic && !saved.iter().any(|s| s == spec))
        || config::saved_relay_at(&saved, &relay.addr).is_some_and(|s| s != spec)
        || super::router_controls::RouterControls::load(dir)?
            .blocked
            .contains_key(&relay.hop_pk)
    {
        return Err(forbidden());
    }
    Ok(relay)
}

// A linked phone has no unlocked account or configured remote router.
// Only a dedicated lab build can add one exact private router.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn phone_inbox_router(dir: &Path, spec: &str) -> Result<RouteHop> {
    if read_preferences(dir)? != Preferences::default()
        || !(spec.starts_with("127.0.0.1:") || android_lab_router() == Some(spec))
    {
        return Err(DaemonError::RemoteTransportDisabled);
    }
    device_relay(dir, spec)
}

// Only a confirmed link in the private Android UI can change these settings.
// Returning to the default must never reconnect a saved router, lift a
// strict policy or overwrite a pending change from another profile.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn save_link_mode(dir: &Path, to_offline: bool) -> Result<()> {
    require_unmanaged_client(dir)?;
    let phone = Preferences::default();
    let offline = Preferences {
        mode: Mode::Offline,
        strict: false,
    };
    let (expected, next) = if to_offline {
        (phone, offline)
    } else {
        if !read_saved_relays(dir)?.is_empty() {
            return Err(DaemonError::Forbidden("saved routers".into()));
        }
        (offline, phone)
    };
    let saved = read_preferences(dir)?;
    if saved == next {
        return Ok(());
    }
    if saved != expected {
        return Err(DaemonError::Forbidden("existing network settings".into()));
    }
    write_atomic_0600(&dir.join(SETTINGS), &serde_json::to_vec(&next)?)
}

#[cfg(feature = "android-app")]
pub(super) fn mobile_mailbox_inputs(
    dir: &Path,
) -> Result<(wbg_overlay::HopKeyPair, RouteHop, String)> {
    if read_preferences(dir)?.mode != Mode::RelayOnly {
        return Err(DaemonError::RemoteTransportDisabled);
    }
    let (device, spec) = crate::config::mobile_mailbox_profile(dir)?;
    let router = RouteHop::from_peer_spec(&spec)?;
    if !router
        .addr
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|addr| {
            wbg_overlay::node::is_relay_advertise_addr(addr)
                && wbg_overlay::node::mailbox_check_ip(addr.ip())
        })
        || router.hop_pk == [0; 32]
        || router.hop_pk == device.public_key()
        || super::router_controls::RouterControls::load(dir)?
            .blocked
            .contains_key(&router.hop_pk)
    {
        return Err(DaemonError::RemoteTransportDisabled);
    }
    let mut label = blake3::Hasher::new();
    label.update(b"wbg-mobile-mailbox-target-v1\0");
    label.update(&device.public_key());
    label.update(spec.as_bytes());
    Ok((device, router, label.finalize().to_hex().to_string()))
}

/// Returns a local comparison ID for the device and its sole eligible saved
/// router. This snapshot may be taken while the app is running. It neither
/// contacts the router nor grants approval to do so.
///
/// # Errors
/// Refuses missing or ambiguous client profiles, mesh policies, any mode other
/// than Router only, and blocked or non-private router destinations.
#[cfg(feature = "android-app")]
pub fn mobile_mailbox_target(dir: &Path) -> Result<String> {
    mobile_mailbox_inputs(dir).map(|(_, _, label)| label)
}

/// Checks one previously approved private router for opaque queued envelopes.
/// The profile stays exclusively leased until this one-shot check finishes.
///
/// # Errors
/// Returns an error if the profile is active, the selection changed or the
/// router cannot confirm its current mailbox state. Errors mean unknown.
#[cfg(feature = "android-app")]
pub async fn check_mobile_mailbox<S, F>(
    dir: &Path,
    approved_target: &str,
    connect: impl FnOnce(std::net::SocketAddr) -> F,
) -> Result<bool>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: std::future::Future<Output = std::io::Result<S>>,
{
    let _lease = crate::config::lock_vault_copy(dir)?;
    let (device, router, target) = mobile_mailbox_inputs(dir)?;
    if approved_target != target {
        return Err(DaemonError::ConsentRequired);
    }
    Ok(wbg_overlay::node::check_mailbox_activity_via(&router, &device, false, connect).await?)
}

pub(super) struct NetworkState {
    active: Preferences,
    pub(super) degraded: AtomicBool,
    pub(super) wake: Notify,
    scan_requested: AtomicBool,
    directory_probe: Mutex<()>,
    nearby: Mutex<Vec<String>>,
    diagnostics: Mutex<Diagnostics>,
    watches: broadcast::Sender<PathWatch>,
}

impl NetworkState {
    pub(super) fn load(config: &mut DaemonConfig) -> Self {
        // A damaged setting must never silently restore discovery or fallback.
        let active = if config.relay_enabled {
            Preferences::default()
        } else {
            read_preferences(&config.data_dir).unwrap_or(Preferences {
                mode: Mode::Offline,
                strict: true,
            })
        };
        if active.mode != Mode::Automatic {
            config.automatic_relay_discovery = false;
        }
        if matches!(active.mode, Mode::Offline | Mode::RelayOnly) {
            config.listen_addr = ([127, 0, 0, 1], 0).into();
            config.advertise_on_lan = false;
        }
        if active.mode == Mode::RelayOnly {
            // Preserve a configured egress interface, even with a local listener.
            config.allow_pinned_remote_relays |= config.allow_pinned_relays_in_router_only;
            // Even local routers need explicit keys. Saved pins reconnect as usual.
            config
                .bootstrap_relays
                .retain(|spec| crate::config::is_pinned_remote_peer_spec(spec));
        }
        if active.mode == Mode::Offline {
            config.overlay_interface = None;
            config.bootstrap_relays.clear();
            config.reconnect_saved_relays = false;
            config.allow_pinned_remote_relays = false;
            config.publish_public_handles = false;
        }
        Self {
            active,
            degraded: AtomicBool::new(false),
            wake: Notify::new(),
            scan_requested: AtomicBool::new(false),
            directory_probe: Mutex::new(()),
            nearby: Mutex::new(Vec::new()),
            diagnostics: Mutex::new(Diagnostics::default()),
            watches: broadcast::channel(32).0,
        }
    }

    pub(super) fn offline(&self) -> bool {
        self.active.mode == Mode::Offline
    }

    pub(super) async fn separate_ingress(
        &self,
        live: &[[u8; 32]],
        entries: [[u8; 32]; 2],
    ) -> Option<[[u8; 32]; 2]> {
        if live.len() < 4 {
            return None;
        }
        self.diagnostics
            .lock()
            .await
            .scores
            .separate_ingress(live, entries, Instant::now())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn default_phone_mode(&self) -> bool {
        self.active == Preferences::default()
    }

    // Only an unlocked original phone can have a saved router in Router only.
    // A second device still uses phone_inbox_router and its own default settings.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn phone_owner_router(&self, dir: &Path, spec: &str) -> Result<RouteHop> {
        if self.default_phone_mode() {
            return phone_inbox_router(dir, spec);
        }
        if !self.relay_only()
            || self.strict()
            || read_preferences(dir)? != self.active
            || !(spec.starts_with("127.0.0.1:") || android_lab_router() == Some(spec))
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        // In Router only, device_relay requires the exact saved address and key.
        device_relay(dir, spec)
    }

    // An automatic desktop may use an unsaved loopback router for a
    // conversation. Only a saved pin may be offered to another device.
    #[cfg(target_os = "linux")]
    pub(super) fn desktop_invitation_router(&self, dir: &Path, spec: &str) -> Result<RouteHop> {
        if read_preferences(dir)? != self.active
            || !read_saved_relays(dir)?.iter().any(|saved| saved == spec)
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        device_relay(dir, spec)
    }

    pub(super) fn saved_only(&self) -> bool {
        self.active.mode == Mode::SavedOnly
    }

    pub(super) fn relay_only(&self) -> bool {
        self.active.mode == Mode::RelayOnly
    }

    pub(super) fn strict(&self) -> bool {
        self.active.strict
    }
}

/// Two households can use the same private IP and port. In that case the
/// address says nothing about the other household. Only ask for its key's
/// approved, already live session. Never hand off to the colliding address.
pub(super) fn forwarding_target(
    local: &RouteHop,
    entry: &RouteHop,
    session_route: bool,
) -> Option<RouteHop> {
    if local.hop_pk == entry.hop_pk {
        return None;
    }
    let address = relay_pin_address(&entry.addr);
    if relay_pin_address(&local.addr) != address {
        return Some(entry.clone());
    }
    (session_route
        && address
            .parse::<std::net::SocketAddrV4>()
            .is_ok_and(|a| a.port() != 0 && a.ip().is_private()))
    .then(|| entry.router_session())
}

impl DaemonCore {
    /// Try the original endpoint first for old routers. A translated address
    /// may instead use a pinned, already bound session at the safety router.
    pub(crate) async fn forwarding_hop(
        &self,
        local: &RouteHop,
        entry: &RouteHop,
        session_route: bool,
    ) -> Option<RouteHop> {
        if !self.overlay.mesh_router_allowed(&local.hop_pk)
            || !self.overlay.mesh_router_allowed(&entry.hop_pk)
        {
            return None;
        }
        let mut next = forwarding_target(local, entry, session_route)?;
        let started = Instant::now();
        let mut status = if next != *entry || entry.addr.parse::<std::net::SocketAddr>().is_ok() {
            self.overlay.relay_forward_status(local, &next, false).await
        } else {
            ForwardingStatus::NoRoute
        };
        if status == ForwardingStatus::NoRoute && session_route && next == *entry {
            next = entry.router_session();
            status = self.overlay.relay_forward_status(local, &next, false).await;
        }
        self.record_forwarding(local, entry, status, Some(started.elapsed()))
            .await;
        (status == ForwardingStatus::Available).then_some(next)
    }

    fn transit_first_allowed(&self, first: &RouteHop) -> bool {
        let spec = first.to_peer_spec();
        self.overlay.mesh_router_allowed(&first.hop_pk)
            && self.config.peer_spec_allowed(&spec)
            && (read_saved_relays(&self.config.data_dir)
                .is_ok_and(|saved| self.is_explicitly_pinned_remote_relay(&spec, &saved))
                || self.recommendations().pins.contains(&spec))
    }

    /// Use the separate signed transit list only for an intermediate session.
    /// It never authorizes a connection to a new endpoint.
    pub(crate) async fn approved_dm_transit(
        &self,
        firsts: &[RouteHop],
        dest: &PrivateRoute,
    ) -> Option<SafetyRoute> {
        if !self.relay_forwarding_allowed()
            || !crate::dm_route::is_relay_tunnel_route(dest, self.config.allows_remote_overlay())
        {
            return None;
        }
        let entry = &dest.hops[0];
        let local_key = self.overlay.hop_public_key();
        if entry.hop_pk == local_key
            || dest.target_pk == local_key
            || !self.overlay.mesh_router_allowed(&entry.hop_pk)
            || !self.overlay.mesh_allows(&dest.target_pk)
        {
            return None;
        }
        let dir = self.config.data_dir.join("transit");
        let pins = self.permitted_directory(&dir).pins;
        if pins.is_empty() {
            return None;
        }
        let mut checks = Vec::new();
        // At most two connected first hops and eight independently signed
        // candidates. Keep selection stable in list order across successive DMs.
        for first in firsts
            .iter()
            .filter(|hop| {
                ![local_key, entry.hop_pk, dest.target_pk].contains(&hop.hop_pk)
                    && relay_pin_address(&hop.addr) != relay_pin_address(&entry.addr)
                    && self.transit_first_allowed(hop)
            })
            .take(super::MAX_SAFETY_RELAY_CHECKS)
        {
            for pin in &pins {
                let middle = RouteHop::from_peer_spec(pin).ok()?;
                if !self.config.peer_spec_allowed(pin)
                    || [local_key, first.hop_pk, entry.hop_pk, dest.target_pk]
                        .contains(&middle.hop_pk)
                    || relay_pin_address(&middle.addr) == relay_pin_address(&first.addr)
                    || relay_pin_address(&middle.addr) == relay_pin_address(&entry.addr)
                {
                    continue;
                }
                checks.push(async move {
                    self.overlay
                        .relay_can_forward_via(first, &middle, entry)
                        .await
                        .then_some((first, middle))
                });
            }
        }
        let mut probes = futures_util::stream::iter(checks).buffered(MAX_CONCURRENT_TRANSIT_CHECKS);
        while let Some(candidate) = probes.next().await {
            let Some((first, middle)) = candidate else {
                continue;
            };
            // A list can expire or be replaced while a probe is in flight.
            if self.client_routers().await.contains(first)
                && self.transit_first_allowed(first)
                && self
                    .permitted_directory(&dir)
                    .pins
                    .contains(&middle.to_peer_spec())
            {
                self.record_forwarding(first, entry, ForwardingStatus::Available, None)
                    .await;
                return Some(SafetyRoute::new(vec![
                    first.clone(),
                    middle.router_session(),
                ]));
            }
        }
        None
    }

    async fn record_forwarding(
        &self,
        local: &RouteHop,
        entry: &RouteHop,
        status: ForwardingStatus,
        elapsed: Option<Duration>,
    ) {
        let mut history = self.network.diagnostics.lock().await;
        let pair = (local.hop_pk, entry.hop_pk);
        if let Some(elapsed) = elapsed {
            history.scores.observe(
                pair,
                elapsed,
                status == ForwardingStatus::Available,
                Instant::now(),
            );
        }
        if matches!(
            status,
            ForwardingStatus::NoRoute
                | ForwardingStatus::ApprovalRequired
                | ForwardingStatus::Timeout
        ) {
            if history.stalled.len() >= 64 {
                history.stalled.clear();
            }
            history.stalled.insert(pair);
        } else {
            history.stalled.remove(&pair);
        }
        let pin = local.to_peer_spec();
        if history.paths.len() >= 32 && !history.paths.contains_key(&pin) {
            history.paths.clear();
        }
        history.paths.insert(pin, status);
        if status == ForwardingStatus::Available {
            history.last_success = Some(super::unix_ms());
        } else {
            history.failure = Some((super::unix_ms(), status));
        }
    }

    // A single local connection may have a working path through another
    // router. Record an actual refusal, never infer one from peer counts.
    pub(super) async fn record_shared_router_hold(&self, vault: &wbg_vault::VaultDb, msg_id: &str) {
        let guard = self.unlocked.lock().await;
        if guard
            .as_ref()
            .is_some_and(|rt| std::ptr::eq(rt.vault.as_ref(), vault))
            && vault
                .has_outbox_entry(&format!("dm:{msg_id}"))
                .unwrap_or(false)
        {
            self.network
                .diagnostics
                .lock()
                .await
                .last_shared_router_hold_ms = Some(super::unix_ms());
        }
    }

    pub(super) async fn clear_forwarding_history(&self) {
        *self.network.diagnostics.lock().await = Diagnostics::default();
    }

    pub(crate) async fn watch_dm_path(&self, target: &str, route: &PrivateRoute) {
        if !self.relay_forwarding_allowed()
            || !crate::dm_route::is_relay_tunnel_route(route, self.config.allows_remote_overlay())
        {
            return;
        }
        let entry = &route.hops[0];
        let stalled = self
            .network
            .diagnostics
            .lock()
            .await
            .stalled
            .iter()
            .any(|(_, remote)| *remote == entry.hop_pk);
        if stalled && let Ok(session) = self.vault_session().await {
            let _ = self.network.watches.send(PathWatch {
                target: target.to_owned(),
                route: route.clone(),
                session,
            });
        }
    }

    async fn wait_for_dm_path(&self, job: PathWatch) -> String {
        // Limit every wait to one normal backoff period. A closed vault
        // cancels the wait immediately. The durable journal owns all retries.
        let work = async {
            let mut probes = FuturesUnordered::new();
            let route = &job.route;
            let remote = &route.hops[0];
            for local in self
                .client_routers()
                .await
                .into_iter()
                .filter(|hop| hop.hop_pk != remote.hop_pk)
                .take(super::MAX_SAFETY_RELAY_CHECKS)
            {
                // Only an observed failure can trigger an immediate retry.
                // Repeated writes failing on a healthy route keep their backoff.
                if !self
                    .network
                    .diagnostics
                    .lock()
                    .await
                    .stalled
                    .contains(&(local.hop_pk, remote.hop_pk))
                {
                    continue;
                }
                let entry = remote.router_session();
                probes.push(async move {
                    loop {
                        let started = tokio::time::Instant::now();
                        let status = self
                            .overlay
                            .relay_forward_status(&local, &entry, true)
                            .await;
                        if !matches!(
                            status,
                            ForwardingStatus::NoRoute | ForwardingStatus::ApprovalRequired
                        ) {
                            break (local, status);
                        }
                        // A restored middle link cannot satisfy a direct
                        // long poll. Recheck only this client's approved list.
                        if self
                            .approved_dm_transit(std::slice::from_ref(&local), route)
                            .await
                            .is_some()
                        {
                            break (local, ForwardingStatus::Available);
                        }
                        // When the router has no wait slots, avoid a hot loop.
                        tokio::time::sleep_until(
                            started + Duration::from_millis(super::OUTBOX_PUSH_RETRY_MS),
                        )
                        .await;
                        if !self.client_routers().await.contains(&local) {
                            break (local, ForwardingStatus::NoRoute);
                        }
                    }
                });
            }
            while let Some((local, status)) = probes.next().await {
                if status == ForwardingStatus::Available {
                    self.record_forwarding(&local, remote, status, None).await;
                    let guard = self.unlocked.lock().await;
                    if let Some(rt) = guard.as_ref()
                        && job.session.same_channel(&rt.session_lifetime.subscribe())
                        && rt.vault.wake_dm_outbox(&job.target)?
                    {
                        self.outbox_notify.notify_one();
                    }
                    break;
                }
            }
            Ok(())
        };
        let mut session = job.session.clone();
        let _ = tokio::time::timeout(
            Duration::from_millis(super::MAX_DM_RETRY_MS),
            during_vault_session(&mut session, work),
        )
        .await;
        job.target
    }

    pub(super) fn spawn_path_watcher(
        core: Arc<Self>,
        mut stop: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let mut requests = core.network.watches.subscribe();
        tokio::spawn(async move {
            let mut waiting = FuturesUnordered::new();
            let mut targets = HashSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    Some(target) = waiting.next(), if !waiting.is_empty() => {
                        targets.remove(&target);
                    }
                    request = requests.recv(), if waiting.len() < MAX_PATH_WATCHES => {
                        if let Ok(job) = request && targets.insert(job.target.clone()) {
                            waiting.push(core.wait_for_dm_path(job));
                        }
                    }
                }
            }
        })
    }

    pub(super) fn discovery_allowed(&self) -> bool {
        self.config.automatic_relay_discovery
            && self.config.reconnect_saved_relays
            && self.config.allow_pinned_remote_relays
            && !self.config.relay_enabled
            && self.config.overlay_interface.is_none()
    }

    fn permitted_directory(&self, dir: &Path) -> Directory {
        let mut directory = router_directory::load(dir);
        let listed = directory.pins.len();
        let mut position = 0;
        directory.pins.retain(|pin| {
            position += 1;
            let allowed = RouteHop::from_peer_spec(pin)
                .is_ok_and(|hop| self.overlay.mesh_router_allowed(&hop.hop_pk));
            if !allowed {
                directory.excluded_positions.push(position);
            }
            allowed
        });
        if listed > 0 && directory.pins.is_empty() {
            directory.status = "excluded";
        }
        directory
    }

    // A manual network takes priority, even when all of its routers are down.
    // Never add a recommendation to an existing private configuration.
    fn directory_enabled(&self) -> bool {
        self.config.private_router_directory
            || (self.discovery_allowed()
                && self.config.bootstrap_relays.is_empty()
                && read_saved_relays(&self.config.data_dir).is_ok_and(|pins| pins.is_empty()))
    }

    pub(super) fn recommendations(&self) -> Directory {
        if self.directory_enabled() {
            return self.permitted_directory(&self.config.data_dir);
        }
        Directory {
            status: "disabled",
            pins: Vec::new(),
            remaining_seconds: None,
            excluded_positions: Vec::new(),
        }
    }

    fn probe_list(&self) -> Result<(router_directory::AcceptedIssue, Vec<String>)> {
        let dir = &self.config.data_dir;
        if !self.directory_enabled()
            || !self.config.allow_pinned_remote_relays
            || self.config.overlay_interface.is_some()
            || self.network.active.mode != Mode::Automatic
            || (!self.config.private_router_directory
                && !read_preferences(dir).is_ok_and(|prefs| prefs.mode == Mode::Automatic))
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        router_directory::recorded_list(dir)
            .filter(|(_, pins)| !pins.is_empty())
            .ok_or_else(|| DaemonError::Conflict("no current installed router list".into()))
    }

    /// Host-only, one explicit request at a time. No caller-supplied endpoint,
    /// alternate directory, tunnel, discovery, retry history or pin mutation.
    pub(crate) async fn probe_directory(&self, consent: bool) -> Result<Value> {
        if !consent {
            return Err(DaemonError::ConsentRequired);
        }
        let _guard = self
            .network
            .directory_probe
            .try_lock()
            .map_err(|_| DaemonError::LocalRequestBusy)?;
        let (issue, pins) = self.probe_list()?;
        let work = async {
            // Revalidate before each pair and discard mixed-issue results.
            let still_current = || -> Result<()> {
                if self.probe_list()?.0 != issue {
                    return Err(DaemonError::Conflict(
                        "router list changed during check".into(),
                    ));
                }
                Ok(())
            };
            let mut results = Vec::with_capacity(pins.len());
            for pair in pins.chunks(2) {
                still_current()?;
                if let [first, second] = pair {
                    let (a, b) = tokio::join!(self.probe_pin(first), self.probe_pin(second));
                    results.extend([a, b]);
                } else {
                    results.push(self.probe_pin(&pair[0]).await);
                }
            }
            still_current()?;
            Ok(json!({"results": results}))
        };
        if self.config.private_router_directory {
            work.await
        } else {
            self.preview_in_vault(consent, work).await
        }
    }

    async fn probe_pin(&self, pin: &str) -> &'static str {
        let Ok(hop) = RouteHop::from_peer_spec(pin) else {
            return "unverified";
        };
        if hop.hop_pk == self.overlay.hop_public_key() {
            return "self";
        }
        if !self.config.peer_spec_allowed(pin) || !self.overlay.mesh_router_allowed(&hop.hop_pk) {
            return "excluded";
        }
        // A directory router uses the signed list as its sole pin store.
        // Clients also check their saved pins and bootstrap configuration.
        let config = (!self.config.private_router_directory).then_some(&self.config);
        let proof = crate::relay_trust::preview_with_access(
            pin,
            config,
            Some(&self.overlay),
            self.managed_mesh(),
        );
        match tokio::time::timeout(Duration::from_secs(4), proof).await {
            Err(_) => "timeout",
            Ok(Ok(reply)) if reply.peer_spec.as_deref() == Some(pin) => "verified",
            Ok(Ok(_)) => "key_mismatch",
            Ok(Err(error)) => match error.http_status().2 {
                "relay_timeout" => "timeout",
                "relay_connection_refused" => "refused",
                "relay_unreachable" => "unreachable",
                // The answering key itself may be blocked. That is a
                // failed proof, not a policy skip before opening a socket.
                _ => "unverified",
            },
        }
    }

    /// Read existing authenticated tunnels and automatic dial outcomes only.
    /// No probe, address lookup or permission changes on a status request.
    pub(super) async fn directory_connections(&self, directory: &Directory) -> Value {
        if directory.status == "disabled" {
            return Value::Null;
        }
        let mut disconnected = Vec::new();
        let mut connected = 0_usize;
        let mut excluded = directory.excluded_positions.len();
        let mut self_listed = false;
        // Preserve the publisher's numbering across exclusions and self entries.
        let positions = (1..).filter(|n| !directory.excluded_positions.contains(n));
        for (position, spec) in positions.zip(&directory.pins) {
            let Ok(hop) = RouteHop::from_peer_spec(spec) else {
                continue;
            };
            if hop.hop_pk == self.overlay.hop_public_key() {
                self_listed = true;
            } else if !self.config.peer_spec_allowed(spec) {
                excluded += 1;
            } else if self.overlay.has_live_relay_tunnel(&hop).await {
                connected += 1;
            } else {
                disconnected.push((position, spec));
            }
        }
        let history = self.network.diagnostics.lock().await;
        let mut failures = BTreeMap::<_, Vec<usize>>::new();
        let mut failed = 0_usize;
        for (position, spec) in &disconnected {
            if let Some(reason) = history.directory_failures.get(*spec) {
                failures.entry(*reason).or_default().push(*position);
                failed += 1;
            }
        }
        json!({
            "eligible": connected + disconnected.len(), "connected": connected,
            "failed": failed, "failure_reasons": failures.keys().collect::<Vec<_>>(),
            "failure_entries": failures, "excluded": excluded,
            "self_listed": self_listed, "remaining_seconds": directory.remaining_seconds,
        })
    }

    fn first_android_router(&self, saved: Option<&Preferences>, relays: &[RouteHop]) -> bool {
        self.config.allow_pinned_relays_in_router_only
            && self.network.relay_only()
            && saved == Some(&self.network.active)
            && !self.overlay.mesh_restricted()
            && !self.config.private_router_directory
            && self.config.overlay_interface.is_none()
            && self.config.bootstrap_relays.is_empty()
            && relays.is_empty()
            && read_saved_relays(&self.config.data_dir).is_ok_and(|pins| pins.is_empty())
    }

    // This suggestion cannot dial or save a pin. The normal preview and
    // Connect routes still admit the peer before device_relay can use it.
    #[cfg(feature = "android-inbox-lab")]
    pub(crate) async fn android_lab_invitation(&self) -> Result<Value> {
        let session = self.vault_session().await?;
        let spec = android_lab_router().ok_or(DaemonError::RemoteTransportDisabled)?;
        let relays = self.client_routers().await;
        let dir = &self.config.data_dir;
        require_unmanaged_client(dir)?;
        let saved = read_preferences(dir)?;
        if !self.first_android_router(Some(&saved), &relays) || self.network.strict() {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let router = lab_invitation(spec)?;
        if super::router_controls::RouterControls::load(dir)?
            .blocked
            .contains_key(&router.hop_pk)
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        require_vault_session(&session)?;
        Ok(json!({"lab_router": spec}))
    }

    pub(crate) async fn network_status(&self) -> Result<Value> {
        let session = self.vault_session().await?;
        let saved = read_preferences(&self.config.data_dir);
        let prefs = saved.as_ref().unwrap_or(&self.network.active);
        let relays = self.client_routers().await;
        let directory = self.recommendations();
        let directory_connections = self.directory_connections(&directory).await;
        let lan_enabled = !self.overlay.mesh_restricted()
            && self.discovery_allowed()
            && relays.is_empty()
            && directory.status != "disabled";
        // Only the Android wrapper can offer this foreground action. The normal
        // scan endpoint stays off in Router only, even on the phone.
        let android_wifi_scan_allowed = self.first_android_router(saved.as_ref().ok(), &relays);
        let nearby = if lan_enabled {
            self.network.nearby.lock().await.clone()
        } else {
            Vec::new()
        };
        let ((pending, awaiting, retries), (delivered, read)) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            (
                rt.vault.dm_delivery_counts(&rt.account_id_str)?,
                rt.vault.confirmed_dm_counts(&rt.account_id_str)?,
            )
        };
        let history = self.network.diagnostics.lock().await;
        let forwarding_for = |hop: &RouteHop| history.paths.get(&hop.to_peer_spec()).copied();
        let links: Vec<_> = relays
            .iter()
            .map(|hop| {
                let forwarding =
                    forwarding_for(hop).map_or_else(|| json!("unknown"), |status| json!(status));
                json!({"address":hop.addr, "direction":"outgoing", "forwarding":forwarding})
            })
            .collect();
        require_vault_session(&session)?;
        Ok(json!({
            "diagnostics": {
                "links": links, "pending_dms": pending, "waiting_for_receipt": awaiting,
                "delivered_dms": delivered, "read_dms": read,
                "retry_attempts": retries, "last_success_ms": history.last_success,
                "last_shared_router_hold_ms": history.last_shared_router_hold_ms,
                "last_failure": history.failure.map(|(_, status)| status),
                "last_failure_ms": history.failure.map(|(when, _)| when),
            },
            "mode": prefs.mode, "strict": prefs.strict,
            "active_mode": self.network.active.mode, "active_strict": self.network.active.strict,
            "restart_required": *prefs != self.network.active,
            "settings_unavailable": saved.is_err(),
            "discovery_enabled": self.discovery_allowed(),
            "lan_enabled": lan_enabled,
            "android_wifi_scan_allowed": android_wifi_scan_allowed,
            "nearby": nearby,
            "recommendations": directory.pins.len(),
            "directory_status": directory.status,
            "directory_connections": directory_connections,
            "single_relay": (relays.len() == 1 &&
                forwarding_for(&relays[0]) != Some(ForwardingStatus::Available)) ||
                self.network.degraded.load(Ordering::Relaxed),
        }))
    }

    pub(crate) async fn save_network_preferences(&self, prefs: Preferences) -> Result<Value> {
        if self.config.relay_enabled {
            return Err(DaemonError::Forbidden("client settings only".into()));
        }
        {
            let unlocked = self.unlocked.lock().await;
            unlocked.as_ref().ok_or(DaemonError::VaultLocked)?;
            write_atomic_0600(
                &self.config.data_dir.join(SETTINGS),
                &serde_json::to_vec(&prefs)?,
            )?;
        }
        self.network_status().await
    }

    pub(crate) async fn request_network_scan(&self) -> Result<Value> {
        let status = self.network_status().await?;
        if status["lan_enabled"] == true {
            self.network.scan_requested.store(true, Ordering::Relaxed);
            self.network.wake.notify_one();
        }
        Ok(status)
    }

    // An unavailable UDP interface or a slow directory peer must not delay
    // startup, a manual connection, saved relay retries or the outbox.
    pub(super) fn spawn_network_worker(
        core: Arc<Self>,
        mut stop: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut last_scan = None;
            let mut previous = Vec::new();
            let mut notify_first = core.config.notify_first_router;
            let mut retries = RelayRetries::default();
            let mut cursor = 0;
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    () = core.network.wake.notified() => {},
                    () = tokio::time::sleep(RECHECK) => {},
                }
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    () = async {
                        let directory = core.recommendations();
                        for pin in &previous {
                            if !directory.pins.contains(pin)
                                && let Ok(hop) = RouteHop::from_peer_spec(pin)
                            {
                                core.overlay.retire_discovered_relay(&hop).await;
                            }
                        }
                        previous = directory.pins;
                        core.network.diagnostics.lock().await.directory_failures
                            .retain(|spec, _| previous.contains(spec));
                        if core.config.private_router_directory {
                            // Router profiles have no vault. The directory is
                            // their only source of outbound connection pins.
                            {
                                let _guard = core.relay_pins.write().await;
                                let mut incoming = crate::config::read_inbound_routers(&core.config.data_dir)
                                    .unwrap_or_default();
                                incoming.retain(|hop| previous.contains(&hop.to_peer_spec()));
                                core.overlay.set_inbound_router_pins(incoming).await;
                            }
                            core.try_recommendations(&previous, None, &mut retries, &mut cursor).await;
                            if notify_first && !core.overlay.relay_peers().await.is_empty() {
                                notify_first = false;
                                eprintln!("Connected to the first router in your private directory.");
                            }
                            return;
                        }
                        let Ok(mut session) = core.vault_session().await else {
                            core.network.nearby.lock().await.clear();
                            last_scan = None;
                            return;
                        };
                        if directory.status == "disabled" {
                            core.network.nearby.lock().await.clear();
                            return;
                        }
                        let requested = core.network.scan_requested.swap(false, Ordering::Relaxed);
                        let pause = if requested { MIN_SCAN_INTERVAL } else { SCAN_INTERVAL };
                        let scan = async {
                            if core.overlay.mesh_restricted() || !core.overlay.relay_peers().await.is_empty() {
                                core.network.nearby.lock().await.clear();
                            } else if requested || previous.is_empty() {
                                if last_scan.is_none_or(|at: Instant| at.elapsed() >= pause) {
                                    last_scan = Some(Instant::now());
                                    let hints = lan_discovery::discover().await;
                                    *core.network.nearby.lock().await = hints;
                                } else if requested {
                                    // Keep a retry when an interface comes up just after a probe.
                                    core.network.scan_requested.store(true, Ordering::Relaxed);
                                }
                            }
                        };
                        let valid = session.clone();
                        let _ = during_vault_session(&mut session, async {
                            tokio::join!(scan, core.try_recommendations(&previous, Some(&valid), &mut retries, &mut cursor));
                            Ok(())
                        }).await;
                    } => {},
                }
            }
        })
    }

    async fn try_recommendations(
        &self,
        pins: &[String],
        session: Option<&watch::Receiver<()>>,
        retries: &mut RelayRetries,
        cursor: &mut usize,
    ) {
        retries.retain(pins.iter().map(String::as_str));
        if pins.is_empty() {
            return;
        }
        let known = self.overlay.peers().await;
        let slots = 2_usize.saturating_sub(known.iter().filter(|p| p.relay_capable).count());
        if slots == 0 {
            return;
        }
        let candidates: Vec<_> = pins
            .iter()
            .cycle()
            .skip(*cursor % pins.len())
            .take(pins.len())
            .filter(|pin| {
                retries.ready(pin)
                    && RouteHop::from_peer_spec(pin).is_ok_and(|hop| {
                        hop.hop_pk != self.overlay.hop_public_key()
                            && !known
                                .iter()
                                .any(|p| p.addr == hop.addr || p.hop_x25519_pk == hop.hop_pk)
                    })
            })
            .take(slots)
            .collect();
        *cursor = (*cursor + candidates.len()) % pins.len();
        let mut attempts = FuturesUnordered::new();
        for pin in candidates {
            attempts.push(async move {
                let _guard = self.relay_pins.read().await;
                let check = || {
                    match session {
                        Some(session) => require_vault_session(session)?,
                        None if self.config.private_router_directory => {}
                        None => return Err(DaemonError::VaultLocked),
                    }
                    if !self.config.peer_spec_allowed(pin)
                        || !self.recommendations().pins.contains(pin)
                    {
                        return Err(DaemonError::RemoteTransportDisabled);
                    }
                    Ok(())
                };
                let result = match check() {
                    Ok(()) => self
                        .overlay
                        .connect_recommended_relay_checked(pin, |_| check())
                        .await
                        .map(|_| ()),
                    Err(err) => Err(err),
                };
                (pin, result)
            });
        }
        while let Some((pin, result)) = attempts.next().await {
            let connected = result.is_ok();
            retries.record(pin.clone(), connected);
            {
                let mut history = self.network.diagnostics.lock().await;
                // A canceled session or a policy change is not a failed handshake.
                if let Err(err @ DaemonError::Overlay(_)) = result {
                    let reason = match err.during_relay_setup().http_status().2 {
                        code @ ("relay_timeout"
                        | "relay_connection_refused"
                        | "relay_unreachable"
                        | "relay_verification_failed"
                        | "relay_not_router"
                        | "relay_connection_interrupted") => code,
                        _ => "unknown",
                    };
                    history.directory_failures.insert(pin.clone(), reason);
                } else {
                    history.directory_failures.remove(pin);
                }
            }
            if connected && !self.config.private_router_directory {
                let _ = self.reconcile_primary_relay(None, false).await;
                self.outbox_notify.notify_one();
                self.sync_notify.notify_one();
                self.emit_peer_status().await;
            }
        }
    }
}

#[cfg(test)]
#[path = "transit_tests.rs"]
mod transit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router_directory::install_test_directory;
    use crate::{AcceptInviteRequest, CreateAccountRequest, DaemonHandle, SelectServerRequest};
    use wbg_overlay::{AppMessage, PrivateRoute};

    #[test]
    fn lab_invitation_requires_a_canonical_private_pin() {
        let pin = RouteHop::new("192.168.1.5:19410", [5; 32]).to_peer_spec();
        assert_eq!(lab_invitation(&pin).unwrap().to_peer_spec(), pin);
        for invalid in [
            pin.replace("19410", "0"),
            pin.replace("192.168.1.5", "127.0.0.1"),
            pin.replace("192.168.1.5", "203.0.113.5"),
            pin.replace("192.168.1.5", "router.example"),
            RouteHop::new("192.168.1.5:19410", [0; 32]).to_peer_spec(),
            format!("{pin}#extra"),
        ] {
            assert!(lab_invitation(&invalid).is_err());
        }
    }

    #[test]
    fn phone_owner_router_only_requires_the_current_saved_test_pin() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let mut cfg = DaemonConfig::new(dir);
        let default = NetworkState::load(&mut cfg);
        let pin = RouteHop::new("127.0.0.1:19410", [5; 32]).to_peer_spec();
        assert!(default.phone_owner_router(dir, &pin).is_ok());
        write_atomic_0600(
            &dir.join(SETTINGS),
            br#"{"mode":"relay_only","strict":false}"#,
        )
        .unwrap();
        assert!(default.phone_owner_router(dir, &pin).is_err());
        let owner = NetworkState::load(&mut cfg);
        assert!(owner.phone_owner_router(dir, &pin).is_err());
        crate::config::save_connected_relay(dir, &pin).unwrap();
        assert!(owner.phone_owner_router(dir, &pin).is_ok());
        assert!(phone_inbox_router(dir, &pin).is_err());
        for spec in [
            RouteHop::new("127.0.0.1:19410", [6; 32]).to_peer_spec(),
            RouteHop::new("127.0.0.1:19411", [5; 32]).to_peer_spec(),
            RouteHop::new("192.168.1.5:19410", [5; 32]).to_peer_spec(),
        ] {
            assert!(owner.phone_owner_router(dir, &spec).is_err());
        }
        write_atomic_0600(&dir.join(SETTINGS), br#"{"mode":"offline","strict":false}"#).unwrap();
        assert!(owner.phone_owner_router(dir, &pin).is_err());
    }

    #[test]
    fn overlapping_lans_require_distinct_keys_and_a_session() {
        let local = RouteHop::new("192.168.1.10:19410", [1; 32]);
        let remote = RouteHop::new(&local.addr, [2; 32]);
        assert_eq!(
            forwarding_target(&local, &remote, true),
            Some(remote.router_session())
        );
        assert_eq!(forwarding_target(&local, &remote, false), None);
        assert_eq!(forwarding_target(&local, &local, true), None);
        let mapped = RouteHop::new("[::ffff:192.168.1.10]:19410", [2; 32]);
        assert_eq!(
            forwarding_target(&local, &mapped, true),
            Some(remote.router_session())
        );
        for addr in [
            "203.0.113.1:19410",
            "router.example:19410",
            "127.0.0.1:19410",
        ] {
            let other = RouteHop::new(addr, [2; 32]);
            assert_eq!(
                forwarding_target(&RouteHop::new(addr, [1; 32]), &other, true),
                None
            );
            assert_eq!(forwarding_target(&local, &other, true), Some(other));
        }
    }

    fn client(dir: &Path) -> DaemonConfig {
        let mut cfg = DaemonConfig::new(dir);
        cfg.allow_pinned_remote_relays = true;
        cfg.reconnect_saved_relays = true;
        cfg
    }

    async fn router(dir: &Path) -> DaemonHandle {
        let mut cfg = DaemonConfig::new(dir);
        cfg.relay_enabled = true;
        DaemonHandle::spawn(cfg).await.unwrap()
    }

    async fn create(node: &DaemonHandle, name: &str) -> String {
        node.core
            .create_account(CreateAccountRequest {
                alias: name.into(),
                passphrase: "local fixture only".into(),
                home_domain: None,
            })
            .await
            .unwrap()
            .account
            .account_id
    }

    async fn wait_for_relay(node: &DaemonHandle, expected: &str) {
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let peers = node.core.client_routers().await;
                if peers.len() == 1 && peers[0].to_peer_spec() == expected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("only the authorized router should be live");
    }

    #[tokio::test]
    async fn private_router_profiles_follow_only_their_own_signed_introductions() {
        fn profile(dir: &Path) -> DaemonConfig {
            let mut cfg = DaemonConfig::new(dir);
            cfg.allow_pinned_remote_relays = true;
            cfg.managed_router = true;
            cfg.relay_enabled = true;
            cfg.automatic_relay_discovery = false;
            cfg.private_router_directory = true;
            cfg
        }
        let root = tempfile::tempdir().unwrap();
        let east = router(&root.path().join("east")).await;
        let west = router(&root.path().join("west")).await;
        let a_dir = root.path().join("profile-a");
        let b_dir = root.path().join("profile-b");
        let a = DaemonHandle::spawn(profile(&a_dir)).await.unwrap();
        assert!(a.overlay().peers().await.is_empty());
        let withdrawal =
            router_directory::install_withdrawable_test_directory(&a_dir, &[east.peer_spec()]);
        install_test_directory(&b_dir, &[west.peer_spec()]);
        let b = DaemonHandle::spawn(profile(&b_dir)).await.unwrap();
        a.core.network.wake.notify_one();
        wait_for_relay(&a, &east.peer_spec()).await;
        wait_for_relay(&b, &west.peer_spec()).await;
        assert_ne!(a.overlay().hop_public_key(), b.overlay().hop_public_key());
        assert!(a.overlay().known_relay_specs().await.is_empty());
        assert!(b.overlay().known_relay_specs().await.is_empty());
        assert!(
            a.core
                .select_server(SelectServerRequest {
                    domain: west.peer_spec()
                })
                .await
                .is_err()
        );
        assert_eq!(
            east.overlay().inbound_router_links().await,
            [a.overlay().local_route_hop()]
        );
        let status = a.core.router_links(None).await.unwrap();
        assert_eq!(status["directory_status"], "ready");
        assert_eq!(status["directory_connections"]["connected"], 1);
        assert_eq!(status["directory_connections"]["eligible"], 1);
        assert_eq!(status["directory_connections"]["self_listed"], false);
        assert_eq!(status["outgoing_connected"], true);
        assert_eq!(status["incoming_observed"], false);
        assert_eq!(
            east.core.router_links(None).await.unwrap()["incoming_observed"],
            true
        );
        // Knowing a private listener does not authorize the other profile
        // to become one of its return paths.
        west.overlay().connect_relay(&a.peer_spec()).await.unwrap();
        let other = crate::relay_trust::fingerprint(&west.overlay().hop_public_key());
        assert!(matches!(
            a.core.router_links(Some((other, true))).await,
            Err(DaemonError::Forbidden(_))
        ));
        assert!(a.core.router_links(None).await.unwrap()["links"].as_array().unwrap().iter()
            .any(|link| link["directory_allowed"] == false && link["can_forward_back"] == false));
        // A signed withdrawal removes the last temporary route, even
        // when another profile has a healthy router on the same LAN.
        crate::config::write_atomic_0600(&a_dir.join("router-directory.json"), &withdrawal)
            .unwrap();
        a.core.network.wake.notify_one();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !a.overlay().peers().await.is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("withdrawn router must disconnect");
        let identity = a.overlay().hop_public_key();
        a.shutdown().await;
        let a = DaemonHandle::spawn(profile(&a_dir)).await.unwrap();
        assert_eq!(a.overlay().hop_public_key(), identity);
        assert_eq!(
            a.core.router_links(None).await.unwrap()["directory_status"],
            "withdrawn"
        );
        assert!(a.overlay().peers().await.is_empty());
        std::fs::remove_file(a_dir.join("router-directory.json")).unwrap();
        assert_eq!(a.core.recommendations().status, "invalid");
        assert!(a.overlay().peers().await.is_empty());
        install_test_directory(&a_dir, &[a.peer_spec()]);
        let own = a.core.router_links(None).await.unwrap();
        assert_eq!(own["directory_connections"]["self_listed"], true);
        assert_eq!(own["directory_connections"]["eligible"], 0);
        assert_eq!(own["directory_connections"]["failed"], 0);
        wait_for_relay(&b, &west.peer_spec()).await;
        for node in [a, b, east, west] {
            node.shutdown().await;
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn private_list_probe_checks_only_current_permitted_pins() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("client");
        crate::config::ensure_private_dir(&dir).unwrap();
        let east = router(&root.path().join("east")).await;
        let west = router(&root.path().join("west")).await;
        let wrong = RouteHop::new(west.listen_addr_string(), [5; 32]).to_peer_spec();
        let withdrawal =
            router_directory::install_withdrawable_test_directory(&dir, &[wrong, east.peer_spec()]);
        let node = DaemonHandle::spawn(client(&dir)).await.unwrap();
        let core = &node.core;
        assert!(matches!(
            core.probe_directory(false).await,
            Err(DaemonError::ConsentRequired)
        ));
        assert!(matches!(
            core.probe_directory(true).await,
            Err(DaemonError::Conflict(_))
        ));
        router_directory::install_router_directory(&dir, &dir).unwrap();
        assert!(matches!(
            core.probe_directory(true).await,
            Err(DaemonError::VaultLocked)
        ));
        create(&node, "Operator").await;
        wait_for_relay(&node, &east.peer_spec()).await;
        assert_eq!(
            core.probe_directory(true).await.unwrap(),
            json!({"results":["key_mismatch","verified"]})
        );
        assert!(read_saved_relays(&dir).unwrap().is_empty());
        assert_eq!(core.client_routers().await.len(), 1);
        // A previous key at this address cannot vouch for the current router.
        let current = RouteHop::from_peer_spec(&east.peer_spec()).unwrap();
        let mut previous = current.clone();
        previous.hop_pk[0] ^= 1;
        let onward = RouteHop::from_peer_spec(&west.peer_spec()).unwrap();
        for (hop, expected, limited) in
            [(&previous, "unknown", true), (&current, "available", false)]
        {
            core.record_forwarding(hop, &onward, ForwardingStatus::Available, None)
                .await;
            let status = core.network_status().await.unwrap();
            let diagnostics = &status["diagnostics"];
            assert_eq!(diagnostics["links"][0]["forwarding"], expected);
            assert_eq!(status["single_relay"], limited);
            for pin in [&previous, &current, &onward] {
                assert!(
                    !diagnostics
                        .to_string()
                        .contains(pin.to_peer_spec().split_once('#').unwrap().1)
                );
            }
        }
        node.overlay().set_excluded_keys(vec![[5; 32]]).await;
        assert_eq!(
            core.probe_directory(true).await.unwrap(),
            json!({"results":["excluded","verified"]})
        );
        crate::config::write_atomic_0600(&dir.join("router-directory.json"), &withdrawal).unwrap();
        assert!(matches!(
            core.probe_directory(true).await,
            Err(DaemonError::Conflict(_))
        ));
        core.save_network_preferences(Preferences {
            mode: Mode::Offline,
            strict: true,
        })
        .await
        .unwrap();
        assert!(matches!(
            core.probe_directory(true).await,
            Err(DaemonError::RemoteTransportDisabled)
        ));
        node.shutdown().await;
        east.shutdown().await;
        west.shutdown().await;
    }

    #[tokio::test]
    async fn automatic_clients_exchange_encrypted_text_and_follow_directory_changes() {
        let root = tempfile::tempdir().unwrap();
        let relay = router(&root.path().join("first")).await;
        let second = router(&root.path().join("second")).await;
        let wrong = RouteHop::new(second.listen_addr_string(), [5; 32]).to_peer_spec();
        let alice_dir = root.path().join("alice");
        let bob_dir = root.path().join("bob");
        for dir in [&alice_dir, &bob_dir] {
            install_test_directory(dir, &[wrong.clone(), relay.peer_spec()]);
        }
        let alice = DaemonHandle::spawn(client(&alice_dir)).await.unwrap();
        let bob = DaemonHandle::spawn(client(&bob_dir)).await.unwrap();
        assert!(alice.core.network_status().await.is_err());
        assert!(alice.overlay().peers().await.is_empty());
        let alice_id = create(&alice, "Alice").await;
        let bob_id = create(&bob, "Bob").await;
        wait_for_relay(&alice, &relay.peer_spec()).await;
        wait_for_relay(&bob, &relay.peer_spec()).await;
        let status = alice.core.network_status().await.unwrap();
        assert_eq!(status["single_relay"], true);
        assert_eq!(status["directory_status"], "ready");
        exchange_text(&alice, &alice_id, &bob, &bob_id).await;
        let status = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let status = alice.core.network_status().await.unwrap();
                if status["directory_connections"]["failed"] == 1 {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("the second endpoint rejected the wrong pin");
        let report = &status["directory_connections"];
        assert_eq!(report["eligible"], 2);
        assert_eq!(report["connected"], 1);
        assert_eq!(
            report["failure_reasons"],
            json!(["relay_verification_failed"])
        );
        assert!(report["remaining_seconds"].as_u64().unwrap() > 0);
        assert_eq!(
            report["failure_entries"],
            json!({"relay_verification_failed": [1]})
        );
        assert!(!report.to_string().contains(&second.listen_addr_string()));
        assert!(
            !report
                .to_string()
                .contains(wrong.split_once('#').unwrap().1)
        );
        assert!(read_saved_relays(&alice_dir).unwrap().is_empty());
        // Preference is temporary. Only an exact, confirmed promotion
        // should survive when the publisher withdraws both entries.
        let withdrawal = router_directory::install_withdrawable_test_directory(
            &bob_dir,
            &[relay.peer_spec(), second.peer_spec()],
        );
        bob.core.network.wake.notify_one();
        let standby = RouteHop::from_peer_spec(&second.peer_spec()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !bob.overlay().has_live_relay_tunnel(&standby).await {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("second recommendation should connect");
        let request = |peer_spec: String, confirm_recommendation| crate::types::RelayPinRequest {
            peer_spec,
            confirm_recommendation,
        };
        let preferred = bob
            .core
            .prefer_connected_relay(request(second.peer_spec(), false))
            .await
            .unwrap();
        let entries = preferred.relay_connections.unwrap().entries;
        assert_eq!(
            entries[0].save_spec.as_deref(),
            Some(second.peer_spec().as_str())
        );
        assert!(entries[0].temporary_recommendation && !entries[0].saved);
        let unconfirmed = serde_json::from_value(json!({"peer_spec": second.peer_spec()})).unwrap();
        assert!(matches!(
            bob.core.save_live_relay(unconfirmed).await,
            Err(DaemonError::Conflict(_))
        ));
        assert!(read_saved_relays(&bob_dir).unwrap().is_empty());
        let saved = bob
            .core
            .save_live_relay(request(relay.peer_spec(), true))
            .await
            .unwrap();
        assert!(saved.relay_connections.unwrap().entries.iter().any(
            |row| row.saved_spec.as_deref() == Some(relay.peer_spec().as_str())
                && !row.temporary_recommendation
        ));
        crate::config::write_atomic_0600(&bob_dir.join("router-directory.json"), &withdrawal)
            .unwrap();
        assert!(matches!(
            bob.core
                .save_live_relay(request(second.peer_spec(), true))
                .await,
            Err(DaemonError::Conflict(_))
        ));
        bob.core.network.wake.notify_one();
        wait_for_relay(&bob, &relay.peer_spec()).await;
        assert!(matches!(
            bob.core
                .save_live_relay(request(second.peer_spec(), false))
                .await,
            Err(DaemonError::Conflict(_))
        ));
        assert_eq!(read_saved_relays(&bob_dir).unwrap(), [relay.peer_spec()]);

        // Move the bad pin behind a router excluded by policy. It is still
        // entry 2, even though the client is permitted to try just one.
        install_test_directory(&alice_dir, &[relay.peer_spec(), wrong]);
        alice
            .overlay()
            .set_excluded_keys(vec![relay.overlay().hop_public_key()])
            .await;
        let status = alice.core.network_status().await.unwrap();
        assert_eq!(status["directory_connections"]["excluded"], 1);
        assert_eq!(
            status["directory_connections"]["failure_entries"],
            json!({"relay_verification_failed": [2]})
        );
        install_test_directory(&alice_dir, &[second.peer_spec()]);
        alice.core.network.wake.notify_one();
        wait_for_relay(&alice, &second.peer_spec()).await;
        let status = alice.core.network_status().await.unwrap();
        assert_eq!(status["directory_connections"]["failed"], 0);
        assert_eq!(
            status["directory_connections"]["failure_entries"],
            json!({})
        );
        assert_eq!(
            status["directory_connections"]["failure_reasons"],
            json!([])
        );
        alice
            .overlay()
            .set_mesh_access(wbg_overlay::MeshAccess::restricted(
                vec![relay.overlay().hop_public_key()],
                vec![],
            ))
            .await;
        let status = alice.core.network_status().await.unwrap();
        assert_eq!(status["directory_status"], "excluded");
        assert_eq!(status["directory_connections"]["excluded"], 1);
        assert_eq!(status["directory_connections"]["eligible"], 0);
        assert_eq!(status["directory_connections"]["connected"], 0);
        assert_eq!(status["lan_enabled"], false);
        alice.shutdown().await;
        bob.shutdown().await;
        second.shutdown().await;
        relay.shutdown().await;
    }

    async fn exchange_text(alice: &DaemonHandle, alice_id: &str, bob: &DaemonHandle, bob_id: &str) {
        let invite = alice.core.create_invite().await.unwrap();
        assert!(invite.has_router_route);
        bob.core
            .accept_invite(AcceptInviteRequest {
                invite_code: invite.invite_code.clone(),
                alias: None,
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(6), async {
            while alice
                .core
                .list_contacts()
                .await
                .unwrap()
                .contacts
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            for (from, to, author, recipient, body) in [
                (alice, bob, alice_id, bob_id, "hello"),
                (bob, alice, bob_id, alice_id, "received"),
            ] {
                let message = serde_json::from_value(json!({"body": body})).unwrap();
                from.core.send_dm(recipient, message).await.unwrap();
                loop {
                    let messages = to.core.list_dm_messages(author).await.unwrap().messages;
                    if messages
                        .iter()
                        .any(|m| m.sender_id == author && m.body == body)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            }
        })
        .await
        .expect("two-way encrypted text");
    }

    #[tokio::test]
    async fn idle_space_sync_reports_same_epoch_channel_changes_once() {
        use crate::spaces::SpaceHistoryRead;
        use crate::{
            CreateChannelRequest, CreateSpaceRequest, InviteSpaceMemberRequest, JoinSpaceRequest,
            PassphraseRequest, types::SpaceSyncPackage,
        };
        use wbg_dht::{RecordCapability, SPACE_METADATA_SUBKEY};

        let root = tempfile::tempdir().unwrap();
        let mut config = DaemonConfig::new(root.path().join("guest"));
        config.sync_interval = Duration::from_secs(3600);
        let guest = DaemonHandle::spawn(config.clone()).await.unwrap();
        let owner = DaemonHandle::spawn(DaemonConfig::new(root.path().join("owner")))
            .await
            .unwrap();
        let contact_id = create(&guest, "Guest").await;
        create(&owner, "Owner").await;
        let invite = guest.core.create_invite().await.unwrap();
        owner
            .core
            .accept_invite(AcceptInviteRequest {
                invite_code: invite.invite_code.clone(),
                alias: None,
            })
            .await
            .unwrap();
        // Keep direct pushes out of the fixture. The guest will join from
        // the original invitation, then learn of the channel only by sync.
        guest.shutdown().await;
        let space = owner
            .core
            .create_space(CreateSpaceRequest {
                name: "Workshop".into(),
                house_rules_v1: Some(
                    "Please ask before sharing photos.\nKeep names private.".into(),
                ),
            })
            .await
            .unwrap()
            .space;
        let invitation = owner
            .core
            .invite_space_member(
                &space.space_id,
                InviteSpaceMemberRequest {
                    contact_id: contact_id.clone(),
                    review: None,
                },
            )
            .await
            .unwrap();
        let channel = owner
            .core
            .create_channel(
                &space.space_id,
                CreateChannelRequest {
                    name: "Plans".into(),
                    kind: None,
                },
            )
            .await
            .unwrap()
            .channel;
        let package: SpaceSyncPackage =
            wbg_crypto::decode_wbg0_cbor_string(&invitation.space_invite_code).unwrap();
        let cap = RecordCapability::decode_token(&package.dht_member_cap_token).unwrap();
        let signed = owner
            .core
            .dht
            .get_subkey(cap.record_id, SPACE_METADATA_SUBKEY)
            .unwrap();
        let withdrawn = owner
            .core
            .create_space(CreateSpaceRequest {
                name: "Withdrawn".into(),
                house_rules_v1: None,
            })
            .await
            .unwrap()
            .space;
        let old_code = owner
            .core
            .invite_space_member(
                &withdrawn.space_id,
                InviteSpaceMemberRequest {
                    contact_id: contact_id.clone(),
                    review: None,
                },
            )
            .await
            .unwrap();
        let old_package: SpaceSyncPackage =
            wbg_crypto::decode_wbg0_cbor_string(&old_code.space_invite_code).unwrap();
        let removed_cap =
            RecordCapability::decode_token(&old_package.dht_member_cap_token).unwrap();
        assert_ne!(
            cap.record_id, removed_cap.record_id,
            "one owner's Spaces must sync independently"
        );
        owner
            .core
            .revoke_space_member(
                &withdrawn.space_id,
                crate::RevokeSpaceMemberRequest {
                    member_id: contact_id.clone(),
                },
                None,
            )
            .await
            .unwrap();
        let removal = owner
            .core
            .dht
            .get_subkey(removed_cap.record_id, SPACE_METADATA_SUBKEY)
            .unwrap();
        assert!(owner.core.space_rules(&space.space_id).await.unwrap()["local_removal"].is_null());
        assert!(matches!(
            owner
                .core
                .remove_local_space(&space.space_id, &Value::Null)
                .await,
            Err(DaemonError::Forbidden(_))
        ));
        // Hold back the second signed removal until the guest has rejoined.
        owner
            .core
            .revoke_space_member(
                &space.space_id,
                crate::RevokeSpaceMemberRequest {
                    member_id: contact_id,
                },
                None,
            )
            .await
            .unwrap();
        let latest = owner
            .core
            .dht
            .get_subkey(cap.record_id, SPACE_METADATA_SUBKEY)
            .unwrap();
        let mut exclusion: SpaceSyncPackage =
            crate::service::decode_cbor_slice(&cap.open_subkey(&latest).unwrap()).unwrap();
        assert_eq!(exclusion.house_rules_v1, package.house_rules_v1);
        // Missing owner text must never keep a signed removal from taking effect.
        exclusion.house_rules_v1 = None;
        exclusion.channel_directory_signature = vec![0; 64];
        exclusion
            .dht_member_cap_token
            .clone_from(&old_package.dht_member_cap_token);
        exclusion
            .dht_schema_cbor
            .clone_from(&old_package.dht_schema_cbor);
        owner.shutdown().await;

        let guest = DaemonHandle::spawn(config.clone()).await.unwrap();
        let core = &guest.core;
        core.unlock_account(PassphraseRequest {
            passphrase: "local fixture only".into(),
        })
        .await
        .unwrap();
        // A direct delivery can be reviewed without opening a Space or
        // learning its routes. A changed offer invalidates that review.
        let payload = crate::service::encode_cbor_vec(&package).unwrap();
        core.handle_space_invite_frame(&payload).await.unwrap();
        let mut request = JoinSpaceRequest::default();
        request.pending_space_id = Some(space.space_id.clone());
        let pending = core.list_spaces().await.unwrap();
        assert!(pending.spaces.is_empty());
        assert_eq!(pending.invitations.len(), 1);
        let first = core.review_space_join(request.clone()).await.unwrap();
        assert_eq!(first["space_name"], "Workshop");
        assert_eq!(first["channel_directory_verified"], true);
        // An otherwise genuine membership package must not authorize
        // someone else's channel list, even for a pasted offline invitation.
        let mut unverified_directory = package.clone();
        unverified_directory.channels.push(channel.clone());
        let mut untrusted = JoinSpaceRequest::default();
        untrusted.space_invite_code =
            wbg_crypto::encode_wbg0_cbor_string(&unverified_directory).unwrap();
        assert!(matches!(
            core.review_space_join(untrusted.clone()).await,
            Err(DaemonError::SpaceMembershipUnavailable)
        ));
        unverified_directory.channel_directory_signature.clear();
        untrusted.space_invite_code =
            wbg_crypto::encode_wbg0_cbor_string(&unverified_directory).unwrap();
        assert_eq!(
            core.review_space_join(untrusted).await.unwrap()["channel_directory_verified"],
            false
        );
        assert_eq!(
            first["house_rules_v1"],
            "Please ask before sharing photos.\nKeep names private."
        );
        for replacement in [None, Some("Replacement".to_owned())] {
            let mut altered = package.clone();
            altered.house_rules_v1 = replacement;
            let mut untrusted = JoinSpaceRequest::default();
            untrusted.space_invite_code = wbg_crypto::encode_wbg0_cbor_string(&altered).unwrap();
            assert!(matches!(
                core.review_space_join(untrusted).await,
                Err(DaemonError::SpaceMembershipUnavailable)
            ));
        }
        assert_eq!(first["legacy_record"], false);
        assert_eq!(first["record_conflict"], false);
        assert!(core.join_space(request.clone()).await.is_err());
        request.accept = Some(serde_json::from_value(first["review"].clone()).unwrap());
        assert!(core.join_space(request.clone()).await.is_err());
        request.accept_house_rules_v1 = true;
        let mut changed = package.clone();
        changed.name = "Another name".into();
        core.handle_space_invite_frame(&crate::service::encode_cbor_vec(&changed).unwrap())
            .await
            .unwrap();
        assert!(matches!(
            core.join_space(request.clone()).await,
            Err(DaemonError::Conflict(_))
        ));
        assert!(
            core.dismiss_space_invitation(&space.space_id, request.accept.as_ref().unwrap())
                .await
                .is_err()
        );
        assert!(
            core.unlocked
                .lock()
                .await
                .as_ref()
                .unwrap()
                .vault
                .get_space(&space.space_id)
                .unwrap()
                .is_none()
        );
        let latest = core.review_space_join(request.clone()).await.unwrap();
        let review = serde_json::from_value(latest["review"].clone()).unwrap();
        core.dismiss_space_invitation(&space.space_id, &review)
            .await
            .unwrap();
        assert!(core.list_spaces().await.unwrap().invitations.is_empty());
        core.handle_space_invite_frame(&payload).await.unwrap();
        let mut pasted = request.clone();
        pasted.pending_space_id = None;
        pasted
            .space_invite_code
            .clone_from(&invitation.space_invite_code);
        let joined = core.join_space(request).await.unwrap().space;
        assert!(!joined.legacy_record);
        assert!(joined.channels.is_empty());
        assert!(matches!(
            core.create_channel(
                &space.space_id,
                CreateChannelRequest {
                    name: "Private illusion".to_owned(),
                    kind: None,
                }
            )
            .await,
            Err(DaemonError::Forbidden(_))
        ));
        core.handle_space_invite_frame(
            &crate::service::encode_cbor_vec(&unverified_directory).unwrap(),
        )
        .await
        .unwrap();
        assert!(
            core.list_spaces().await.unwrap().spaces[0]
                .channels
                .is_empty()
        );
        assert!(core.list_spaces().await.unwrap().invitations.is_empty());
        let rules = core.space_rules(&space.space_id).await.unwrap();
        assert_eq!(rules["legacy_record"], false);
        assert_eq!(rules["house_rules_v1"], first["house_rules_v1"]);
        assert!(rules["accepted_at_ms"].is_u64());
        assert_eq!(rules["local_removal"]["channel_count"], 0);
        let mut events = core.subscribe_events();
        core.publish_dht_subkey(cap.owner_pk, &cap.schema, &signed)
            .await
            .unwrap();
        core.sync_spaces_from_dht().await.unwrap();
        core.sync_spaces_from_dht().await.unwrap();
        let updates: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
            .filter(|event| event.event == "space_updated")
            .collect();
        assert_eq!(updates.len(), 1);
        let updated = &updates[0].data["space"];
        assert_eq!(updated["space_id"], joined.space_id);
        assert_eq!(updated["epoch"], joined.epoch);
        assert_eq!(updated["channels"], json!([channel]));
        // A redirected offer stays reviewable and dismissible. Try a
        // different secret for the same address, not just the same token.
        let mut collision = old_package.clone();
        let mut changed_cap = cap.clone();
        changed_cap.secret = wbg_dht::RecordSecret::random();
        collision.dht_member_cap_token = changed_cap.encode_token().unwrap();
        collision.dht_schema_cbor = cap.schema.to_canonical_cbor().unwrap();
        core.handle_space_invite_frame(&crate::service::encode_cbor_vec(&collision).unwrap())
            .await
            .unwrap();
        let mut conflict = JoinSpaceRequest::default();
        conflict.pending_space_id = Some(withdrawn.space_id.clone());
        let warning = core.review_space_join(conflict.clone()).await.unwrap();
        assert_eq!(warning["record_conflict"], true);
        conflict.accept = Some(serde_json::from_value(warning["review"].clone()).unwrap());
        assert!(matches!(
            core.join_space(conflict.clone()).await,
            Err(DaemonError::Conflict(_))
        ));
        core.dismiss_space_invitation(&withdrawn.space_id, conflict.accept.as_ref().unwrap())
            .await
            .unwrap();

        // A legacy address is a warning even without a known conflict.
        let legacy = wbg_dht::create_space_manifest(cap.owner_pk, 8, vec![]).unwrap();
        collision.dht_member_cap_token = legacy.owner_capability.encode_token().unwrap();
        collision.dht_schema_cbor = legacy.schema.to_canonical_cbor().unwrap();
        let mut older = JoinSpaceRequest::default();
        older.space_invite_code = wbg_crypto::encode_wbg0_cbor_string(&collision).unwrap();
        let historical = core.review_space_join(older).await.unwrap();
        assert_eq!(historical["legacy_record"], true);
        assert_eq!(historical["record_conflict"], false);

        // An active Space stays on its original record and read secret.
        for replacement in [&changed_cap, &removed_cap] {
            let mut redirected = package.clone();
            redirected.dht_member_cap_token = replacement.encode_token().unwrap();
            redirected.dht_schema_cbor = replacement.schema.to_canonical_cbor().unwrap();
            assert!(matches!(
                core.handle_space_invite_frame(
                    &crate::service::encode_cbor_vec(&redirected).unwrap()
                )
                .await,
                Err(DaemonError::SpaceMembershipUnavailable)
            ));
        }

        core.handle_space_invite_frame(&crate::service::encode_cbor_vec(&old_package).unwrap())
            .await
            .unwrap();
        let mut old = JoinSpaceRequest::default();
        old.pending_space_id = Some(withdrawn.space_id.clone());
        let before_removal = core.review_space_join(old.clone()).await.unwrap();
        old.accept = Some(serde_json::from_value(before_removal["review"].clone()).unwrap());
        core.publish_dht_subkey(removed_cap.owner_pk, &removed_cap.schema, &removal)
            .await
            .unwrap();
        let mut events = core.subscribe_events();
        assert!(matches!(
            core.join_space(old).await,
            Err(DaemonError::Crypto(
                wbg_crypto::CryptoError::MemberNotAuthorized
            ))
        ));
        assert!(core.list_spaces().await.unwrap().invitations.is_empty());
        assert!(
            std::iter::from_fn(|| events.try_recv().ok())
                .all(|event| event.event != "space_updated")
        );
        let tombstone = core
            .unlocked
            .lock()
            .await
            .as_ref()
            .unwrap()
            .vault
            .get_space(&withdrawn.space_id)
            .unwrap()
            .unwrap();
        assert!(tombstone.epoch_key_bytes.is_empty() && tombstone.dht_cap.is_empty());

        // A channel appeared since the first review, without rotating the epoch.
        assert!(matches!(
            core.remove_local_space(&space.space_id, &rules["local_removal"])
                .await,
            Err(DaemonError::Conflict(_))
        ));
        let review = core.space_rules(&space.space_id).await.unwrap();
        assert_eq!(review["local_removal"]["channel_count"], 1);
        let vault = core.unlocked.lock().await.as_ref().unwrap().vault.clone();
        for (entry, id) in [
            ("removed", &space.space_id),
            ("unrelated", &withdrawn.space_id),
        ] {
            let task = crate::types::OutboxJournalTask::RoutePush {
                route_bytes: vec![],
                peer_id: Some(space.owner_id.clone()),
                tunnel_only: false,
                message: wbg_overlay::AppMessage::ChannelSenderKeyFrame {
                    space_id: id.clone(),
                    channel_id: channel.channel_id.clone(),
                    epoch: space.epoch,
                    msg_id: entry.into(),
                    payload: vec![],
                },
            };
            vault
                .enqueue_outbox(&wbg_vault::OutboxEntry {
                    entry_id: entry.into(),
                    target_id: space.owner_id.clone(),
                    packet_bytes: crate::service::encode_cbor_vec(&task).unwrap(),
                    attempts: 1,
                    next_retry_ms: i64::MAX as u64,
                    created_at_ms: 1,
                })
                .unwrap();
        }
        let removed = core
            .remove_local_space(&space.space_id, &review["local_removal"])
            .await
            .unwrap();
        assert_eq!(removed["channel_ids"], json!([channel.channel_id]));
        assert!(vault.get_channel(&channel.channel_id).unwrap().is_none());
        assert!(!vault.has_outbox_entry("removed").unwrap());
        assert!(vault.has_outbox_entry("unrelated").unwrap());
        assert!(core.space_rules(&space.space_id).await.is_err());
        drop(vault);
        guest.shutdown().await;
        let reopened = DaemonHandle::spawn(config).await.unwrap();
        reopened
            .core
            .unlock_account(PassphraseRequest {
                passphrase: "local fixture only".into(),
            })
            .await
            .unwrap();
        let _ = reopened.core.handle_space_invite_frame(&payload).await;
        let spaces = reopened.core.list_spaces().await.unwrap();
        assert!(spaces.spaces.is_empty() && spaces.invitations.is_empty());
        // A saved request from before removal cannot silently rejoin, even
        // with an otherwise valid pasted invitation and unchanged epoch.
        assert!(matches!(
            reopened.core.join_space(pasted.clone()).await,
            Err(DaemonError::Conflict(_))
        ));
        let fresh = reopened
            .core
            .review_space_join(pasted.clone())
            .await
            .unwrap();
        assert_eq!(fresh["review"]["access_revision"], 1);
        assert_eq!(fresh["house_rules_v1"], first["house_rules_v1"]);
        pasted.accept = Some(serde_json::from_value(fresh["review"].clone()).unwrap());
        reopened.core.join_space(pasted.clone()).await.unwrap();
        assert!(matches!(
            reopened
                .core
                .remove_local_space(&space.space_id, &review["local_removal"])
                .await,
            Err(DaemonError::Conflict(_))
        ));
        // Hold a history read through another local exit, this time without
        // restarting or rotating keys. Only a fresh read may commit.
        let core = &reopened.core;
        let pending_read = {
            let guard = core.unlocked.lock().await;
            let rt = guard.as_ref().unwrap();
            let current = DaemonCore::active_space(rt, &space.space_id).unwrap();
            SpaceHistoryRead::capture(&rt.vault, &current).unwrap()
        };
        let rules = core.space_rules(&space.space_id).await.unwrap();
        core.remove_local_space(&space.space_id, &rules["local_removal"])
            .await
            .unwrap();
        let fresh = core.review_space_join(pasted.clone()).await.unwrap();
        pasted.accept = Some(serde_json::from_value(fresh["review"].clone()).unwrap());
        assert_eq!(
            core.join_space(pasted).await.unwrap().space.epoch,
            joined.epoch
        );
        let fresh_read = {
            let guard = core.unlocked.lock().await;
            let rt = guard.as_ref().unwrap();
            assert!(!pending_read.current(rt).unwrap());
            let current = DaemonCore::active_space(rt, &space.space_id).unwrap();
            let fresh = SpaceHistoryRead::capture(&rt.vault, &current).unwrap();
            assert!(fresh.current(rt).unwrap());
            fresh
        };
        // Even unchanged membership cannot carry a read through a vault lock.
        core.lock_account().await;
        core.unlock_account(PassphraseRequest {
            passphrase: "local fixture only".into(),
        })
        .await
        .unwrap();
        assert!(
            !fresh_read
                .current(core.unlocked.lock().await.as_ref().unwrap())
                .unwrap()
        );
        // Changed unsigned record details cannot suppress a signed exclusion.
        assert!(matches!(
            reopened
                .core
                .handle_space_invite_frame(&crate::service::encode_cbor_vec(&exclusion).unwrap())
                .await,
            Err(DaemonError::Crypto(
                wbg_crypto::CryptoError::MemberNotAuthorized
            ))
        ));
        assert!(reopened.core.list_spaces().await.unwrap().spaces.is_empty());
        reopened.shutdown().await;
    }

    #[tokio::test]
    async fn outbox_waits_for_initial_dm_send_and_resumes_on_cancellation() {
        use crate::service::OutboxPass;

        let root = tempfile::tempdir().unwrap();
        let alice = DaemonHandle::spawn(DaemonConfig::new(root.path().join("alice")))
            .await
            .unwrap();
        let bob = DaemonHandle::spawn(DaemonConfig::new(root.path().join("bob")))
            .await
            .unwrap();
        create(&alice, "Alice").await;
        create(&bob, "Bob").await;
        let contact = alice
            .core
            .accept_invite(AcceptInviteRequest {
                invite_code: bob.core.create_invite().await.unwrap().invite_code.clone(),
                alias: None,
            })
            .await
            .unwrap();
        bob.shutdown().await;

        // Pause after the durable commit, before the inline transport completes.
        let (id, _, _, vault) = {
            let mut guard = alice.core.unlocked.lock().await;
            let request = serde_json::from_value(json!({"body": "pending"})).unwrap();
            DaemonCore::prepare_outbound_dm_locked(
                guard.as_mut().unwrap(),
                &contact.contact_id,
                request,
                None,
            )
            .unwrap()
        };
        let entry = format!("dm:{id}");
        let attempts = || vault.get_outbox_entry(&entry).unwrap().unwrap().attempts;
        let message_id = id.to_string();
        assert!(matches!(
            alice.core.request_dm_retry(&message_id).await,
            Err(DaemonError::DmSendInProgress)
        ));
        for pass in [OutboxPass::Due, OutboxPass::FirstTunnel, OutboxPass::Rebind] {
            alice.core.flush_outbox(pass).await.unwrap();
            assert_eq!(attempts(), 0);
        }
        drop(id);
        alice.core.flush_outbox(OutboxPass::Due).await.unwrap();
        assert!(attempts() > 0);
        assert!(alice.core.request_dm_retry(&message_id).await.unwrap());
        drop(vault);
        alice.shutdown().await;
    }

    #[tokio::test]
    async fn queued_space_invitation_expires_on_removal_even_without_a_route() {
        use crate::{
            CreateSpaceRequest, InviteSpaceMemberRequest, PassphraseRequest,
            RevokeSpaceMemberRequest,
        };
        use wbg_dht::{RecordCapability, SPACE_METADATA_SUBKEY};

        let root = tempfile::tempdir().unwrap();
        let config = DaemonConfig::new(root.path().join("owner"));
        let owner = DaemonHandle::spawn(config.clone()).await.unwrap();
        let guest = DaemonHandle::spawn(DaemonConfig::new(root.path().join("guest")))
            .await
            .unwrap();
        let owner_id = create(&owner, "Owner").await;
        create(&guest, "Guest").await;
        let invitation = guest.core.create_invite().await.unwrap();
        let contact = owner
            .core
            .accept_invite(AcceptInviteRequest {
                invite_code: invitation.invite_code.clone(),
                alias: None,
            })
            .await
            .unwrap();
        guest.shutdown().await;

        // Both pushes must queue against the same unreachable contact. Removing
        // access to one Space must not discard the other Space's invitation.
        let core = &owner.core;
        let vault = Arc::clone(&core.unlocked.lock().await.as_ref().unwrap().vault);
        let mut queued = Vec::new();
        let invite = || InviteSpaceMemberRequest {
            contact_id: contact.contact_id.clone(),
            review: None,
        };
        for name in ["Removed", "Retained"] {
            let space = core
                .create_space(CreateSpaceRequest {
                    name: name.into(),
                    house_rules_v1: None,
                })
                .await
                .unwrap()
                .space;
            core.invite_space_member(&space.space_id, invite())
                .await
                .unwrap();
            let prefix = format!("space-inv:{}:", space.space_id);
            let entry = vault
                .list_outbox_entries()
                .unwrap()
                .into_iter()
                .find(|e| e.entry_id.starts_with(&prefix) && e.target_id == contact.contact_id)
                .expect("the offline invitation should be queued");
            queued.push((space.space_id, entry));
        }
        let revoke = RevokeSpaceMemberRequest {
            member_id: contact.contact_id.clone(),
        };
        let (removed_space, stale) = &queued[0];
        let review = core
            .review_space_revocation(removed_space, &contact.contact_id)
            .await
            .unwrap();
        let before = vault.get_space(removed_space).unwrap().unwrap();
        // Both Spaces have the same owner, roster and epoch. Neither a
        // different Space nor a changed verification label may be accepted.
        for (field, value) in [
            ("space_id", json!(queued[1].0)),
            ("verified", json!(!contact.verified)),
        ] {
            let mut changed = review.clone();
            changed[field] = value;
            assert!(matches!(
                core.revoke_space_member(removed_space, revoke.clone(), Some(&changed))
                    .await,
                Err(DaemonError::Conflict(_))
            ));
        }
        assert_eq!(vault.get_space(removed_space).unwrap().unwrap(), before);
        let epoch = core
            .revoke_space_member(removed_space, revoke, Some(&review))
            .await
            .unwrap()
            .new_epoch;
        let prior_update = {
            let removed = vault.get_space(removed_space).unwrap().unwrap();
            let cap =
                RecordCapability::decode_token(std::str::from_utf8(&removed.dht_cap).unwrap())
                    .unwrap();
            let signed = core
                .dht
                .get_subkey(cap.record_id, SPACE_METADATA_SUBKEY)
                .unwrap();
            let bytes = cap.open_subkey(&signed).unwrap();
            let mut package: crate::types::SpaceSyncPackage =
                crate::service::decode_cbor_slice(&bytes).unwrap();
            assert!(package.revoked_ids.is_empty());
            // Simulate an older owner package that included its exclusions.
            package.revoked_ids.push(contact.contact_id.clone());
            crate::service::encode_cbor_vec(&package).unwrap()
        };
        core.flush_outbox(crate::service::OutboxPass::Rebind)
            .await
            .unwrap();
        assert!(!vault.has_outbox_entry(&stale.entry_id).unwrap());
        let current = &queued[1].1;
        let retry = vault.get_outbox_entry(&current.entry_id).unwrap().unwrap();
        assert!(retry.attempts > current.attempts);
        drop(vault);
        owner.shutdown().await;

        let restarted = DaemonHandle::spawn(config).await.unwrap();
        let core = &restarted.core;
        core.unlock_account(PassphraseRequest {
            passphrase: "local fixture only".into(),
        })
        .await
        .unwrap();
        let member = &contact.contact_id;
        assert!(matches!(
            core.review_space_invitation(removed_space, member).await,
            Err(DaemonError::Forbidden(_))
        ));
        assert!(matches!(
            core.invite_space_member(removed_space, invite()).await,
            Err(DaemonError::Forbidden(_))
        ));
        assert!(matches!(
            core.lift_space_revocation(removed_space, member, epoch - 1)
                .await,
            Err(DaemonError::Conflict(_))
        ));
        let excluded = core
            .list_spaces()
            .await
            .unwrap()
            .spaces
            .into_iter()
            .find(|space| &space.space_id == removed_space)
            .unwrap();
        assert_eq!(
            excluded.revoked_members.as_slice(),
            std::slice::from_ref(member)
        );
        let lifted = core
            .lift_space_revocation(removed_space, member, epoch)
            .await
            .unwrap()
            .space;
        assert_eq!(lifted.epoch, epoch);
        assert!(lifted.revoked_members.is_empty());
        assert_eq!(lifted.members, [owner_id]);
        // An older package with the same signed roster cannot undo the lift.
        assert!(matches!(
            core.handle_space_invite_frame(&prior_update).await,
            Err(DaemonError::Forbidden(_))
        ));
        core.sync_spaces_from_dht().await.unwrap();
        let vault = Arc::clone(&core.unlocked.lock().await.as_ref().unwrap().vault);
        let before = vault.get_space(removed_space).unwrap().unwrap();
        assert!(before.revoked_ids().unwrap().is_empty());
        assert!(!before.member_ids().unwrap().contains(member));
        let snapshot = core
            .review_space_invitation(removed_space, member)
            .await
            .unwrap();
        assert!(
            snapshot
                == json!({
                    "space_id": removed_space, "space_name": lifted.name, "contact_id": member,
                    "legacy_record": false,
                    "review": {
                        "space_id": removed_space, "contact_id": member,
                        "space_name": lifted.name, "legacy_record": false,
                        "owner_id": lifted.owner_id, "epoch": lifted.epoch, "members": lifted.members,
                        "alias": contact.alias, "verified": contact.verified,
                    }
                })
        );
        assert_eq!(vault.get_space(removed_space).unwrap().unwrap(), before);
        let prefix = format!("space-inv:{removed_space}:");
        assert!(
            !vault
                .list_outbox_entries()
                .unwrap()
                .iter()
                .any(|e| e.entry_id.starts_with(&prefix))
        );
        let from_review = |review| InviteSpaceMemberRequest {
            review: Some(serde_json::from_value(review).unwrap()),
            ..invite()
        };
        for (field, value) in [
            ("verified", json!(!contact.verified)),
            ("contact_id", json!(lifted.owner_id)),
            ("space_id", json!(queued[1].0)),
            ("space_name", json!("Different Space")),
            ("legacy_record", json!(true)),
        ] {
            let mut changed = snapshot["review"].clone();
            changed[field] = value;
            assert!(matches!(
                core.invite_space_member(removed_space, from_review(changed))
                    .await,
                Err(DaemonError::Conflict(_))
            ));
        }
        assert_eq!(vault.get_space(removed_space).unwrap().unwrap(), before);
        let reviewed = from_review(snapshot["review"].clone());
        core.invite_space_member(removed_space, reviewed.clone())
            .await
            .unwrap();
        let after = vault.get_space(removed_space).unwrap().unwrap();
        assert!(after.member_ids().unwrap().contains(member));
        assert_eq!(after.epoch, lifted.epoch);
        assert!(matches!(
            core.invite_space_member(removed_space, reviewed).await,
            Err(DaemonError::Conflict(_))
        ));
        let reissue = core
            .review_space_invitation(removed_space, member)
            .await
            .unwrap();
        assert!(
            reissue["review"]["members"]
                .as_array()
                .unwrap()
                .contains(&json!(member))
        );
        drop(vault);
        restarted.shutdown().await;
    }

    #[cfg(feature = "android-app")]
    #[tokio::test]
    async fn mobile_mailbox_copy_survives_router_loss_until_unlock_and_replay() {
        use tokio::net::TcpStream;
        use tokio::time::{sleep, timeout};

        let root = tempfile::tempdir().unwrap();
        let mut router_cfg = DaemonConfig::new(root.path().join("router"));
        router_cfg.listen_addr = ([127, 0, 0, 2], 0).into();
        router_cfg.relay_enabled = true;
        router_cfg.managed_router = true;
        router_cfg.allow_pinned_remote_relays = true;
        router_cfg.automatic_relay_discovery = false;
        router_cfg.allow_mailbox_copies = true;
        let relay = DaemonHandle::spawn(router_cfg.clone()).await.unwrap();
        router_cfg.listen_addr = relay.listen_addr_string().parse().unwrap();
        let pin = relay.peer_spec();

        let dir = root.path().join("phone");
        crate::config::ensure_private_dir(&dir).unwrap();
        write_atomic_0600(
            &dir.join(SETTINGS),
            br#"{"mode":"relay_only","strict":false}"#,
        )
        .unwrap();
        let mut phone_cfg = DaemonConfig::new(&dir);
        phone_cfg.mobile_media_controls = true;
        phone_cfg.allow_pinned_relays_in_router_only = true;
        phone_cfg.reconnect_saved_relays = true;
        let phone = DaemonHandle::spawn(phone_cfg.clone()).await.unwrap();
        let alice = create(&phone, "Alice").await;
        let connect = || SelectServerRequest {
            domain: pin.clone(),
        };
        phone.core.select_server(connect()).await.unwrap();
        let approved = crate::mobile_mailbox_target(&dir).unwrap();
        let mut sender_cfg = client(&root.path().join("sender"));
        sender_cfg.automatic_relay_discovery = false;
        sender_cfg.bootstrap_relays.push(pin.clone());
        let sender = DaemonHandle::spawn(sender_cfg).await.unwrap();
        let bob = create(&sender, "Bob").await;
        wait_for_relay(&sender, &pin).await;
        exchange_text(&phone, &alice, &sender, &bob).await;
        phone.shutdown().await;
        timeout(Duration::from_secs(3), async {
            while json!(relay.overlay().router_activity().await)["inbound_tunnels"] != 1 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("only the sender remains connected");

        let body = "while the phone was stopped";
        let request = serde_json::from_value(json!({"body": body})).unwrap();
        let sent = sender.core.send_dm(&alice, request).await.unwrap().message;
        assert_eq!(sent.receipt_state, "StoredRemotely");
        sender.shutdown().await;
        let pending = dir.join("mobile-mailbox.pending");
        assert!(matches!(
            crate::copy_mobile_mailbox(&dir, "stale", TcpStream::connect).await,
            Err(DaemonError::ConsentRequired)
        ));
        assert!(!pending.exists());
        let before = relay.overlay().mailbox_counts().await;
        let collected = relay.overlay().router_traffic().mailbox_collected;
        assert!(before.0 > 0);
        assert_eq!(
            crate::copy_mobile_mailbox(&dir, &approved, TcpStream::connect)
                .await
                .unwrap(),
            crate::MobileMailboxResult::Copied
        );
        let sealed = std::fs::read(&pending).unwrap();
        assert!(
            !sealed
                .windows(body.len())
                .any(|bytes| bytes == body.as_bytes())
        );
        assert!(
            crate::check_mobile_mailbox(&dir, &approved, TcpStream::connect)
                .await
                .unwrap()
        );
        assert_eq!(relay.overlay().mailbox_counts().await, before);
        assert_eq!(
            relay.overlay().router_traffic().mailbox_collected,
            collected
        );
        relay.shutdown().await;

        // Neither the sender nor the router can deliver anything at unlock.
        let phone = DaemonHandle::spawn(phone_cfg).await.unwrap();
        assert!(phone.core.unlocked.lock().await.is_none() && pending.is_file());
        let unlock = || crate::PassphraseRequest {
            passphrase: "local fixture only".into(),
        };
        let count = |page: crate::types::MessagesListResponse| {
            page.messages
                .iter()
                .filter(|msg| {
                    msg.message_id == sent.message_id && msg.sender_id == bob && msg.body == body
                })
                .count()
        };
        // Fail just this phone's incoming write without filling the host disk.
        let mut warnings = phone.core.subscribe_events();
        phone
            .core
            .test_inbound_dm_disk_full
            .store(true, Ordering::Relaxed);
        phone.core.unlock_account(unlock()).await.unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                let event = warnings.recv().await.unwrap();
                if event.event == "peer_status" && event.data["mobile_mail_disk_full"] == true {
                    break;
                }
            }
        })
        .await
        .expect("phone reported the failed write");
        assert!(std::fs::read(&pending).unwrap() == sealed);
        assert_eq!(count(phone.core.list_dm_messages(&bob).await.unwrap()), 0);
        let status = phone.core.initial_peer_status_event().await;
        assert_eq!(status.data["mobile_mail_disk_full"], true);
        phone.core.lock_account().await;
        let status = phone.core.initial_peer_status_event().await;
        assert!(status.data.get("mobile_mail_disk_full").is_none());

        phone
            .core
            .test_inbound_dm_disk_full
            .store(false, Ordering::Relaxed);
        phone.core.unlock_account(unlock()).await.unwrap();
        timeout(Duration::from_secs(5), async {
            while pending.exists() {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("unlock consumed the sealed copy");
        let status = phone.core.initial_peer_status_event().await;
        assert!(status.data.get("mobile_mail_disk_full").is_none());
        assert_eq!(count(phone.core.list_dm_messages(&bob).await.unwrap()), 1);
        let mut events = phone.core.subscribe_events();
        let relay = DaemonHandle::spawn(router_cfg).await.unwrap();
        assert!(relay.peer_spec() == pin);
        phone.core.select_server(connect()).await.unwrap();
        timeout(Duration::from_secs(5), async {
            while relay.overlay().router_traffic().mailbox_collected == 0 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("normal tunnel acknowledged the original");
        assert_eq!(count(phone.core.list_dm_messages(&bob).await.unwrap()), 1);
        assert!(
            std::iter::from_fn(|| events.try_recv().ok()).all(|event| event.event != "dm_message"
                || event.data["message"]["message_id"] != sent.message_id)
        );
        phone.shutdown().await;
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn relay_only_requires_live_pinned_tunnels_after_restart() {
        let root = tempfile::tempdir().unwrap();
        // Exercise the remote pin boundary without leaving this machine.
        let mut router_cfg = client(&root.path().join("relay"));
        router_cfg.relay_enabled = true;
        router_cfg.listen_addr = ([127, 0, 0, 2], 0).into();
        let relay = DaemonHandle::spawn(router_cfg).await.unwrap();
        let pin = relay.peer_spec();
        let alice_dir = root.path().join("alice");
        let bob_dir = root.path().join("bob");
        // Android startup permits pinned routers only in the selected mode.
        let mut cfg = DaemonConfig::new(&alice_dir);
        cfg.reconnect_saved_relays = true;
        cfg.allow_pinned_relays_in_router_only = true;
        let mut defaults = cfg.clone();
        NetworkState::load(&mut defaults);
        assert!(!defaults.allow_pinned_remote_relays);
        #[cfg(not(feature = "experimental-remote"))]
        assert!(!defaults.peer_spec_allowed(&pin));
        for dir in [&alice_dir, &bob_dir] {
            install_test_directory(dir, std::slice::from_ref(&pin));
            write_atomic_0600(
                &dir.join(SETTINGS),
                br#"{"mode":"relay_only","strict":false}"#,
            )
            .unwrap();
        }
        let mut bound = cfg.clone();
        bound.overlay_interface = Some("lo".into());
        NetworkState::load(&mut bound);
        assert_eq!(bound.overlay_interface.as_deref(), Some("lo"));
        cfg.bootstrap_relays.push("127.0.0.1:19410".into());
        let first = DaemonHandle::spawn(cfg.clone()).await.unwrap();
        assert!(first.core.config.peer_spec_allowed(&pin));
        #[cfg(not(feature = "experimental-remote"))]
        assert!(
            !first
                .core
                .config
                .peer_spec_allowed(&relay.listen_addr_string())
        );
        let alice_id = create(&first, "Alice").await;
        let status = first.core.request_network_scan().await.unwrap();
        assert_eq!(status["active_mode"], "relay_only");
        assert_eq!(status["discovery_enabled"], false);
        assert_eq!(status["lan_enabled"], false);
        assert_eq!(status["android_wifi_scan_allowed"], true);
        assert!(!first.core.network.scan_requested.load(Ordering::Relaxed));
        assert_eq!(status["directory_status"], "disabled");
        assert!(first.core.candidate_bootstrap_relays().is_empty());
        assert!(matches!(
            first.core.create_invite().await,
            Err(DaemonError::RelayTunnelRequired)
        ));
        assert_eq!(relay.overlay().bootstrap_handshakes(), 0);
        first
            .core
            .select_server(SelectServerRequest {
                domain: pin.clone(),
            })
            .await
            .unwrap();
        #[cfg(feature = "android-app")]
        let approved = {
            let target = crate::mobile_mailbox_target(&alice_dir).unwrap();
            assert!(
                target.len() == 64
                    && target
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
            assert!(matches!(
                crate::check_mobile_mailbox(&alice_dir, &target, tokio::net::TcpStream::connect)
                    .await,
                Err(DaemonError::DataDirInUse)
            ));
            target
        };
        first.shutdown().await;

        #[cfg(feature = "android-app")]
        {
            use crate::config::{save_connected_relay, save_router_blocks};
            let before = relay.overlay().bootstrap_handshakes();
            let other = RouteHop::new(relay.listen_addr_string(), [8; 32]).to_peer_spec();
            save_connected_relay(&alice_dir, &other).unwrap();
            assert!(matches!(
                crate::check_mobile_mailbox(&alice_dir, &approved, tokio::net::TcpStream::connect)
                    .await,
                Err(DaemonError::ConsentRequired)
            ));
            save_connected_relay(&alice_dir, &pin).unwrap();
            save_router_blocks(&alice_dir, std::slice::from_ref(&pin)).unwrap();
            assert!(crate::mobile_mailbox_target(&alice_dir).is_err());
            save_router_blocks(&alice_dir, &[]).unwrap();
            let settings = alice_dir.join(SETTINGS);
            let original = std::fs::read(&settings).unwrap();
            write_atomic_0600(&settings, br#"{"mode":"offline","strict":false}"#).unwrap();
            assert!(crate::mobile_mailbox_target(&alice_dir).is_err());
            write_atomic_0600(&settings, &original).unwrap();
            assert!(crate::mobile_mailbox_target(&alice_dir).unwrap() == approved);
            assert_eq!(relay.overlay().bootstrap_handshakes(), before);
        }

        let alice = DaemonHandle::spawn(cfg).await.unwrap();
        assert_eq!(
            alice.core.config.listen_addr,
            std::net::SocketAddr::from(([127, 0, 0, 1], 0))
        );
        assert!(!alice.core.discovery_allowed());
        assert!(alice.core.relay_forwarding_allowed());
        alice
            .core
            .unlock_account(crate::PassphraseRequest {
                passphrase: "local fixture only".into(),
            })
            .await
            .unwrap();
        wait_for_relay(&alice, &pin).await;
        assert_eq!(
            alice.core.network_status().await.unwrap()["android_wifi_scan_allowed"],
            false
        );
        let route = alice.core.allocate_active_private_route().await.unwrap();
        assert!(crate::dm_route::is_relay_tunnel_route(&route, true));

        // A phone-local offer stays direct even after the recipient connects.
        // Tell the recipient to request a fresh code without using that route.
        let local = DaemonHandle::spawn(DaemonConfig::new(root.path().join("local")))
            .await
            .unwrap();
        create(&local, "Local").await;
        let direct = local.core.create_invite().await.unwrap();
        assert!(!direct.has_router_route);
        local.shutdown().await;
        assert!(matches!(
            alice
                .core
                .accept_invite(AcceptInviteRequest {
                    invite_code: direct.invite_code.clone(),
                    alias: None,
                })
                .await,
            Err(DaemonError::InviteRouteIncompatible)
        ));

        let mut cfg = client(&bob_dir);
        cfg.bootstrap_relays.push(pin.clone());
        let bob = DaemonHandle::spawn(cfg).await.unwrap();
        let bob_id = create(&bob, "Bob").await;
        wait_for_relay(&bob, &pin).await;
        assert!(matches!(
            alice
                .core
                .connect_peer(crate::ConnectPeerRequest {
                    addr: bob.peer_spec(),
                    relay: Some(false)
                })
                .await,
            Err(DaemonError::RemoteTransportDisabled)
        ));
        // Reject a numeric destination even behind an approved router, and
        // never probe a stale first hop on behalf of a non-tunnel route.
        let target = RouteHop::from_peer_spec(&bob.peer_spec()).unwrap();
        let stale = RouteHop::new(alice.listen_addr_string(), [6; 32]);
        for cached in [
            PrivateRoute::direct(target.addr.clone(), target.hop_pk).unwrap(),
            PrivateRoute::with_relays(vec![stale], target.clone()).unwrap(),
            PrivateRoute::with_relays(vec![RouteHop::from_peer_spec(&pin).unwrap()], target)
                .unwrap(),
        ] {
            let message = AppMessage::InviteHandshake {
                record_id: [8; 32],
                payload: vec![1],
            };
            assert!(matches!(
                alice.core.send_route_message(&cached, message).await,
                Err(DaemonError::RemoteTransportDisabled)
            ));
        }
        assert!(!alice.core.network.degraded.load(Ordering::Relaxed));
        assert!(alice.core.network.diagnostics.lock().await.paths.is_empty());
        exchange_text(&alice, &alice_id, &bob, &bob_id).await;

        // A valid new route to Bob cannot make the direct address sealed
        // inside an old DM safe. Simulate the original queued envelope.
        let (msg_id, vault) = {
            let mut guard = alice.core.unlocked.lock().await;
            let rt = guard.as_mut().unwrap();
            let direct =
                PrivateRoute::direct(alice.listen_addr_string(), rt.private_route.target_pk)
                    .unwrap();
            let prior = std::mem::replace(&mut rt.private_route, direct);
            let request = serde_json::from_value(json!({"body": "held"})).unwrap();
            let (id, _, _, vault) =
                DaemonCore::prepare_outbound_dm_locked(rt, &bob_id, request, None).unwrap();
            rt.private_route = prior;
            (id.to_string(), vault)
        };
        assert!(matches!(
            alice.core.request_dm_retry(&msg_id).await,
            Err(DaemonError::RouterOnlyHold)
        ));
        alice
            .core
            .flush_outbox(crate::service::OutboxPass::Rebind)
            .await
            .unwrap();
        let entry = vault
            .get_outbox_entry(&format!("dm:{msg_id}"))
            .unwrap()
            .unwrap();
        assert_eq!(entry.attempts, 0);
        assert!(
            alice
                .core
                .list_dm_messages(&bob_id)
                .await
                .unwrap()
                .messages
                .iter()
                .any(|message| message.message_id == msg_id && message.retry_held)
        );
        assert!(
            alice.core.list_pending_dms(None).await.unwrap()["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|message| message["message_id"] == msg_id && message["retry_held"] == true)
        );
        drop(vault);
        assert_eq!(bob.overlay().bootstrap_handshakes(), 0);
        assert_eq!(alice.overlay().bootstrap_handshakes(), 0);
        alice.shutdown().await;
        bob.shutdown().await;
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn unreadable_packet_survives_reopen_without_stalling_the_next_retry() {
        let dir = tempfile::tempdir().unwrap();
        let node = DaemonHandle::spawn(client(dir.path())).await.unwrap();
        create(&node, "Alice").await;
        let core = &node.core;
        let vault = core.unlocked.lock().await.as_ref().unwrap().vault.clone();
        let mut next = core
            .route_push_outbox_entry(
                "next".into(),
                Some("peer".into()),
                None,
                AppMessage::InviteHandshake {
                    record_id: [1; 32],
                    payload: vec![1],
                },
                0,
            )
            .unwrap();
        // Only the explicit rebind pass below may select these rows.
        next.next_retry_ms += 60_000;
        let bad = wbg_vault::OutboxEntry {
            entry_id: "dm:unreadable".into(),
            packet_bytes: vec![0xff],
            ..next.clone()
        };
        vault.enqueue_outbox(&bad).unwrap();
        vault.enqueue_outbox(&next).unwrap();
        core.flush_outbox(crate::service::OutboxPass::Rebind)
            .await
            .unwrap();
        assert!(vault.get_outbox_entry("next").unwrap().unwrap().attempts > 0);
        drop(vault);
        core.lock_account().await;
        core.unlock_account(crate::PassphraseRequest {
            passphrase: "local fixture only".into(),
        })
        .await
        .unwrap();
        let vault = core.unlocked.lock().await.as_ref().unwrap().vault.clone();
        let held = vault.get_outbox_entry(&bad.entry_id).unwrap().unwrap();
        assert_eq!(held.packet_bytes, bad.packet_bytes);
        assert_eq!(held.attempts, bad.attempts);
        assert!(held.next_retry_ms > bad.next_retry_ms);
        assert!(matches!(
            core.retry_hold(&vault, &bad.entry_id).unwrap(),
            Some(DaemonError::UnreadableRetry)
        ));
        next.entry_id.clone_from(&bad.entry_id);
        vault.enqueue_outbox(&next).unwrap();
        vault
            .defer_unreadable_outbox(&bad, held.next_retry_ms)
            .unwrap();
        assert_eq!(vault.get_outbox_entry(&next.entry_id).unwrap(), Some(next));
        drop(vault);
        node.shutdown().await;
    }

    #[tokio::test]
    async fn preferences_survive_restart_and_strict_refuses_single_relay_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = client(dir.path());
        cfg.automatic_relay_discovery = false;
        let first = DaemonHandle::spawn(cfg).await.unwrap();
        create(&first, "Local").await;
        let status = first
            .core
            .save_network_preferences(Preferences {
                mode: Mode::SavedOnly,
                strict: true,
            })
            .await
            .unwrap();
        assert_eq!(status["restart_required"], true);
        first.shutdown().await;
        let second = DaemonHandle::spawn(client(dir.path())).await.unwrap();
        assert!(second.core.network.saved_only());
        assert!(!second.core.discovery_allowed());
        let relay = router(&dir.path().join("router")).await;
        let pin = relay.peer_spec();
        second
            .core
            .connect_relay_hints(std::slice::from_ref(&pin))
            .await;
        assert!(second.overlay().peers().await.is_empty());
        second
            .core
            .select_server(SelectServerRequest {
                domain: pin.clone(),
            })
            .await
            .unwrap();
        let route = PrivateRoute::with_relays(
            vec![RouteHop::from_peer_spec(&pin).unwrap()],
            RouteHop::new("127.0.0.1:1", [7; 32]),
        )
        .unwrap();
        let message = AppMessage::InviteHandshake {
            record_id: [8; 32],
            payload: vec![1],
        };
        assert!(matches!(
            second.core.send_route_message(&route, message).await,
            Err(DaemonError::Overlay(wbg_overlay::OverlayError::Transport(
                "a second forwarding relay is required"
            )))
        ));
        second.shutdown().await;
        for data in [
            br#"{"mode":"offline","strict":false}"#.as_slice(),
            b"invalid",
        ] {
            write_atomic_0600(&dir.path().join(SETTINGS), data).unwrap();
            let mut cfg = client(dir.path());
            cfg.bootstrap_relays.push(pin.clone());
            let offline = DaemonHandle::spawn(cfg).await.unwrap();
            assert!(offline.core.status().await.offline_launch);
            assert!(!offline.core.status().await.relay_preview_enabled);
            assert!(
                offline
                    .core
                    .select_server(SelectServerRequest {
                        domain: pin.clone()
                    })
                    .await
                    .is_err()
            );
            assert!(offline.overlay().peers().await.is_empty());
            offline.shutdown().await;
        }
        relay.shutdown().await;
    }
}
