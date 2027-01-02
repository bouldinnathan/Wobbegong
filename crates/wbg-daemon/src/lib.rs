//! Headless Wobbegong E2EE daemon (`wbgd`) and CLI (`wbg`) library core.
//!
//! Integrates `wbg-crypto`, `wbg-dht`, `wbg-vault`, and `wbg-overlay` behind a
//! capability-gated numeric IPv4 loopback (`127.0.0.1`) HTTP/1.1 + streaming NDJSON IPC API.

#![forbid(unsafe_code)]

mod commons_media;
pub mod config;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod device_chat;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod device_feed;
pub mod device_history;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod device_live;
mod discord_archive;
mod disk_usage;
mod dm_route;
pub mod error;
pub mod ipc;
mod lan_discovery;
#[cfg(target_os = "linux")]
mod linux_updates;
mod media_inventory;
mod media_repair;
pub(crate) mod media_seeds;
mod mesh_access;
mod mobile_display;
pub mod relay_trust;
mod replicas;
mod router_directory;
pub(crate) mod service;
mod space_posts;
pub(crate) mod spaces;
pub mod types;
pub mod unfurl;
mod video;
mod youtube;

use core::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use wbg_overlay::OverlayNode;

pub use config::{
    DAEMON_IPC_FILENAME, DEFAULT_HOME_DOMAIN, DEFAULT_PUBLIC_RELAYS, DEFAULT_RELAY_PORT,
    DEFAULT_SYNC_INTERVAL, DaemonConfig, DaemonIpcFile, DaemonIpcInfo, HOP_KEY_FILENAME,
    SAVED_RELAYS_FILENAME, SERVER_CONFIG_FILENAME, VaultScan, compact_media_store,
    forget_default_vault, headless_vault_selection_file, load_saved_home_domain, load_saved_relays,
    normalize_relay_endpoint, parse_media_quota_mib, parse_media_relay_limit,
    parse_strict_loopback_ipc_addr, parse_vault_profile, read_daemon_ipc_file,
    read_headless_vault_selection, read_saved_media_limit, read_saved_media_relay_limit,
    remember_default_vault, save_connected_relay, save_home_domain, validate_loopback_ipc_addr,
    write_daemon_ipc_file, write_saved_media_limit, write_saved_media_relay_limit,
};
#[cfg(target_os = "linux")]
pub use config::{change_vault_passphrase, verify_vault_copy};
pub use discord_archive::{
    DISCORD_ARCHIVE_MAX_MESSAGES, DISCORD_ARCHIVE_MAX_SOURCE_BYTES,
    DISCORD_ARCHIVE_MAX_SOURCE_PARTS, DISCORD_ARCHIVE_SNAPSHOT_FORMAT, DiscordExportInfo,
    discord_preview_rows, inspect_discord_export,
};
pub use error::{DaemonError, Result};
pub use ipc::{CAPABILITY_HEADER, LOOPBACK_HOST, STRICT_UI_CSP, UI_CSRF_HEADER};
#[cfg(target_os = "linux")]
pub use linux_updates::{
    automatic_updates_selected, package_update_mode, revision as parse_package_revision,
};
pub use mesh_access::prepare_mesh_files;
#[cfg(target_os = "linux")]
pub use mesh_access::{block_mesh_key, install_managed_mesh};
pub use router_directory::check_router_directory;
#[cfg(target_os = "linux")]
pub use router_directory::{install_router_directory, rotate_router_directory};
#[cfg(feature = "android-inbox-lab")]
pub use service::copy_linked_mailbox;
#[cfg(target_os = "linux")]
pub use service::dm_files::valid_offline_dm_id;
#[cfg(feature = "android-app")]
pub use service::{
    MobileMailboxResult, check_mobile_mailbox, copy_mobile_mailbox, mobile_mailbox_target,
};
pub use types::{
    AcceptInviteRequest, AccountSummary, ActiveCallView, ActiveCallsResponse, AttachmentRef,
    CallRoomRequest, ChannelEnvelopeResponse, ChannelView, CommonsGifSource, CommonsMediaSource,
    ConnectPeerRequest, ConnectPeerResponse, ContactView, ContactsListResponse,
    CreateAccountRequest, CreateChannelRequest, CreateInviteResponse, CreateSpaceRequest,
    DaemonEvent, DeleteMessageResponse, EditMessageRequest, EmbedPreview, InviteSpaceMemberRequest,
    InviteSpaceMemberResponse, JoinCallResponse, JoinSpaceRequest, LanReplyStatus,
    LeaveCallResponse, LockAccountResponse, MarkReadRequest, MarkReadResponse, MediaCacheFailure,
    MediaDownloadRequest, MediaDownloadResponse, MediaReplicationReport, MediaStorageStatus,
    MediaUploadRequest, MediaUploadResponse, MessageEnvelopeResponse, MessageView,
    MessagesListResponse, PassphraseRequest, PendingSpaceInvitation, ReactMessageRequest,
    ReactMessageResponse, RelayConnectionRole, RelayConnectionStatus, RelayConnectionsStatus,
    RelayCopyGoalRequest, RelayCopyGoalsSnapshot, ResolveContactRequest, RevokeSpaceMemberRequest,
    RevokeSpaceMemberResponse, RouterStatus, SelectServerRequest, SendCallFrameRequest,
    SendCallFrameResponse, SendChannelMessageRequest, SendDmRequest, SpaceEnvelopeResponse,
    SpaceJoinReview, SpaceView, SpacesListResponse, StatusResponse, TypingRequest, TypingResponse,
    UnfurlRequest, UnfurlResponse, VaultStatus, VerifyContactRequest, VerifyContactResponse,
    WatchSyncRequest, WatchSyncSignal, format_receipt_pascal,
};

use service::DaemonCore;

/// Version of this daemon and its command-line programs.
pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exact source commit supplied by a builder that checked the source.
pub const BUILD_SOURCE_COMMIT: Option<&str> = option_env!("WBG_BUILD_SOURCE_COMMIT");

/// Version label printed by the command-line programs.
#[must_use]
pub fn build_version_label() -> String {
    BUILD_SOURCE_COMMIT.map_or_else(
        || BUILD_VERSION.to_owned(),
        |commit| format!("{BUILD_VERSION} ({commit})"),
    )
}

/// Running headless `wbgd` daemon instance managing the sealed overlay node, background
/// outbox/DHT workers, and numeric IPv4 loopback (`127.0.0.1`) HTTP/1.1 IPC server.
pub struct DaemonHandle {
    core: Arc<DaemonCore>,
    ipc_info: DaemonIpcInfo,
    ipc_file_path: PathBuf,
    ipc_shutdown_tx: watch::Sender<bool>,
    ui_pairing: ipc::UiPairingSlot,
    tasks: Vec<JoinHandle<()>>,
}

impl fmt::Debug for DaemonHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonHandle")
            .field("ipc_addr", &self.ipc_info.ipc_addr())
            .field("listen_addr", &self.listen_addr())
            .field("capability", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl DaemonHandle {
    /// Private launcher pipe for one selection of approved emulator inboxes. No HTTP
    /// endpoint may read this stream or register a second receiver.
    #[cfg(feature = "android-inbox-lab")]
    pub fn linked_mail_pipe(
        &self,
    ) -> Option<tokio::sync::mpsc::Receiver<Vec<zeroize::Zeroizing<[u8; 48]>>>> {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        self.core.linked_mail.set(tx).ok()?;
        Some(rx)
    }

    /// Refreshes the foreground phone's allowance for optional media transfers.
    /// No signal within 15 seconds pauses those transfers again.
    pub fn update_mobile_conditions(&self, allowed: bool) {
        self.core.update_mobile_conditions(allowed);
    }

    /// Acquires exclusive ownership of the local vault directory, starts the overlay and
    /// loopback IPC server, and atomically writes `<data-dir>/daemon-ipc.json` (`0600` on Unix).
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::DataDirInUse`] when another daemon owns the vault directory,
    /// [`DaemonError::NonLoopbackIpcBind`] for a non-loopback IPC bind, or storage/transport
    /// errors if startup cannot complete.
    pub async fn spawn(config: DaemonConfig) -> Result<Self> {
        config.validate()?;
        let data_dir = config.data_dir.clone();
        let ipc_addr = config.ipc_addr;

        let (core, mut tasks) = DaemonCore::spawn(config).await?;
        let (ipc_shutdown_tx, ipc_shutdown_rx) = watch::channel(false);
        let ui_pairing = ipc::UiPairingSlot::default();

        let (ipc_info, ipc_task) = match ipc::bind_and_serve_ipc(
            ipc_addr,
            Arc::clone(&core),
            Arc::clone(&ui_pairing),
            ipc_shutdown_rx,
        )
        .await
        {
            Ok(pair) => pair,
            Err(err) => {
                core.shutdown().await;
                for t in tasks {
                    t.abort();
                }
                return Err(err);
            }
        };
        tasks.push(ipc_task);

        let ipc_file_path = match write_daemon_ipc_file(&data_dir, &ipc_info) {
            Ok(path) => path,
            Err(err) => {
                let _ = ipc_shutdown_tx.send(true);
                core.shutdown().await;
                for t in tasks {
                    t.abort();
                }
                return Err(err);
            }
        };

        Ok(Self {
            core,
            ipc_info,
            ipc_file_path,
            ipc_shutdown_tx,
            ui_pairing,
            tasks,
        })
    }

    /// Borrows the loopback IPC connection descriptor (`api_url` + redacted `capability`).
    #[must_use]
    pub const fn ipc_info(&self) -> &DaemonIpcInfo {
        &self.ipc_info
    }

    /// Bound `127.0.0.1:<port>` IPC socket address.
    #[must_use]
    pub const fn ipc_addr(&self) -> SocketAddr {
        self.ipc_info.ipc_addr()
    }

    /// Base loopback IPC URL (`"http://127.0.0.1:<port>"`).
    #[must_use]
    pub fn api_url(&self) -> &str {
        self.ipc_info.api_url()
    }

    /// Borrows the 64-character hexadecimal IPC capability token.
    #[must_use]
    pub fn capability(&self) -> &str {
        self.ipc_info.capability()
    }

    /// Path to `<data-dir>/daemon-ipc.json`.
    #[must_use]
    pub fn ipc_file_path(&self) -> &Path {
        &self.ipc_file_path
    }

    /// Bound overlay P2P `SocketAddr`.
    #[must_use]
    pub fn listen_addr(&self) -> SocketAddr {
        self.core.overlay.local_addr()
    }

    /// Bound overlay P2P `"ip:port"` string.
    #[must_use]
    pub fn listen_addr_string(&self) -> String {
        self.core.overlay.listen_addr_string()
    }

    /// Full sealed peer bootstrap spec using the advertised endpoint when configured.
    #[must_use]
    pub fn peer_spec(&self) -> String {
        self.core.overlay.peer_spec()
    }

    /// Borrows the underlying [`OverlayNode`].
    #[must_use]
    pub fn overlay(&self) -> &OverlayNode {
        &self.core.overlay
    }

    /// Binds an in-process `127.0.0.1` UI gateway serving the compiled-in
    /// Wobbegong Secure web client after owner-issued browser pairing.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::NonLoopbackIpcBind`] if `ui_addr` is not `127.0.0.1`, or
    /// [`DaemonError::Io`] if binding `ui_addr` fails.
    pub async fn spawn_ui_gateway(&mut self, ui_addr: SocketAddr) -> Result<SocketAddr> {
        self.spawn_headless_ui_gateway(ui_addr).await
    }

    /// Issues a short-lived code for the owner of an in-process browser gateway.
    ///
    /// # Errors
    /// Returns an error if the gateway has not started or a code cannot be generated.
    pub fn issue_browser_access_code(&self) -> Result<zeroize::Zeroizing<String>> {
        let ui = self.ui_pairing.get().ok_or_else(|| {
            DaemonError::InvalidInput("browser gateway has not been started".into())
        })?;
        ui.pairing.issue()
    }

    /// Create a short-lived owner-only desktop launch file for this gateway.
    ///
    /// # Errors
    /// Returns an error if no UI is running or private file creation fails.
    #[cfg(target_os = "linux")]
    pub fn desktop_launch_url(&self) -> Result<String> {
        let ui = self.ui_pairing.get().ok_or(DaemonError::Io)?;
        ui.pairing.desktop_launch(ui.addr, &std::env::temp_dir())
    }

    /// Create a desktop launch file visible inside Firefox Snap's sandbox.
    ///
    /// # Errors
    /// Returns an error if the gateway is unavailable or the user's Snap
    /// directory cannot safely hold the one-use launch file.
    #[cfg(target_os = "linux")]
    pub fn firefox_snap_launch_url(&self) -> Result<String> {
        let ui = self.ui_pairing.get().ok_or(DaemonError::Io)?;
        let home = std::env::home_dir().ok_or(DaemonError::Io)?;
        let directory = ipc::firefox_snap_directory(&home)?;
        ui.pairing.desktop_launch(ui.addr, &directory)
    }

    /// Binds the headless browser interface, which pairs through the owner CLI.
    /// The first successfully bound listener is the address reported to the owner.
    ///
    /// # Errors
    /// Returns an error if the loopback listener cannot bind.
    pub async fn spawn_headless_ui_gateway(&mut self, ui_addr: SocketAddr) -> Result<SocketAddr> {
        let pairing = self
            .ui_pairing
            .get()
            .map(|ui| Arc::clone(&ui.pairing))
            .unwrap_or_default();
        let bound = self
            .spawn_ui_gateway_with_access(ui_addr, ipc::UiAccess::Pairing(Arc::clone(&pairing)))
            .await?;
        let _ = self.ui_pairing.set(ipc::HeadlessUi {
            addr: bound,
            pairing,
        });
        Ok(bound)
    }

    /// Binds a loopback UI whose first page requires a private bootstrap header.
    ///
    /// # Errors
    /// Returns an error for a malformed token or a failed loopback bind.
    pub async fn spawn_private_ui_gateway(
        &mut self,
        ui_addr: SocketAddr,
        token: zeroize::Zeroizing<String>,
    ) -> Result<SocketAddr> {
        if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(DaemonError::InvalidInput(
                "invalid UI bootstrap token format".into(),
            ));
        }
        self.spawn_ui_gateway_with_access(ui_addr, ipc::UiAccess::PrivateHeader(token))
            .await
    }

    async fn spawn_ui_gateway_with_access(
        &mut self,
        ui_addr: SocketAddr,
        access: ipc::UiAccess,
    ) -> Result<SocketAddr> {
        let (bound_addr, task) = ipc::bind_and_serve_ui_gateway(
            ui_addr,
            Arc::clone(&self.core),
            Arc::new(self.ipc_info.clone()),
            access,
            self.ipc_shutdown_tx.subscribe(),
        )
        .await?;
        self.tasks.push(task);
        Ok(bound_addr)
    }

    /// Reserve a quiet shutdown for a verified package update. On success the
    /// caller must immediately finish with [Self::shutdown].
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn begin_idle_restart(&self) -> bool {
        let _pairing = match self.ui_pairing.get() {
            None => None,
            Some(ui) => match ui.pairing.idle_restart_guard() {
                Some(guard) => Some(guard),
                None => return false,
            },
        };
        if !self.core.begin_idle_restart() {
            return false;
        }
        self.ipc_shutdown_tx.send_replace(true);
        true
    }

    /// Cleanly stops the IPC listener, locks and zeroizes the unlocked vault, shuts down
    /// the overlay node, removes `<data-dir>/daemon-ipc.json`, and awaits worker tasks.
    pub async fn shutdown(mut self) {
        let _ = self.ipc_shutdown_tx.send(true);
        self.core.shutdown().await;
        let _ = fs::remove_file(&self.ipc_file_path);
        let tasks = std::mem::take(&mut self.tasks);
        for task in tasks {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
        }
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        let _ = self.ipc_shutdown_tx.send(true);
        self.core.overlay.shutdown();
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::*;

    #[test]
    fn loopback_constants_and_bind_validation() {
        assert_eq!(LOOPBACK_HOST, "127.0.0.1");
        assert!(CAPABILITY_HEADER.eq_ignore_ascii_case("x-wbg-capability"));

        assert!(
            validate_loopback_ipc_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).is_ok()
        );
        assert!(
            validate_loopback_ipc_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
                .is_err()
        );
        assert!(
            validate_loopback_ipc_addr(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                8080
            ))
            .is_err()
        );
        assert!(
            validate_loopback_ipc_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080))
                .is_err()
        );

        assert!(parse_strict_loopback_ipc_addr("127.0.0.1:0").is_ok());
        assert!(parse_strict_loopback_ipc_addr("0.0.0.0:8080").is_err());
        assert!(parse_strict_loopback_ipc_addr("localhost:8080").is_err());
        assert!(parse_strict_loopback_ipc_addr("[::1]:8080").is_err());
    }

    #[test]
    fn relay_endpoint_normalization_and_home_domain_persistence() {
        assert_eq!(
            normalize_relay_endpoint("thedead.dog").unwrap(),
            ("thedead.dog:8080".to_string(), "thedead.dog".to_string())
        );
        assert_eq!(
            normalize_relay_endpoint("TheDead.Dog:8080#WBG0:hopKey").unwrap(),
            (
                "thedead.dog:8080#WBG0:hopKey".to_string(),
                "thedead.dog".to_string()
            )
        );
        assert_eq!(
            normalize_relay_endpoint("chat.example.org#0123abcd").unwrap(),
            (
                "chat.example.org:8080#0123abcd".to_string(),
                "chat.example.org".to_string()
            )
        );
        assert_eq!(
            normalize_relay_endpoint("127.0.0.1:19400#0123abcd").unwrap(),
            (
                "127.0.0.1:19400#0123abcd".to_string(),
                "127.0.0.1:19400".to_string()
            )
        );
        assert!(normalize_relay_endpoint("").is_err());
        assert!(normalize_relay_endpoint("   ").is_err());
        assert!(normalize_relay_endpoint("thedead.dog /bad").is_err());
        assert!(normalize_relay_endpoint("thedead.dog?query=1").is_err());
        assert!(normalize_relay_endpoint("https://thedead.dog").is_err());
        assert!(normalize_relay_endpoint("thedead.dog:0").is_err());
        assert!(normalize_relay_endpoint("[abc]:8080").is_err());

        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_saved_home_domain(dir.path()), None);
        let saved = save_home_domain(dir.path(), "thedead.dog:8080").unwrap();
        assert_eq!(saved, "thedead.dog");
        assert_eq!(
            load_saved_home_domain(dir.path()),
            Some("thedead.dog".to_string())
        );
        let historical_domain = "[2001:0db8:0:0:0:0:0:1]";
        assert_eq!(
            save_home_domain(dir.path(), historical_domain).unwrap(),
            historical_domain
        );
        assert_eq!(
            load_saved_home_domain(dir.path()).as_deref(),
            Some(historical_domain)
        );
        let config = dir.path().join(SERVER_CONFIG_FILENAME);
        let original = std::fs::read(&config).unwrap();
        assert!(save_home_domain(dir.path(), &"a".repeat(4096)).is_err());
        assert_eq!(std::fs::read(&config).unwrap(), original);
        let mut padded = original.clone();
        padded.resize(4097, b' ');
        std::fs::write(&config, padded).unwrap();
        assert_eq!(load_saved_home_domain(dir.path()), None);
        #[cfg(unix)]
        {
            let saved = dir.path().join("original-home-server");
            std::fs::rename(&config, &saved).unwrap();
            std::fs::write(&saved, original).unwrap();
            std::os::unix::fs::symlink(&saved, &config).unwrap();
            assert_eq!(load_saved_home_domain(dir.path()), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn saved_media_quota_requires_an_owner_controlled_file() {
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let setting = dir.path().join("media-limit-mib");
        fs::write(&setting, b"256\n").unwrap();
        fs::set_permissions(&setting, fs::Permissions::from_mode(0o644)).unwrap();
        let current = || read_saved_media_limit(dir.path());
        assert_eq!(current().unwrap().unwrap().get(), 256);
        fs::set_permissions(&setting, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(current().is_err());
        fs::set_permissions(&setting, fs::Permissions::from_mode(0o644)).unwrap();
        let original = dir.path().join("original-media-limit");
        fs::rename(&setting, &original).unwrap();
        symlink(&original, &setting).unwrap();
        assert!(current().is_err());
    }

    #[test]
    fn equivalent_saved_relay_addresses_must_agree_on_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let pin_file = dir.path().join(SAVED_RELAYS_FILENAME);
        let key = [22; 32];
        let old = format!("[2001:0db8:0:0:0:0:0:1]:9999#{}", hex::encode(key));
        let same = wbg_overlay::RouteHop::new("[2001:db8::1]:9999", key).to_peer_spec();
        std::fs::write(&pin_file, serde_json::to_vec(&[&old, &same]).unwrap()).unwrap();
        assert_eq!(
            crate::config::read_saved_relays(dir.path()).unwrap(),
            [old.clone()]
        );
        let other = wbg_overlay::RouteHop::new("[2001:db8::1]:9999", [33; 32]).to_peer_spec();
        std::fs::write(&pin_file, serde_json::to_vec(&[&old, &other]).unwrap()).unwrap();
        assert!(matches!(
            crate::config::read_saved_relays(dir.path()),
            Err(DaemonError::SavedRelayPinsUnavailable)
        ));
        let mapped = wbg_overlay::RouteHop::new("[::ffff:7f00:1]:9999", key).to_peer_spec();
        let ipv4 = wbg_overlay::RouteHop::new("127.0.0.1:9999", key).to_peer_spec();
        std::fs::write(&pin_file, serde_json::to_vec(&[&mapped, &ipv4]).unwrap()).unwrap();
        assert_eq!(
            crate::config::read_saved_relays(dir.path()).unwrap(),
            [ipv4]
        );
    }

    #[test]
    fn constant_time_capability_verification() {
        let addr = parse_strict_loopback_ipc_addr("127.0.0.1:19999").unwrap();
        let info = DaemonIpcInfo::generate(addr).unwrap();
        assert_eq!(info.capability().len(), 64);
        assert!(info.verify_capability(info.capability()));
        assert!(info.verify_capability(&info.capability().to_ascii_uppercase()));
        assert!(!info.verify_capability("0000"));
        assert!(!info.verify_capability(&"0".repeat(64)));
        let dbg = format!("{info:?}");
        assert!(!dbg.contains(info.capability()));
        assert!(dbg.contains("[REDACTED]"));
    }

    async fn raw_http(addr: SocketAddr, req: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8(out).unwrap()
        })
        .await
        .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn automatic_restart_defers_profile_work_and_pending_pairing() {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = DaemonHandle::spawn(DaemonConfig::new(dir.path()))
            .await
            .unwrap();
        daemon
            .spawn_headless_ui_gateway("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let profile = daemon.core.unlocked.lock().await;
        assert!(!daemon.begin_idle_restart());
        drop(profile);
        let _ticket = daemon.issue_browser_access_code().unwrap();
        assert!(!daemon.begin_idle_restart());
        daemon.shutdown().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn automatic_restart_only_drains_the_running_router_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = DaemonConfig::new(dir.path());
        config.relay_enabled = true;
        let daemon = DaemonHandle::spawn(config).await.unwrap();
        let transfer = daemon.core.attachment_transfer_slot.try_acquire().unwrap();
        assert!(!daemon.begin_idle_restart());
        assert!(!daemon.core.overlay.router_draining());
        drop(transfer);
        assert!(daemon.begin_idle_restart());
        assert!(!daemon.begin_idle_restart());
        assert!(daemon.core.overlay.router_draining());
        assert!(!daemon.core.blockstore.router_draining().unwrap());
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn local_api_shares_large_body_slots_without_blocking_status() {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = DaemonHandle::spawn(DaemonConfig::new(dir.path()))
            .await
            .unwrap();
        let ipc_addr = daemon.ipc_info().ipc_addr();
        let ui_addr = daemon
            .spawn_private_ui_gateway(
                "127.0.0.1:0".parse().unwrap(),
                zeroize::Zeroizing::new("a3".repeat(32)),
            )
            .await
            .unwrap();
        let auth = format!("X-Wbg-Capability: {}\r\n", daemon.ipc_info().capability());
        let slots = daemon
            .core
            .local_large_body_slots
            .try_acquire_many(u32::try_from(ipc::LARGE_BODY_SLOTS).unwrap())
            .unwrap();

        for addr in [ui_addr, ipc_addr] {
            let status = raw_http(
                addr,
                &format!("GET /api/v1/status HTTP/1.1\r\nHost: {addr}\r\n{auth}\r\n"),
            )
            .await;
            assert!(status.starts_with("HTTP/1.1 200 "));
            for framing in ["Content-Length: 1048576", "Transfer-Encoding: chunked"] {
                let busy = raw_http(
                    addr,
                    &format!(
                        "POST /api/v1/media/upload HTTP/1.1\r\nHost: {addr}\r\n{auth}\
                     {framing}\r\nExpect: 100-continue\r\n\r\n"
                    ),
                )
                .await;
                assert!(busy.starts_with("HTTP/1.1 503 "));
                assert!(busy.contains("local_request_busy"));
            }
        }
        drop(slots);

        let lock = raw_http(
            ipc_addr,
            &format!(
                "POST /api/v1/account/lock HTTP/1.1\r\nHost: {ipc_addr}\r\n{auth}\
             Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n2\r\n{{}}\r\n0\r\n\r\n"
            ),
        )
        .await;
        assert!(lock.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 "));
        assert_eq!(
            daemon.core.local_large_body_slots.available_permits(),
            ipc::LARGE_BODY_SLOTS
        );
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn local_http_requires_unambiguous_and_complete_request_framing() {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = DaemonHandle::spawn(DaemonConfig::new(dir.path()))
            .await
            .unwrap();
        let owner = daemon.ipc_info().ipc_addr();
        let browser = daemon
            .spawn_private_ui_gateway(
                "127.0.0.1:0".parse().unwrap(),
                zeroize::Zeroizing::new("a3".repeat(32)),
            )
            .await
            .unwrap();
        let auth = format!("X-Wbg-Capability: {}\r\n", daemon.ipc_info().capability());
        let body = r#"{"alias":"Framing test","passphrase":"localhost test vault passphrase"}"#;
        let fixed = format!("Content-Length: {}\r\n", body.len());
        let chunk = format!("{:x}\r\n{body}\r\n0\r\n", body.len());

        for addr in [browser, owner] {
            let create = format!("POST /api/v1/account/create HTTP/1.1\r\nHost: {addr}\r\n{auth}");
            let padding_header = format!("{create}X-Padding: ");
            for invalid in [
                format!("{create}{fixed}Transfer-Encoding: chunked\r\n\r\n{chunk}\r\n"),
                format!("{create}{fixed}content-length: 0\r\n\r\n{body}"),
                format!("{create}Transfer-Encoding: gzip, chunked\r\n\r\n{chunk}\r\n"),
                format!("{create}Transfer-Encoding: chunked\r\n\r\n{chunk}"),
                format!("{create}Transfer-Encoding: chunked\r\n\r\n{chunk}X-Note: unfinished\r\n"),
                format!("{create}Host: 127.0.0.1\r\n{fixed}\r\n{body}"),
                format!("{create}Content-Length : {}\r\n\r\n{body}", body.len()),
                format!(
                    "{padding_header}{}",
                    "a".repeat(32 * 1024 - padding_header.len())
                ),
            ] {
                let reply = raw_http(addr, &invalid).await;
                assert!(reply.starts_with("HTTP/1.1 400 "));
            }
            let status = raw_http(
                addr,
                &format!("GET /api/v1/status HTTP/1.1\r\nHost: {addr}\r\n{auth}\r\n"),
            )
            .await;
            assert!(status.contains("\"vault_exists\":false"));
        }
        let created = raw_http(
            browser,
            &format!(
                "POST /api/v1/account/create HTTP/1.1\r\nHost: {browser}\r\n{auth}\
                 Transfer-Encoding: Chunked\r\n\r\n{chunk}X-Note: complete\r\n\r\n"
            ),
        )
        .await;
        assert!(created.starts_with("HTTP/1.1 200 "));
        assert!(daemon.core.status().await.vault_exists);
        daemon.shutdown().await;
    }

    fn browser_auth(reply: &str) -> String {
        let cookie = reply
            .lines()
            .find_map(|line| line.strip_prefix("Set-Cookie: "))
            .and_then(|line| line.split(';').next())
            .unwrap();
        let proof = reply
            .split_once(r#"name="wbg-origin-proof" content=""#)
            .and_then(|(_, body)| body.split_once('"'))
            .unwrap()
            .0;
        assert_eq!(proof.len(), 64);
        assert!(!cookie.contains(proof));
        format!("{cookie}\r\nX-Wbg-Ui-Session: {proof}")
    }

    #[tokio::test]
    async fn embedded_ui_gateway_enforces_loopback_csrf_and_no_query() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig::new(dir.path());
        let mut daemon = DaemonHandle::spawn(cfg).await.unwrap();
        let ui_addr = daemon
            .spawn_ui_gateway(parse_strict_loopback_ipc_addr("127.0.0.1:0").unwrap())
            .await
            .unwrap();
        let port = ui_addr.port();

        // 1. A local process cannot acquire a session by loading the first page.
        let index_resp = raw_http(
            ui_addr,
            &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(index_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(index_resp.contains("Content-Security-Policy:"));
        assert!(index_resp.contains("Connect this browser"));
        assert!(!index_resp.contains("Set-Cookie:"));
        let no_session = raw_http(
            ui_addr,
            &format!(
                "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 X-Wbg-Ui-Request: 1\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(no_session.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        let owner_capability_is_not_a_browser_session = raw_http(
            ui_addr,
            &format!(
                "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 X-Wbg-Capability: {}\r\nConnection: close\r\n\r\n",
                daemon.ipc_info().capability()
            ),
        )
        .await;
        assert!(
            owner_capability_is_not_a_browser_session.starts_with("HTTP/1.1 401 Unauthorized\r\n")
        );

        let ipc_addr = daemon.ipc_info().ipc_addr();
        let owner = format!(
            "POST /api/v1/ui/access-code HTTP/1.1\r\nHost: {ipc_addr}\r\n\
             X-Wbg-Capability: {}\r\nContent-Length: 0\r\n\r\n",
            daemon.ipc_info().capability()
        );
        let issued = raw_http(ipc_addr, &owner).await;
        assert!(issued.starts_with("HTTP/1.1 200 OK\r\n"));
        let code =
            serde_json::from_str::<serde_json::Value>(issued.split_once("\r\n\r\n").unwrap().1)
                .unwrap()["code"]
                .as_str()
                .unwrap()
                .to_owned();
        let paired = raw_http(
            ui_addr,
            &format!(
                "POST /pair HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Origin: http://127.0.0.1:{port}\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\n\
                 Content-Length: {}\r\n\r\ncode={code}",
                5 + code.len()
            ),
        )
        .await;
        assert!(paired.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(paired.contains("Cache-Control: no-store"));
        let cookie_pair = browser_auth(&paired);
        let (cookie_only, proof_header) = cookie_pair.split_once("\r\n").unwrap();
        // An unrelated service on 127.0.0.1 can receive and replay the
        // cookie and forge browser metadata, but cannot read tab storage.
        for target in [
            "GET /api/v1/status",
            "GET /api/v1/events",
            "GET /media/video/missing/0",
            "DELETE /api/v1/ui/disconnect-browser",
        ] {
            let replay = raw_http(
                ui_addr,
                &format!(
                    "{target} HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\n\
                     Cookie: {cookie_only}\r\nX-Wbg-Ui-Request: 1\r\n\
                     Sec-Fetch-Site: same-origin\r\nSec-Fetch-Dest: video\r\n\r\n"
                ),
            )
            .await;
            assert!(replay.starts_with("HTTP/1.1 401 "));
        }
        let index_resp = raw_http(
            ui_addr,
            &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_only}\r\n\r\n"),
        )
        .await;
        assert!(index_resp.contains("<!doctype html>") || index_resp.contains("<!DOCTYPE html>"));
        assert!(!index_resp.contains(proof_header.split_once(": ").unwrap().1));

        let gif = raw_http(
            ui_addr,
            &format!(
                "HEAD /gif-coffee.gif HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(gif.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(gif.contains("Content-Type: image/gif\r\n"));

        // 2. Query string `?` on UI gateway is strictly rejected with 401.
        let query_resp = raw_http(
            ui_addr,
            &format!(
                "GET /api/v1/status?foo=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nX-Wbg-Ui-Request: 1\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(query_resp.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        // 3. Non-loopback Host header is rejected with 403.
        let bad_host_resp = raw_http(
            ui_addr,
            "GET / HTTP/1.1\r\nHost: evil.example:18420\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(bad_host_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"));

        // 4. Missing X-Wbg-Ui-Request CSRF header is rejected with 401 even with valid cookie.
        let no_csrf_resp = raw_http(
            ui_addr,
            &format!(
                "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(no_csrf_resp.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        // 5. Valid cookie + X-Wbg-Ui-Request: 1 succeeds and reports vault_exists: false.
        let ok_resp = raw_http(
            ui_addr,
            &format!(
                "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nX-Wbg-Ui-Request: 1\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ok_resp.contains("\"vault_exists\":false"));

        // A forwarded UI can have a different browser port than the listener.
        // The browser's Origin still has to match the request Host.
        for (origin, expected) in [
            ("http://127.0.0.1:28420", "200 OK"),
            ("http://127.0.0.1:28421", "401 Unauthorized"),
            ("null", "401 Unauthorized"),
        ] {
            let response = raw_http(
                ui_addr,
                &format!(
                    "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:28420\r\nOrigin: {origin}\r\nCookie: {cookie_pair}\r\nX-Wbg-Ui-Request: 1\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(response.starts_with(&format!("HTTP/1.1 {expected}\r\n")));
        }

        let forwarded_port = if port == 28420 { 28421 } else { 28420 };
        for (origin, site, cookie, status, error) in [
            ("", "same-origin", cookie_pair.as_str(), 403, "vault_locked"),
            (
                "Origin: http://127.0.0.1:28422\r\n",
                "same-origin",
                cookie_pair.as_str(),
                401,
                "unauthorized",
            ),
            ("", "same-site", cookie_pair.as_str(), 401, "unauthorized"),
            ("", "same-origin", "", 401, "unauthorized"),
        ] {
            let response = raw_http(
                ui_addr,
                &format!(
                    "GET /media/video/missing/0 HTTP/1.1\r\nHost: 127.0.0.1:{forwarded_port}\r\n{origin}Sec-Fetch-Site: {site}\r\nSec-Fetch-Dest: video\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(response.starts_with(&format!("HTTP/1.1 {status} ")));
            assert!(response.ends_with(&format!(r#"{{"error":"{error}"}}"#)));
        }

        let bootstrap = "a3".repeat(32);
        let private_addr = daemon
            .spawn_private_ui_gateway(
                parse_strict_loopback_ipc_addr("127.0.0.1:0").unwrap(),
                zeroize::Zeroizing::new(bootstrap.clone()),
            )
            .await
            .unwrap();
        let host = format!("Host: 127.0.0.1:{}", private_addr.port());
        let denied = raw_http(
            private_addr,
            &format!("GET / HTTP/1.1\r\n{host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(denied.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(!denied.contains("Set-Cookie:"));

        let header = format!("X-Wbg-Ui-Bootstrap: {bootstrap}");
        let index = raw_http(
            private_addr,
            &format!("GET / HTTP/1.1\r\n{host}\r\n{header}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(index.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(index.contains("HttpOnly; SameSite=Strict"));
        // A private gateway on an ordinary daemon cannot opt in by claiming a phone UA.
        assert!(!index.contains("data-phone-display="));
        let session = index
            .lines()
            .find_map(|line| line.strip_prefix("Set-Cookie: "))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        for action in ["media-limit", "display-settings"] {
            let desktop = raw_http(
                private_addr,
                &format!(
                    "POST /api/v1/android/{action} HTTP/1.1\r\n{host}\r\n\
                Cookie: {session}\r\nX-Wbg-Ui-Request: 1\r\nUser-Agent: WobbegongAndroidTest\r\n\
                Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                ),
            )
            .await;
            assert!(desktop.starts_with("HTTP/1.1 404 "));
        }
        let cap_only = raw_http(
            private_addr,
            &format!("GET /api/v1/status HTTP/1.1\r\n{host}\r\n{header}\r\nX-Wbg-Ui-Request: 1\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(cap_only.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        daemon.shutdown().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn headless_browser_requires_a_one_time_owner_code_and_can_be_revoked() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpStream;
        use tokio::time::{Duration, timeout};

        fn json_body(reply: &str) -> serde_json::Value {
            serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap()
        }

        fn access_code(reply: &str) -> String {
            json_body(reply)["code"].as_str().unwrap().to_string()
        }

        let dir = tempfile::tempdir().unwrap();
        let mut daemon = DaemonHandle::spawn(DaemonConfig::new(dir.path()))
            .await
            .unwrap();
        let ipc = daemon.ipc_info().ipc_addr();
        let ui = daemon
            .spawn_headless_ui_gateway("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        // Use a different authority, as a browser does over an SSH port forward.
        let authority = "127.0.0.1:28420";
        let unauthenticated =
            raw_http(ui, &format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n")).await;
        assert!(unauthenticated.contains("Connect this browser"));
        assert!(!unauthenticated.contains("Set-Cookie:"));
        let ipc_request = format!("POST /api/v1/ui/access-code HTTP/1.1\r\nHost: {ipc}\r\n");
        let refused = raw_http(ipc, &format!("{ipc_request}\r\n")).await;
        assert!(refused.starts_with("HTTP/1.1 401 "));
        let unauthenticated_url = raw_http(
            ipc,
            &format!("GET /api/v1/ui/url HTTP/1.1\r\nHost: {ipc}\r\n\r\n"),
        )
        .await;
        assert!(unauthenticated_url.starts_with("HTTP/1.1 401 "));
        let owner_request = |method: &str, path: &str, body: &str| {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {ipc}\r\nX-Wbg-Capability: {}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                daemon.ipc_info().capability(),
                body.len(),
            )
        };
        let mint = owner_request("POST", "/api/v1/ui/access-code", "");
        let replace = owner_request("POST", "/api/v1/ui/replace-browser", "");
        assert!(raw_http(ipc, &replace).await.starts_with("HTTP/1.1 409 "));
        let cancel_code = owner_request("POST", "/api/v1/ui/cancel-code", "");
        let revoke = owner_request("POST", "/api/v1/ui/revoke-access", "");
        let list = owner_request("GET", "/api/v1/ui/sessions", "");
        let pairing_status = owner_request("GET", "/api/v1/ui/pairing-status", "");
        let check_pairing = async |paired: bool, live: bool| {
            let response = raw_http(ipc, &pairing_status).await;
            assert!(response.starts_with("HTTP/1.1 200 "));
            assert_eq!(
                json_body(&response),
                serde_json::json!({"desktop_pending": false, "paired": paired, "live": live})
            );
        };
        let address = raw_http(ipc, &owner_request("GET", "/api/v1/ui/url", "")).await;
        assert!(address.starts_with("HTTP/1.1 200 "));
        assert_eq!(
            json_body(&address),
            serde_json::json!({ "listen_addr": ui })
        );
        let revoke_one = |id: &str| {
            owner_request(
                "POST",
                "/api/v1/ui/revoke-session",
                &serde_json::json!({"id": id}).to_string(),
            )
        };
        let handoff = |old_id: &str, keep_id: &str| {
            owner_request(
                "POST",
                "/api/v1/ui/handoff",
                &serde_json::json!({"old_id": old_id, "keep_id": keep_id}).to_string(),
            )
        };
        let revoke_others = |keep_id: &str| {
            owner_request(
                "POST",
                "/api/v1/ui/revoke-others",
                &serde_json::json!({"keep_id": keep_id}).to_string(),
            )
        };
        let code = access_code(&raw_http(ipc, &mint).await);
        check_pairing(false, false).await;
        let pair = |code: &str, origin: &str| {
            format!(
                "POST /pair HTTP/1.1\r\nHost: {authority}\r\nOrigin: {origin}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\ncode={code}",
                5 + code.len()
            )
        };
        let cross = raw_http(ui, &pair(&code, "https://example.invalid")).await;
        assert!(cross.starts_with("HTTP/1.1 401 "));
        let origin = format!("http://{authority}");
        let paired = raw_http(ui, &pair(&code, &origin)).await;
        assert!(paired.starts_with("HTTP/1.1 200 "));
        check_pairing(true, false).await;
        let cookie = browser_auth(&paired);
        let cookie = cookie.as_str();
        let retry = raw_http(ui, &pair(&code, &origin)).await;
        assert!(retry.starts_with("HTTP/1.1 403 "));
        assert!(!retry.contains("Set-Cookie:"));
        let request = |path: &str, cookie: &str, method: &str| {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nCookie: {cookie}\r\nX-Wbg-Ui-Request: 1\r\n\r\n"
            )
        };
        let status = raw_http(ui, &request("/api/v1/status", "", "GET")).await;
        assert!(status.starts_with("HTTP/1.1 401 "));
        let status = raw_http(ui, &request("/api/v1/status", cookie, "GET")).await;
        assert!(status.starts_with("HTTP/1.1 200 "));
        assert!(status.contains(r#""paired_browser":true"#));
        let first_id = json_body(&status)["browser_session_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(first_id.len(), 16);
        let direct_cap = raw_http(
            ui,
            &format!(
                "GET /api/v1/status HTTP/1.1\r\nHost: {authority}\r\nX-Wbg-Capability: {}\r\n\r\n",
                daemon.ipc_info().capability()
            ),
        )
        .await;
        assert!(direct_cap.starts_with("HTTP/1.1 401 "));
        assert!(direct_cap.contains("browser_access_required"));
        let no_mint = raw_http(ui, &request("/api/v1/ui/access-code", cookie, "POST")).await;
        assert!(no_mint.starts_with("HTTP/1.1 404 "));
        let no_revoke = raw_http(ui, &request("/api/v1/ui/revoke-access", cookie, "POST")).await;
        assert!(no_revoke.starts_with("HTTP/1.1 404 "));
        for (method, path) in [
            ("GET", "/api/v1/ui/url"),
            ("GET", "/api/v1/ui/sessions"),
            ("GET", "/api/v1/ui/pairing-status"),
            ("POST", "/api/v1/ui/revoke-session"),
            ("POST", "/api/v1/ui/revoke-others"),
            ("POST", "/api/v1/ui/handoff"),
            ("POST", "/api/v1/ui/cancel-code"),
            ("POST", "/api/v1/ui/lockdown"),
            ("POST", "/api/v1/ui/replace-browser"),
            ("POST", "/api/v1/host/dm-file/export"),
            ("POST", "/api/v1/host/dm-file/import"),
            ("POST", "/api/v1/android/dm-file/export"),
            ("POST", "/api/v1/android/dm-file/import"),
            ("POST", "/api/v1/desktop/device-inbox"),
            ("POST", "/api/v1/android/device-text"),
            ("POST", "/api/v1/android/display-settings"),
        ] {
            assert!(
                raw_http(ui, &request(path, cookie, method))
                    .await
                    .starts_with("HTTP/1.1 404 ")
            );
            assert!(
                raw_http(
                    ipc,
                    &format!("{method} {path} HTTP/1.1\r\nHost: {ipc}\r\n\r\n")
                )
                .await
                .starts_with("HTTP/1.1 401 ")
            );
        }
        let unauthenticated_revoke = raw_http(
            ipc,
            &format!("POST /api/v1/ui/revoke-access HTTP/1.1\r\nHost: {ipc}\r\n\r\n"),
        )
        .await;
        assert!(unauthenticated_revoke.starts_with("HTTP/1.1 401 "));

        let second_code = access_code(&raw_http(ipc, &mint).await);
        let second_pair = raw_http(ui, &pair(&second_code, &origin)).await;
        assert!(second_pair.starts_with("HTTP/1.1 200 "));
        let second_cookie = browser_auth(&second_pair);
        let second_cookie = second_cookie.as_str();
        assert!(cookie != second_cookie);
        let mixed = format!(
            "{}\r\n{}",
            cookie.lines().next().unwrap(),
            second_cookie.lines().nth(1).unwrap()
        );
        assert!(
            raw_http(ui, &request("/api/v1/status", &mixed, "GET"))
                .await
                .starts_with("HTTP/1.1 401 ")
        );
        let second_status = raw_http(ui, &request("/api/v1/status", second_cookie, "GET")).await;
        let second_status = json_body(&second_status);
        let second_id = second_status["browser_session_id"].as_str().unwrap();
        assert_ne!(first_id, second_id);
        let check_sessions = async |unlocked: bool, expected: &[(&str, bool, bool)]| {
            let listing = raw_http(ipc, &list).await;
            assert!(listing.starts_with("HTTP/1.1 200 "));
            let listing = json_body(&listing);
            assert_eq!(listing["vault_unlocked"], unlocked);
            assert_eq!(listing.as_object().unwrap().len(), 4);
            let sessions = listing["sessions"].as_array().unwrap();
            assert_eq!(sessions.len(), expected.len());
            for &(id, live, access) in expected {
                let session = sessions.iter().find(|session| session["id"] == id).unwrap();
                assert!(session["paired_for_seconds"].is_u64());
                assert_eq!(session["live"], live);
                assert_eq!(session["vault_access"], access);
                assert_eq!(session.as_object().unwrap().len(), 4);
            }
        };
        let inactive = [(first_id.as_str(), false, false), (second_id, false, false)];
        check_sessions(false, &inactive).await;
        let create_body = r#"{"alias":"Browser fixture","passphrase":"headless-session-fixture"}"#;
        let created = raw_http(
            ipc,
            &owner_request("POST", "/api/v1/account/create", create_body),
        )
        .await;
        assert!(created.starts_with("HTTP/1.1 200 "));
        let open_events = |cookie: &str| {
            let subscription = request("/api/v1/events", cookie, "GET");
            async move {
                let mut events = BufReader::new(TcpStream::connect(ui).await.unwrap());
                events.write_all(subscription.as_bytes()).await.unwrap();
                let mut header = String::new();
                timeout(Duration::from_secs(2), events.read_line(&mut header))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(header.starts_with("HTTP/1.1 200 "));
                events
            }
        };
        let (mut events, mut second_events) =
            tokio::join!(open_events(cookie), open_events(second_cookie));
        let unused = access_code(&raw_http(ipc, &mint).await);
        let cancelled = raw_http(ipc, &cancel_code).await;
        assert!(cancelled.starts_with("HTTP/1.1 200 "));
        assert_eq!(
            json_body(&cancelled),
            serde_json::json!({ "cancelled": true })
        );
        let blocked_pair = raw_http(ui, &pair(&unused, &origin)).await;
        assert!(blocked_pair.starts_with("HTTP/1.1 403 "));
        assert!(!blocked_pair.contains("Set-Cookie:"));
        let repeated = raw_http(ipc, &cancel_code).await;
        assert_eq!(
            json_body(&repeated),
            serde_json::json!({ "cancelled": false })
        );
        for active_cookie in [cookie, second_cookie] {
            let active = raw_http(ui, &request("/api/v1/status", active_cookie, "GET")).await;
            assert!(active.starts_with("HTTP/1.1 200 "));
            assert_eq!(json_body(&active)["unlocked"], true);
        }

        async fn read_event(stream: &mut BufReader<TcpStream>, name: &str) -> serde_json::Value {
            timeout(Duration::from_secs(2), async {
                let mut line = String::new();
                loop {
                    line.clear();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                    if let Ok(event) = serde_json::from_str::<serde_json::Value>(&line)
                        && event["event"] == name
                    {
                        return event["data"].clone();
                    }
                }
            })
            .await
            .unwrap()
        }
        let locked = raw_http(ipc, &owner_request("POST", "/api/v1/account/lock", "{}")).await;
        let generation = json_body(&locked)["vault_lock_generation"]
            .as_u64()
            .unwrap();
        assert_eq!(generation, 1);
        let (first_lock, second_lock) = tokio::join!(
            read_event(&mut events, "vault_locked"),
            read_event(&mut second_events, "vault_locked"),
        );
        assert_eq!(first_lock["vault_lock_generation"], generation);
        assert_eq!(second_lock, first_lock);
        for stream in [&mut events, &mut second_events] {
            let mut tail = Vec::new();
            timeout(Duration::from_secs(2), stream.read_to_end(&mut tail))
                .await
                .expect("the lock notice ends the paired event stream")
                .unwrap();
            assert_eq!(tail, b"\r\n0\r\n\r\n");
        }
        let locked_status = raw_http(ui, &request("/api/v1/status", second_cookie, "GET")).await;
        let locked_status = json_body(&locked_status);
        assert_eq!(locked_status["unlocked"], false);
        assert_eq!(locked_status["vault_lock_generation"], generation);
        let transfer = handoff(
            &first_id.to_ascii_uppercase(),
            &second_id.to_ascii_uppercase(),
        );
        let keep_second = revoke_others(&second_id.to_ascii_uppercase());
        assert!(
            raw_http(ipc, &keep_second)
                .await
                .starts_with("HTTP/1.1 409 ")
        );
        assert!(raw_http(ipc, &transfer).await.starts_with("HTTP/1.1 409 "));
        let reopened = raw_http(
            ipc,
            &owner_request(
                "POST",
                "/api/v1/account/unlock",
                r#"{"passphrase":"headless-session-fixture"}"#,
            ),
        )
        .await;
        assert!(reopened.starts_with("HTTP/1.1 200 "));
        check_pairing(true, false).await;
        check_sessions(true, &inactive).await;
        let lock = |cookie| request("/api/v1/account/lock", cookie, "POST");
        for (paired_cookie, session_id) in [(cookie, first_id.as_str()), (second_cookie, second_id)]
        {
            let status = raw_http(ui, &request("/api/v1/status", paired_cookie, "GET")).await;
            assert!(status.starts_with("HTTP/1.1 200 "));
            let status = json_body(&status);
            assert_eq!(status["browser_session_id"], session_id);
            assert_eq!(status["unlocked"], false);
            assert!(status.get("account").unwrap().is_null());
            assert_eq!(status["vault_lock_generation"], generation);
            let blocked_lock = raw_http(ui, &lock(paired_cookie)).await;
            assert!(blocked_lock.starts_with("HTTP/1.1 403 "));
            assert!(blocked_lock.contains("vault_locked"));
            for path in ["/api/v1/contacts", "/api/v1/events"] {
                let blocked = raw_http(ui, &request(path, paired_cookie, "GET")).await;
                assert!(blocked.starts_with("HTTP/1.1 403 "));
                assert!(blocked.contains("vault_locked"));
            }
            let video = request("/media/video/fixture/0", paired_cookie, "GET").replacen(
                "\r\n\r\n",
                "\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Dest: video\r\n\r\n",
                1,
            );
            let blocked = raw_http(ui, &video).await;
            assert!(blocked.starts_with("HTTP/1.1 403 "), "{blocked}");
            assert!(blocked.contains("vault_locked"));
        }
        let owner_status =
            json_body(&raw_http(ipc, &owner_request("GET", "/api/v1/status", "")).await);
        assert_eq!(owner_status["unlocked"], true);
        assert_eq!(owner_status["vault_lock_generation"], generation);
        let browser_unlock = |cookie: &str, passphrase: &str| {
            let head = request("/api/v1/account/unlock", cookie, "POST");
            let body = serde_json::json!({"passphrase": passphrase}).to_string();
            format!(
                "{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                head.trim_end_matches("\r\n"),
                body.len()
            )
        };
        let incorrect = raw_http(ui, &browser_unlock(cookie, "wrong")).await;
        assert!(incorrect.starts_with("HTTP/1.1 403 "));
        assert!(incorrect.contains("invalid_passphrase"));
        let first_reopened =
            raw_http(ui, &browser_unlock(cookie, "headless-session-fixture")).await;
        assert!(first_reopened.starts_with("HTTP/1.1 200 "));
        // Neither browser is streaming, but only the first can now read the vault.
        check_sessions(true, &[(&first_id, false, true), (second_id, false, false)]).await;
        for invalid in [
            handoff("invalid", second_id),
            handoff(&first_id, "invalid"),
            handoff(&first_id, &first_id.to_ascii_uppercase()),
            revoke_others("invalid"),
        ] {
            assert!(raw_http(ipc, &invalid).await.starts_with("HTTP/1.1 400 "));
        }
        // A host unlock did not reauthorize the other browser's previous stream.
        assert!(raw_http(ipc, &transfer).await.starts_with("HTTP/1.1 409 "));
        let contacts = raw_http(ui, &request("/api/v1/contacts", cookie, "GET")).await;
        assert!(contacts.starts_with("HTTP/1.1 200 "));
        let blocked = raw_http(ui, &request("/api/v1/contacts", second_cookie, "GET")).await;
        assert!(blocked.starts_with("HTTP/1.1 403 "));
        assert!(blocked.contains("vault_locked"));
        let second_reopened = raw_http(
            ui,
            &browser_unlock(second_cookie, "headless-session-fixture"),
        )
        .await;
        assert!(second_reopened.starts_with("HTTP/1.1 200 "));
        // The replacement has authenticated but has not resumed live events.
        assert!(raw_http(ipc, &transfer).await.starts_with("HTTP/1.1 409 "));
        assert!(
            raw_http(ui, &request("/api/v1/contacts", cookie, "GET"))
                .await
                .starts_with("HTTP/1.1 200 ")
        );
        let (mut events, mut second_events) =
            tokio::join!(open_events(cookie), open_events(second_cookie));
        let (first_latest, latest) = tokio::join!(
            read_event(&mut events, "peer_status"),
            read_event(&mut second_events, "peer_status"),
        );
        assert_eq!(first_latest["vault_lock_generation"], generation);
        assert_eq!(latest["vault_lock_generation"], generation);
        check_pairing(true, true).await;

        let disconnect = request("/api/v1/ui/disconnect-browser", cookie, "DELETE");
        let bad_origin =
            disconnect.replacen("\r\n\r\n", "\r\nOrigin: https://example.invalid\r\n\r\n", 1);
        assert!(raw_http(ui, &bad_origin).await.starts_with("HTTP/1.1 401 "));
        // Independently revoked sessions cannot replace an active browser.
        let spare_code = access_code(&raw_http(ipc, &mint).await);
        let spare_cookie = browser_auth(&raw_http(ui, &pair(&spare_code, &origin)).await);
        let spare =
            json_body(&raw_http(ui, &request("/api/v1/status", &spare_cookie, "GET")).await);
        let spare_id = spare["browser_session_id"].as_str().unwrap();
        check_sessions(
            true,
            &[
                (&first_id, true, true),
                (second_id, true, true),
                (spare_id, false, true),
            ],
        )
        .await;
        let retained_code = access_code(&raw_http(ipc, &mint).await);
        assert!(
            raw_http(ipc, &revoke_one("invalid"))
                .await
                .starts_with("HTTP/1.1 400 ")
        );
        let revoked_one = raw_http(ipc, &revoke_one(spare_id)).await;
        assert!(revoked_one.starts_with("HTTP/1.1 200 "));
        assert_eq!(json_body(&revoked_one)["revoked"], true);
        assert!(
            raw_http(ipc, &handoff(&first_id, spare_id))
                .await
                .starts_with("HTTP/1.1 409 ")
        );
        let transferred = raw_http(ipc, &transfer).await;
        assert!(transferred.starts_with("HTTP/1.1 200 "));
        assert_eq!(
            json_body(&transferred),
            serde_json::json!({"revoked": true, "kept": true})
        );
        assert!(raw_http(ipc, &transfer).await.starts_with("HTTP/1.1 409 "));
        assert_eq!(
            json_body(&raw_http(ipc, &revoke_one(&first_id)).await)["revoked"],
            false
        );
        check_sessions(true, &[(second_id, true, true)]).await;
        timeout(Duration::from_secs(2), events.read_to_end(&mut Vec::new()))
            .await
            .expect("handoff closes the first active event stream")
            .unwrap();
        assert!(
            raw_http(ui, &request("/api/v1/status", cookie, "GET"))
                .await
                .starts_with("HTTP/1.1 401 ")
        );
        let still_connected = raw_http(ui, &request("/api/v1/status", second_cookie, "GET")).await;
        assert!(still_connected.starts_with("HTTP/1.1 200 "));
        assert!(still_connected.contains(r#""unlocked":true"#));
        assert!(
            timeout(
                Duration::from_millis(80),
                second_events.read_to_end(&mut Vec::new())
            )
            .await
            .is_err()
        );

        let self_pair = raw_http(ui, &pair(&retained_code, &origin)).await;
        assert!(self_pair.starts_with("HTTP/1.1 200 "));
        let self_cookie = browser_auth(&self_pair);
        let self_cookie = self_cookie.as_str();
        let disconnected = raw_http(
            ui,
            &request("/api/v1/ui/disconnect-browser", self_cookie, "DELETE"),
        )
        .await;
        assert!(disconnected.starts_with("HTTP/1.1 200 "));
        assert!(disconnected.contains("Max-Age=0"));
        assert!(
            raw_http(ui, &request("/api/v1/status", self_cookie, "GET"))
                .await
                .starts_with("HTTP/1.1 401 ")
        );

        // A rejected keeper must leave both other sessions and the unused
        // ticket intact. The successful request below accounts for all three.
        let pair_extra = async || {
            let code = access_code(&raw_http(ipc, &mint).await);
            browser_auth(&raw_http(ui, &pair(&code, &origin)).await)
        };
        let live_cookie = pair_extra().await;
        let mut extra_events = open_events(&live_cookie).await;
        assert_eq!(
            read_event(&mut extra_events, "peer_status").await["vault_lock_generation"],
            generation
        );
        let idle_cookie = pair_extra().await;
        let idle = json_body(&raw_http(ui, &request("/api/v1/status", &idle_cookie, "GET")).await);
        let unused = access_code(&raw_http(ipc, &mint).await);
        for unavailable in [
            first_id.as_str(),
            idle["browser_session_id"].as_str().unwrap(),
        ] {
            assert!(
                raw_http(ipc, &revoke_others(unavailable))
                    .await
                    .starts_with("HTTP/1.1 409 ")
            );
        }
        let kept = raw_http(ipc, &keep_second).await;
        assert!(kept.starts_with("HTTP/1.1 200 "));
        assert_eq!(
            json_body(&kept),
            serde_json::json!({"revoked":true,"kept":true,"sessions_revoked":2,"codes_cancelled":1})
        );
        timeout(
            Duration::from_secs(2),
            extra_events.read_to_end(&mut Vec::new()),
        )
        .await
        .expect("revoking other browsers closes their live event streams")
        .unwrap();
        for removed in [&live_cookie, &idle_cookie] {
            assert!(
                raw_http(ui, &request("/api/v1/status", removed, "GET"))
                    .await
                    .starts_with("HTTP/1.1 401 ")
            );
        }
        assert!(
            raw_http(ui, &pair(&unused, &origin))
                .await
                .starts_with("HTTP/1.1 403 ")
        );
        assert_eq!(
            json_body(&raw_http(ipc, &keep_second).await),
            serde_json::json!({"revoked":true,"kept":true,"sessions_revoked":0,"codes_cancelled":0})
        );
        check_sessions(true, &[(second_id, true, true)]).await;
        assert!(
            raw_http(ui, &request("/api/v1/contacts", second_cookie, "GET"))
                .await
                .starts_with("HTTP/1.1 200 ")
        );

        let pending = access_code(&raw_http(ipc, &mint).await);
        let revoked = raw_http(ipc, &revoke).await;
        assert!(revoked.starts_with("HTTP/1.1 200 "));
        timeout(
            Duration::from_secs(2),
            second_events.read_to_end(&mut Vec::new()),
        )
        .await
        .expect("revocation closes the active event stream")
        .unwrap();
        check_pairing(false, false).await;

        let index = raw_http(ui, &request("/", second_cookie, "GET")).await;
        assert!(index.contains("Connect this browser"));
        assert!(!index.contains("Set-Cookie:"));
        let status = raw_http(ui, &request("/api/v1/status", second_cookie, "GET")).await;
        assert!(status.starts_with("HTTP/1.1 401 "));
        assert!(status.contains("browser_access_required"));
        let cancelled = raw_http(ui, &pair(&pending, &origin)).await;
        assert!(cancelled.starts_with("HTTP/1.1 403 "));
        assert!(!cancelled.contains("Set-Cookie:"));

        let fresh = access_code(&raw_http(ipc, &mint).await);
        let paired_again = raw_http(ui, &pair(&fresh, &origin)).await;
        assert!(paired_again.starts_with("HTTP/1.1 200 "));
        let fresh_cookie = browser_auth(&paired_again);
        let fresh_cookie = fresh_cookie.as_str();
        assert!(fresh_cookie != cookie);
        let fresh_status = raw_http(ui, &request("/api/v1/status", fresh_cookie, "GET")).await;
        assert!(fresh_status.starts_with("HTTP/1.1 200 "));
        let stale_status = raw_http(ui, &request("/api/v1/status", cookie, "GET")).await;
        assert!(stale_status.starts_with("HTTP/1.1 401 "));
        let browser_locked = raw_http(ui, &lock(fresh_cookie)).await;
        assert!(browser_locked.starts_with("HTTP/1.1 200 "));
        let browser_locked = json_body(&browser_locked);
        assert_eq!(browser_locked["locked"], true);
        assert_eq!(browser_locked["vault_lock_generation"], generation + 1);
        let unlock = browser_unlock(fresh_cookie, "headless-session-fixture");
        assert!(raw_http(ui, &unlock).await.starts_with("HTTP/1.1 200 "));
        let mut events = open_events(fresh_cookie).await;
        let pending = access_code(&raw_http(ipc, &mint).await);
        let lockdown = owner_request("POST", "/api/v1/ui/lockdown", "");
        let result = json_body(&raw_http(ipc, &lockdown).await);
        assert_eq!(
            result,
            serde_json::json!({
                "locked": true, "revoked": true, "sessions_revoked": 1, "codes_cancelled": 1
            })
        );
        timeout(Duration::from_secs(2), events.read_to_end(&mut Vec::new()))
            .await
            .expect("lockdown closes existing event streams")
            .unwrap();
        assert!(raw_http(ui, &unlock).await.starts_with("HTTP/1.1 401 "));
        assert!(
            raw_http(ui, &pair(&pending, &origin))
                .await
                .starts_with("HTTP/1.1 403 ")
        );
        assert_eq!(
            json_body(&raw_http(ipc, &list).await),
            serde_json::json!({
                "sessions": [], "vault_unlocked": false,
                "manual_codes_pending": 0, "desktop_codes_pending": 0
            })
        );
        assert_eq!(
            json_body(&raw_http(ipc, &lockdown).await),
            serde_json::json!({
                "locked": true, "revoked": true, "sessions_revoked": 0, "codes_cancelled": 0
            })
        );
        let replacement = access_code(&raw_http(ipc, &mint).await);
        let new_browser = browser_auth(&raw_http(ui, &pair(&replacement, &origin)).await);
        let status =
            json_body(&raw_http(ui, &request("/api/v1/status", &new_browser, "GET")).await);
        assert_eq!(status["unlocked"], false);
        assert_eq!(status["vault_lock_generation"], generation + 2);
        assert!(
            raw_http(
                ui,
                &browser_unlock(&new_browser, "headless-session-fixture")
            )
            .await
            .starts_with("HTTP/1.1 200 ")
        );
        let pending = access_code(&raw_http(ipc, &mint).await);
        let result = json_body(&raw_http(ipc, &replace).await);
        assert_eq!(result["locked"], true);
        assert_eq!(result["revoked"], true);
        assert_eq!(result["sessions_revoked"], 1);
        assert_eq!(result["codes_cancelled"], 1);
        assert!(
            raw_http(ui, &pair(&pending, &origin))
                .await
                .starts_with("HTTP/1.1 403 ")
        );
        assert!(
            raw_http(ui, &request("/api/v1/status", &new_browser, "GET"))
                .await
                .starts_with("HTTP/1.1 401 ")
        );
        // An independent owner unlock cannot give the new browser access.
        let reopened = owner_request(
            "POST",
            "/api/v1/account/unlock",
            r#"{"passphrase":"headless-session-fixture"}"#,
        );
        assert!(raw_http(ipc, &reopened).await.starts_with("HTTP/1.1 200 "));
        let code = result["code"].as_str().unwrap();
        let fresh = browser_auth(&raw_http(ui, &pair(code, &origin)).await);
        assert!(
            raw_http(ui, &pair(code, &origin))
                .await
                .starts_with("HTTP/1.1 403 ")
        );
        let status = request("/api/v1/status", &fresh, "GET");
        assert_eq!(json_body(&raw_http(ui, &status).await)["unlocked"], false);
        assert!(
            !raw_http(ui, &request("/api/v1/contacts", &fresh, "GET"))
                .await
                .starts_with("HTTP/1.1 200 ")
        );
        assert!(
            !raw_http(ui, &browser_unlock(&fresh, "wrong"))
                .await
                .starts_with("HTTP/1.1 200 ")
        );
        assert_eq!(json_body(&raw_http(ui, &status).await)["unlocked"], false);
        assert!(
            raw_http(ui, &browser_unlock(&fresh, "headless-session-fixture"))
                .await
                .starts_with("HTTP/1.1 200 ")
        );
        assert_eq!(json_body(&raw_http(ui, &status).await)["unlocked"], true);
        assert!(
            raw_http(ui, &request("/api/v1/contacts", &fresh, "GET"))
                .await
                .starts_with("HTTP/1.1 200 ")
        );
        daemon.shutdown().await;
    }
}
