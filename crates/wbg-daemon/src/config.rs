//! Configuration, numeric IPv4 loopback validation, and `daemon-ipc.json` bootstrap management.

use core::fmt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
#[cfg(not(unix))]
use std::fs::OpenOptions;
#[cfg(not(target_os = "android"))]
use std::fs::TryLockError;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
pub(crate) use wbg_overlay::node::canonical_relay_endpoint as relay_pin_address;
use wbg_overlay::node::is_relay_advertise_addr;
use wbg_overlay::{HopKeyPair, parse_peer_spec};
use wbg_vault::blockstore::BlockStoreCompaction;
use wbg_vault::{
    BlockStore, DEFAULT_BLOCKSTORE_QUOTA_BYTES, DEFAULT_MAX_CHUNK_BYTES, VaultDb, VaultFiles,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{DaemonError, Result};
use crate::types::VaultStatus;

/// Filename written inside `<data-dir>` containing `api_url` and `capability`.
pub const DAEMON_IPC_FILENAME: &str = "daemon-ipc.json";
const MAX_DAEMON_IPC_BYTES: usize = 4096;

const DAEMON_LOCK_FILENAME: &str = "daemon.lock";
pub(crate) const PROFILE_ROLE_FILENAME: &str = "profile-role";
const ROUTER_IDENTITY_FILENAME: &str = "router-identity.pub";
const ROUTER_STORE_FILENAME: &str = "router-blockstore.id";
const ROUTER_MAILBOX_FILENAME: &str = "router-mailbox.id";
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const MEDIA_LIMIT_FILENAME: &str = "media-limit-mib";
const ROUTER_LIMITS_FILENAME: &str = "router-limits.json";
const ROUTER_MAILBOX_MODE_FILENAME: &str = "router-mailbox-mode";
const MEDIA_RELAY_LIMIT_FILENAME: &str = "media-relay-limit";
pub(crate) const NETWORK_PREFERENCES_FILENAME: &str = "network-preferences.json";
const MAX_MEDIA_LIMIT_FILE_BYTES: u64 = 11;
const INVALID_MEDIA_LIMIT: &str = "saved media limit is invalid or unreadable";
const INVALID_MEDIA_RELAY_LIMIT: &str = "saved attachment relay limit is invalid or unreadable";
pub(crate) const BYTES_PER_MIB: u64 = 1024 * 1024;
const MAX_MEDIA_RELAY_LIMIT: u8 = 32;

/// Local operator settings for the managed, account-free router.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterLimits {
    /// Total encrypted media payload allowance in MiB.
    pub media_mib: u32,
    /// Media allowance excluded from new relay uploads.
    pub local_reserve_mib: u32,
    /// Lifetime of new relay copies. Existing deadlines stay unchanged.
    pub retention_hours: u32,
    /// Aggregate forwarding admission budget in KiB per second.
    pub forward_kib_s: u32,
    /// Shared budget for hosted media, directory reads and queued mail in KiB per second.
    #[serde(default = "default_serve_kib_s")]
    pub serve_kib_s: u32,
}

const fn default_serve_kib_s() -> u32 {
    1024
}

fn validate_router_rates(forward_kib_s: u32, serve_kib_s: u32) -> Result<()> {
    if !(128..=1024).contains(&forward_kib_s) {
        return Err(DaemonError::InvalidInput(
            "Router forwarding must be between 128 and 1024 KiB/s.".into(),
        ));
    }
    if !(128..=1024).contains(&serve_kib_s) {
        return Err(DaemonError::InvalidInput(
            "Serving stored data must be between 128 and 1024 KiB/s.".into(),
        ));
    }
    Ok(())
}

impl Default for RouterLimits {
    fn default() -> Self {
        Self {
            media_mib: 64,
            local_reserve_mib: 0,
            retention_hours: 24,
            forward_kib_s: 1024,
            serve_kib_s: default_serve_kib_s(),
        }
    }
}

#[cfg(target_os = "linux")]
mod router_rates {
    use std::fs::{self, File};
    use std::io::Read;
    use std::path::Path;

    #[derive(Clone, Copy)]
    enum Power {
        Battery,
        ExternalOrDesktop,
        Unknown,
    }

    fn read(path: &Path, limit: u64) -> Option<String> {
        let mut text = String::new();
        File::open(path)
            .ok()?
            .take(limit + 1)
            .read_to_string(&mut text)
            .ok()?;
        (text.len() as u64 <= limit).then_some(text)
    }

    fn power() -> Power {
        let Ok(supplies) = fs::read_dir("/sys/class/power_supply") else {
            return Power::Unknown;
        };
        let mut battery = false;
        let mut external = false;
        for (index, entry) in supplies.take(33).enumerate() {
            let Ok(entry) = entry else {
                return Power::Unknown;
            };
            if index >= 32 {
                return Power::Unknown;
            }
            let attr = |name: &str| read(&entry.path().join(name), 64);
            // Ignore peripheral batteries, such as a wireless mouse.
            if attr("scope").as_deref().map(str::trim) == Some("Device") {
                continue;
            }
            match attr("type").as_deref().map(str::trim) {
                Some("Battery" | "UPS") => {
                    if attr("present").as_deref().map(str::trim) == Some("0") {
                        continue;
                    }
                    battery = true;
                    match attr("status").as_deref().map(str::trim) {
                        Some("Discharging") => return Power::Battery,
                        Some("Charging") => external = true,
                        _ => {}
                    }
                }
                Some("Mains" | "USB" | "USB_C" | "USB_PD") => {
                    external |= attr("online").as_deref().map(str::trim) == Some("1");
                }
                Some(_) => {}
                None => return Power::Unknown,
            }
        }
        if external || !battery {
            Power::ExternalOrDesktop
        } else {
            Power::Unknown
        }
    }

    fn default_interface(routes: &str) -> Option<&str> {
        let mut selected = None;
        for row in routes.lines().skip(1) {
            let mut fields = row.split_ascii_whitespace();
            let name = fields.next()?;
            let destination = fields.next()?;
            let flags = u32::from_str_radix(fields.nth(1)?, 16).ok()?;
            let mask = u32::from_str_radix(fields.nth(3)?, 16).ok()?;
            if flags & 1 == 0 {
                continue;
            }
            // Split defaults (common with VPNs) or multiple default routes
            // leave the relevant interface ambiguous.
            if mask.count_ones() == 1 {
                return None;
            }
            if destination != "00000000" || mask != 0 {
                continue;
            }
            if selected.is_some()
                || flags & 0x200 != 0
                || matches!(name, "." | ".." | "lo")
                || name.len() > 15
                || name.contains('/')
            {
                return None;
            }
            selected = Some(name);
        }
        selected
    }

    fn link_mbps() -> Option<u32> {
        let routes = read(Path::new("/proc/net/route"), 32 * 1024)?;
        let interface = Path::new("/sys/class/net").join(default_interface(&routes)?);
        if !interface.join("device").is_dir()
            || read(&interface.join("operstate"), 32)?.trim() != "up"
        {
            return None;
        }
        let speed = read(&interface.join("speed"), 32)?
            .trim()
            .parse::<u32>()
            .ok()?;
        (speed != 0 && speed != u32::MAX).then_some(speed)
    }

    // Local link speed is only a ceiling. Never probe Internet throughput.
    // Both independent allowances may be in use at once, so keep the full
    // rate for gigabit-class links on external power or a desktop.
    fn rate(power: Power, mbps: Option<u32>) -> u32 {
        match (power, mbps) {
            (Power::Battery, _) | (_, Some(1..=10)) => 128,
            (Power::ExternalOrDesktop, Some(1000..)) => 1024,
            (Power::ExternalOrDesktop, Some(100..)) => 512,
            _ => 256,
        }
    }

    pub(super) fn suggested_kib_s() -> u32 {
        rate(power(), link_mbps())
    }

    #[test]
    fn router_rate_needs_both_power_and_a_clear_link() {
        use Power::{Battery, ExternalOrDesktop, Unknown};
        assert_eq!(rate(Battery, Some(1000)), 128);
        assert_eq!(rate(Unknown, Some(10)), 128);
        assert_eq!(rate(Unknown, Some(1000)), 256);
        assert_eq!(rate(ExternalOrDesktop, None), 256);
        assert_eq!(rate(ExternalOrDesktop, Some(100)), 512);
        assert_eq!(rate(ExternalOrDesktop, Some(1000)), 1024);
        let route = "eth0 00000000 00000001 0003 0 0 0 00000000";
        assert_eq!(
            default_interface(&format!("Iface\n{route}\n")),
            Some("eth0")
        );
        assert_eq!(default_interface(&format!("Iface\n{route}\n{route}")), None);
    }
}

fn require_router_profile(dir: &Path) -> Result<()> {
    let mut role = String::new();
    open_private_local_file(&dir.join(PROFILE_ROLE_FILENAME))
        .map_err(|_| {
            DaemonError::InvalidInput(
                "Start the installed router once before changing its settings.".into(),
            )
        })?
        .take(17)
        .read_to_string(&mut role)?;
    if role != "router\n" {
        return Err(DaemonError::ProfileRoleConflict);
    }
    Ok(())
}

/// Permission granted by a managed router for background mobile mail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouterMailboxMode {
    /// Ordinary foreground collection only.
    #[default]
    Off,
    /// Permit an authenticated yes/no activity check.
    Checks,
    /// Also permit a bounded copy without acknowledging the queue.
    Copies,
}

impl RouterMailboxMode {
    /// Stable command line and local setting name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Checks => "checks",
            Self::Copies => "copies",
        }
    }

    /// A missing preference permits the operator's explicit startup flags.
    ///
    /// # Errors
    /// An unreadable or invalid policy must never restore a wider permission.
    pub fn load(dir: &Path) -> Result<Option<Self>> {
        let file = match open_private_local_file(&dir.join(ROUTER_MAILBOX_MODE_FILENAME)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut data = String::new();
        file.take(17).read_to_string(&mut data)?;
        match data.as_str() {
            "off\n" => Ok(Some(Self::Off)),
            "checks\n" => Ok(Some(Self::Checks)),
            "copies\n" => Ok(Some(Self::Copies)),
            _ => Err(DaemonError::InvalidInput(
                "Reset the saved mailbox setting with wbg router mailbox off.".into(),
            )),
        }
    }

    /// Save a preference for the next managed router start.
    ///
    /// # Errors
    /// Refuse client profiles, links and unsafe files. An explicit off can
    /// replace a damaged preference without interpreting its contents.
    pub fn save(self, dir: &Path) -> Result<()> {
        require_router_profile(dir)?;
        let path = dir.join(ROUTER_MAILBOX_MODE_FILENAME);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if !is_regular_local_file(&metadata) => {
                return Err(DaemonError::InvalidInput(
                    "The saved mailbox setting must be a private regular file.".into(),
                ));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        write_atomic_0600(&path, format!("{}\n", self.label()).as_bytes())
    }
}

impl RouterLimits {
    /// Suggested managed-router limits for the current host. Linux checks
    /// local power and link information once per call without storing it.
    #[must_use]
    pub fn suggested() -> Self {
        #[cfg(target_os = "linux")]
        {
            let rate = router_rates::suggested_kib_s();
            Self {
                forward_kib_s: rate,
                serve_kib_s: rate,
                ..Self::default()
            }
        }
        #[cfg(not(target_os = "linux"))]
        Self::default()
    }

    fn validate(&self) -> Result<()> {
        if self.media_mib == 0 || self.local_reserve_mib > self.media_mib {
            return Err(DaemonError::InvalidInput(
                "Choose at least 1 MiB of media space and a reserve no larger than that limit."
                    .into(),
            ));
        }
        if self.retention_hours == 0 {
            return Err(DaemonError::InvalidInput(
                "Choose at least one hour of retention.".into(),
            ));
        }
        validate_router_rates(self.forward_kib_s, self.serve_kib_s)
    }

    /// Load one complete policy, honoring an older saved media cap until
    /// the operator has explicitly saved the router's limits.
    ///
    /// # Errors
    /// An unreadable, incomplete or invalid policy never restores a larger allowance.
    pub fn load(dir: &Path) -> Result<Self> {
        Self::load_with(dir, Self::suggested)
    }

    // A routine storage status read must not repeat startup hardware checks.
    pub(crate) fn configured_media_mib(dir: &Path) -> Result<u32> {
        Ok(Self::load_with(dir, Self::default)?.media_mib)
    }

    fn load_with(dir: &Path, fallback: impl FnOnce() -> Self) -> Result<Self> {
        let invalid = || {
            DaemonError::InvalidInput(
            "Cannot read the saved router limits. Check file permissions or use wbg router limits default.".into(),
        )
        };
        let limits = match open_local_setting_for_read(&dir.join(ROUTER_LIMITS_FILENAME), 512) {
            Ok(file) => {
                let mut data = Vec::new();
                file.take(513).read_to_end(&mut data)?;
                if data.len() > 512 {
                    return Err(invalid());
                }
                serde_json::from_slice(&data).map_err(|_| invalid())?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let mut limits = fallback();
                if let Some(mib) = read_saved_media_limit(dir)? {
                    limits.media_mib = mib.get();
                }
                limits
            }
            Err(_) => return Err(invalid()),
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Atomically replace only an initialized router's local settings.
    ///
    /// # Errors
    /// Rejects invalid limits, client vaults and unsafe or unwritable paths.
    pub fn save(&self, dir: &Path) -> Result<()> {
        self.validate()?;
        require_router_profile(dir)?;
        write_atomic_0600(
            &dir.join(ROUTER_LIMITS_FILENAME),
            &serde_json::to_vec(self)?,
        )
    }
}

#[test]
fn saved_router_limits_override_suggestions_and_keep_legacy_media_caps() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    write_atomic_0600(&dir.join(PROFILE_ROLE_FILENAME), b"router\n").unwrap();
    write_atomic_0600(&dir.join(MEDIA_LIMIT_FILENAME), b"17").unwrap();
    let suggestion = RouterLimits {
        forward_kib_s: 128,
        serve_kib_s: 128,
        ..RouterLimits::default()
    };
    let inherited = RouterLimits::load_with(dir, || suggestion).unwrap();
    assert_eq!(
        inherited,
        RouterLimits {
            media_mib: 17,
            ..suggestion
        }
    );
    let explicit = RouterLimits {
        media_mib: 29,
        forward_kib_s: 640,
        serve_kib_s: 384,
        ..RouterLimits::default()
    };
    explicit.save(dir).unwrap();
    assert_eq!(
        RouterLimits::load_with(dir, || panic!("unexpected hardware read")).unwrap(),
        explicit
    );
    assert_eq!(RouterLimits::configured_media_mib(dir).unwrap(), 29);
}

/// Filename inside `<data-dir>` persisting the node's 32-byte `X25519` onion hop key.
pub const HOP_KEY_FILENAME: &str = "hop.key";
const HOP_SECRET_BYTES: usize = 32;

/// Filename inside `<data-dir>` persisting explicitly selected pinned relay endpoints.
pub const SAVED_RELAYS_FILENAME: &str = "relays.json";
const MAX_SAVED_RELAYS: usize = 16;
const MAX_SAVED_RELAY_FILE_BYTES: u64 = 16 * 1024;
const MAX_SAVED_RELAY_SPEC_BYTES: usize = 512;

/// Filename inside `<data-dir>` persisting the user's selected home server domain.
pub const SERVER_CONFIG_FILENAME: &str = "server.json";
const MAX_SERVER_CONFIG_FILE_BYTES: u64 = 4096;

/// Default Wobbegong blind-relay TCP port appended when a bare domain has no `:port`.
pub const DEFAULT_RELAY_PORT: u16 = 8080;

/// Default public home server domain displayed when connected to `thedead.dog:8080`.
pub const DEFAULT_HOME_DOMAIN: &str = "thedead.dog";

/// No relay is contacted automatically by a default build.
pub const DEFAULT_PUBLIC_RELAYS: &[&str] = &[];

/// Default interval between background outbox retries and DHT subkey polls.
pub const DEFAULT_SYNC_INTERVAL: Duration = Duration::from_millis(350);

const HEADLESS_VAULT_SELECTION: &str = "wobbegong/headless-vault.path";
const DEFAULT_VAULT_SELECTION: &str = "wobbegong/default-vault.path";
const MAX_VAULT_SELECTION_BYTES: u64 = 4096;

/// Returns the user's configuration file for an explicitly selected Linux service vault.
#[must_use]
pub fn headless_vault_selection_file() -> Option<PathBuf> {
    xdg_config_root().map(|path| path.join(HEADLESS_VAULT_SELECTION))
}

fn xdg_config_root() -> Option<PathBuf> {
    nonempty_env_path("XDG_CONFIG_HOME")
        .filter(|path| path.is_absolute())
        .or_else(|| nonempty_env_path("HOME").map(|path| path.join(".config")))
}

fn default_vault_selection_file() -> Option<PathBuf> {
    let root = if cfg!(windows) {
        nonempty_env_path("LOCALAPPDATA").or_else(xdg_config_root)
    } else {
        xdg_config_root()
    };
    root.filter(|path| path.is_absolute())
        .map(|path| path.join(DEFAULT_VAULT_SELECTION))
}

/// Saves the location of an existing vault for future default launches.
///
/// # Errors
/// Returns an error if the folder lacks plausible vault files, the path cannot
/// be represented in the selection file, or the selection cannot be saved.
pub fn remember_default_vault(directory: &Path) -> Result<()> {
    let directory = fs::canonicalize(directory)?;
    if VaultDb::inspect_files(&directory) != VaultFiles::Found {
        return Err(DaemonError::InvalidVault);
    }
    let path = directory.to_str().ok_or(DaemonError::InvalidVault)?;
    if path.len() as u64 > MAX_VAULT_SELECTION_BYTES || path.contains(['\0', '\r', '\n']) {
        return Err(DaemonError::InvalidVault);
    }
    let file = default_vault_selection_file().ok_or(DaemonError::Io)?;
    write_atomic_0600(&file, path.as_bytes())
}

/// Clears the remembered selection so future launches use normal discovery.
///
/// # Errors
/// Returns an error if the configuration directory is unknown or the selection
/// could not be removed.
pub fn forget_default_vault() -> Result<()> {
    let file = default_vault_selection_file().ok_or(DaemonError::Io)?;
    match fs::remove_file(file) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Reads the optional headless vault selection without unlocking it.
///
/// # Errors
/// An existing selection must be a regular file containing an absolute path
/// to a plausible existing vault.
pub fn read_headless_vault_selection(file: &Path) -> Result<Option<PathBuf>> {
    let selection = read_vault_selection(file)?;
    if selection
        .as_deref()
        .is_some_and(|directory| VaultDb::inspect_files(directory) != VaultFiles::Found)
    {
        return Err(DaemonError::InvalidVault);
    }
    Ok(selection)
}

fn read_vault_selection(file: &Path) -> Result<Option<PathBuf>> {
    let file = match open_local_file_for_read(file) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !is_plain_local_file(&metadata) || metadata.len() > MAX_VAULT_SELECTION_BYTES {
        return Err(DaemonError::InvalidVault);
    }
    let mut raw = String::new();
    file.take(MAX_VAULT_SELECTION_BYTES + 1)
        .read_to_string(&mut raw)?;
    let path = raw.strip_suffix('\n').unwrap_or(&raw);
    let directory = PathBuf::from(path);
    if raw.len() as u64 > MAX_VAULT_SELECTION_BYTES
        || path.contains(['\0', '\r', '\n'])
        || !directory.is_absolute()
    {
        return Err(DaemonError::InvalidVault);
    }
    Ok(Some(directory))
}

#[derive(Clone, Copy)]
enum VaultSelection {
    Unpinned,
    Ambiguous,
    Existing,
    Remembered,
    RememberedUnavailable,
}

enum VaultDiscovery {
    Missing,
    Invalid(PathBuf),
    Found(PathBuf),
    Ambiguous,
}

const VAULT_SCAN_DEPTH: usize = 4;
const VAULT_SCAN_FOLDERS: usize = 512;
const VAULT_SCAN_ENTRIES: usize = 4096;

/// Results of an explicit read-only search below a local folder.
pub struct VaultScan {
    /// Candidate folders and their status before any passphrase check.
    pub vaults: Vec<(PathBuf, VaultStatus)>,
    /// Whether the search finished within its limits without skipping unreadable folders.
    pub complete: bool,
}

fn inspect_vault_status(path: &Path) -> VaultStatus {
    match VaultDb::inspect_files(path) {
        VaultFiles::Found => VaultStatus::Found,
        VaultFiles::Invalid => VaultStatus::Invalid,
        VaultFiles::Missing => VaultStatus::Missing,
    }
}

/// Display hint for local inventory only. File metadata cannot establish
/// authenticity, integrity, or whether the original is still current.
#[must_use]
pub fn chat_snapshot_hint(path: &Path) -> Option<&'static str> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
    #[cfg(target_os = "linux")]
    {
        use wbg_vault::vault::SNAPSHOT_SALT_FILENAME;
        use wbg_vault::{VAULT_DB_FILENAME, VAULT_SALT_FILENAME, VAULT_SALT_LEN};

        let dir = checked_vault_directory(path).ok()?;
        let file_length = |name: &str| {
            let meta = fs::symlink_metadata(dir.join(name)).ok()?;
            is_regular_local_file(&meta).then_some(meta.len())
        };
        if file_length(SNAPSHOT_SALT_FILENAME)? != VAULT_SALT_LEN as u64
            || file_length(DAEMON_LOCK_FILENAME)? != 0
        {
            return None;
        }
        let bytes = file_length(VAULT_DB_FILENAME)?;
        if bytes < 4096 || !bytes.is_multiple_of(4096) {
            return None;
        }
        for name in [
            VAULT_SALT_FILENAME,
            "vault.db-journal",
            "vault.db-wal",
            "vault.db-shm",
        ] {
            if !matches!(fs::symlink_metadata(dir.join(name)), Err(e) if e.kind() == io::ErrorKind::NotFound)
            {
                return None;
            }
        }
        Some(
            "Unverified chat snapshot. You cannot sign in with this backup. Keep your original vault and check the backup with wbg vault verify DIR.",
        )
    }
}

fn vault_search_roots(include_legacy_local: bool) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let xdg = nonempty_env_path("XDG_DATA_HOME").filter(|path| path.is_absolute());
    let home = nonempty_env_path("HOME").map(|path| path.join(".local").join("share"));
    for base in xdg.into_iter().chain(home) {
        for name in ["wobbegong-secure", "wobbegong"] {
            roots.push(base.join(name));
        }
    }
    #[cfg(windows)]
    if let Some(appdata) = nonempty_env_path("LOCALAPPDATA") {
        roots.push(appdata.join("Wobbegong"));
    }
    if include_legacy_local || roots.is_empty() {
        roots.extend([
            PathBuf::from(".wbgd-data"),
            PathBuf::from(".wobbegong-data"),
        ]);
    }
    roots
}

fn named_vault_directories(roots: &[PathBuf]) -> impl Iterator<Item = PathBuf> + '_ {
    roots
        .iter()
        .filter_map(|root| fs::read_dir(root.join("profiles")).ok())
        .flatten()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let filename = entry.file_name();
            let name = filename.to_str()?;
            let path = entry.path();
            (parse_vault_profile(name).is_ok_and(|normalized| normalized == name) && path.is_dir())
                .then_some(path)
        })
}

/// Configuration for spawning a headless `wbgd` [`crate::DaemonHandle`].
#[derive(Clone)]
pub struct DaemonConfig {
    /// Local node state directory (`vault.db`, `blocks/blocks.db`, `daemon-ipc.json`).
    pub data_dir: PathBuf,
    vault_selection: VaultSelection,
    /// Overlay framed-TCP bind address (defaults to `127.0.0.1:0`).
    pub listen_addr: SocketAddr,
    /// Linux interface for the experimental overlay TCP transport.
    pub overlay_interface: Option<String>,
    /// Reachable forwarded TCP endpoint to announce in experimental relay mode.
    pub relay_advertise_addr: Option<SocketAddr>,
    /// Local capability-gated HTTP/1.1 IPC bind address (MUST be `127.0.0.1:<port>`).
    pub ipc_addr: SocketAddr,
    /// Enables blind onion relay forwarding, zero-knowledge DHT hosting, and replica writes.
    pub relay_enabled: bool,
    /// Runs an account-free router with a separate state directory and forwarding limits.
    pub managed_router: bool,
    /// Explicitly permit authenticated mailbox checks on a private managed router.
    pub allow_mailbox_checks: bool,
    /// Also allow a device to copy sealed mail for offline unlock.
    pub allow_mailbox_copies: bool,
    /// Restrict a managed router to the signed private directory in its data directory.
    pub private_router_directory: bool,
    /// Print one address-free notice on the first successful directory connection.
    pub notify_first_router: bool,
    /// Answer anonymous local discovery queries on a managed private IPv4 router.
    pub advertise_on_lan: bool,
    /// Optional retention period for newly completed relay replicas.
    pub relay_retention_hours: Option<std::num::NonZeroU32>,
    /// Maximum encrypted block payload bytes stored by this node.
    pub media_quota_bytes: u64,
    /// Keep this much of the block quota available for local writes at relay admission.
    pub relay_local_reserve_bytes: u64,
    /// Aggregate admission budget for forwarded encrypted envelopes.
    pub relay_forward_kib_s: u32,
    /// Aggregate rate for serving hosted media, directory reads and queued mail.
    pub relay_serve_kib_s: u32,
    /// Maximum relays contacted for each automatically replicated attachment.
    /// `None` tries all connected relays. `Some(0)` stores the upload locally only.
    pub media_relay_limit: Option<u8>,
    /// Foreground phone client. Optional transfers need a current native allowance.
    pub mobile_media_controls: bool,
    /// Background outbox flush and DHT poll cadence.
    pub sync_interval: Duration,
    /// Optional public/custom blind-relay endpoints to connect to automatically on startup.
    pub bootstrap_relays: Vec<String>,
    /// Reconnect to saved pinned relays once the vault is unlocked.
    pub reconnect_saved_relays: bool,
    /// Allow connections to additional relays learned from peers or contact data.
    pub automatic_relay_discovery: bool,
    /// Publish guessable `user@domain` handle cards with identity and route metadata.
    /// Private invitations and verified-contact route announcements are independent.
    pub publish_public_handles: bool,
    /// Explicitly allow non-loopback WBG0 overlay listeners and `#KEY`-pinned remote relays.
    /// Default builds stay numeric IPv4 loopback-only unless this opt-in is enabled.
    pub allow_pinned_remote_relays: bool,
    /// Permit pinned outbound routers only after the client selects Router only.
    /// This does not authorize a remote listener or a bootstrap address at startup.
    pub allow_pinned_relays_in_router_only: bool,
}

impl DaemonConfig {
    /// Creates a loopback configuration rooted at `data_dir` with no automatic bootstrap endpoints.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            vault_selection: VaultSelection::Unpinned,
            listen_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            overlay_interface: None,
            relay_advertise_addr: None,
            ipc_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            relay_enabled: false,
            managed_router: false,
            allow_mailbox_checks: false,
            allow_mailbox_copies: false,
            private_router_directory: false,
            notify_first_router: false,
            advertise_on_lan: false,
            relay_retention_hours: None,
            media_quota_bytes: DEFAULT_BLOCKSTORE_QUOTA_BYTES,
            relay_local_reserve_bytes: 0,
            relay_forward_kib_s: RouterLimits::default().forward_kib_s,
            relay_serve_kib_s: RouterLimits::default().serve_kib_s,
            media_relay_limit: None,
            mobile_media_controls: false,
            sync_interval: DEFAULT_SYNC_INTERVAL,
            bootstrap_relays: Vec::new(),
            reconnect_saved_relays: false,
            automatic_relay_discovery: true,
            publish_public_handles: false,
            allow_pinned_remote_relays: false,
            allow_pinned_relays_in_router_only: false,
        }
    }

    /// Returns the existing public mesh key without creating a profile or an identity.
    /// A profile that has never started may have no key yet.
    ///
    /// # Errors
    /// Returns an error if the identity file is invalid, unsafe or unreadable.
    pub fn existing_hop_public_key(&self) -> Result<Option<[u8; 32]>> {
        let public =
            read_hop_key(&self.data_dir.join(HOP_KEY_FILENAME))?.map(|key| key.public_key());
        let identity = RouterBinding::read(&self.data_dir, false, ROUTER_IDENTITY_FILENAME)
            .map_err(|_| DaemonError::InvalidHopKey)?;
        if identity.expected.is_some() && public != identity.expected {
            return Err(DaemonError::InvalidHopKey);
        }
        Ok(public)
    }

    /// Applies the selected data directory's saved media quota before startup.
    /// Call when no explicit quota flag overrides the saved limit.
    ///
    /// # Errors
    /// Returns a configuration error if a saved limit is invalid or unreadable.
    pub fn load_saved_media_quota(&mut self) -> Result<()> {
        if let Some(mib) = read_saved_media_limit(&self.data_dir)? {
            self.media_quota_bytes = u64::from(mib.get()) * BYTES_PER_MIB;
        }
        Ok(())
    }

    pub(crate) fn load_mobile_media_quota(&mut self) -> Result<()> {
        ensure_mobile_limit_file(&self.data_dir.join(MEDIA_LIMIT_FILENAME))?;
        // The phone can repair a damaged value only after unlocking. Start
        // with the smallest selectable quota and leave the file for review.
        if self.load_saved_media_quota().is_err() {
            self.media_quota_bytes = BYTES_PER_MIB;
        }
        Ok(())
    }

    /// Selects a local vault from the current and legacy application directories.
    ///
    /// An explicit path, profile, or environment setting overrides a remembered
    /// folder. An explicit profile searches only for that name.
    /// When no complete default vault is found, discovery also checks named
    /// profiles in the known roots. Multiple distinct matches require a choice.
    #[must_use]
    pub fn with_discovered_vault(explicit: Option<PathBuf>, profile: Option<&str>) -> Self {
        if let Some(path) = explicit {
            return Self::new(path);
        }
        let path_for_profile = |path: PathBuf| match profile {
            Some(name) => path.join("profiles").join(name),
            None => path,
        };
        if let Some(path) = nonempty_env_path("WBG_DATA_DIR") {
            return Self::new(path_for_profile(path));
        }
        if profile.is_none()
            && let Some(file) = default_vault_selection_file()
        {
            match read_vault_selection(&file) {
                Ok(Some(path)) if VaultDb::inspect_files(&path) == VaultFiles::Found => {
                    let mut config = Self::new(path);
                    config.vault_selection = VaultSelection::Remembered;
                    return config;
                }
                Ok(None) => {}
                Ok(Some(_)) | Err(_) => {
                    let mut config = Self::new(vault_search_roots(false).remove(0));
                    config.vault_selection = VaultSelection::RememberedUnavailable;
                    return config;
                }
            }
        }

        let mut candidates: Vec<_> = vault_search_roots(false)
            .into_iter()
            .map(path_for_profile)
            .collect();

        let selected = match Self::inspect_vault_candidates(candidates.iter().cloned()) {
            default @ (VaultDiscovery::Missing | VaultDiscovery::Invalid(_))
                if profile.is_none() =>
            {
                let named_profiles = named_vault_directories(&candidates);
                match (default, Self::inspect_vault_candidates(named_profiles)) {
                    (
                        invalid @ VaultDiscovery::Invalid(_),
                        VaultDiscovery::Missing | VaultDiscovery::Invalid(_),
                    ) => invalid,
                    (_, named) => named,
                }
            }
            selected => selected,
        };

        let mut config = Self::new(candidates.remove(0));
        match selected {
            VaultDiscovery::Found(path) | VaultDiscovery::Invalid(path) => config.data_dir = path,
            VaultDiscovery::Ambiguous => config.vault_selection = VaultSelection::Ambiguous,
            VaultDiscovery::Missing => {}
        }
        config
    }

    /// Lists vault file status for a local operator without opening a database.
    ///
    /// An explicit path is checked by itself, even when missing. The inventory
    /// otherwise includes populated standard roots, the configured data root
    /// and their named profiles, including legacy folders in the working directory.
    /// It is independent of automatic selection.
    #[must_use]
    pub fn list_local_vaults(
        explicit: Option<PathBuf>,
        profile: Option<&str>,
    ) -> Vec<(PathBuf, VaultStatus)> {
        let check_explicit = explicit.is_some();
        let candidates = if let Some(dir) = explicit {
            vec![dir]
        } else {
            let mut roots = vault_search_roots(true);
            if let Some(configured) = nonempty_env_path("WBG_DATA_DIR") {
                roots.insert(0, configured);
            }
            if let Some(name) = profile {
                roots
                    .into_iter()
                    .map(|dir| dir.join("profiles").join(name))
                    .collect()
            } else {
                let mut profiles: Vec<_> = named_vault_directories(&roots).collect();
                profiles.sort_unstable();
                roots.extend(profiles);
                if let Some(file) = default_vault_selection_file()
                    && let Ok(Some(path)) = read_vault_selection(&file)
                {
                    roots.insert(0, path);
                }
                roots
            }
        };
        let mut seen = HashSet::new();
        candidates
            .into_iter()
            .filter_map(|path| {
                let status = inspect_vault_status(&path);
                if status == VaultStatus::Missing && !check_explicit {
                    return None;
                }
                let path = std::path::absolute(&path).unwrap_or(path);
                let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                seen.insert(canonical).then_some((path, status))
            })
            .collect()
    }

    /// Looks for vault files under an explicitly chosen folder without opening a database.
    ///
    /// Searches the root and four levels of real subfolders, with bounded directory
    /// and entry counts. This is independent of automatic vault selection.
    ///
    /// # Errors
    /// Returns an I/O error if the search root cannot be opened as a directory.
    pub fn scan_local_vaults(root: &Path) -> io::Result<VaultScan> {
        let root = std::path::absolute(root)?;
        let scope = fs::canonicalize(&root)?;
        let mut pending = VecDeque::from([(root, 0)]);
        let mut queued = 1;
        let mut entries_left = VAULT_SCAN_ENTRIES;
        let mut result = VaultScan {
            vaults: Vec::new(),
            complete: true,
        };

        while let Some((dir, depth)) = pending.pop_front() {
            if depth != 0 && !fs::canonicalize(&dir).is_ok_and(|path| path.starts_with(&scope)) {
                result.complete = false;
                continue;
            }
            let children = match fs::read_dir(&dir) {
                Ok(children) => children,
                Err(error) if depth == 0 => return Err(error),
                Err(_) => {
                    result.complete = false;
                    continue;
                }
            };
            let status = inspect_vault_status(&dir);
            if status != VaultStatus::Missing {
                result.vaults.push((dir, status));
            }
            for child in children {
                if entries_left == 0 {
                    result.complete = false;
                    break;
                }
                entries_left -= 1;
                let folder =
                    child.and_then(|entry| Ok(entry.file_type()?.is_dir().then(|| entry.path())));
                match folder {
                    Ok(Some(path)) if depth < VAULT_SCAN_DEPTH && queued < VAULT_SCAN_FOLDERS => {
                        pending.push_back((path, depth + 1));
                        queued += 1;
                    }
                    Ok(None) => {}
                    Ok(Some(_)) | Err(_) => result.complete = false,
                }
            }
        }
        result
            .vaults
            .sort_unstable_by(|left, right| left.0.cmp(&right.0));
        Ok(result)
    }

    fn inspect_vault_candidates(candidates: impl IntoIterator<Item = PathBuf>) -> VaultDiscovery {
        let mut found = None;
        let mut invalid = None;
        for path in candidates {
            match VaultDb::inspect_files(&path) {
                VaultFiles::Found => {
                    let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                    if let Some((_, previous)) = &found {
                        if *previous != canonical {
                            return VaultDiscovery::Ambiguous;
                        }
                    } else {
                        found = Some((path, canonical));
                    }
                }
                VaultFiles::Invalid => {
                    invalid.get_or_insert(path);
                }
                VaultFiles::Missing => {}
            }
        }
        found.map_or_else(
            || invalid.map_or(VaultDiscovery::Missing, VaultDiscovery::Invalid),
            |(path, _)| VaultDiscovery::Found(path),
        )
    }

    /// Returns whether startup needs a different vault selection.
    #[must_use]
    pub const fn requires_explicit_vault(&self) -> bool {
        self.vault_selection_error().is_some()
    }

    /// Returns whether automatic discovery found multiple vaults.
    #[must_use]
    pub const fn has_ambiguous_vaults(&self) -> bool {
        matches!(self.vault_selection, VaultSelection::Ambiguous)
    }

    /// Returns guidance when default startup cannot select a vault.
    #[must_use]
    pub const fn vault_selection_error(&self) -> Option<&'static str> {
        match self.vault_selection {
            VaultSelection::Ambiguous => Some(
                "multiple local vaults found. Run wbg vault list, then use --profile NAME or --data-dir to select one.",
            ),
            VaultSelection::RememberedUnavailable => Some(
                "the remembered vault is unavailable. Run wbg vault remember DIR to update it or wbg vault forget to resume discovery.",
            ),
            VaultSelection::Unpinned | VaultSelection::Existing | VaultSelection::Remembered => {
                None
            }
        }
    }

    // A sign-in hint for private linked clients only. The encrypted profile
    // can still be pending or revoked. Only a successful unlock can tell.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn saved_link_present(&self) -> bool {
        use std::os::unix::fs::MetadataExt;

        let dir = self.data_dir.join("device-link");
        fs::symlink_metadata(&dir).is_ok_and(|meta| {
            meta.is_dir()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o077 == 0
        }) && VaultDb::inspect_files(&dir) == VaultFiles::Found
    }

    /// Checks the selected vault files without opening the database.
    #[must_use]
    pub fn vault_status(&self) -> VaultStatus {
        match self.vault_selection {
            VaultSelection::Ambiguous => VaultStatus::SelectionRequired,
            VaultSelection::RememberedUnavailable => VaultStatus::RememberedUnavailable,
            VaultSelection::Existing => match inspect_vault_status(&self.data_dir) {
                VaultStatus::Missing => VaultStatus::Invalid,
                status => status,
            },
            VaultSelection::Remembered => match inspect_vault_status(&self.data_dir) {
                VaultStatus::Found => VaultStatus::Found,
                _ => VaultStatus::RememberedUnavailable,
            },
            VaultSelection::Unpinned => inspect_vault_status(&self.data_dir),
        }
    }

    /// Use a chosen existing vault without changing the configured runtime options.
    ///
    /// # Errors
    /// Returns an error if the selected vault files are missing or incomplete.
    pub fn select_existing_vault(&mut self, path: PathBuf) -> Result<()> {
        if VaultDb::inspect_files(&path) != VaultFiles::Found {
            return Err(DaemonError::InvalidVault);
        }
        self.data_dir = path;
        self.vault_selection = VaultSelection::Existing;
        Ok(())
    }

    /// Creates a configuration with the current (empty) default relay list.
    #[must_use]
    pub fn with_public_relays(data_dir: impl Into<PathBuf>) -> Self {
        let mut cfg = Self::new(data_dir);
        cfg.bootstrap_relays = DEFAULT_PUBLIC_RELAYS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        cfg
    }

    /// Returns whether non-loopback overlay transport is enabled by either the
    /// disposable-test `experimental-remote` feature or explicit pinned-remote opt-in.
    #[must_use]
    pub(crate) fn allows_remote_overlay(&self) -> bool {
        cfg!(feature = "experimental-remote") || self.allow_pinned_remote_relays
    }

    /// Returns whether `spec` is permitted under this daemon's transport policy.
    ///
    /// - Private routers require pinned private IPv4 endpoints even in experimental builds.
    ///   The directory worker separately verifies membership before admission.
    /// - Default builds permit only numeric IPv4 loopback (`127.0.0.1:<port>`).
    /// - `allow_pinned_remote_relays` permits loopback and explicitly `#KEY`-pinned
    ///   non-loopback endpoints (rejecting bare/TOFU remote endpoints).
    /// - `experimental-remote` permits arbitrary remote endpoints for disposable tests.
    #[must_use]
    pub(crate) fn peer_spec_allowed(&self, spec: &str) -> bool {
        if self.private_router_directory {
            return self.allow_pinned_remote_relays
                && matches!(parse_peer_spec(spec), Ok((addr, Some(_)))
                    if addr.parse().is_ok_and(is_private_router_endpoint));
        }
        if cfg!(feature = "experimental-remote") || is_loopback_peer_spec(spec) {
            return true;
        }
        self.allow_pinned_remote_relays && is_pinned_remote_peer_spec(spec)
    }

    /// Both the listening and any advertised address must remain private.
    #[must_use]
    pub fn mailbox_background_eligible(&self) -> bool {
        let private = |addr: SocketAddr| wbg_overlay::node::mailbox_check_ip(addr.ip());
        self.managed_router
            && self.relay_enabled
            && private(self.listen_addr)
            && self.relay_advertise_addr.is_none_or(private)
    }

    /// Effective background access for this running router.
    #[must_use]
    pub fn mailbox_background_mode(&self) -> RouterMailboxMode {
        if self.allow_mailbox_copies {
            RouterMailboxMode::Copies
        } else if self.allow_mailbox_checks {
            RouterMailboxMode::Checks
        } else {
            RouterMailboxMode::Off
        }
    }

    /// Validates the IPC bind and the default build's loopback-only overlay.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::NonLoopbackIpcBind`] if `ipc_addr` is not `127.0.0.1:<port>`,
    /// or [`DaemonError::RemoteTransportDisabled`] for an advertised endpoint
    /// or non-loopback overlay unless `allow_pinned_remote_relays` (with `#KEY`-pinned
    /// remote bootstrap relays) or `experimental-remote` is enabled.
    pub fn validate(&self) -> Result<()> {
        if self.mobile_media_controls && self.relay_enabled {
            return Err(DaemonError::InvalidInput(
                "a mobile client cannot host a router".into(),
            ));
        }
        if self.relay_enabled {
            validate_router_rates(self.relay_forward_kib_s, self.relay_serve_kib_s)?;
        }
        if self.managed_router && (!self.relay_enabled || !self.allow_pinned_remote_relays) {
            return Err(DaemonError::InvalidInput(
                "managed routers require explicitly enabled pinned relay mode".into(),
            ));
        }
        if self.mailbox_background_mode() != RouterMailboxMode::Off
            && !self.mailbox_background_eligible()
        {
            return Err(DaemonError::InvalidInput(
                "mailbox checks require a managed router with private or loopback endpoints".into(),
            ));
        }
        if self.private_router_directory {
            if !self.managed_router
                || !self.data_dir.is_absolute()
                || self.automatic_relay_discovery
                || self.reconnect_saved_relays
                || self.advertise_on_lan
                || self.publish_public_handles
                || !self.bootstrap_relays.is_empty()
            {
                return Err(DaemonError::InvalidInput(
                    "a private directory requires an isolated managed router without other discovery or bootstrap sources".into(),
                ));
            }
            // The in-process directory fixture binds an ephemeral loopback listener.
            let test_listener = cfg!(test) && is_numeric_ipv4_loopback(self.listen_addr);
            if !(test_listener || is_private_router_endpoint(self.listen_addr))
                || self
                    .relay_advertise_addr
                    .is_some_and(|addr| !is_private_router_endpoint(addr))
            {
                return Err(DaemonError::InvalidInput(
                    "private directory routers require private IPv4 endpoints with nonzero ports"
                        .into(),
                ));
            }
        }
        if self
            .media_relay_limit
            .is_some_and(|limit| limit > MAX_MEDIA_RELAY_LIMIT)
        {
            return Err(DaemonError::InvalidInput(
                "media relay limit must be between 0 and 32".into(),
            ));
        }
        if self.relay_retention_hours.is_some() && !self.relay_enabled {
            return Err(DaemonError::InvalidInput(
                "relay retention requires relay mode".into(),
            ));
        }
        if self.relay_local_reserve_bytes > 0 && !self.relay_enabled {
            return Err(DaemonError::InvalidInput(
                "reserving local space on a relay requires relay mode".into(),
            ));
        }
        if self.relay_local_reserve_bytes > self.media_quota_bytes {
            return Err(DaemonError::InvalidInput(
                "the relay local reserve exceeds the media quota".into(),
            ));
        }
        if self
            .relay_advertise_addr
            .is_some_and(|addr| !self.relay_enabled || !is_relay_advertise_addr(addr))
        {
            return Err(DaemonError::InvalidInput(
                "relay advertisement requires relay mode and a numeric unicast endpoint".into(),
            ));
        }
        validate_loopback_ipc_addr(self.ipc_addr)?;
        if self.overlay_interface.is_some()
            && !cfg!(all(target_os = "linux", feature = "experimental-remote"))
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        if !cfg!(feature = "experimental-remote") {
            if !self.allow_pinned_remote_relays
                && (self.relay_advertise_addr.is_some()
                    || !is_numeric_ipv4_loopback(self.listen_addr))
            {
                return Err(DaemonError::RemoteTransportDisabled);
            }
            if self
                .bootstrap_relays
                .iter()
                .any(|peer| !self.peer_spec_allowed(peer))
            {
                return Err(DaemonError::RemoteTransportDisabled);
            }
        }
        Ok(())
    }
}

/// Normalizes a named local profile for use beneath the application data root.
///
/// # Errors
///
/// Returns an error for names outside the supported ASCII character set or length.
pub fn parse_vault_profile(value: &str) -> std::result::Result<String, &'static str> {
    let name = value.trim();
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(
            "invalid --profile name. Use 1 to 64 ASCII letters, digits, hyphens or underscores",
        );
    }
    Ok(name.to_ascii_lowercase())
}

/// Converts a positive whole number of MiB into a ciphertext byte limit.
///
/// # Errors
/// Returns an error for invalid, zero, or out-of-range input.
pub fn parse_media_quota_mib(value: &str) -> std::result::Result<u64, &'static str> {
    let mib = value
        .parse::<NonZeroU32>()
        .map_err(|_| "--media-quota-mib requires a positive whole number of MiB")?;
    Ok(u64::from(mib.get()) * BYTES_PER_MIB)
}

/// Parses the maximum number of relays to contact for a new attachment.
///
/// # Errors
/// Returns an error unless the number is between 0 and 32 inclusive.
pub fn parse_media_relay_limit(value: &str) -> std::result::Result<u8, &'static str> {
    value
        .parse::<u8>()
        .ok()
        .filter(|limit| *limit <= MAX_MEDIA_RELAY_LIMIT)
        .ok_or("--media-relay-limit requires a whole number between 0 and 32")
}

/// Reads the host operator's saved media limit in MiB, if present.
///
/// # Errors
/// Returns a configuration error for an invalid or unreadable setting.
pub fn read_saved_media_limit(data_dir: &Path) -> Result<Option<NonZeroU32>> {
    read_media_setting(data_dir, MEDIA_LIMIT_FILENAME, INVALID_MEDIA_LIMIT)?
        .map(|value| {
            value
                .trim()
                .parse()
                .map_err(|_| DaemonError::InvalidInput(INVALID_MEDIA_LIMIT.into()))
        })
        .transpose()
}

/// Reads the selected vault's saved relay attempt limit for new attachments.
///
/// # Errors
/// Returns a configuration error for an invalid or unreadable setting.
pub fn read_saved_media_relay_limit(data_dir: &Path) -> Result<Option<u8>> {
    read_media_setting(
        data_dir,
        MEDIA_RELAY_LIMIT_FILENAME,
        INVALID_MEDIA_RELAY_LIMIT,
    )?
    .map(|value| {
        parse_media_relay_limit(value.trim())
            .map_err(|_| DaemonError::InvalidInput(INVALID_MEDIA_RELAY_LIMIT.into()))
    })
    .transpose()
}

fn read_media_setting(data_dir: &Path, filename: &str, invalid: &str) -> Result<Option<String>> {
    let path = data_dir.join(filename);
    let invalid = || DaemonError::InvalidInput(invalid.into());
    let file = match open_local_setting_for_read(&path, MAX_MEDIA_LIMIT_FILE_BYTES) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(invalid()),
    };
    let mut text = String::new();
    file.take(MAX_MEDIA_LIMIT_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| invalid())?;
    if text.len() as u64 > MAX_MEDIA_LIMIT_FILE_BYTES {
        return Err(invalid());
    }
    Ok(Some(text))
}

/// Saves a media limit for the next startup or clears it to use the default.
///
/// # Errors
/// Returns an error if the directory is uninitialized or the setting cannot be written.
pub fn write_saved_media_limit(data_dir: &Path, quota_mib: Option<NonZeroU32>) -> Result<()> {
    write_media_setting(
        data_dir,
        MEDIA_LIMIT_FILENAME,
        quota_mib.map(|mib| mib.to_string()),
        "start Wobbegong with this data directory once before changing its saved media limit",
    )
}

/// Saves a relay attempt limit for the next startup or clears it to try all relays.
///
/// # Errors
/// Returns an error for a limit above 32, an uninitialized directory, or a write failure.
pub fn write_saved_media_relay_limit(data_dir: &Path, limit: Option<u8>) -> Result<()> {
    if limit.is_some_and(|count| count > MAX_MEDIA_RELAY_LIMIT) {
        return Err(DaemonError::InvalidInput(INVALID_MEDIA_RELAY_LIMIT.into()));
    }
    write_media_setting(
        data_dir,
        MEDIA_RELAY_LIMIT_FILENAME,
        limit.map(|count| count.to_string()),
        "start Wobbegong with this data directory once before changing its saved attachment relay limit",
    )
}

// An oversized or malformed value is recoverable, but never adopt a link
// or a setting that someone else can change. This check reads no contents.
fn ensure_mobile_limit_file(path: &Path) -> Result<()> {
    match open_local_setting_for_read(path, u64::MAX) {
        Ok(_file) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if _file.metadata()?.nlink() != 1 {
                    return Err(io::Error::from(io::ErrorKind::InvalidData).into());
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn stage_mobile_quota(
    data_dir: &Path,
    mib: NonZeroU32,
) -> Result<impl FnOnce() -> io::Result<()> + use<>> {
    let path = data_dir.join(MEDIA_LIMIT_FILENAME);
    ensure_mobile_limit_file(&path)?;
    let staged = stage_private_local_file(&path, format!("{mib}\n").as_bytes())?;
    Ok(move || {
        staged
            .persist(&path)
            .map(|_| ())
            .map_err(|error| error.error)
    })
}

pub(crate) fn save_mobile_relay_limit(data_dir: &Path, limit: u8) -> Result<()> {
    ensure_mobile_limit_file(&data_dir.join(MEDIA_RELAY_LIMIT_FILENAME))?;
    write_saved_media_relay_limit(data_dir, Some(limit))
}

fn write_media_setting(
    data_dir: &Path,
    filename: &str,
    value: Option<String>,
    uninitialized: &str,
) -> Result<()> {
    if !fs::symlink_metadata(data_dir.join(DAEMON_LOCK_FILENAME))
        .is_ok_and(|metadata| metadata.is_file())
    {
        return Err(DaemonError::InvalidInput(uninitialized.into()));
    }
    let path = data_dir.join(filename);
    if let Some(value) = value {
        write_atomic_0600(&path, format!("{value}\n").as_bytes())?;
    } else if let Err(err) = fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        return Err(err.into());
    }
    Ok(())
}

fn nonempty_env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
}

fn is_numeric_ipv4_loopback(addr: SocketAddr) -> bool {
    matches!(addr, SocketAddr::V4(v4) if *v4.ip() == Ipv4Addr::LOCALHOST)
}

fn is_private_router_endpoint(addr: SocketAddr) -> bool {
    is_relay_advertise_addr(addr)
        && matches!(addr, SocketAddr::V4(v4)
            if v4.ip().is_private() || cfg!(test) && v4.ip().is_loopback())
}

pub(crate) fn is_loopback_peer_spec(spec: &str) -> bool {
    let Ok((dial_addr, _)) = normalize_relay_endpoint(spec) else {
        return false;
    };
    dial_addr
        .split('#')
        .next()
        .and_then(|addr| addr.parse::<SocketAddr>().ok())
        .is_some_and(is_numeric_ipv4_loopback)
}

pub(crate) fn is_pinned_remote_peer_spec(spec: &str) -> bool {
    let Ok((dial_addr, _)) = normalize_relay_endpoint(spec) else {
        return false;
    };
    let Ok((addr, Some(_hop_pk))) = parse_peer_spec(&dial_addr) else {
        return false;
    };
    match addr.parse::<SocketAddr>() {
        Ok(sock) => is_relay_advertise_addr(sock),
        Err(_) => true,
    }
}

impl fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("data_dir", &"[REDACTED]")
            .field("relay_enabled", &self.relay_enabled)
            .field("sync_interval", &self.sync_interval)
            .finish_non_exhaustive()
    }
}

/// Validates that `addr` is strictly numeric IPv4 `127.0.0.1` (`Ipv4Addr::LOCALHOST`).
///
/// Rejects `0.0.0.0`, LAN addresses, `127.0.0.2`, and IPv6 addresses.
///
/// # Errors
///
/// Returns [`DaemonError::NonLoopbackIpcBind`] if `addr` is not `127.0.0.1`.
pub const fn validate_loopback_ipc_addr(addr: SocketAddr) -> Result<()> {
    match addr {
        SocketAddr::V4(v4) => {
            let octets = v4.ip().octets();
            if octets[0] == 127 && octets[1] == 0 && octets[2] == 0 && octets[3] == 1 {
                Ok(())
            } else {
                Err(DaemonError::NonLoopbackIpcBind)
            }
        }
        SocketAddr::V6(_) => Err(DaemonError::NonLoopbackIpcBind),
    }
}

/// Parses an `--ipc-addr` CLI string, strictly requiring the literal `"127.0.0.1:<port>"` prefix
/// without DNS resolution.
///
/// # Errors
///
/// Returns [`DaemonError::NonLoopbackIpcBind`] if the host is not `"127.0.0.1"`, or
/// [`DaemonError::InvalidInput`] if `<port>` is malformed.
pub fn parse_strict_loopback_ipc_addr(raw: &str) -> Result<SocketAddr> {
    let trimmed = raw.trim();
    let Some(port_str) = trimmed.strip_prefix("127.0.0.1:") else {
        return Err(DaemonError::NonLoopbackIpcBind);
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| DaemonError::InvalidInput("invalid IPC port number".to_string()))?;
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    validate_loopback_ipc_addr(addr)?;
    Ok(addr)
}

/// On-disk JSON shape of `<data-dir>/daemon-ipc.json`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DaemonIpcFile {
    /// Base URL (`"http://127.0.0.1:<ipc_port>"`) without trailing slash.
    #[zeroize(skip)]
    pub api_url: String,
    /// 64-character lowercase hexadecimal capability token (256 bits).
    pub capability: String,
}

impl fmt::Debug for DaemonIpcFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonIpcFile")
            .field("api_url", &self.api_url)
            .field("capability", &"[REDACTED]")
            .finish()
    }
}

/// Runtime IPC connection info held by [`crate::DaemonHandle`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DaemonIpcInfo {
    /// Bound `127.0.0.1:<port>` socket address.
    #[zeroize(skip)]
    ipc_addr: SocketAddr,
    /// Base URL (`"http://127.0.0.1:<port>"`).
    #[zeroize(skip)]
    api_url: String,
    /// 64-character lowercase hex capability token.
    capability_hex: String,
}

impl DaemonIpcInfo {
    /// Generates a fresh 256-bit OS-CSPRNG capability bound to `ipc_addr`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::NonLoopbackIpcBind`] if `ipc_addr` is not `127.0.0.1`, or
    /// [`DaemonError::Io`] if OS CSPRNG fails.
    pub fn generate(ipc_addr: SocketAddr) -> Result<Self> {
        validate_loopback_ipc_addr(ipc_addr)?;
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw).map_err(|_| DaemonError::Io)?;
        let capability_hex = hex::encode(raw);
        raw.zeroize();
        Ok(Self {
            ipc_addr,
            api_url: format!("http://{ipc_addr}"),
            capability_hex,
        })
    }

    /// Bound `127.0.0.1:<port>` IPC socket address.
    #[must_use]
    pub const fn ipc_addr(&self) -> SocketAddr {
        self.ipc_addr
    }

    /// Base loopback HTTP URL (`"http://127.0.0.1:<port>"`).
    #[must_use]
    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    /// Borrows the 64-character hexadecimal capability token.
    #[must_use]
    pub fn capability(&self) -> &str {
        &self.capability_hex
    }

    /// Verifies a candidate `X-Wbg-Capability` header value in constant time (`subtle::ConstantTimeEq`).
    #[must_use]
    pub fn verify_capability(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim().as_bytes();
        if trimmed.len() != 64 {
            return false;
        }
        let mut folded = [0u8; 64];
        let mut all_hex = 1u8;
        for (idx, &b) in trimmed.iter().enumerate() {
            let lower = b.to_ascii_lowercase();
            let is_digit = u8::from(b.is_ascii_digit());
            let is_af = u8::from((b'a'..=b'f').contains(&lower));
            all_hex &= is_digit | is_af;
            folded[idx] = lower;
        }
        let expected = self.capability_hex.as_bytes();
        let matched = bool::from(folded.as_slice().ct_eq(expected));
        folded.zeroize();
        matched && (all_hex == 1)
    }
}

impl fmt::Debug for DaemonIpcInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonIpcInfo")
            .field("ipc_addr", &self.ipc_addr)
            .field("api_url", &self.api_url)
            .field("capability", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Atomically writes `<data-dir>/daemon-ipc.json` with `0600` permissions on Unix.
///
/// # Errors
///
/// Returns [`DaemonError::Io`] or [`DaemonError::Json`] if writing or renaming fails.
pub fn write_daemon_ipc_file(data_dir: &Path, info: &DaemonIpcInfo) -> Result<PathBuf> {
    ensure_private_dir(data_dir)?;
    let payload = DaemonIpcFile {
        api_url: info.api_url.clone(),
        capability: info.capability_hex.clone(),
    };
    let mut json_bytes = Zeroizing::new(serde_json::to_vec_pretty(&payload)?);
    json_bytes.push(b'\n');
    let final_path = data_dir.join(DAEMON_IPC_FILENAME);
    write_atomic_0600(&final_path, &json_bytes)?;
    Ok(final_path)
}

/// Reads a bounded, regular local control file without following its final link.
///
/// # Errors
///
/// Returns [`DaemonError`] if the file is unreadable, untrusted, or has an
/// invalid descriptor. Unix also requires private permissions and one link.
pub fn read_daemon_ipc_file(data_dir: &Path) -> Result<DaemonIpcFile> {
    let file = open_local_file_for_read(&data_dir.join(DAEMON_IPC_FILENAME))?;
    let metadata = file.metadata()?;
    let invalid = || DaemonError::InvalidInput("invalid local daemon control file".into());
    if !is_regular_local_file(&metadata) || metadata.len() > MAX_DAEMON_IPC_BYTES as u64 {
        return Err(invalid());
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take((MAX_DAEMON_IPC_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_DAEMON_IPC_BYTES {
        return Err(invalid());
    }
    let parsed: DaemonIpcFile = serde_json::from_slice(&raw).map_err(|_| invalid())?;
    let Some(host_port) = parsed.api_url.strip_prefix("http://") else {
        return Err(DaemonError::NonLoopbackIpcBind);
    };
    let addr = parse_strict_loopback_ipc_addr(host_port)?;
    validate_loopback_ipc_addr(addr)?;
    if parsed.capability.trim().len() != 64
        || !parsed
            .capability
            .trim()
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(DaemonError::InvalidInput(
            "invalid capability hex in daemon-ipc.json".to_string(),
        ));
    }
    Ok(parsed)
}

fn open_local_file_for_read(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        open_unix_local_file(path, OFlags::RDONLY)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        if !fs::symlink_metadata(path)?.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        File::open(path)
    }
}

pub(crate) fn open_local_setting_for_read(path: &Path, max_bytes: u64) -> io::Result<File> {
    let file = open_local_file_for_read(path)?;
    let metadata = file.metadata()?;
    if !is_plain_local_file(&metadata) || metadata.len() > max_bytes {
        return Err(io::ErrorKind::InvalidData.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(file)
}

pub(crate) fn open_private_local_file(path: &Path) -> io::Result<File> {
    let file = open_local_file_for_read(path)?;
    if !is_regular_local_file(&file.metadata()?) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

#[cfg(unix)]
fn open_unix_local_file(path: &Path, access: OFlags) -> io::Result<File> {
    use rustix::fs::{Mode, open};
    open(
        path,
        access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map(File::from)
    .map_err(io::Error::from)
}

fn is_plain_local_file(metadata: &fs::Metadata) -> bool {
    if !metadata.is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    true
}

fn is_regular_local_file(metadata: &fs::Metadata) -> bool {
    if !is_plain_local_file(metadata) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.nlink() != 1
        {
            return false;
        }
    }
    true
}

/// Ensures `dir` exists with `0700` permissions on Unix.
///
/// # Errors
///
/// Returns [`DaemonError::Io`] on directory creation or permission failure.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(crate) fn acquire_data_dir_lock(dir: &Path) -> Result<File> {
    ensure_private_dir(dir)?;
    lock_data_dir(dir, true)
}

/// Router state is independent of the last chat vault, even before signup.
/// Keep this path in sync with the packaged router's systemd StateDirectory.
#[must_use]
pub fn default_router_directory() -> Option<PathBuf> {
    env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .filter(|p| p.is_absolute())
        .map(|state| state.join("wobbegong-router"))
}

/// Called with the directory lease held, before opening a listener,
/// block store or network settings. Preserve older mixed profiles as clients
/// so their chat history remains accessible. Never serve their router stores.
pub(crate) fn bind_profile_identity(
    config: &DaemonConfig,
    vault: VaultStatus,
) -> Result<HopKeyPair> {
    let dir = &config.data_dir;
    let marker = dir.join(PROFILE_ROLE_FILENAME);
    let role = if config.relay_enabled {
        "router\n"
    } else {
        "client\n"
    };
    if config.relay_enabled && vault != VaultStatus::Missing {
        return Err(DaemonError::ProfileRoleConflict);
    }
    let established = match open_local_setting_for_read(&marker, 16) {
        Ok(file) => {
            let mut stored = String::new();
            file.take(17).read_to_string(&mut stored)?;
            if stored != role {
                return Err(DaemonError::ProfileRoleConflict);
            }
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    if !config.relay_enabled {
        if !established {
            if vault != VaultStatus::Found
                && has_profile_files(
                    dir,
                    &[
                        "relay-dht",
                        "mailboxes",
                        ROUTER_IDENTITY_FILENAME,
                        ROUTER_STORE_FILENAME,
                        ROUTER_MAILBOX_FILENAME,
                    ],
                )?
            {
                return Err(DaemonError::ProfileRoleConflict);
            }
            write_atomic_0600(&marker, role.as_bytes())?;
        }
        return load_or_create_hop_key(dir);
    }
    let key = load_router_identity(dir, established, config.managed_router)?;
    if !established {
        write_atomic_0600(&marker, role.as_bytes())?;
    }
    Ok(key)
}

fn has_profile_files(dir: &Path, names: &[&str]) -> Result<bool> {
    for name in names {
        match fs::symlink_metadata(dir.join(name)) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

// An operator can provision an empty mailbox mount before first startup.
// Any existing contents, even an unreadable queue, rule out a fresh store.
fn has_router_queues_or_directory(dir: &Path) -> Result<bool> {
    if has_profile_files(dir, &["relay-dht"])? {
        return Ok(true);
    }
    let mailbox = dir.join("mailboxes");
    match fs::symlink_metadata(&mailbox) {
        Ok(meta) if meta.is_dir() => Ok(fs::read_dir(mailbox)?.next().transpose()?.is_some()),
        Ok(_) => Err(DaemonError::InvalidRouterMailbox),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(DaemonError::InvalidRouterMailbox),
    }
}

// Only the installed router uses the user's shared configuration folder.
// Keep an independent copy there so an empty state mount cannot impersonate
// a first launch. Explicit custom profiles never share this binding.
fn router_identity_dirs(dir: &Path) -> impl Iterator<Item = PathBuf> {
    let config = xdg_config_root()
        .filter(|root| root.is_absolute() && default_router_directory().as_deref() == Some(dir))
        .map(|root| root.join("wobbegong"));
    std::iter::once(dir.to_owned()).chain(config)
}

// Managed routers keep independent copies of each 32-byte record in
// configuration and state. Validate every available copy before filling
// in missing records, including when upgrading an older profile.
struct RouterBinding {
    expected: Option<[u8; 32]>,
    missing: Vec<PathBuf>,
}

impl RouterBinding {
    fn read_id(path: &Path) -> io::Result<Option<[u8; 32]>> {
        let mut file = match open_private_local_file(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = [0; 32];
        file.read_exact(&mut bytes)?;
        if file.read(&mut [0])? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(bytes))
    }

    fn read(dir: &Path, managed: bool, filename: &str) -> io::Result<Self> {
        let mut expected = None;
        let mut missing = Vec::new();
        for folder in router_identity_dirs(dir) {
            let path = folder.join(filename);
            if let Some(bytes) = Self::read_id(&path)? {
                if expected.replace(bytes).is_some_and(|other| other != bytes) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            } else if folder == dir || managed {
                missing.push(path);
            }
        }
        Ok(Self { expected, missing })
    }

    fn save_missing(self, bytes: &[u8; 32]) -> Result<()> {
        for path in self.missing {
            let folder = path.parent().ok_or(DaemonError::Io)?;
            // Preserve existing directory permissions and never overwrite a
            // marker that appeared while the profile was being initialized.
            let mut dirs = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                dirs.mode(0o700);
            }
            dirs.recursive(true).create(folder)?;
            stage_in_existing_dir(folder, bytes)?
                .persist_noclobber(&path)
                .map_err(|error| error.error)?;
            #[cfg(target_os = "linux")]
            File::open(folder)?.sync_all()?;
        }
        Ok(())
    }

    // Write the volume marker before its external witnesses. A retry can
    // finish a partial enrollment only against the same database. Once a
    // witness exists, a missing volume marker is never repaired implicitly.
    fn mailbox(dir: &Path, managed: bool, store: Option<[u8; 32]>) -> io::Result<Self> {
        let mut binding = Self::read(dir, managed, ROUTER_MAILBOX_FILENAME)?;
        let mailbox = dir.join("mailboxes");
        match fs::symlink_metadata(&mailbox) {
            Ok(meta) if !meta.is_dir() => return Err(io::ErrorKind::InvalidData.into()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // A working legacy relay already has a mailbox directory,
                // even with no queued messages. Never recreate a lost one.
                if binding.expected.is_some() || dir.join("relay-dht").try_exists()? {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
        let marker = mailbox.join(ROUTER_MAILBOX_FILENAME);
        let mounted = Self::read_id(&marker)?;
        if binding.expected.is_some_and(|id| Some(id) != mounted)
            || mounted.is_some_and(|id| store.is_some_and(|saved| id != saved))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if mounted.is_none() {
            binding.missing.insert(0, marker);
        }
        binding.expected = mounted;
        Ok(binding)
    }
}

fn load_router_identity(dir: &Path, established: bool, managed: bool) -> Result<HopKeyPair> {
    let identity = RouterBinding::read(dir, managed, ROUTER_IDENTITY_FILENAME)
        .map_err(|_| DaemonError::InvalidHopKey)?;
    let key = match read_hop_key(&dir.join(HOP_KEY_FILENAME))? {
        Some(key) => key,
        None => {
            if established
                || identity.expected.is_some()
                || router_store_binding(dir, managed)?.expected.is_some()
                || RouterBinding::read(dir, managed, ROUTER_MAILBOX_FILENAME)
                    .map_err(|_| DaemonError::InvalidRouterMailbox)?
                    .expected
                    .is_some()
                || has_profile_files(dir, &["blocks"])?
                || has_router_queues_or_directory(dir)?
            {
                return Err(DaemonError::InvalidHopKey);
            }
            create_hop_key(&dir.join(HOP_KEY_FILENAME))?
        }
    };
    if identity
        .expected
        .is_some_and(|public| public != key.public_key())
    {
        return Err(DaemonError::InvalidHopKey);
    }
    identity.save_missing(&key.public_key())?;
    Ok(key)
}

fn router_store_binding(dir: &Path, managed: bool) -> Result<RouterBinding> {
    RouterBinding::read(dir, managed, ROUTER_STORE_FILENAME)
        .map_err(|_| DaemonError::InvalidRouterStore)
}

#[cfg(target_os = "linux")]
pub use stopped_mailbox::{RouterMailboxReport, verify_router_mailbox};

#[cfg(target_os = "linux")]
mod stopped_mailbox {
    use super::*;
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    use wbg_overlay::{
        MAX_TUNNEL_MAILBOXES, inspect_mailbox_queue, node::MAX_TUNNEL_MAILBOX_DISK_BYTES,
    };

    /// Read-only queue inventory before startup expiry, eviction or compaction.
    #[derive(Default)]
    pub struct RouterMailboxReport {
        /// Public hop key of the stopped router.
        pub key: [u8; 32],
        /// Number of queue files, including expired and incomplete queues.
        pub queues: usize,
        /// All complete frames parsed, including those subject to eviction.
        pub frames: usize,
        /// Sum of the validated prefixes, excluding any unreadable tails.
        pub valid_bytes: u64,
        /// Queue files past the idle deadline at the time of inspection.
        pub expired_queues: usize,
        /// Queue files with an unparseable suffix.
        pub incomplete_queues: usize,
        /// A queue or the aggregate inventory exceeds the normal retention limits.
        pub over_capacity: bool,
        /// Equality of identity, volume, queue names, write times and contents
        /// when the caller also selected a separate stopped original.
        pub matches_original: Option<bool>,
    }

    struct QueueSet {
        _lease: File,
        key: [u8; 32],
        volume: [u8; 32],
        queues: std::ops::Range<usize>,
    }

    #[derive(Default)]
    struct Inputs {
        directories: Vec<File>,
        seen: HashSet<(u64, u64)>,
        entries: Vec<(PathBuf, fs::Metadata)>,
    }

    fn unchanged(before: &fs::Metadata, after: &fs::Metadata) -> Result<()> {
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.len() != after.len()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || before.modified()? != after.modified()?
        {
            return Err(DaemonError::InvalidRouterMailbox);
        }
        Ok(())
    }

    impl Inputs {
        fn track(&mut self, path: &Path, directory: bool) -> Result<fs::Metadata> {
            let meta = fs::symlink_metadata(path)?;
            let private = if directory {
                meta.is_dir()
                    && meta.uid() == rustix::process::geteuid().as_raw()
                    && meta.mode() & 0o077 == 0
            } else {
                is_regular_local_file(&meta)
            };
            if !private || !self.seen.insert((meta.dev(), meta.ino())) {
                return Err(DaemonError::InvalidRouterMailbox);
            }
            self.entries.push((path.to_owned(), meta.clone()));
            Ok(meta)
        }

        // Resolve children through the held directory, never a replacement mount.
        fn pin(&mut self, path: &Path) -> Result<PathBuf> {
            let before = self.track(path, true)?;
            let handle = open_unix_local_file(path, OFlags::RDONLY | OFlags::DIRECTORY)?;
            let pinned = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
            unchanged(&before, &handle.metadata()?)?;
            unchanged(&before, &fs::metadata(&pinned)?)?;
            self.directories.push(handle);
            Ok(pinned)
        }

        fn marker(&mut self, dir: &Path, name: &str) -> Result<[u8; 32]> {
            let path = dir.join(name);
            self.track(&path, false)?;
            RouterBinding::read_id(&path)?.ok_or(DaemonError::InvalidRouterMailbox)
        }

        fn profile(
            &mut self,
            selected: &Path,
            root: &Path,
            queues: &Path,
        ) -> Result<([u8; 32], [u8; 32])> {
            let role = root.join(PROFILE_ROLE_FILENAME);
            self.track(&role, false)?;
            let mut stored = Vec::new();
            open_private_local_file(&role)?
                .take(8)
                .read_to_end(&mut stored)?;
            if stored.as_slice() != b"router\n"
                || has_profile_files(
                    root,
                    &[
                        wbg_vault::VAULT_DB_FILENAME,
                        wbg_vault::VAULT_SALT_FILENAME,
                        wbg_vault::vault::SNAPSHOT_SALT_FILENAME,
                        ".vault-setup-salt",
                    ],
                )?
            {
                return Err(DaemonError::ProfileRoleConflict);
            }
            wbg_vault::vault::require_no_sidecars(root)?;
            let hop = root.join(HOP_KEY_FILENAME);
            self.track(&hop, false)?;
            let key = read_hop_key(&hop)?
                .ok_or(DaemonError::InvalidHopKey)?
                .public_key();
            let id = self.marker(queues, ROUTER_MAILBOX_FILENAME)?;
            for folder in router_identity_dirs(selected) {
                let source = if folder == selected {
                    root.to_owned()
                } else {
                    self.pin(&folder)?
                };
                if self.marker(&source, ROUTER_IDENTITY_FILENAME)? != key
                    || self.marker(&source, ROUTER_STORE_FILENAME)? != id
                    || self.marker(&source, ROUTER_MAILBOX_FILENAME)? != id
                {
                    return Err(DaemonError::InvalidRouterMailbox);
                }
            }
            Ok((key, id))
        }

        fn open(&mut self, dir: &Path) -> Result<QueueSet> {
            // Strip trailing separators so a final symlink cannot be followed
            // as an intermediate directory. A symlinked home is still usable.
            let selected: PathBuf = std::path::absolute(dir)?.components().collect();
            let root = self.pin(&selected)?;
            let lock = self.track(&root.join(DAEMON_LOCK_FILENAME), false)?;
            let lease = lock_vault_copy(&root)?;
            unchanged(&lock, &lease.metadata()?)?;
            let queues = self.pin(&root.join("mailboxes"))?;
            let (key, volume) = self.profile(&selected, &root, &queues)?;
            let first = self.entries.len();
            let mut bytes = 0_u64;
            for entry in fs::read_dir(&queues)? {
                let entry = entry?;
                let name = entry.file_name();
                if name == ROUTER_MAILBOX_FILENAME {
                    continue;
                }
                let raw = name.as_encoded_bytes();
                if self.entries.len() - first >= 2 * MAX_TUNNEL_MAILBOXES
                    || raw.len() != 64
                    || !raw
                        .iter()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                {
                    return Err(DaemonError::InvalidRouterMailbox);
                }
                bytes = bytes.saturating_add(self.track(&entry.path(), false)?.len());
                if bytes > 2 * MAX_TUNNEL_MAILBOX_DISK_BYTES as u64 {
                    return Err(DaemonError::InvalidRouterMailbox);
                }
            }
            self.entries[first..].sort_unstable_by(|a, b| a.0.file_name().cmp(&b.0.file_name()));
            Ok(QueueSet {
                _lease: lease,
                key,
                volume,
                queues: first..self.entries.len(),
            })
        }

        fn same_queues(&self, copy: &QueueSet, original: &QueueSet) -> Result<bool> {
            if copy.key != original.key
                || copy.volume != original.volume
                || copy.queues.len() != original.queues.len()
            {
                return Ok(false);
            }
            let mut left = vec![0; 64 * 1024];
            let mut right = vec![0; left.len()];
            for ((a, ma), (b, mb)) in self.entries[copy.queues.clone()]
                .iter()
                .zip(&self.entries[original.queues.clone()])
            {
                // Startup uses the last modification time to expire idle mail.
                if a.file_name() != b.file_name()
                    || ma.len() != mb.len()
                    || ma.modified()? != mb.modified()?
                {
                    return Ok(false);
                }
                let mut first = open_private_local_file(a)?;
                let mut second = open_private_local_file(b)?;
                unchanged(ma, &first.metadata()?)?;
                unchanged(mb, &second.metadata()?)?;
                let mut remaining = ma.len();
                while remaining > 0 {
                    let n = remaining.min(left.len() as u64) as usize;
                    first.read_exact(&mut left[..n])?;
                    second.read_exact(&mut right[..n])?;
                    if left[..n] != right[..n] {
                        return Ok(false);
                    }
                    remaining -= n as u64;
                }
            }
            Ok(true)
        }

        fn inspect(&mut self, dir: &Path, against: Option<&Path>) -> Result<RouterMailboxReport> {
            // Hold both leases and use the same inode registry for both
            // directories. An alias of the original is not a backup.
            let copy = self.open(dir)?;
            let original = against.map(|path| self.open(path)).transpose()?;
            // Check the aggregate budget before parsing. Open just one queue at
            // a time so a full router does not need 1,024 free descriptors.
            let now = std::time::SystemTime::now();
            let mut report = RouterMailboxReport {
                key: copy.key,
                matches_original: original
                    .as_ref()
                    .map(|source| self.same_queues(&copy, source))
                    .transpose()?,
                ..Default::default()
            };
            for (path, before) in &self.entries[copy.queues] {
                let file = open_private_local_file(path)?;
                unchanged(before, &file.metadata()?)?;
                let queue = inspect_mailbox_queue(file, now)?;
                report.queues += 1;
                report.frames += queue.frames;
                report.valid_bytes += queue.valid_bytes;
                report.expired_queues += usize::from(queue.expired);
                report.incomplete_queues += usize::from(queue.incomplete);
                report.over_capacity |= queue.over_capacity;
            }
            report.over_capacity |= report.queues > MAX_TUNNEL_MAILBOXES
                || report.valid_bytes > MAX_TUNNEL_MAILBOX_DISK_BYTES as u64;
            // Recheck the configured paths last, including the locked inode.
            for (path, before) in self.entries.iter().rev() {
                unchanged(before, &fs::symlink_metadata(path)?)?;
            }
            Ok(report)
        }
    }

    /// Inspect a stopped Linux router without opening its databases or changing any queue.
    /// If supplied, the original must be stopped and distinct from the selected copy.
    /// This checks frame structure, not delivery or recipient authentication.
    ///
    /// # Errors
    /// Refuses busy, unsafe, unbound or changing profiles, unknown queue entries,
    /// and scans exceeding twice the normal queue count or disk byte limit.
    pub fn verify_router_mailbox(
        dir: &Path,
        against: Option<&Path>,
    ) -> Result<RouterMailboxReport> {
        Inputs::default()
            .inspect(dir, against)
            .map_err(|error| match error {
                DaemonError::DataDirInUse => error,
                _ => DaemonError::InvalidRouterMailbox,
            })
    }
}

/// Called under the directory lease, before opening a listener. A first
/// startup may have written the key before failing to load network settings.
/// An established directory or queued mail requires the original database.
pub(crate) fn open_profile_blockstore(
    config: &DaemonConfig,
    router_key: &[u8; 32],
) -> Result<BlockStore> {
    let dir = &config.data_dir;
    let blocks = dir.join("blocks");
    if !config.relay_enabled {
        return Ok(BlockStore::open(
            &blocks,
            config.media_quota_bytes,
            DEFAULT_MAX_CHUNK_BYTES,
        )?);
    }
    let binding = router_store_binding(dir, config.managed_router)?;
    let mailbox = RouterBinding::mailbox(dir, config.managed_router, binding.expected)
        .map_err(|_| DaemonError::InvalidRouterMailbox)?;
    let expected = binding.expected.or(mailbox.expected);
    let allow_create = expected.is_none() && !has_router_queues_or_directory(dir)?;
    let (store, id) = BlockStore::open_router(
        &blocks,
        config.media_quota_bytes,
        DEFAULT_MAX_CHUNK_BYTES,
        router_key,
        expected.as_ref(),
        allow_create,
    )
    .map_err(|_| DaemonError::InvalidRouterStore)?;
    // A retry after interruption can finish a committed, matching binding.
    binding
        .save_missing(&id)
        .map_err(|_| DaemonError::InvalidRouterStore)?;
    mailbox
        .save_missing(&id)
        .map_err(|_| DaemonError::InvalidRouterMailbox)?;
    Ok(store)
}

#[cfg(target_os = "linux")]
#[path = "backup_settings.rs"]
mod backup_settings;
#[cfg(target_os = "linux")]
#[path = "vault_snapshot.rs"]
mod vault_snapshot;
#[cfg(target_os = "linux")]
pub use vault_snapshot::create_vault_snapshot;

// A link back to the original directory is not a separate backup.
#[cfg(target_os = "linux")]
fn backup_directory(path: &Path) -> Result<PathBuf> {
    let invalid = || DaemonError::InvalidInput("invalid backup directory".into());
    if path.as_os_str().is_empty() {
        return Err(invalid());
    }
    let mut dir = PathBuf::new();
    for component in std::path::absolute(path)?.components() {
        dir.push(component);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err(invalid());
        }
    }
    Ok(dir)
}

/// Checks a stopped Linux vault copy without creating a profile or selecting it.
/// Only the encrypted database and account record are checked, not media or freshness.
///
/// # Errors
/// Fails for missing or busy profiles, pending journals, invalid credentials,
/// unreadable account data or failed database integrity checks.
#[cfg(target_os = "linux")]
pub fn verify_vault_copy(dir: &Path, passphrase: &[u8]) -> Result<()> {
    verify_vault_copy_with_account(dir, passphrase, None)
}

/// Checks a stopped vault copy and optionally matches its account record
/// against an independently supplied ID without returning the stored ID.
///
/// # Errors
/// Fails for the same reasons as [`verify_vault_copy`] or on an account mismatch.
#[cfg(target_os = "linux")]
pub fn verify_vault_copy_with_account(
    dir: &Path,
    passphrase: &[u8],
    expected: Option<&wbg_crypto::AccountId>,
) -> Result<()> {
    let dir = backup_directory(dir)?;
    let _lease = lock_vault_copy(&dir)?;
    verify_stopped_account(&dir, passphrase, expected)
}

#[cfg(target_os = "linux")]
pub(crate) fn backup_identity_matches(account: &str, raw: &[u8]) -> bool {
    crate::service::checked_identity(account, raw).is_ok()
}

#[cfg(target_os = "linux")]
fn verify_stopped_account(
    dir: &Path,
    passphrase: &[u8],
    expected: Option<&wbg_crypto::AccountId>,
) -> Result<()> {
    VaultDb::verify_offline_profile(
        dir,
        passphrase,
        expected,
        backup_identity_matches,
        None,
        |_| Ok(()),
    )?;
    Ok(())
}

/// Aggregate results for a stopped backup's active DM attachments.
/// One file can occur in more than one message. The four outcome counts
/// each refer to distinct files in the visited references.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct OfflineMediaReport {
    /// Active attachment references visited, including duplicates.
    pub references: u32,
    /// Complete local copies with authenticated chunks and matching digests.
    pub verified: u32,
    /// No local copy found. The original may never have been downloaded.
    pub absent: u32,
    /// A local copy was incomplete, malformed or failed authentication.
    pub damaged: u32,
    /// Files skipped because the remaining ciphertext budget was too small.
    pub skipped: u32,
    /// More active references existed beyond the scan limit.
    pub truncated: bool,
    /// Bytes submitted for verification, including attempts on damaged files.
    pub checked_ciphertext_bytes: u64,
}

/// Checks a stopped Linux vault and up to 4,096 active DM attachment
/// references, authenticating at most 256 MiB of local ciphertext. No
/// downloads, migrations or repairs are performed. Inspect all outcomes
/// and both limits before reporting coverage.
///
/// # Errors
/// Fails on vault verification errors, unsupported or unsafe stores,
/// unreadable records and conflicting attachment metadata.
#[cfg(target_os = "linux")]
pub fn verify_vault_copy_with_media(
    dir: &Path,
    passphrase: &[u8],
    expected: Option<&wbg_crypto::AccountId>,
) -> Result<OfflineMediaReport> {
    let dir = backup_directory(dir)?;
    let _lease = lock_vault_copy(&dir)?;
    crate::media_inventory::verify_offline_media(&dir, passphrase, expected)
}

#[cfg(any(target_os = "linux", feature = "android-app"))]
pub(crate) fn lock_vault_copy(dir: &Path) -> Result<File> {
    // Existing profiles and complete cold copies have a daemon lock. Never
    // create it or request write access, including on read-only media.
    let file = open_local_file_for_read(&dir.join(DAEMON_LOCK_FILENAME))
        .map_err(|_| DaemonError::InvalidVaultLock)?;
    lock_profile_file(file)
}

/// Verifies a Linux backup and requires a byte-for-byte match of both
/// `vault.db` and `vault.salt` with a separately named, stopped original.
/// Optional local DM media verification applies only to the backup. This
/// neither activates a copy nor establishes which profile is newer.
///
/// # Errors
/// Rejects busy, unsafe, changing or aliased inputs, pending journals,
/// differing files and any failure of the requested backup checks.
#[cfg(target_os = "linux")]
pub fn verify_vault_copy_against_original(
    backup: &Path,
    original: &Path,
    passphrase: &[u8],
    expected: Option<&wbg_crypto::AccountId>,
    check_media: bool,
) -> Result<Option<OfflineMediaReport>> {
    compare_stopped_vaults(backup, original, passphrase, expected, check_media, false)
}

/// Performs [`verify_vault_copy_against_original`] and compares the selected
/// saved client settings under the same leases. This checks equality only.
///
/// # Errors
/// Also rejects differing, unsafe or changing settings.
#[cfg(target_os = "linux")]
pub fn verify_vault_copy_with_client_settings(
    backup: &Path,
    original: &Path,
    passphrase: &[u8],
    expected: Option<&wbg_crypto::AccountId>,
    check_media: bool,
) -> Result<Option<OfflineMediaReport>> {
    compare_stopped_vaults(backup, original, passphrase, expected, check_media, true)
}

#[cfg(target_os = "linux")]
fn compare_stopped_vaults(
    backup: &Path,
    original: &Path,
    passphrase: &[u8],
    expected: Option<&wbg_crypto::AccountId>,
    check_media: bool,
    check_settings: bool,
) -> Result<Option<OfflineMediaReport>> {
    let backup = checked_vault_directory(backup)?;
    let original = checked_vault_directory(original)?;
    let backup_lock = lock_vault_copy(&backup)?;
    let original_lock = lock_vault_copy(&original)?;
    compare_leased_vaults(
        (&backup, &backup_lock),
        (&original, &original_lock),
        passphrase,
        expected,
        check_media,
        check_settings,
    )
}

#[cfg(target_os = "linux")]
fn checked_vault_directory(path: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    let dir = backup_directory(path)?;
    let meta = fs::symlink_metadata(&dir)?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(DaemonError::InvalidInput("unsafe vault comparison".into()));
    }
    Ok(dir)
}

#[cfg(target_os = "linux")]
fn compare_leased_vaults(
    (backup, backup_lock): (&Path, &File),
    (original, original_lock): (&Path, &File),
    passphrase: &[u8],
    expected: Option<&wbg_crypto::AccountId>,
    check_media: bool,
    check_settings: bool,
) -> Result<Option<OfflineMediaReport>> {
    use std::os::unix::fs::MetadataExt;
    use wbg_vault::{VAULT_DB_FILENAME, VAULT_SALT_FILENAME};
    let invalid = || DaemonError::InvalidInput("unsafe vault comparison".into());
    let identity = |meta: &fs::Metadata| (meta.dev(), meta.ino());
    if identity(&fs::metadata(backup)?) == identity(&fs::metadata(original)?) {
        return Err(invalid());
    }
    // The two leases are nonblocking and held across verification and the
    // final metadata check. Do not create a lock file in either directory.
    let salt = VaultDb::offline_salt_filename(backup).map_err(|_| invalid())?;
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    for (dir, lease, salt) in [
        (backup, backup_lock, salt),
        (original, original_lock, VAULT_SALT_FILENAME),
    ] {
        wbg_vault::vault::require_no_sidecars(dir)?;
        if !seen.insert(identity(&lease.metadata()?)) {
            return Err(invalid());
        }
        for name in [VAULT_DB_FILENAME, salt] {
            let path = dir.join(name);
            let file = open_private_local_file(&path).map_err(|_| invalid())?;
            let meta = file.metadata()?;
            if !seen.insert(identity(&meta)) {
                return Err(invalid());
            }
            files.push((path, file, meta));
        }
    }
    if VaultDb::inspect_files(original) != VaultFiles::Found {
        return Err(invalid());
    }
    let report = if check_media {
        Some(crate::media_inventory::verify_offline_media(
            backup, passphrase, expected,
        )?)
    } else {
        verify_stopped_account(backup, passphrase, expected)?;
        None
    };
    let mut left = vec![0; 64 * 1024];
    let mut right = vec![0; left.len()];
    let mut matches = true;
    let (copy, source) = files.split_at(2);
    for ((_, a, a_meta), (_, b, b_meta)) in copy.iter().zip(source) {
        if a_meta.len() != b_meta.len() {
            matches = false;
            break;
        }
        let (mut a, mut b) = (a, b);
        let mut remaining = a_meta.len();
        while remaining != 0 {
            let n = usize::try_from(remaining.min(left.len() as u64)).map_err(|_| invalid())?;
            a.read_exact(&mut left[..n])?;
            b.read_exact(&mut right[..n])?;
            matches &= left[..n] == right[..n];
            remaining -= n as u64;
        }
    }
    if check_settings && matches {
        backup_settings::compare(backup, original)?;
    }
    // A replacement, appended data or a non-cooperating writer must not
    // turn an earlier prefix match into a positive result.
    for (path, _, before) in files {
        let after = fs::symlink_metadata(path)?;
        if !is_regular_local_file(&after)
            || identity(&before) != identity(&after)
            || before.len() != after.len()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || before.modified()? != after.modified()?
        {
            return Err(invalid());
        }
    }
    for (dir, lease) in [(backup, backup_lock), (original, original_lock)] {
        checked_vault_directory(dir)?;
        let lock = fs::symlink_metadata(dir.join(DAEMON_LOCK_FILENAME))?;
        if !is_regular_local_file(&lock) || identity(&lease.metadata()?) != identity(&lock) {
            return Err(invalid());
        }
        wbg_vault::vault::require_no_sidecars(dir)?;
    }
    if VaultDb::offline_salt_filename(backup).map_err(|_| invalid())? != salt {
        return Err(invalid());
    }
    if !matches {
        return Err(DaemonError::Conflict("stopped vault files differ".into()));
    }
    Ok(report)
}

#[cfg(target_os = "linux")]
fn with_link_owner<T>(
    dir: &Path,
    passphrase: &[u8],
    operation: impl FnOnce(&VaultDb, &wbg_crypto::IdentityKeyPair) -> Result<T>,
) -> Result<T> {
    let dir = checked_vault_directory(dir)?;
    let _lease = lock_initialized_profile(&dir)?;
    let vault = VaultDb::open_existing(&dir, passphrase)?;
    let record = vault
        .get_local_account()?
        .ok_or(DaemonError::VaultNotInitialized)?;
    let (_, owner) =
        crate::service::checked_identity(&record.account_id, &record.identity_seed_or_keys_blob)?;
    operation(&vault, &owner)
}

/// Open the dedicated target directory after checking ownership and path components.
///
/// # Errors
/// Rejects symlinks, unsafe directories, bad credentials and invalid target stores.
#[cfg(target_os = "linux")]
pub fn open_device_link(dir: &Path, passphrase: &[u8]) -> Result<VaultDb> {
    let dir = checked_vault_directory(dir)?;
    Ok(VaultDb::open_existing(&dir, passphrase)?)
}

/// Device link records on a stopped source profile.
#[cfg(target_os = "linux")]
pub struct DeviceLinkRoster {
    /// Approved keys, including unconfirmed requests.
    pub approved: Vec<[u8; 32]>,
    /// Subset of approvals without matching local permission.
    pub paused: Vec<[u8; 32]>,
    /// Most recent revoked keys, newest first.
    pub revoked: Vec<[u8; 32]>,
}

/// List approvals and recent revocations on an authenticated stopped source profile.
///
/// # Errors
/// Refuses a live or invalid profile, failed authentication or unreadable roster.
#[cfg(target_os = "linux")]
pub fn device_link_roster(dir: &Path, passphrase: &[u8]) -> Result<DeviceLinkRoster> {
    with_link_owner(dir, passphrase, |vault, _| {
        Ok(DeviceLinkRoster {
            approved: vault.device_approvals()?,
            paused: vault.paused_device_approvals()?,
            revoked: vault.recent_device_revocations()?,
        })
    })
}

/// Retire one lost device permission store on a stopped Linux profile.
///
/// # Errors
/// Refuses a live or invalid profile, failed authentication or a role
/// without a lost independent permission record.
#[cfg(target_os = "linux")]
pub fn retire_device_storage(
    dir: &Path,
    passphrase: &[u8],
    scope: wbg_vault::vault::device_link::PermissionScope,
) -> Result<usize> {
    with_link_owner(dir, passphrase, |vault, owner| {
        Ok(vault.retire_device_storage(owner, scope)?)
    })
}

/// Revoke an approved key under the original vault's exclusive lease.
///
/// # Errors
/// Rejects unknown keys, a live profile, an invalid vault or failed authentication.
#[cfg(target_os = "linux")]
pub fn revoke_device_link(dir: &Path, passphrase: &[u8], device: &[u8; 32]) -> Result<String> {
    with_link_owner(dir, passphrase, |vault, owner| {
        Ok(vault.revoke_device_link(owner, device)?)
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn with_personal_device_vault<T>(
    dir: &Path,
    passphrase: &[u8],
    operation: impl FnOnce(&VaultDb, &wbg_crypto::IdentityKeyPair) -> Result<T>,
) -> Result<T> {
    with_link_owner(dir, passphrase, |vault, owner| {
        if !matches!(fs::symlink_metadata(dir.join(crate::mesh_access::FILE)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(DaemonError::Forbidden(
                "device transfer unavailable for restricted profiles".into(),
            ));
        }
        operation(vault, owner)
    })
}

/// Export the account device list and selected eligible text conversations.
///
/// # Errors
/// Refuses managed profiles, live vaults, invalid credentials or unauthorized requests.
#[cfg(target_os = "linux")]
pub fn export_device_history(
    dir: &Path,
    passphrase: &[u8],
    device: &[u8; 32],
    request: &str,
    contacts: &[&str],
) -> Result<wbg_overlay::SealedEnvelope> {
    with_personal_device_vault(dir, passphrase, |vault, owner| {
        crate::device_history::export(vault, owner, device, request, contacts)
    })
}

/// Export selected verified names and IDs without copying conversations.
///
/// # Errors
/// Refuses live or managed profiles, invalid credentials or unauthorized requests.
#[cfg(target_os = "linux")]
pub fn export_device_contacts(
    dir: &Path,
    passphrase: &[u8],
    device: &[u8; 32],
    request: &str,
    contacts: &[&str],
) -> Result<wbg_overlay::SealedEnvelope> {
    with_personal_device_vault(dir, passphrase, |vault, owner| {
        crate::device_history::export_contacts(vault, owner, device, request, contacts)
    })
}

/// Export recent conversations alongside separate names-only contacts.
///
/// # Errors
/// Refuses live or managed profiles, unauthorized transfers and overlapping groups.
#[cfg(target_os = "linux")]
pub fn export_device_mixed(
    dir: &Path,
    passphrase: &[u8],
    device: &[u8; 32],
    request: &str,
    conversations: &[&str],
    names_only: &[&str],
) -> Result<wbg_overlay::SealedEnvelope> {
    with_personal_device_vault(dir, passphrase, |vault, owner| {
        crate::device_history::export_mixed(
            vault,
            owner,
            device,
            request,
            conversations,
            names_only,
        )
    })
}

/// Authorize a page of full text history for one confirmed device and contact.
///
/// # Errors
/// Refuses managed profiles, live vaults, invalid credentials or unauthorized requests.
#[cfg(target_os = "linux")]
pub fn export_device_catchup(
    dir: &Path,
    passphrase: &[u8],
    device: &[u8; 32],
    request: &str,
    contact: &str,
) -> Result<wbg_overlay::SealedEnvelope> {
    with_personal_device_vault(dir, passphrase, |vault, owner| {
        crate::device_history::catch_up(vault, owner, device, request, contact)
    })
}

/// Approve a verified offline association under the original vault's exclusive lease.
/// This neither creates a messaging session nor grants access to account secrets.
///
/// # Errors
/// Refuses a live profile, a wrong passphrase, an invalid account or a stale request.
#[cfg(target_os = "linux")]
pub fn approve_device_link(
    dir: &Path,
    passphrase: &[u8],
    request: &wbg_vault::vault::device_link::LinkRequest,
) -> Result<(wbg_crypto::AccountId, String)> {
    with_link_owner(dir, passphrase, |vault, owner| {
        let proof = vault.approve_device_link(owner, request, crate::service::unix_ms() / 1000)?;
        Ok((owner.account_id(), proof))
    })
}

/// Changes the local vault passphrase while the daemon is stopped.
///
/// # Errors
/// Returns an error on a busy or missing directory, failed authentication,
/// or failure to verify and install the re-encrypted database.
#[cfg(target_os = "linux")]
pub fn change_vault_passphrase(dir: &Path, current: &[u8], new: &[u8]) -> Result<()> {
    let _lease = lock_data_dir(dir, false)?;
    Ok(VaultDb::change_passphrase_offline(dir, current, new)?)
}

/// Compacts the encrypted media blockstore for an initialized node with its daemon stopped.
///
/// # Errors
/// Returns an error if the node has not been initialized, another process owns the directory
/// lease, or the blockstore cannot be compacted.
pub fn compact_media_store(dir: &Path) -> Result<BlockStoreCompaction> {
    let _lease = lock_data_dir(dir, false)?;
    if let Some(expected) = router_store_binding(dir, false)?.expected {
        let public = DaemonConfig::new(dir)
            .existing_hop_public_key()?
            .ok_or(DaemonError::InvalidHopKey)?;
        return BlockStore::compact_router_existing(&dir.join("blocks"), &public, &expected)
            .map_err(|_| DaemonError::InvalidRouterStore);
    }
    Ok(BlockStore::compact_existing(&dir.join("blocks"))?)
}

#[cfg(target_os = "linux")]
pub(crate) fn lock_initialized_profile(dir: &Path) -> Result<File> {
    lock_data_dir(dir, false)
}

/// A standalone linked store can predate the daemon's profile lease.
#[cfg(target_os = "linux")]
pub(crate) fn lock_link_profile(dir: &Path) -> Result<File> {
    let dir = checked_vault_directory(dir)?;
    let lease = lock_data_dir(&dir, true)?;
    if inspect_vault_status(&dir) != VaultStatus::Missing {
        return Err(DaemonError::ProfileRoleConflict);
    }
    Ok(lease)
}

fn lock_data_dir(dir: &Path, create: bool) -> Result<File> {
    #[cfg(target_os = "linux")]
    if !matches!(fs::symlink_metadata(dir.join(wbg_vault::vault::SNAPSHOT_SALT_FILENAME)),
        Err(error) if error.kind() == io::ErrorKind::NotFound)
    {
        return Err(DaemonError::InvalidVault);
    }
    let path = dir.join(DAEMON_LOCK_FILENAME);
    // The file stays in place so all contenders lock the same inode.
    #[cfg(unix)]
    let lease = {
        let mut access = OFlags::RDWR;
        access.set(OFlags::CREATE, create);
        open_unix_local_file(&path, access)
    };
    #[cfg(not(unix))]
    let lease = {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(create)
            .truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        options.open(&path)
    };
    let lease = lease.map_err(|error| {
        if !create && error.kind() == io::ErrorKind::NotFound {
            DaemonError::InvalidInput(
                "no initialized Wobbegong node found in the selected directory".into(),
            )
        } else {
            DaemonError::InvalidVaultLock
        }
    })?;
    lock_profile_file(lease)
}

fn lock_profile_file(lease: File) -> Result<File> {
    let metadata = lease
        .metadata()
        .map_err(|_| DaemonError::InvalidVaultLock)?;
    if !is_regular_local_file(&metadata) {
        return Err(DaemonError::InvalidVaultLock);
    }
    // Rust 1.91's standard-library file locking does not support Android.
    // Use the same advisory inode lock through the Android libc backend.
    #[cfg(target_os = "android")]
    let lock_result =
        rustix::fs::flock(&lease, rustix::fs::FlockOperation::NonBlockingLockExclusive).map_err(
            |error| match error {
                rustix::io::Errno::WOULDBLOCK => DaemonError::DataDirInUse,
                _ => DaemonError::Io,
            },
        );
    #[cfg(not(target_os = "android"))]
    let lock_result = match lease.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(DaemonError::DataDirInUse),
        Err(TryLockError::Error(err)) => Err(err.into()),
    };
    lock_result.map(|()| lease)
}

/// Writes `bytes` atomically via a unique temporary sibling file with mode `0600` on Unix.
///
/// # Errors
///
/// Returns [`DaemonError::Io`] on file write, sync, or rename failure.
pub fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    stage_private_local_file(path, bytes)?
        .persist(path)
        .map_err(|error| error.error)?;
    Ok(())
}

fn stage_private_local_file(path: &Path, bytes: &[u8]) -> Result<tempfile::NamedTempFile> {
    let parent = path.parent().ok_or(DaemonError::Io)?;
    ensure_private_dir(parent)?;
    stage_in_existing_dir(parent, bytes)
}

pub(crate) fn stage_in_existing_dir(
    parent: &Path,
    bytes: &[u8],
) -> Result<tempfile::NamedTempFile> {
    let mut file = tempfile::Builder::new()
        .prefix(".wbg-write-")
        .tempfile_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    Ok(file)
}

pub(crate) fn load_or_create_hop_key(data_dir: &Path) -> Result<HopKeyPair> {
    let path = data_dir.join(HOP_KEY_FILENAME);
    if let Some(key) = read_hop_key(&path)? {
        return Ok(key);
    }
    create_hop_key(&path)
}

fn create_hop_key(path: &Path) -> Result<HopKeyPair> {
    let key = HopKeyPair::generate()?;
    stage_private_local_file(path, key.secret_bytes())?
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    Ok(key)
}

fn read_hop_key(path: &Path) -> Result<Option<HopKeyPair>> {
    let mut file = match open_private_local_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(DaemonError::InvalidHopKey),
    };
    let metadata = file.metadata().map_err(|_| DaemonError::InvalidHopKey)?;
    if metadata.len() != HOP_SECRET_BYTES as u64 {
        return Err(DaemonError::InvalidHopKey);
    }
    let mut secret = Zeroizing::new([0; HOP_SECRET_BYTES]);
    file.read_exact(&mut *secret)
        .map_err(|_| DaemonError::InvalidHopKey)?;
    let mut extra = Zeroizing::new([0; 1]);
    if file
        .read(&mut *extra)
        .map_err(|_| DaemonError::InvalidHopKey)?
        != 0
    {
        return Err(DaemonError::InvalidHopKey);
    }
    Ok(Some(HopKeyPair::from_secret_bytes(*secret)))
}

/// Lists validated pinned relay specs from `<data-dir>/relays.json`, or an empty
/// list if it cannot be read. Connection decisions use the checked reader.
#[must_use]
pub fn load_saved_relays(data_dir: &Path) -> Vec<String> {
    read_saved_relays(data_dir).unwrap_or_default()
}

pub(crate) fn read_saved_relays(data_dir: &Path) -> Result<Vec<String>> {
    read_pin_list(&data_dir.join(SAVED_RELAYS_FILENAME))
}

/// Inspect an already initialized app profile without daemon startup, role
/// migration, mesh enrollment, fallback pins or identity generation.
#[cfg(feature = "android-app")]
pub(crate) fn mobile_mailbox_profile(dir: &Path) -> Result<(HopKeyPair, String)> {
    let meta = fs::symlink_metadata(dir)?;
    if !dir.is_absolute() || !meta.is_dir() {
        return Err(DaemonError::InvalidVault);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
            return Err(DaemonError::InvalidVault);
        }
    }
    if has_profile_files(
        dir,
        &[crate::mesh_access::FILE, crate::mesh_access::REQUIRED],
    )? {
        return Err(DaemonError::InvalidMeshAccess);
    }
    let mut role = String::new();
    open_private_local_file(&dir.join(PROFILE_ROLE_FILENAME))?
        .take(8)
        .read_to_string(&mut role)?;
    if role != "client\n"
        || has_profile_files(
            dir,
            &[
                ROUTER_IDENTITY_FILENAME,
                ROUTER_STORE_FILENAME,
                ROUTER_MAILBOX_FILENAME,
            ],
        )?
    {
        return Err(DaemonError::ProfileRoleConflict);
    }
    for name in [
        DAEMON_LOCK_FILENAME,
        wbg_vault::VAULT_DB_FILENAME,
        wbg_vault::VAULT_SALT_FILENAME,
    ] {
        if !is_regular_local_file(&fs::symlink_metadata(dir.join(name))?) {
            return Err(DaemonError::InvalidVault);
        }
    }
    // File plausibility only, including refusal of snapshot.salt. Never
    // unlock the vault or open a SQLite connection for a mailbox hint.
    if VaultDb::inspect_files(dir) != VaultFiles::Found {
        return Err(DaemonError::InvalidVault);
    }
    let device = read_hop_key(&dir.join(HOP_KEY_FILENAME))?.ok_or(DaemonError::InvalidHopKey)?;
    // Use the exact saved entry. Do not deduplicate or infer a missing port.
    let [spec]: [String; 1] = pin_file_entries(&dir.join(SAVED_RELAYS_FILENAME))?
        .try_into()
        .map_err(|_| DaemonError::SavedRelayPinsUnavailable)?;
    if saved_relay_spec(&spec).is_none_or(|(normalized, _, _)| normalized != spec) {
        return Err(DaemonError::SavedRelayPinsUnavailable);
    }
    Ok((device, spec))
}

// Return-path approvals must never become dial targets, including at startup.
pub(crate) const INBOUND_ROUTERS: &str = "inbound-routers.json";

pub(crate) fn read_inbound_routers(data_dir: &Path) -> Result<Vec<wbg_overlay::RouteHop>> {
    read_pin_list(&data_dir.join(INBOUND_ROUTERS))?
        .iter()
        .map(|spec| {
            let hop = wbg_overlay::RouteHop::from_peer_spec(spec)?;
            if !hop.addr.parse().is_ok_and(is_relay_advertise_addr) {
                return Err(DaemonError::SavedRelayPinsUnavailable);
            }
            Ok(hop)
        })
        .collect()
}

fn pin_file_entries(path: &Path) -> Result<Vec<String>> {
    let file = match open_local_setting_for_read(path, MAX_SAVED_RELAY_FILE_BYTES) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(DaemonError::SavedRelayPinsUnavailable),
    };
    let mut raw = Vec::new();
    file.take(MAX_SAVED_RELAY_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| DaemonError::SavedRelayPinsUnavailable)?;
    if raw.len() as u64 > MAX_SAVED_RELAY_FILE_BYTES {
        return Err(DaemonError::SavedRelayPinsUnavailable);
    }
    let parsed = serde_json::from_slice::<Vec<String>>(&raw)
        .map_err(|_| DaemonError::SavedRelayPinsUnavailable)?;
    if parsed.len() > MAX_SAVED_RELAYS {
        return Err(DaemonError::SavedRelayPinsUnavailable);
    }
    Ok(parsed)
}

fn read_pin_list(path: &Path) -> Result<Vec<String>> {
    let parsed = pin_file_entries(path)?;
    let mut out = Vec::new();
    let mut addresses = HashMap::new();
    for item in parsed {
        let (spec, address, key) =
            saved_relay_spec(&item).ok_or(DaemonError::SavedRelayPinsUnavailable)?;
        if let Some(&(index, previous)) = addresses.get(&address) {
            if previous != key {
                return Err(DaemonError::SavedRelayPinsUnavailable);
            }
            // A legacy list may hold both an IPv4 address and its mapped form.
            // Keep the literal IPv4 dial when it is available.
            if spec
                .split_once('#')
                .is_some_and(|(dial, _)| dial == address)
                && address
                    .parse::<SocketAddr>()
                    .is_ok_and(|addr| addr.is_ipv4())
            {
                out[index] = spec;
            }
        } else {
            addresses.insert(address, (out.len(), key));
            out.push(spec);
        }
    }
    Ok(out)
}

pub(crate) fn saved_relay_spec(raw: &str) -> Option<(String, String, [u8; 32])> {
    if raw.len() > MAX_SAVED_RELAY_SPEC_BYTES {
        return None;
    }
    let (spec, _) = normalize_relay_endpoint(raw.trim()).ok()?;
    let (address, Some(key)) = parse_peer_spec(&spec).ok()? else {
        return None;
    };
    Some((spec, relay_pin_address(&address), key))
}

pub(crate) fn saved_relay_at<'a>(saved: &'a [String], address: &str) -> Option<&'a str> {
    let identity = relay_pin_address(address);
    saved.iter().find_map(|spec| {
        spec.split_once('#')
            .is_some_and(|(saved_addr, _)| relay_pin_address(saved_addr) == identity)
            .then_some(spec.as_str())
    })
}

pub(crate) fn require_saved_relay_slot(saved: &[String], address: &str) -> Result<()> {
    if saved.len() >= MAX_SAVED_RELAYS && saved_relay_at(saved, address).is_none() {
        return Err(DaemonError::RelayPinsFull);
    }
    Ok(())
}

/// Persists a negotiated pinned relay, replacing any previous pin at that address.
///
/// # Errors
///
/// Returns an error if the relay spec or saved keys are invalid, all slots
/// belong to other endpoints, or the pin file cannot be written.
pub fn save_connected_relay(data_dir: &Path, relay_spec: &str) -> Result<()> {
    let (spec, address, _) = saved_relay_spec(relay_spec)
        .ok_or_else(|| DaemonError::InvalidInput("invalid pinned relay spec".into()))?;
    let mut existing = read_saved_relays(data_dir)?;
    require_saved_relay_slot(&existing, &address)?;
    if existing.first() == Some(&spec) {
        return Ok(());
    }
    existing.retain(|value| {
        value
            .split_once('#')
            .is_some_and(|(old_address, _)| relay_pin_address(old_address) != address)
    });
    existing.insert(0, spec);
    write_saved_relays(data_dir, &existing)
}

pub(crate) fn append_saved_relay(data_dir: &Path, relay_spec: &str) -> Result<()> {
    let Some((spec, address, key)) = saved_relay_spec(relay_spec) else {
        return Err(DaemonError::InvalidInput(
            "invalid pinned relay spec".into(),
        ));
    };
    let mut existing = read_saved_relays(data_dir)?;
    if let Some(current) = saved_relay_at(&existing, &address) {
        return if parse_peer_spec(current)?.1 == Some(key) {
            Ok(())
        } else {
            Err(DaemonError::RelayKeyMismatch)
        };
    }
    require_saved_relay_slot(&existing, &address)?;
    existing.push(spec);
    write_saved_relays(data_dir, &existing)
}

pub(crate) fn forget_saved_relay(data_dir: &Path, relay_spec: &str) -> Result<bool> {
    let (_, address, expected_key) = saved_relay_spec(relay_spec).ok_or_else(|| {
        DaemonError::InvalidInput("expected the saved relay address and public key".into())
    })?;
    let mut existing = read_saved_relays(data_dir)?;
    let Some(current) = saved_relay_at(&existing, &address) else {
        return Ok(false);
    };
    if parse_peer_spec(current)?.1 != Some(expected_key) {
        return Err(DaemonError::RelayKeyMismatch);
    }
    let current = current.to_owned();
    existing.retain(|spec| *spec != current);
    write_saved_relays(data_dir, &existing)?;
    Ok(true)
}

/// Compare and swap in place, preserving the order of unrelated approvals.
/// The caller holds the pin write lock through the authenticated handshake.
pub(crate) fn replace_saved_relay(data_dir: &Path, old_spec: &str, new_spec: &str) -> Result<()> {
    let (_, old_address, old_key) =
        saved_relay_spec(old_spec).ok_or(DaemonError::RelayKeyMismatch)?;
    let (new, new_address, new_key) =
        saved_relay_spec(new_spec).ok_or(DaemonError::RelayKeyMismatch)?;
    if old_address != new_address || old_key == new_key {
        return Err(DaemonError::RelayKeyMismatch);
    }
    let mut pins = read_saved_relays(data_dir)?;
    let pin = pins
        .iter_mut()
        .find(|pin| *pin == old_spec)
        .ok_or(DaemonError::RelayKeyMismatch)?;
    *pin = new;
    write_saved_relays(data_dir, &pins)
}

const ROUTER_BLOCKS: &str = "blocked-routers.json";
const MEDIA_DENIED_ROUTERS: &str = "media-denied-routers.json";

pub(crate) fn blocked_routers(dir: &Path) -> Result<Vec<String>> {
    // Several different keys can be denied at the same address. These
    // records never act as a source of pins for dialing.
    pin_file_entries(&dir.join(ROUTER_BLOCKS))
}

pub(crate) fn save_router_blocks(dir: &Path, specs: &[String]) -> Result<()> {
    save_router_denials(&dir.join(ROUTER_BLOCKS), specs)
}

pub(crate) fn media_denied_routers(dir: &Path) -> Result<Vec<String>> {
    pin_file_entries(&dir.join(MEDIA_DENIED_ROUTERS))
}

pub(crate) fn save_media_denied_routers(dir: &Path, specs: &[String]) -> Result<()> {
    save_router_denials(&dir.join(MEDIA_DENIED_ROUTERS), specs)
}

fn save_router_denials(path: &Path, specs: &[String]) -> Result<()> {
    if specs.len() > MAX_SAVED_RELAYS {
        return Err(DaemonError::RelayPinsFull);
    }
    write_atomic_0600(path, &serde_json::to_vec(specs)?)
        .map_err(|_| DaemonError::RelayPinSaveFailed)
}

fn write_saved_relays(data_dir: &Path, relays: &[String]) -> Result<()> {
    let mut json_bytes = serde_json::to_vec_pretty(relays)?;
    json_bytes.push(b'\n');
    write_atomic_0600(&data_dir.join(SAVED_RELAYS_FILENAME), &json_bytes)
        .map_err(|_| DaemonError::RelayPinSaveFailed)
}

/// Normalizes a relay domain or peer endpoint into `(dial_addr_with_port, display_domain)`.
///
/// - Rejects empty strings, any whitespace, `'?'`, `'/'`, or `'@'`.
/// - Preserves an optional `#<hop_pk>` suffix inside `dial_addr_with_port`.
/// - Appends `:8080` ([`DEFAULT_RELAY_PORT`]) when the host part omits `:port`.
/// - Strips `:8080` from `display_domain` (so `"thedead.dog:8080"` displays as `"thedead.dog"`),
///   while preserving non-default ports (so `"127.0.0.1:19400"` displays as `"127.0.0.1:19400"`).
///
/// # Errors
///
/// Returns [`DaemonError::InvalidInput`] if `raw` is empty, contains whitespace or `'?'`, or has
/// a malformed host or port.
pub fn normalize_relay_endpoint(raw: &str) -> Result<(String, String)> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) || raw.contains('?') {
        return Err(DaemonError::InvalidInput(
            "relay endpoint must not be empty, contain whitespace, or contain '?'".to_string(),
        ));
    }

    let (addr_part, hop_suffix) = match raw.split_once('#') {
        Some((left, right)) => {
            if left.is_empty() || right.is_empty() || right.contains('#') {
                return Err(DaemonError::InvalidInput(
                    "invalid relay hop_pk fragment".to_string(),
                ));
            }
            (left, Some(right))
        }
        None => (raw, None),
    };

    if addr_part.contains('/') || addr_part.contains('@') {
        return Err(DaemonError::InvalidInput(
            "relay endpoint must be host or host:port without URL scheme or path".to_string(),
        ));
    }

    let (host_lower, port) = if let Some(after_bracket) = addr_part.strip_prefix('[') {
        let Some((inside, rest)) = after_bracket.split_once(']') else {
            return Err(DaemonError::InvalidInput(
                "unclosed IPv6 bracket in relay endpoint".to_string(),
            ));
        };
        if inside.parse::<Ipv6Addr>().is_err() {
            return Err(DaemonError::InvalidInput(
                "invalid IPv6 host in relay endpoint".to_string(),
            ));
        }
        let port = if rest.is_empty() {
            DEFAULT_RELAY_PORT
        } else if let Some(port_str) = rest.strip_prefix(':') {
            let parsed: u16 = port_str
                .parse()
                .map_err(|_| DaemonError::InvalidInput("invalid relay port number".to_string()))?;
            if parsed == 0 {
                return Err(DaemonError::InvalidInput(
                    "relay port must be non-zero".to_string(),
                ));
            }
            parsed
        } else {
            return Err(DaemonError::InvalidInput(
                "unexpected trailing characters after IPv6 host".to_string(),
            ));
        };
        (format!("[{}]", inside.to_ascii_lowercase()), port)
    } else {
        let (host_raw, port) = match addr_part.split_once(':') {
            None => (addr_part, DEFAULT_RELAY_PORT),
            Some((h, p)) => {
                if h.is_empty() || p.is_empty() || p.contains(':') {
                    return Err(DaemonError::InvalidInput(
                        "invalid host:port in relay endpoint".to_string(),
                    ));
                }
                let parsed: u16 = p.parse().map_err(|_| {
                    DaemonError::InvalidInput("invalid relay port number".to_string())
                })?;
                if parsed == 0 {
                    return Err(DaemonError::InvalidInput(
                        "relay port must be non-zero".to_string(),
                    ));
                }
                (h, parsed)
            }
        };
        if host_raw.is_empty()
            || host_raw.starts_with('.')
            || host_raw.ends_with('.')
            || host_raw.starts_with('-')
            || host_raw.ends_with('-')
            || !host_raw
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Err(DaemonError::InvalidInput(
                "invalid relay hostname".to_string(),
            ));
        }
        (host_raw.to_ascii_lowercase(), port)
    };

    let dial_host_port = format!("{host_lower}:{port}");
    let dial_addr_with_port = match hop_suffix {
        Some(hop) => format!("{dial_host_port}#{hop}"),
        None => dial_host_port,
    };
    let display_domain = if port == DEFAULT_RELAY_PORT {
        host_lower
    } else {
        format!("{host_lower}:{port}")
    };
    Ok((dial_addr_with_port, display_domain))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedServerConfig {
    home_domain: String,
}

/// Loads the user-selected `home_domain` from `<data-dir>/server.json` if present and valid.
#[must_use]
pub fn load_saved_home_domain(data_dir: &Path) -> Option<String> {
    let path = data_dir.join(SERVER_CONFIG_FILENAME);
    let file = open_local_setting_for_read(&path, MAX_SERVER_CONFIG_FILE_BYTES).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_SERVER_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_SERVER_CONFIG_FILE_BYTES {
        return None;
    }
    let parsed: PersistedServerConfig = serde_json::from_slice(&raw).ok()?;
    let (_, display_domain) = normalize_relay_endpoint(parsed.home_domain.trim()).ok()?;
    Some(display_domain)
}

/// Persists `domain` as the user's selected `home_domain` in `<data-dir>/server.json` (`0600`),
/// returning the canonical `display_domain`.
///
/// # Errors
///
/// Returns [`DaemonError`] if `domain` fails validation, the setting is too large,
/// or the atomic disk write fails.
pub fn save_home_domain(data_dir: &Path, domain: &str) -> Result<String> {
    let (_, display_domain) = normalize_relay_endpoint(domain.trim())?;
    let payload = PersistedServerConfig {
        home_domain: display_domain.clone(),
    };
    let mut json_bytes = serde_json::to_vec_pretty(&payload)?;
    json_bytes.push(b'\n');
    if json_bytes.len() as u64 > MAX_SERVER_CONFIG_FILE_BYTES {
        return Err(DaemonError::InvalidInput(
            "saved home server configuration is too large".into(),
        ));
    }
    write_atomic_0600(&data_dir.join(SERVER_CONFIG_FILENAME), &json_bytes)?;
    Ok(display_domain)
}
