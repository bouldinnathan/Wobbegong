//! `wobbegong` — One-command self-contained Wobbegong E2EE desktop application.
//!
//! Starts an embedded `WBG0` sealed overlay node, encrypted `SQLCipher` vault, and
//! numeric IPv4 loopback (`127.0.0.1`) UI gateway
//! with compiled-in web UI assets, then opens the desktop application window.

#![forbid(unsafe_code)]

use std::env;
use std::io::{self, IsTerminal};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use wbg_daemon::{
    DaemonConfig, DaemonError, DaemonHandle, VaultStatus, parse_media_quota_mib,
    parse_media_relay_limit, parse_vault_profile, read_headless_vault_selection,
};

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[path = "wobbegong/vault_picker.rs"]
mod vault_picker;

#[path = "wobbegong/automatic_restart.rs"]
mod automatic_restart;

#[cfg(target_os = "linux")]
#[path = "wobbegong/systemd.rs"]
mod systemd;

const DEFAULT_DESKTOP_UI_PORT: u16 = 18420;
const MIN_LIVE_WINDOW_LIFETIME: Duration = Duration::from_secs(3);

struct DesktopOptions {
    config: DaemonConfig,
    use_saved_media_quota: bool,
    profile: Option<String>,
    expected_profile: Option<VaultStatus>,
    choose_vault: bool,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    automatic_vault_search: bool,
    explicit_ui_port: Option<u16>,
    custom_relays: Vec<String>,
    offline: bool,
    open_window: bool,
    keep_alive: bool,
}

enum CliAction {
    Help,
    Version,
    Run(DesktopOptions),
}

fn check_named_profile(
    config: &mut DaemonConfig,
    expected: VaultStatus,
) -> Result<(), &'static str> {
    // Never offer the folder picker or reuse a different account for a named launch.
    if let Some(error) = config.vault_selection_error() {
        return Err(error);
    }
    let dir = &config.data_dir;
    let browser = dir.join("ui-window");
    for path in [
        dir.parent().ok_or("Missing profile folder.")?,
        dir,
        &browser,
    ] {
        match std::fs::symlink_metadata(path) {
            Ok(info) if info.is_dir() => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err("Check the profile and browser folders. Linked folders are unsafe."),
        }
    }
    let found = config.vault_status();
    if found == VaultStatus::Found && expected == VaultStatus::Missing {
        return Err("This account already exists. Omit --new to open it.");
    }
    if found == VaultStatus::Missing {
        if expected == VaultStatus::Found {
            return Err(
                "No vault found for this profile. Check wbg vault list. Use --new only for a separate account.",
            );
        }
        // Missing vault files do not prove a fresh profile. An old hop key,
        // router settings or browser session must never seed another account.
        let empty = match std::fs::read_dir(dir) {
            Ok(mut entries) => entries.next().is_none(),
            Err(error) => error.kind() == io::ErrorKind::NotFound,
        };
        return if empty {
            Ok(())
        } else {
            Err(
                "This profile folder is not empty. Keep its files and run wbg --profile NAME vault list --selected. If you never created an account, retry --new with a different unused name.",
            )
        };
    }
    config.select_existing_vault(dir.clone()).map_err(
        |_| "This profile is incomplete or unavailable. Keep its files and check wbg vault list.",
    )
}

#[allow(clippy::too_many_lines)]
fn parse_cli_args<I>(args: I) -> std::result::Result<CliAction, &'static str>
where
    I: IntoIterator<Item = String>,
{
    let mut explicit_data_dir: Option<PathBuf> = None;
    let mut quota_bytes = None;
    let mut media_relay_limit = None;
    let mut profile: Option<String> = None;
    let mut expected_profile = None;
    let mut choose_vault = false;
    let mut service_vault_file = None;
    let mut listen_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let mut explicit_ui_port: Option<u16> = None;
    let mut custom_relays: Vec<String> = Vec::new();
    let mut offline = false;
    let mut no_relay_discovery = false;
    let mut publish_public_handles = false;
    let mut allow_pinned_remote_relays = false;
    let mut open_window = true;
    let mut keep_alive = false;

    let is_selector = |arg: &str| {
        matches!(
            arg.split('=').next(),
            Some("--profile" | "--data-dir" | "--service-vault-file" | "--choose-vault")
        )
    };
    let mut iter = args.into_iter().peekable();
    while let Some(arg) = iter.next() {
        if is_selector(&arg)
            && (profile.is_some()
                || explicit_data_dir.is_some()
                || service_vault_file.is_some()
                || choose_vault
                || iter.peek().is_some_and(|next| is_selector(next)))
        {
            return Err(
                "Choose one vault. Use --profile, --data-dir, --choose-vault or --service-vault-file once.",
            );
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--no-open" | "--headless" => {
                open_window = false;
            }
            "--keep-alive" => {
                keep_alive = true;
            }
            "--offline" => {
                offline = true;
            }
            "--no-relay-discovery" => {
                no_relay_discovery = true;
            }
            "--publish-public-handles" => {
                publish_public_handles = true;
            }
            "--allow-pinned-remote-relays" => {
                allow_pinned_remote_relays = true;
            }
            "--choose-vault" => {
                choose_vault = true;
            }
            "--existing-profile" | "--new-profile"
                if cfg!(target_os = "linux") && expected_profile.is_none() =>
            {
                expected_profile = Some(if arg == "--new-profile" {
                    VaultStatus::Missing
                } else {
                    VaultStatus::Found
                });
            }
            "--service-vault-file" => {
                let path = iter
                    .next()
                    .ok_or("missing value for --service-vault-file")?;
                service_vault_file = Some(PathBuf::from(path));
            }
            "--profile" => {
                let raw = iter.next().ok_or("missing value for --profile")?;
                profile = Some(parse_vault_profile(&raw)?);
            }
            "--data-dir" => {
                let val = iter.next().ok_or("missing value for --data-dir")?;
                if val.trim().is_empty() {
                    return Err("--data-dir must not be empty");
                }
                explicit_data_dir = Some(PathBuf::from(val));
            }
            "--media-quota-mib" => {
                let value = iter.next().ok_or("missing value for --media-quota-mib")?;
                quota_bytes = Some(parse_media_quota_mib(&value)?);
            }
            "--media-relay-limit" => {
                let value = iter.next().ok_or("missing value for --media-relay-limit")?;
                media_relay_limit = Some(parse_media_relay_limit(&value)?);
            }
            "--ui-port" => {
                let val = iter.next().ok_or("missing value for --ui-port")?;
                let port: u16 = val
                    .trim()
                    .parse()
                    .map_err(|_| "invalid numeric --ui-port")?;
                explicit_ui_port = Some(port);
            }
            "--listen-addr" => {
                let val = iter.next().ok_or("missing value for --listen-addr")?;
                listen_addr = val
                    .trim()
                    .parse::<SocketAddr>()
                    .map_err(|_| "invalid --listen-addr socket address")?;
            }
            "--relay" => {
                let val = iter.next().ok_or("missing value for --relay")?;
                if val.trim().is_empty() || val.contains('?') {
                    return Err("invalid --relay endpoint");
                }
                custom_relays.push(val.trim().to_string());
            }
            _ if arg.starts_with("--profile=") => {
                let raw = &arg["--profile=".len()..];
                profile = Some(parse_vault_profile(raw)?);
            }
            _ if arg.starts_with("--data-dir=") => {
                let val = &arg["--data-dir=".len()..];
                if val.trim().is_empty() {
                    return Err("--data-dir must not be empty");
                }
                explicit_data_dir = Some(PathBuf::from(val));
            }
            _ if arg.starts_with("--media-quota-mib=") => {
                quota_bytes = Some(parse_media_quota_mib(&arg["--media-quota-mib=".len()..])?);
            }
            _ if arg.starts_with("--media-relay-limit=") => {
                media_relay_limit = Some(parse_media_relay_limit(
                    &arg["--media-relay-limit=".len()..],
                )?);
            }
            _ if arg.starts_with("--ui-port=") => {
                let val = &arg["--ui-port=".len()..];
                let port: u16 = val
                    .trim()
                    .parse()
                    .map_err(|_| "invalid numeric --ui-port")?;
                explicit_ui_port = Some(port);
            }
            _ if arg.starts_with("--listen-addr=") => {
                let val = &arg["--listen-addr=".len()..];
                listen_addr = val
                    .trim()
                    .parse::<SocketAddr>()
                    .map_err(|_| "invalid --listen-addr socket address")?;
            }
            _ if arg.starts_with("--relay=") => {
                let val = &arg["--relay=".len()..];
                if val.trim().is_empty() || val.contains('?') {
                    return Err("invalid --relay endpoint");
                }
                custom_relays.push(val.trim().to_string());
            }
            _ => return Err("unknown CLI flag; pass --help for usage"),
        }
    }

    if choose_vault && !open_window {
        return Err("--choose-vault requires desktop mode");
    }
    if expected_profile.is_some() && profile.is_none() {
        return Err("Choose one named profile with --profile NAME.");
    }
    let service_vault = if let Some(file) = service_vault_file {
        if open_window || !file.is_absolute() {
            return Err("--service-vault-file requires headless mode and an absolute file path");
        }
        read_headless_vault_selection(&file)
            .map_err(|_| "the selected service vault is unavailable or incomplete")?
    } else {
        None
    };
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let automatic_vault_search = explicit_data_dir.is_none()
        && service_vault.is_none()
        && profile.is_none()
        && env::var_os("WBG_DATA_DIR").is_none_or(|dir| dir.to_string_lossy().trim().is_empty());
    let mut config = if let Some(path) = service_vault {
        let mut config = DaemonConfig::new(path.as_path());
        config
            .select_existing_vault(path)
            .map_err(|_| "the selected service vault is unavailable or incomplete")?;
        config
    } else {
        DaemonConfig::with_discovered_vault(explicit_data_dir, profile.as_deref())
    };
    if let Some(expected) = expected_profile {
        check_named_profile(&mut config, expected)?;
        // Avoid reusing the ordinary desktop's browser origin.
        if explicit_ui_port.is_some_and(|port| port != 0) {
            return Err("Use an automatic browser port for a separate desktop account.");
        }
        explicit_ui_port = Some(0);
    }
    config.media_relay_limit = media_relay_limit;
    config.listen_addr = listen_addr;
    config.reconnect_saved_relays = !offline;
    config.automatic_relay_discovery = !(offline || no_relay_discovery);
    config.publish_public_handles = publish_public_handles;
    // The daemon uses the same switch for outbound pins and a non-local listener.
    config.allow_pinned_remote_relays =
        !offline && (allow_pinned_remote_relays || listen_addr.ip() == Ipv4Addr::LOCALHOST);
    if let Some(quota) = quota_bytes {
        config.media_quota_bytes = quota;
    }

    Ok(CliAction::Run(DesktopOptions {
        config,
        use_saved_media_quota: quota_bytes.is_none(),
        profile,
        expected_profile,
        choose_vault,
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        automatic_vault_search,
        explicit_ui_port,
        custom_relays,
        offline,
        open_window,
        keep_alive,
    }))
}

fn usage_text() -> &'static str {
    concat!(
        "Usage: wobbegong [OPTIONS]\n\n",
        "Launches the self-contained Wobbegong E2EE desktop app (embedded WBG0 daemon + UI).\n\n",
        "After unlock, Wobbegong reconnects to approved routers by default.\n\n",
        "Options:\n",
        "  --profile <NAME>          Isolated local account profile (e.g. --profile work)\n",
        "  --existing-profile        Linux: require a complete --profile vault\n",
        "  --new-profile             Linux: require an unused or empty --profile folder\n",
        "  --data-dir <DIR>          Override encrypted vault directory\n",
        "  --choose-vault            Pick an existing vault folder on Linux or Windows\n",
        "  --media-quota-mib <MiB>   Override the saved block limit (default: 256)\n",
        "  --media-relay-limit <0-32> Limit relays contacted per new attachment (default: all)\n",
        "  --relay <HOST:PORT#KEY>   Connect to an additional pinned router (repeatable)\n",
        "  --allow-pinned-remote-relays  Also allow a non-loopback --listen-addr\n",
        "  --offline                 Skip relay discovery and automatic bootstrap or saved-relay connections\n",
        "  --no-relay-discovery      Reconnect to saved relays without discovering additional endpoints\n",
        "  --publish-public-handles  Publish guessable user@domain identity and route cards\n",
        "  --ui-port <PORT>          Loopback 127.0.0.1 UI port (default: 18420 or auto)\n",
        "  --listen-addr <ADDR>      Overlay P2P listen address (default: 127.0.0.1:0)\n",
        "  --no-open, --headless     Do not open a browser window\n",
        "  --service-vault-file FILE Read an optional service vault selection in headless mode\n",
        "  --keep-alive              Keep embedded daemon running after closing desktop window\n",
        "  -h, --help                Print help\n",
        "  -V, --version             Print version\n"
    )
}

fn has_graphical_session() -> bool {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        true
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
    }
}

fn prepare_desktop_vault(opts: &mut DesktopOptions) -> std::result::Result<bool, &'static str> {
    if !opts.open_window {
        return Ok(true);
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if has_graphical_session() {
        let selection_required = opts.choose_vault || opts.config.requires_explicit_vault();
        if !selection_required
            && !(opts.automatic_vault_search && vault_picker::offer_search(&opts.config.data_dir))
        {
            return Ok(true);
        }
        match vault_picker::choose(opts.profile.as_deref()) {
            Ok(Some(path)) => {
                let remember = if opts.profile.is_none() {
                    match vault_picker::ask_to_remember() {
                        Ok(Some(vault_picker::OpenPreference::Remember)) => true,
                        Ok(Some(vault_picker::OpenPreference::Once)) => false,
                        Ok(None) => return Ok(!selection_required),
                        Err(_) => {
                            vault_picker::warn_vault_not_remembered();
                            false
                        }
                    }
                } else {
                    false
                };
                opts.config
                    .select_existing_vault(path)
                    .map_err(|_| "the chosen folder no longer contains a complete vault")?;
                if remember && wbg_daemon::remember_default_vault(&opts.config.data_dir).is_err() {
                    vault_picker::warn_vault_not_remembered();
                }
                return Ok(true);
            }
            Ok(None) => return Ok(!selection_required),
            Err(_) if !opts.choose_vault => return Ok(true),
            Err(_) => {}
        }
    }
    if opts.choose_vault {
        #[cfg(target_os = "linux")]
        return Err(
            "the vault picker needs Zenity and a Linux desktop session. You can use --data-dir instead",
        );
        #[cfg(target_os = "windows")]
        return Err(
            "the vault picker needs Windows PowerShell and an interactive desktop session. You can use --data-dir instead",
        );
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        return Err("use --data-dir to select an existing vault on this platform");
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn firefox_uses_snap() -> bool {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

    // Ubuntu ships a launcher script in /usr/bin ahead of /snap/bin.
    // A native Firefox earlier on PATH should keep the usual /tmp handoff.
    let snap = Path::new("/snap/bin/firefox");
    if !snap.is_file() {
        return false;
    }
    let Some(program) = env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join("firefox"))
        .find(|path| {
            path.metadata()
                .is_ok_and(|info| info.is_file() && info.permissions().mode() & 0o111 != 0)
        })
    else {
        return false;
    };
    if program == snap
        || program.canonicalize().is_ok_and(|target| {
            snap.canonicalize()
                .is_ok_and(|snap_target| target == snap_target)
        })
    {
        return true;
    }
    if program != Path::new("/usr/bin/firefox") && program != Path::new("/bin/firefox") {
        return false;
    }
    let mut wrapper = String::new();
    std::fs::File::open(program)
        .and_then(|file| file.take(4096).read_to_string(&mut wrapper))
        .is_ok()
        && wrapper.starts_with("#!")
        && (wrapper.contains("/snap/bin/firefox") || wrapper.contains("snap run firefox"))
}

fn try_launch_desktop_window(
    ui_url: &str,
    data_dir: &Path,
    handle: &DaemonHandle,
    private_window: bool,
) -> Option<Child> {
    if !has_graphical_session() {
        return None;
    }

    #[cfg(not(target_os = "linux"))]
    let _ = (data_dir, handle, private_window);

    #[cfg(target_os = "linux")]
    {
        let window_profile_dir = data_dir.join("ui-window");
        let private_url = handle.desktop_launch_url().ok();
        let launch_url = private_url.as_deref().unwrap_or(ui_url);
        let app_arg = format!("--app={launch_url}");
        let mut profile_arg = std::ffi::OsString::from("--user-data-dir=");
        profile_arg.push(window_profile_dir);
        for candidate in [
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
            "brave-browser",
        ] {
            if let Ok(child) = Command::new(candidate)
                .arg(&app_arg)
                .arg(&profile_arg)
                .arg("--no-first-run")
                .arg("--no-default-browser-check")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                return Some(child);
            }
        }
        let firefox_url = if firefox_uses_snap() {
            handle.firefox_snap_launch_url().ok()
        } else {
            private_url
        };
        let window = if private_window {
            "--private-window"
        } else {
            "--new-window"
        };
        if Command::new("firefox")
            .args([window, firefox_url.as_deref().unwrap_or(ui_url)])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
        {
            return None;
        }
        if private_window {
            eprintln!(
                "No private app window opened. Use a separate browser profile and pair at the local address above."
            );
            return None;
        }
        let _ = Command::new("xdg-open")
            .arg(ui_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        None
    }

    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open")
            .arg(ui_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        None
    }

    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd")
            .args(["/C", "start", "", ui_url])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        None
    }
}

fn spawn_window_exit_monitor(mut child: Child, min_lifetime: Duration, notify: Arc<Notify>) {
    std::thread::spawn(move || {
        let spawned_at = Instant::now();
        let _ = child.wait();
        if spawned_at.elapsed() >= min_lifetime {
            notify.notify_one();
        }
    });
}

async fn bind_ui_with_fallback(
    handle: &mut DaemonHandle,
    explicit_ui_port: Option<u16>,
) -> wbg_daemon::Result<SocketAddr> {
    async fn bind(handle: &mut DaemonHandle, port: u16) -> wbg_daemon::Result<SocketAddr> {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        handle.spawn_ui_gateway(addr).await
    }

    if let Some(port) = explicit_ui_port {
        return bind(handle, port).await;
    }
    if let Ok(bound) = bind(handle, DEFAULT_DESKTOP_UI_PORT).await {
        return Ok(bound);
    }
    bind(handle, 0).await
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> ExitCode {
    let parsed = match parse_cli_args(env::args().skip(1)) {
        Ok(action) => action,
        Err(msg) => {
            eprintln!("wobbegong error: {msg}");
            return ExitCode::from(2);
        }
    };

    match parsed {
        CliAction::Help => {
            print!("{}", usage_text());
            ExitCode::SUCCESS
        }
        CliAction::Version => {
            println!("wobbegong {}", wbg_daemon::build_version_label());
            ExitCode::SUCCESS
        }
        CliAction::Run(mut opts) => {
            match prepare_desktop_vault(&mut opts) {
                Ok(true) => {}
                Ok(false) => return ExitCode::SUCCESS,
                Err(message) => {
                    eprintln!("wobbegong error: {message}");
                    return ExitCode::from(1);
                }
            }
            let mut cfg = opts.config;
            let open_window = opts.open_window && has_graphical_session();
            if let Some(error) = cfg.vault_selection_error() {
                eprintln!(
                    "wobbegong error: {error} Choose a vault with --choose-vault or --data-dir."
                );
                return ExitCode::from(2);
            }
            if opts.use_saved_media_quota && cfg.load_saved_media_quota().is_err() {
                eprintln!(
                    "wobbegong error: saved media limit is invalid or unreadable. Run wbg media limit default for this directory."
                );
                return ExitCode::from(2);
            }
            if !opts.offline && !opts.custom_relays.is_empty() {
                let mut combined = opts.custom_relays;
                for default_relay in cfg.bootstrap_relays {
                    if !combined.iter().any(|r| r == &default_relay) {
                        combined.push(default_relay);
                    }
                }
                cfg.bootstrap_relays = combined;
            }
            let data_dir = cfg.data_dir.clone();

            let mut handle = match DaemonHandle::spawn(cfg).await {
                Ok(handle) => handle,
                Err(err @ DaemonError::DataDirInUse) => {
                    eprintln!(
                        "wobbegong error: {err}. Stop it before restarting, or run wbg ui url and wbg ui access-code with the same vault options to pair."
                    );
                    return ExitCode::from(1);
                }
                Err(err @ DaemonError::ProfileRoleConflict) => {
                    eprintln!("wobbegong error: {err}");
                    return ExitCode::from(1);
                }
                Err(err @ DaemonError::InvalidVaultLock) => {
                    eprintln!("wobbegong error: {err}. Check the selected vault directory.");
                    return ExitCode::from(1);
                }
                Err(DaemonError::RemoteTransportDisabled) => {
                    eprintln!(
                        "wobbegong error: use HOST:PORT#KEY for a remote --relay or approve the router in Settings. Keep --listen-addr on 127.0.0.1 unless explicitly allowing a network listener."
                    );
                    return ExitCode::from(1);
                }
                Err(_) => {
                    eprintln!("wobbegong error: failed to initialize local E2EE node");
                    return ExitCode::from(1);
                }
            };

            // Recheck after the daemon has acquired the profile directory lock.
            if opts
                .expected_profile
                .is_some_and(|expected| DaemonConfig::new(&data_dir).vault_status() != expected)
            {
                eprintln!("wobbegong error: the selected profile changed. Check wbg vault list.");
                handle.shutdown().await;
                return ExitCode::from(1);
            }
            let Ok(ui_addr) = bind_ui_with_fallback(&mut handle, opts.explicit_ui_port).await
            else {
                eprintln!("wobbegong error: failed to bind 127.0.0.1 UI gateway");
                handle.shutdown().await;
                return ExitCode::from(1);
            };

            let ui_url = format!("http://{ui_addr}/");
            #[cfg(target_os = "linux")]
            if systemd::notify_ready(&ui_url).is_err() {
                eprintln!("wobbegong error: failed to report readiness to systemd");
                handle.shutdown().await;
                return ExitCode::from(1);
            }

            let profile = opts
                .profile
                .as_deref()
                .filter(|_| opts.expected_profile.is_none() || io::stdout().is_terminal())
                .map(|name| format!(" (requested profile: {name})"))
                .unwrap_or_default();
            println!("Wobbegong E2EE ready at {ui_url}{profile} — press Ctrl+C to lock and exit.");
            if !cfg!(target_os = "linux")
                && open_window
                && io::stdout().is_terminal()
                && let Ok(code) = handle.issue_browser_access_code()
            {
                println!("Browser access code: {}", code.as_str());
            } else {
                println!(
                    "If prompted, run wbg ui access-code with the same vault options in another terminal."
                );
            }

            let window_closed = Arc::new(Notify::new());
            if open_window
                && let Some(child) = try_launch_desktop_window(
                    &ui_url,
                    &data_dir,
                    &handle,
                    opts.expected_profile.is_some(),
                )
                && !opts.keep_alive
            {
                spawn_window_exit_monitor(
                    child,
                    MIN_LIVE_WINDOW_LIFETIME,
                    Arc::clone(&window_closed),
                );
            }

            let exit = tokio::select! {
                () = wait_for_shutdown_signal() => ExitCode::SUCCESS,
                () = window_closed.notified() => ExitCode::SUCCESS,
                code = automatic_restart::wait(&handle, "headless", "/usr/bin/wobbegong"),
                    if !opts.open_window => code,
            };
            handle.shutdown().await;
            exit
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_keep_alive_defaults_false_and_sets_true() {
        let Ok(CliAction::Run(default_opts)) = parse_cli_args(Vec::<String>::new()) else {
            panic!("expected default Run options");
        };
        assert!(!default_opts.keep_alive);
        assert!(default_opts.open_window);
        assert!(default_opts.config.reconnect_saved_relays);
        assert!(default_opts.config.automatic_relay_discovery);
        assert!(!default_opts.config.publish_public_handles);
        assert!(default_opts.config.allow_pinned_remote_relays);
        assert_eq!(default_opts.config.listen_addr.ip(), Ipv4Addr::LOCALHOST);

        let Ok(CliAction::Run(profile_opts)) = parse_cli_args(["--profile=work".to_string()])
        else {
            panic!("expected named profile");
        };
        assert!(profile_opts.config.allow_pinned_remote_relays);

        let Ok(CliAction::Run(listen_opts)) =
            parse_cli_args(["--listen-addr=0.0.0.0:0".to_string()])
        else {
            panic!("expected explicit listener");
        };
        assert!(!listen_opts.config.allow_pinned_remote_relays);

        let Ok(CliAction::Run(pinned_opts)) =
            parse_cli_args(["--allow-pinned-remote-relays".to_string()])
        else {
            panic!("expected legacy pinned relay option");
        };
        assert!(pinned_opts.config.allow_pinned_remote_relays);

        let Ok(CliAction::Run(public_opts)) =
            parse_cli_args(["--publish-public-handles".to_string()])
        else {
            panic!("expected public handle opt-in");
        };
        assert!(public_opts.config.publish_public_handles);

        let Ok(CliAction::Run(keep_opts)) = parse_cli_args(vec![
            "--keep-alive".to_string(),
            "--no-open".to_string(),
            "--relay".to_string(),
            "thedead.dog".to_string(),
        ]) else {
            panic!("expected Run options with --keep-alive");
        };
        assert!(keep_opts.keep_alive);
        assert!(!keep_opts.open_window);
        assert_eq!(keep_opts.custom_relays, vec!["thedead.dog".to_string()]);

        let Ok(CliAction::Run(offline_opts)) = parse_cli_args(vec!["--offline".to_string()]) else {
            panic!("expected offline Run options");
        };
        assert!(!offline_opts.config.reconnect_saved_relays);
        assert!(!offline_opts.config.automatic_relay_discovery);
        assert!(!offline_opts.config.allow_pinned_remote_relays);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn window_exit_monitor_distinguishes_instant_shim_from_live_window() {
        // Instant shim exit (< min_lifetime) MUST NOT trigger auto-lock shutdown.
        let notify_shim = Arc::new(Notify::new());
        let shim_child = Command::new("true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn true");
        spawn_window_exit_monitor(shim_child, Duration::from_secs(3), Arc::clone(&notify_shim));
        let shim_fired =
            tokio::time::timeout(Duration::from_millis(120), notify_shim.notified()).await;
        assert!(shim_fired.is_err());

        // Live window exit (>= min_lifetime) MUST signal clean auto-lock shutdown.
        let notify_live = Arc::new(Notify::new());
        let live_child = Command::new("sh")
            .args(["-c", "sleep 0.08"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        spawn_window_exit_monitor(
            live_child,
            Duration::from_millis(40),
            Arc::clone(&notify_live),
        );
        tokio::time::timeout(Duration::from_secs(2), notify_live.notified())
            .await
            .expect("live window close must notify shutdown");
    }
}
