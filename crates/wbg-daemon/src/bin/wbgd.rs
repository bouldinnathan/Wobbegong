//! `wbgd` — Wobbegong E2EE headless node daemon entrypoint.
//!
//! Spawns the `WBG0` sealed overlay transport, zero-knowledge DHT & isolated `BlockStore`
//! RPC handlers, background outbox/sync workers, and capability-gated `127.0.0.1` HTTP/1.1 IPC
//! server (`<data-dir>/daemon-ipc.json`).

#![forbid(unsafe_code)]

use std::env;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use wbg_daemon::{
    DaemonConfig, DaemonError, DaemonHandle, config::RouterMailboxMode, parse_media_quota_mib,
    parse_media_relay_limit, parse_strict_loopback_ipc_addr, parse_vault_profile,
};
use wbg_overlay::node::is_relay_advertise_addr;
use wbg_overlay::onion::parse_peer_spec;

#[path = "wobbegong/automatic_restart.rs"]
mod automatic_restart;

#[cfg(target_os = "linux")]
#[path = "wobbegong/systemd.rs"]
mod systemd;

enum CliAction {
    Help,
    Version,
    Run(DaemonConfig, Vec<(String, [u8; 32])>),
    CheckRouter,
}

fn parse_cli_args<I>(args: I) -> std::result::Result<CliAction, &'static str>
where
    I: IntoIterator<Item = String>,
{
    let mut data_dir = None;
    let mut profile = None;
    let mut quota_bytes = None;
    let mut media_relay_limit = None;
    let mut listen_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let mut overlay_interface = None;
    let mut relay_advertise_addr = None;
    let mut ipc_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let mut relay_enabled = false;
    let mut retention_hours = None;
    let mut local_reserve = None;
    let mut bootstrap_relays: Vec<String> = Vec::new();
    let mut offline = false;
    let mut no_relay_discovery = false;
    let mut notify_first_router = false;
    let mut publish_public_handles = false;
    let mut allow_pinned_remote_relays = false;
    let mut managed_router = false;
    let mut allow_mailbox_checks = false;
    let mut allow_mailbox_copies = false;
    let mut check_router = false;

    let is_selector = |arg: &str| matches!(arg.split('=').next(), Some("--profile" | "--data-dir"));
    let mut iter = args.into_iter().peekable();
    while let Some(arg) = iter.next() {
        if matches!(
            arg.as_str(),
            "--profile" | "--data-dir" | "--overlay-interface" | "--bootstrap-relay"
        ) && iter.peek().is_some_and(|next| {
            matches!(
                next.as_str(),
                "--allow-mailbox-checks" | "--allow-mailbox-copies"
            )
        }) {
            return Err("Missing option value before mailbox permission.");
        }
        if is_selector(&arg)
            && (profile.is_some()
                || data_dir.is_some()
                || iter.peek().is_some_and(|next| is_selector(next)))
        {
            return Err("Choose one vault. Use --profile or --data-dir once.");
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--relay" => {
                relay_enabled = true;
            }
            "--managed-router" => managed_router = true,
            "--allow-mailbox-checks" => {
                if allow_mailbox_checks {
                    return Err("Specify --allow-mailbox-checks only once.");
                }
                allow_mailbox_checks = true;
            }
            "--allow-mailbox-copies" => {
                if allow_mailbox_copies {
                    return Err("Specify --allow-mailbox-copies only once.");
                }
                allow_mailbox_copies = true;
            }
            "--notify-first-router" => notify_first_router = true,
            "--check-router-config" => check_router = true,
            "--relay-retention-hours" => {
                let value = iter
                    .next()
                    .ok_or("missing value for --relay-retention-hours")?;
                retention_hours = Some(parse_retention_hours(&value)?);
            }
            "--relay-local-reserve-mib" => {
                let value = iter
                    .next()
                    .ok_or("missing value for --relay-local-reserve-mib")?;
                local_reserve = Some(parse_relay_local_reserve(&value)?);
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
            "--bootstrap-relay" => {
                let val = iter.next().ok_or("missing value for --bootstrap-relay")?;
                if val.trim().is_empty() || val.contains('?') {
                    return Err("invalid --bootstrap-relay value");
                }
                bootstrap_relays.push(val.trim().to_string());
            }
            "--data-dir" => {
                let val = iter.next().ok_or("missing value for --data-dir")?;
                if val.trim().is_empty() {
                    return Err("--data-dir must not be empty");
                }
                data_dir = Some(PathBuf::from(val));
            }
            "--profile" => {
                let val = iter.next().ok_or("missing value for --profile")?;
                profile = Some(parse_vault_profile(&val)?);
            }
            "--media-quota-mib" => {
                let value = iter.next().ok_or("missing value for --media-quota-mib")?;
                quota_bytes = Some(parse_media_quota_mib(&value)?);
            }
            "--media-relay-limit" => {
                let value = iter.next().ok_or("missing value for --media-relay-limit")?;
                media_relay_limit = Some(parse_media_relay_limit(&value)?);
            }
            "--listen-addr" => {
                let val = iter.next().ok_or("missing value for --listen-addr")?;
                listen_addr = val
                    .trim()
                    .parse::<SocketAddr>()
                    .map_err(|_| "invalid --listen-addr socket address")?;
            }
            "--overlay-interface" => {
                overlay_interface =
                    Some(iter.next().ok_or("missing value for --overlay-interface")?);
            }
            "--relay-advertise-addr" => {
                let val = iter
                    .next()
                    .ok_or("missing value for --relay-advertise-addr")?;
                relay_advertise_addr = Some(parse_relay_advertise_addr(&val)?);
            }
            "--ipc-addr" => {
                let val = iter.next().ok_or("missing value for --ipc-addr")?;
                ipc_addr = parse_strict_loopback_ipc_addr(&val).map_err(
                    |_| "refusing non-loopback --ipc-addr; strictly 127.0.0.1:<port> is required",
                )?;
            }
            _ if arg.starts_with("--data-dir=") => {
                let val = &arg["--data-dir=".len()..];
                if val.trim().is_empty() {
                    return Err("--data-dir must not be empty");
                }
                data_dir = Some(PathBuf::from(val));
            }
            _ if arg.starts_with("--profile=") => {
                profile = Some(parse_vault_profile(&arg["--profile=".len()..])?);
            }
            _ if arg.starts_with("--media-quota-mib=") => {
                quota_bytes = Some(parse_media_quota_mib(&arg["--media-quota-mib=".len()..])?);
            }
            _ if arg.starts_with("--media-relay-limit=") => {
                media_relay_limit = Some(parse_media_relay_limit(
                    &arg["--media-relay-limit=".len()..],
                )?);
            }
            _ if arg.starts_with("--relay-retention-hours=") => {
                retention_hours = Some(parse_retention_hours(
                    &arg["--relay-retention-hours=".len()..],
                )?);
            }
            _ if arg.starts_with("--relay-local-reserve-mib=") => {
                local_reserve = Some(parse_relay_local_reserve(
                    &arg["--relay-local-reserve-mib=".len()..],
                )?);
            }
            _ if arg.starts_with("--listen-addr=") => {
                let val = &arg["--listen-addr=".len()..];
                listen_addr = val
                    .trim()
                    .parse::<SocketAddr>()
                    .map_err(|_| "invalid --listen-addr socket address")?;
            }
            _ if arg.starts_with("--overlay-interface=") => {
                overlay_interface = Some(arg["--overlay-interface=".len()..].to_owned());
            }
            _ if arg.starts_with("--relay-advertise-addr=") => {
                relay_advertise_addr = Some(parse_relay_advertise_addr(
                    &arg["--relay-advertise-addr=".len()..],
                )?);
            }
            _ if arg.starts_with("--ipc-addr=") => {
                let val = &arg["--ipc-addr=".len()..];
                ipc_addr = parse_strict_loopback_ipc_addr(val).map_err(
                    |_| "refusing non-loopback --ipc-addr; strictly 127.0.0.1:<port> is required",
                )?;
            }
            _ if arg.starts_with("--bootstrap-relay=") => {
                let val = &arg["--bootstrap-relay=".len()..];
                if val.trim().is_empty() || val.contains('?') {
                    return Err("invalid --bootstrap-relay value");
                }
                bootstrap_relays.push(val.trim().to_string());
            }
            _ => return Err("unknown CLI flag; pass --help for usage"),
        }
    }

    if allow_mailbox_copies && !managed_router {
        return Err("--allow-mailbox-copies requires --managed-router");
    }
    if allow_mailbox_checks && !managed_router {
        return Err("--allow-mailbox-checks requires --managed-router");
    }
    if check_router && !managed_router {
        return Err("--check-router-config requires --managed-router");
    }
    let private_router_directory = bootstrap_relays.iter().any(|value| value == "directory");
    if notify_first_router && !private_router_directory {
        return Err("--notify-first-router requires --bootstrap-relay directory");
    }
    if private_router_directory && (!managed_router || bootstrap_relays.len() != 1) {
        return Err(
            "--bootstrap-relay directory requires --managed-router and no other bootstrap option",
        );
    }
    // A first router can answer LAN queries without seeking an upstream.
    let advertise_on_lan = managed_router && !no_relay_discovery && !private_router_directory;
    if managed_router {
        if data_dir.as_ref().is_none_or(|path| !path.is_absolute()) || profile.is_some() {
            return Err("a managed router requires its own absolute --data-dir");
        }
        if !relay_enabled || !allow_pinned_remote_relays || offline || publish_public_handles {
            return Err("a managed router requires pinned relay mode without handle publication");
        }
        if !is_relay_advertise_addr(listen_addr) {
            return Err("a managed router requires an explicit numeric listen address and port");
        }
        if private_router_directory
            || matches!(bootstrap_relays.as_slice(), [choice] if choice == "none")
        {
            // Neither a standalone router nor one managed by the directory
            // worker should maintain a CLI pin or discover peers from gossip.
            bootstrap_relays.clear();
            no_relay_discovery = true;
        } else if bootstrap_relays.len() != 1 {
            return Err(
                "a managed router needs one --bootstrap-relay choice (HOST:PORT#KEY, none or directory)",
            );
        }
    }
    let mut router_pins = Vec::new();
    if relay_enabled && !offline {
        for pin in &bootstrap_relays {
            let Ok((_, Some(key))) = parse_peer_spec(pin) else {
                return Err(
                    "Use --bootstrap-relay HOST:PORT#KEY for another Wobbegong router. To run alone, use --bootstrap-relay none with --managed-router or omit --bootstrap-relay with plain --relay.",
                );
            };
            if !router_pins.iter().any(|(known, _)| known == pin) {
                router_pins.push((pin.clone(), key));
            }
        }
    }

    let mut cfg = if relay_enabled {
        if profile.is_some() || publish_public_handles {
            return Err("--relay cannot use --profile or --publish-public-handles");
        }
        // Never use WBG_DATA_DIR, a remembered vault or account discovery
        // for a router. Managed routers already require an explicit path.
        let directory = data_dir
            .or_else(wbg_daemon::config::default_router_directory)
            .ok_or("Use --data-dir to select your router's state directory.")?;
        DaemonConfig::new(directory)
    } else {
        DaemonConfig::with_discovered_vault(data_dir, profile.as_deref())
    };
    cfg.media_relay_limit = media_relay_limit;
    cfg.listen_addr = listen_addr;
    cfg.overlay_interface = overlay_interface;
    cfg.ipc_addr = ipc_addr;
    cfg.relay_enabled = relay_enabled;
    cfg.managed_router = managed_router;
    cfg.allow_mailbox_checks = allow_mailbox_checks || allow_mailbox_copies;
    cfg.allow_mailbox_copies = allow_mailbox_copies;
    if managed_router {
        if allow_mailbox_checks && allow_mailbox_copies {
            return Err("Choose one mailbox flag. --allow-mailbox-copies already includes checks.");
        }
        if let Some(saved) = RouterMailboxMode::load(&cfg.data_dir).map_err(|_| {
            "Cannot load the router mailbox setting. Check permissions or run wbg router mailbox off."
        })? {
            if cfg.allow_mailbox_checks && cfg.mailbox_background_mode() != saved {
                return Err("The startup mailbox flag conflicts with the saved setting. Remove the flag and restart to use the saved setting.");
            }
            cfg.allow_mailbox_checks = saved != RouterMailboxMode::Off;
            cfg.allow_mailbox_copies = saved == RouterMailboxMode::Copies;
        }
    }
    cfg.private_router_directory = private_router_directory;
    cfg.notify_first_router = notify_first_router;
    cfg.advertise_on_lan = advertise_on_lan;
    if relay_advertise_addr.is_some() && !relay_enabled {
        return Err("--relay-advertise-addr requires --relay");
    }
    cfg.relay_advertise_addr = relay_advertise_addr;
    if retention_hours.is_some() && !relay_enabled {
        return Err("--relay-retention-hours requires --relay");
    }
    cfg.relay_retention_hours = retention_hours;
    cfg.reconnect_saved_relays = !offline && !relay_enabled;
    cfg.automatic_relay_discovery = !(offline || no_relay_discovery);
    cfg.publish_public_handles = publish_public_handles;
    cfg.allow_pinned_remote_relays = allow_pinned_remote_relays;
    if let Some(quota) = quota_bytes {
        cfg.media_quota_bytes = quota;
    }
    if !offline {
        cfg.bootstrap_relays = bootstrap_relays;
    }
    if cfg.allow_mailbox_checks && !cfg.mailbox_background_eligible() {
        return Err(
            "Background mail needs private or loopback listening and advertised addresses. Use wbg router mailbox off and remove any mailbox flags before switching to a public address.",
        );
    }
    cfg.validate().map_err(|err| match err {
        DaemonError::InvalidInput(_) if private_router_directory => {
            "--bootstrap-relay directory requires private IPv4 addresses and nonzero ports for --listen-addr and any --relay-advertise-addr"
        }
        DaemonError::RemoteTransportDisabled if cfg.overlay_interface.is_some() => {
            "--overlay-interface requires Linux and an experimental-remote disposable-test build"
        }
        DaemonError::RemoteTransportDisabled if cfg.allow_pinned_remote_relays => {
            "non-loopback --bootstrap-relay requires an explicit #KEY pin when --allow-pinned-remote-relays is enabled"
        }
        DaemonError::RemoteTransportDisabled => {
            "remote overlay requires --allow-pinned-remote-relays with #KEY-pinned relays (or an experimental-remote disposable-test build)"
        }
        _ => "refusing non-loopback --ipc-addr; strictly 127.0.0.1:<port> is required",
    })?;
    if managed_router {
        let limits = wbg_daemon::config::RouterLimits::load(&cfg.data_dir).map_err(
            |_| "Cannot load router limits. Check the saved file or run wbg router limits default.",
        )?;
        cfg.media_quota_bytes = quota_bytes.unwrap_or(u64::from(limits.media_mib) * 1024 * 1024);
        cfg.relay_retention_hours =
            retention_hours.or(std::num::NonZeroU32::new(limits.retention_hours));
        cfg.relay_forward_kib_s = limits.forward_kib_s;
        cfg.relay_serve_kib_s = limits.serve_kib_s;
        local_reserve =
            Some(local_reserve.unwrap_or(u64::from(limits.local_reserve_mib) * 1024 * 1024));
    } else if quota_bytes.is_none() && !cfg.requires_explicit_vault() {
        cfg.load_saved_media_quota().map_err(|_| {
            "saved media limit is invalid or unreadable. Run wbg media limit default for this directory."
        })?;
    }
    if let Some(bytes) = local_reserve {
        if !relay_enabled {
            return Err("--relay-local-reserve-mib requires --relay");
        }
        if bytes > cfg.media_quota_bytes {
            return Err("--relay-local-reserve-mib exceeds the media quota");
        }
        cfg.relay_local_reserve_bytes = bytes;
    }
    Ok(if check_router {
        CliAction::CheckRouter
    } else {
        CliAction::Run(cfg, router_pins)
    })
}

fn parse_relay_advertise_addr(value: &str) -> std::result::Result<SocketAddr, &'static str> {
    value
        .parse::<SocketAddr>()
        .ok()
        .filter(|addr| is_relay_advertise_addr(*addr))
        .ok_or("--relay-advertise-addr requires a numeric unicast IP and nonzero port")
}

fn parse_retention_hours(value: &str) -> std::result::Result<std::num::NonZeroU32, &'static str> {
    value
        .parse()
        .map_err(|_| "--relay-retention-hours requires a positive whole number")
}

fn parse_relay_local_reserve(value: &str) -> std::result::Result<u64, &'static str> {
    parse_media_quota_mib(value)
        .map_err(|_| "--relay-local-reserve-mib requires a positive whole number of MiB")
}

fn usage_text() -> &'static str {
    concat!(
        "Usage: wbgd [OPTIONS]\n\n",
        "Options:\n",
        "  --data-dir <DIR>              Node state directory\n",
        "  --profile <NAME>              Named local account profile (client only)\n",
        "  --media-quota-mib <MiB>       Override the saved block limit (default: 256)\n",
        "  --media-relay-limit <0-32>   Limit relays contacted per new attachment (default: all)\n",
        "  --listen-addr <HOST:PORT>     Overlay P2P listen address (default: 127.0.0.1:0)\n",
        "  --overlay-interface <NAME>  Bind experimental Linux TCP overlay to a network interface\n",
        "  --ipc-addr <127.0.0.1:PORT>   Loopback HTTP/1.1 IPC bind address (default: 127.0.0.1:0)\n",
        "  --relay                       Run a router without a chat vault or account\n",
        "    Use a separate --data-dir or the default $XDG_STATE_HOME/wobbegong-router\n",
        "    (normally ~/.local/state/wobbegong-router).\n",
        "  --managed-router              Requires --relay and an absolute --data-dir\n",
        "                                Reads wbg router limits (64 MiB and 24 h by default)\n",
        "    Without saved limits, Linux suggests separate forwarding and serving rates at startup.\n",
        "    Each is 128 KiB/s on battery or a slow link, 256 when uncertain, up to 1024\n",
        "    on external power with a fast local link. No Internet speed test is run.\n",
        "    Choose one --bootstrap-relay value (HOST:PORT#KEY, none or directory).\n",
        "  --allow-mailbox-checks        Allow authenticated checks for waiting mail (off by default)\n",
        "  --allow-mailbox-copies        Also allow a device to copy up to 120 KiB of its sealed mail\n",
        "    Requires --managed-router on loopback or a trusted private LAN or VPN. Keep the port private.\n",
        "  --bootstrap-relay none        Start the first managed router without an upstream\n",
        "  --bootstrap-relay directory   Use only the signed private list in --data-dir, with private IPv4 addresses and no LAN discovery\n",
        "  --notify-first-router         Print a one-time notice when the first directory router connects\n",
        "  --check-router-config         Validate managed router arguments without starting it\n",
        "  --relay-advertise-addr <IP:PORT>  Advertise a forwarded endpoint in an experimental relay build\n",
        "  --relay-retention-hours <N>   Expire new opaque copies after N hours (requires --relay)\n",
        "  --relay-local-reserve-mib <MiB>  Keep this much router media quota free (requires --relay)\n",
        "  --bootstrap-relay <ADDR>      Connect and reconnect to an upstream (repeatable)\n",
        "    With --relay use HOST:PORT#KEY for each upstream, or omit it to run alone.\n",
        "  --allow-pinned-remote-relays  Allow non-loopback overlay and explicitly #KEY-pinned remote relays\n",
        "  --offline                     Skip relay discovery and automatic bootstrap or saved-relay connections\n",
        "  --no-relay-discovery          Disable discovery and managed-router LAN replies, keep saved relays\n",
        "  --publish-public-handles      Publish guessable user@domain identity and route cards (client only)\n",
        "  -h, --help                    Print help\n",
        "  -V, --version                 Print version\n"
    )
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

async fn maintain_router_connection(handle: &DaemonHandle, pin: &str, key: [u8; 32]) {
    let overlay = handle.overlay();
    let mut timer = tokio::time::interval(Duration::from_secs(15));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        timer.tick().await;
        if overlay
            .relay_peers()
            .await
            .iter()
            .any(|hop| hop.hop_pk == key)
        {
            continue;
        }
        if let Ok(peer) = overlay.connect_relay(pin).await {
            overlay
                .keep_relay_for_reconnect(&peer.addr, peer.hop_x25519_pk)
                .await;
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let parsed = match parse_cli_args(env::args().skip(1)) {
        Ok(action) => action,
        Err(msg) => {
            eprintln!("wbgd error: {msg}");
            return ExitCode::from(2);
        }
    };

    match parsed {
        CliAction::Help => {
            print!("{}", usage_text());
            ExitCode::SUCCESS
        }
        CliAction::Version => {
            println!("wbgd {}", wbg_daemon::build_version_label());
            ExitCode::SUCCESS
        }
        CliAction::CheckRouter => ExitCode::SUCCESS,
        CliAction::Run(config, pins) => {
            let managed = config.managed_router;
            if let Some(error) = config.vault_selection_error() {
                eprintln!("wbgd error: {error}");
                return ExitCode::from(2);
            }
            let handle = match DaemonHandle::spawn(config).await {
                Ok(handle) => handle,
                Err(err @ DaemonError::DataDirInUse) => {
                    eprintln!("wbgd error: {err}. Stop it before starting this instance.");
                    return ExitCode::from(1);
                }
                Err(err @ DaemonError::InvalidVaultLock) => {
                    eprintln!("wbgd error: {err}. Check the selected vault directory.");
                    return ExitCode::from(1);
                }
                Err(
                    err @ (DaemonError::InvalidMeshAccess
                    | DaemonError::ProfileRoleConflict
                    | DaemonError::InvalidRouterStore
                    | DaemonError::InvalidRouterMailbox
                    | DaemonError::InvalidHopKey),
                ) => {
                    eprintln!("wbgd error: {err}");
                    return ExitCode::from(1);
                }
                Err(DaemonError::Overlay(wbg_overlay::OverlayError::Transport(
                    reason @ ("tcp interface bind failed" | "invalid TCP interface name"),
                ))) => {
                    eprintln!("wbgd error: {reason}");
                    return ExitCode::from(1);
                }
                Err(_) => {
                    eprintln!("wbgd error: failed to initialize daemon");
                    return ExitCode::from(1);
                }
            };
            #[cfg(target_os = "linux")]
            if managed
                && systemd::notify_ready("Router listening for pinned overlay traffic").is_err()
            {
                eprintln!("wbgd error: failed to report router readiness to systemd");
                handle.shutdown().await;
                return ExitCode::from(1);
            }
            let connections = pins
                .iter()
                .map(|(pin, key)| maintain_router_connection(&handle, pin, *key));
            let exit = tokio::select! {
                _ = futures_util::future::join_all(connections), if !pins.is_empty() => ExitCode::SUCCESS,
                () = wait_for_shutdown_signal() => ExitCode::SUCCESS,
                code = automatic_restart::wait(&handle, "router", "/usr/bin/wbgd"), if managed => code,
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
    fn local_reserve_requires_relay_and_fits_saved_quota() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::File::create(dir.path().join("daemon.lock")).unwrap();
        wbg_daemon::write_saved_media_limit(dir.path(), std::num::NonZeroU32::new(48)).unwrap();
        let data_dir = format!("--data-dir={}", dir.path().display());
        assert_eq!(
            parse_cli_args([data_dir.clone(), "--relay-local-reserve-mib=48".into()]).err(),
            Some("--relay-local-reserve-mib requires --relay")
        );
        assert_eq!(
            parse_cli_args([
                data_dir.clone(),
                "--relay".into(),
                "--relay-local-reserve-mib=49".into()
            ])
            .err(),
            Some("--relay-local-reserve-mib exceeds the media quota")
        );
        let Ok(CliAction::Run(config, _)) = parse_cli_args([
            data_dir,
            "--relay".into(),
            "--relay-local-reserve-mib".into(),
            "48".into(),
        ]) else {
            panic!("expected a valid relay reserve");
        };
        assert_eq!(config.media_quota_bytes, 48 * 1024 * 1024);
        assert_eq!(config.relay_local_reserve_bytes, config.media_quota_bytes);
        assert_eq!(config.data_dir, dir.path());
        assert!(!config.reconnect_saved_relays);
        for option in ["--profile=personal", "--publish-public-handles"] {
            assert!(parse_cli_args(["--relay".into(), option.into()]).is_err());
        }
        // An explicit quota keeps this parser check independent of any
        // existing media preferences in the user's router directory.
        let parsed = parse_cli_args(["--relay".into(), "--media-quota-mib=64".into()]);
        if let Some(directory) = wbg_daemon::config::default_router_directory() {
            assert!(matches!(parsed, Ok(CliAction::Run(cfg, _)) if cfg.data_dir == directory));
        } else {
            assert!(parsed.is_err());
        }
    }

    #[test]
    fn offline_disables_automatic_relay_connections() {
        let Ok(CliAction::Run(connected, _)) = parse_cli_args(Vec::<String>::new()) else {
            panic!("expected default configuration");
        };
        assert!(connected.reconnect_saved_relays);
        assert!(connected.automatic_relay_discovery);
        assert!(!connected.publish_public_handles);
        let Ok(CliAction::Run(public, _)) =
            parse_cli_args(["--publish-public-handles".to_string()])
        else {
            panic!("expected public handle opt-in");
        };
        assert!(public.publish_public_handles);
        let Ok(CliAction::Run(offline, _)) = parse_cli_args(vec![
            "--offline".to_string(),
            "--bootstrap-relay".to_string(),
            "127.0.0.1:8080".to_string(),
        ]) else {
            panic!("expected offline configuration");
        };
        assert!(!offline.reconnect_saved_relays);
        assert!(!offline.automatic_relay_discovery);
        assert!(offline.bootstrap_relays.is_empty());
    }

    #[test]
    fn overlay_interface_requires_experimental_linux_build() {
        let parsed = parse_cli_args(["--overlay-interface=lo".to_string()]);
        if cfg!(all(target_os = "linux", feature = "experimental-remote")) {
            let Ok(CliAction::Run(config, _)) = parsed else {
                panic!("expected Linux overlay interface configuration");
            };
            assert_eq!(config.overlay_interface.as_deref(), Some("lo"));
        } else {
            assert_eq!(
                parsed.err(),
                Some(
                    "--overlay-interface requires Linux and an experimental-remote disposable-test build"
                )
            );
        }
    }

    #[test]
    fn advertised_endpoint_requires_experimental_relay_and_unicast_address() {
        assert_eq!(
            parse_cli_args(["--relay-advertise-addr=127.0.0.1:8080".to_string()]).err(),
            Some("--relay-advertise-addr requires --relay")
        );
        for invalid in [
            "0.0.0.0:8080",
            "127.0.0.1:0",
            "224.0.0.1:8080",
            "255.255.255.255:8080",
            "[fe80::1%2]:8080",
        ] {
            assert!(parse_relay_advertise_addr(invalid).is_err());
        }
        let parsed = parse_cli_args([
            "--relay".to_string(),
            "--relay-advertise-addr=127.0.0.1:8080".to_string(),
        ]);
        if cfg!(feature = "experimental-remote") {
            let Ok(CliAction::Run(config, _)) = parsed else {
                panic!("expected a forwarded relay endpoint in an experimental build");
            };
            assert_eq!(
                config.relay_advertise_addr,
                Some("127.0.0.1:8080".parse().unwrap())
            );
        } else {
            assert_eq!(
                parsed.err(),
                Some(
                    "remote overlay requires --allow-pinned-remote-relays with #KEY-pinned relays (or an experimental-remote disposable-test build)"
                )
            );
        }
    }

    #[test]
    fn pinned_remote_relays_cli_requires_explicit_opt_in_and_key_pins() {
        let key = "11".repeat(32);
        let pinned_a = format!("198.51.100.1:8080#{key}");
        let pinned_b = format!("198.51.100.2:8080#{}", "22".repeat(32));

        // Bare remote bootstrap relay is rejected even with --allow-pinned-remote-relays
        // unless experimental-remote is compiled in.
        let bare = parse_cli_args([
            "--allow-pinned-remote-relays".to_string(),
            "--bootstrap-relay=198.51.100.1:8080".to_string(),
        ]);
        if !cfg!(feature = "experimental-remote") {
            assert_eq!(
                bare.err(),
                Some(
                    "non-loopback --bootstrap-relay requires an explicit #KEY pin when --allow-pinned-remote-relays is enabled"
                )
            );
        }

        // Multiple #KEY-pinned relays + non-loopback listen + relay-advertise-addr succeed
        // while --ipc-addr still enforces 127.0.0.1.
        let Ok(CliAction::Run(cfg, pins)) = parse_cli_args([
            "--allow-pinned-remote-relays".to_string(),
            "--relay".to_string(),
            "--listen-addr=198.51.100.10:8080".to_string(),
            "--relay-advertise-addr=198.51.100.10:8080".to_string(),
            format!("--bootstrap-relay={pinned_a}"),
            format!("--bootstrap-relay={pinned_b}"),
        ]) else {
            panic!("expected pinned remote relay configuration to parse");
        };
        assert!(cfg.allow_pinned_remote_relays);
        assert_eq!(
            pins,
            [
                (pinned_a.clone(), [0x11; 32]),
                (pinned_b.clone(), [0x22; 32])
            ]
        );
        assert_eq!(cfg.bootstrap_relays, vec![pinned_a, pinned_b]);
        assert!(
            parse_cli_args(["--relay".into(), "--bootstrap-relay=127.0.0.1:19410".into()]).is_err()
        );
        assert!(
            parse_cli_args([
                "--allow-pinned-remote-relays".to_string(),
                "--ipc-addr=0.0.0.0:18420".to_string(),
            ])
            .is_err()
        );

        // A private profile must never fall back to a manual pin, LAN or public discovery.
        let dir = tempfile::tempdir().unwrap();
        let data_dir = format!("--data-dir={}", dir.path().display());
        let managed = |options: &[&str]| {
            parse_cli_args(
                [
                    "--managed-router",
                    "--relay",
                    "--allow-pinned-remote-relays",
                    "--listen-addr=10.1.0.2:19410",
                    &data_dir,
                ]
                .into_iter()
                .chain(options.iter().copied())
                .map(str::to_owned),
            )
        };
        let directory = "--bootstrap-relay=directory";
        let Ok(CliAction::Run(private, _)) =
            managed(&[directory, "--relay-advertise-addr=192.168.1.2:19410"])
        else {
            panic!("expected directory worker without a CLI-maintained pin");
        };
        assert!(private.private_router_directory);
        assert!(!private.allow_mailbox_checks);
        assert!(!private.notify_first_router);
        assert!(
            matches!(managed(&[directory, "--notify-first-router"]), Ok(CliAction::Run(cfg, _)) if cfg.notify_first_router)
        );
        assert!(managed(&["--bootstrap-relay=none", "--notify-first-router"]).is_err());
        assert!(private.bootstrap_relays.is_empty());
        assert!(!private.advertise_on_lan);
        assert!(!private.automatic_relay_discovery);
        assert!(!private.reconnect_saved_relays);
        assert!(!private.publish_public_handles);
        assert!(parse_cli_args([directory.into()]).is_err());
        let pin = format!("--bootstrap-relay=10.1.0.3:19410#{key}");
        for conflict in [
            "--bootstrap-relay=none",
            directory,
            &pin,
            "--offline",
            "--publish-public-handles",
            "--listen-addr=198.51.100.5:19410",
            "--listen-addr=127.0.0.1:19410",
            "--relay-advertise-addr=198.51.100.6:19410",
        ] {
            assert!(managed(&[directory, conflict]).is_err(), "{conflict}");
        }
        let Ok(CliAction::Run(first, _)) = managed(&["--bootstrap-relay=none"]) else {
            panic!("expected a standalone router");
        };
        assert!(!first.private_router_directory && first.advertise_on_lan);
        assert!(!first.allow_mailbox_checks);
        assert!(matches!(managed(&[&pin]), Ok(CliAction::Run(_, pins)) if pins.len() == 1));

        let standalone = "--bootstrap-relay=none";
        let checks = "--allow-mailbox-checks";
        let copies = "--allow-mailbox-copies";
        assert!(
            matches!(managed(&[standalone, copies]), Ok(CliAction::Run(cfg, _))
            if cfg.allow_mailbox_copies && cfg.allow_mailbox_checks)
        );
        assert!(
            matches!(managed(&[standalone, checks]), Ok(CliAction::Run(cfg, _))
            if !cfg.allow_mailbox_copies)
        );
        assert!(managed(&[standalone, copies, "--listen-addr=198.51.100.5:19410"]).is_err());
        assert!(managed(&[standalone, copies, copies]).is_err());
        assert!(
            matches!(managed(&[standalone, checks]), Ok(CliAction::Run(cfg, _)) if cfg.allow_mailbox_checks)
        );
        assert!(
            matches!(managed(&[directory, checks]), Ok(CliAction::Run(cfg, _)) if cfg.allow_mailbox_checks)
        );
        assert!(
            matches!(managed(&[&pin, checks]), Ok(CliAction::Run(cfg, ..)) if cfg.allow_mailbox_checks)
        );
        assert!(parse_cli_args([checks.into()]).is_err());
        assert!(parse_cli_args(["--relay".into(), checks.into()]).is_err());
        assert!(parse_cli_args(["--profile".into(), checks.into()]).is_err());
        for conflict in [
            checks,
            "--offline",
            "--listen-addr=198.51.100.5:19410",
            "--listen-addr=[::ffff:198.51.100.5]:19410",
            "--relay-advertise-addr=198.51.100.6:19410",
        ] {
            assert!(
                managed(&[standalone, checks, conflict]).is_err(),
                "{conflict}"
            );
        }
        use wbg_daemon::config::{RouterMailboxMode as Mode, write_atomic_0600};
        let root = dir.path();
        assert!(Mode::Copies.save(root).is_err());
        write_atomic_0600(&root.join("profile-role"), b"router\n").unwrap();
        Mode::Checks.save(root).unwrap();
        assert!(matches!(managed(&[standalone]), Ok(CliAction::Run(cfg, _))
            if cfg.mailbox_background_eligible() && cfg.mailbox_background_mode() == Mode::Checks));
        assert!(managed(&[standalone, copies]).is_err());
        assert!(managed(&[standalone, "--relay-advertise-addr=198.51.100.5:19410"]).is_err());
        Mode::Copies.save(root).unwrap();
        assert!(matches!(managed(&[standalone]), Ok(CliAction::Run(cfg, _))
            if cfg.allow_mailbox_copies && cfg.allow_mailbox_checks));
        assert!(managed(&[standalone, checks]).is_err());
        write_atomic_0600(&root.join("router-mailbox-mode"), b"checks\ncopies\n").unwrap();
        assert!(managed(&[standalone]).is_err());
        Mode::Off.save(root).unwrap();
        assert!(managed(&[standalone, copies]).is_err());
        assert!(matches!(managed(&[standalone]), Ok(CliAction::Run(cfg, _))
            if !cfg.allow_mailbox_checks && !cfg.allow_mailbox_copies));
    }
}
