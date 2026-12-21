//! Local, interactive controls for the packaged Linux user service.
//! Browser pairing and chat vault access grant no service-management rights.
use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use serde_json::json;

use super::{
    RouterDrainStatus, RouterLimits, default_router_directory, router_drain, send_ipc_request,
};

const UNIT: &str = "wobbegong-router.service";
const UPLOADS: &str = "/api/v1/host/relay-uploads";

fn config_root() -> Option<PathBuf> {
    env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
}

fn configured() -> bool {
    config_root().is_some_and(|p| p.join("wobbegong/router.env").is_file())
}

fn systemctl(args: &[&str]) -> Option<String> {
    let result = Command::new("/usr/bin/systemctl")
        .args(["--user", "--no-ask-password", "--no-pager"])
        .args(args)
        .arg(UNIT)
        .stdin(Stdio::null())
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    result
        .status
        .success()
        .then(|| String::from_utf8_lossy(&result.stdout).into_owned())
}

struct Service {
    active: bool,
    enabled: bool,
    stopped: bool,
    disabled: bool,
}

fn inspect_service() -> Option<Service> {
    let fields = systemctl(&["show", "--property=LoadState,ActiveState,UnitFileState"])?;
    let has = |field: &str| fields.lines().any(|line| line == field);
    has("LoadState=loaded").then(|| Service {
        active: has("ActiveState=active"),
        enabled: has("UnitFileState=enabled"),
        stopped: has("ActiveState=inactive") || has("ActiveState=failed"),
        disabled: has("UnitFileState=disabled"),
    })
}

fn display_router(dir: &Path, drain: Option<&RouterDrainStatus>) -> Option<bool> {
    let (200, status) = send_ipc_request(dir, "GET", "/api/v1/status", None).ok()? else {
        return None;
    };
    let router = status.get("router")?;
    let suffix = router["name"].as_str()?.strip_prefix("router-")?;
    if suffix.len() != 8 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if router["media_store_detached"] == true {
        println!(
            "Media disk unavailable or changed. Stop the router and restore the original directory and database before restarting. Saved controls may be unavailable."
        );
        return None;
    }
    let media = &status["media_storage"];
    let paused = drain
        .map(|state| state.draining || state.uploads_paused)
        .or_else(|| media["relay_uploads_paused"].as_bool())?;
    let quota = media["quota_bytes"].as_u64()? / (1024 * 1024);
    println!(
        "router-{suffix}    Connected peers {}    Waiting for delivery {}",
        status["peer_count"].as_u64()?,
        drain
            .map(|state| state.mailbox_pending)
            .or_else(|| router["mailbox_pending"].as_u64())?
    );
    if let Some(note) = super::doctor::nearby_reply_note(router) {
        println!("{note}");
    }
    let limit = media["relay_new_copy_limit_bytes"].as_u64();
    let admission = if paused {
        "paused"
    } else if limit.is_some_and(|bytes| bytes < 16) {
        "unavailable"
    } else {
        "allowed"
    };
    println!("New encrypted media copies are {admission}. Media quota {quota} MiB.");
    if media["relay_disk_space_unknown"] == true {
        println!(
            "Cannot check the storage disk. Check the mount and permissions. New copies wait until space can be checked."
        );
    } else if media["relay_disk_space_limited"] == true {
        println!(
            "Disk space limits new copies. Keep 256 MiB free plus room for database writes. Existing copies remain available."
        );
    }
    if let Some(bytes) = limit {
        println!("Current limit for a new copy {bytes} encrypted bytes.");
    }
    if let (Some(forward), Some(serve)) = (
        router["forward_kib_s"].as_u64(),
        router["serve_kib_s"].as_u64(),
    ) {
        println!("Running limits    Forward {forward} KiB/s    Serve stored data {serve} KiB/s");
    }
    if let Some(state) = drain {
        println!(
            "Hosted media copies {} ({} encrypted bytes)    Active forwards {}    Uploads in progress {}",
            state.hosted_media_copies,
            state.hosted_media_bytes,
            state.active_forwards,
            state.pending_uploads
        );
        if state.draining {
            if state.drained {
                println!(
                    "Drained. The service is still running. Hosted media stays until expiry or withdrawal."
                );
            } else {
                println!(
                    "Draining. Type refresh to check progress. Queued mail may need recipients to reconnect."
                );
            }
        }
    } else {
        println!("Drain status unavailable. Check wbg router drain.");
    }
    Some(paused)
}

fn set_media(dir: &Path, pause: bool) -> bool {
    matches!(send_ipc_request(dir, "POST", UPLOADS, Some(&json!({"paused":pause}))),
        Ok((200, reply)) if reply["paused"] == pause)
}

fn ask(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    let mut input = String::new();
    io::stdout()
        .flush()
        .and_then(|()| io::stdin().read_line(&mut input))
        .map_err(|_| "Could not read your selection.".to_owned())?;
    Ok(input.trim().to_ascii_lowercase())
}

// install-router.sh uses the same unit name for a separate, per-user
// archive. A missing package record alone is never proof of that layout.
fn private_router_service() -> bool {
    let (Some(config), Some(home)) = (config_root(), env::var_os("HOME")) else {
        return false;
    };
    let unit = config.join("systemd/user").join(UNIT);
    let daemon = PathBuf::from(home).join(".local/wobbegong-router/bin/wbgd");
    if !unit.is_file() || !daemon.is_file() || daemon.canonicalize().as_ref().ok() != Some(&daemon)
    {
        return false;
    }
    let Some(fields) = systemctl(&["show", "--property=FragmentPath,ExecStart,NeedDaemonReload"])
    else {
        return false;
    };
    let fragment = format!("FragmentPath={}", unit.display());
    let command = format!("ExecStart={{ path={} ;", daemon.display());
    fields.lines().any(|line| line == "NeedDaemonReload=no")
        && fields.lines().any(|line| line == fragment)
        && fields.lines().any(|line| line.starts_with(&command))
}

fn activate(args: &[&str]) -> Result<bool, &'static str> {
    // Keep the withdrawal record locked until the service request finishes.
    let _package = if private_router_service() {
        None
    } else {
        Some(super::update_status::check_installed_package(None)?)
    };
    Ok(systemctl(args).is_some())
}

fn change_service(enable: bool) {
    let changed = if enable {
        match activate(&["enable", "--now"]) {
            Ok(changed) => changed,
            Err(reason) => {
                println!("No startup change requested. {reason}");
                return;
            }
        }
    } else {
        systemctl(&["disable", "--now"]).is_some()
    };
    let verified = inspect_service().is_some_and(|state| {
        if enable {
            state.enabled && state.active
        } else {
            state.disabled && state.stopped
        }
    });
    if !changed || !verified {
        println!(
            "The change may be incomplete. Check the network and run systemctl --user status {UNIT}."
        );
    } else if enable {
        println!("Router started. It will start with your user service manager.");
    } else {
        println!(
            "Router stopped and automatic startup disabled. Saved settings and data are intact."
        );
    }
}

fn change_limits(dir: &Path) -> Result<(), String> {
    let saved = RouterLimits::load(dir).map_err(|err| err.to_string())?;
    let mut limits = saved;
    println!("Press Enter to keep each value in brackets. Type cancel to discard changes.");
    println!(
        "Saving fixes all five values, including both rates. Without saved limits, the router chooses rates at startup."
    );
    println!("New media copies cannot use the reserve. Existing copies keep their deadlines.");
    println!("Forwarding limits new traffic passing through this router.");
    println!("Hosted media, directory reads and queued mail share a separate serving rate.");
    for (label, field) in [
        ("Media quota in MiB, at least 1", &mut limits.media_mib),
        (
            "Local reserve in MiB, 0 to the quota",
            &mut limits.local_reserve_mib,
        ),
        (
            "Retention for new media copies in hours, at least 1",
            &mut limits.retention_hours,
        ),
        (
            "Forwarding admission in KiB/s, 128 to 1024",
            &mut limits.forward_kib_s,
        ),
        (
            "Serving stored data in KiB/s, 128 to 1024",
            &mut limits.serve_kib_s,
        ),
    ] {
        loop {
            let answer = ask(&format!("{label} [{field}] "))?;
            if answer == "cancel" {
                return Ok(());
            }
            if answer.is_empty() {
                break;
            }
            if let Ok(value) = answer.parse::<u32>() {
                *field = value;
                break;
            }
            println!("Enter a whole number or press Enter to keep the saved value.");
        }
    }
    if limits == saved {
        return Ok(());
    }
    limits.save(dir).map_err(|err| err.to_string())?;
    println!("Saved. The new limits apply the next time the router starts.");
    offer_restart("Limits")
}

fn change_mailbox(dir: &Path) -> Result<(), String> {
    println!("\nBackground mail for phones");
    match super::router_mailbox(dir, None) {
        Ok(status) => {
            println!(
                "Saved {}{}    Running {}",
                status.saved.label(),
                if status.configured { "" } else { " (default)" },
                status.effective.map_or("unknown", |mode| mode.label())
            );
            if status.eligible != Some(true) {
                println!(
                    "Only off is available until a managed router is running on private or loopback addresses."
                );
            }
        }
        Err(err) => println!("{err}"),
    }
    println!("{}", super::MAILBOX_HELP);
    let choice = ask("Type off, checks or copies, or press Enter to cancel. ")?;
    if choice.is_empty() || choice == "cancel" {
        return Ok(());
    }
    let mode = super::mailbox_mode(&choice)?;
    // Recheck the current daemon after the owner has made a choice.
    super::router_mailbox(dir, Some(mode))?;
    println!("Saved {} for the next router start.", mode.label());
    offer_restart("Mailbox setting")
}

fn offer_restart(saved: &str) -> Result<(), String> {
    if inspect_service().is_some_and(|state| state.active)
        && matches!(
            ask("Restart the router now? Forwarding will pause briefly. [y/N] ")?.as_str(),
            "y" | "yes"
        )
    {
        match activate(&["try-restart"]) {
            Err(reason) => println!("{saved} saved. No restart requested. {reason}"),
            Ok(true) if inspect_service().is_some_and(|state| state.active) => {
                println!("Router restarted.");
            }
            Ok(_) => println!("Could not confirm restart. Check systemctl --user status {UNIT}."),
        }
    }
    Ok(())
}

pub(super) fn run() -> Result<ExitCode, String> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("Open wbg router settings in a local terminal.".into());
    }
    println!("Wobbegong Router Settings\n");
    println!("An installed router can help before sign-in. No account credit is issued yet.");
    if !configured() {
        println!("Run the Linux --router installer first on a trusted LAN or VPN.");
        println!("See https://github.com/bouldinnathan/Wobbegong#router");
        ask("Press Enter to close. ")?;
        return Ok(ExitCode::SUCCESS);
    }
    let dir = default_router_directory().ok_or("Could not find the router state folder.")?;
    println!("This controls only your installed router. Your chat vault stays separate.");
    println!(
        "The router forwards encrypted traffic and holds temporary mail and directory records."
    );
    println!("Pausing new media copies leaves messages and existing copies available.");
    loop {
        let Some(state) = inspect_service() else {
            println!(
                "Cannot inspect the installed user service. Check systemctl --user status {UNIT}."
            );
            ask("Press Enter to close. ")?;
            return Ok(ExitCode::FAILURE);
        };
        let live = if state.active {
            "running"
        } else if state.stopped {
            "stopped"
        } else {
            "changing state"
        };
        let start = if state.enabled {
            "enabled"
        } else if state.disabled {
            "disabled"
        } else {
            "unknown"
        };
        println!("\nRouter {live}    Automatic startup {start}");
        let (drain, paused) = if state.active {
            let drain = router_drain(&dir, None).ok();
            let paused = display_router(&dir, drain.as_ref());
            (drain, paused)
        } else {
            (None, None)
        };
        let draining = drain.as_ref().map(|status| status.draining);
        if state.active && paused.is_none() {
            println!("Router details unavailable. Check wbg router links.");
        }
        let can_enable = state.stopped || state.disabled;
        let can_disable = !state.stopped || state.enabled;
        if state.active && draining == Some(false) {
            println!("  qr      Show a router invitation for a trusted phone");
        }
        if can_enable {
            println!("  on      Start now and enable automatic startup on the configured network");
        }
        if can_disable {
            println!("  off     Stop forwarding and disable automatic startup. Delivery may pause");
        }
        println!("  limits  Edit media quota, reserve, retention, forwarding and serving rates");
        println!("  mailbox  Manage background checks and sealed mail copies for phones");
        match draining {
            Some(false) => {
                println!(
                    "  drain   Refuse new forwards, mail and uploads. Keep serving existing copies"
                );
                println!("          Queued mail can still be collected. The router stays on");
            }
            Some(true) => println!(
                "  cancel  Accept new traffic again and restore the previous upload setting"
            ),
            None => {}
        }
        let media_choice = paused.filter(|_| draining != Some(true));
        match media_choice {
            Some(false) => println!("  pause   Stop accepting new encrypted media copies"),
            Some(true) => println!("  resume  Allow new encrypted media copies within the quota"),
            None => {}
        }
        match ask("Type a choice, refresh, or press Enter to close. ")?.as_str() {
            "" | "quit" => return Ok(ExitCode::SUCCESS),
            "refresh" => {}
            "qr" if state.active && draining == Some(false) => {
                match super::show_router_identity(&dir, super::RouterDisplay::InviteQr) {
                    Ok(()) => {
                        ask("Press Enter to return to Router Settings. ")?;
                    }
                    Err(reason) => println!("{reason}"),
                }
            }
            "on" if can_enable => change_service(true),
            "off" if can_disable => change_service(false),
            "limits" => {
                if let Err(err) = change_limits(&dir) {
                    println!("Could not complete the limits change. {err}");
                }
            }
            "mailbox" => {
                if let Err(err) = change_mailbox(&dir) {
                    println!("{err}");
                }
            }
            action @ ("drain" | "cancel") if draining == Some(action == "cancel") => {
                if let Err(err) = router_drain(&dir, Some(action == "drain")) {
                    println!("Could not confirm the drain change. {err}");
                }
            }
            action @ ("pause" | "resume") if media_choice == Some(action == "resume") => {
                if !set_media(&dir, action == "pause") {
                    println!(
                        "Could not confirm the media setting. Check wbg router media relay-uploads."
                    );
                }
            }
            _ => println!("Choose one of the displayed options."),
        }
    }
}
