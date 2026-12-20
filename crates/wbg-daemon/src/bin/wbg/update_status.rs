//! Read-only package status and explicit one-shot Linux user service restarts.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;
use wbg_daemon::{
    BUILD_SOURCE_COMMIT, BUILD_VERSION, DaemonConfig, headless_vault_selection_file,
    read_headless_vault_selection,
};

use super::{default_router_directory, send_ipc_request};

// Inspect the system scheduler, independent of the caller's APT_CONFIG or bus overrides.
// Never echo command output, daemon errors, or paths from selected vaults.
fn query(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .ok()?;
    output.status.success().then_some(())?;
    String::from_utf8(output.stdout).ok()
}

fn unit(name: &str) -> String {
    query(
        "/usr/bin/systemctl",
        &[
            "--system",
            "show",
            "--property=LoadState,ActiveState,UnitFileState,Result,ExecMainExitTimestampMonotonic",
            name,
        ],
    )
    .unwrap_or_default()
}

fn field<'a>(data: &'a str, key: &str) -> Option<&'a str> {
    data.lines().find_map(|line| line.strip_prefix(key))
}

fn all(gates: &[Option<bool>]) -> Option<bool> {
    if gates.contains(&Some(false)) {
        Some(false)
    } else if gates.contains(&None) {
        None
    } else {
        Some(true)
    }
}

fn label(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "on",
        Some(false) => "off",
        None => "unknown",
    }
}

fn loaded(unit: &str) -> Option<bool> {
    match field(unit, "LoadState=")? {
        "loaded" => Some(true),
        "not-found" | "masked" | "error" => Some(false),
        _ => None,
    }
}

fn timer(data: &str) -> (Option<bool>, &'static str) {
    match loaded(data) {
        Some(false) => (Some(false), "unavailable or masked"),
        Some(true) => match field(data, "ActiveState=") {
            Some("active") => match field(data, "UnitFileState=") {
                Some("enabled") => (Some(true), "active and enabled at boot"),
                Some("disabled" | "enabled-runtime") => (Some(true), "active until reboot"),
                _ => (Some(true), "active now, boot setting unknown"),
            },
            Some("inactive" | "failed") => (Some(false), "inactive"),
            _ => (None, "unknown"),
        },
        None => (None, "unknown"),
    }
}

fn apt_policy(dump: Option<&str>) -> (Option<bool>, Option<bool>) {
    let Some(dump) = dump else {
        return (None, None);
    };
    // These are the installer-managed origin and the host's effective APT gates.
    let origin = dump.lines().any(|line| {
        line == r#"Unattended-Upgrade::Origins-Pattern:: "o=Wobbegong,l=Wobbegong,a=stable";"#
    });
    let periodic = |key: &str, default| match field(dump, key) {
        None => Some(default),
        Some(value) => match value.trim_matches(['"', ';']) {
            "always" => Some(true),
            days => days.parse::<u32>().ok().map(|n| n > 0),
        },
    };
    let host = all(&[
        periodic("APT::Periodic::Enable ", true),
        periodic("APT::Periodic::Update-Package-Lists ", false),
        periodic("APT::Periodic::Unattended-Upgrade ", false),
    ]);
    (Some(origin), host)
}

fn last_result(service: &str) -> &'static str {
    // systemd initializes Result=success even for services that have never run.
    if matches!(
        field(service, "ActiveState="),
        Some("active" | "activating")
    ) {
        return "in progress";
    }
    if field(service, "ActiveState=") == Some("failed") {
        return "failed";
    }
    if field(service, "ExecMainExitTimestampMonotonic=")
        .and_then(|s| s.parse::<u64>().ok())
        .is_none_or(|n| n == 0)
    {
        return "unavailable";
    }
    match field(service, "Result=") {
        Some("success") => "succeeded",
        Some("timeout" | "exit-code" | "signal" | "core-dump" | "oom-kill") => "failed",
        _ => "unknown",
    }
}

fn schedule() {
    let os = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let (updater, setting, details) = match field(&os, "ID=").map(|id| id.trim_matches(['"', '\'']))
    {
        Some("ubuntu" | "debian") => {
            let config = query(
                "/usr/bin/apt-config",
                &[
                    "dump",
                    "APT::Periodic",
                    "Unattended-Upgrade::Origins-Pattern",
                ],
            );
            let (origin, host) = apt_policy(config.as_deref());
            let tool = Path::new("/usr/bin/unattended-upgrade").try_exists().ok();
            let tool_state = match tool {
                Some(true) => "installed",
                Some(false) => "missing",
                None => "unknown",
            };
            let (refresh, refresh_label) = timer(&unit("apt-daily.timer"));
            let (upgrade, upgrade_label) = timer(&unit("apt-daily-upgrade.timer"));
            let details = format!(
                "APT Wobbegong rule {}, host periodic updates {}, unattended-upgrade {tool_state}.\n\
                 Refresh timer {refresh_label}. Upgrade timer {upgrade_label}.",
                label(origin),
                label(host),
            );
            (
                "apt-daily-upgrade.service",
                all(&[origin, host, tool, refresh, upgrade]),
                details,
            )
        }
        Some("arch" | "manjaro") => {
            let (active, description) = timer(&unit("wobbegong-arch-updates.timer"));
            (
                "wobbegong-arch-updates.service",
                active,
                format!("Pacman timer {description}. This upgrades the entire host."),
            )
        }
        _ => {
            println!("Automatic updates and last updater result unknown on this system.");
            return;
        }
    };
    let service = unit(updater);
    println!(
        "Automatic updates are {} now (Wobbegong installer settings).",
        label(all(&[setting, loaded(&service)]))
    );
    println!("{details}");
    println!(
        "Last system updater run ({updater}) — {}.",
        last_result(&service)
    );
}

fn running_version(status: &Value) -> String {
    let Some(version) = status["build_version"].as_str().filter(|v| {
        v.len() <= 32
            && v.split('.').count() == 3
            && v.split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    }) else {
        return "running, version unavailable".into();
    };
    let source_differs = BUILD_SOURCE_COMMIT
        .zip(status["build_source_commit"].as_str())
        .is_some_and(|(installed, running)| installed != running);
    if version != BUILD_VERSION || source_differs {
        format!("{version} (different build, restart after upgrading)")
    } else {
        version.to_string()
    }
}

fn report(name: &str, directory: Option<&Path>) {
    let version = match directory {
        Some(dir) => match send_ipc_request(dir, "GET", "/api/v1/status", None) {
            Ok((200, status)) => running_version(&status),
            _ => "stopped or unreachable".into(),
        },
        None => "location unavailable".into(),
    };
    println!("{name:<28}{version}");
}

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const RESTART_HELP: &str = "Use wbg updates restart router MINUTES, wbg updates restart headless MINUTES --lock-vault, or wbg updates cancel router|headless.";

fn user_manager(program: &str, args: &[&str]) -> Option<String> {
    let uid = rustix::process::getuid().as_raw();
    let output = Command::new(program)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .stdin(Stdio::null())
        .args(["--user", "--no-ask-password", "--no-pager"])
        .args(args)
        .output()
        .ok()?;
    output.status.success().then_some(())?;
    String::from_utf8(output.stdout).ok()
}

fn restart_pending(role: &str) -> Option<bool> {
    let timer = format!("wobbegong-restart-{role}.timer");
    let info = user_manager(
        SYSTEMCTL,
        &["show", "--property=LoadState,ActiveState,SubState", &timer],
    )?;
    match (field(&info, "LoadState="), field(&info, "SubState=")) {
        (Some("not-found"), _) | (Some("loaded"), Some("dead" | "elapsed" | "failed")) => {
            Some(false)
        }
        (Some("loaded"), Some("waiting")) => Some(true),
        _ => None,
    }
}

fn restart_request<'a>(
    action: &str,
    args: &'a [String],
) -> Result<(&'a str, Option<u16>), &'static str> {
    match (action, args) {
        ("cancel", [role]) if matches!(role.as_str(), "headless" | "router") => Ok((role, None)),
        ("restart", [role, delay, flags @ ..]) => {
            match (role.as_str(), flags) {
                ("router", []) => {}
                ("headless", [flag]) if flag == "--lock-vault" => {}
                ("headless", []) => {
                    return Err(
                        "Restarting headless locks this vault and ends browser sessions. Add --lock-vault to accept.",
                    );
                }
                _ => return Err(RESTART_HELP),
            }
            let minutes = delay
                .parse::<u16>()
                .ok()
                .filter(|n| (1..=1440).contains(n))
                .ok_or("Choose a delay from 1 to 1440 whole minutes.")?;
            Ok((role, Some(minutes)))
        }
        _ => Err(RESTART_HELP),
    }
}

pub(super) fn manage_restart(action: &str, args: &[String]) -> Result<(), &'static str> {
    let (role, delay) = restart_request(action, args)?;
    let pending = restart_pending(role)
        .ok_or("Cannot read restart status. Check your systemd user session.")?;
    let timer = format!("wobbegong-restart-{role}");
    let Some(minutes) = delay else {
        if !pending {
            return Err(
                "No restart timer is waiting. A restart already in progress cannot be cancelled.",
            );
        }
        user_manager(SYSTEMCTL, &["stop", &format!("{timer}.timer")])
            .ok_or("Could not cancel the restart. Check wbg updates.")?;
        println!("Stopped the {role} restart timer. A restart already in progress will finish.");
        return Ok(());
    };
    if pending {
        return Err(
            "A restart is already scheduled. Cancel the pending timer before rescheduling.",
        );
    }
    let service = format!("wobbegong-{role}.service");
    user_manager(SYSTEMCTL, &["is-active", "--quiet", &service])
        .ok_or("The selected user service must already be running.")?;
    user_manager(SYSTEMCTL, &["daemon-reload"])
        .ok_or("Could not reload user service definitions.")?;
    // Fixed unit names prevent duplicates. A deliberate stop before the
    // deadline must not be undone, even if it happens after scheduling.
    user_manager(
        "/usr/bin/systemd-run",
        &[
            "--collect",
            "--quiet",
            "--unit",
            &timer,
            &format!("--on-active={minutes}min"),
            "--timer-property=AccuracySec=1s",
            "--timer-property=RemainAfterElapse=no",
            SYSTEMCTL,
            "--user",
            "--no-ask-password",
            "try-restart",
            &service,
        ],
    )
    .ok_or("Could not schedule a restart. Check your systemd user session and wbg updates.")?;
    println!(
        "One {role} restart scheduled in {minutes} min. Cancel with wbg updates cancel {role}."
    );
    if role == "headless" {
        println!("The vault will lock. Pair the browser again and unlock it after restart.");
    } else {
        println!("Routing and transfers will pause briefly.");
    }
    Ok(())
}

pub(super) fn show(config: &DaemonConfig) {
    schedule();
    for role in ["router", "headless"] {
        let status = match restart_pending(role) {
            Some(true) => "pending",
            Some(false) => "none",
            None => "unknown",
        };
        println!("One-time {role} restart: {status}");
    }
    println!("\n{:<28}{BUILD_VERSION}", "Installed CLI build");
    let client = config
        .vault_selection_error()
        .is_none()
        .then_some(config.data_dir.as_path());
    report("Running client or headless", client);
    if let Some(file) = headless_vault_selection_file() {
        match read_headless_vault_selection(&file) {
            Ok(Some(dir)) if Some(dir.as_path()) != client => {
                report("Running selected headless", Some(&dir))
            }
            Err(_) => report("Running selected headless", None),
            _ => {}
        }
    }
    report("Running router", default_router_directory().as_deref());
    println!(
        "\nFinish calls and transfers before restarting. Restarting the client locks its vault.\n\
         Desktop — quit and reopen Wobbegong, then unlock.\n\
         Headless — unlock again in the paired browser after running\n\
         systemctl --user daemon-reload && systemctl --user try-restart wobbegong-headless.service\n\
         Router — forwarding pauses during restart. Run when a brief outage is safe\n\
         systemctl --user daemon-reload && systemctl --user try-restart wobbegong-router.service"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduled_restarts_are_scoped_and_require_headless_lock_consent() {
        let parse = |action: &str, args: &[&str]| {
            let values = args.iter().map(|v| v.to_string()).collect::<Vec<_>>();
            restart_request(action, &values).map(|(role, delay)| (role.to_owned(), delay))
        };
        assert!(parse("restart", &["headless", "10"]).is_err());
        assert!(parse("restart", &["router", "0"]).is_err());
        assert!(parse("restart", &["router", "1441"]).is_err());
        assert!(parse("restart", &["desktop", "10"]).is_err());
        assert!(parse("cancel", &["other.service"]).is_err());
        assert_eq!(
            parse("restart", &["headless", "10", "--lock-vault"])
                .unwrap()
                .1,
            Some(10)
        );
        assert_eq!(parse("restart", &["router", "1440"]).unwrap().1, Some(1440));
        assert_eq!(parse("cancel", &["headless"]).unwrap().1, None);
    }

    #[test]
    fn update_evidence_requires_an_active_schedule_and_a_completed_run() {
        let policy = r#"Unattended-Upgrade::Origins-Pattern:: "o=Wobbegong,l=Wobbegong,a=stable";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Update-Package-Lists "1";"#;
        assert_eq!(apt_policy(Some(policy)), (Some(true), Some(true)));
        let blocked = format!("{policy}\nAPT::Periodic::Enable \"0\";");
        assert_eq!(apt_policy(Some(&blocked)), (Some(true), Some(false)));
        assert_eq!(apt_policy(None), (None, None));
        let active = "LoadState=loaded\nActiveState=active\nUnitFileState=enabled";
        assert_eq!(timer(active).0, Some(true));
        assert_eq!(
            timer("LoadState=loaded\nActiveState=inactive").0,
            Some(false)
        );
        assert_eq!(timer("").0, None);
        assert_eq!(
            last_result("Result=success\nExecMainExitTimestampMonotonic=0"),
            "unavailable"
        );
        assert_eq!(
            last_result("Result=exit-code\nExecMainExitTimestampMonotonic=123"),
            "failed"
        );
        let status = serde_json::json!({"build_version": "0.1.2\nprivate"});
        assert_eq!(running_version(&status), "running, version unavailable");
        let status = serde_json::json!({"build_version": BUILD_VERSION});
        assert_eq!(running_version(&status), BUILD_VERSION);
    }
}
