//! Linux package status, desktop activation and explicit user service restarts.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use wbg_daemon::{
    BUILD_SOURCE_COMMIT, BUILD_VERSION, DaemonConfig, headless_vault_selection_file,
    parse_package_revision, read_headless_vault_selection,
};

use super::{default_router_directory, send_ipc_request};

#[path = "apply_upgrade.rs"]
mod apply_upgrade;
#[path = "system_notice.rs"]
mod system_notice;

const LIMITED_TIMER: &str = "wobbegong-only-updates.timer";
const LIMITED_SERVICE: &str = "wobbegong-only-updates.service";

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
            "--property=LoadState,ActiveState,UnitFileState,TimersCalendar,Result,ExecMainExitTimestampMonotonic",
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
                Some("disabled") => (
                    Some(false),
                    "disabled but still active until stopped or rebooted",
                ),
                Some("enabled-runtime") => (Some(true), "active until reboot"),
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
    if service.is_empty() || loaded(service) == Some(false) {
        return "unavailable";
    }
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
    match field(service, "ExecMainExitTimestampMonotonic=").and_then(|s| s.parse::<u64>().ok()) {
        Some(0) => return "no completed run recorded this boot",
        None => return "unknown",
        Some(_) => {}
    }
    match field(service, "Result=") {
        Some("success") => "succeeded",
        Some("timeout" | "exit-code" | "signal" | "core-dump" | "oom-kill") => "failed",
        _ => "unknown",
    }
}

fn updater_runs(updater: &str, service: &str, refresh: Option<&str>) -> (Option<bool>, String) {
    let mut available = loaded(service);
    let mut lines = Vec::new();
    if let Some(refresh) = refresh {
        available = all(&[available, loaded(refresh)]);
        let result = last_result(refresh);
        lines.push(format!(
            "Last APT list refresh (apt-daily.service) — {result}."
        ));
        if result == "failed" {
            lines.push(
                "Package lists may be stale even if the upgrade ran successfully. \
                 Check systemctl status apt-daily.service and retry sudo apt-get update \
                 before upgrading."
                    .to_owned(),
            );
        }
    }
    let job = match updater {
        LIMITED_SERVICE => "Wobbegong-only update",
        "apt-daily-upgrade.service" => "shared APT upgrade",
        _ => "full-system pacman upgrade",
    };
    let result = last_result(service);
    lines.push(format!("Last {job} ({updater}) — {result}."));
    if result == "failed" {
        lines.push(format!(
            "Check systemctl status {updater} and \
             confirm the package upgrade succeeded before restarting Wobbegong."
        ));
    }
    (available, lines.join("\n"))
}

fn limited_schedule(timer_unit: &str, service: &str) -> (Option<bool>, String) {
    let (active, description) = timer(timer_unit);
    let (available, runs) = updater_runs(LIMITED_SERVICE, service, None);
    let enabled = all(&[active, available]);
    let interval = match field(timer_unit, "TimersCalendar={ OnCalendar=")
        .and_then(|calendar| calendar.split_once(" ; "))
        .map(|(when, _)| when)
    {
        Some("*-*-* *:00/15:00") => " Configured for every 15 minutes.",
        Some("*-*-* 04:00:00") => " Configured for daily updates around 04:00 (legacy).",
        _ => "",
    };
    let summary = format!(
        "Wobbegong-only schedule is {}.{interval} {LIMITED_TIMER} {description}.\n{runs}",
        label(enabled)
    );
    (enabled, summary)
}

fn combined_schedule(limited: Option<bool>, other: Option<bool>) -> Option<bool> {
    match (limited, other) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

fn schedule() {
    println!(
        "Wobbegong package update preference is {}.",
        wbg_daemon::package_update_mode()
    );
    let os = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let (scope, updater, setting, details, refresh_service) = match field(&os, "ID=")
        .map(|id| id.trim_matches(['"', '\'']))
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
                "Shared APT schedule for Wobbegong",
                "apt-daily-upgrade.service",
                all(&[origin, host, tool, refresh, upgrade]),
                details,
                Some(unit("apt-daily.service")),
            )
        }
        Some("arch" | "manjaro") => {
            let (active, description) = timer(&unit("wobbegong-arch-updates.timer"));
            (
                "Full-system pacman schedule",
                "wobbegong-arch-updates.service",
                active,
                format!("wobbegong-arch-updates.timer {description}."),
                None,
            )
        }
        _ => {
            println!("Automatic updates and last updater result unknown on this system.");
            return;
        }
    };
    let (limited, limited_report) = limited_schedule(&unit(LIMITED_TIMER), &unit(LIMITED_SERVICE));
    let (available, runs) = updater_runs(updater, &unit(updater), refresh_service.as_deref());
    let other = all(&[setting, available]);
    println!(
        "Automatic update schedule is {} now (Wobbegong installer settings).",
        label(combined_schedule(limited, other))
    );
    if limited == Some(true) && other == Some(true) {
        println!(
            "Both schedules are active. The Wobbegong-only timer does not limit the other schedule."
        );
    }
    println!(
        "{limited_report}\n{scope} is {}. {details}\n{runs}",
        label(other)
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
        format!("{version} (different from the installed CLI)")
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
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const CHECK_PACKAGE: &str = "Could not verify the installed Wobbegong package. Use the matching /usr/bin/wbg or repair the package before trying again.";
const RESTART_HELP: &str = "Use wbg updates restart router WHEN, wbg updates restart headless WHEN --lock-vault, or wbg updates cancel router|headless. Use now or a delay in minutes for WHEN.";

fn installer_state_home() -> Option<PathBuf> {
    std::env::var_os("XDG_STATE_HOME")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .filter(|path| path.is_absolute())
}

fn user_manager(program: &str, args: &[&str]) -> Option<String> {
    let uid = rustix::process::getuid().as_raw();
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"));
    if program == SYSTEMD_RUN {
        // The user manager may have started before the login selected a
        // custom state directory. Copy only this setting, outside argv.
        command.env("XDG_STATE_HOME", installer_state_home()?);
    }
    let output = command
        .stdin(Stdio::null())
        .args(["--user", "--no-ask-password", "--no-pager"])
        .args(args)
        .output()
        .ok()?;
    output.status.success().then_some(())?;
    String::from_utf8(output.stdout).ok()
}

fn wait_for_pacman(lock: &Path, timeout: Duration) -> Result<(), &'static str> {
    let deadline = Instant::now() + timeout;
    while lock.try_exists().map_err(|_| CHECK_PACKAGE)? {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(
                "The pacman database is locked. Wait for the update to finish, then retry.",
            );
        }
        std::thread::sleep(remaining.min(Duration::from_millis(250)));
    }
    Ok(())
}

fn installed_record(pacman_wait: Duration) -> Result<String, &'static str> {
    let os = fs::read_to_string("/etc/os-release").map_err(|_| CHECK_PACKAGE)?;
    match field(&os, "ID=")
        .ok_or(CHECK_PACKAGE)?
        .trim_matches(['"', '\''])
    {
        "ubuntu" | "debian" => query(
            "/usr/bin/dpkg-query",
            &[
                "-W",
                "-f=${db:Status-Status} ${db:Status-Eflag} ${Version}",
                "wobbegong",
            ],
        ),
        "arch" | "manjaro" => {
            wait_for_pacman(Path::new("/var/lib/pacman/db.lck"), pacman_wait)?;
            query("/usr/bin/pacman", &["-Q", "wobbegong"])
        }
        _ => None,
    }
    .ok_or(CHECK_PACKAGE)
}

fn installed_binary_version(name: &str) -> Option<String> {
    let path = format!("/usr/bin/{name}");
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file()
        || meta.len() == 0
        || meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || meta.mode() & 0o111 == 0
    {
        return None;
    }
    query(
        "/usr/bin/timeout",
        &["--kill-after=1s", "5s", &path, "--version"],
    )
}

fn recorded_revision(record: &str) -> Option<&str> {
    let record = record.strip_suffix('\n').unwrap_or(record);
    record
        .strip_prefix("installed ok ")
        .or_else(|| record.strip_prefix("wobbegong "))
}

fn checked_revision<'a>(
    record: &'a str,
    expected: Option<&str>,
    inspect: impl Fn(&str) -> Option<String>,
) -> Option<&'a str> {
    let revision = recorded_revision(record)?;
    let release = revision.strip_prefix(BUILD_VERSION)?.strip_prefix('-')?;
    if !(1..=6).contains(&release.len())
        || release.starts_with('0')
        || !release.bytes().all(|b| b.is_ascii_digit())
        || expected.is_some_and(|saved| saved != revision)
    {
        return None;
    }
    // A package can be recorded as installed while a binary is missing,
    // damaged, or belongs to another build. Probe without opening a vault.
    let build = wbg_daemon::build_version_label();
    for name in ["wbg", "wbgd", "wobbegong"] {
        if inspect(name)?.trim_end() != format!("{name} {build}") {
            return None;
        }
    }
    Some(revision)
}

pub(super) struct CheckedPackage {
    revision: String,
    // Hold the shared directory lock through the service request.
    _notice_lock: Option<fs::File>,
}

pub(super) fn check_installed_package(
    expected: Option<&str>,
) -> Result<CheckedPackage, &'static str> {
    check_package(&installed_record(Duration::ZERO)?, expected)
}

fn check_package(record: &str, expected: Option<&str>) -> Result<CheckedPackage, &'static str> {
    let state_home = installer_state_home().ok_or(system_notice::UNAVAILABLE)?;
    check_package_for(record, expected, &state_home)
}

fn check_package_for(
    record: &str,
    expected: Option<&str>,
    state_home: &Path,
) -> Result<CheckedPackage, &'static str> {
    // Check the recorded package before asking its executables to run.
    let notice_lock =
        system_notice::check(state_home, recorded_revision(record).ok_or(CHECK_PACKAGE)?)?;
    let revision =
        checked_revision(record, expected, installed_binary_version).ok_or(CHECK_PACKAGE)?;
    Ok(CheckedPackage {
        revision: revision.to_owned(),
        _notice_lock: notice_lock,
    })
}

fn restart_failed(role: &str) -> bool {
    user_manager(
        SYSTEMCTL,
        &[
            "show",
            "--property=ActiveState",
            &format!("wobbegong-restart-{role}.service"),
        ],
    )
    .is_some_and(|info| field(&info, "ActiveState=") == Some("failed"))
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

#[derive(Debug, PartialEq, Eq)]
enum RestartTime {
    Now,
    After(u16),
}

fn restart_request<'a>(
    action: &str,
    args: &'a [String],
) -> Result<(&'a str, Option<RestartTime>), &'static str> {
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
            if delay == "now" {
                return Ok((role, Some(RestartTime::Now)));
            }
            let minutes = delay
                .parse::<u16>()
                .ok()
                .filter(|n| (1..=1440).contains(n))
                .ok_or("Choose now or a delay from 1 to 1440 whole minutes.")?;
            Ok((role, Some(RestartTime::After(minutes))))
        }
        _ => Err(RESTART_HELP),
    }
}

// The transient service runs the packaged CLI again at the deadline. If
// the CLI itself is missing, systemd fails the job without stopping the host.
fn scheduled_restart(args: &[String]) -> Result<(), &'static str> {
    let (role, revision) = match args {
        [role, revision] if role == "router" => (role, revision),
        [role, revision, lock] if role == "headless" && lock == "--lock-vault" => (role, revision),
        _ => return Err(RESTART_HELP),
    };
    guarded_restart(role, Some(revision))
}

fn guarded_restart(role: &str, expected: Option<&str>) -> Result<(), &'static str> {
    let _package = check_installed_package(expected)?;
    user_manager(SYSTEMCTL, &["daemon-reload"])
        .ok_or("Could not reload user service definitions.")?;
    let service = format!("wobbegong-{role}.service");
    if expected.is_some() {
        // A user may have deliberately stopped the service since scheduling.
        let info = user_manager(SYSTEMCTL, &["show", "--property=ActiveState", &service]);
        match info.as_deref().and_then(|s| field(s, "ActiveState=")) {
            Some("inactive") => return Ok(()),
            Some("active") => {}
            _ => {
                return Err(
                    "Cannot confirm the service is running. Check its status and wbg updates.",
                );
            }
        }
    }
    user_manager(SYSTEMCTL, &["try-restart", &service])
        .ok_or("Service restart failed. Check the running service and wbg updates.")?;
    // ExecCondition can skip startup even when try-restart succeeded.
    user_manager(SYSTEMCTL, &["is-active", "--quiet", &service]).ok_or(
        "Could not confirm the service is active after restart. Check its status and wbg updates.",
    )?;
    Ok(())
}

fn check_activation() -> Result<CheckedPackage, &'static str> {
    // A concurrent upgrade can temporarily lock even unrelated packages.
    // Leave time within the service's 30 s budget for the probes and startup.
    check_package(&installed_record(Duration::from_secs(15))?, None)
}

fn desktop_flags(profile: Option<&str>, args: &[String]) -> Result<Vec<String>, &'static str> {
    const USAGE: &str = "Use wbg desktop [--choose-vault|--offline] or wbg --profile NAME desktop [--new] [--offline].";
    let mut offline = false;
    let mut new = false;
    for flag in args {
        match flag.as_str() {
            "--choose-vault" if profile.is_none() && args.len() == 1 => {
                return Ok(vec!["--allow-pinned-remote-relays".into(), flag.clone()]);
            }
            "--offline" if !offline => offline = true,
            "--new" if profile.is_some() && !new => new = true,
            _ => return Err(USAGE),
        }
    }
    let mut flags = vec![if offline {
        "--offline".to_owned()
    } else {
        "--allow-pinned-remote-relays".to_owned()
    }];
    if let Some(name) = profile {
        // Keep the validated profile name in a single argument, even when
        // it starts with a hyphen. Old launchers reject the intent flag.
        flags.push(format!("--profile={name}"));
        let intent = if new {
            "--new-profile"
        } else {
            "--existing-profile"
        };
        flags.push(intent.to_owned());
    }
    Ok(flags)
}

fn desktop_problem(reason: &'static str) -> String {
    use std::io::IsTerminal;
    if !std::io::stderr().is_terminal()
        && (std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some())
    {
        // Public launchers have no terminal. Only pass fixed local guidance,
        // never package-manager output, paths from the vault or user input.
        let title = "Wobbegong could not start";
        for (program, args) in [
            (
                "/usr/bin/zenity",
                &["--error", "--no-markup", "--title", title, "--text", reason][..],
            ),
            ("/usr/bin/notify-send", &[title, reason][..]),
        ] {
            if Command::new(program)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
            {
                break;
            }
        }
    }
    reason.to_owned()
}

pub(super) fn launch_desktop(
    profile: Option<&str>,
    args: &[String],
) -> Result<std::process::ExitCode, String> {
    use std::os::unix::process::CommandExt;
    let flags = desktop_flags(profile, args)?;
    // The notice lock remains held until exec closes it. Do not hold it for
    // the lifetime of a chat, and never fall back to a program on PATH.
    let package = check_activation().map_err(desktop_problem)?;
    let _ = Command::new("/usr/bin/wobbegong").args(flags).exec();
    drop(package);
    Err(desktop_problem(
        "Could not open the installed desktop app. Repair the Wobbegong package and try again.",
    ))
}

fn install_update(action: &str, args: &[String]) -> Result<(), &'static str> {
    use std::io::{self, IsTerminal, Write};
    // A reviewed offer narrows the signed package transaction. It never
    // replaces local confirmation, package authentication or the saved floor.
    let usage = "Usage: wbg updates install|automatic|ask|manual";
    let (flag, schedule) = match action {
        "install" => (
            None,
            "Enable automatic Wobbegong-only updates every 15 minutes on this computer.",
        ),
        "automatic" => (
            Some("--auto-updates"),
            "Automatically update only Wobbegong every 15 minutes.",
        ),
        "ask" => (
            Some("--ask-updates"),
            "Ask before updating in the desktop app until the next package upgrade.",
        ),
        "manual" => (
            Some("--manual-updates"),
            "Turn off scheduled installation and automatic desktop checks until the next package upgrade.",
        ),
        _ => return Err(usage),
    };
    let review = match args {
        [] => None,
        [flag, from, offer, until]
            if action == "install"
                && flag == "--reviewed"
                && parse_package_revision(offer).ok_or(usage)?
                    > parse_package_revision(from).ok_or(usage)? =>
        {
            Some((from, offer, until.parse::<u64>().map_err(|_| usage)?))
        }
        _ => return Err(usage),
    };
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("Run this Wobbegong update command from an interactive terminal.");
    }
    if let Some((from, offer, _)) = review {
        println!("Installed {from} → offered {offer}");
    }
    println!(
        "Install any available Wobbegong update from its signed repository now. No other packages will be upgraded."
    );
    if flag.is_some() {
        println!("Replace Wobbegong’s update schedule for all users on this computer.");
    }
    println!("{schedule}");
    print!("Continue? [y/N] ");
    io::stdout()
        .flush()
        .map_err(|_| "Cannot display confirmation.")?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|_| "Cannot read confirmation.")?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        println!("Cancelled. No packages were changed.");
        return Ok(());
    }
    let mut command = Command::new("/bin/sh");
    command
        .env_remove("WBG_REVIEWED_FROM")
        .env_remove("WBG_REVIEWED_OFFER");
    if let Some((from, offer, until)) = review {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "Check the system clock and try again.")?
            .as_secs();
        if until <= now || until - now > 300 {
            return Err("The update review expired. Check for updates again in Settings.");
        }
        command
            .env("WBG_REVIEWED_FROM", from)
            .env("WBG_REVIEWED_OFFER", offer);
    }
    let result = command
        .args([
            "-c",
            include_str!("../../../../../packaging/wobbegong-secure-linux/install-release.sh"),
            "wobbegong-update",
            "--update-only",
        ])
        .args(flag)
        .status();
    let ok = matches!(result, Ok(status) if status.success());
    if !ok {
        eprintln!(
            "Wobbegong could not finish the update. Review the message above before retrying."
        );
    }
    println!("Press Enter to close this update prompt.");
    let _ = io::stdin().read_line(&mut answer);
    if ok { Ok(()) } else { Err("Update failed.") }
}

pub(super) fn manage_updates(action: &str, args: &[String]) -> Result<(), &'static str> {
    if action == "apply-upgrade" {
        return apply_upgrade::run(args);
    }
    if matches!(action, "install" | "automatic" | "ask" | "manual") {
        return install_update(action, args);
    }
    // ExecCondition runs in the user service itself. Do not query systemd,
    // start another service or connect to the daemon here.
    if action == "check-activation" {
        if !args.is_empty() {
            return Err("Usage: wbg updates check-activation");
        }
        return check_activation().map(drop);
    }
    if action == "run-scheduled" {
        return scheduled_restart(args);
    }
    let (role, delay) = restart_request(action, args)?;
    let pending = restart_pending(role)
        .ok_or("Cannot read restart status. Check your systemd user session.")?;
    let timer = format!("wobbegong-restart-{role}");
    let Some(when) = delay else {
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
    let RestartTime::After(minutes) = when else {
        guarded_restart(role, None)?;
        if restart_failed(role) {
            let _ = user_manager(SYSTEMCTL, &["reset-failed", &format!("{timer}.service")]);
        }
        if role == "headless" {
            println!("Restart requested. Pair the browser again and unlock the vault.");
        } else {
            println!("Restart requested. Check routing with wbg router doctor.");
        }
        return Ok(());
    };
    let package = check_installed_package(None)?;
    // Keep failed one-shot jobs visible until a new request replaces them.
    // Never reset the router or headless service's own failure state.
    if restart_failed(role) {
        user_manager(SYSTEMCTL, &["reset-failed", &format!("{timer}.service")])
            .ok_or("Could not clear the old restart job. Check wbg updates.")?;
    }
    let delay = format!("--on-active={minutes}min");
    let mut options = vec![
        "--quiet",
        "--unit",
        &timer,
        &delay,
        "--timer-property=AccuracySec=1s",
        "--timer-property=RemainAfterElapse=no",
        "--setenv=XDG_STATE_HOME",
        "--property=Type=oneshot",
        "--property=TimeoutStartSec=120s",
        "/usr/bin/wbg",
        "updates",
        "run-scheduled",
        role,
        &package.revision,
    ];
    if role == "headless" {
        options.push("--lock-vault");
    }
    user_manager(SYSTEMD_RUN, &options)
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
    let mut failed = false;
    for role in ["router", "headless"] {
        let status = match restart_pending(role) {
            Some(true) => "pending",
            _ if restart_failed(role) => {
                failed = true;
                "failed. Check the service, repair the package if needed and schedule again."
            }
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
    let record = installed_record(Duration::ZERO).unwrap_or_default();
    let package = match check_package(&record, None) {
        Ok(package) => package,
        Err(CHECK_PACKAGE) => {
            println!(
                "Could not verify a matching APT or pacman installation. Keep working services running. Check the package or use the instructions for your installation type."
            );
            return;
        }
        Err(reason) => {
            if reason == system_notice::WITHDRAWN
                && let Some(revision) = recorded_revision(&record)
            {
                println!("{:<28}{revision}", "Installed package revision");
            }
            println!("{reason}");
            return;
        }
    };
    println!("{:<28}{}", "Installed package revision", package.revision);
    if failed {
        println!("Check why the last restart failed before requesting another.");
        return;
    }
    println!(
        "\nAutomatic updates restart running apps and services, lock the vault and interrupt calls and transfers.\n\
         To restart manually\n\
         Desktop — quit and reopen Wobbegong, then unlock.\n\
         Headless — unlock again in the paired browser after running\n\
         wbg updates restart headless now --lock-vault\n\
         Router — forwarding pauses during restart. Run when a brief outage is safe\n\
         wbg updates restart router now"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_desktop_preserves_menu_actions_and_restricts_named_profiles() {
        let parse = |profile: Option<&str>, args: &[&str]| {
            desktop_flags(
                profile,
                &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            )
        };
        let flags = |args: &[&str]| parse(None, args);
        assert_eq!(flags(&[]).unwrap(), ["--allow-pinned-remote-relays"]);
        assert_eq!(
            flags(&["--choose-vault"]).unwrap(),
            ["--allow-pinned-remote-relays", "--choose-vault"]
        );
        assert_eq!(flags(&["--offline"]).unwrap(), ["--offline"]);
        assert!(flags(&["--offline", "--allow-pinned-remote-relays"]).is_err());
        assert!(flags(&["--data-dir", "/tmp"]).is_err());
        assert!(flags(&["--new"]).is_err());
        let named = |args: &[&str]| parse(Some("work"), args);
        assert_eq!(
            named(&[]).unwrap(),
            [
                "--allow-pinned-remote-relays",
                "--profile=work",
                "--existing-profile"
            ]
        );
        assert_eq!(
            named(&["--new", "--offline"]).unwrap(),
            ["--offline", "--profile=work", "--new-profile"]
        );
        for invalid in [
            &["--choose-vault"][..],
            &["--new", "--new"],
            &["--profile=other"],
            &["--data-dir", "/tmp"],
            &["--service-vault"],
            &["--allow-pinned-remote-relays"],
        ] {
            assert!(named(invalid).is_err());
        }
    }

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
            Some(RestartTime::After(10))
        );
        assert_eq!(
            parse("restart", &["router", "1440"]).unwrap().1,
            Some(RestartTime::After(1440))
        );
        assert_eq!(
            parse("restart", &["router", "now"]).unwrap().1,
            Some(RestartTime::Now)
        );
        assert!(parse("restart", &["headless", "now"]).is_err());
        assert_eq!(
            parse("restart", &["headless", "now", "--lock-vault"])
                .unwrap()
                .1,
            Some(RestartTime::Now)
        );
        assert_eq!(parse("cancel", &["headless"]).unwrap().1, None);
        assert!(scheduled_restart(&["headless".into(), "1.0.0-1".into()]).is_err());
        assert!(scheduled_restart(&["other.service".into(), "1.0.0-1".into()]).is_err());

        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("db.lck");
        fs::write(&lock, []).unwrap();
        assert!(wait_for_pacman(&lock, Duration::ZERO).is_err());
        assert!(wait_for_pacman(&lock, Duration::from_millis(1)).is_err());
        fs::remove_file(&lock).unwrap();
        assert!(wait_for_pacman(&lock, Duration::ZERO).is_ok());

        let release = format!("{BUILD_VERSION}-1");
        let expected = Some(release.as_str());
        let healthy = |name: &str| Some(format!("{name} {}\n", wbg_daemon::build_version_label()));
        for record in [
            format!("installed ok {release}"),
            format!("wobbegong {release}\n"),
        ] {
            assert_eq!(checked_revision(&record, None, healthy), expected);
            assert_eq!(checked_revision(&record, expected, healthy), expected);
            assert!(
                checked_revision(&record, expected, |name| {
                    if name == "wbgd" { None } else { healthy(name) }
                })
                .is_none()
            );
            assert!(
                checked_revision(&record, expected, |name| {
                    if name == "wobbegong" {
                        Some("wobbegong 0.0.0".into())
                    } else {
                        healthy(name)
                    }
                })
                .is_none()
            );
        }
        for record in [
            format!("unpacked ok {release}"),
            format!("installed reinstreq {release}"),
            format!("installed ok {BUILD_VERSION}-2"),
            format!("wobbegong {BUILD_VERSION}-2"),
            format!("wobbegong {release}\nother 1"),
        ] {
            assert!(
                checked_revision(&record, expected, |_| panic!(
                    "package check must run first"
                ))
                .is_none()
            );
        }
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
        assert_eq!(timer(&active.replace("enabled", "disabled")).0, Some(false));
        assert_eq!(
            timer("LoadState=loaded\nActiveState=inactive").0,
            Some(false)
        );
        assert_eq!(timer("").0, None);
        assert_eq!(
            last_result("Result=success\nExecMainExitTimestampMonotonic=0"),
            "no completed run recorded this boot"
        );
        assert_eq!(
            last_result("Result=exit-code\nExecMainExitTimestampMonotonic=123"),
            "failed"
        );
        assert_eq!(last_result("ActiveState=activating"), "in progress");
        assert_eq!(last_result("Result=success"), "unknown");
        let ok = "LoadState=loaded\nResult=success\nExecMainExitTimestampMonotonic=123";
        let failed = "LoadState=loaded\nActiveState=failed\nStatusText=private";
        for (calendar, interval) in [
            ("*:00/15:00", "every 15 minutes"),
            ("04:00:00", "daily updates around 04:00"),
        ] {
            let unit = format!(
                "{active}\nTimersCalendar={{ OnCalendar=*-*-* {calendar} ; next_elapse=... }}"
            );
            assert!(limited_schedule(&unit, ok).1.contains(interval));
        }
        for mode in ["automatic", "ask", "manual"] {
            assert!(
                manage_updates(
                    mode,
                    &[
                        "--reviewed".into(),
                        "0.1.8-1".into(),
                        "0.1.9-1".into(),
                        "123".into()
                    ]
                )
                .unwrap_err()
                .starts_with("Usage:")
            );
        }
        let (limited, report) = limited_schedule(active, ok);
        assert_eq!(limited, Some(true));
        assert!(report.contains("Wobbegong-only schedule is on"));
        assert!(report.contains("wobbegong-only-updates.service) — succeeded"));
        assert!(!report.contains("system upgrade"));
        let (limited, report) = limited_schedule(active, failed);
        assert_eq!(limited, Some(true));
        assert!(report.contains("systemctl status wobbegong-only-updates.service"));
        assert!(!report.contains("private"));
        assert_eq!(limited_schedule(active, "LoadState=masked").0, Some(false));
        assert_eq!(limited_schedule("", ok).0, None);
        assert_eq!(combined_schedule(limited, Some(true)), Some(true));
        assert_eq!(combined_schedule(limited, Some(false)), Some(true));
        assert_eq!(combined_schedule(None, Some(true)), Some(true));
        assert_eq!(combined_schedule(Some(false), Some(false)), Some(false));
        assert_eq!(combined_schedule(Some(false), None), None);
        let apt = "apt-daily-upgrade.service";
        let (available, runs) = updater_runs(apt, ok, Some(failed));
        assert_eq!(available, Some(true));
        assert!(runs.contains("apt-daily.service) — failed"));
        assert!(runs.contains("apt-daily-upgrade.service) — succeeded"));
        assert!(runs.contains("Last shared APT upgrade"));
        assert!(runs.contains("sudo apt-get update"));
        assert!(!runs.contains("private"));
        let (available, runs) = updater_runs(apt, ok, Some(""));
        assert_eq!(available, None);
        assert!(runs.contains("apt-daily.service) — unavailable"));
        assert_eq!(
            updater_runs(apt, ok, Some("LoadState=masked")).0,
            Some(false)
        );
        let (_, runs) = updater_runs(apt, failed, Some(ok));
        assert!(runs.contains("apt-daily.service) — succeeded"));
        assert!(runs.contains("systemctl status apt-daily-upgrade.service"));
        let (_, runs) = updater_runs("wobbegong-arch-updates.service", failed, None);
        assert!(runs.contains("Last full-system pacman upgrade"));
        assert!(!runs.contains("apt-daily"));
        assert!(runs.contains("systemctl status wobbegong-arch-updates.service"));
        let status = serde_json::json!({"build_version": "0.1.2\nprivate"});
        assert_eq!(running_version(&status), "running, version unavailable");
        let status = serde_json::json!({"build_version": BUILD_VERSION});
        assert_eq!(running_version(&status), BUILD_VERSION);
    }
}
