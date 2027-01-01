//! Linux Settings checks and the desktop's fixed, interactive update prompt.
//! Neither a caller nor the notice can supply a command.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::process::{Pid, Signal, kill_process_group};
use serde_json::{Value, json};
use tokio::sync::{Semaphore, oneshot};

const INSTALLER: &str =
    include_str!("../../../packaging/wobbegong-secure-linux/install-release.sh");
static CHECK_SLOT: Semaphore = Semaphore::const_new(1);
const FRESH_SECONDS: u64 = 300;

// Only the fixed local terminal can consume this hint. No revision, path or
// command comes from a browser. Paired browsers can check for updates but
// cannot replace the desktop's decision, including during a vault lock.
static REVIEW: Mutex<Option<Review>> = Mutex::new(None);

struct Review {
    generation: u64,
    installed: String,
    offered: String,
    until: u64,
    checked: Instant,
}

fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

pub(crate) fn desktop_terminal() -> Option<(&'static str, &'static str)> {
    if std::env::current_exe().ok()?.as_path() != Path::new("/usr/bin/wobbegong")
        || !["WAYLAND_DISPLAY", "DISPLAY"]
            .iter()
            .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()))
    {
        return None;
    }
    // Use the preferred terminal when supported. Never consult arbitrary
    // terminal command strings, a browser-supplied filename or a shell alias.
    [
        ("/usr/bin/xdg-terminal-exec", "--"),
        ("/usr/bin/x-terminal-emulator", "-e"),
        ("/usr/bin/konsole", "-e"),
        ("/usr/bin/gnome-terminal", "--"),
        ("/usr/bin/xfce4-terminal", "-x"),
        ("/usr/bin/alacritty", "-e"),
        ("/usr/bin/xterm", "-e"),
    ]
    .into_iter()
    .find(|(path, _)| {
        Path::new(path)
            .metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}

pub(crate) fn open_terminal(generation: u64) -> bool {
    static LAST_OPEN: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
    let Some((terminal, separator)) = desktop_terminal() else {
        return false;
    };
    let Ok(mut previous) = LAST_OPEN.try_lock() else {
        return false;
    };
    if previous.is_some_and(|last| last.elapsed() < Duration::from_secs(5)) {
        return false;
    }
    let Ok(mut pending) = REVIEW.try_lock() else {
        return false;
    };
    let Some(review) = pending.as_ref().filter(|r| {
        r.generation == generation
            && r.checked.elapsed().as_secs() < FRESH_SECONDS
            && now().is_some_and(|t| t < r.until)
    }) else {
        return false;
    };
    let mut command = Command::new(terminal);
    command
        .args([
            separator,
            "/usr/bin/wbg",
            "updates",
            "install",
            "--reviewed",
        ])
        .arg(&review.installed)
        .arg(&review.offered)
        .arg(review.until.to_string())
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for name in [
        "HOME",
        "USER",
        "LANG",
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "XDG_CURRENT_DESKTOP",
        "XDG_STATE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let Ok(mut terminal) = command.spawn() else {
        return false;
    };
    *pending = None;
    *previous = Some(Instant::now());
    std::thread::spawn(move || {
        let _ = terminal.wait();
    });
    true
}

pub(crate) fn empty_request(body: &[u8]) -> bool {
    body.len() <= 64
        && matches!(serde_json::from_slice::<Value>(body), Ok(Value::Object(fields)) if fields.is_empty())
}

pub(crate) fn installation() -> &'static str {
    let Ok(exe) = std::env::current_exe() else {
        return "unknown";
    };
    identify(&exe, std::env::var_os("HOME").as_deref().map(Path::new))
}

fn identify(exe: &Path, home: Option<&Path>) -> &'static str {
    if exe == Path::new("/usr/bin/wobbegong") || exe == Path::new("/usr/bin/wbgd") {
        return "package";
    }
    let Some(home) = home.filter(|p| p.is_absolute()) else {
        return "unknown";
    };
    let root = home.join("Wobbegong-portable");
    let private = |path: &Path| {
        path.symlink_metadata().is_ok_and(|info| {
            info.is_dir()
                && info.uid() == rustix::process::getuid().as_raw()
                && info.mode() & 0o077 == 0
        })
    };
    if exe.starts_with(&root)
        && private(&root)
        && let Ok(target) = root.join("current").read_link()
        && target.to_str().is_some_and(stable_release)
        && exe == root.join(&target).join("wobbegong")
        && private(&root.join(target))
    {
        return "portable";
    }
    "unknown"
}

fn stable_release(name: &str) -> bool {
    name.strip_prefix("release-").and_then(revision).is_some()
}

/// Parse a Linux package's major, minor, patch and nonzero release numbers.
pub fn revision(text: &str) -> Option<[u32; 4]> {
    let (version, release) = text.split_once('-')?;
    let mut numbers = version.split('.').chain([release]);
    let mut parsed = [0; 4];
    for value in &mut parsed {
        let number = numbers.next()?;
        if !(1..=6).contains(&number.len())
            || !number.bytes().all(|b| b.is_ascii_digit())
            || (number.starts_with('0') && number.len() > 1)
        {
            return None;
        }
        *value = number.parse().ok()?;
    }
    (numbers.next().is_none() && parsed[3] != 0).then_some(parsed)
}

fn report(code: Option<i32>, output: &[u8]) -> Value {
    let message = match (code, output) {
        // The installer rechecks the package lock after verifying the signature.
        (Some(1), b"pacman-busy\n" | b"checking\npacman-busy\n") => {
            "Pacman is busy. Wait for the package transaction to finish, then retry."
        }
        (Some(1), b"installer-busy\n") => {
            "Another installer or update check is running. Wait for it to finish, then retry."
        }
        (Some(1), b"missing-gpg\n") => "Install GnuPG (gpg) to verify updates, then retry.",
        (Some(1), b"missing-flock\n") => {
            "Install flock (util-linux) to check for updates, then retry."
        }
        (Some(1), b"missing-python3\n") => "Install Python 3 to check for updates, then retry.",
        (Some(1), b"missing-curl\n") => "Install curl to download update notices, then retry.",
        (Some(1), b"download\n") => {
            "Could not download the update notice. Check your connection and try again."
        }
        _ => {
            if let Some(body) = output.strip_prefix(b"checking\n") {
                return checked_report(code, body, now()).unwrap_or_else(|| {
                    json!({"state":"unverified","message":"Could not verify the signed update notice. Check the clock and try again."})
                });
            }
            "Could not complete the update check. Check your installation and connection, then retry."
        }
    };
    json!({"state":"unavailable","message":message})
}

fn checked_report(code: Option<i32>, output: &[u8], time: Option<u64>) -> Option<Value> {
    let checked_at = time?;
    let line = std::str::from_utf8(output).ok()?.strip_suffix('\n')?;
    let mut parts = line.split(' ');
    let outcome = parts.next()?;
    let installed = parts.next()?;
    let local = revision(installed)?;
    let offer = parts.next()?;
    let expiry = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() || expiry <= checked_at {
        return None;
    }
    let offered = if offer == "-" {
        None
    } else {
        Some(revision(offer)?)
    };
    let (state, message) = match (code?, outcome) {
        (0, "current") if offered == Some(local) => (
            "current",
            "Your installed version matches the signed release.",
        ),
        (0, "newer") if offered.is_some_and(|r| r < local) => (
            "newer",
            "Your installed version is newer than the signed release. Keep your newer version.",
        ),
        (2, "available") if offered.is_some_and(|r| r > local) => {
            ("available", "A newer signed release is available.")
        }
        (3, "withdrawn-update") if offered.is_some_and(|r| r > local) => (
            "available",
            "The publisher withdrew your installed version. Keep your data and update to the newer signed release before restarting.",
        ),
        (3, "withdrawn") if offered.is_none() => (
            "withdrawn",
            "The publisher paused updates or withdrew your installed version. Keep your data and read the publisher’s notice before restarting.",
        ),
        _ => return None,
    };
    Some(json!({
        "state": state, "message": message, "installed": installed,
        "offered": offered.map(|_| offer), "checked_at": checked_at,
        "valid_until": expiry.min(checked_at.saturating_add(FRESH_SECONDS))
    }))
}

pub(crate) async fn check(desktop: Option<u64>) -> crate::Result<Value> {
    let Ok(permit) = CHECK_SLOT.try_acquire() else {
        return Ok(
            json!({"state":"unavailable", "message":"An update check is already running. Try again shortly."}),
        );
    };
    if desktop.is_some()
        && let Ok(mut pending) = REVIEW.lock()
    {
        *pending = None;
    }
    let (tx, rx) = oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let result = run_check(|| tx.is_closed());
        let _ = tx.send((result, permit));
    });
    match tokio::time::timeout(Duration::from_secs(44), rx).await {
        Ok(Ok((Some(result), _permit))) => {
            if let Some(generation) = desktop
                && result["state"] == "available"
                && installation() == "package"
                && let Ok(mut pending) = REVIEW.lock()
            {
                *pending = Some(Review {
                    generation,
                    installed: result["installed"].as_str().unwrap_or_default().to_owned(),
                    offered: result["offered"].as_str().unwrap_or_default().to_owned(),
                    until: result["valid_until"].as_u64().unwrap_or_default(),
                    checked: Instant::now(),
                });
            }
            Ok(result)
        }
        _ => Ok(report(None, &[])),
    }
}

fn run_check(cancelled: impl Fn() -> bool) -> Option<Value> {
    let args: &[&str] = match installation() {
        "package" => &["--check-system"],
        "portable" => &["--check-portable", "stable"],
        _ => return None,
    };
    let home = PathBuf::from(std::env::var_os("HOME")?);
    if !home.is_absolute() {
        return None;
    }
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", INSTALLER, "wobbegong-update-check"])
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", home)
        .env("WBG_UPDATE_CHECK_FORMAT", "state-v2")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    // Read and remember withdrawals in the same directory as the installer.
    if let Some(state) = std::env::var_os("XDG_STATE_HOME").filter(|p| !p.is_empty()) {
        if !Path::new(&state).is_absolute() {
            return None;
        }
        command.env("XDG_STATE_HOME", state);
    }
    if cancelled() {
        return None;
    }
    let mut child = command.spawn().ok()?;
    let deadline = Instant::now() + Duration::from_secs(42);
    while !cancelled() && Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => {
                let pipe = child.stdout.take()?;
                rustix::fs::fcntl_setfl(&pipe, rustix::fs::OFlags::NONBLOCK).ok()?;
                let mut output = Vec::new();
                pipe.take(129).read_to_end(&mut output).ok()?;
                return Some(report(status.code(), &output));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(80)),
            Err(_) => break,
        }
    }
    // Drop the transfer too on lock, lost session or timeout. Give the shell
    // a chance to run its temporary-directory cleanup trap before escalation.
    let group = Pid::from_child(&child);
    let _ = kill_process_group(group, Signal::TERM);
    for _ in 0..10 {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return None;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    let _ = kill_process_group(group, Signal::KILL);
    let _ = child.wait();
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};

    #[test]
    fn checks_require_exact_installation_and_fixed_notice_result() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("Wobbegong-portable");
        let release = root.join("release-0.1.5-1");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&release)
            .unwrap();
        let kind = |p: &Path| identify(p, Some(home.path()));
        let exe = release.join("wobbegong");
        assert_eq!(kind(Path::new("/usr/bin/wbgd")), "package");
        assert_eq!(kind(Path::new("/usr/local/bin/wobbegong")), "unknown");
        assert_eq!(kind(&exe), "unknown");
        symlink("release-0.1.5-1", root.join("current")).unwrap();
        assert_eq!(kind(&exe), "portable");
        assert_eq!(kind(&root.join("release-0.1.4-1/wobbegong")), "unknown");
        assert!(!stable_release("preview-0.1.5-1"));
        assert!(!stable_release("release-0.1.5-1/../custom"));
        assert!(empty_request(b"{}"));
        assert!(!empty_request(br#"{"command":"--desktop"}"#));
        assert!(!empty_request(b"[]"));
        for (code, name, offer) in [
            (0, "current", "0.1.9-1"),
            (0, "newer", "0.1.8-2"),
            (2, "available", "0.1.10-1"),
            (3, "withdrawn", "-"),
        ] {
            let body = format!("{name} 0.1.9-1 {offer} 500\n");
            let result = checked_report(Some(code), body.as_bytes(), Some(100)).unwrap();
            assert_eq!(result["state"], name);
            assert_eq!(result["installed"], "0.1.9-1");
            assert_eq!(result["offered"].as_str(), (offer != "-").then_some(offer));
            assert_eq!(result["valid_until"], 400);
        }
        let correction = checked_report(
            Some(3),
            b"withdrawn-update 0.1.9-1 0.1.10-1 125\n",
            Some(100),
        )
        .unwrap();
        assert_eq!(correction["state"], "available");
        assert!(correction["message"].as_str().unwrap().contains("withdrew"));
        assert_eq!(correction["valid_until"], 125);
        for body in [
            "available 0.1.9-1 0.1.10-1 100\n",
            "available 0.1.9-1 0.1.8-1 500\n",
            "current 0.1.9-1 0.1.9-1 500\n",
            "available 0.1.9-1 0.01.10-1 500\n",
            "available 0.1.9-1 0.1.10-1 500\nextra\n",
        ] {
            assert!(checked_report(Some(2), body.as_bytes(), Some(100)).is_none());
        }
        assert_eq!(report(Some(1), b"current\n")["state"], "unavailable");
        assert_eq!(report(Some(1), b"checking\n")["state"], "unverified");
        for (reason, guidance) in [
            ("pacman-busy", "Pacman"),
            ("checking\npacman-busy", "Pacman"),
            ("installer-busy", "Another installer"),
            ("missing-gpg", "GnuPG"),
            ("missing-flock", "flock"),
            ("missing-python3", "Python 3"),
            ("missing-curl", "curl"),
            ("download", "connection"),
        ] {
            let error = report(Some(1), format!("{reason}\n").as_bytes());
            assert_eq!(error["state"], "unavailable");
            assert!(error["message"].as_str().unwrap().contains(guidance));
        }
        assert_eq!(
            report(Some(1), b"checking\npacman-busy\nextra\n")["state"],
            "unverified"
        );
    }
}
