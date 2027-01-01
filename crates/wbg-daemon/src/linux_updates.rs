//! Linux Settings checks and the desktop's fixed, interactive update prompt.
//! Neither a caller nor the notice can supply a command.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process_group};
use serde_json::{Value, json};
use tokio::sync::{Semaphore, oneshot};

const INSTALLER: &str =
    include_str!("../../../packaging/wobbegong-secure-linux/install-release.sh");
static CHECK_SLOT: Semaphore = Semaphore::const_new(1);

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

pub(crate) fn open_terminal() -> bool {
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
    let mut command = Command::new(terminal);
    command
        .args([separator, "/usr/bin/wbg", "updates", "install"])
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
    let Some((version, revision)) = name
        .strip_prefix("release-")
        .and_then(|v| v.split_once('-'))
    else {
        return false;
    };
    let number = |v: &str| {
        (1..=6).contains(&v.len())
            && v.bytes().all(|b| b.is_ascii_digit())
            && (v == "0" || !v.starts_with('0'))
    };
    revision != "0"
        && number(revision)
        && version.split('.').count() == 3
        && version.split('.').all(number)
}

fn report(code: Option<i32>, output: &[u8]) -> Value {
    let (state, message) = match (code, output) {
        (Some(0), b"current\n") => (
            "current",
            "Your installed version matches the signed release.",
        ),
        (Some(0), b"newer\n") => (
            "newer",
            "Your installed version is newer than the signed release. Keep your newer version.",
        ),
        (Some(2), b"available\n") => ("available", "A newer signed release is available."),
        (Some(3), b"withdrawn-update\n") => (
            "available",
            "The publisher withdrew your installed version. Keep your data and update to the newer signed release before restarting.",
        ),
        (Some(3), b"withdrawn\n") => (
            "withdrawn",
            "The publisher paused updates or withdrew your installed version. Keep your data and read the publisher’s notice before restarting.",
        ),
        _ => (
            "unavailable",
            "Could not verify the update notice. Check your connection and installation, then try again.",
        ),
    };
    json!({ "state": state, "message": message })
}

pub(crate) async fn check() -> crate::Result<Value> {
    let Ok(permit) = CHECK_SLOT.try_acquire() else {
        return Ok(
            json!({"state":"unavailable", "message":"An update check is already running. Try again shortly."}),
        );
    };
    let (tx, rx) = oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let result = run_check(|| tx.is_closed());
        let _ = tx.send(result);
    });
    match tokio::time::timeout(Duration::from_secs(44), rx).await {
        Ok(Ok(Some(result))) => Ok(result),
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
        .env("WBG_UPDATE_CHECK_FORMAT", "state")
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
                pipe.take(32).read_to_end(&mut output).ok()?;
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
        for (code, name) in [
            (0, "current"),
            (0, "newer"),
            (2, "available"),
            (3, "withdrawn"),
        ] {
            assert_eq!(
                report(Some(code), format!("{name}\n").as_bytes())["state"],
                name
            );
        }
        let correction = report(Some(3), b"withdrawn-update\n");
        assert_eq!(correction["state"], "available");
        assert!(correction["message"].as_str().unwrap().contains("withdrew"));
        assert_eq!(report(Some(1), b"current\n")["state"], "unavailable");
        assert_eq!(report(Some(0), b"current\nother\n"), report(None, &[]));
    }
}
