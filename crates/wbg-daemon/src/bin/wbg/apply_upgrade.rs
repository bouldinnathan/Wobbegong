//! Run in the owner's systemd user session, including on the first upgrade from v0.1.8.
use super::{
    CHECK_PACKAGE, SYSTEMCTL, SYSTEMD_RUN, check_activation, check_package_for, field,
    guarded_restart, installed_record, installer_state_home, system_notice, user_manager,
};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::process::{Pid, PidfdFlags, Signal, getuid, pidfd_open, pidfd_send_signal};
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::{fs::MetadataExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use wbg_daemon::automatic_updates_selected;

const CLIENT: &str = "/usr/bin/wobbegong";
const FAILED: &str = "Could not restart Wobbegong after the package upgrade. Check wbg updates.";

fn parse_pid(pid: &str) -> Option<Pid> {
    Pid::from_raw(pid.parse::<u32>().ok()?.try_into().ok()?)
}

fn process(pid: &str) -> Option<PathBuf> {
    let pid = parse_pid(pid)?;
    let path = PathBuf::from(format!("/proc/{}", pid.as_raw_nonzero()));
    (path.metadata().ok()?.uid() == getuid().as_raw()).then_some(path)
}

fn replaced(dir: &Path, program: &str) -> bool {
    let exe = dir.join("exe");
    let (Ok(origin), Ok(old), Ok(new)) = (
        exe.read_link(),
        exe.metadata(),
        fs::symlink_metadata(program),
    ) else {
        return false;
    };
    (origin == Path::new(program) || origin == Path::new(&format!("{program} (deleted)")))
        && old.uid() == 0
        && new.uid() == 0
        && new.is_file()
        && new.mode() & 0o022 == 0
        && (old.dev(), old.ino()) != (new.dev(), new.ino())
}

fn pidfd(pid: &str) -> Option<OwnedFd> {
    pidfd_open(parse_pid(pid)?, PidfdFlags::empty()).ok()
}

fn terminate(fd: &OwnedFd, seconds: u64) -> Result<(), &'static str> {
    // The normal SIGTERM path locks the vault and waits for workers. Never escalate to SIGKILL.
    pidfd_send_signal(fd, Signal::TERM).map_err(|_| FAILED)?;
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let timeout = Duration::from_secs(seconds)
        .try_into()
        .map_err(|_| FAILED)?;
    match poll(&mut fds, Some(&timeout)) {
        Ok(1) if fds[0].revents().intersects(PollFlags::IN | PollFlags::HUP) => Ok(()),
        _ => Err(FAILED),
    }
}

fn private_window(dir: &Path) -> Option<(OwnedFd, PathBuf)> {
    // Only the direct app-mode child with a separate Wobbegong profile. Never signal a shared browser.
    let pid = dir.file_name()?.to_str()?;
    let children = fs::read_to_string(dir.join("task").join(pid).join("children")).ok()?;
    children.split_whitespace().find_map(|child| {
        let fd = pidfd(child)?;
        let path = process(child)?;
        let status = fs::read_to_string(path.join("status")).ok()?;
        if field(&status, "PPid:")?.trim() != pid {
            return None;
        }
        let args = fs::read_to_string(path.join("cmdline")).ok()?;
        let profile = app_window_profile(&args)?;
        Some((fd, profile))
    })
}

fn app_window_profile(args: &str) -> Option<PathBuf> {
    let mut fields = args.split('\0');
    let app = fields.clone().find_map(|s| s.strip_prefix("--app="))?;
    if !app.starts_with("http://127.0.0.1:")
        && !(app.starts_with("file:///")
            && app.rsplit('/').next()?.starts_with("wbg-")
            && app.ends_with(".html"))
    {
        return None;
    }
    let profile = Path::new(fields.find_map(|s| s.strip_prefix("--user-data-dir="))?);
    (profile.is_absolute() && profile.ends_with("ui-window"))
        .then(|| profile.parent().unwrap().to_owned())
}

fn relaunch(pid: &str) -> Result<(), &'static str> {
    let Some(fd) = pidfd(pid) else { return Ok(()) };
    let Some(dir) = process(pid).filter(|p| replaced(p, CLIENT)) else {
        return Ok(());
    };
    let cmdline = fs::read_to_string(dir.join("cmdline")).map_err(|_| FAILED)?;
    let mut args: Vec<_> = cmdline.split_terminator('\0').skip(1).collect();
    if args.contains(&"--service-vault-file") {
        return Ok(());
    }
    let window = private_window(&dir);
    if let Some(index) = args.iter().position(|a| *a == "--new-profile") {
        args[index] = "--existing-profile";
    }
    if let Some(index) = args.iter().position(|a| *a == "--choose-vault")
        && let Some((_, profile)) = &window
    {
        args.splice(
            index..=index,
            ["--data-dir", profile.to_str().ok_or(FAILED)?],
        );
    }
    let mut app = Command::new(CLIENT);
    let cwd = dir.join("cwd").read_link().map_err(|_| FAILED)?;
    if !cwd.is_dir() {
        return Err(FAILED);
    }
    app.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Restore only display and profile locations. Never replay credentials or log the launch arguments.
    let env = zeroize::Zeroizing::new(fs::read(dir.join("environ")).map_err(|_| FAILED)?);
    let mut state = installer_state_home().ok_or(system_notice::UNAVAILABLE)?;
    for entry in env.split(|b| *b == 0) {
        let Some((key, value)) = std::str::from_utf8(entry)
            .ok()
            .and_then(|s| s.split_once('='))
        else {
            continue;
        };
        if matches!(
            key,
            "DISPLAY"
                | "WAYLAND_DISPLAY"
                | "XAUTHORITY"
                | "XDG_DATA_HOME"
                | "XDG_CONFIG_HOME"
                | "XDG_STATE_HOME"
                | "WBG_DATA_DIR"
        ) {
            app.env(key, value);
            if key == "XDG_STATE_HOME" && !value.is_empty() {
                state = PathBuf::from(value);
            }
        }
    }
    let _package = check_package_for(&installed_record(Duration::ZERO)?, None, &state)?;
    if !automatic_updates_selected() || !replaced(&dir, CLIENT) {
        return Ok(());
    }
    terminate(&fd, 45)?;
    if let Some((browser, _)) = window {
        let _ = terminate(&browser, 10);
    }
    let _ = app.exec();
    Err(FAILED)
}

pub(super) fn run(args: &[String]) -> Result<(), &'static str> {
    if getuid().is_root() || !automatic_updates_selected() {
        return Ok(());
    }
    match args {
        [pid] => return relaunch(pid),
        [] => {}
        _ => return Err(FAILED),
    }
    // postinst runs before dpkg marks the package configured and before pacman releases its lock.
    let deadline = Instant::now() + Duration::from_secs(180);
    let _package = loop {
        match check_activation() {
            Ok(package) => break package,
            Err(system_notice::WITHDRAWN) => return Err(system_notice::WITHDRAWN),
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_secs(3)),
            Err(_) => return Err(CHECK_PACKAGE),
        }
    };
    if !automatic_updates_selected() {
        return Ok(());
    }
    let mut result = Ok(());
    for (role, binary) in [("router", "/usr/bin/wbgd"), ("headless", CLIENT)] {
        let unit = format!("wobbegong-{role}.service");
        let info = user_manager(
            SYSTEMCTL,
            &["show", "--property=ActiveState,MainPID", &unit],
        )
        .unwrap_or_default();
        if field(&info, "ActiveState=") == Some("active")
            && let Some(dir) = field(&info, "MainPID=").and_then(process)
            && replaced(&dir, binary)
            && guarded_restart(role, None).is_err()
        {
            result = Err(FAILED);
        }
    }
    for entry in fs::read_dir("/proc").map_err(|_| FAILED)?.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str() else { continue };
        if process(pid).is_some_and(|dir| replaced(&dir, CLIENT))
            && user_manager(
                SYSTEMD_RUN,
                &[
                    "--quiet",
                    "--collect",
                    "--no-block",
                    &format!("--unit=wobbegong-updated-{pid}"),
                    "/usr/bin/wbg",
                    "updates",
                    "apply-upgrade",
                    pid,
                ],
            )
            .is_none()
        {
            result = Err(FAILED);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_restart_leaves_shared_browsers_and_current_binaries_alone() {
        assert!(app_window_profile("chrome\0--app=http://127.0.0.1:1234/\0").is_none());
        assert!(app_window_profile("chrome\0--user-data-dir=/tmp/ui-window\0").is_none());
        assert!(
            app_window_profile(
                "chrome\0--app=http://127.0.0.1:1234/\0--user-data-dir=/tmp/default\0"
            )
            .is_none()
        );
        assert_eq!(
            app_window_profile(
                "chrome\0--app=http://127.0.0.1:1234/\0--user-data-dir=/tmp/vault/ui-window\0"
            ),
            Some("/tmp/vault".into())
        );
        assert!(!replaced(Path::new("/proc/self"), CLIENT));
        assert!(!replaced(
            Path::new("/proc/self"),
            std::env::current_exe().unwrap().to_str().unwrap()
        ));
        assert!(process("../self").is_none());
        assert!(process("-1").is_none());
        assert_eq!(
            app_window_profile(
                "chrome\0--app=file:///tmp/wbg-abCD01.html\0--user-data-dir=/tmp/chat/ui-window\0"
            ),
            Some("/tmp/chat".into())
        );
    }

    #[test]
    fn automatic_restart_waits_for_a_graceful_exit() {
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "trap 'exit 23' TERM; echo ready; while :; do sleep 0.05; done",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::BufRead;
        let mut ready = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready, "ready\n");
        let fd = pidfd(&child.id().to_string()).unwrap();
        terminate(&fd, 3).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(23));
    }
}
