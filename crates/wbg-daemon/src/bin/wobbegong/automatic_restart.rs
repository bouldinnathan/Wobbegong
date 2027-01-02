//! Only a public package's systemd user unit understands the restart exit code.
use std::process::ExitCode;
use wbg_daemon::DaemonHandle;

#[cfg(not(target_os = "linux"))]
pub async fn wait(_: &DaemonHandle, _: &str, _: &str) -> ExitCode {
    std::future::pending().await
}

#[cfg(target_os = "linux")]
pub use linux::wait;

#[cfg(target_os = "linux")]
mod linux {
    use super::{DaemonHandle, ExitCode};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::Duration;

    const CHECKER: &str = "/usr/bin/wbg";

    fn executable(path: &str) -> Option<(u64, u64)> {
        let file = std::fs::symlink_metadata(path).ok()?;
        (file.is_file() && file.uid() == 0 && file.mode() & 0o022 == 0 && file.mode() & 0o111 != 0)
            .then(|| (file.dev(), file.ino()))
    }

    fn replaced(path: &str, origin: &Path, running: (u64, u64), installed: (u64, u64)) -> bool {
        running != installed
            && (origin == Path::new(path) || origin == Path::new(&format!("{path} (deleted)")))
    }

    fn replacement(path: &str) -> Option<(u64, u64)> {
        let origin = std::fs::read_link("/proc/self/exe").ok()?;
        let running = std::fs::metadata("/proc/self/exe").ok()?;
        let installed = executable(path)?;
        replaced(path, &origin, (running.dev(), running.ino()), installed).then_some(installed)
    }

    async fn activation_ready() -> bool {
        let mut check = tokio::process::Command::new(CHECKER);
        check
            .args(["updates", "check-activation"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        matches!(
            tokio::time::timeout(Duration::from_secs(30), check.status()).await,
            Ok(Ok(status)) if status.success()
        )
    }

    pub async fn wait(handle: &DaemonHandle, role: &str, path: &str) -> ExitCode {
        if std::env::var("WBG_AUTOMATIC_RESTART").as_deref() != Ok(role)
            || ["INVOCATION_ID", "NOTIFY_SOCKET"]
                .iter()
                .any(|name| std::env::var_os(name).is_none_or(|value| value.is_empty()))
        {
            return std::future::pending().await;
        }

        loop {
            // Local inode checks only. Package installation has its own schedule.
            tokio::time::sleep(Duration::from_secs(60)).await;
            if let Some(candidate) = replacement(path)
                && wbg_daemon::automatic_updates_selected()
                && let Some(checker) = executable(CHECKER)
                && activation_ready().await
                && replacement(path) == Some(candidate)
                && executable(CHECKER) == Some(checker)
                && wbg_daemon::automatic_updates_selected()
                && handle.begin_idle_restart()
            {
                eprintln!("Wobbegong update ready. Restarting idle {role} through systemd.");
                return ExitCode::from(75);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn automatic_restart_requires_replacement_of_the_running_package() {
            let path = "/usr/bin/wbgd";
            let old = (1, 2);
            let new = (1, 3);
            assert!(!replaced(path, Path::new(path), old, old));
            assert!(!replaced(path, Path::new("/opt/wbgd (deleted)"), old, new));
            let deleted = Path::new("/usr/bin/wbgd (deleted)");
            assert!(replaced(path, deleted, old, new));
            assert!(replaced(path, Path::new(path), old, new));
        }
    }
}
