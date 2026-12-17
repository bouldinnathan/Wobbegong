//! Helpers compiled only through the repository's private unit-test module.

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

const HARNESS_MARKER: &[u8] = b"wobbegong-native-custody-private-v1\n";
const MAX_RECORD: usize = 64;

#[derive(Debug, Eq, PartialEq)]
pub(super) enum ObservationError {
    Io,
    EarlyExit,
    Timeout,
    WrongSignal,
}

pub(super) fn marker_absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn same_file(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    after.is_file()
        && (
            before.dev(),
            before.ino(),
            before.uid(),
            before.mode(),
            before.nlink(),
            before.len(),
        ) == (
            after.dev(),
            after.ino(),
            after.uid(),
            after.mode(),
            after.nlink(),
            after.len(),
        )
}

pub(super) fn exact_record(path: &Path, expected: &[u8], owner: u32) -> bool {
    if expected.is_empty() || expected.len() > MAX_RECORD {
        return false;
    }
    let Ok(before) = fs::symlink_metadata(path) else {
        return false;
    };
    if !before.is_file()
        || before.uid() != owner
        || before.mode() & 0o7777 != 0o600
        || before.nlink() != 1
        || usize::try_from(before.len()).ok() != Some(expected.len())
    {
        return false;
    }
    // Refuse a symlink swap; a FIFO swap cannot block the open before fstat.
    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    if !file
        .metadata()
        .is_ok_and(|opened| same_file(&before, &opened))
    {
        return false;
    }
    let mut bytes = Vec::with_capacity(MAX_RECORD + 1);
    Read::by_ref(&mut file)
        .take(65)
        .read_to_end(&mut bytes)
        .is_ok()
        && bytes == expected
        && file
            .metadata()
            .is_ok_and(|after| same_file(&before, &after))
}

pub(super) fn owned_directory(path: &Path, owner: u32) -> bool {
    path.is_absolute()
        && path.canonicalize().is_ok_and(|canonical| canonical == path)
        && fs::symlink_metadata(path).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o7777 == 0o700
        })
}

pub(super) fn private_root() -> Option<PathBuf> {
    let path = super::native_directory()?;
    let root = path
        .parent()
        .expect("private repository crash parent required");
    let owner = fs::symlink_metadata(root)
        .expect("private repository crash root unavailable")
        .uid();
    let status =
        fs::read_to_string("/proc/self/status").expect("private process identity unavailable");
    let uids: Vec<_> = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .expect("private process identity unavailable")
        .split_whitespace()
        .skip(1)
        .collect();
    assert!(
        owner != 0 && uids.len() == 4 && uids.iter().all(|uid| uid.parse::<u32>() == Ok(owner)),
        "private repository crash UID mismatch"
    );
    assert!(
        path == root.join("tests") && owned_directory(root, owner) && owned_directory(&path, owner),
        "private repository crash directory mismatch"
    );
    assert!(
        std::env::var_os("WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST").as_deref()
            == Some(std::ffi::OsStr::new("1")),
        "private repository crash opt-in required"
    );
    for (name, variable) in [
        ("data", "XDG_DATA_HOME"),
        ("config", "XDG_CONFIG_HOME"),
        ("cache", "XDG_CACHE_HOME"),
        ("state", "XDG_STATE_HOME"),
        ("runtime", "XDG_RUNTIME_DIR"),
    ] {
        let directory = root.join(name);
        assert!(
            owned_directory(&directory, owner),
            "private repository crash directory mismatch"
        );
        assert!(
            std::env::var_os(variable).as_deref() == Some(directory.as_os_str()),
            "private repository crash environment mismatch"
        );
    }
    assert!(exact_record(
        &root.join("private-marker"),
        HARNESS_MARKER,
        owner
    ));
    let bus =
        fs::symlink_metadata(root.join("bus")).expect("private repository crash bus unavailable");
    assert!(bus.file_type().is_socket() && bus.uid() == owner);
    let address =
        std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("private repository crash bus required");
    let expected = format!("unix:path={}", root.join("bus").display());
    assert!(
        address == expected
            || address.strip_prefix(&expected).is_some_and(|suffix| {
                suffix.strip_prefix(",guid=").is_some_and(|guid| {
                    guid.len() == 32 && guid.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            }),
        "private repository crash bus mismatch"
    );
    Some(path)
}

// The fixed child interface permits deterministic error/cleanup regressions.
// It and all implementations are absent from normal library builds.
pub(super) trait CrashProcess {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    fn kill(&mut self) -> io::Result<()>;
    fn wait(&mut self) -> io::Result<ExitStatus>;
}

impl CrashProcess for Child {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        Child::try_wait(self)
    }
    fn kill(&mut self) -> io::Result<()> {
        Child::kill(self)
    }
    fn wait(&mut self) -> io::Result<ExitStatus> {
        Child::wait(self)
    }
}

pub(super) struct OwnedChild<P: CrashProcess> {
    process: P,
    reaped: bool,
}

impl<P: CrashProcess> OwnedChild<P> {
    pub(super) fn new(process: P) -> Self {
        Self {
            process,
            reaped: false,
        }
    }

    fn exited(&mut self) -> Result<bool, ObservationError> {
        let status = self.process.try_wait().map_err(|_| ObservationError::Io)?;
        self.reaped |= status.is_some();
        Ok(self.reaped)
    }

    fn kill_and_reap(&mut self) -> Result<(), ObservationError> {
        if self.reaped {
            return Err(ObservationError::EarlyExit);
        }
        self.process.kill().map_err(|_| ObservationError::Io)?;
        let status = self.process.wait().map_err(|_| ObservationError::Io)?;
        self.reaped = true;
        if status.signal() != Some(9) {
            return Err(ObservationError::WrongSignal);
        }
        Ok(())
    }
}

impl<P: CrashProcess> Drop for OwnedChild<P> {
    fn drop(&mut self) {
        if self.reaped || self.exited() == Ok(true) {
            return;
        }
        // Best-effort owned cleanup; do not block waiting after a failed kill.
        // The isolated suite's outer supervisor still bounds the process group.
        if self.process.kill().is_ok() {
            let _ = self.process.wait();
        }
    }
}

pub(super) async fn observe_and_kill<P: CrashProcess>(
    child: &mut OwnedChild<P>,
    marker: &Path,
    expected: &[u8],
    owner: u32,
    timeout: Duration,
) -> Result<(), ObservationError> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if child.exited()? {
            return Err(ObservationError::EarlyExit);
        }
        if exact_record(marker, expected, owner) {
            return child.kill_and_reap();
        }
        // A freshly opened record may be transiently empty during its write.
        // No malformed/partial record may trigger the checkpoint kill.
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(ObservationError::Timeout)
}

#[test]
#[ignore = "fixed owned-child cleanup probe only; no native storage access"]
fn ownership_probe_worker() {
    assert!(
        std::env::var_os("WOBBEGONG_NATIVE_CRASH_OBSERVER_WORKER").as_deref()
            == Some(std::ffi::OsStr::new("1")),
        "private ownership probe required"
    );
    std::thread::sleep(Duration::from_secs(30));
}

struct ObservedProcess<'a> {
    child: &'a mut Child,
    waited: &'a mut Option<ExitStatus>,
}

impl CrashProcess for ObservedProcess<'_> {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }
    fn kill(&mut self) -> io::Result<()> {
        self.child.kill()
    }
    fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.child.wait()?;
        *self.waited = Some(status);
        Ok(status)
    }
}

fn spawn_ownership_probe() -> Child {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "platform::custody_tests::crash_observation::ownership_probe_worker",
            "--ignored",
            "--test-threads=1",
        ])
        .env_clear()
        .env("WOBBEGONG_NATIVE_CRASH_OBSERVER_WORKER", "1")
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("private ownership probe could not start")
}

#[test]
fn owned_child_unwind_reaps_actual_probe() {
    let mut child = spawn_ownership_probe();
    let mut waited = None;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = OwnedChild::new(ObservedProcess {
            child: &mut child,
            waited: &mut waited,
        });
        panic!("synthetic observation unwind");
    }));
    assert!(result.is_err());
    assert!(waited.is_some_and(|status| status.signal() == Some(9)));
    assert!(child.try_wait().unwrap().is_some());
}

#[tokio::test]
async fn owned_child_timeout_reaps_actual_probe() {
    let mut child = spawn_ownership_probe();
    let mut waited = None;
    {
        let mut guard = OwnedChild::new(ObservedProcess {
            child: &mut child,
            waited: &mut waited,
        });
        // Zero deadline returns before inspecting any marker or state path.
        assert_eq!(
            observe_and_kill(&mut guard, Path::new("unused"), b"cut", 0, Duration::ZERO).await,
            Err(ObservationError::Timeout)
        );
    }
    assert!(waited.is_some_and(|status| status.signal() == Some(9)));
    assert!(child.try_wait().unwrap().is_some());
}

#[path = "crash_observation_tests.rs"]
mod tests;
