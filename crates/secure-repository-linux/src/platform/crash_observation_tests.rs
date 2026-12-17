use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

fn temporary_directory() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "wobbegong-crash-observation-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}

fn record(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    std::io::Write::write_all(&mut file, bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn exact_record_rejects_namespace_and_marker_adversaries() {
    let directory = temporary_directory();
    let owner = fs::symlink_metadata(&directory).unwrap().uid();
    let marker = directory.join("marker");
    let expected = b"prepared\n";
    record(&marker, expected);
    assert!(exact_record(&marker, expected, owner));
    assert!(!exact_record(&marker, b"wrong\n", owner));
    assert!(!exact_record(&marker, &[0; 65], owner));
    assert!(!exact_record(&marker, b"", owner));
    assert!(!exact_record(&marker, expected, owner.wrapping_add(1)));
    assert!(!exact_record(&directory, expected, owner));
    assert!(!exact_record(&directory.join("missing"), expected, owner));
    let oversized = directory.join("oversized");
    record(&oversized, &[b'x'; 65]);
    assert!(!exact_record(&oversized, expected, owner));
    let empty = directory.join("empty");
    record(&empty, b"");
    assert!(!exact_record(&empty, expected, owner));
    let fifo = directory.join("fifo");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    assert!(!exact_record(&fifo, expected, owner));

    let linked = directory.join("symlink");
    symlink(&marker, &linked).unwrap();
    assert!(!exact_record(&linked, expected, owner));
    fs::remove_file(&linked).unwrap();
    let hard = directory.join("hardlink");
    fs::hard_link(&marker, &hard).unwrap();
    assert!(!exact_record(&marker, expected, owner));
    fs::remove_file(&hard).unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!exact_record(&marker, expected, owner));
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o1600)).unwrap();
    assert!(!exact_record(&marker, expected, owner));
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(exact_record(&marker, expected, owner));
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn marker_absent_is_strict_about_missing_entries() {
    let directory = temporary_directory();
    let marker = directory.join("marker");
    assert!(marker_absent(&marker));
    record(&marker, b"x");
    assert!(!marker_absent(&marker));
    assert!(!marker_absent(&directory));
    assert!(!marker_absent(&marker.join("not-a-directory")));
    let link = directory.join("dangling");
    symlink(directory.join("missing-target"), &link).unwrap();
    assert!(!marker_absent(&link));
    fs::remove_dir_all(directory).unwrap();
}

struct Log {
    events: Vec<&'static str>,
    try_wait: VecDeque<io::Result<Option<std::process::ExitStatus>>>,
    kill: VecDeque<io::Result<()>>,
    wait: VecDeque<io::Result<std::process::ExitStatus>>,
}

struct FakeProcess(Rc<RefCell<Log>>);

impl CrashProcess for FakeProcess {
    fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        let mut log = self.0.borrow_mut();
        log.events.push("try_wait");
        log.try_wait.pop_front().unwrap_or(Ok(None))
    }

    fn kill(&mut self) -> io::Result<()> {
        let mut log = self.0.borrow_mut();
        log.events.push("kill");
        log.kill.pop_front().expect("unexpected fake kill")
    }

    fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        let mut log = self.0.borrow_mut();
        log.events.push("wait");
        log.wait.pop_front().expect("unexpected fake wait")
    }
}

fn fake(
    try_wait: io::Result<Option<std::process::ExitStatus>>,
    kill: io::Result<()>,
    wait: io::Result<std::process::ExitStatus>,
) -> (OwnedChild<FakeProcess>, Rc<RefCell<Log>>) {
    let log = Rc::new(RefCell::new(Log {
        events: Vec::new(),
        try_wait: VecDeque::from([try_wait]),
        kill: VecDeque::from([kill]),
        wait: VecDeque::from([wait]),
    }));
    (OwnedChild::new(FakeProcess(log.clone())), log)
}

#[tokio::test]
async fn early_exit_never_signals_or_waits_again() {
    let (mut child, log) = fake(
        Ok(Some(std::process::ExitStatus::from_raw(0))),
        Ok(()),
        Ok(std::process::ExitStatus::from_raw(0)),
    );
    let directory = temporary_directory();
    let result = observe_and_kill(
        &mut child,
        &directory.join("missing"),
        b"x",
        1,
        std::time::Duration::from_secs(5),
    )
    .await;
    assert_eq!(result, Err(ObservationError::EarlyExit));
    assert_eq!(log.borrow().events, ["try_wait"]);
    drop(child);
    assert_eq!(log.borrow().events, ["try_wait"]);
    fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn only_sigkill_is_accepted_after_exact_marker() {
    let directory = temporary_directory();
    let marker = directory.join("marker");
    record(&marker, b"cut\n");
    for raw in [0, 1 << 8, 9 << 8, 15, 11, 9] {
        let (mut child, log) = fake(
            Ok(None),
            Ok(()),
            Ok(std::process::ExitStatus::from_raw(raw)),
        );
        let expected = if raw == 9 {
            Ok(())
        } else {
            Err(ObservationError::WrongSignal)
        };
        assert_eq!(
            observe_and_kill(
                &mut child,
                &marker,
                b"cut\n",
                fs::symlink_metadata(&directory).unwrap().uid(),
                std::time::Duration::from_secs(5)
            )
            .await,
            expected
        );
        drop(child);
        assert_eq!(log.borrow().events, ["try_wait", "kill", "wait"]);
    }
    fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn timeout_then_drop_cleans_only_the_owned_child() {
    let directory = temporary_directory();
    let (mut child, log) = fake(Ok(None), Ok(()), Ok(std::process::ExitStatus::from_raw(9)));
    let result = observe_and_kill(
        &mut child,
        &directory.join("missing"),
        b"cut\n",
        1,
        std::time::Duration::ZERO,
    )
    .await;
    assert_eq!(result, Err(ObservationError::Timeout));
    drop(child);
    assert_eq!(log.borrow().events, ["try_wait", "kill", "wait"]);
    fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn observation_io_failure_is_reported_and_drop_still_reaps() {
    let directory = temporary_directory();
    let (mut child, log) = fake(
        Err(io::Error::other("poll")),
        Ok(()),
        Ok(std::process::ExitStatus::from_raw(9)),
    );
    assert_eq!(
        observe_and_kill(
            &mut child,
            &directory.join("missing"),
            b"cut\n",
            1,
            std::time::Duration::from_secs(5)
        )
        .await,
        Err(ObservationError::Io)
    );
    drop(child);
    assert_eq!(
        log.borrow().events,
        ["try_wait", "try_wait", "kill", "wait"]
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn owned_directory_requires_exact_private_real_directory() {
    let directory = temporary_directory();
    let owner = fs::symlink_metadata(&directory).unwrap().uid();
    assert!(owned_directory(&directory, owner));
    assert!(!owned_directory(&directory, owner.wrapping_add(1)));
    assert!(!owned_directory(Path::new("relative"), owner));
    let linked = directory.join("linked");
    symlink(&directory, &linked).unwrap();
    assert!(!owned_directory(&linked, owner));
    let file = directory.join("file");
    record(&file, b"x");
    assert!(!owned_directory(&file, owner));
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(!owned_directory(&directory, owner));
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn malformed_or_absent_marker_never_authorizes_checkpoint_kill() {
    let directory = temporary_directory();
    let owner = fs::symlink_metadata(&directory).unwrap().uid();
    record(&directory.join("wrong"), b"not-cut\n");
    record(&directory.join("partial"), b"");
    symlink(directory.join("missing"), directory.join("dangling")).unwrap();
    for name in ["missing", "wrong", "partial", "dangling"] {
        let (mut child, log) = fake(Ok(None), Ok(()), Ok(std::process::ExitStatus::from_raw(9)));
        log.borrow_mut()
            .try_wait
            .push_back(Ok(Some(std::process::ExitStatus::from_raw(1 << 8))));
        assert_eq!(
            observe_and_kill(
                &mut child,
                &directory.join(name),
                b"cut\n",
                owner,
                Duration::from_secs(5)
            )
            .await,
            Err(ObservationError::EarlyExit)
        );
        drop(child);
        assert_eq!(log.borrow().events, ["try_wait", "try_wait"]);
    }
    fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn kill_and_wait_failures_cannot_pass_and_cleanup_retries_owned_child() {
    let directory = temporary_directory();
    let owner = fs::symlink_metadata(&directory).unwrap().uid();
    let marker = directory.join("marker");
    record(&marker, b"cut\n");
    for fail_kill in [true, false] {
        let (mut child, log) = fake(
            Ok(None),
            if fail_kill {
                Err(io::Error::other("kill"))
            } else {
                Ok(())
            },
            if fail_kill {
                Ok(std::process::ExitStatus::from_raw(9))
            } else {
                Err(io::Error::other("wait"))
            },
        );
        log.borrow_mut().kill.push_back(Ok(()));
        if !fail_kill {
            log.borrow_mut()
                .wait
                .push_back(Ok(std::process::ExitStatus::from_raw(9)));
        }
        assert_eq!(
            observe_and_kill(&mut child, &marker, b"cut\n", owner, Duration::from_secs(5)).await,
            Err(ObservationError::Io)
        );
        drop(child);
        let expected = if fail_kill {
            vec!["try_wait", "kill", "try_wait", "kill", "wait"]
        } else {
            vec!["try_wait", "kill", "wait", "try_wait", "kill", "wait"]
        };
        assert_eq!(log.borrow().events, expected);
    }
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn failed_cleanup_kill_does_not_enter_unbounded_wait() {
    let (child, log) = fake(
        Ok(None),
        Err(io::Error::other("kill")),
        Ok(std::process::ExitStatus::from_raw(9)),
    );
    drop(child);
    assert_eq!(log.borrow().events, ["try_wait", "kill"]);
}

#[test]
fn dropping_an_already_exited_child_does_not_signal() {
    let (child, log) = fake(
        Ok(Some(std::process::ExitStatus::from_raw(1 << 8))),
        Ok(()),
        Ok(std::process::ExitStatus::from_raw(9)),
    );
    drop(child);
    assert_eq!(log.borrow().events, ["try_wait"]);
}

#[test]
fn actual_crash_worker_refuses_nonprivate_context_before_storage_access() {
    let directory = temporary_directory();
    let tests = directory.join("tests");
    fs::DirBuilder::new().mode(0o700).create(&tests).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "platform::custody_tests::native_crash_worker",
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env_clear()
        .env("WOBBEGONG_RUN_NATIVE_CUSTODY_TEST", "1")
        .env("WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST", "1")
        .env("WOBBEGONG_NATIVE_CRASH_WORKER", "1")
        .env("WOBBEGONG_NATIVE_CRASH_INDEX", "0")
        .env("WOBBEGONG_NATIVE_CRASH_CUT", "root-pending")
        .env("WOBBEGONG_NATIVE_TEST_ROOT", &tests)
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert!(!output.status.success() && output.status.signal().is_none());
    assert!(output.stderr.len() <= 4096);
    let error = std::str::from_utf8(&output.stderr).unwrap();
    assert!(
        error.contains("private repository crash UID mismatch")
            || error.contains("private repository crash directory mismatch"),
        "exact private admission rejection not observed"
    );
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&tests).unwrap().count(), 0);
    fs::remove_dir_all(directory).unwrap();
}
