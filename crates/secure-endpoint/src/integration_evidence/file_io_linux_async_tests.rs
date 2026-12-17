//! Private blocking-owner fixtures; no native custody, crypto or transport claim.

use super::super::{QUARANTINE_PREFIX, stage_name};
use super::*;
use crate::integration_evidence::encode_encrypted_file_package_v1;
use rustix::fs::{self, Stat};
use std::fmt::Write as _;
use std::fs::{self as stdfs, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use tokio::sync::oneshot;

const WAIT: Duration = Duration::from_secs(5);

struct Fixture {
    root: PathBuf,
    inode: Stat,
}

impl Fixture {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let mut name = String::from("wbg-managed-file-io-test-");
        for byte in random {
            write!(name, "{byte:02x}").unwrap();
        }
        let root = std::env::temp_dir().join(name);
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let inode = fs::fstat(File::open(&root).unwrap()).unwrap();
        Self { root, inode }
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.root.join(name))
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }

    fn directory(&self) -> LinuxFilePackageDirectoryV1 {
        LinuxFilePackageDirectoryV1::open(&self.root).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let owned = stdfs::symlink_metadata(&self.root).is_ok_and(|metadata| metadata.is_dir())
            && File::open(&self.root)
                .ok()
                .and_then(|file| fs::fstat(file).ok())
                .is_some_and(|stat| {
                    stat.st_dev == self.inode.st_dev && stat.st_ino == self.inode.st_ino
                });
        if owned {
            let removed = stdfs::remove_dir_all(&self.root).is_ok() && !self.root.exists();
            if !std::thread::panicking() {
                assert!(removed, "owned managed file fixture cleanup failed");
            }
        } else if !std::thread::panicking() {
            panic!("owned managed file fixture root changed");
        }
    }
}

fn package() -> EncodedEncryptedFilePackageV1 {
    encode_encrypted_file_package_v1([0x11; 16], 42, [0x22; 32], &[0x33; 64]).unwrap()
}

fn same(actual: &[u8], expected: &[u8]) {
    assert!(actual.eq(expected), "managed file fixture bytes changed");
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

struct GateState {
    released: bool,
    reached: Option<oneshot::Sender<()>>,
}

struct Release(Arc<(Mutex<GateState>, Condvar)>);

impl Release {
    fn release(&self) {
        let (state, wake) = &*self.0;
        state.lock().unwrap().released = true;
        wake.notify_all();
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        self.release();
    }
}

fn gate(point: WorkPoint) -> (Hooks, oneshot::Receiver<()>, Release) {
    let (send, receive) = oneshot::channel();
    let shared = Arc::new((
        Mutex::new(GateState {
            released: false,
            reached: Some(send),
        }),
        Condvar::new(),
    ));
    let callback_state = Arc::clone(&shared);
    let callback = Arc::new(move |observed| {
        if observed != point {
            return;
        }
        let (state, wake) = &*callback_state;
        let mut held = state.lock().unwrap();
        let Some(send) = held.reached.take() else {
            return;
        };
        drop(held);
        let _ = send.send(());
        held = state.lock().unwrap();
        let (held, timeout) = wake
            .wait_timeout_while(held, Duration::from_secs(15), |state| !state.released)
            .unwrap();
        let released = held.released;
        drop(held);
        assert!(
            released && !timeout.timed_out(),
            "file fixture gate timed out"
        );
    });
    (
        Hooks {
            callback: Some(callback),
        },
        receive,
        Release(shared),
    )
}

async fn drained(cleanup: &mut FilePackageIoCleanupV1) {
    assert_eq!(
        cleanup.wait(WAIT).await.unwrap(),
        FilePackageIoCleanupStateV1::OperationsDrained
    );
}

async fn pending_does_not_cancel(cleanup: &FilePackageIoCleanupV1) {
    let mut temporary = cleanup.clone();
    assert_eq!(
        temporary.wait(Duration::from_millis(10)).await.unwrap(),
        FilePackageIoCleanupStateV1::CleanupPending
    );
    drop(temporary);
    assert_eq!(cleanup.state(), FilePackageIoCleanupStateV1::CleanupPending);
}

#[test]
fn actor_runs_exact_public_file_work_and_explicit_recovery() {
    let fixture = Fixture::new();
    let expected = package();
    let executor = runtime();
    let local = LocalSet::new();
    local.block_on(&executor, async {
        let (mut owner, mut cleanup) =
            ManagedFilePackageIoV1::spawn_in(&local, &fixture.root).unwrap();
        owner.start().await.unwrap();
        let published = owner
            .execute(&FilePackageIoRequestV1::export("out.wbg", &expected).unwrap())
            .await
            .unwrap();
        assert_eq!(
            published.publication(),
            Some(FilePackagePublicationV1::PublishedAndSynced)
        );
        assert_eq!(
            format!("{published:?}"),
            "FilePackageIoOutcomeV1([redacted])"
        );
        let read = owner
            .execute(&FilePackageIoRequestV1::read("out.wbg", MAX_FILE_PACKAGE_BYTES_V1).unwrap())
            .await
            .unwrap();
        same(read.package().unwrap().as_bytes(), expected.as_bytes());
        let reconciled = owner
            .execute(&FilePackageIoRequestV1::reconcile("out.wbg", &expected).unwrap())
            .await
            .unwrap();
        assert_eq!(
            reconciled.reconciliation(),
            Some(FilePackageReconciliationV1::PublishedExactAndSynced)
        );

        let partial_stage = stage_name("partial.wbg", expected.as_bytes());
        fixture.write(&partial_stage, &expected.as_bytes()[..16]);
        let quarantined = owner
            .execute(&FilePackageIoRequestV1::quarantine("partial.wbg", &expected).unwrap())
            .await
            .unwrap();
        assert!(
            quarantined
                .quarantine()
                .unwrap()
                .local_name()
                .starts_with(QUARANTINE_PREFIX),
            "quarantine receipt used an unreserved name"
        );
        same(
            &stdfs::read(
                fixture
                    .root
                    .join(quarantined.quarantine().unwrap().local_name()),
            )
            .unwrap(),
            &expected.as_bytes()[..16],
        );
        assert_eq!(
            owner
                .execute(&FilePackageIoRequestV1::export("partial.wbg", &expected).unwrap())
                .await
                .unwrap()
                .publication(),
            Some(FilePackagePublicationV1::PublishedAndSynced)
        );

        let complete_stage = stage_name("resume.wbg", expected.as_bytes());
        fixture.write(&complete_stage, expected.as_bytes());
        assert_eq!(
            owner
                .execute(&FilePackageIoRequestV1::resume("resume.wbg", &expected).unwrap())
                .await
                .unwrap()
                .publication(),
            Some(FilePackagePublicationV1::PublishedAndSynced)
        );
        same(
            owner
                .execute(
                    &FilePackageIoRequestV1::read("resume.wbg", MAX_FILE_PACKAGE_BYTES_V1).unwrap(),
                )
                .await
                .unwrap()
                .package()
                .unwrap()
                .as_bytes(),
            expected.as_bytes(),
        );
        drop(owner);
        drained(&mut cleanup).await;
    });
}

#[test]
fn constructors_start_and_known_file_errors_fail_closed() {
    let expected = package();
    for name in [
        "",
        "../escape",
        ".wbg-stage-private",
        ".wbg-quarantine-private",
    ] {
        assert!(matches!(
            FilePackageIoRequestV1::read(name, 1),
            Err(FilePackageIoError::InvalidName)
        ));
    }
    for cap in [0, MAX_FILE_PACKAGE_BYTES_V1 + 1] {
        assert!(matches!(
            FilePackageIoRequestV1::read("in.wbg", cap),
            Err(FilePackageIoError::InvalidLimits)
        ));
    }
    let local = LocalSet::new();
    assert!(matches!(
        ManagedFilePackageIoV1::spawn_in(&local, Path::new("relative")),
        Err(FilePackageIoError::UnsafeDirectory)
    ));

    let fixture = Fixture::new();
    let executor = runtime();
    local.block_on(&executor, async {
        let (mut prestart, mut cleanup) =
            ManagedFilePackageIoV1::spawn_in(&local, &fixture.root).unwrap();
        assert_eq!(
            prestart
                .execute(&FilePackageIoRequestV1::export("out.wbg", &expected).unwrap())
                .await
                .unwrap_err(),
            FilePackageIoError::Unavailable
        );
        assert!(prestart.is_terminal());
        drop(prestart);
        drained(&mut cleanup).await;

        let (mut repeated, mut cleanup) =
            ManagedFilePackageIoV1::spawn_in(&local, &fixture.root).unwrap();
        repeated.start().await.unwrap();
        assert_eq!(
            repeated.start().await.unwrap_err(),
            FilePackageIoError::Unavailable
        );
        assert!(repeated.is_terminal());
        drop(repeated);
        drained(&mut cleanup).await;

        let (mut failed, mut cleanup) =
            ManagedFilePackageIoV1::spawn_in(&local, &fixture.root).unwrap();
        failed.start().await.unwrap();
        let error = failed
            .execute(
                &FilePackageIoRequestV1::read("missing.wbg", MAX_FILE_PACKAGE_BYTES_V1).unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(error, FilePackageIoError::Unavailable);
        assert_eq!(format!("{error}"), "file package I/O rejected: Unavailable");
        assert!(failed.is_terminal());
        drop(failed);
        drained(&mut cleanup).await;
    });
}

async fn cancelled_start(local: &LocalSet, fixture: &Fixture, point: WorkPoint) {
    let (hooks, mut reached, release) = gate(point);
    let (mut owner, cleanup) =
        ManagedFilePackageIoV1::spawn_with_hooks(local, &fixture.root, hooks).unwrap();
    let mut pending = Box::pin(owner.start());
    tokio::select! {
        result = &mut reached => result.unwrap(),
        result = &mut pending => panic!("gated file owner start completed early: {result:?}"),
        () = tokio::time::sleep(WAIT) => panic!("gated file owner start was not reached"),
    }
    drop(pending);
    pending_does_not_cancel(&cleanup).await;
    release.release();
    drop(owner);
    let mut cleanup = cleanup;
    drained(&mut cleanup).await;
}

#[test]
fn dropping_start_at_both_open_boundaries_waits_for_real_drain() {
    let fixture = Fixture::new();
    let executor = runtime();
    let local = LocalSet::new();
    local.block_on(&executor, async {
        for point in [WorkPoint::BeforeOpen, WorkPoint::AfterOpen] {
            cancelled_start(&local, &fixture, point).await;
        }
    });
}

async fn cancelled_export(local: &LocalSet, fixture: &Fixture, name: &str, point: WorkPoint) {
    let expected = package();
    let (hooks, mut reached, release) = gate(point);
    let (mut owner, cleanup) =
        ManagedFilePackageIoV1::spawn_with_hooks(local, &fixture.root, hooks).unwrap();
    owner.start().await.unwrap();
    let request = FilePackageIoRequestV1::export(name, &expected).unwrap();
    let mut pending = Box::pin(owner.execute(&request));
    tokio::select! {
        result = &mut reached => result.unwrap(),
        result = &mut pending => panic!("gated file export completed early: {result:?}"),
        () = tokio::time::sleep(WAIT) => panic!("gated file export was not reached"),
    }
    drop(pending);
    pending_does_not_cancel(&cleanup).await;
    release.release();
    drop(owner);
    let mut cleanup = cleanup;
    drained(&mut cleanup).await;
    assert_eq!(
        fixture
            .directory()
            .reconcile_export(name, &expected)
            .unwrap(),
        FilePackageReconciliationV1::PublishedExactAndSynced
    );
}

#[test]
fn dropped_export_result_never_cancels_or_rolls_back_file_work() {
    let fixture = Fixture::new();
    let executor = runtime();
    let local = LocalSet::new();
    local.block_on(&executor, async {
        cancelled_export(&local, &fixture, "before.wbg", WorkPoint::BeforeCall).await;
        cancelled_export(&local, &fixture, "after.wbg", WorkPoint::AfterCall).await;
    });
}

#[test]
fn dropped_read_after_result_preparation_withholds_the_result() {
    let fixture = Fixture::new();
    let expected = package();
    fixture.write("in.wbg", expected.as_bytes());
    let executor = runtime();
    let local = LocalSet::new();
    local.block_on(&executor, async {
        let (hooks, mut reached, release) = gate(WorkPoint::AfterCall);
        let (mut owner, cleanup) =
            ManagedFilePackageIoV1::spawn_with_hooks(&local, &fixture.root, hooks).unwrap();
        owner.start().await.unwrap();
        let request = FilePackageIoRequestV1::read("in.wbg", MAX_FILE_PACKAGE_BYTES_V1).unwrap();
        let mut pending = Box::pin(owner.execute(&request));
        tokio::select! {
            result = &mut reached => result.unwrap(),
            result = &mut pending => panic!("gated file read published its result early: {result:?}"),
            () = tokio::time::sleep(WAIT) => panic!("gated file read was not reached"),
        }
        drop(pending);
        pending_does_not_cancel(&cleanup).await;
        release.release();
        drop(owner);
        let mut cleanup = cleanup;
        drained(&mut cleanup).await;
        same(
            fixture
                .directory()
                .read_package("in.wbg", MAX_FILE_PACKAGE_BYTES_V1)
                .unwrap()
                .as_bytes(),
            expected.as_bytes(),
        );
    });
}

#[test]
fn request_queue_holds_at_most_one_unstarted_call() {
    let fixture = Fixture::new();
    let executor = runtime();
    let local = LocalSet::new();
    local.block_on(&executor, async {
        let (hooks, mut reached, release) = gate(WorkPoint::BeforeOpen);
        let (mut owner, cleanup) =
            ManagedFilePackageIoV1::spawn_with_hooks(&local, &fixture.root, hooks).unwrap();
        reached.try_recv().unwrap_err();
        tokio::time::timeout(WAIT, &mut reached)
            .await
            .unwrap()
            .unwrap();
        let request = FilePackageIoRequestV1::read("missing.wbg", 1).unwrap();
        let (first_reply, _first_result) = oneshot::channel();
        assert!(
            owner
                .calls
                .try_send(Call {
                    request: QueuedFileIoRequest::copy_request(&request),
                    reply: first_reply,
                })
                .is_ok(),
            "first bounded file request was not admitted"
        );
        let (second_reply, _second_result) = oneshot::channel();
        assert!(
            owner
                .calls
                .try_send(Call {
                    request: QueuedFileIoRequest::copy_request(&request),
                    reply: second_reply,
                })
                .is_err(),
            "managed file request queue admitted more than one call"
        );
        owner.abort();
        release.release();
        drop(owner);
        let mut cleanup = cleanup;
        drained(&mut cleanup).await;
    });
}

#[test]
fn local_set_loss_reports_owner_lost_until_blocking_job_is_released() {
    let fixture = Fixture::new();
    let expected = package();
    let executor = runtime();
    let local = LocalSet::new();
    let (cleanup, release) = local.block_on(&executor, async {
        let (hooks, mut reached, release) = gate(WorkPoint::BeforeCall);
        let (mut owner, cleanup) =
            ManagedFilePackageIoV1::spawn_with_hooks(&local, &fixture.root, hooks).unwrap();
        owner.start().await.unwrap();
        let request = FilePackageIoRequestV1::export("lost.wbg", &expected).unwrap();
        let mut pending = Box::pin(owner.execute(&request));
        tokio::select! {
            result = &mut reached => result.unwrap(),
            result = &mut pending => panic!("lost-owner file work completed early: {result:?}"),
            () = tokio::time::sleep(WAIT) => panic!("lost-owner file work was not reached"),
        }
        drop(pending);
        drop(owner);
        (cleanup, release)
    });
    drop(local);
    assert_eq!(cleanup.state(), FilePackageIoCleanupStateV1::OwnerLost);
    release.release();
    // Test cleanup only: runtime destruction occurs outside async after the
    // blocking job is released. This is not a production bounded-drain claim.
    drop(executor);
    assert_eq!(cleanup.state(), FilePackageIoCleanupStateV1::OwnerLost);
    assert_eq!(
        fixture
            .directory()
            .reconcile_export("lost.wbg", &expected)
            .unwrap(),
        FilePackageReconciliationV1::PublishedExactAndSynced
    );
}
