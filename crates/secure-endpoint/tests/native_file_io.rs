#![cfg(all(target_os = "linux", feature = "native-linux-file-io-evidence"))]

//! Public structural/refusal and disposable keyless-file-owner evidence only.
//! No native custody, valid native attachment, HPKE opening, worker or network.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::task::LocalSet;
use wobbegong_secure_endpoint::integration_evidence::{
    EncodedEncryptedFilePackageV1, FilePackageIoCleanupStateV1, FilePackageIoCleanupV1,
    FilePackageIoError, FilePackageIoOutcomeV1, FilePackageIoRequestV1, FilePackagePublicationV1,
    FilePackageReconciliationV1, FirstDeviceUnlockStateV1, MAX_FILE_PACKAGE_BYTES_V1,
    ManagedFilePackageIoV1, NativeFilePackagePathRequestV1, NativeLifecycleControllerV1,
    NativeLifecycleErrorV1, NativeLifecycleObservationV1, NativeLifecycleObserverV1,
    NativeRecoveredLifecycleControllerV1, PRODUCTION_MANAGED_FILE_IO_ENABLED,
    PRODUCTION_NATIVE_FILE_PACKAGE_ENABLED, PRODUCTION_PHYSICAL_FILE_IO_ENABLED,
    RecoveredDeviceUnlockStateV1, encode_encrypted_file_package_v1,
};
use wobbegong_secure_endpoint::{
    ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection,
};
use wobbegong_secure_identity::DeviceId;

const NAME: &str = "public.pkg";
const BUDGET: Duration = Duration::from_secs(5);

struct Directory {
    root: PathBuf,
    device: u64,
    inode: u64,
    removed: bool,
}

impl Directory {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let mut name = String::from("wobbegong-native-file-io-test-");
        for byte in random {
            write!(name, "{byte:02x}").unwrap();
        }
        let root = Path::new("/tmp").canonicalize().unwrap().join(name);
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let metadata = fs::symlink_metadata(&root).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o700);
        Self {
            root,
            device: metadata.dev(),
            inode: metadata.ino(),
            removed: false,
        }
    }

    fn unchanged_root(&self) -> bool {
        fs::symlink_metadata(&self.root).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.dev() == self.device && metadata.ino() == self.inode
        })
    }

    fn assert_empty(&self) {
        assert!(self.unchanged_root(), "fixture directory identity changed");
        assert_eq!(fs::read_dir(&self.root).unwrap().count(), 0);
    }

    fn finish(mut self) {
        self.assert_empty();
        fs::remove_dir(&self.root).unwrap();
        assert!(
            fs::symlink_metadata(&self.root)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        );
        self.removed = true;
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        // No recursive cleanup: only this exclusively created directory and its
        // sole fixed public fixture filename. Success requires finish() above.
        if !self.removed && self.unchanged_root() {
            let _ = fs::remove_file(self.root.join(NAME));
            let _ = fs::remove_dir(&self.root);
        }
    }
}

fn package() -> EncodedEncryptedFilePackageV1 {
    // Canonical outer shape only: these bytes are intentionally not valid HPKE.
    encode_encrypted_file_package_v1([0x61; 16], 900, [0x62; 32], &[0x63; 17]).unwrap()
}

fn route(expiry: u64, direction: RouteDirection) -> RecipientRoute {
    RecipientRoute::from_parts(
        DeviceId::from_bytes([0x64; 32]),
        [0x65; 32],
        1,
        direction,
        OpaqueRouteHandle::from_bytes([0x66; 32]),
        Lane::Standard,
        ExpiryBucket::new(expiry).unwrap(),
    )
    .unwrap()
}

fn io_requests<'a>(
    name: &'a str,
    bytes: &'a EncodedEncryptedFilePackageV1,
) -> [Result<FilePackageIoRequestV1<'a>, FilePackageIoError>; 5] {
    [
        FilePackageIoRequestV1::read(name, MAX_FILE_PACKAGE_BYTES_V1),
        FilePackageIoRequestV1::export(name, bytes),
        FilePackageIoRequestV1::reconcile(name, bytes),
        FilePackageIoRequestV1::resume(name, bytes),
        FilePackageIoRequestV1::quarantine(name, bytes),
    ]
}

fn rejected<T>(result: Result<T, FilePackageIoError>, expected: FilePackageIoError) {
    assert_eq!(
        result.err().expect("invalid public request admitted"),
        expected
    );
}

#[test]
fn all_file_intents_require_bounded_nonreserved_leaf_names() {
    let bytes = package();
    let overlong = "x".repeat(129);
    for name in [
        "",
        ".",
        "..",
        "/public.pkg",
        "a/b",
        "a\\b",
        "a\0b",
        "a\nb",
        "a\u{7f}b",
        ".wbg-stage-public",
        ".wbg-quarantine-public",
        overlong.as_str(),
    ] {
        for request in io_requests(name, &bytes) {
            rejected(request, FilePackageIoError::InvalidName);
        }
    }
    let maximum = "x".repeat(128);
    for name in [NAME, "公共.pkg", maximum.as_str()] {
        for request in io_requests(name, &bytes) {
            assert!(request.is_ok(), "valid public leaf refused");
        }
    }
}

#[test]
fn read_and_path_requests_enforce_caller_limits_before_io() {
    let expected_route = route(900, RouteDirection::Outbound);
    for limit in [0, MAX_FILE_PACKAGE_BYTES_V1 + 1, usize::MAX] {
        rejected(
            FilePackageIoRequestV1::read(NAME, limit),
            FilePackageIoError::InvalidLimits,
        );
        rejected(
            NativeFilePackagePathRequestV1::new(
                NAME,
                &expected_route,
                ExpiryBucket::new(500).unwrap(),
                limit,
            ),
            FilePackageIoError::InvalidLimits,
        );
    }
    // A syntactically positive ceiling may be too small for the eventual file;
    // these constructors neither open a file nor promise a successful decode.
    for limit in [1, MAX_FILE_PACKAGE_BYTES_V1] {
        assert!(FilePackageIoRequestV1::read(NAME, limit).is_ok());
        assert!(
            NativeFilePackagePathRequestV1::new(
                NAME,
                &expected_route,
                ExpiryBucket::new(500).unwrap(),
                limit
            )
            .is_ok()
        );
    }
}

#[test]
fn path_context_requires_safe_name_live_expiry_and_outbound_route() {
    let expected_route = route(900, RouteDirection::Outbound);
    assert!(ExpiryBucket::new(0).is_err());
    for current in [900, 901, u64::MAX] {
        rejected(
            NativeFilePackagePathRequestV1::new(
                NAME,
                &expected_route,
                ExpiryBucket::new(current).unwrap(),
                MAX_FILE_PACKAGE_BYTES_V1,
            ),
            FilePackageIoError::InvalidPackage,
        );
    }
    let inbound = route(900, RouteDirection::Inbound);
    rejected(
        NativeFilePackagePathRequestV1::new(
            NAME,
            &inbound,
            ExpiryBucket::new(500).unwrap(),
            MAX_FILE_PACKAGE_BYTES_V1,
        ),
        FilePackageIoError::InvalidPackage,
    );
    for name in [
        "../public.pkg",
        ".wbg-stage-public",
        ".wbg-quarantine-public",
    ] {
        rejected(
            NativeFilePackagePathRequestV1::new(
                name,
                &expected_route,
                ExpiryBucket::new(500).unwrap(),
                MAX_FILE_PACKAGE_BYTES_V1,
            ),
            FilePackageIoError::InvalidName,
        );
    }
    let maximum = route(u64::MAX, RouteDirection::Outbound);
    assert!(
        NativeFilePackagePathRequestV1::new(
            "公共.pkg",
            &maximum,
            ExpiryBucket::new(u64::MAX - 1).unwrap(),
            MAX_FILE_PACKAGE_BYTES_V1
        )
        .is_ok()
    );
}

#[test]
fn managed_spawn_refuses_path_syntax_before_any_runtime_or_file_task() {
    let local = LocalSet::new();
    let overlong = format!("/{}", "x".repeat(4096));
    let too_deep = format!("/{}", "x/".repeat(65));
    // No runtime is running: rejected syntax must not schedule even an open.
    for path in [
        "",
        ".",
        "relative",
        "../public",
        "/tmp/../public",
        &overlong,
        &too_deep,
    ] {
        rejected(
            ManagedFilePackageIoV1::spawn_in(&local, Path::new(path)),
            FilePackageIoError::UnsafeDirectory,
        );
    }
}

async fn drain(observer: &mut FilePackageIoCleanupV1) {
    assert_eq!(
        observer.wait(BUDGET).await.unwrap(),
        FilePackageIoCleanupStateV1::OperationsDrained
    );
    assert_eq!(
        observer.state(),
        FilePackageIoCleanupStateV1::OperationsDrained
    );
}

async fn ready(
    local: &LocalSet,
    directory: &Directory,
) -> (ManagedFilePackageIoV1, FilePackageIoCleanupV1) {
    let (mut owner, observer) = ManagedFilePackageIoV1::spawn_in(local, &directory.root).unwrap();
    assert_eq!(observer.state(), FilePackageIoCleanupStateV1::Running);
    tokio::time::timeout(BUDGET, owner.start())
        .await
        .unwrap()
        .unwrap();
    assert!(!owner.is_terminal());
    (owner, observer)
}

#[tokio::test(flavor = "current_thread")]
async fn keyless_owner_exports_reads_and_reconciles_structural_bytes_only() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let directory = Directory::new();
            let bytes = package();
            let (mut owner, mut cleanup) = ready(&local, &directory).await;
            assert_eq!(format!("{owner:?}"), "ManagedFilePackageIoV1([redacted])");
            assert_eq!(format!("{cleanup:?}"), "FilePackageIoCleanupV1([redacted])");
            let reconcile = FilePackageIoRequestV1::reconcile(NAME, &bytes).unwrap();
            let absent = owner.execute(&reconcile).await.unwrap();
            assert_eq!(
                absent.reconciliation(),
                Some(FilePackageReconciliationV1::NotObserved)
            );
            assert!(
                absent.package().is_none()
                    && absent.publication().is_none()
                    && absent.quarantine().is_none()
            );
            rejected(absent.into_package(), FilePackageIoError::Unavailable);
            let published = owner
                .execute(&FilePackageIoRequestV1::export(NAME, &bytes).unwrap())
                .await
                .unwrap();
            assert_eq!(
                published.publication(),
                Some(FilePackagePublicationV1::PublishedAndSynced)
            );
            assert!(
                published.package().is_none()
                    && published.reconciliation().is_none()
                    && published.quarantine().is_none()
            );
            assert_eq!(
                format!("{published:?}"),
                "FilePackageIoOutcomeV1([redacted])"
            );
            rejected(published.into_package(), FilePackageIoError::Unavailable);
            let read = owner
                .execute(&FilePackageIoRequestV1::read(NAME, MAX_FILE_PACKAGE_BYTES_V1).unwrap())
                .await
                .unwrap();
            assert!(
                read.package().unwrap().as_bytes().eq(bytes.as_bytes()),
                "fixture bytes changed"
            );
            assert!(
                read.publication().is_none()
                    && read.reconciliation().is_none()
                    && read.quarantine().is_none()
            );
            assert_eq!(format!("{read:?}"), "FilePackageIoOutcomeV1([redacted])");
            assert!(
                read.into_package().unwrap().as_bytes().eq(bytes.as_bytes()),
                "fixture bytes changed"
            );
            let existing = owner.execute(&reconcile).await.unwrap();
            assert_eq!(
                existing.reconciliation(),
                Some(FilePackageReconciliationV1::PublishedExactAndSynced)
            );
            assert!(!owner.is_terminal());
            owner.abort();
            drop(owner);
            drain(&mut cleanup).await;
            let metadata = fs::symlink_metadata(directory.root.join(NAME)).unwrap();
            assert_eq!(metadata.mode() & 0o7777, 0o600);
            assert_eq!(metadata.nlink(), 1);
            assert!(
                fs::read(directory.root.join(NAME))
                    .unwrap()
                    .eq(bytes.as_bytes()),
                "fixture bytes changed"
            );
            fs::remove_file(directory.root.join(NAME)).unwrap();
            directory.finish();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn prestart_call_and_duplicate_start_refuse_and_drain_without_file_effects() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for duplicate in [false, true] {
                let directory = Directory::new();
                let (mut owner, mut cleanup) =
                    ManagedFilePackageIoV1::spawn_in(&local, &directory.root).unwrap();
                let result = if duplicate {
                    owner.start().await.unwrap();
                    owner.start().await
                } else {
                    owner
                        .execute(
                            &FilePackageIoRequestV1::read(NAME, MAX_FILE_PACKAGE_BYTES_V1).unwrap(),
                        )
                        .await
                        .map(|_| ())
                };
                drop(owner);
                drain(&mut cleanup).await;
                rejected(result, FilePackageIoError::Unavailable);
                directory.finish();
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn cleanup_observation_limits_do_not_revoke_ready_owner() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let directory = Directory::new();
            let (owner, mut cleanup) = ready(&local, &directory).await;
            for budget in [Duration::ZERO, Duration::from_secs(61), Duration::MAX] {
                rejected(
                    cleanup.wait(budget).await,
                    FilePackageIoError::InvalidLimits,
                );
            }
            assert_eq!(
                cleanup.wait(Duration::from_millis(1)).await.unwrap(),
                FilePackageIoCleanupStateV1::Running
            );
            assert!(!owner.is_terminal());
            drop(owner);
            drain(&mut cleanup).await;
            directory.finish();
        })
        .await;
}

#[test]
fn loss_of_file_owner_executor_is_not_reported_as_drained() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let local = LocalSet::new();
    let directory = Directory::new();
    let (mut owner, mut cleanup) = local.block_on(&runtime, ready(&local, &directory));
    // No active syscall at this cut. This proves the lost-observer distinction,
    // not cessation of an in-flight blocking task or OS-thread termination.
    drop(local);
    assert_eq!(cleanup.state(), FilePackageIoCleanupStateV1::OwnerLost);
    assert_eq!(
        runtime.block_on(cleanup.wait(BUDGET)).unwrap(),
        FilePackageIoCleanupStateV1::OwnerLost
    );
    rejected(
        runtime.block_on(
            owner.execute(&FilePackageIoRequestV1::read(NAME, MAX_FILE_PACKAGE_BYTES_V1).unwrap()),
        ),
        FilePackageIoError::Unavailable,
    );
    drop(owner);
    directory.finish();
}

enum Facade {
    First(NativeLifecycleControllerV1),
    Recovered(NativeRecoveredLifecycleControllerV1),
}

impl Facade {
    fn start(local: &LocalSet, recovered: bool) -> (Self, NativeLifecycleObserverV1) {
        if recovered {
            let (controller, observer) =
                NativeRecoveredLifecycleControllerV1::start_in(local, Duration::from_secs(60))
                    .unwrap();
            (Self::Recovered(controller), observer)
        } else {
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(local, Duration::from_secs(60)).unwrap();
            (Self::First(controller), observer)
        }
    }

    async fn attach(&self, owner: ManagedFilePackageIoV1) -> Result<(), NativeLifecycleErrorV1> {
        match self {
            Self::First(controller) => controller.attach_file_io_v1(owner).await,
            Self::Recovered(controller) => controller.attach_file_io_v1(owner).await,
        }
    }

    async fn file(
        &self,
        request: &FilePackageIoRequestV1<'_>,
    ) -> Result<FilePackageIoOutcomeV1, NativeLifecycleErrorV1> {
        match self {
            Self::First(controller) => controller.file_io_v1(request).await,
            Self::Recovered(controller) => controller.file_io_v1(request).await,
        }
    }

    async fn open(
        &self,
        request: &NativeFilePackagePathRequestV1<'_>,
    ) -> Result<(), NativeLifecycleErrorV1> {
        match self {
            Self::First(controller) => controller
                .open_file_package_from_file_v1(request)
                .await
                .map(|_| ()),
            Self::Recovered(controller) => controller
                .open_file_package_from_file_v1(request)
                .await
                .map(|_| ()),
        }
    }

    fn assert_locked(&self) {
        match self {
            Self::First(controller) => {
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            }
            Self::Recovered(controller) => {
                assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Locked);
            }
        }
    }

    fn assert_unavailable(&self) {
        match self {
            Self::First(controller) => {
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
            }
            Self::Recovered(controller) => assert_eq!(
                controller.state(),
                RecoveredDeviceUnlockStateV1::Unavailable
            ),
        }
    }

    async fn shutdown(self) {
        match self {
            Self::First(controller) => controller.shutdown().await,
            Self::Recovered(controller) => controller.shutdown().await,
        }
    }
}

fn refusal<T>(result: Result<T, NativeLifecycleErrorV1>, stopped: bool) {
    let error = result
        .err()
        .expect("closed facade unexpectedly admitted file work");
    let (debug, display) = if stopped {
        assert!(matches!(error, NativeLifecycleErrorV1::Stopped));
        ("Stopped", "native lifecycle: stopped")
    } else {
        assert!(matches!(error, NativeLifecycleErrorV1::NotReady));
        ("NotReady", "native lifecycle: not ready")
    };
    assert_eq!(format!("{error:?}"), debug);
    assert_eq!(error.to_string(), display);
}

async fn refused(local: &LocalSet, facade: &Facade, stopped: bool) {
    let directory = Directory::new();
    let (owner, mut cleanup) = ready(local, &directory).await;
    // Readiness proves this is a real open directory owner, not an unpolled
    // construction. It is never a valid native attachment fixture: every
    // facade here is locked/nonactive/stopped and must refuse before readiness.
    let attached = tokio::time::timeout(BUDGET, facade.attach(owner)).await;
    drain(&mut cleanup).await; // Must complete BEFORE facade shutdown can mask a leak.
    refusal(attached.expect("bounded attachment refusal"), stopped);
    let bytes = package();
    for request in io_requests(NAME, &bytes) {
        let request = request.unwrap();
        refusal(
            tokio::time::timeout(BUDGET, facade.file(&request))
                .await
                .expect("bounded file facade refusal"),
            stopped,
        );
    }
    let expected_route = route(900, RouteDirection::Outbound);
    let request = NativeFilePackagePathRequestV1::new(
        NAME,
        &expected_route,
        ExpiryBucket::new(500).unwrap(),
        MAX_FILE_PACKAGE_BYTES_V1,
    )
    .unwrap();
    refusal(
        tokio::time::timeout(BUDGET, facade.open(&request))
            .await
            .expect("bounded native open refusal"),
        stopped,
    );
    directory.finish();
}

async fn settle() {
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
}

#[tokio::test(flavor = "current_thread")]
async fn both_nonactive_facades_refuse_all_operations_and_drain_refused_attachment() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                for observation in [
                    NativeLifecycleObservationV1::Unknown,
                    NativeLifecycleObservationV1::SessionInactive,
                    NativeLifecycleObservationV1::Idle,
                    NativeLifecycleObservationV1::SessionLocked,
                    NativeLifecycleObservationV1::Suspending,
                    NativeLifecycleObservationV1::Resumed,
                ] {
                    observer.observe(observation);
                    settle().await;
                    refused(&local, &facade, false).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn active_without_unlock_refuses_both_roles_without_implicit_authority() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                for _ in 0..2 {
                    refused(&local, &facade, false).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn lock_and_resume_do_not_restore_file_authority() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                observer.lock();
                settle().await;
                refused(&local, &facade, false).await;
                for observation in [
                    NativeLifecycleObservationV1::Suspending,
                    NativeLifecycleObservationV1::Resumed,
                    NativeLifecycleObservationV1::Active,
                ] {
                    observer.observe(observation);
                    settle().await;
                    refused(&local, &facade, false).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn source_loss_stays_sticky_for_file_facades_and_releases_refused_owners() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                observer.observe(NativeLifecycleObservationV1::SourceLost);
                settle().await;
                refused(&local, &facade, false).await;
                observer.observe(NativeLifecycleObservationV1::Active);
                observer.lock();
                settle().await;
                refused(&local, &facade, false).await;
                facade.assert_unavailable();
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_active_source_refuses_with_stopped_owner_and_independent_drain() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                drop(observer);
                settle().await;
                facade.assert_unavailable();
                refused(&local, &facade, true).await;
                facade.shutdown().await;
            }
        })
        .await;
}

#[test]
fn destroyed_controller_executor_refuses_while_separate_file_cleanup_keeps_running() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    for recovered in [false, true] {
        let controller_tasks = LocalSet::new();
        let (facade, observer) = Facade::start(&controller_tasks, recovered);
        observer.observe(NativeLifecycleObservationV1::Active);
        controller_tasks.block_on(&runtime, settle());
        drop(controller_tasks);
        facade.assert_unavailable();
        let cleanup_tasks = LocalSet::new();
        cleanup_tasks.block_on(&runtime, refused(&cleanup_tasks, &facade, true));
        drop(facade);
        drop(observer);
    }
}

#[test]
fn production_gates_and_public_diagnostics_remain_closed_and_redacted() {
    assert!(!std::hint::black_box(PRODUCTION_MANAGED_FILE_IO_ENABLED));
    assert!(!std::hint::black_box(PRODUCTION_PHYSICAL_FILE_IO_ENABLED));
    assert!(!std::hint::black_box(
        PRODUCTION_NATIVE_FILE_PACKAGE_ENABLED
    ));
    for (error, name) in [
        (FilePackageIoError::InvalidName, "InvalidName"),
        (FilePackageIoError::InvalidLimits, "InvalidLimits"),
        (FilePackageIoError::UnsafeDirectory, "UnsafeDirectory"),
        (FilePackageIoError::UnsafeFile, "UnsafeFile"),
        (FilePackageIoError::InvalidPackage, "InvalidPackage"),
        (FilePackageIoError::StateChanged, "StateChanged"),
        (FilePackageIoError::Conflict, "Conflict"),
        (
            FilePackageIoError::ReconciliationRequired,
            "ReconciliationRequired",
        ),
        (
            FilePackageIoError::PublicationUncertain,
            "PublicationUncertain",
        ),
        (FilePackageIoError::Unavailable, "Unavailable"),
    ] {
        assert_eq!(format!("{error:?}"), name);
        assert_eq!(
            error.to_string(),
            format!("file package I/O rejected: {name}")
        );
        let lifecycle = NativeLifecycleErrorV1::FileIo(error);
        assert_eq!(format!("{lifecycle:?}"), format!("FileIo({name})"));
        assert_eq!(
            lifecycle.to_string(),
            "native lifecycle: file work refused; inspect retained package"
        );
    }
}
