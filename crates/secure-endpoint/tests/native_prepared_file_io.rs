#![cfg(all(
    target_os = "linux",
    feature = "native-linux-file-io-evidence",
    feature = "native-linux-supervised-carrier-evidence"
))]

//! Public constructor and refusal evidence only. Operation IDs and names are
//! structural fixtures, not retained records or filesystem authority. No store,
//! file owner, keyring, worker, prepared outcome or native permit is constructed.

use std::time::Duration;
use tokio::task::LocalSet;
use wobbegong_carrier_api::DurableOperationId;
use wobbegong_secure_endpoint::integration_evidence::{
    FilePackageIoError, FirstDeviceUnlockStateV1, NativeLifecycleControllerV1,
    NativeLifecycleErrorV1, NativeLifecycleObservationV1, NativeLifecycleObserverV1,
    NativePreparedFileActionV1, NativePreparedFileOutcomeV1, NativePreparedFileRequestV1,
    NativeRecoveredLifecycleControllerV1, PRODUCTION_MANAGED_FILE_IO_ENABLED,
    PRODUCTION_PERSISTENT_FILE_EXPORT_ENABLED, RecoveredDeviceUnlockStateV1,
};

const BOUND: Duration = Duration::from_secs(1);
const NAME: &str = "public.pkg";
const ACTIONS: [NativePreparedFileActionV1; 4] = [
    NativePreparedFileActionV1::Publish,
    NativePreparedFileActionV1::Reconcile,
    NativePreparedFileActionV1::Resume,
    NativePreparedFileActionV1::Quarantine,
];

fn operation() -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([0x5a; 32]).unwrap()
}

#[test]
fn every_action_refuses_unsafe_overlong_and_reserved_leaf_names() {
    let long_ascii = "x".repeat(129);
    let long_utf8 = "é".repeat(65);
    for name in [
        "",
        ".",
        "..",
        "/public.pkg",
        "../public.pkg",
        "a/b",
        "a\\b",
        "a\0b",
        "a\nb",
        "a\rb",
        "a\tb",
        "a\u{7f}b",
        "a\u{85}b",
        ".wbg-stage-",
        ".wbg-stage-public",
        ".wbg-quarantine-",
        ".wbg-quarantine-public",
        long_ascii.as_str(),
        long_utf8.as_str(),
    ] {
        for action in ACTIONS {
            let result = NativePreparedFileRequestV1::new(operation(), name, action);
            let error = result.expect_err("invalid prepared-file name was admitted");
            assert_eq!(error, FilePackageIoError::InvalidName);
            assert_eq!(format!("{error:?}"), "InvalidName");
            assert_eq!(error.to_string(), "file package I/O rejected: InvalidName");
        }
    }
}

#[test]
fn every_action_accepts_bounded_utf8_names_without_record_or_file_authority() {
    let maximum_ascii = "x".repeat(128);
    let maximum_utf8 = "é".repeat(64);
    for name in [
        NAME,
        "公共.pkg",
        maximum_ascii.as_str(),
        maximum_utf8.as_str(),
    ] {
        for action in ACTIONS {
            assert!(
                NativePreparedFileRequestV1::new(operation(), name, action).is_ok(),
                "bounded structural prepared-file request refused"
            );
        }
    }
}

#[test]
fn request_diagnostics_never_disclose_name_or_operation() {
    for action in ACTIONS {
        let request = NativePreparedFileRequestV1::new(operation(), NAME, action).unwrap();
        assert_eq!(
            format!("{request:?}"),
            "NativePreparedFileRequestV1([redacted])"
        );
    }
    // NativePreparedFileOutcomeV1 has no public constructor. Its successful
    // diagnostics must be tested where genuine output is available, not faked.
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

    async fn call(
        &self,
        action: NativePreparedFileActionV1,
    ) -> Result<NativePreparedFileOutcomeV1, NativeLifecycleErrorV1> {
        let request = NativePreparedFileRequestV1::new(operation(), NAME, action).unwrap();
        match self {
            Self::First(controller) => controller.prepared_file_io_v1(&request).await,
            Self::Recovered(controller) => controller.prepared_file_io_v1(&request).await,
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
            Self::Recovered(controller) => {
                assert_eq!(
                    controller.state(),
                    RecoveredDeviceUnlockStateV1::Unavailable
                );
            }
        }
    }

    async fn shutdown(self) {
        tokio::time::timeout(BOUND, async {
            match self {
                Self::First(controller) => controller.shutdown().await,
                Self::Recovered(controller) => controller.shutdown().await,
            }
        })
        .await
        .expect("bounded closed-controller shutdown");
    }
}

async fn refused(facade: &Facade, stopped: bool) {
    for action in ACTIONS {
        let result = tokio::time::timeout(BOUND, facade.call(action))
            .await
            .expect("bounded prepared-file refusal");
        let Err(error) = result else {
            panic!("closed controller unexpectedly returned prepared-file output");
        };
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
}

async fn settle() {
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_and_nonactive_observations_refuse_all_actions_for_both_roles() {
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
                    facade.assert_locked();
                    refused(&facade, false).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn active_without_unlock_or_file_owner_refuses_before_native_inspection() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                // The fixed missing-file-owner preflight returns NotReady;
                // Active alone is neither unlock nor a retained-record permit.
                for _ in 0..2 {
                    facade.assert_locked();
                    refused(&facade, false).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn manual_lock_resume_and_active_never_restore_file_authority() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                observer.lock();
                settle().await;
                refused(&facade, false).await;
                facade.assert_locked();
                for observation in [
                    NativeLifecycleObservationV1::Suspending,
                    NativeLifecycleObservationV1::Resumed,
                    NativeLifecycleObservationV1::Active,
                ] {
                    observer.observe(observation);
                    settle().await;
                    refused(&facade, false).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn source_loss_remains_sticky_after_active_and_manual_lock_observations() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                observer.observe(NativeLifecycleObservationV1::SourceLost);
                settle().await;
                facade.assert_unavailable();
                refused(&facade, false).await;
                observer.observe(NativeLifecycleObservationV1::Active);
                observer.lock();
                settle().await;
                facade.assert_unavailable();
                refused(&facade, false).await;
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_active_source_stops_both_facades_without_file_output() {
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
                refused(&facade, true).await;
                facade.shutdown().await;
            }
        })
        .await;
}

#[test]
fn destroyed_local_owner_stops_actions_while_active_public_handles_survive() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    for recovered in [false, true] {
        let local = LocalSet::new();
        let (facade, observer) = Facade::start(&local, recovered);
        observer.observe(NativeLifecycleObservationV1::Active);
        local.block_on(&runtime, settle());
        facade.assert_locked();
        drop(local);
        facade.assert_unavailable();
        runtime.block_on(refused(&facade, true));
        drop(observer);
        drop(facade);
    }
}

#[test]
fn supporting_evidence_does_not_enable_production_file_work() {
    assert!(!std::hint::black_box(PRODUCTION_MANAGED_FILE_IO_ENABLED));
    assert!(!std::hint::black_box(
        PRODUCTION_PERSISTENT_FILE_EXPORT_ENABLED
    ));
}
