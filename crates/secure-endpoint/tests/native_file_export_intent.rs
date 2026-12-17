#![cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]

//! Public refusal evidence only. Contact signatures use public fixture seeds;
//! routes and source requests are structural fixtures, not native custody,
//! pinned histories, retained sources or persisted export records. No store,
//! keyring, worker, physical file or prepared-result factory is used here.

use ed25519_dalek::{Signer, SigningKey};
use std::time::Duration;
use tokio::task::LocalSet;
use wobbegong_carrier_api::DurableOperationId;
use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceError, FirstDeviceUnlockStateV1, NativeFirstDeviceError,
    NativeLifecycleControllerV1, NativeLifecycleErrorV1, NativeLifecycleObservationV1,
    NativeLifecycleObserverV1, NativeRecoveredDeviceError, NativeRecoveredLifecycleControllerV1,
    OwnedDmRequestV1, OwnedIncomingAckRequestV1, PRODUCTION_PERSISTENT_FILE_EXPORT_ENABLED,
    PreparedFileExportV1, RecoveredDeviceError, RecoveredDeviceUnlockStateV1,
};
use wobbegong_secure_endpoint::{
    ConversationId, EventId, ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection,
};
use wobbegong_secure_identity::{
    DeviceId, ExpiringContactInviteV1, IdentityRoot, InviteDirectionV1, VerifiedContact,
    expiring_contact_invite_statement_v1, verify_expiring_contact_v1,
};
use wobbegong_secure_repository::OpaqueStateHandle;

const BOUND: Duration = Duration::from_secs(1);

fn fixture_contact() -> VerifiedContact {
    let signing = SigningKey::from_bytes(&[0x71; 32]);
    let root = IdentityRoot::from_bytes(signing.verifying_key().to_bytes()).unwrap();
    let statement =
        expiring_contact_invite_statement_v1(root, [0x72; 32], 900, InviteDirectionV1::Offer)
            .unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [0x72; 32],
        900,
        InviteDirectionV1::Offer,
        signing.sign(&statement).to_bytes(),
    )
    .unwrap();
    verify_expiring_contact_v1(
        root,
        root.safety_code(),
        &invite,
        InviteDirectionV1::Offer,
        500,
    )
    .unwrap()
}

struct Inputs {
    peer: VerifiedContact,
    routes: [RecipientRoute; 1],
    operation: DurableOperationId,
}

impl Inputs {
    fn new() -> Self {
        Self {
            peer: fixture_contact(),
            routes: [RecipientRoute::from_parts(
                DeviceId::from_bytes([0x73; 32]),
                [0x74; 32],
                1,
                RouteDirection::Outbound,
                OpaqueRouteHandle::from_bytes([0x75; 32]),
                Lane::Standard,
                ExpiryBucket::new(900).unwrap(),
            )
            .unwrap()],
            operation: DurableOperationId::from_opaque_bytes([0x79; 32]).unwrap(),
        }
    }

    fn dm(&self) -> OwnedDmRequestV1<'_> {
        OwnedDmRequestV1::new(
            ConversationId::from_bytes([0x76; 32]),
            EventId::from_bytes([0x77; 32]),
            1,
            "public persistent-package refusal fixture",
            self.peer,
            ExpiryBucket::new(800).unwrap(),
            &self.routes,
            &[],
            800,
        )
        .unwrap()
    }

    fn ack(&self) -> OwnedIncomingAckRequestV1<'_> {
        OwnedIncomingAckRequestV1::new(
            OpaqueStateHandle::from_opaque_bytes([0x78; 32]).unwrap(),
            self.peer,
            ExpiryBucket::new(800).unwrap(),
            &self.routes[0],
        )
        .unwrap()
    }
}

#[derive(Clone, Copy)]
enum Action {
    PrepareDm,
    PrepareAck,
    Inspect,
}

const ACTIONS: [Action; 3] = [Action::PrepareDm, Action::PrepareAck, Action::Inspect];

enum Facade {
    First(NativeLifecycleControllerV1),
    Recovered(NativeRecoveredLifecycleControllerV1),
}

impl Facade {
    fn start(local: &LocalSet, recovered: bool) -> (Self, NativeLifecycleObserverV1) {
        if recovered {
            let (owner, observer) =
                NativeRecoveredLifecycleControllerV1::start_in(local, Duration::from_secs(60))
                    .unwrap();
            (Self::Recovered(owner), observer)
        } else {
            let (owner, observer) =
                NativeLifecycleControllerV1::start_in(local, Duration::from_secs(60)).unwrap();
            (Self::First(owner), observer)
        }
    }

    async fn call(
        &self,
        inputs: &Inputs,
        action: Action,
    ) -> Result<PreparedFileExportV1, NativeLifecycleErrorV1> {
        // All six named public methods are invoked; no internal dispatcher or
        // manufactured PreparedFileExportV1 can satisfy a refusal assertion.
        match (self, action) {
            (Self::First(owner), Action::PrepareDm) => {
                owner
                    .prepare_retained_file_package_dm_v1(&inputs.dm(), inputs.operation, 800)
                    .await
            }
            (Self::Recovered(owner), Action::PrepareDm) => {
                owner
                    .prepare_retained_file_package_dm_v1(&inputs.dm(), inputs.operation, 800)
                    .await
            }
            (Self::First(owner), Action::PrepareAck) => {
                owner
                    .prepare_retained_file_package_incoming_ack_v1(&inputs.ack(), 800)
                    .await
            }
            (Self::Recovered(owner), Action::PrepareAck) => {
                owner
                    .prepare_retained_file_package_incoming_ack_v1(&inputs.ack(), 800)
                    .await
            }
            (Self::First(owner), Action::Inspect) => {
                owner
                    .inspect_prepared_file_package_v1(inputs.operation)
                    .await
            }
            (Self::Recovered(owner), Action::Inspect) => {
                owner
                    .inspect_prepared_file_package_v1(inputs.operation)
                    .await
            }
        }
    }

    fn assert_locked(&self) {
        match self {
            Self::First(owner) => assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Locked),
            Self::Recovered(owner) => {
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
            }
        }
    }

    fn assert_unavailable(&self) {
        match self {
            Self::First(owner) => assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable),
            Self::Recovered(owner) => {
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unavailable);
            }
        }
    }

    async fn shutdown(self) {
        tokio::time::timeout(BOUND, async {
            match self {
                Self::First(owner) => owner.shutdown().await,
                Self::Recovered(owner) => owner.shutdown().await,
            }
        })
        .await
        .expect("bounded closed-controller shutdown");
    }
}

#[derive(Clone, Copy)]
enum Expected {
    NotReady,
    ActiveLocked,
    Stopped,
}

async fn refused(facade: &Facade, inputs: &Inputs, expected: Expected) {
    for action in ACTIONS {
        let result = tokio::time::timeout(BOUND, facade.call(inputs, action))
            .await
            .expect("bounded persistent-package refusal");
        let Err(error) = result else {
            panic!("closed controller unexpectedly released a prepared package");
        };
        let (debug, display) = match expected {
            Expected::Stopped => {
                assert!(matches!(error, NativeLifecycleErrorV1::Stopped));
                ("Stopped", "native lifecycle: stopped")
            }
            Expected::ActiveLocked if matches!(action, Action::Inspect) => match facade {
                Facade::First(_) => {
                    assert!(matches!(
                        error,
                        NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(
                            FirstDeviceError::Unavailable
                        ))
                    ));
                    (
                        "Session(Endpoint(Unavailable))",
                        "native lifecycle: session refused",
                    )
                }
                Facade::Recovered(_) => {
                    assert!(matches!(
                        error,
                        NativeLifecycleErrorV1::RecoveredSession(
                            NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Unavailable)
                        )
                    ));
                    (
                        "RecoveredSession(Endpoint(Unavailable))",
                        "native lifecycle: recovered session refused",
                    )
                }
            },
            Expected::NotReady | Expected::ActiveLocked => {
                assert!(matches!(error, NativeLifecycleErrorV1::NotReady));
                ("NotReady", "native lifecycle: not ready")
            }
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
async fn unknown_and_nonactive_observations_refuse_all_six_public_methods() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                for observation in [
                    NativeLifecycleObservationV1::Unknown,
                    NativeLifecycleObservationV1::SessionInactive,
                    NativeLifecycleObservationV1::Idle,
                    NativeLifecycleObservationV1::Suspending,
                    NativeLifecycleObservationV1::SessionLocked,
                    NativeLifecycleObservationV1::Resumed,
                ] {
                    observer.observe(observation);
                    settle().await;
                    facade.assert_locked();
                    refused(&facade, &inputs, Expected::NotReady).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn active_without_unlock_or_worker_does_not_prepare_or_inspect() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                // Preparation reaches the absent-worker guard. Worker-free
                // inspection still reaches the locked native-role guard.
                for _ in 0..2 {
                    facade.assert_locked();
                    refused(&facade, &inputs, Expected::ActiveLocked).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn lock_resume_and_active_do_not_restore_preparation_or_inspection_authority() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                observer.lock();
                settle().await;
                // Manual lock revokes the epoch but leaves observation Active.
                refused(&facade, &inputs, Expected::ActiveLocked).await;
                facade.assert_locked();
                for observation in [
                    NativeLifecycleObservationV1::Suspending,
                    NativeLifecycleObservationV1::Resumed,
                ] {
                    observer.observe(observation);
                    settle().await;
                    refused(&facade, &inputs, Expected::NotReady).await;
                    facade.assert_locked();
                }
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                refused(&facade, &inputs, Expected::ActiveLocked).await;
                facade.assert_locked();
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn source_loss_is_sticky_despite_active_and_manual_lock_observations() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                observer.observe(NativeLifecycleObservationV1::SourceLost);
                settle().await;
                facade.assert_unavailable();
                refused(&facade, &inputs, Expected::NotReady).await;
                observer.observe(NativeLifecycleObservationV1::Active);
                observer.lock();
                settle().await;
                facade.assert_unavailable();
                refused(&facade, &inputs, Expected::NotReady).await;
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_active_source_stops_all_methods_without_prepared_output() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                drop(observer);
                settle().await;
                facade.assert_unavailable();
                refused(&facade, &inputs, Expected::Stopped).await;
                facade.shutdown().await;
            }
        })
        .await;
}

#[test]
fn destroyed_local_owner_stops_commands_while_active_public_handles_survive() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let inputs = Inputs::new();
    for recovered in [false, true] {
        let local = LocalSet::new();
        let (facade, observer) = Facade::start(&local, recovered);
        observer.observe(NativeLifecycleObservationV1::Active);
        local.block_on(&runtime, settle());
        facade.assert_locked();
        // Destroy only the actor owner, not the public controller or source.
        // This proves a closed command queue; no native operation was pending.
        drop(local);
        facade.assert_unavailable();
        runtime.block_on(refused(&facade, &inputs, Expected::Stopped));
        drop(observer);
        drop(facade);
    }
}

#[test]
fn controller_and_observation_diagnostics_are_fixed_and_redacted() {
    let local = LocalSet::new();
    for recovered in [false, true] {
        let (facade, observer) = Facade::start(&local, recovered);
        match &facade {
            Facade::First(owner) => assert_eq!(
                format!("{owner:?}"),
                "NativeLifecycleControllerV1([redacted])"
            ),
            Facade::Recovered(owner) => assert_eq!(
                format!("{owner:?}"),
                "NativeRecoveredLifecycleControllerV1([redacted])"
            ),
        }
        assert_eq!(
            format!("{observer:?}"),
            "NativeLifecycleObserverV1([redacted])"
        );
        drop(observer);
        drop(facade);
    }
}

#[test]
fn persistent_file_export_evidence_does_not_enable_production() {
    assert!(!std::hint::black_box(
        PRODUCTION_PERSISTENT_FILE_EXPORT_ENABLED
    ));
}
