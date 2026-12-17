#![cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
//! Public facade refusal controls only: no native store, service or worker.
//! Active observations below do not establish an unlocked owner or custody.

use ed25519_dalek::{Signer, SigningKey};
use std::time::Duration;
use tokio::task::LocalSet;
use wobbegong_carrier_api::{DurableOperationId, SealedSubmission};
use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceUnlockStateV1, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeLifecycleObservationV1, NativeLifecycleObserverV1, NativeRecoveredLifecycleControllerV1,
    OwnedDmRequestV1, OwnedIncomingAckRequestV1, RecoveredDeviceUnlockStateV1,
};
use wobbegong_secure_endpoint::{
    ConversationId, EventId, ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection,
};
use wobbegong_secure_identity::{
    DeviceId, ExpiringContactInviteV1, IdentityRoot, InviteDirectionV1, VerifiedContact,
    expiring_contact_invite_statement_v1, verify_expiring_contact_v1,
};
use wobbegong_secure_repository::OpaqueStateHandle;

fn peer() -> VerifiedContact {
    let signing = SigningKey::from_bytes(&[0x71; 32]);
    let root = IdentityRoot::from_bytes(signing.verifying_key().to_bytes()).unwrap();
    let material = [0x72; 32];
    let statement =
        expiring_contact_invite_statement_v1(root, material, 900, InviteDirectionV1::Offer)
            .unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        material,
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
}

impl Inputs {
    fn new() -> Self {
        Self {
            peer: peer(),
            // Synthetic public route shape only; not an authenticated device
            // bootstrap, pinned history or permission to reach storage.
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
        }
    }

    fn dm(&self) -> OwnedDmRequestV1<'_> {
        OwnedDmRequestV1::new(
            ConversationId::from_bytes([0x76; 32]),
            EventId::from_bytes([0x77; 32]),
            1,
            "public file-export refusal fixture",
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

    async fn export(
        &self,
        inputs: &Inputs,
        ack: bool,
    ) -> Result<SealedSubmission, NativeLifecycleErrorV1> {
        let operation = DurableOperationId::from_opaque_bytes([0x79; 32]).unwrap();
        // Call all four named public methods rather than an internal dispatcher.
        match (self, ack) {
            (Self::First(owner), false) => {
                owner
                    .export_retained_file_dm_v1(&inputs.dm(), operation, 800)
                    .await
            }
            (Self::First(owner), true) => {
                owner
                    .export_retained_file_incoming_ack_v1(&inputs.ack(), 800)
                    .await
            }
            (Self::Recovered(owner), false) => {
                owner
                    .export_retained_file_dm_v1(&inputs.dm(), operation, 800)
                    .await
            }
            (Self::Recovered(owner), true) => {
                owner
                    .export_retained_file_incoming_ack_v1(&inputs.ack(), 800)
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
            Self::First(owner) => {
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable);
            }
            Self::Recovered(owner) => {
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unavailable);
            }
        }
    }

    async fn shutdown(self) {
        match self {
            Self::First(owner) => owner.shutdown().await,
            Self::Recovered(owner) => owner.shutdown().await,
        }
    }
}

async fn settle() {
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
}

async fn refused(facade: &Facade, inputs: &Inputs, stopped: bool) {
    for ack in [false, true] {
        let result = tokio::time::timeout(Duration::from_secs(1), facade.export(inputs, ack))
            .await
            .expect("bounded public export refusal");
        let Err(error) = result else {
            panic!("closed facade unexpectedly exported sealed content");
        };
        if stopped {
            assert!(matches!(error, NativeLifecycleErrorV1::Stopped));
            assert_eq!(format!("{error:?}"), "Stopped");
            assert_eq!(error.to_string(), "native lifecycle: stopped");
        } else {
            assert!(matches!(error, NativeLifecycleErrorV1::NotReady));
            assert_eq!(format!("{error:?}"), "NotReady");
            assert_eq!(error.to_string(), "native lifecycle: not ready");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_and_nonactive_observations_refuse_all_four_export_facades() {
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
                    refused(&facade, &inputs, false).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn active_without_unlock_or_worker_refuses_export_and_never_auto_attaches() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                // This is an actual active-owner-loop call with no worker;
                // there is deliberately no unlocked native-session claim.
                for _ in 0..2 {
                    facade.assert_locked();
                    refused(&facade, &inputs, false).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn lock_and_resume_then_active_do_not_restore_export_authority() {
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
                refused(&facade, &inputs, false).await;
                for observation in [
                    NativeLifecycleObservationV1::Suspending,
                    NativeLifecycleObservationV1::Resumed,
                    NativeLifecycleObservationV1::Active,
                ] {
                    observer.observe(observation);
                    settle().await;
                    refused(&facade, &inputs, false).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn source_loss_remains_terminal_even_after_new_active_observation() {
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
                refused(&facade, &inputs, false).await;
                observer.observe(NativeLifecycleObservationV1::Active);
                observer.lock();
                settle().await;
                facade.assert_unavailable();
                refused(&facade, &inputs, false).await;
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_active_observation_source_returns_stopped_without_sealed_output() {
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
                refused(&facade, &inputs, true).await;
                facade.shutdown().await;
            }
        })
        .await;
}

#[test]
fn destroyed_local_owner_returns_stopped_for_both_sources_and_roles() {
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
        // Only the local task owner is destroyed. The public handle and Active
        // observation survive, so this exercises a genuinely closed command queue.
        drop(local);
        facade.assert_unavailable();
        runtime.block_on(refused(&facade, &inputs, true));
        drop(observer);
        drop(facade);
    }
}

#[test]
fn both_public_controller_diagnostics_remain_exactly_redacted() {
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
