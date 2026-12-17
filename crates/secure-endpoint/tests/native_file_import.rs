#![cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
//! Actual public facade refusals, without native storage, services or workers.
//! Canonical envelope shape is not endpoint encryption/authentication evidence.

use ed25519_dalek::{Signer, SigningKey};
use std::time::Duration;
use tokio::task::LocalSet;
use wobbegong_carrier_api::{DurableOperationId, ExactCiphertext, Expiry, SealedSubmission};
use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceUnlockStateV1, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeLifecycleObservationV1, NativeLifecycleObserverV1, NativeRecoveredLifecycleControllerV1,
    OwnedIncomingRequestV1, OwnedReceivedAckRequestV1, RecoveredDeviceUnlockStateV1,
};
use wobbegong_secure_endpoint::{
    ConversationId, ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection,
};
use wobbegong_secure_identity::{
    DeviceId, ExpiringContactInviteV1, IdentityRoot, InviteDirectionV1, VerifiedContact,
    expiring_contact_invite_statement_v1, verify_expiring_contact_v1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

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
    route: RecipientRoute,
    submission: SealedSubmission,
}

impl Inputs {
    fn new() -> Self {
        // Fixed synthetic public route and opaque payload: no native identity,
        // private recipient key, pinned history or production authority exists.
        let route = RecipientRoute::from_parts(
            DeviceId::from_bytes([0x73; 32]),
            [0x74; 32],
            1,
            RouteDirection::Outbound,
            OpaqueRouteHandle::from_bytes([0x75; 32]),
            Lane::Standard,
            ExpiryBucket::new(900).unwrap(),
        )
        .unwrap();
        let bytes = encode_v1(
            &CarrierEnvelopeV1::new(
                WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                Lane::Standard,
                900,
                [0x75; 32],
                vec![0x7a; 16],
            )
            .unwrap(),
        )
        .unwrap();
        let submission = SealedSubmission::new(
            DurableOperationId::from_opaque_bytes([0x79; 32]).unwrap(),
            wobbegong_carrier_api::OpaqueRouteHandle::from_opaque_bytes([0x75; 32]).unwrap(),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(900).unwrap(),
            ExactCiphertext::from_canonical_bytes(bytes.as_bytes()).unwrap(),
        )
        .unwrap();
        Self {
            peer: peer(),
            route,
            submission,
        }
    }

    fn dm(&self) -> OwnedIncomingRequestV1<'_> {
        OwnedIncomingRequestV1::new(
            ConversationId::from_bytes([0x76; 32]),
            self.peer,
            DeviceId::from_bytes([0x77; 32]),
            ExpiryBucket::new(800).unwrap(),
            &self.route,
            self.submission.durable_operation_id(),
            self.submission.ciphertext().as_bytes(),
        )
        .unwrap()
    }

    fn ack(&self) -> OwnedReceivedAckRequestV1<'_> {
        OwnedReceivedAckRequestV1::new(
            ConversationId::from_bytes([0x76; 32]),
            self.peer,
            DeviceId::from_bytes([0x77; 32]),
            ExpiryBucket::new(800).unwrap(),
            &self.route,
            self.submission.durable_operation_id(),
            self.submission.ciphertext().as_bytes(),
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

    async fn import(&self, inputs: &Inputs, ack: bool) -> Result<(), NativeLifecycleErrorV1> {
        // Actual calls to all four public facades. Discarding a successful
        // receipt here does not turn it into a refusal: the caller rejects Ok.
        match (self, ack) {
            (Self::First(owner), false) => owner
                .import_file_and_commit_dm_v1(&inputs.dm())
                .await
                .map(|_| ()),
            (Self::First(owner), true) => owner
                .import_file_and_commit_ack_v1(&inputs.ack())
                .await
                .map(|_| ()),
            (Self::Recovered(owner), false) => owner
                .import_file_and_commit_dm_v1(&inputs.dm())
                .await
                .map(|_| ()),
            (Self::Recovered(owner), true) => owner
                .import_file_and_commit_ack_v1(&inputs.ack())
                .await
                .map(|_| ()),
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
        let result = tokio::time::timeout(Duration::from_secs(1), facade.import(inputs, ack))
            .await
            .expect("bounded public import refusal");
        let Err(error) = result else {
            panic!("closed facade unexpectedly returned an import commit");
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
async fn unknown_and_nonactive_observations_refuse_all_four_import_facades() {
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
async fn active_but_locked_and_without_worker_never_implicitly_imports_or_unlocks() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                let (facade, observer) = Facade::start(&local, recovered);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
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
async fn lock_resume_and_new_active_observation_do_not_grant_import_authority() {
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
async fn sticky_source_loss_refuses_import_after_active_and_lock_observations() {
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
async fn dropped_active_source_returns_stopped_instead_of_any_import_commit() {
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
fn destroyed_local_owner_closes_both_import_commands_for_both_roles() {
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
        // Retain the public handle and Active source while destroying the
        // actual local task owner, then call its closed command queue.
        drop(local);
        facade.assert_unavailable();
        runtime.block_on(refused(&facade, &inputs, true));
        drop(observer);
        drop(facade);
    }
}

#[test]
fn public_import_controller_diagnostics_are_exactly_redacted() {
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
