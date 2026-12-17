#![cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]

//! Public constructor and closed-controller evidence only: no native store,
//! keyring, worker, physical file or authenticated package opening occurs here.

use std::time::Duration;
use tokio::task::LocalSet;
use wobbegong_secure_endpoint::integration_evidence::{
    FilePackageError, FirstDeviceError, FirstDeviceUnlockStateV1, MAX_FILE_PACKAGE_BYTES_V1,
    NativeFilePackageOpenRequestV1, NativeFirstDeviceError, NativeLifecycleControllerV1,
    NativeLifecycleErrorV1, NativeLifecycleObservationV1, NativeLifecycleObserverV1,
    NativeRecoveredDeviceError, NativeRecoveredLifecycleControllerV1,
    PRODUCTION_NATIVE_FILE_PACKAGE_ENABLED, RecoveredDeviceError, RecoveredDeviceUnlockStateV1,
    encode_canonical_physical_file_bundle_v1, encode_encrypted_file_package_v1,
};
use wobbegong_secure_endpoint::{
    ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection,
};
use wobbegong_secure_identity::DeviceId;
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
use ed25519_dalek::{Signer, SigningKey};
#[cfg(feature = "native-linux-supervised-carrier-evidence")]
use wobbegong_carrier_api::DurableOperationId;
#[cfg(feature = "native-linux-supervised-carrier-evidence")]
use wobbegong_secure_endpoint::integration_evidence::{
    OwnedDmRequestV1, OwnedIncomingAckRequestV1,
};
#[cfg(feature = "native-linux-supervised-carrier-evidence")]
use wobbegong_secure_endpoint::{ConversationId, EventId};
#[cfg(feature = "native-linux-supervised-carrier-evidence")]
use wobbegong_secure_identity::{
    ExpiringContactInviteV1, IdentityRoot, InviteDirectionV1, VerifiedContact,
    expiring_contact_invite_statement_v1, verify_expiring_contact_v1,
};
#[cfg(feature = "native-linux-supervised-carrier-evidence")]
use wobbegong_secure_repository::OpaqueStateHandle;

fn route(expiry: u64, direction: RouteDirection) -> RecipientRoute {
    // Public structural route, not verified device/history bootstrap authority.
    RecipientRoute::from_parts(
        DeviceId::from_bytes([0x73; 32]),
        [0x74; 32],
        1,
        direction,
        OpaqueRouteHandle::from_bytes([0x75; 32]),
        Lane::Standard,
        ExpiryBucket::new(expiry).unwrap(),
    )
    .unwrap()
}

fn package(expiry: u64) -> Vec<u8> {
    // A canonical outer shape with deliberately synthetic, unauthenticated AEAD bytes.
    encode_encrypted_file_package_v1([1; 16], expiry, [2; 32], &[3; 17])
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn request<'a>(bytes: &'a [u8], route: &'a RecipientRoute) -> NativeFilePackageOpenRequestV1<'a> {
    NativeFilePackageOpenRequestV1::new(
        bytes,
        route,
        ExpiryBucket::new(500).unwrap(),
        MAX_FILE_PACKAGE_BYTES_V1,
    )
    .unwrap()
}

#[test]
fn request_accepts_bounded_canonical_shape_without_authenticating_ciphertext() {
    let bytes = package(900);
    let expected_route = route(900, RouteDirection::Outbound);
    assert!(
        NativeFilePackageOpenRequestV1::new(
            &bytes,
            &expected_route,
            ExpiryBucket::new(500).unwrap(),
            bytes.len(),
        )
        .is_ok()
    );
    // Structural admission must not be described as successful HPKE opening.
    let maximum_route = route(u64::MAX, RouteDirection::Outbound);
    assert!(
        NativeFilePackageOpenRequestV1::new(
            &package(u64::MAX),
            &maximum_route,
            ExpiryBucket::new(u64::MAX - 1).unwrap(),
            MAX_FILE_PACKAGE_BYTES_V1,
        )
        .is_ok()
    );
}

#[test]
fn request_requires_strict_current_expiry_direction_and_matching_route_expiry() {
    let bytes = package(900);
    let expected_route = route(900, RouteDirection::Outbound);
    assert!(ExpiryBucket::new(0).is_err()); // Zero cannot reach the typed request API.
    for current in [900, 901, u64::MAX] {
        assert!(
            NativeFilePackageOpenRequestV1::new(
                &bytes,
                &expected_route,
                ExpiryBucket::new(current).unwrap(),
                MAX_FILE_PACKAGE_BYTES_V1,
            )
            .is_err()
        );
    }
    for changed in [
        route(899, RouteDirection::Outbound),
        route(901, RouteDirection::Outbound),
        route(900, RouteDirection::Inbound),
    ] {
        assert!(
            NativeFilePackageOpenRequestV1::new(
                &bytes,
                &changed,
                ExpiryBucket::new(500).unwrap(),
                MAX_FILE_PACKAGE_BYTES_V1,
            )
            .is_err()
        );
    }
    assert!(
        NativeFilePackageOpenRequestV1::new(
            &bytes,
            &expected_route,
            ExpiryBucket::new(899).unwrap(),
            MAX_FILE_PACKAGE_BYTES_V1,
        )
        .is_ok()
    );
}

#[test]
fn request_rejects_zero_over_ceiling_and_too_small_caller_bounds() {
    let bytes = package(900);
    let expected_route = route(900, RouteDirection::Outbound);
    for limit in [
        0,
        bytes.len() - 1,
        MAX_FILE_PACKAGE_BYTES_V1 + 1,
        usize::MAX,
    ] {
        assert!(
            NativeFilePackageOpenRequestV1::new(
                &bytes,
                &expected_route,
                ExpiryBucket::new(500).unwrap(),
                limit,
            )
            .is_err()
        );
    }
    let oversized = vec![0u8; MAX_FILE_PACKAGE_BYTES_V1 + 1];
    assert!(
        NativeFilePackageOpenRequestV1::new(
            &oversized,
            &expected_route,
            ExpiryBucket::new(500).unwrap(),
            MAX_FILE_PACKAGE_BYTES_V1,
        )
        .is_err()
    );
}

#[test]
fn request_rejects_all_truncations_trailing_noncanonical_and_legacy_frames() {
    let bytes = package(900);
    let expected_route = route(900, RouteDirection::Outbound);
    let refused = |candidate: &[u8]| {
        assert!(
            NativeFilePackageOpenRequestV1::new(
                candidate,
                &expected_route,
                ExpiryBucket::new(500).unwrap(),
                MAX_FILE_PACKAGE_BYTES_V1,
            )
            .is_err(),
            "malformed package request was admitted"
        );
    };
    for length in 0..bytes.len() {
        refused(&bytes[..length]);
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    refused(&trailing);
    let mut wrong_shape = bytes.clone();
    wrong_shape[0] = 0x86;
    refused(&wrong_shape);
    assert!(bytes[4..6].eq(&[1, 8]));
    let mut wrong_profile = bytes.clone();
    wrong_profile[5] = 1;
    refused(&wrong_profile);
    // Independently replace minimal schema integer 0x18,30 with nonminimal u16.
    assert!(bytes[..4].eq(&[0xa6, 0, 0x18, 30]));
    let mut nonminimal = vec![0xa6, 0, 0x19, 0, 30];
    nonminimal.extend_from_slice(&bytes[4..]);
    refused(&nonminimal);
    refused(b"WBGF\x01\0\0\0");
    let envelope = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            900,
            [0x75; 32],
            vec![4; 17],
        )
        .unwrap(),
    )
    .unwrap();
    let physical = encode_canonical_physical_file_bundle_v1(
        [1; 16],
        900,
        &[envelope.as_bytes()],
        [2; 32],
        [3; 32],
    )
    .unwrap();
    refused(physical.as_bytes());
    assert!(
        NativeFilePackageOpenRequestV1::new(
            &bytes,
            &expected_route,
            ExpiryBucket::new(500).unwrap(),
            MAX_FILE_PACKAGE_BYTES_V1,
        )
        .is_ok()
    );
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
fn peer() -> VerifiedContact {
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
    routes: [RecipientRoute; 1],
    bytes: Vec<u8>,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    peer: VerifiedContact,
}

impl Inputs {
    fn new() -> Self {
        Self {
            routes: [route(900, RouteDirection::Outbound)],
            bytes: package(900),
            #[cfg(feature = "native-linux-supervised-carrier-evidence")]
            peer: peer(),
        }
    }

    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    fn dm(&self) -> OwnedDmRequestV1<'_> {
        OwnedDmRequestV1::new(
            ConversationId::from_bytes([0x76; 32]),
            EventId::from_bytes([0x77; 32]),
            1,
            "public package refusal fixture",
            self.peer,
            ExpiryBucket::new(800).unwrap(),
            &self.routes,
            &[],
            800,
        )
        .unwrap()
    }

    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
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
    Open,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    ExportDm,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    ExportAck,
}

const ACTIONS: &[Action] = &[
    Action::Open,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    Action::ExportDm,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    Action::ExportAck,
];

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

    async fn call(&self, inputs: &Inputs, action: Action) -> Result<(), NativeLifecycleErrorV1> {
        match action {
            Action::Open => {
                let request = request(&inputs.bytes, &inputs.routes[0]);
                match self {
                    Self::First(owner) => owner.open_file_package_v1(&request).await.map(|_| ()),
                    Self::Recovered(owner) => {
                        owner.open_file_package_v1(&request).await.map(|_| ())
                    }
                }
            }
            #[cfg(feature = "native-linux-supervised-carrier-evidence")]
            Action::ExportDm => {
                let operation = DurableOperationId::from_opaque_bytes([0x79; 32]).unwrap();
                match self {
                    Self::First(owner) => owner
                        .export_retained_file_package_dm_v1(&inputs.dm(), operation, 800)
                        .await
                        .map(|_| ()),
                    Self::Recovered(owner) => owner
                        .export_retained_file_package_dm_v1(&inputs.dm(), operation, 800)
                        .await
                        .map(|_| ()),
                }
            }
            #[cfg(feature = "native-linux-supervised-carrier-evidence")]
            Action::ExportAck => match self {
                Self::First(owner) => owner
                    .export_retained_file_package_incoming_ack_v1(&inputs.ack(), 800)
                    .await
                    .map(|_| ()),
                Self::Recovered(owner) => owner
                    .export_retained_file_package_incoming_ack_v1(&inputs.ack(), 800)
                    .await
                    .map(|_| ()),
            },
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
        match self {
            Self::First(owner) => owner.shutdown().await,
            Self::Recovered(owner) => owner.shutdown().await,
        }
    }
}

#[derive(Clone, Copy)]
enum Expected {
    NotReady,
    Stopped,
    ActiveLocked,
}

async fn refused(facade: &Facade, inputs: &Inputs, expected: Expected) {
    for action in ACTIONS {
        let result = tokio::time::timeout(Duration::from_secs(1), facade.call(inputs, *action))
            .await
            .expect("bounded package facade refusal");
        let error = result.expect_err("closed controller unexpectedly released package output");
        let (debug, display) = match expected {
            Expected::Stopped => {
                assert!(matches!(error, NativeLifecycleErrorV1::Stopped));
                ("Stopped", "native lifecycle: stopped")
            }
            Expected::ActiveLocked if matches!(action, Action::Open) => match facade {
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
async fn unknown_and_nonactive_observations_refuse_every_available_package_facade() {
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
async fn active_without_unlock_or_worker_never_opens_or_exports_a_package() {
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
                    refused(&facade, &inputs, Expected::ActiveLocked).await;
                    facade.assert_locked();
                }
                facade.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn lock_resume_and_active_do_not_restore_package_authority() {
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
                // Manual revocation changes revision, not the retained Active
                // observation. Native open therefore reaches a locked owner.
                refused(&facade, &inputs, Expected::ActiveLocked).await;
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
async fn source_loss_is_sticky_for_both_roles_and_all_package_methods() {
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
async fn dropped_active_source_stops_package_commands_without_output() {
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
fn destroyed_local_owner_stops_package_commands_with_active_observer_retained() {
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
        drop(local);
        facade.assert_unavailable();
        runtime.block_on(refused(&facade, &inputs, Expected::Stopped));
        drop(observer);
        drop(facade);
    }
}

#[test]
fn package_gate_and_constructor_errors_are_closed_and_redacted() {
    assert!(!std::hint::black_box(
        PRODUCTION_NATIVE_FILE_PACKAGE_ENABLED
    ));
    let expected_route = route(900, RouteDirection::Outbound);
    let error = NativeFilePackageOpenRequestV1::new(
        b"private-looking-invalid-content",
        &expected_route,
        ExpiryBucket::new(500).unwrap(),
        MAX_FILE_PACKAGE_BYTES_V1,
    )
    .err()
    .expect("malformed request must refuse");
    assert_eq!(error, FilePackageError);
    assert_eq!(format!("{error:?}"), "FilePackageError");
    assert_eq!(error.to_string(), "encrypted file package rejected");
}
