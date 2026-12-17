use ed25519_dalek::SigningKey;
use wobbegong_secure_endpoint::{
    ConversationId, DeleteOwnedEventV1, DeviceAckEventV1, DmTextEventV1, DurableOperationId,
    EndpointError, EventId, SecureEndpoint, prepare_device_ack, prepare_dm, receive,
    request_owned_delete, retry_exact,
};
use wobbegong_secure_identity::{DeviceId, IdentityRoot};

#[cfg(feature = "integration-evidence")]
#[test]
fn encrypted_file_package_never_enables_production() {
    assert!(!std::hint::black_box(
        wobbegong_secure_endpoint::integration_evidence::PRODUCTION_ENCRYPTED_FILE_PACKAGE_ENABLED
    ));
}

fn identity_root() -> IdentityRoot {
    IdentityRoot::from_bytes(SigningKey::from_bytes(&[91; 32]).verifying_key().to_bytes())
        .expect("valid test public key")
}

#[test]
fn downstream_code_cannot_enable_receive_or_obtain_plaintext() {
    let mut endpoint = SecureEndpoint::locked();
    assert_eq!(
        receive(&mut endpoint, &[1, 2, 3]),
        Err(EndpointError::ProductionGateClosed)
    );

    let conversation = ConversationId::from_bytes([1; 32]);
    let author_device = DeviceId::from_bytes([2; 32]);
    let root = identity_root();
    let dm = DmTextEventV1::from_signed_parts(
        conversation,
        EventId::from_bytes([3; 32]),
        root,
        author_device,
        1,
        "never leaves the locked endpoint".to_owned(),
        [9; 64],
    )
    .expect("bounded event");
    assert_eq!(
        prepare_dm(&mut endpoint, dm, Vec::new()),
        Err(EndpointError::ProductionGateClosed)
    );

    let ack = DeviceAckEventV1::from_signed_parts(
        EventId::from_bytes([4; 32]),
        EventId::from_bytes([3; 32]),
        root,
        author_device,
        1,
        [5; 64],
    )
    .expect("bounded signed acknowledgement");
    assert_eq!(
        prepare_device_ack(&mut endpoint, ack, Vec::new()),
        Err(EndpointError::ProductionGateClosed)
    );

    let delete = DeleteOwnedEventV1::from_signed_parts(
        EventId::from_bytes([6; 32]),
        EventId::from_bytes([3; 32]),
        root,
        author_device,
        1,
        [10; 32],
        [7; 64],
    )
    .expect("bounded signed delete");
    assert_eq!(
        request_owned_delete(&mut endpoint, delete, Vec::new()),
        Err(EndpointError::ProductionGateClosed)
    );
    assert_eq!(
        retry_exact(&endpoint, DurableOperationId::from_bytes([8; 32])),
        Err(EndpointError::ProductionGateClosed)
    );
}

#[cfg(feature = "integration-evidence")]
#[test]
fn registered_recovery_evidence_keeps_product_and_durability_gates_closed() {
    use wobbegong_secure_endpoint::integration_evidence::{
        LOCAL_DURABILITY_REPORTING_ENABLED, PRODUCTION_ATOMIC_DM_PREPARE_ENABLED,
        PRODUCTION_FIRST_DEVICE_CREATION_ENABLED, PRODUCTION_OWNED_DELETE_ENABLED,
        PRODUCTION_OWNED_DM_ENABLED, PRODUCTION_OWNED_PREKEY_ISSUANCE_ENABLED,
        PRODUCTION_OWNED_RECEIVED_ACK_ENABLED, PRODUCTION_PRIVATE_ROLE_UNLOCK_ENABLED,
        PRODUCTION_RECOVERED_DEVICE_UNLOCK_ENABLED, PRODUCTION_RECOVERY_ENABLED,
        PRODUCTION_REMOTE_SEND_ENABLED, RECOVERY_SESSION_STATE_IMPORT_ENABLED,
    };

    const {
        assert!(!PRODUCTION_FIRST_DEVICE_CREATION_ENABLED);
        assert!(!PRODUCTION_OWNED_DM_ENABLED);
        assert!(!PRODUCTION_OWNED_PREKEY_ISSUANCE_ENABLED);
        assert!(!PRODUCTION_OWNED_RECEIVED_ACK_ENABLED);
        assert!(!PRODUCTION_PRIVATE_ROLE_UNLOCK_ENABLED);
        assert!(!PRODUCTION_RECOVERED_DEVICE_UNLOCK_ENABLED);
        assert!(!PRODUCTION_ATOMIC_DM_PREPARE_ENABLED);
        assert!(!LOCAL_DURABILITY_REPORTING_ENABLED);
        assert!(!PRODUCTION_REMOTE_SEND_ENABLED);
        assert!(!PRODUCTION_RECOVERY_ENABLED);
        assert!(!PRODUCTION_OWNED_DELETE_ENABLED);
        assert!(!RECOVERY_SESSION_STATE_IMPORT_ENABLED);
    }
}

#[cfg(feature = "native-linux-integration-evidence")]
#[test]
fn native_evidence_feature_keeps_every_product_and_durability_gate_closed() {
    use wobbegong_secure_endpoint::integration_evidence::{
        LOCAL_DURABILITY_REPORTING_ENABLED, PRODUCTION_ATOMIC_DM_PREPARE_ENABLED,
        PRODUCTION_OWNED_DELETE_ENABLED, PRODUCTION_OWNED_RECEIVED_ACK_ENABLED,
        PRODUCTION_RECOVERY_ENABLED, PRODUCTION_REMOTE_SEND_ENABLED,
        RECOVERY_SESSION_STATE_IMPORT_ENABLED,
    };
    use wobbegong_secure_repository_linux::{
        LOCAL_DURABILITY_REPORTING_ENABLED as NATIVE_LOCAL_DURABILITY,
        PRODUCTION_REMOTE_SEND_ENABLED as NATIVE_REMOTE_SEND, PRODUCTION_UNLOCK_ENABLED,
    };

    const {
        assert!(!PRODUCTION_ATOMIC_DM_PREPARE_ENABLED);
        assert!(!LOCAL_DURABILITY_REPORTING_ENABLED);
        assert!(!PRODUCTION_REMOTE_SEND_ENABLED);
        assert!(!PRODUCTION_RECOVERY_ENABLED);
        assert!(!PRODUCTION_OWNED_DELETE_ENABLED);
        assert!(!RECOVERY_SESSION_STATE_IMPORT_ENABLED);
        assert!(!PRODUCTION_UNLOCK_ENABLED);
        assert!(!PRODUCTION_OWNED_RECEIVED_ACK_ENABLED);
        assert!(!NATIVE_LOCAL_DURABILITY);
        assert!(!NATIVE_REMOTE_SEND);
    }
}

#[cfg(all(feature = "native-linux-integration-evidence", target_os = "linux"))]
#[tokio::test(flavor = "current_thread")]
async fn recovered_lifecycle_observations_cannot_unlock_a_product_endpoint() {
    use std::time::Duration;
    use tokio::task::LocalSet;
    use wobbegong_secure_endpoint::integration_evidence::{
        NativeLifecycleObservationV1, NativeRecoveredLifecycleControllerV1,
        RecoveredDeviceUnlockStateV1,
    };
    let local = LocalSet::new();
    local
        .run_until(async {
            let (owner, observer) =
                NativeRecoveredLifecycleControllerV1::start_in(&local, Duration::from_secs(10))
                    .unwrap();
            let mut endpoint = SecureEndpoint::locked();
            for observation in [
                NativeLifecycleObservationV1::Active,
                NativeLifecycleObservationV1::Suspending,
                NativeLifecycleObservationV1::Resumed,
                NativeLifecycleObservationV1::Active,
            ] {
                observer.observe(observation);
                tokio::task::yield_now().await;
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
                assert_eq!(
                    receive(&mut endpoint, &[1, 2, 3]),
                    Err(EndpointError::ProductionGateClosed)
                );
            }
            assert!(owner.manifest().await.is_err());
            owner.shutdown().await;
        })
        .await;
}
