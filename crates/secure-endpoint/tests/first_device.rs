#![cfg(feature = "integration-evidence")]

//! Downstream lifecycle evidence for the first-device integration seam.
//! These tests intentionally use only the deterministic repository model; they
//! do not claim native keyring, durability, or product availability.

use std::fmt::Debug;

use wobbegong_secure_endpoint::integration_evidence::{
    EvidenceStorageKeys, FirstDeviceError, FirstDeviceUnlockStateV1, FirstDeviceUnlockV1,
    initialize_first_device_v1, register_recovery_offer_v1,
};
use wobbegong_secure_repository::{
    AuthenticatedStoreTip, RepositoryContractModel, RepositoryProfile, StoreAnchor,
    StoreGeneration, WriterEpoch, decode_snapshot_v1, encode_snapshot_v1,
};

fn model() -> RepositoryContractModel {
    RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([0x31; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([0x32; 32]).unwrap(),
    )
}

fn keys<'a>(
    pickle: &'a [u8; 32],
    ratchet: &'a [u8; 32],
    content: &'a [u8; 32],
) -> EvidenceStorageKeys<'a> {
    EvidenceStorageKeys::new(pickle, ratchet, content).unwrap()
}

fn good_keys() -> EvidenceStorageKeys<'static> {
    static PICKLE: [u8; 32] = [0x41; 32];
    static RATCHET: [u8; 32] = [0x42; 32];
    static CONTENT: [u8; 32] = [0x43; 32];
    keys(&PICKLE, &RATCHET, &CONTENT)
}

#[test]
fn initialize_lock_unlock_and_restart_preserves_authenticated_manifest() {
    let mut repository = model();
    let anchor = repository.anchor();
    let receipt = initialize_first_device_v1(&mut repository, anchor, &good_keys()).unwrap();
    assert_ne!(receipt.anchor(), anchor);
    assert_eq!(receipt.anchor(), repository.anchor());
    assert!(!receipt.may_report_local_durable());
    let anchor = receipt.anchor();

    let snapshot = encode_snapshot_v1(&repository).unwrap();
    let restarted = decode_snapshot_v1(snapshot.as_bytes(), repository.profile()).unwrap();
    let mut unlock = wobbegong_secure_endpoint::integration_evidence::FirstDeviceUnlockV1::locked();
    assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Locked);
    unlock
        .unlock(&restarted, anchor, Some(&good_keys()))
        .unwrap();
    let manifest = unlock.manifest().expect("unlocked manifest");
    assert_eq!(manifest.identity_root(), receipt.identity_root());
    assert_eq!(manifest.genesis_device(), receipt.local_device());
    assert_eq!(unlock.local_device(), Some(receipt.local_device()));
    assert!(unlock.deletion_commitment().is_some());
    unlock.lock();
    assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Locked);
    assert!(unlock.manifest().is_none());
    unlock
        .unlock(&restarted, anchor, Some(&good_keys()))
        .unwrap();
    assert!(unlock.manifest().is_some());
}

#[test]
fn two_pristine_creations_have_distinct_public_roles_and_second_is_noop() {
    let mut first = model();
    let anchor = first.anchor();
    let a = initialize_first_device_v1(&mut first, anchor, &good_keys()).unwrap();
    let anchor = a.anchor();
    let before = encode_snapshot_v1(&first).unwrap();
    assert!(initialize_first_device_v1(&mut first, anchor, &good_keys()).is_err());
    assert_eq!(encode_snapshot_v1(&first).unwrap(), before);

    let mut second = model();
    let second_anchor = second.anchor();
    let b = initialize_first_device_v1(&mut second, second_anchor, &good_keys()).unwrap();
    assert_ne!(a.identity_root(), b.identity_root());
    assert_ne!(a.local_device(), b.local_device());
    let mut left = FirstDeviceUnlockV1::locked();
    let mut right = FirstDeviceUnlockV1::locked();
    left.unlock(&first, a.anchor(), Some(&good_keys())).unwrap();
    right
        .unlock(&second, b.anchor(), Some(&good_keys()))
        .unwrap();
    let public_roles = |unlock: &FirstDeviceUnlockV1| {
        let manifest = unlock.manifest().unwrap();
        let roles = manifest
            .device(unlock.local_device().unwrap())
            .unwrap()
            .credential()
            .keys();
        [
            manifest.identity_root().to_bytes(),
            manifest.recovery_authority().to_bytes(),
            roles.authorization_ed25519(),
            roles.olm_curve25519(),
            roles.olm_ed25519(),
            roles.mls_ed25519(),
            roles.route_prekey_x25519(),
        ]
    };
    let left_roles = public_roles(&left);
    let right_roles = public_roles(&right);
    for (index, role) in left_roles.iter().enumerate() {
        assert!(!left_roles[..index].contains(role));
        assert!(!right_roles.contains(role));
    }
    assert_ne!(left.deletion_commitment(), right.deletion_commitment());
}

#[test]
fn stale_anchor_is_rejected_without_mutation() {
    let mut repository = model();
    let before = encode_snapshot_v1(&repository).unwrap();
    let stale = StoreAnchor::new(
        StoreGeneration::new(2).unwrap(),
        WriterEpoch::from_opaque_bytes([0x31; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([0x32; 32]).unwrap(),
    );
    assert!(initialize_first_device_v1(&mut repository, stale, &good_keys()).is_err());
    assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
}

#[test]
fn missing_keys_make_unavailable_and_retrying_valid_keys_succeeds() {
    let mut repository = model();
    let anchor = repository.anchor();
    let receipt = initialize_first_device_v1(&mut repository, anchor, &good_keys()).unwrap();
    let anchor = receipt.anchor();
    let mut unlock = wobbegong_secure_endpoint::integration_evidence::FirstDeviceUnlockV1::locked();
    unlock
        .unlock(&repository, anchor, Some(&good_keys()))
        .unwrap();
    assert!(unlock.unlock(&repository, anchor, None).is_err());
    assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Unavailable);
    assert!(unlock.manifest().is_none());
    assert!(unlock.local_device().is_none());
    assert!(unlock.deletion_commitment().is_none());
    unlock
        .unlock(&repository, anchor, Some(&good_keys()))
        .unwrap();
    assert_eq!(unlock.local_device(), Some(receipt.local_device()));
}

#[test]
fn invalid_key_or_anchor_fences_handle_stickily() {
    static WRONG_PICKLE: [u8; 32] = [0x51; 32];
    static RATCHET: [u8; 32] = [0x42; 32];
    static CONTENT: [u8; 32] = [0x43; 32];
    let mut repository = model();
    let anchor = repository.anchor();
    initialize_first_device_v1(&mut repository, anchor, &good_keys()).unwrap();
    let anchor = repository.anchor();
    let mut unlock = wobbegong_secure_endpoint::integration_evidence::FirstDeviceUnlockV1::locked();
    let wrong = keys(&WRONG_PICKLE, &RATCHET, &CONTENT);
    assert!(unlock.unlock(&repository, anchor, Some(&wrong)).is_err());
    assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Fenced);
    unlock.lock();
    assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Fenced);
    assert!(
        unlock
            .unlock(&repository, anchor, Some(&good_keys()))
            .is_err()
    );
}

#[test]
fn debug_is_redacted_and_error_type_is_debug_safe() {
    let unlock = wobbegong_secure_endpoint::integration_evidence::FirstDeviceUnlockV1::locked();
    let rendered = format!("{unlock:?}");
    assert_eq!(rendered, "FirstDeviceUnlockV1([redacted])");
    assert_eq!(
        format!("{}", FirstDeviceError::Fenced),
        "first-device evidence rejected: Fenced"
    );
    let _: &dyn Debug = &unlock;
    let _: Option<FirstDeviceError> = None;
}

#[test]
fn every_wrapping_key_is_required_and_failure_clears_previous_unlock() {
    let mut repository = model();
    let initial = repository.anchor();
    let receipt = initialize_first_device_v1(&mut repository, initial, &good_keys()).unwrap();
    let before = encode_snapshot_v1(&repository).unwrap();
    for role in 0..3 {
        let mut bytes = [[0x41; 32], [0x42; 32], [0x43; 32]];
        bytes[role] = [0x70; 32];
        let wrong = keys(&bytes[0], &bytes[1], &bytes[2]);
        let mut unlock = FirstDeviceUnlockV1::locked();
        unlock
            .unlock(&repository, receipt.anchor(), Some(&good_keys()))
            .unwrap();
        assert_eq!(
            unlock.unlock(&repository, receipt.anchor(), Some(&wrong)),
            Err(FirstDeviceError::Fenced)
        );
        assert!(unlock.manifest().is_none());
        assert!(unlock.local_device().is_none());
        assert!(unlock.deletion_commitment().is_none());
        unlock.lock();
        assert_eq!(
            unlock.unlock(&repository, receipt.anchor(), Some(&good_keys())),
            Err(FirstDeviceError::Fenced)
        );
        assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
    }
    let mut stale = FirstDeviceUnlockV1::locked();
    assert_eq!(
        stale.unlock(&repository, initial, Some(&good_keys())),
        Err(FirstDeviceError::Fenced)
    );
}

#[test]
fn empty_and_pending_recovery_stores_never_become_unlocked_or_replaced() {
    let mut repository = model();
    let anchor = repository.anchor();
    let mut unlock = FirstDeviceUnlockV1::locked();
    assert_eq!(
        unlock.unlock(&repository, anchor, Some(&good_keys())),
        Err(FirstDeviceError::Fenced)
    );
    register_recovery_offer_v1(&mut repository, anchor, 500, 1_000, &good_keys()).unwrap();
    let before = encode_snapshot_v1(&repository).unwrap();
    let anchor = repository.anchor();
    assert!(matches!(
        initialize_first_device_v1(&mut repository, anchor, &good_keys()),
        Err(FirstDeviceError::AlreadyInitialized)
    ));
    assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
}

#[test]
fn corrupted_sealed_records_never_retain_an_unlocked_projection() {
    let mut repository = model();
    let anchor = repository.anchor();
    let receipt = initialize_first_device_v1(&mut repository, anchor, &good_keys()).unwrap();
    let snapshot = encode_snapshot_v1(&repository).unwrap();
    let identity = repository.identity_state().unwrap();
    let history = repository.identity_history_state().unwrap();
    for sealed in [
        identity.sealed_manifest(),
        identity.sealed_device_secrets(),
        history.sealed_history(),
    ] {
        let mut bytes = snapshot.as_bytes().to_vec();
        let offset = bytes
            .windows(sealed.as_bytes().len())
            .position(|value| value == sealed.as_bytes())
            .unwrap();
        bytes[offset + sealed.as_bytes().len() - 1] ^= 1;
        let corrupted = decode_snapshot_v1(&bytes, repository.profile()).unwrap();
        let mut unlock = FirstDeviceUnlockV1::locked();
        unlock
            .unlock(&repository, receipt.anchor(), Some(&good_keys()))
            .unwrap();
        assert_eq!(
            unlock.unlock(&corrupted, receipt.anchor(), Some(&good_keys())),
            Err(FirstDeviceError::Fenced)
        );
        assert!(unlock.manifest().is_none());
    }
}
