//! Portable recovered-device projections from genuinely imported target state.
//! These fixtures do not establish native custody or enable a product account.

use super::*;
use crate::integration_evidence::{
    PRODUCTION_RECOVERED_DEVICE_UNLOCK_ENABLED, RecoveredDeviceError, RecoveredDeviceUnlockStateV1,
    RecoveredDeviceUnlockV1,
};

fn assert_no_projection(owner: &RecoveredDeviceUnlockV1) {
    assert!(owner.manifest().is_none());
    assert!(owner.identity_history().is_none());
    assert!(owner.local_device().is_none());
    assert_eq!(format!("{owner:?}"), "RecoveredDeviceUnlockV1([redacted])");
}

fn assert_recovered_projection(
    owner: &RecoveredDeviceUnlockV1,
    offer: &CanonicalRecoveryOfferV1,
    export: &RegisteredRecoveryExportCommitV2,
) {
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unlocked);
    assert_eq!(owner.local_device(), Some(offer.offer().pending_device()));
    assert_eq!(owner.identity_history(), Some(export.successor_history()));
    assert_eq!(
        owner.manifest(),
        Some(export.successor_history().current_manifest().manifest())
    );
    let manifest = owner.manifest().unwrap();
    let device = manifest.device(offer.offer().pending_device()).unwrap();
    assert!(!device.is_revoked());
    assert!(!device.is_recovery_capable());
    assert_ne!(manifest.genesis_device(), offer.offer().pending_device());
    assert_eq!(format!("{owner:?}"), "RecoveredDeviceUnlockV1([redacted])");
}

fn unlocked_target(repository: &RepositoryContractModel) -> RecoveredDeviceUnlockV1 {
    let mut owner = RecoveredDeviceUnlockV1::locked();
    owner
        .unlock(repository, repository.anchor(), Some(&target_keys()))
        .unwrap();
    owner
}

#[test]
fn locked_handle_and_failures_have_only_bounded_redacted_public_state() {
    assert!(!std::hint::black_box(
        PRODUCTION_RECOVERED_DEVICE_UNLOCK_ENABLED
    ));
    let mut owner = RecoveredDeviceUnlockV1::locked();
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
    assert_no_projection(&owner);
    owner.lock();
    owner.lock();
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
    assert_no_projection(&owner);
    for (error, label) in [
        (RecoveredDeviceError::Unavailable, "Unavailable"),
        (RecoveredDeviceError::Fenced, "Fenced"),
    ] {
        assert_eq!(format!("{error:?}"), label);
        assert_eq!(
            error.to_string(),
            format!("recovered-device evidence rejected: {label}")
        );
    }
}

#[test]
fn genuine_import_restarts_and_unlocks_only_its_exact_recovered_device() {
    let (source, target, offer, export) = recovered_fixture();
    let original = snapshot(&target);
    let source_original = snapshot(&source.repository);
    let owner = unlocked_target(&target);
    assert_recovered_projection(&owner, &offer, &export);
    assert_ne!(owner.local_device(), source.owner.local_device());
    assert_eq!(owner.manifest().unwrap().generation(), 2);
    assert!(target.pending_recovery_offer().is_none());

    let restarted = reopened(&target);
    let second = unlocked_target(&restarted);
    assert_recovered_projection(&second, &offer, &export);
    let mut first_device = FirstDeviceUnlockV1::locked();
    assert_eq!(
        first_device.unlock(&restarted, restarted.anchor(), Some(&target_keys())),
        Err(FirstDeviceError::Fenced)
    );
    assert_cleared(&first_device);
    assert_eq!(snapshot(&target), original);
    assert_eq!(snapshot(&restarted), original);
    assert_eq!(snapshot(&source.repository), source_original);
}

#[test]
fn only_a_confirmed_authority_grant_can_recover_another_device_after_reopen() {
    let (mut source, mut target, original_offer, _) = recovered_fixture();
    let verified = verified(&source.owner);
    let device = original_offer.offer().pending_device();
    let (_, later_offer, _) = super::target();
    let mut owner = unlocked_target(&target);
    let target_anchor = target.anchor();
    assert!(!owner.holds_recovery_authority());
    assert_eq!(
        owner
            .export_recovery_with_authority_v2(
                &mut target,
                target_anchor,
                500,
                &later_offer,
                None,
                &target_keys(),
            )
            .unwrap_err(),
        RecoveredDeviceError::Unavailable
    );
    let pending = owner
        .begin_recovery_authority_offer_v1(&target, target_anchor, 500, &target_keys())
        .unwrap();
    let other = owner
        .begin_recovery_authority_offer_v1(&target, target_anchor, 500, &target_keys())
        .unwrap();
    let source_anchor = source.repository.anchor();
    let grant = source
        .owner
        .approve_recovery_authority_v1(
            &mut source.repository,
            source_anchor,
            pending.offer().as_bytes(),
            device,
            500,
            &storage_keys(),
        )
        .unwrap();
    let after = source.repository.anchor();
    assert_ne!(source_anchor, after);
    let repeated = source
        .owner
        .approve_recovery_authority_v1(
            &mut source.repository,
            after,
            pending.offer().as_bytes(),
            device,
            501,
            &storage_keys(),
        )
        .unwrap();
    assert_eq!(source.repository.anchor(), after);
    assert_ne!(repeated, grant);
    assert!(
        owner
            .review_recovery_authority_grant_v1(
                &target,
                target_anchor,
                &other,
                &grant,
                501,
                &target_keys()
            )
            .is_err()
    );
    let mut damaged = grant.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(
        owner
            .review_recovery_authority_grant_v1(
                &target,
                target_anchor,
                &pending,
                &damaged,
                501,
                &target_keys()
            )
            .is_err()
    );
    assert!(
        owner
            .review_recovery_authority_grant_v1(
                &target,
                target_anchor,
                &pending,
                &grant,
                503,
                &target_keys()
            )
            .is_err()
    );
    assert_eq!(target.anchor(), target_anchor);
    assert!(!owner.holds_recovery_authority());
    let reviewed = owner
        .review_recovery_authority_grant_v1(
            &target,
            target_anchor,
            &pending,
            &repeated,
            501,
            &target_keys(),
        )
        .unwrap();
    owner
        .confirm_recovery_authority_grant_v1(
            &mut target,
            target_anchor,
            pending,
            &repeated,
            reviewed,
            501,
            &target_keys(),
        )
        .unwrap();
    assert!(owner.holds_recovery_authority());
    assert_eq!(owner.local_device(), Some(device));
    assert_eq!(owner.identity_history(), source.owner.identity_history());
    source.owner.lock();
    owner.lock();
    let mut target = reopened(&target);
    let mut owner = unlocked_target(&target);
    assert!(owner.holds_recovery_authority());
    assert_eq!(owner.local_device(), Some(device));
    let (mut later_target, offer, _) = super::target();
    let anchor = target.anchor();
    let exported = owner
        .export_recovery_with_authority_v2(&mut target, anchor, 502, &offer, None, &target_keys())
        .unwrap();
    let transfer = exact_chunks(&exported);
    let anchor = later_target.anchor();
    import_registered_recovery_transfer_v2(
        &mut later_target,
        anchor,
        502,
        verified,
        &offer,
        &transfer,
        &target_keys(),
    )
    .unwrap();
    let later_owner = unlocked_target(&later_target);
    assert_eq!(
        later_owner.manifest().unwrap().identity_root(),
        verified.identity_root()
    );
    assert!(!later_owner.holds_recovery_authority());
}

#[test]
fn lock_clears_all_projections_and_explicit_reunlock_preserves_exact_state() {
    let (_, target, offer, export) = recovered_fixture();
    let original = snapshot(&target);
    let mut owner = unlocked_target(&target);
    let public_history = owner.identity_history().unwrap().clone();
    owner.lock();
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
    assert_no_projection(&owner);
    owner.lock();
    assert_no_projection(&owner);
    // A copied public history is not a live role or unlock capability.
    assert_eq!(public_history, *export.successor_history());
    owner
        .unlock(&target, target.anchor(), Some(&target_keys()))
        .unwrap();
    assert_recovered_projection(&owner, &offer, &export);
    drop(owner);
    assert_eq!(snapshot(&target), original);
    let independent = unlocked_target(&target);
    assert_recovered_projection(&independent, &offer, &export);
    assert_eq!(snapshot(&target), original);
}

#[test]
fn unavailable_keys_clear_previous_roles_but_allow_an_explicit_retry() {
    let (_, target, offer, export) = recovered_fixture();
    let original = snapshot(&target);
    let mut owner = unlocked_target(&target);
    assert_eq!(
        owner.unlock(&target, target.anchor(), None),
        Err(RecoveredDeviceError::Unavailable)
    );
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unavailable);
    assert_no_projection(&owner);
    assert_eq!(snapshot(&target), original);
    owner
        .unlock(&target, target.anchor(), Some(&target_keys()))
        .unwrap();
    assert_recovered_projection(&owner, &offer, &export);
    assert_eq!(
        owner.unlock(&target, target.anchor(), None),
        Err(RecoveredDeviceError::Unavailable)
    );
    owner.lock();
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
    assert_no_projection(&owner);
    owner
        .unlock(&target, target.anchor(), Some(&target_keys()))
        .unwrap();
    assert_recovered_projection(&owner, &offer, &export);
    assert_eq!(snapshot(&target), original);
}

#[test]
fn incorrect_used_wrapping_keys_clear_roles_and_stickily_fence_the_handle() {
    let (_, target, offer, export) = recovered_fixture();
    let original = snapshot(&target);
    for wrong in [
        EvidenceStorageKeys::new(&[71; 32], &[62; 32], &[63; 32]).unwrap(),
        EvidenceStorageKeys::new(&[61; 32], &[72; 32], &[63; 32]).unwrap(),
    ] {
        let mut owner = unlocked_target(&target);
        assert_eq!(
            owner.unlock(&target, target.anchor(), Some(&wrong)),
            Err(RecoveredDeviceError::Fenced)
        );
        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        assert_no_projection(&owner);
        owner.lock();
        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        assert_no_projection(&owner);
        assert_eq!(
            owner.unlock(&target, target.anchor(), Some(&target_keys())),
            Err(RecoveredDeviceError::Fenced)
        );
        assert_eq!(
            owner.unlock(&target, target.anchor(), None),
            Err(RecoveredDeviceError::Fenced)
        );
        assert_no_projection(&owner);
        assert_eq!(snapshot(&target), original);
        let fresh = unlocked_target(&target);
        assert_recovered_projection(&fresh, &offer, &export);
    }
    assert_eq!(snapshot(&target), original);
}

#[test]
fn unused_content_wrapping_key_is_not_recovered_account_authority() {
    let (_, target, offer, export) = recovered_fixture();
    let original = snapshot(&target);
    let different = EvidenceStorageKeys::new(&[61; 32], &[62; 32], &[73; 32]).unwrap();
    let mut owner = RecoveredDeviceUnlockV1::locked();
    owner
        .unlock(&target, target.anchor(), Some(&different))
        .unwrap();
    assert_recovered_projection(&owner, &offer, &export);
    assert_eq!(snapshot(&target), original);
}

#[test]
fn stale_anchor_after_unlock_clears_projections_without_mutating_the_store() {
    let (_, target, offer, export) = recovered_fixture();
    let original = snapshot(&target);
    let stale = repository().anchor();
    assert_ne!(stale, target.anchor());
    let mut owner = unlocked_target(&target);
    assert_eq!(
        owner.unlock(&target, stale, Some(&target_keys())),
        Err(RecoveredDeviceError::Fenced)
    );
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
    assert_no_projection(&owner);
    owner.lock();
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
    assert_eq!(
        owner.unlock(&target, target.anchor(), Some(&target_keys())),
        Err(RecoveredDeviceError::Fenced)
    );
    assert_no_projection(&owner);
    assert_eq!(snapshot(&target), original);
    let fresh = unlocked_target(&reopened(&target));
    assert_recovered_projection(&fresh, &offer, &export);
}

#[test]
fn pristine_and_pending_targets_cannot_supply_imported_device_roles() {
    let (_, imported, offer, export) = recovered_fixture();
    let imported_original = snapshot(&imported);
    let (pending, _, _) = target();
    assert!(pending.pending_recovery_offer().is_some());
    for target in [repository(), pending] {
        let original = snapshot(&target);
        let mut owner = unlocked_target(&imported);
        assert_eq!(
            owner.unlock(&target, target.anchor(), Some(&target_keys())),
            Err(RecoveredDeviceError::Fenced)
        );
        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        assert_no_projection(&owner);
        assert_eq!(snapshot(&target), original);
        assert_eq!(snapshot(&imported), imported_original);
    }
    let fresh = unlocked_target(&imported);
    assert_recovered_projection(&fresh, &offer, &export);
}

#[test]
fn original_first_device_roles_are_not_a_recovered_device_bundle() {
    let (source, target, offer, export) = recovered_fixture();
    let original = snapshot(&source.repository);
    let mut recovered = RecoveredDeviceUnlockV1::locked();
    assert_eq!(
        recovered.unlock(
            &source.repository,
            source.repository.anchor(),
            Some(&storage_keys()),
        ),
        Err(RecoveredDeviceError::Fenced)
    );
    assert_eq!(recovered.state(), RecoveredDeviceUnlockStateV1::Fenced);
    assert_no_projection(&recovered);
    let mut first_device = FirstDeviceUnlockV1::locked();
    first_device
        .unlock(
            &source.repository,
            source.repository.anchor(),
            Some(&storage_keys()),
        )
        .unwrap();
    assert_eq!(first_device.local_device(), source.owner.local_device());
    assert_eq!(
        first_device.identity_history(),
        Some(export.successor_history())
    );
    assert_eq!(snapshot(&source.repository), original);
    let recovered_target = unlocked_target(&target);
    assert_recovered_projection(&recovered_target, &offer, &export);
}
