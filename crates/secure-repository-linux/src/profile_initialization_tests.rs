//! Pure ownership checks only; synthetic bytes never establish native identity.
use super::super::tests::{Fixture, config, registry};
use super::*;
use crate::NativeProfileRegistryV1;
use std::{fs, os::unix::fs::PermissionsExt};
use wobbegong_secure_repository::{AuthenticatedStoreTip, StoreGeneration, WriterEpoch};

fn begin(registry: &NativeProfileRegistryV1) -> Operation {
    Operation::begin(
        registry.attach().unwrap(),
        ProfileSlotV1::One,
        Instant::now() + INITIALIZATION_LIMIT,
    )
    .unwrap()
    .0
}

#[test]
fn exact_owner_reserves_initialization_without_hiding_other_slots() {
    let fixture = Fixture::new();
    let registry = registry(vec![
        (
            config(&fixture.file("one.db"), 1),
            ProfileSlotIntentV1::ResumeInitialization,
        ),
        (
            config(&fixture.file("two.db"), 2),
            ProfileSlotIntentV1::OpenExisting,
        ),
    ]);
    let original = registry.attach().unwrap();
    let watch = original.observe_lifetime().unwrap();
    let (operation, _) = Operation::begin(
        original,
        ProfileSlotV1::One,
        Instant::now() + INITIALIZATION_LIMIT,
    )
    .unwrap();
    let mut competitor = registry.attach().unwrap();
    assert_eq!(
        competitor.select(ProfileSlotV1::One),
        Err(ProfileRegistryErrorV1::Busy)
    );
    assert!(competitor.select(ProfileSlotV1::Two).is_ok());
    assert!(matches!(watch.observe(), Err(ProfileRegistryErrorV1::Busy)));
    operation.witness.current().unwrap();
    // Private predicate transition only; native finish is tested separately.
    let mut returned = operation.finish().unwrap();
    assert!(watch.observes_owner(&returned).unwrap());
    assert_eq!(returned.selection(), Ok(None));
    assert_eq!(
        returned.select(ProfileSlotV1::One).unwrap().intent(),
        ProfileSlotIntentV1::OpenExisting
    );
    assert!(competitor.selection().is_ok());
}

#[test]
fn missing_wrong_intent_selected_and_expired_owners_refuse() {
    let fixture = Fixture::new();
    for intent in [
        ProfileSlotIntentV1::CreateNew,
        ProfileSlotIntentV1::OpenExisting,
    ] {
        let path = if intent == ProfileSlotIntentV1::CreateNew {
            fixture.path("absent.db")
        } else {
            fixture.file("existing.db")
        };
        let registry = registry(vec![(config(&path, 1), intent)]);
        assert!(
            Operation::begin(
                registry.attach().unwrap(),
                ProfileSlotV1::One,
                Instant::now() + INITIALIZATION_LIMIT
            )
            .is_err()
        );
        assert!(!fixture.path("absent.db").exists());
    }
    let absent = registry(vec![(
        config(&fixture.path("missing.db"), 1),
        ProfileSlotIntentV1::ResumeInitialization,
    )]);
    assert!(
        Operation::begin(
            absent.attach().unwrap(),
            ProfileSlotV1::One,
            Instant::now() + INITIALIZATION_LIMIT
        )
        .is_err()
    );
    let selected_registry = registry(vec![(
        config(&fixture.file("ready.db"), 1),
        ProfileSlotIntentV1::ResumeInitialization,
    )]);
    let mut attachment = selected_registry.attach().unwrap();
    attachment.select(ProfileSlotV1::One).unwrap();
    assert!(
        Operation::begin(
            attachment,
            ProfileSlotV1::One,
            Instant::now() + INITIALIZATION_LIMIT
        )
        .is_err()
    );
    let expired = registry(vec![(
        config(&fixture.file("expired.db"), 1),
        ProfileSlotIntentV1::ResumeInitialization,
    )]);
    assert!(
        Operation::begin(
            expired.attach().unwrap(),
            ProfileSlotV1::One,
            Instant::now()
        )
        .is_err()
    );
    assert!(!fixture.path("ready.db.lock").exists());
}

#[test]
fn target_replacement_or_permission_loss_fences_instead_of_rebinding() {
    for replacement in [false, true] {
        let fixture = Fixture::new();
        let path = fixture.file("one.db");
        let registry = registry(vec![(
            config(&path, 1),
            ProfileSlotIntentV1::ResumeInitialization,
        )]);
        let operation = begin(&registry);
        if replacement {
            fs::rename(&path, fixture.path("retained.db")).unwrap();
            fixture.file("one.db");
        } else {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert!(operation.witness.current().is_err());
        assert!(registry.is_closed());
        assert!(operation.finish().is_err());
    }
}

#[test]
fn unrelated_profile_change_is_not_hidden_by_initialization() {
    let fixture = Fixture::new();
    let registry = registry(vec![
        (
            config(&fixture.file("one.db"), 1),
            ProfileSlotIntentV1::ResumeInitialization,
        ),
        (
            config(&fixture.file("two.db"), 2),
            ProfileSlotIntentV1::OpenExisting,
        ),
    ]);
    let operation = begin(&registry);
    fs::rename(fixture.path("two.db"), fixture.path("old.db")).unwrap();
    fixture.file("two.db");
    assert!(operation.witness.current().is_err());
    assert!(registry.is_closed());
}

#[test]
fn revocation_expiry_and_started_cancellation_never_release_a_successful_owner() {
    for case in 0..3 {
        let fixture = Fixture::new();
        let mut registry = registry(vec![(
            config(&fixture.file("one.db"), 1),
            ProfileSlotIntentV1::ResumeInitialization,
        )]);
        let mut operation = begin(&registry);
        match case {
            0 => registry.close(),
            1 => operation.witness.deadline = Instant::now(),
            _ => {
                drop(operation);
                assert!(registry.is_closed());
                continue;
            }
        }
        assert!(operation.finish().is_err());
        assert!(registry.is_closed());
    }
}

#[test]
fn unpolled_open_never_contacts_custody_or_creates_sidecars() {
    let fixture = Fixture::new();
    let registry = registry(vec![(
        config(&fixture.file("one.db"), 1),
        ProfileSlotIntentV1::ResumeInitialization,
    )]);
    let mut other = registry.attach().unwrap();
    let work = registry
        .attach()
        .unwrap()
        .open_initialization(ProfileSlotV1::One, Instant::now() + INITIALIZATION_LIMIT);
    drop(work);
    assert!(!registry.is_closed());
    assert!(other.select(ProfileSlotV1::One).is_ok());
    assert!(!fixture.path("one.db.lock").exists());
}

#[tokio::test]
async fn expired_public_open_refuses_before_any_native_operation() {
    let fixture = Fixture::new();
    let registry = registry(vec![(
        config(&fixture.file("one.db"), 1),
        ProfileSlotIntentV1::ResumeInitialization,
    )]);
    let result = registry
        .attach()
        .unwrap()
        .open_initialization(ProfileSlotV1::One, Instant::now())
        .await;
    assert!(result.is_err());
    assert!(!registry.is_closed());
    assert!(!fixture.path("one.db.lock").exists());
}

#[test]
fn pristine_predicate_is_exact_generation_and_profile_not_file_existence() {
    let epoch = WriterEpoch::from_opaque_bytes([1; 16]).unwrap();
    let tip = AuthenticatedStoreTip::from_opaque_bytes([2; 32]).unwrap();
    for (schema, wire, generation, accepted) in
        [(1, 1, 1, true), (1, 2, 1, false), (1, 1, 2, false)]
    {
        let model = RepositoryContractModel::new(
            RepositoryProfile::new(schema, wire).unwrap(),
            StoreGeneration::new(generation).unwrap(),
            epoch,
            tip,
        );
        assert_eq!(pristine(&model).is_ok(), accepted);
    }
}

#[test]
fn unpolled_reconciliation_releases_only_its_unused_attachment() {
    let fixture = Fixture::new();
    let registry = registry(vec![(
        config(&fixture.file("one.db"), 1),
        ProfileSlotIntentV1::ResumeInitialization,
    )]);
    let mut other = registry.attach().unwrap();
    let work = registry
        .attach()
        .unwrap()
        .open_identity_reconciliation(ProfileSlotV1::One, Instant::now() + INITIALIZATION_LIMIT);
    drop(work);
    assert!(!registry.is_closed());
    assert!(other.select(ProfileSlotV1::One).is_ok());
    assert!(!fixture.path("one.db.lock").exists());
}

#[tokio::test]
async fn reconciliation_refuses_expiry_missing_target_and_wrong_intent_before_native_open() {
    for case in 0..4 {
        let fixture = Fixture::new();
        let missing = matches!(case, 1 | 2);
        let path = if missing {
            fixture.path("one.db")
        } else {
            fixture.file("one.db")
        };
        let intent = match case {
            2 => ProfileSlotIntentV1::CreateNew,
            3 => ProfileSlotIntentV1::OpenExisting,
            _ => ProfileSlotIntentV1::ResumeInitialization,
        };
        let registry = registry(vec![(config(&path, 1), intent)]);
        let deadline = if case == 0 {
            Instant::now()
        } else {
            Instant::now() + INITIALIZATION_LIMIT
        };
        assert!(
            registry
                .attach()
                .unwrap()
                .open_identity_reconciliation(ProfileSlotV1::One, deadline)
                .await
                .is_err()
        );
        assert_eq!(path.exists(), !missing);
        assert!(!fixture.path("one.db.lock").exists());
    }
}

#[test]
fn advanced_generation_alone_is_not_an_initialized_identity() {
    for (schema, wire, generation) in [(1, 1, 1), (1, 1, 2), (1, 1, 17), (1, 2, 2)] {
        let anchor = EvidenceAnchor::new(
            StoreGeneration::new(generation).unwrap(),
            WriterEpoch::from_opaque_bytes([1; 16]).unwrap(),
            AuthenticatedStoreTip::from_opaque_bytes([2; 32]).unwrap(),
        );
        let model = RepositoryContractModel::new(
            RepositoryProfile::new(schema, wire).unwrap(),
            anchor.generation(),
            anchor.writer_epoch(),
            anchor.tip(),
        );
        assert!(initialized(&model, anchor).is_err());
    }
}
