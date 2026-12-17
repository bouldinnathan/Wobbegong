//! Pure owned-transition tests: dummy bytes are never custody/identity evidence.
use super::super::NativeProfileRegistryV1;
use super::super::tests::{Fixture, config, registry};
use super::*;
use std::{
    fs,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
};

fn begin(registry: &NativeProfileRegistryV1) -> Creation {
    Creation::begin(
        registry.attach().unwrap(),
        ProfileSlotV1::One,
        Instant::now() + CREATION_LIMIT,
    )
    .unwrap()
    .0
}
fn created(fixture: &Fixture, name: &str) -> File {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(fixture.path(name))
        .unwrap()
}

#[test]
fn held_file_transition_preserves_identity_and_returns_unselected_initialization_intent() {
    let fixture = Fixture::new();
    let registry = registry(vec![(
        config(&fixture.path("new.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )]);
    let original = registry.attach().unwrap();
    let watch = original.observe_lifetime().unwrap();
    let (creation, _) = Creation::begin(
        original,
        ProfileSlotV1::One,
        Instant::now() + CREATION_LIMIT,
    )
    .unwrap();
    assert!(matches!(watch.observe(), Err(ProfileRegistryErrorV1::Busy)));
    assert!(!registry.is_closed());
    creation.witness.check_registry().unwrap();
    let file = created(&fixture, "new.db");
    creation.witness.bind(&file).unwrap();
    assert!(matches!(watch.observe(), Err(ProfileRegistryErrorV1::Busy)));
    let mut returned = creation.finish().unwrap();
    assert!(watch.observes_owner(&returned).unwrap());
    assert_eq!(returned.selection(), Ok(None));
    assert_eq!(
        returned.select(ProfileSlotV1::One).unwrap().intent(),
        ProfileSlotIntentV1::ResumeInitialization
    );
    drop(file);
    fs::rename(fixture.path("new.db"), fixture.path("old.db")).unwrap();
    fixture.file("new.db");
    assert_eq!(
        returned.selection(),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    assert!(registry.is_closed());
}

#[test]
fn creation_keeps_exclusive_slot_while_other_profile_owners_continue() {
    let fixture = Fixture::new();
    let registry = registry(vec![
        (
            config(&fixture.path("new.db"), 1),
            ProfileSlotIntentV1::CreateNew,
        ),
        (
            config(&fixture.file("other.db"), 2),
            ProfileSlotIntentV1::OpenExisting,
        ),
    ]);
    let creation = begin(&registry);
    let mut peer = registry.attach().unwrap();
    assert_eq!(
        peer.select(ProfileSlotV1::One),
        Err(ProfileRegistryErrorV1::Busy)
    );
    peer.select(ProfileSlotV1::Two).unwrap();
    let file = created(&fixture, "new.db");
    creation.witness.bind(&file).unwrap();
    assert_eq!(
        peer.selection().unwrap().unwrap().slot(),
        ProfileSlotV1::Two
    );
    drop(creation);
    assert!(registry.is_closed());
    assert!(peer.selection().is_err());
    assert!(fixture.path("new.db").exists());
}

#[test]
fn missing_file_wrong_descriptor_or_duplicate_binding_fences_without_promotion() {
    for case in 0..3 {
        let fixture = Fixture::new();
        let registry = registry(vec![(
            config(&fixture.path("new.db"), 1),
            ProfileSlotIntentV1::CreateNew,
        )]);
        let creation = begin(&registry);
        if case == 0 {
            assert!(creation.finish().is_err());
        } else {
            let file = created(&fixture, "new.db");
            if case == 1 {
                let other = created(&fixture, "other.db");
                assert!(creation.witness.bind(&other).is_err());
            } else {
                creation.witness.bind(&file).unwrap();
                assert!(creation.witness.bind(&file).is_err());
            }
        }
        assert!(registry.is_closed());
    }
}

#[test]
fn unexplained_appearance_cannot_be_repaired_by_later_binding() {
    let fixture = Fixture::new();
    let registry = registry(vec![(
        config(&fixture.path("new.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )]);
    let creation = begin(&registry);
    let file = created(&fixture, "new.db");
    assert!(registry.configured_slots().is_err());
    assert!(creation.witness.bind(&file).is_err());
    assert!(creation.finish().is_err());
}

#[test]
fn unsafe_file_shapes_and_changed_parent_are_not_created_file_evidence() {
    for case in 0..4 {
        let fixture = Fixture::new();
        let path = fixture.path("new.db");
        let registry = registry(vec![(config(&path, 1), ProfileSlotIntentV1::CreateNew)]);
        let creation = begin(&registry);
        let file = created(&fixture, "new.db");
        match case {
            0 => fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap(),
            1 => fs::hard_link(&path, fixture.path("link.db")).unwrap(),
            2 => {
                fs::rename(&path, fixture.path("old.db")).unwrap();
                symlink(fixture.path("old.db"), &path).unwrap();
            }
            _ => fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o750))
                .unwrap(),
        }
        assert!(creation.witness.bind(&file).is_err());
        assert!(registry.is_closed());
    }
}

#[test]
fn unrelated_slot_mutation_cannot_hide_behind_creation_exception() {
    let fixture = Fixture::new();
    let registry = registry(vec![
        (
            config(&fixture.path("new.db"), 1),
            ProfileSlotIntentV1::CreateNew,
        ),
        (
            config(&fixture.file("other.db"), 2),
            ProfileSlotIntentV1::OpenExisting,
        ),
    ]);
    let creation = begin(&registry);
    let file = created(&fixture, "new.db");
    fs::rename(fixture.path("other.db"), fixture.path("old.db")).unwrap();
    fixture.file("other.db");
    assert!(creation.witness.bind(&file).is_err());
    assert!(registry.is_closed());
}

#[test]
fn replaced_ancestor_refuses_even_when_final_parent_and_created_file_are_preserved() {
    let fixture = Fixture::new();
    for name in ["ancestor", "ancestor/parent"] {
        let path = fixture.path(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = fixture.path("ancestor/parent/new.db");
    let registry = registry(vec![(config(&path, 1), ProfileSlotIntentV1::CreateNew)]);
    let creation = begin(&registry);
    let file = created(&fixture, "ancestor/parent/new.db");
    fs::rename(fixture.path("ancestor"), fixture.path("old-ancestor")).unwrap();
    fs::create_dir(fixture.path("ancestor")).unwrap();
    fs::set_permissions(fixture.path("ancestor"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(
        fixture.path("old-ancestor/parent"),
        fixture.path("ancestor/parent"),
    )
    .unwrap();
    assert!(creation.witness.bind(&file).is_err());
    assert!(registry.is_closed());
    assert!(path.exists());
}

#[test]
fn started_pre_file_cancellation_fences_without_creating_a_target() {
    let fixture = Fixture::new();
    let registry = registry(vec![(
        config(&fixture.path("new.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )]);
    drop(begin(&registry));
    assert!(registry.is_closed());
    assert!(!fixture.path("new.db").exists());
    assert!(!fixture.path("new.db.lock").exists());
}

#[test]
fn expired_cancelled_or_closed_transition_never_publishes_an_owner() {
    for case in 0..4 {
        let fixture = Fixture::new();
        let mut registry = registry(vec![(
            config(&fixture.path("new.db"), 1),
            ProfileSlotIntentV1::CreateNew,
        )]);
        let mut creation = begin(&registry);
        if case > 0 {
            let file = created(&fixture, "new.db");
            creation.witness.bind(&file).unwrap();
        }
        match case {
            0 | 1 => creation.witness.deadline = Instant::now(),
            2 => registry.close(),
            _ => {
                drop(creation);
                assert!(registry.is_closed());
                continue;
            }
        }
        assert!(creation.finish().is_err());
        assert!(registry.is_closed());
    }
}

#[test]
fn wrong_intent_selected_or_expired_owner_refuses_before_file_creation() {
    for case in 0..3 {
        let fixture = Fixture::new();
        let registry = registry(vec![(
            config(&fixture.path("new.db"), 1),
            if case == 0 {
                ProfileSlotIntentV1::ResumeInitialization
            } else {
                ProfileSlotIntentV1::CreateNew
            },
        )]);
        let mut attachment = registry.attach().unwrap();
        if case == 1 {
            attachment.select(ProfileSlotV1::One).unwrap();
        }
        let deadline = if case == 2 {
            Instant::now()
        } else {
            Instant::now() + CREATION_LIMIT
        };
        assert!(Creation::begin(attachment, ProfileSlotV1::One, deadline).is_err());
        assert!(!fixture.path("new.db").exists());
        assert!(!fixture.path("new.db.lock").exists());
    }
}

#[test]
fn unpolled_public_future_drops_ownership_without_native_side_effects() {
    let fixture = Fixture::new();
    let registry = registry(vec![(
        config(&fixture.path("new.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )]);
    let attachment = registry.attach().unwrap();
    let watch = attachment.observe_lifetime().unwrap();
    let future = attachment.create_repository(ProfileSlotV1::One, Instant::now() + CREATION_LIMIT);
    assert_eq!(watch.observe().unwrap().selection(), None);
    drop(future);
    assert!(watch.observe().is_err());
    assert!(!registry.is_closed());
    assert!(!fixture.path("new.db").exists());
    assert!(!fixture.path("new.db.lock").exists());
}

#[tokio::test]
async fn expired_public_deadline_never_opens_custody_or_creates_sidecars() {
    let fixture = Fixture::new();
    let registry = registry(vec![(
        config(&fixture.path("new.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )]);
    let attachment = registry.attach().unwrap();
    assert!(
        attachment
            .create_repository(ProfileSlotV1::One, Instant::now())
            .await
            .is_err()
    );
    assert!(!fixture.path("new.db").exists());
    assert!(!fixture.path("new.db.lock").exists());
    assert!(!registry.is_closed());
}

#[test]
fn resume_requires_exact_existing_pin_or_backend_created_absence_transition() {
    for existing in [false, true] {
        let fixture = Fixture::new();
        let path = fixture.path("resume.db");
        let file = existing.then(|| created(&fixture, "resume.db"));
        let registry = registry(vec![(
            config(&path, 1),
            ProfileSlotIntentV1::ResumeInitialization,
        )]);
        let original = registry.attach().unwrap();
        let watch = original.observe_lifetime().unwrap();
        let (creation, _) = Creation::begin_mode(
            original,
            ProfileSlotV1::One,
            Instant::now() + CREATION_LIMIT,
            Mode::Resume,
        )
        .unwrap();
        creation.witness.check_file_intent(!existing).unwrap();
        assert!(matches!(watch.observe(), Err(ProfileRegistryErrorV1::Busy)));
        if let Some(file) = file {
            creation.witness.confirm(&file).unwrap();
        } else {
            creation
                .witness
                .bind(&created(&fixture, "resume.db"))
                .unwrap();
        }
        let mut returned = creation.finish().unwrap();
        assert!(watch.observes_owner(&returned).unwrap());
        assert_eq!(returned.selection(), Ok(None));
        assert_eq!(
            returned.select(ProfileSlotV1::One).unwrap().intent(),
            ProfileSlotIntentV1::ResumeInitialization
        );
    }
}

#[test]
fn resumed_existing_file_never_rebinds_or_accepts_a_different_descriptor() {
    for case in 0..4 {
        let fixture = Fixture::new();
        let file = created(&fixture, "resume.db");
        let registry = registry(vec![(
            config(&fixture.path("resume.db"), 1),
            ProfileSlotIntentV1::ResumeInitialization,
        )]);
        let (creation, _) = Creation::begin_mode(
            registry.attach().unwrap(),
            ProfileSlotV1::One,
            Instant::now() + CREATION_LIMIT,
            Mode::Resume,
        )
        .unwrap();
        match case {
            0 => assert!(creation.witness.bind(&file).is_err()),
            1 => assert!(
                creation
                    .witness
                    .confirm(&created(&fixture, "other.db"))
                    .is_err()
            ),
            2 => {
                creation.witness.confirm(&file).unwrap();
                assert!(creation.witness.confirm(&file).is_err());
            }
            _ => {
                fs::rename(fixture.path("resume.db"), fixture.path("retained.db")).unwrap();
                let replacement = created(&fixture, "resume.db");
                assert!(creation.witness.confirm(&replacement).is_err());
            }
        }
        assert!(registry.is_closed());
        assert!(creation.finish().is_err());
    }
}

#[test]
fn resume_refuses_disappearance_or_unexplained_appearance_before_database_work() {
    for existing in [false, true] {
        let fixture = Fixture::new();
        let file = existing.then(|| created(&fixture, "resume.db"));
        let registry = registry(vec![(
            config(&fixture.path("resume.db"), 1),
            ProfileSlotIntentV1::ResumeInitialization,
        )]);
        let (creation, _) = Creation::begin_mode(
            registry.attach().unwrap(),
            ProfileSlotV1::One,
            Instant::now() + CREATION_LIMIT,
            Mode::Resume,
        )
        .unwrap();
        if file.is_some() {
            fs::rename(fixture.path("resume.db"), fixture.path("retained.db")).unwrap();
            assert!(creation.witness.check_file_intent(true).is_err());
            assert!(!fixture.path("resume.db").exists());
        } else {
            let file = created(&fixture, "resume.db");
            assert!(creation.witness.check_file_intent(false).is_err());
            assert!(creation.witness.confirm(&file).is_err());
        }
        assert!(registry.is_closed());
        assert!(creation.finish().is_err());
    }
}

#[test]
fn resume_wrong_intent_selected_owner_or_unconfirmed_file_never_finishes() {
    for case in 0..4 {
        let fixture = Fixture::new();
        let path = if case == 0 {
            fixture.path("resume.db")
        } else {
            fixture.file("resume.db")
        };
        let intent = match case {
            0 => ProfileSlotIntentV1::CreateNew,
            1 => ProfileSlotIntentV1::OpenExisting,
            _ => ProfileSlotIntentV1::ResumeInitialization,
        };
        let registry = registry(vec![(config(&path, 1), intent)]);
        let mut attachment = registry.attach().unwrap();
        if case == 2 {
            attachment.select(ProfileSlotV1::One).unwrap();
        }
        let result = Creation::begin_mode(
            attachment,
            ProfileSlotV1::One,
            Instant::now() + CREATION_LIMIT,
            Mode::Resume,
        );
        if case == 3 {
            assert!(result.unwrap().0.finish().is_err());
        } else {
            assert!(result.is_err());
        }
        assert!(!fixture.path("resume.db.lock").exists());
    }
}

#[test]
fn resumed_owner_keeps_deadline_and_revocation_before_and_after_confirmation() {
    for confirmed in [false, true] {
        for closed in [false, true] {
            let fixture = Fixture::new();
            let file = created(&fixture, "resume.db");
            let mut registry = registry(vec![(
                config(&fixture.path("resume.db"), 1),
                ProfileSlotIntentV1::ResumeInitialization,
            )]);
            let (mut creation, _) = Creation::begin_mode(
                registry.attach().unwrap(),
                ProfileSlotV1::One,
                Instant::now() + CREATION_LIMIT,
                Mode::Resume,
            )
            .unwrap();
            if confirmed {
                creation.witness.confirm(&file).unwrap();
            }
            if closed {
                registry.close();
            } else {
                creation.witness.deadline = Instant::now();
            }
            assert!(creation.finish().is_err());
            assert!(registry.is_closed());
            assert!(fixture.path("resume.db").exists());
        }
    }
}

#[test]
fn resumed_started_cancellation_and_other_slot_changes_fence_registry() {
    for changed in [false, true] {
        let fixture = Fixture::new();
        let file = created(&fixture, "resume.db");
        let registry = registry(vec![
            (
                config(&fixture.path("resume.db"), 1),
                ProfileSlotIntentV1::ResumeInitialization,
            ),
            (
                config(&fixture.file("other.db"), 2),
                ProfileSlotIntentV1::OpenExisting,
            ),
        ]);
        let (creation, _) = Creation::begin_mode(
            registry.attach().unwrap(),
            ProfileSlotV1::One,
            Instant::now() + CREATION_LIMIT,
            Mode::Resume,
        )
        .unwrap();
        if changed {
            fs::rename(fixture.path("other.db"), fixture.path("retained.db")).unwrap();
            fixture.file("other.db");
            assert!(creation.witness.confirm(&file).is_err());
        }
        drop(creation);
        assert!(registry.is_closed());
        assert!(fixture.path("resume.db").exists());
    }
}

#[tokio::test]
async fn unpolled_or_expired_resume_starts_no_custody_or_file_work() {
    for existing in [false, true] {
        let fixture = Fixture::new();
        if existing {
            fixture.file("resume.db");
        }
        let registry = registry(vec![(
            config(&fixture.path("resume.db"), 1),
            ProfileSlotIntentV1::ResumeInitialization,
        )]);
        let attachment = registry.attach().unwrap();
        let watch = attachment.observe_lifetime().unwrap();
        let work = attachment
            .resume_repository_creation(ProfileSlotV1::One, Instant::now() + CREATION_LIMIT);
        assert_eq!(watch.observe().unwrap().selection(), None);
        drop(work);
        assert!(!registry.is_closed());
        assert!(
            registry
                .attach()
                .unwrap()
                .resume_repository_creation(ProfileSlotV1::One, Instant::now())
                .await
                .is_err()
        );
        assert!(!fixture.path("resume.db.lock").exists());
        assert_eq!(fixture.path("resume.db").exists(), existing);
    }
}
