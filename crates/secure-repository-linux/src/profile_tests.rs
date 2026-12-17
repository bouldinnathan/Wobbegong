//! Disposable filesystem tests for the bounded native profile registry.
//! Dummy file bytes establish only filesystem shape, never repository authenticity.

use super::*;
use crate::{NativeRepositoryConfig, SecretStoreHandle};
use std::{
    array,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use wobbegong_secure_repository::RepositoryProfile;

static NEXT: AtomicU64 = AtomicU64::new(1);

pub(super) struct Fixture {
    root: PathBuf,
}

impl Fixture {
    pub(super) fn new() -> Self {
        let temporary = std::env::temp_dir();
        loop {
            let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = temporary.join(format!(
                "wobbegong-profile-registry-{}-{nonce}",
                std::process::id()
            ));
            let mut builder = fs::DirBuilder::new();
            builder.recursive(false);
            builder.mode(0o700);
            match builder.create(&root) {
                Ok(()) => {
                    return Self {
                        root: root.canonicalize().unwrap(),
                    };
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("private fixture directory unavailable ({:?})", error.kind()),
            }
        }
    }

    pub(super) fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    pub(super) fn file(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(b"synthetic profile registry bytes").unwrap();
        file.sync_all().unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let expected = format!("wobbegong-profile-registry-{}-", std::process::id());
        assert!(
            self.root
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(|v| v.starts_with(&expected)),
            "fixture cleanup target changed"
        );
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub(super) fn config(path: &Path, id: u8) -> NativeRepositoryConfig {
    config_with_profile(path, id, RepositoryProfile::new(1, u16::from(id)).unwrap())
}

fn config_with_profile(path: &Path, id: u8, profile: RepositoryProfile) -> NativeRepositoryConfig {
    NativeRepositoryConfig::new(
        path,
        SecretStoreHandle::from_opaque_bytes([id; 32]).unwrap(),
        profile,
    )
    .unwrap()
}

pub(super) fn entries(
    values: Vec<(NativeRepositoryConfig, ProfileSlotIntentV1)>,
) -> [Option<(NativeRepositoryConfig, ProfileSlotIntentV1)>; 4] {
    let mut values = values.into_iter();
    array::from_fn(|_| values.next())
}

pub(super) fn registry(
    values: Vec<(NativeRepositoryConfig, ProfileSlotIntentV1)>,
) -> NativeProfileRegistryV1 {
    NativeProfileRegistryV1::test_isolated(entries(values)).unwrap()
}

#[test]
fn empty_and_all_intents_report_exact_configured_slots_and_selections() {
    let fixture = Fixture::new();
    let empty = registry(Vec::new());
    assert_eq!(empty.configured_slots(), Ok([false; 4]));

    let open = fixture.file("open.db");
    let resume_present = fixture.file("resume-present.db");
    let create = fixture.path("create.db");
    let resume_absent = fixture.path("resume-absent.db");
    let registry = registry(vec![
        (config(&open, 1), ProfileSlotIntentV1::OpenExisting),
        (config(&create, 2), ProfileSlotIntentV1::CreateNew),
        (
            config(&resume_present, 3),
            ProfileSlotIntentV1::ResumeInitialization,
        ),
        (
            config(&resume_absent, 4),
            ProfileSlotIntentV1::ResumeInitialization,
        ),
    ]);
    assert_eq!(registry.configured_slots(), Ok([true; 4]));
    let mut attachment = registry.attach().unwrap();
    for (slot, intent) in [
        (ProfileSlotV1::One, ProfileSlotIntentV1::OpenExisting),
        (ProfileSlotV1::Two, ProfileSlotIntentV1::CreateNew),
        (
            ProfileSlotV1::Three,
            ProfileSlotIntentV1::ResumeInitialization,
        ),
        (
            ProfileSlotV1::Four,
            ProfileSlotIntentV1::ResumeInitialization,
        ),
    ] {
        let selection = attachment.select(slot).unwrap();
        assert_eq!(selection.slot(), slot);
        assert_eq!(selection.intent(), intent);
        assert_eq!(attachment.selection(), Ok(Some(selection)));
        attachment.deselect().unwrap();
        assert_eq!(attachment.selection(), Ok(None));
    }
}

#[test]
fn target_kind_mode_link_and_intent_conflicts_are_refused() {
    for case in 0..6 {
        let fixture = Fixture::new();
        let path = fixture.path("target.db");
        let intent = match case {
            0 => ProfileSlotIntentV1::OpenExisting,
            1 => {
                fixture.file("target.db");
                ProfileSlotIntentV1::CreateNew
            }
            2 => {
                fs::create_dir(&path).unwrap();
                ProfileSlotIntentV1::OpenExisting
            }
            3 => {
                let path = fixture.file("target.db");
                fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
                ProfileSlotIntentV1::OpenExisting
            }
            4 => {
                let original = fixture.file("original.db");
                fs::hard_link(original, &path).unwrap();
                ProfileSlotIntentV1::OpenExisting
            }
            _ => {
                let original = fixture.file("original.db");
                symlink(original, &path).unwrap();
                ProfileSlotIntentV1::OpenExisting
            }
        };
        assert!(
            NativeProfileRegistryV1::test_isolated(entries(vec![(config(&path, 1), intent)]))
                .is_err()
        );
    }
}

#[test]
fn parent_mode_and_symlinked_components_are_refused() {
    for symlinked in [false, true] {
        let fixture = Fixture::new();
        let parent = fixture.path("parent");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let path = if symlinked {
            let alias = fixture.path("alias");
            symlink(&parent, &alias).unwrap();
            alias.join("store.db")
        } else {
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o750)).unwrap();
            parent.join("store.db")
        };
        assert!(
            NativeProfileRegistryV1::test_isolated(entries(vec![(
                config(&path, 1),
                ProfileSlotIntentV1::CreateNew,
            )]))
            .is_err()
        );
    }
}

#[test]
fn post_registration_presence_and_inode_substitution_close_registry_and_attachments() {
    for case in 0..3 {
        let fixture = Fixture::new();
        let path = if case == 0 {
            fixture.path("store.db")
        } else {
            fixture.file("store.db")
        };
        let intent = if case == 0 {
            ProfileSlotIntentV1::CreateNew
        } else if case == 1 {
            ProfileSlotIntentV1::OpenExisting
        } else {
            ProfileSlotIntentV1::ResumeInitialization
        };
        let registry = registry(vec![(config(&path, 1), intent)]);
        let mut attachment = registry.attach().unwrap();
        if case == 0 {
            fixture.file("store.db");
        } else if case == 1 {
            fs::rename(&path, fixture.path("old.db")).unwrap();
            fixture.file("store.db");
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert!(attachment.select(ProfileSlotV1::One).is_err());
        assert!(registry.is_closed());
        assert!(attachment.is_closed());
    }
}

#[test]
fn duplicate_paths_or_handles_are_rejected_without_fallback() {
    for duplicate_path in [false, true] {
        let fixture = Fixture::new();
        let first = fixture.path("one.db");
        let second = if duplicate_path {
            first.clone()
        } else {
            fixture.path("two.db")
        };
        let first_id = 1;
        let second_id = if duplicate_path { 2 } else { first_id };
        assert!(
            NativeProfileRegistryV1::test_isolated(entries(vec![
                (config(&first, first_id), ProfileSlotIntentV1::CreateNew),
                (config(&second, second_id), ProfileSlotIntentV1::CreateNew),
            ]))
            .is_err()
        );
    }
}

#[test]
fn absent_database_and_reserved_sidecar_aliases_are_rejected() {
    for suffix in [".lock", "-wal", "-shm", "-journal"] {
        let fixture = Fixture::new();
        let first = fixture.path("store.db");
        let second = fixture.path(&format!("store.db{suffix}"));
        assert!(matches!(
            NativeProfileRegistryV1::test_isolated(entries(vec![
                (config(&first, 1), ProfileSlotIntentV1::CreateNew),
                (config(&second, 2), ProfileSlotIntentV1::CreateNew),
            ])),
            Err(ProfileRegistryErrorV1::Unavailable)
        ));
    }
}

#[test]
fn distinct_files_with_the_same_repository_profile_are_allowed() {
    let fixture = Fixture::new();
    let profile = RepositoryProfile::new(4, 8).unwrap();
    let registry = NativeProfileRegistryV1::test_isolated(entries(vec![
        (
            config_with_profile(&fixture.file("one.db"), 1, profile),
            ProfileSlotIntentV1::OpenExisting,
        ),
        (
            config_with_profile(&fixture.file("two.db"), 2, profile),
            ProfileSlotIntentV1::OpenExisting,
        ),
    ]))
    .unwrap();
    assert_eq!(registry.configured_slots(), Ok([true, true, false, false]));
}

#[test]
fn busy_invalid_slot_and_attachment_limit_are_exact_nonfallback_errors() {
    let fixture = Fixture::new();
    let registry = registry(vec![(
        config(&fixture.path("one.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )]);
    let mut attachments = array::from_fn::<_, 4, _>(|_| Some(registry.attach().unwrap()));
    assert!(matches!(
        registry.attach(),
        Err(ProfileRegistryErrorV1::Limit)
    ));
    assert!(
        attachments[0]
            .as_mut()
            .unwrap()
            .select(ProfileSlotV1::One)
            .is_ok()
    );
    assert_eq!(
        attachments[1].as_mut().unwrap().select(ProfileSlotV1::One),
        Err(ProfileRegistryErrorV1::Busy)
    );
    assert_eq!(
        attachments[2].as_mut().unwrap().select(ProfileSlotV1::Two),
        Err(ProfileRegistryErrorV1::InvalidSlot)
    );
    assert_eq!(attachments[1].as_ref().unwrap().selection(), Ok(None));
    assert_eq!(attachments[2].as_ref().unwrap().selection(), Ok(None));
}

#[test]
fn four_attachments_and_slot_exclusivity_release_on_deselect_and_drop() {
    let fixture = Fixture::new();
    let registry = registry(vec![
        (
            config(&fixture.path("one.db"), 1),
            ProfileSlotIntentV1::CreateNew,
        ),
        (
            config(&fixture.path("two.db"), 2),
            ProfileSlotIntentV1::CreateNew,
        ),
    ]);
    let mut attachments = array::from_fn::<_, 4, _>(|_| Some(registry.attach().unwrap()));
    assert!(registry.attach().is_err());
    assert!(
        attachments[0]
            .as_mut()
            .unwrap()
            .select(ProfileSlotV1::One)
            .is_ok()
    );
    assert!(
        attachments[1]
            .as_mut()
            .unwrap()
            .select(ProfileSlotV1::One)
            .is_err()
    );
    assert_eq!(attachments[1].as_mut().unwrap().selection(), Ok(None));
    attachments[0].as_mut().unwrap().deselect().unwrap();
    assert!(
        attachments[1]
            .as_mut()
            .unwrap()
            .select(ProfileSlotV1::One)
            .is_ok()
    );
    attachments[1].take();
    assert!(
        attachments[2]
            .as_mut()
            .unwrap()
            .select(ProfileSlotV1::One)
            .is_ok()
    );
    attachments[3].take();
    assert!(registry.attach().is_ok());
}

#[test]
fn failed_switch_releases_previous_slot_and_leaves_caller_unselected() {
    let fixture = Fixture::new();
    let registry = registry(vec![
        (
            config(&fixture.path("one.db"), 1),
            ProfileSlotIntentV1::CreateNew,
        ),
        (
            config(&fixture.path("two.db"), 2),
            ProfileSlotIntentV1::CreateNew,
        ),
    ]);
    let mut first = registry.attach().unwrap();
    let mut second = registry.attach().unwrap();
    let mut third = registry.attach().unwrap();
    first.select(ProfileSlotV1::One).unwrap();
    second.select(ProfileSlotV1::Two).unwrap();
    assert_eq!(
        first.select(ProfileSlotV1::Two),
        Err(ProfileRegistryErrorV1::Busy)
    );
    assert_eq!(first.selection(), Ok(None));
    assert!(third.select(ProfileSlotV1::One).is_ok());
}

#[test]
fn failed_switch_to_unconfigured_slot_releases_previous_selection() {
    let fixture = Fixture::new();
    let registry = registry(vec![(
        config(&fixture.path("one.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )]);
    let mut first = registry.attach().unwrap();
    let mut second = registry.attach().unwrap();
    first.select(ProfileSlotV1::One).unwrap();
    assert_eq!(
        first.select(ProfileSlotV1::Two),
        Err(ProfileRegistryErrorV1::InvalidSlot)
    );
    assert_eq!(first.selection(), Ok(None));
    assert!(second.select(ProfileSlotV1::One).is_ok());
}

#[test]
fn parent_chmod_or_substitution_closes_registry_and_all_attachments() {
    for substitute in [false, true] {
        let fixture = Fixture::new();
        let parent = fixture.path("profiles");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let registry = registry(vec![(
            config(&parent.join("store.db"), 1),
            ProfileSlotIntentV1::CreateNew,
        )]);
        let mut first = registry.attach().unwrap();
        let second = registry.attach().unwrap();
        first.select(ProfileSlotV1::One).unwrap();
        if substitute {
            fs::rename(&parent, fixture.path("profiles-old")).unwrap();
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        } else {
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o750)).unwrap();
        }
        assert_eq!(
            registry.configured_slots(),
            Err(ProfileRegistryErrorV1::Unavailable)
        );
        assert!(registry.is_closed());
        assert!(first.is_closed());
        assert!(second.is_closed());
    }
}

#[test]
fn intermediate_replacement_with_same_final_parent_refuses_and_cannot_recycle_inode() {
    let fixture = Fixture::new();
    let intermediate = fixture.path("intermediate");
    let parent = intermediate.join("private");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&intermediate)
        .unwrap();
    fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
    let before = fs::metadata(&intermediate).unwrap().ino();
    let parent_before = fs::metadata(&parent).unwrap().ino();
    let registry = registry(vec![(
        config(&parent.join("store.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )]);
    let attachment = registry.attach().unwrap();
    let parked = fixture.path("parked");
    fs::rename(&parent, &parked).unwrap();
    fs::remove_dir(&intermediate).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&intermediate)
        .unwrap();
    fs::rename(&parked, &parent).unwrap();
    // The registry's held intermediate descriptor prevents inode reuse even
    // though the configured final parent is the same directory as before.
    assert_ne!(fs::metadata(&intermediate).unwrap().ino(), before);
    assert_eq!(fs::metadata(&parent).unwrap().ino(), parent_before);
    assert_eq!(
        registry.configured_slots(),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    assert!(registry.is_closed());
    assert!(attachment.is_closed());
}

#[test]
fn linked_ancestor_replacement_preserving_parent_and_file_stays_revoked_after_restore() {
    let fixture = Fixture::new();
    let ancestor = fixture.path("ancestor");
    let parent = ancestor.join("private");
    fs::DirBuilder::new().mode(0o700).create(&ancestor).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
    let path = fixture.file("ancestor/private/store.db");
    let ancestor_before = fs::metadata(&ancestor).unwrap();
    let parent_before = fs::metadata(&parent).unwrap();
    let file_before = fs::metadata(&path).unwrap();
    let registry = registry(vec![(config(&path, 1), ProfileSlotIntentV1::OpenExisting)]);
    let mut attachment = registry.attach().unwrap();
    let peer = registry.attach().unwrap();
    attachment.select(ProfileSlotV1::One).unwrap();
    let watch = attachment.observe_lifetime().unwrap();
    assert!(watch.observe().unwrap().selection().is_some());

    let parked = fixture.path("ancestor-original");
    fs::rename(&ancestor, &parked).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&ancestor).unwrap();
    fs::rename(parked.join("private"), &parent).unwrap();
    // The original ancestor stays linked with its original identity; the final
    // parent and existing file are also unchanged. Only reachable ancestry differs.
    let retained = fs::metadata(&parked).unwrap();
    assert!(retained.nlink() > 0);
    assert_eq!(
        (retained.dev(), retained.ino()),
        (ancestor_before.dev(), ancestor_before.ino())
    );
    assert_ne!(
        fs::metadata(&ancestor).unwrap().ino(),
        ancestor_before.ino()
    );
    let current_parent = fs::metadata(&parent).unwrap();
    assert_eq!(
        (current_parent.dev(), current_parent.ino()),
        (parent_before.dev(), parent_before.ino())
    );
    let current_file = fs::metadata(&path).unwrap();
    assert_eq!(
        (current_file.dev(), current_file.ino()),
        (file_before.dev(), file_before.ino())
    );
    assert_eq!(watch.observe(), Err(ProfileRegistryErrorV1::Unavailable));
    assert!(registry.is_closed());
    assert!(attachment.is_closed());
    assert!(peer.is_closed());

    fs::rename(&parent, parked.join("private")).unwrap();
    fs::rename(&ancestor, fixture.path("ancestor-replacement")).unwrap();
    fs::rename(&parked, &ancestor).unwrap();
    assert_eq!(
        fs::metadata(&ancestor).unwrap().ino(),
        ancestor_before.ino()
    );
    assert_eq!(fs::metadata(&parent).unwrap().ino(), parent_before.ino());
    assert_eq!(fs::metadata(&path).unwrap().ino(), file_before.ino());
    // Restoring the reachable topology cannot revive a registry already revoked.
    assert_eq!(watch.observe(), Err(ProfileRegistryErrorV1::Unavailable));
    assert_eq!(
        registry.configured_slots(),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    assert_eq!(
        attachment.selection(),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    assert_eq!(peer.selection(), Err(ProfileRegistryErrorV1::Unavailable));
}

#[test]
#[ignore = "fixed private-fixture cost diagnostic; no performance or acceptance threshold"]
fn checked_profile_path_cost_observation() {
    const CALLS: usize = 64;
    let fixture = Fixture::new();
    let path = fixture.file("cost.db");
    let intent = ProfileSlotIntentV1::OpenExisting;
    let scope = path::Scope::new().unwrap();
    let pin = path::Pin::new(&scope, &path, intent).unwrap();
    let registry = registry(vec![(config(&path, 1), intent)]);
    let attachment = registry.attach().unwrap();
    let watch = attachment.observe_lifetime().unwrap();

    // Fixed work counts, not latency promises. All setup is outside these
    // inclusive wall-time observations; no custody/store operations take place.
    let started = std::time::Instant::now();
    for _ in 0..CALLS {
        pin.check(&scope, &path, intent).unwrap();
    }
    let pin_us = started.elapsed().as_micros();
    let started = std::time::Instant::now();
    for _ in 0..CALLS {
        assert_eq!(registry.configured_slots(), Ok([true, false, false, false]));
    }
    let registry_us = started.elapsed().as_micros();
    let started = std::time::Instant::now();
    for _ in 0..CALLS {
        let observation = watch.observe().unwrap();
        assert_eq!(observation.configured_slots(), [true, false, false, false]);
        assert!(observation.selection().is_none());
    }
    let watch_us = started.elapsed().as_micros();
    println!(
        "profile_path_cost calls={CALLS} pin_us={pin_us} registry_us={registry_us} watch_us={watch_us}"
    );
}

#[test]
fn existing_file_permission_or_link_count_change_revokes_without_modifying_bytes() {
    for add_link in [false, true] {
        let fixture = Fixture::new();
        let path = fixture.file("store.db");
        let before = fs::read(&path).unwrap();
        let registry = registry(vec![(config(&path, 1), ProfileSlotIntentV1::OpenExisting)]);
        let mut attachment = registry.attach().unwrap();
        attachment.select(ProfileSlotV1::One).unwrap();
        if add_link {
            fs::hard_link(&path, fixture.path("extra-link.db")).unwrap();
        } else {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        }
        assert_eq!(
            attachment.selection(),
            Err(ProfileRegistryErrorV1::Unavailable)
        );
        assert!(registry.is_closed());
        assert!(fs::read(&path).unwrap().eq(&before));
    }
}

#[test]
fn registry_close_revokes_config_and_every_attachment_with_fixed_diagnostics() {
    let fixture = Fixture::new();
    let mut registry = registry(vec![(
        config(&fixture.path("one.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )]);
    let mut first = registry.attach().unwrap();
    let mut second = registry.attach().unwrap();
    first.select(ProfileSlotV1::One).unwrap();
    registry.close();
    assert!(registry.is_closed());
    assert!(first.is_closed());
    assert!(second.is_closed());
    assert!(registry.configured_slots().is_err());
    assert!(first.selection().is_err());
    assert!(second.select(ProfileSlotV1::One).is_err());
    assert_eq!(
        format!("{registry:?}"),
        "NativeProfileRegistryV1([redacted])"
    );
    assert_eq!(
        format!("{first:?}"),
        "NativeProfileAttachmentV1([redacted])"
    );
}

#[test]
fn overlong_component_walk_is_rejected_before_selection() {
    let fixture = Fixture::new();
    let mut parent = fixture.root.clone();
    for index in 0..65 {
        parent.push(format!("d{index}"));
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert!(
        NativeProfileRegistryV1::test_isolated(entries(vec![(
            config(&parent.join("store.db"), 1),
            ProfileSlotIntentV1::CreateNew,
        )]))
        .is_err()
    );
}

#[test]
fn regular_file_open_fixture_does_not_open_or_modify_dummy_content() {
    let fixture = Fixture::new();
    let path = fixture.file("store.db");
    let expected = fs::read(&path).unwrap();
    let registry = registry(vec![(config(&path, 1), ProfileSlotIntentV1::OpenExisting)]);
    let mut attachment = registry.attach().unwrap();
    attachment.select(ProfileSlotV1::One).unwrap();
    assert!(fs::read(&path).unwrap().eq(&expected));
    let metadata = File::open(path).unwrap().metadata().unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
}
