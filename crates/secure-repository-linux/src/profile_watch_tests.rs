//! Disposable tests for the non-owning exact-attachment lifetime watch.
//! Files are topology fixtures only; no repository or custody operation occurs.

use super::*;
use crate::{NativeRepositoryConfig, SecretStoreHandle};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
};
use wobbegong_secure_repository::RepositoryProfile;

static NEXT: AtomicU64 = AtomicU64::new(1);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        loop {
            let path = std::env::temp_dir().join(format!(
                "wobbegong-profile-watch-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&path) {
                Ok(()) => return Self(path.canonicalize().unwrap()),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("profile watch fixture unavailable: {:?}", error.kind()),
            }
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn file(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(b"profile watch topology bytes").unwrap();
        file.sync_all().unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let prefix = format!("wobbegong-profile-watch-{}-", std::process::id());
        assert!(
            self.0
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix)),
            "profile watch cleanup target changed"
        );
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(path: &Path, id: u8) -> NativeRepositoryConfig {
    NativeRepositoryConfig::new(
        path,
        SecretStoreHandle::from_opaque_bytes([id; 32]).unwrap(),
        RepositoryProfile::new(1, u16::from(id)).unwrap(),
    )
    .unwrap()
}

fn registry(
    config: Option<(NativeRepositoryConfig, ProfileSlotIntentV1)>,
) -> NativeProfileRegistryV1 {
    NativeProfileRegistryV1::test_isolated([config, None, None, None]).unwrap()
}

#[test]
fn selection_revision_distinguishes_same_slot_reselection_but_not_noops() {
    let fixture = Fixture::new();
    let registry = registry(Some((
        config(&fixture.path("new.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )));
    let mut owner = registry.attach().unwrap();
    let watch = owner.observe_lifetime().unwrap();
    assert_eq!(watch.observe().unwrap().selection_revision(), 0);
    owner.deselect().unwrap();
    assert_eq!(watch.observe().unwrap().selection_revision(), 0);
    let selected = owner.select(ProfileSlotV1::One).unwrap();
    assert_eq!(watch.observe().unwrap().selection_revision(), 1);
    assert_eq!(owner.select(ProfileSlotV1::One).unwrap(), selected);
    assert_eq!(watch.observe().unwrap().selection_revision(), 1);
    owner.deselect().unwrap();
    assert_eq!(watch.observe().unwrap().selection_revision(), 2);
    owner.deselect().unwrap();
    assert_eq!(watch.observe().unwrap().selection_revision(), 2);
    assert_eq!(owner.select(ProfileSlotV1::One).unwrap(), selected);
    assert_eq!(watch.observe().unwrap().selection_revision(), 3);
}

#[test]
fn failed_busy_switch_retires_the_old_selection_revision() {
    let fixture = Fixture::new();
    let registry = NativeProfileRegistryV1::test_isolated([
        Some((
            config(&fixture.path("one.db"), 1),
            ProfileSlotIntentV1::CreateNew,
        )),
        Some((
            config(&fixture.path("two.db"), 2),
            ProfileSlotIntentV1::CreateNew,
        )),
        None,
        None,
    ])
    .unwrap();
    let mut first = registry.attach().unwrap();
    let mut second = registry.attach().unwrap();
    let watch = first.observe_lifetime().unwrap();
    let original = first.select(ProfileSlotV1::One).unwrap();
    second.select(ProfileSlotV1::Two).unwrap();
    assert_eq!(watch.observe().unwrap().selection_revision(), 1);
    assert_eq!(
        first.select(ProfileSlotV1::Two),
        Err(ProfileRegistryErrorV1::Busy)
    );
    assert_eq!(watch.observe().unwrap().selection(), None);
    assert_eq!(watch.observe().unwrap().selection_revision(), 2);
    assert_eq!(first.select(ProfileSlotV1::One).unwrap(), original);
    assert_eq!(watch.observe().unwrap().selection_revision(), 3);
    assert_eq!(
        second.selection().unwrap().unwrap().slot(),
        ProfileSlotV1::Two
    );
}

#[test]
fn selection_revision_exhaustion_never_wraps_or_reopens_a_lifetime() {
    for selected in [false, true] {
        let fixture = Fixture::new();
        let registry = registry(Some((
            config(&fixture.path("new.db"), 1),
            ProfileSlotIntentV1::CreateNew,
        )));
        let mut owner = registry.attach().unwrap();
        let watch = owner.observe_lifetime().unwrap();
        if selected {
            owner.select(ProfileSlotV1::One).unwrap();
        }
        {
            let mut state = registry.shared.state.borrow_mut();
            let state = state.as_mut().unwrap();
            let i = state.index(owner.id).unwrap();
            state.attachments[i].as_mut().unwrap().selection_revision = u64::MAX;
        }
        if selected {
            owner.select(ProfileSlotV1::One).unwrap();
            assert_eq!(watch.observe().unwrap().selection_revision(), u64::MAX);
            assert_eq!(owner.deselect(), Err(ProfileRegistryErrorV1::Unavailable));
        } else {
            owner.deselect().unwrap();
            assert_eq!(watch.observe().unwrap().selection_revision(), u64::MAX);
            assert_eq!(
                owner.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Unavailable)
            );
        }
        assert!(registry.is_closed());
        assert_eq!(watch.observe(), Err(ProfileRegistryErrorV1::Unavailable));
        assert!(owner.select(ProfileSlotV1::One).is_err());
    }
}

#[test]
fn watch_observes_exact_selection_without_retaining_or_replacing_owner() {
    let fixture = Fixture::new();
    let registry = registry(Some((
        config(&fixture.path("new.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )));
    let mut owner = registry.attach().unwrap();
    let mut peer = registry.attach().unwrap();
    let strong_before = Rc::strong_count(&owner.shared);
    let watch = owner.observe_lifetime().unwrap();
    assert_eq!(Rc::strong_count(&owner.shared), strong_before);

    let initial = watch.observe().unwrap();
    assert_eq!(initial.configured_slots(), [true, false, false, false]);
    assert_eq!(initial.selection(), None);
    assert_eq!(
        format!("{initial:?}"),
        "NativeProfileAttachmentObservationV1([redacted])"
    );
    assert!(watch.observes_owner(&owner).unwrap());
    assert!(!watch.observes_owner(&peer).unwrap());

    let selected = owner.select(ProfileSlotV1::One).unwrap();
    assert_eq!(watch.observe().unwrap().selection(), Some(selected));
    assert!(watch.observes_owner(&owner).unwrap());
    assert_eq!(
        peer.select(ProfileSlotV1::One),
        Err(ProfileRegistryErrorV1::Busy)
    );
    peer.close();
    assert_eq!(
        watch.observes_owner(&peer),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    assert_eq!(watch.observe().unwrap().selection(), Some(selected));

    drop(owner);
    assert_eq!(watch.observe(), Err(ProfileRegistryErrorV1::Unavailable));
    let mut replacement = registry.attach().unwrap();
    assert!(replacement.select(ProfileSlotV1::One).is_ok());
    assert_eq!(watch.observe(), Err(ProfileRegistryErrorV1::Unavailable));
    assert!(replacement.selection().unwrap().is_some());
    replacement.deselect().unwrap();
}

#[test]
fn watch_does_not_retain_shared_registry_and_same_id_other_registry_is_rejected() {
    let first_files = Fixture::new();
    let first = registry(Some((
        config(&first_files.path("first.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )));
    let owner = first.attach().unwrap();
    let watch = owner.observe_lifetime().unwrap();

    let second_files = Fixture::new();
    let second = registry(Some((
        config(&second_files.path("second.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )));
    let other = second.attach().unwrap();
    assert!(!watch.observes_owner(&other).unwrap());
    assert!(watch.observe().is_ok());

    drop(owner);
    drop(first);
    drop(other);
    drop(second);
    assert!(watch.shared.upgrade().is_none());
    assert_eq!(watch.observe(), Err(ProfileRegistryErrorV1::Unavailable));
}

#[test]
fn topology_loss_closes_watch_and_allows_no_stale_peer_projection() {
    let fixture = Fixture::new();
    let path = fixture.file("existing.db");
    let registry = registry(Some((config(&path, 1), ProfileSlotIntentV1::OpenExisting)));
    let owner = registry.attach().unwrap();
    let watch = owner.observe_lifetime().unwrap();
    let peer = registry.attach().unwrap();
    assert!(watch.observe().is_ok());

    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(watch.observe(), Err(ProfileRegistryErrorV1::Unavailable));
    assert_eq!(
        peer.configured_slots(),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    assert!(registry.is_closed());
    assert_eq!(
        format!("{watch:?}"),
        "NativeProfileAttachmentWatchV1([redacted])"
    );
    assert_eq!(
        format!("{}", ProfileRegistryErrorV1::Unavailable),
        "native profile registry unavailable"
    );
}

#[test]
fn exact_owner_comparison_uses_one_complete_checked_registry_operation() {
    let fixture = Fixture::new();
    let registry = registry(Some((
        config(&fixture.path("new.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )));
    let owner = registry.attach().unwrap();
    let peer = registry.attach().unwrap();
    let watch = owner.observe_lifetime().unwrap();
    for _ in 0..8 {
        REGISTRY_CHECKS.with(|checks| checks.set(0));
        assert_eq!(watch.observes_owner(&owner), Ok(true));
        assert_eq!(REGISTRY_CHECKS.with(Cell::get), 2, "full pre/post fences");
    }
    REGISTRY_CHECKS.with(|checks| checks.set(0));
    assert_eq!(watch.observes_owner(&peer), Ok(false));
    assert_eq!(
        REGISTRY_CHECKS.with(Cell::get),
        4,
        "distinct owners stay independently checked"
    );
}

#[test]
fn owner_identity_match_does_not_claim_registry_freshness() {
    let mut registry = registry(None);
    let mut owner = registry.attach().unwrap();
    let peer = registry.attach().unwrap();
    let watch = owner.observe_lifetime().unwrap();
    REGISTRY_CHECKS.with(|checks| checks.set(0));
    assert!(watch.matches_owner_identity(&owner));
    assert!(!watch.matches_owner_identity(&peer));
    assert_eq!(REGISTRY_CHECKS.with(Cell::get), 0);
    registry.close();
    // Allocation identity survives revocation; callers must check freshness.
    assert!(watch.matches_owner_identity(&owner));
    assert!(watch.observe().is_err());
    owner.close();
    assert!(!watch.matches_owner_identity(&owner));
}

#[test]
fn same_owner_fast_path_refuses_closed_owner_without_revoking_others() {
    let registry = registry(None);
    let mut owner = registry.attach().unwrap();
    let peer = registry.attach().unwrap();
    let watch = owner.observe_lifetime().unwrap();
    // Synthetic local-flag corruption must not be accepted merely because the
    // registry entry still exists. No filesystem or native authority is forged.
    owner.closed = true;
    assert_eq!(
        watch.observes_owner(&owner),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    assert_eq!(peer.selection(), Ok(None));
    owner.closed = false;
    owner.close();
    assert_eq!(
        watch.observes_owner(&owner),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    assert_eq!(peer.selection(), Ok(None));
}

#[test]
fn same_owner_topology_loss_stays_irreversible_after_restoration() {
    let fixture = Fixture::new();
    let path = fixture.file("existing.db");
    let registry = registry(Some((config(&path, 1), ProfileSlotIntentV1::OpenExisting)));
    let owner = registry.attach().unwrap();
    let peer = registry.attach().unwrap();
    let watch = owner.observe_lifetime().unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(
        watch.observes_owner(&owner),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    assert!(registry.is_closed());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        watch.observes_owner(&owner),
        Err(ProfileRegistryErrorV1::Unavailable)
    );
    assert_eq!(peer.selection(), Err(ProfileRegistryErrorV1::Unavailable));
}

#[cfg(feature = "profile-initialization-evidence")]
#[test]
fn same_owner_comparison_keeps_busy_selection_refusal() {
    let fixture = Fixture::new();
    let registry = registry(Some((
        config(&fixture.path("new.db"), 1),
        ProfileSlotIntentV1::CreateNew,
    )));
    let mut owner = registry.attach().unwrap();
    let watch = owner.observe_lifetime().unwrap();
    owner.select(ProfileSlotV1::One).unwrap();
    registry.shared.state.borrow_mut().as_mut().unwrap().slots[0]
        .as_mut()
        .unwrap()
        .initializing = true;
    assert_eq!(
        watch.observes_owner(&owner),
        Err(ProfileRegistryErrorV1::Busy)
    );
    assert!(!registry.is_closed());
    registry.shared.state.borrow_mut().as_mut().unwrap().slots[0]
        .as_mut()
        .unwrap()
        .initializing = false;
    assert_eq!(watch.observes_owner(&owner), Ok(true));
}
