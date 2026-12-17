// The product registry is process-global, so these current-thread tests must
// retain the shared test guard while registry-backed owners cross await points.
#![allow(clippy::await_holding_lock)]

use super::*;
#[path = "creation_tests.rs"]
mod creation;
use std::{
    fs::{self as disk, DirBuilder, OpenOptions, Permissions},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
static REGISTRY: &std::sync::Mutex<()> = &crate::integration_evidence::NATIVE_PROFILE_TEST;
struct Tree(PathBuf);
impl Tree {
    fn new() -> Self {
        for _ in 0..64 {
            let path = PathBuf::from("/tmp").join(format!(
                "wobbegong-promotion-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(error) => panic!("private fixture allocation refused: {:?}", error.kind()),
            }
        }
        panic!("private fixture allocation exhausted")
    }
    fn document(&self) -> Vec<u8> {
        format!("wobbegong.native-profile-launcher.v1\nclient=/synthetic/client\nwayland=/synthetic/wayland-0\nidle_seconds=300\nslot1=create-new:1:1:{}:{}/profile.db\nslot2=unused\nslot3=unused\nslot4=unused\n",
            "12".repeat(32), self.0.to_str().unwrap()).into_bytes()
    }
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        path
    }
    fn configuration(&self) -> PathBuf {
        self.file("configuration", &self.document())
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        disk::remove_dir_all(&self.0).unwrap();
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}
fn assert_bytes(path: &Path, expected: &[u8]) {
    assert!(disk::read(path).unwrap().as_slice().eq(expected));
}

#[test]
fn transition_preserves_recovered_roles_and_never_promotes_them_to_first_device() {
    let tree = Tree::new();
    let before = String::from_utf8(tree.document()).unwrap().replace(
        "slot2=unused",
        &format!(
            "slot2=open-recovered:1:1:{}:/synthetic/recovered.db",
            "34".repeat(32)
        ),
    );
    let mut current = before.into_bytes();
    for next in [
        ProfileSlotIntentV1::ResumeInitialization,
        ProfileSlotIntentV1::OpenExisting,
    ] {
        let after = transition_document(&current, ProfileSlotV1::One, next).unwrap();
        let config = config::parse(&after).unwrap();
        assert_eq!(
            config.roles,
            [
                Some(config::ConfiguredRole::FirstDevice),
                Some(config::ConfiguredRole::RecoveredDevice),
                None,
                None
            ]
        );
        let old_line = current.split(|b| *b == b'\n').nth(5).unwrap();
        let new_line = after.split(|b| *b == b'\n').nth(5).unwrap();
        assert_eq!(old_line, new_line);
        for forbidden in [
            ProfileSlotIntentV1::CreateNew,
            ProfileSlotIntentV1::ResumeInitialization,
            ProfileSlotIntentV1::OpenExisting,
        ] {
            assert!(transition_document(&after, ProfileSlotV1::Two, forbidden).is_err());
        }
        current = after.to_vec();
    }
}

#[test]
fn transition_changes_only_selected_intent_and_refuses_other_arcs() {
    let tree = Tree::new();
    let before = tree.document();
    let resume = transition_document(
        &before,
        ProfileSlotV1::One,
        ProfileSlotIntentV1::ResumeInitialization,
    )
    .unwrap();
    let expected = String::from_utf8(before.clone())
        .unwrap()
        .replace("slot1=create-new:", "slot1=resume-initialization:");
    assert!(resume.as_slice().eq(expected.as_bytes()));
    let installed = transition_document(
        &resume,
        ProfileSlotV1::One,
        ProfileSlotIntentV1::OpenExisting,
    )
    .unwrap();
    assert!(
        installed.as_slice().eq(expected
            .replace("slot1=resume-initialization:", "slot1=open-existing:")
            .as_bytes())
    );
    for intent in [
        ProfileSlotIntentV1::CreateNew,
        ProfileSlotIntentV1::OpenExisting,
    ] {
        assert!(transition_document(&before, ProfileSlotV1::One, intent).is_err());
    }
    for slot in [
        ProfileSlotV1::Two,
        ProfileSlotV1::Three,
        ProfileSlotV1::Four,
    ] {
        assert!(
            transition_document(&before, slot, ProfileSlotIntentV1::ResumeInitialization).is_err()
        );
    }
    assert!(
        transition_document(
            &installed,
            ProfileSlotV1::One,
            ProfileSlotIntentV1::ResumeInitialization
        )
        .is_err()
    );
    assert!(
        transition_document(
            b"malformed",
            ProfileSlotV1::One,
            ProfileSlotIntentV1::OpenExisting
        )
        .is_err()
    );
}

#[test]
fn snapshot_publishes_complete_private_document_and_retains_stable_lock() {
    const CHILD: &str = "WOBBEGONG_PROFILE_SNAPSHOT_STABLE_LOCK_CHILD";
    const MARKER: &str = "profile snapshot stable lock passed";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::snapshot_publishes_complete_private_document_and_retains_stable_lock"
        );
        let name = name.strip_prefix("wobbegong_secure_endpoint::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated profile snapshot stable lock failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains(MARKER));
        return;
    }
    let tree = Tree::new();
    let path = tree.configuration();
    disk::set_permissions(&path, Permissions::from_mode(0o400)).unwrap();
    let (mut snapshot, _) = Snapshot::open(&path).unwrap();
    let lock_before = snapshot.lock.metadata().unwrap();
    let old_inode = snapshot.file.metadata().unwrap().ino();
    snapshot
        .transition(
            ProfileSlotV1::One,
            ProfileSlotIntentV1::ResumeInitialization,
            deadline(),
            || Ok(()),
        )
        .unwrap();
    assert_ne!(snapshot.file.metadata().unwrap().ino(), old_inode);
    assert_eq!(snapshot.file.metadata().unwrap().mode() & 0o7777, 0o600);
    assert_bytes(&path, &snapshot.bytes);
    assert!(same_metadata(
        &lock_before,
        &snapshot.lock.metadata().unwrap()
    ));
    assert!(Snapshot::open(&path).is_err());
    drop(snapshot);
    let (mut restarted, _) = Snapshot::open(&path).unwrap();
    restarted.check().unwrap();
    assert!(same_metadata(
        &lock_before,
        &restarted.lock.metadata().unwrap()
    ));
    println!("{MARKER}");
}

#[test]
fn stale_snapshot_refuses_same_length_edits_replacement_links_or_permission_loss() {
    for mutation in 0..5 {
        let tree = Tree::new();
        let path = tree.configuration();
        let (mut snapshot, _) = Snapshot::open(&path).unwrap();
        match mutation {
            0 => disk::write(
                &path,
                String::from_utf8(tree.document())
                    .unwrap()
                    .replace("300", "301"),
            )
            .unwrap(),
            1 => {
                disk::rename(&path, tree.0.join("original")).unwrap();
                tree.file("configuration", &tree.document());
            }
            2 => {
                disk::rename(&path, tree.0.join("original")).unwrap();
                symlink(tree.0.join("original"), &path).unwrap();
            }
            3 => disk::hard_link(&path, tree.0.join("alias")).unwrap(),
            _ => disk::set_permissions(&path, Permissions::from_mode(0o644)).unwrap(),
        }
        let observed = disk::read(&path).unwrap();
        assert!(
            snapshot
                .transition(
                    ProfileSlotV1::One,
                    ProfileSlotIntentV1::ResumeInitialization,
                    deadline(),
                    || Ok(())
                )
                .is_err()
        );
        assert_bytes(&path, &observed);
    }
}

#[test]
fn lock_and_configuration_must_be_private_single_link_regular_files() {
    for mutation in 0..7 {
        let tree = Tree::new();
        let path = tree.configuration();
        let lock_path = tree.0.join("configuration.wobbegong-lock");
        match mutation {
            0 => {
                tree.file("configuration.wobbegong-lock", b"not-empty");
            }
            1 => {
                tree.file("configuration.wobbegong-lock", b"");
                disk::set_permissions(&lock_path, Permissions::from_mode(0o644)).unwrap();
            }
            2 => {
                let target = tree.file("other", b"");
                symlink(target, &lock_path).unwrap();
            }
            3 => {
                let target = tree.file("other", b"");
                disk::hard_link(target, &lock_path).unwrap();
            }
            4 => nix::unistd::mkfifo(&lock_path, nix::sys::stat::Mode::S_IRUSR).unwrap(),
            5 => disk::set_permissions(&path, Permissions::from_mode(0o644)).unwrap(),
            _ => {
                disk::rename(&path, tree.0.join("original")).unwrap();
                symlink(tree.0.join("original"), &path).unwrap();
            }
        }
        assert!(Snapshot::open(&path).is_err());
        assert_bytes(&path, &tree.document());
    }
}

#[test]
fn lock_replacement_or_edit_revokes_live_configuration_owner() {
    for mutation in 0..3 {
        let tree = Tree::new();
        let path = tree.configuration();
        let (mut snapshot, _) = Snapshot::open(&path).unwrap();
        let lock_path = tree.0.join("configuration.wobbegong-lock");
        match mutation {
            0 => {
                disk::rename(&lock_path, tree.0.join("old-lock")).unwrap();
                tree.file("configuration.wobbegong-lock", b"");
            }
            1 => disk::write(&lock_path, b"x").unwrap(),
            _ => disk::set_permissions(&lock_path, Permissions::from_mode(0o400)).unwrap(),
        }
        assert!(snapshot.check().is_err());
        assert!(
            snapshot
                .transition(
                    ProfileSlotV1::One,
                    ProfileSlotIntentV1::ResumeInitialization,
                    deadline(),
                    || Ok(())
                )
                .is_err()
        );
        assert_bytes(&path, &tree.document());
    }
}

#[test]
fn configuration_and_lock_cannot_overlap_any_database_reserved_name() {
    for suffix in files::SIDECARS {
        let tree = Tree::new();
        let filename = format!("profile.db{suffix}");
        let path = tree.file(&filename, &tree.document());
        assert!(Snapshot::open(&path).is_err());
        assert!(!tree.0.join(format!("{filename}.wobbegong-lock")).exists());
    }
    let tree = Tree::new();
    let document = String::from_utf8(tree.document())
        .unwrap()
        .replace("/profile.db", "/configuration.wobbegong-lock");
    let path = tree.file("configuration", document.as_bytes());
    assert!(Snapshot::open(&path).is_err());
    assert!(!tree.0.join("configuration.wobbegong-lock").exists());
}

#[test]
fn substitution_during_prepublication_callback_is_refused_without_overwrite() {
    let tree = Tree::new();
    let path = tree.configuration();
    let (mut snapshot, _) = Snapshot::open(&path).unwrap();
    let replacement = String::from_utf8(tree.document())
        .unwrap()
        .replace("300", "301")
        .into_bytes();
    let mut calls = 0;
    assert!(
        snapshot
            .transition(
                ProfileSlotV1::One,
                ProfileSlotIntentV1::ResumeInitialization,
                deadline(),
                || {
                    calls += 1;
                    if calls == 2 {
                        disk::write(&path, &replacement).unwrap();
                    }
                    Ok(())
                }
            )
            .is_err()
    );
    assert_eq!(calls, 2);
    assert_bytes(&path, &replacement);
}

#[test]
fn postpublication_failure_retains_new_document_but_returns_no_success() {
    let tree = Tree::new();
    let path = tree.configuration();
    let (mut snapshot, _) = Snapshot::open(&path).unwrap();
    let mut calls = 0;
    assert!(
        snapshot
            .transition(
                ProfileSlotV1::One,
                ProfileSlotIntentV1::ResumeInitialization,
                deadline(),
                || {
                    calls += 1;
                    if calls == 3 { Err(LOST) } else { Ok(()) }
                }
            )
            .is_err()
    );
    assert_eq!(calls, 3);
    let expected = transition_document(
        &tree.document(),
        ProfileSlotV1::One,
        ProfileSlotIntentV1::ResumeInitialization,
    )
    .unwrap();
    assert_bytes(&path, &expected);
}

#[test]
fn deadline_crossing_before_publication_preserves_original_config() {
    let tree = Tree::new();
    let path = tree.configuration();
    let (mut snapshot, _) = Snapshot::open(&path).unwrap();
    let until = Instant::now() + Duration::from_millis(20);
    let mut calls = 0;
    assert!(
        snapshot
            .transition(
                ProfileSlotV1::One,
                ProfileSlotIntentV1::ResumeInitialization,
                until,
                || {
                    calls += 1;
                    if calls == 2 {
                        std::thread::sleep(
                            until.saturating_duration_since(Instant::now())
                                + Duration::from_millis(1),
                        );
                    }
                    Ok(())
                }
            )
            .is_err()
    );
    assert!(Instant::now() >= until || calls == 0);
    assert_bytes(&path, &tree.document());
}

#[test]
fn changed_parent_refuses_publication() {
    let tree = Tree::new();
    let parent = tree.0.join("nested");
    DirBuilder::new().mode(0o700).create(&parent).unwrap();
    let path = tree.file("nested/configuration", &tree.document());
    let (mut snapshot, _) = Snapshot::open(&path).unwrap();
    disk::rename(&parent, tree.0.join("old")).unwrap();
    DirBuilder::new().mode(0o700).create(&parent).unwrap();
    assert!(snapshot.check().is_err());
    assert!(
        snapshot
            .transition(
                ProfileSlotV1::One,
                ProfileSlotIntentV1::ResumeInitialization,
                deadline(),
                || Ok(())
            )
            .is_err()
    );
    assert!(!path.exists());
    assert_bytes(&tree.0.join("old/configuration"), &tree.document());
}

#[test]
fn every_configured_slot_preserves_other_intents_and_exact_input_fields() {
    let tree = Tree::new();
    let mut bytes = String::from_utf8(tree.document()).unwrap();
    for ordinal in 2..=4 {
        bytes = bytes.replace(
            &format!("slot{ordinal}=unused"),
            &format!(
                "slot{ordinal}=create-new:1:1:{}:{}/other-{ordinal}.db",
                "23".repeat(32),
                tree.0.to_str().unwrap()
            ),
        );
    }
    for slot in [
        ProfileSlotV1::One,
        ProfileSlotV1::Two,
        ProfileSlotV1::Three,
        ProfileSlotV1::Four,
    ] {
        let new = transition_document(
            bytes.as_bytes(),
            slot,
            ProfileSlotIntentV1::ResumeInitialization,
        )
        .unwrap();
        let ordinal = slot.ordinal();
        let expected = bytes.replace(
            &format!("slot{ordinal}=create-new:"),
            &format!("slot{ordinal}=resume-initialization:"),
        );
        assert!(new.as_slice().eq(expected.as_bytes()));
    }
}

#[test]
fn unchanged_bytes_cannot_hide_a_replacement_or_reverted_edit() {
    let tree = Tree::new();
    let path = tree.configuration();
    let (mut snapshot, _) = Snapshot::open(&path).unwrap();
    let modified = String::from_utf8(tree.document())
        .unwrap()
        .replace("300", "301");
    disk::write(&path, modified).unwrap();
    disk::write(&path, tree.document()).unwrap();
    assert!(snapshot.check().is_err());
    assert_bytes(&path, &tree.document());
}

#[test]
fn deadline_crossing_after_publication_never_returns_success() {
    let tree = Tree::new();
    let path = tree.configuration();
    let (mut snapshot, _) = Snapshot::open(&path).unwrap();
    let until = Instant::now() + Duration::from_secs(1);
    let mut calls = 0;
    assert!(
        snapshot
            .transition(
                ProfileSlotV1::One,
                ProfileSlotIntentV1::ResumeInitialization,
                until,
                || {
                    calls += 1;
                    if calls == 3 {
                        std::thread::sleep(
                            until.saturating_duration_since(Instant::now())
                                + Duration::from_millis(1),
                        );
                    }
                    Ok(())
                }
            )
            .is_err()
    );
    assert_eq!(calls, 3);
    let expected = transition_document(
        &tree.document(),
        ProfileSlotV1::One,
        ProfileSlotIntentV1::ResumeInitialization,
    )
    .unwrap();
    assert_bytes(&path, &expected);
}

#[tokio::test(flavor = "current_thread")]
async fn wrong_intent_unused_slot_expired_and_unpolled_operations_do_not_start_storage() {
    let _serial = REGISTRY.lock().unwrap();
    for case in 0..4 {
        let tree = Tree::new();
        let path = tree.configuration();
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        match case {
            0 => {
                assert!(
                    owner
                        .apply(
                            ProfileSlotV1::One,
                            NativeProfileConfigurationOperationV1::ReconcileIdentity,
                            deadline()
                        )
                        .await
                        .is_err()
                );
            }
            1 => {
                assert!(
                    owner
                        .apply(
                            ProfileSlotV1::Two,
                            NativeProfileConfigurationOperationV1::CreateNew,
                            deadline()
                        )
                        .await
                        .is_err()
                );
            }
            2 => {
                assert!(
                    owner
                        .apply(
                            ProfileSlotV1::One,
                            NativeProfileConfigurationOperationV1::CreateNew,
                            Instant::now()
                        )
                        .await
                        .is_err()
                );
            }
            _ => {
                drop(owner.apply(
                    ProfileSlotV1::One,
                    NativeProfileConfigurationOperationV1::CreateNew,
                    deadline(),
                ));
            }
        }
        assert_bytes(&path, &tree.document());
        assert!(!tree.0.join("profile.db").exists());
        assert!(!tree.0.join("profile.db.lock").exists());
        // All refused/cancelled owners retire the registry and permanent lock.
        let restarted = NativeProfileConfigurationV1::open(&path).unwrap();
        drop(restarted);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn registry_revocation_and_other_configuration_edits_prevent_promotion() {
    let _serial = REGISTRY.lock().unwrap();
    let tree = Tree::new();
    let path = tree.configuration();
    let mut owner = NativeProfileConfigurationV1::open(&path).unwrap();
    owner.registry.close();
    assert!(
        owner
            .publish(
                ProfileSlotV1::One,
                ProfileSlotIntentV1::ResumeInitialization,
                deadline()
            )
            .is_err()
    );
    assert_bytes(&path, &tree.document());
}
