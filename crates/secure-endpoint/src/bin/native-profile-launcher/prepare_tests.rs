use super::files::{Identity, SIDECARS, check_file};
use super::*;
use sha2::{Digest, Sha256};
use std::{fs::File, io::Write, os::unix::fs::MetadataExt};
use std::{
    fs::{self as files, DirBuilder, OpenOptions, Permissions},
    os::unix::{
        ffi::OsStringExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    },
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use wobbegong_secure_repository_linux::ProfileSlotIntentV1;

static NEXT: AtomicU64 = AtomicU64::new(0);
static REGISTRY: Mutex<()> = Mutex::new(());
struct Tree(PathBuf);
impl Tree {
    fn new() -> Self {
        for _ in 0..64 {
            let path = PathBuf::from("/tmp").join(format!(
                "wobbegong-prepare-config-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(error) => panic!("owned preparation fixture unavailable: {:?}", error.kind()),
            }
        }
        panic!("owned preparation fixture allocation exhausted")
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
    fn args(&self) -> Arguments {
        let mut elf = [0_u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        Arguments {
            slot_kind: SlotKind::NewAccount,
            output: self.0.join("configuration"),
            client: self.file("client", &elf),
            desktop: "/synthetic/wayland-0".to_owned(),
            database: self.0.join("profile.db"),
            authorized_digest: Sha256::digest(elf).into(),
        }
    }
    fn entries(&self) -> usize {
        files::read_dir(&self.0).unwrap().count()
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        files::remove_dir_all(&self.0).unwrap();
    }
}

fn argv() -> Vec<OsString> {
    [
        "--prepare-new-profile",
        "/synthetic/configuration",
        "--client",
        "/synthetic/client",
        "--wayland",
        "/synthetic/wayland-0",
        "--database",
        "/synthetic/profile.db",
        "--authorize-client-sha256",
        "1111111111111111111111111111111111111111111111111111111111111111",
        "--trust-configured-wayland-desktop",
    ]
    .map(OsString::from)
    .into()
}

// Deliberately no Debug bound: assertion failures must not print configuration
// bytes, paths or generated custody handles.
fn assert_same<T: PartialEq + ?Sized>(observed: &T, expected: &T) {
    assert!(observed == expected);
}

#[test]
fn prepare_cli_requires_explicit_exact_order_paths_digest_and_desktop_ack() {
    assert!(arguments(argv()).is_ok());
    for count in 0..argv().len() {
        assert!(arguments(argv().into_iter().take(count)).is_err());
    }
    for (index, value) in [
        (0, "--config"),
        (1, "relative"),
        (2, "--client=x"),
        (3, "/a/../b"),
        (4, "--display"),
        (5, "/bad display"),
        (6, "--profile"),
        (7, "/a//b"),
        (8, "--digest"),
        (9, "automatic"),
        (10, "--trust=false"),
    ] {
        let mut invalid = argv();
        invalid[index] = value.into();
        assert!(arguments(invalid).is_err());
    }
    for index in [1, 3, 5, 7, 9] {
        let mut invalid = argv();
        invalid[index] = OsString::from_vec(vec![0xff]);
        assert!(arguments(invalid).is_err());
    }
    let mut extra = argv();
    extra.push("--force".into());
    assert!(arguments(extra).is_err());
    let mut swapped = argv();
    swapped.swap(2, 6);
    assert!(arguments(swapped).is_err());
}

#[test]
fn prepared_document_round_trips_only_explicit_new_slot_and_fixed_versions() {
    let args = arguments(argv()).unwrap();
    let bytes = document(&args, &[1; 32]).unwrap();
    let parsed = config::parse(&bytes).unwrap();
    assert!(parsed.client == args.client && parsed.desktop == args.desktop);
    assert_eq!(parsed.idle.as_secs(), 300);
    let (_profile, intent) = parsed.profiles[0].as_ref().unwrap();
    assert_eq!(*intent, ProfileSlotIntentV1::CreateNew);
    let slot = std::str::from_utf8(&bytes).unwrap().lines().nth(4).unwrap();
    assert_same(&slot.splitn(5, ':').nth(4), &args.database.to_str());
    assert!(parsed.profiles[1..].iter().all(Option::is_none));
    assert!(
        bytes
            .windows(b"slot1=create-new:1:1:".len())
            .any(|w| w == b"slot1=create-new:1:1:")
    );
    assert!(document(&args, &[0; 32]).is_err());
    let distinct = document(&args, &[2; 32]).unwrap().as_slice() != bytes.as_slice();
    assert!(distinct);
}

#[test]
fn replacement_preparation_leaves_a_fresh_recovered_slot() {
    let mut command = argv();
    command[0] = "--prepare-recovery-profile".into();
    let arguments = arguments(command).unwrap();
    assert!(matches!(arguments.slot_kind, SlotKind::Replacement));

    let tree = Tree::new();
    let mut arguments = tree.args();
    arguments.slot_kind = SlotKind::Replacement;
    let _serial = REGISTRY.lock().unwrap();
    let prepared = run(&arguments).unwrap();
    let original = files::read(&arguments.output).unwrap();
    let parsed = config::parse(&original).unwrap();
    assert_eq!(prepared.roles, parsed.roles);
    assert_eq!(prepared.desktop, parsed.desktop);
    assert_eq!(
        parsed.roles[0],
        Some(config::ConfiguredRole::RecoveredDevice)
    );
    assert_eq!(
        parsed.profiles[0].as_ref().unwrap().1,
        ProfileSlotIntentV1::OpenExisting
    );
    assert!(!arguments.database.exists());
    assert_eq!(
        files::metadata(&arguments.output).unwrap().mode() & 0o777,
        0o600
    );
    assert!(run(&arguments).is_err());
    assert_same(
        files::read(&arguments.output).unwrap().as_slice(),
        &original,
    );
}

#[test]
fn directory_rejects_links_missing_paths_and_nonprivate_or_writable_ancestry() {
    let tree = Tree::new();
    assert!(Directory::open(&tree.0).is_ok());
    let child = tree.0.join("private");
    DirBuilder::new().mode(0o700).create(&child).unwrap();
    symlink(&child, tree.0.join("alias")).unwrap();
    tree.file("plain", b"x");
    for path in [
        tree.0.join("alias"),
        tree.0.join("missing"),
        tree.0.join("plain"),
    ] {
        assert!(Directory::open(&path).is_err());
    }
    for mode in [0o755, 0o770, 0o1700, 0o2700] {
        files::set_permissions(&child, Permissions::from_mode(mode)).unwrap();
        assert!(Directory::open(&child).is_err());
    }
    files::set_permissions(&child, Permissions::from_mode(0o700)).unwrap();
    files::set_permissions(&tree.0, Permissions::from_mode(0o770)).unwrap();
    assert!(Directory::open(&child).is_err());
    files::set_permissions(&tree.0, Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn held_directory_detects_replacement_and_permission_changes() {
    let tree = Tree::new();
    let path = tree.0.join("private");
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    let directory = Directory::open(&path).unwrap();
    files::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
    assert!(directory.check().is_err());
    files::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
    directory.check().unwrap();
    files::rename(&path, tree.0.join("retained")).unwrap();
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    assert!(directory.check().is_err());
    assert!(
        publish(
            &directory,
            OsStr::new("config"),
            OsStr::new("stage"),
            b"bytes",
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(files::read_dir(&path).unwrap().count(), 0);
    assert_eq!(files::read_dir(tree.0.join("retained")).unwrap().count(), 0);
}

#[test]
fn unrelated_child_directories_do_not_invalidate_held_ancestors() {
    let tree = Tree::new();
    let directory = Directory::open(&tree.0).unwrap();
    let sibling = tree.0.join("unrelated");
    DirBuilder::new().mode(0o700).create(&sibling).unwrap();
    directory.check().unwrap();
    files::remove_dir(&sibling).unwrap();
    directory.check().unwrap();
}

#[test]
fn configuration_and_stage_names_cannot_alias_profile_or_any_reserved_sidecar() {
    let tree = Tree::new();
    let other = Tree::new();
    let directory = Directory::open(&tree.0).unwrap();
    let same = Directory::open(&tree.0).unwrap();
    let different = Directory::open(&other.0).unwrap();
    for suffix in SIDECARS {
        let name = format!("profile.db{suffix}");
        assert!(
            disjoint(
                &directory,
                OsStr::new(&name),
                &same,
                OsStr::new("profile.db")
            )
            .is_err()
        );
        assert!(
            disjoint(
                &directory,
                OsStr::new(&name),
                &different,
                OsStr::new("profile.db")
            )
            .is_ok()
        );
    }
    disjoint(
        &directory,
        OsStr::new("configuration"),
        &same,
        OsStr::new("profile.db"),
    )
    .unwrap();
}

#[test]
fn publication_produces_private_complete_configuration_without_a_stage_name() {
    let tree = Tree::new();
    let directory = Directory::open(&tree.0).unwrap();
    let bytes = document(&arguments(argv()).unwrap(), &[1; 32]).unwrap();
    let mut checks = 0;
    publish(
        &directory,
        OsStr::new("config"),
        OsStr::new("stage"),
        &bytes,
        || {
            checks += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(checks, 3);
    assert_eq!(tree.entries(), 1);
    assert_same(
        files::read(tree.0.join("config")).unwrap().as_slice(),
        bytes.as_slice(),
    );
    let metadata = files::symlink_metadata(tree.0.join("config")).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    assert!(config::read_configuration(&tree.0.join("config")).is_ok());
}

#[test]
fn existing_destination_objects_are_preserved_without_creating_staging_files() {
    for kind in [
        "regular",
        "hardlink",
        "symlink",
        "dangling",
        "directory",
        "fifo",
    ] {
        let tree = Tree::new();
        let original = tree.file("original", b"retain");
        let target = tree.0.join("config");
        match kind {
            "regular" => {
                tree.file("config", b"existing");
            }
            "hardlink" => files::hard_link(&original, &target).unwrap(),
            "symlink" => symlink(&original, &target).unwrap(),
            "dangling" => symlink(tree.0.join("missing"), &target).unwrap(),
            "directory" => DirBuilder::new().mode(0o700).create(&target).unwrap(),
            "fifo" => nix::unistd::mkfifo(&target, nix::sys::stat::Mode::S_IRUSR).unwrap(),
            _ => unreachable!(),
        }
        let before = Identity::of(&files::symlink_metadata(&target).unwrap());
        let count = tree.entries();
        let directory = Directory::open(&tree.0).unwrap();
        assert!(
            publish(
                &directory,
                OsStr::new("config"),
                OsStr::new("stage"),
                b"new",
                || Ok(())
            )
            .is_err()
        );
        assert_eq!(tree.entries(), count);
        assert!(Identity::of(&files::symlink_metadata(&target).unwrap()) == before);
        assert_same(files::read(&original).unwrap().as_slice(), b"retain");
    }
}

#[test]
fn stage_collisions_identical_names_and_invalid_sizes_never_replace_bytes() {
    let tree = Tree::new();
    tree.file("stage", b"retain");
    let directory = Directory::open(&tree.0).unwrap();
    for (name, bytes) in [
        ("config", b"new".as_slice()),
        ("stage", b"new"),
        ("config", b""),
    ] {
        assert!(
            publish(
                &directory,
                OsStr::new(name),
                OsStr::new("stage"),
                bytes,
                || Ok(())
            )
            .is_err()
        );
    }
    assert!(
        publish(
            &directory,
            OsStr::new("config"),
            OsStr::new("absent-stage"),
            &vec![0; config::MAX_CONFIG + 1],
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(tree.entries(), 1);
    assert_same(
        files::read(tree.0.join("stage")).unwrap().as_slice(),
        b"retain",
    );
}

#[test]
fn destination_created_after_validation_is_not_replaced_by_commit() {
    let tree = Tree::new();
    let directory = Directory::open(&tree.0).unwrap();
    let mut checks = 0;
    assert!(
        publish(
            &directory,
            OsStr::new("config"),
            OsStr::new("stage"),
            b"new",
            || {
                checks += 1;
                if checks == 2 {
                    tree.file("config", b"retain");
                }
                Ok(())
            }
        )
        .is_err()
    );
    assert_eq!(checks, 2);
    assert_same(
        files::read(tree.0.join("config")).unwrap().as_slice(),
        b"retain",
    );
    assert_same(
        files::read(tree.0.join("stage")).unwrap().as_slice(),
        b"new",
    );
}

#[test]
fn precommit_and_postcommit_failures_never_claim_success_or_delete_uncertain_output() {
    for failure in 1..=3 {
        let tree = Tree::new();
        let directory = Directory::open(&tree.0).unwrap();
        let mut checks = 0;
        assert!(
            publish(
                &directory,
                OsStr::new("config"),
                OsStr::new("stage"),
                b"bytes",
                || {
                    checks += 1;
                    if checks == failure { Err(()) } else { Ok(()) }
                }
            )
            .is_err()
        );
        assert_eq!(checks, failure);
        assert_eq!(tree.0.join("config").exists(), failure == 3);
        assert_eq!(tree.0.join("stage").exists(), failure == 2);
    }
}

#[test]
fn late_profile_sidecars_refuse_publication_without_deleting_uncertain_files() {
    for suffix in SIDECARS {
        for failure in 2..=3 {
            let tree = Tree::new();
            let directory = Directory::open(&tree.0).unwrap();
            let mut checks = 0;
            assert!(
                publish(
                    &directory,
                    OsStr::new("config"),
                    OsStr::new("stage"),
                    b"bytes",
                    || {
                        checks += 1;
                        if checks == failure {
                            tree.file(&format!("profile.db{suffix}"), b"retain");
                        }
                        empty_profile(&directory, OsStr::new("profile.db"))
                    }
                )
                .is_err()
            );
            assert_eq!(checks, failure);
            assert_eq!(tree.0.join("config").exists(), failure == 3);
            assert_eq!(tree.0.join("stage").exists(), failure == 2);
            assert_same(
                files::read(tree.0.join(format!("profile.db{suffix}")))
                    .unwrap()
                    .as_slice(),
                b"retain",
            );
        }
    }
}

#[test]
fn readback_refuses_tampering_links_substitution_and_permissions() {
    for mutation in [
        "bytes",
        "length",
        "mode",
        "hardlink",
        "replacement",
        "symlink",
    ] {
        let tree = Tree::new();
        let path = tree.file("stage", b"good");
        let directory = Directory::open(&tree.0).unwrap();
        let mut held = File::open(&path).unwrap();
        check_file(&directory, OsStr::new("stage"), &mut held, b"good").unwrap();
        match mutation {
            "bytes" => files::write(&path, b"evil").unwrap(),
            "length" => files::write(&path, b"too long").unwrap(),
            "mode" => files::set_permissions(&path, Permissions::from_mode(0o644)).unwrap(),
            "hardlink" => files::hard_link(&path, tree.0.join("alias")).unwrap(),
            "replacement" | "symlink" => {
                files::rename(&path, tree.0.join("retained")).unwrap();
                if mutation == "replacement" {
                    tree.file("stage", b"good");
                } else {
                    symlink(tree.0.join("retained"), &path).unwrap();
                }
            }
            _ => unreachable!(),
        }
        assert!(check_file(&directory, OsStr::new("stage"), &mut held, b"good").is_err());
    }
}

#[test]
fn actual_preparation_round_trips_fresh_handles_without_creating_database_or_executing_client() {
    let _registry = REGISTRY.lock().unwrap();
    let mut handles = Zeroizing::new(Vec::new());
    for _ in 0..2 {
        let tree = Tree::new();
        let args = tree.args();
        // Header-only synthetic bytes cannot execute as a client. Preparation
        // stages their authorized digest but must never try to launch them.
        run(&args).unwrap();
        let parsed = config::read_configuration(&args.output).unwrap();
        let (_profile, intent) = parsed.profiles[0].as_ref().unwrap();
        assert_eq!(*intent, ProfileSlotIntentV1::CreateNew);
        let bytes = Zeroizing::new(files::read(&args.output).unwrap());
        let slot = std::str::from_utf8(&bytes).unwrap().lines().nth(4).unwrap();
        let handle = config::hex32(slot.split(':').nth(3).unwrap()).unwrap();
        assert!(handle != [0; 32]);
        handles.push(handle);
        assert_eq!(tree.entries(), 2);
        for suffix in SIDECARS {
            assert!(!tree.0.join(format!("profile.db{suffix}")).exists());
        }
        assert!(run(&args).is_err());
        assert_eq!(tree.entries(), 2);
    }
    let distinct = handles[0] != handles[1];
    assert!(distinct);
}

#[test]
fn actual_preparation_refuses_wrong_digest_existing_profile_sidecars_and_name_collisions() {
    let _registry = REGISTRY.lock().unwrap();
    for refused in [
        "digest",
        "profile",
        "lock",
        "wal",
        "shm",
        "journal",
        "same-name",
        "sidecar-name",
    ] {
        let tree = Tree::new();
        let mut args = tree.args();
        match refused {
            "digest" => args.authorized_digest = [0; 32],
            "same-name" => args.output = args.database.clone(),
            "sidecar-name" => args.output = tree.0.join("profile.db-wal"),
            other => {
                let suffix = match other {
                    "profile" => "",
                    "lock" => ".lock",
                    "wal" => "-wal",
                    "shm" => "-shm",
                    "journal" => "-journal",
                    _ => unreachable!(),
                };
                tree.file(&format!("profile.db{suffix}"), b"retain");
            }
        }
        let count = tree.entries();
        assert!(run(&args).is_err());
        assert_eq!(tree.entries(), count);
        assert!(!args.output.exists());
    }
}
