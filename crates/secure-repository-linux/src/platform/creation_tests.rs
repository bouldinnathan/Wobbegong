//! Synthetic creation cuts and local temporary-file checks, without keyring IO.
//! The final explicitly opted-in test additionally requires the isolated native
//! harness. Synthetic cuts are not process-kill or physical durability evidence.

use super::*;
use std::os::unix::fs::{DirBuilderExt, symlink};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wobbegong-creation-test-{}",
            encode_hex(&random_nonzero::<16>(ErrorStage::Configure).unwrap())
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }

    fn path(&self) -> PathBuf {
        self.0.join("store.db")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Only this fixture's successfully create-new, randomly named directory.
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn profile() -> RepositoryProfile {
    RepositoryProfile::new(1, 1).unwrap()
}

fn pending(path: &Path) -> RootRecord {
    let mut root = super::tests::consistent_root();
    root.lifecycle = RootLifecycle::Creating;
    root.path_binding = path_binding(&root.anchor_key, path).unwrap();
    root
}

#[test]
fn legacy_and_creation_root_formats_have_exact_disjoint_round_trips() {
    let mut root = pending(Path::new("/synthetic/store.db"));
    for (state, magic, length) in [
        (RootLifecycle::Legacy, ROOT_MAGIC, ROOT_SECRET_BYTES),
        (
            RootLifecycle::Creating,
            CREATION_ROOT_MAGIC,
            CREATION_ROOT_SECRET_BYTES,
        ),
        (
            RootLifecycle::Ready,
            CREATION_ROOT_MAGIC,
            CREATION_ROOT_SECRET_BYTES,
        ),
    ] {
        root.lifecycle = state;
        let bytes = root.encode().unwrap();
        assert_eq!(bytes.len(), length);
        assert_eq!(&bytes[..8], magic);
        let restored = RootRecord::decode(&bytes).unwrap();
        assert_eq!(restored.lifecycle, state);
        assert_eq!(restored.encode().unwrap(), bytes);
        for cut in 0..bytes.len() {
            assert!(RootRecord::decode(&bytes[..cut]).is_err());
        }
        let mut extended = bytes.to_vec();
        extended.push(0);
        assert!(RootRecord::decode(&extended).is_err());
    }
}

#[test]
fn creation_root_rejects_unknown_states_zero_material_and_invalid_generation() {
    let bytes = pending(Path::new("/synthetic/store.db")).encode().unwrap();
    for state in 2..=255 {
        let mut changed = bytes.to_vec();
        changed[160] = state;
        assert!(RootRecord::decode(&changed).is_err());
    }
    for range in [8..40, 40..72, 72..104, 104..112, 112..128, 128..160] {
        let mut changed = bytes.to_vec();
        changed[range].fill(0);
        assert!(RootRecord::decode(&changed).is_err());
    }
    let mut changed = bytes.to_vec();
    changed[104..112].copy_from_slice(&2_u64.to_be_bytes());
    assert!(RootRecord::decode(&changed).is_err());
    changed[160] = 1; // Ready roots must continue to support ordinary commits.
    assert!(RootRecord::decode(&changed).is_ok());
    let mut changed = bytes.to_vec();
    changed[40..72].copy_from_slice(&bytes[8..40]);
    assert!(RootRecord::decode(&changed).is_err());
}

#[test]
fn new_root_has_independent_keys_and_authenticated_creation_context() {
    let path = Path::new("/synthetic/store.db");
    let root = RootRecord::new_pending(path, profile()).unwrap();
    assert_ne!(root.database_key, root.anchor_key);
    root.verify_pending(path, profile()).unwrap();
    assert_eq!(root.require_openable().unwrap_err().code(), "WB-LNX-023");
    assert!(
        root.verify_pending(Path::new("/synthetic/other.db"), profile())
            .is_err()
    );
    assert!(
        root.verify_pending(path, RepositoryProfile::new(1, 2).unwrap())
            .is_err()
    );
    let mut wrong_tip = pending(path);
    wrong_tip.anchor = EvidenceAnchor::new(
        wrong_tip.anchor.generation(),
        wrong_tip.anchor.writer_epoch(),
        AuthenticatedStoreTip::from_opaque_bytes([9; 32]).unwrap(),
    );
    assert!(wrong_tip.verify_pending(path, profile()).is_err());
}

#[test]
fn completed_and_legacy_roots_can_open_but_never_resume_creation() {
    let path = Path::new("/synthetic/store.db");
    let mut root = pending(path);
    for state in [RootLifecycle::Legacy, RootLifecycle::Ready] {
        root.lifecycle = state;
        root.require_openable().unwrap();
        assert_eq!(
            root.verify_pending(path, profile()).unwrap_err().code(),
            "WB-LNX-022"
        );
    }
}

#[test]
fn root_confirmation_rejects_every_observed_field_change() {
    let root = pending(Path::new("/synthetic/store.db"));
    let expected = root.encode().unwrap();
    require_exact_root(&root, &expected).unwrap();
    for offset in 0..expected.len() {
        let mut changed = expected.to_vec();
        changed[offset] ^= 1;
        assert!(require_exact_root(&root, &changed).is_err());
    }
    for cut in 0..expected.len() {
        assert!(require_exact_root(&root, &expected[..cut]).is_err());
    }
}

#[test]
fn creation_promotion_can_only_change_the_pending_marker_to_ready() {
    let mut root = pending(Path::new("/synthetic/store.db"));
    let expected = root.encode().unwrap();
    assert!(validate_creation_promotion(&expected, &root).is_err());
    root.lifecycle = RootLifecycle::Ready;
    validate_creation_promotion(&expected, &root).unwrap();
    assert!(validate_creation_promotion(&root.encode().unwrap(), &root).is_err());
    for offset in 8..160 {
        let mut changed = root.encode().unwrap();
        changed[offset] ^= 1;
        if let Ok(changed) = RootRecord::decode(&changed) {
            assert!(validate_creation_promotion(&expected, &changed).is_err());
        }
    }
}

#[test]
fn root_only_and_initialized_database_cuts_reconcile_to_the_same_empty_anchor() {
    let fixture = Fixture::new();
    let path = fixture.path();
    let root = pending(&path);
    let (connection, identity) = prepare_creation_database(&path, profile(), &root, true).unwrap();
    let original = fs::read(&path).unwrap();
    assert_ne!(&original[..16], b"SQLite format 3\0");
    validate_pristine_creation(&connection, profile(), &root).unwrap();
    drop(connection);
    let (resumed, resumed_identity) =
        prepare_creation_database(&path, profile(), &root, true).unwrap();
    assert_eq!(resumed_identity, identity);
    assert_eq!(load_metadata(&resumed).unwrap().current, root.anchor);
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(prepare_creation_database(&path, profile(), &root, false).is_err());
}

#[test]
fn reservation_and_partial_schema_cuts_remain_pending_without_reinitialization() {
    for partial_schema in [false, true] {
        let fixture = Fixture::new();
        let path = fixture.path();
        let root = pending(&path);
        let _reserved = reserve_database(&path).unwrap();
        if partial_schema {
            let connection = open_keyed_connection(&path, &root.database_key).unwrap();
            connection
                .execute_batch("CREATE TABLE incomplete (value INTEGER) STRICT;")
                .unwrap();
        }
        let before = fs::read(&path).unwrap();
        assert!(prepare_creation_database(&path, profile(), &root, true).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(root.lifecycle, RootLifecycle::Creating);
    }
}

#[test]
fn unknown_file_and_wrong_profile_or_key_never_get_replaced() {
    use std::io::Write as _;
    let fixture = Fixture::new();
    let path = fixture.path();
    let root = pending(&path);
    let mut file = reserve_database(&path).unwrap();
    file.write_all(b"unrelated existing data").unwrap();
    let before = fs::read(&path).unwrap();
    assert!(prepare_creation_database(&path, profile(), &root, true).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);

    let fresh_fixture = Fixture::new();
    let fresh_path = fresh_fixture.path();
    let mut fresh_root = pending(&fresh_path);
    assert!(
        prepare_creation_database(
            &fresh_path,
            RepositoryProfile::new(1, 2).unwrap(),
            &fresh_root,
            true
        )
        .is_err()
    );
    assert!(!fresh_path.exists());
    drop(prepare_creation_database(&fresh_path, profile(), &fresh_root, false).unwrap());
    let before = fs::read(&fresh_path).unwrap();
    fresh_root.database_key = Zeroizing::new([77; 32]);
    assert!(prepare_creation_database(&fresh_path, profile(), &fresh_root, true).is_err());
    assert_eq!(fs::read(&fresh_path).unwrap(), before);
}

#[test]
fn exclusive_reservation_refuses_raced_files_links_and_permissions() {
    use std::io::Write as _;
    let fixture = Fixture::new();
    let path = fixture.path();
    let config = NativeRepositoryConfig::new(
        &path,
        SecretStoreHandle::from_opaque_bytes([1; 32]).unwrap(),
        profile(),
    )
    .unwrap();
    validate_config_path(&config, PathIntent::New).unwrap();
    let mut file = reserve_database(&path).unwrap();
    file.write_all(b"race canary").unwrap();
    assert!(reserve_database(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"race canary");
    assert_eq!(
        validate_config_path(&config, PathIntent::New)
            .unwrap_err()
            .code(),
        "WB-LNX-022"
    );
    let link = fixture.0.join("link.db");
    symlink(&path, &link).unwrap();
    assert!(reserve_database(&link).is_err());
    assert!(prepare_creation_database(&link, profile(), &pending(&link), true).is_err());
    assert!(open_keyed_connection(&link, &[1; 32]).is_err());
    let hardlink = fixture.0.join("hardlink.db");
    fs::hard_link(&path, &hardlink).unwrap();
    assert!(prepare_creation_database(&path, profile(), &pending(&path), true).is_err());
    fs::remove_file(&hardlink).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(prepare_creation_database(&path, profile(), &pending(&path), true).is_err());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[test]
fn pristine_validation_rejects_pending_nonempty_foreign_and_corrupt_state() {
    for mutation in [
        "INSERT INTO sealed_commits VALUES (2, x'01')",
        "INSERT INTO structured_commits VALUES (2, x'01')",
        "INSERT INTO structured_snapshots VALUES (2, x'01', zeroblob(32))",
        "UPDATE repository_metadata SET generation = 2",
        "UPDATE repository_metadata SET anchor_mac = zeroblob(32)",
        "UPDATE repository_metadata SET phase = 1",
        "UPDATE repository_metadata SET prior_generation = 1",
        "UPDATE repository_metadata SET wire_profile = 2",
        "CREATE TABLE foreign_data (value INTEGER)",
        "CREATE VIEW foreign_view AS SELECT 1",
        "ALTER TABLE sealed_commits ADD COLUMN foreign_data BLOB",
        "DROP TABLE sealed_commits; CREATE TABLE sealed_commits (generation, sealed_state)",
        "ALTER TABLE repository_metadata ADD COLUMN foreign_data BLOB",
        "ALTER TABLE structured_commits ADD COLUMN foreign_data BLOB",
        "ALTER TABLE structured_snapshots ADD COLUMN foreign_data BLOB",
        "CREATE TRIGGER foreign_trigger AFTER INSERT ON sealed_commits BEGIN SELECT 1; END",
        "PRAGMA user_version = 2",
        "DROP TABLE structured_snapshots",
    ] {
        let root = pending(Path::new("/synthetic/store.db"));
        let connection = Connection::open_in_memory().unwrap();
        initialize_schema(&connection, profile(), &root).unwrap();
        validate_pristine_creation(&connection, profile(), &root).unwrap();
        connection.execute_batch(mutation).unwrap();
        let changes = connection.total_changes();
        assert!(validate_pristine_creation(&connection, profile(), &root).is_err());
        assert_eq!(connection.total_changes(), changes);
    }
}

#[test]
fn incomplete_creation_diagnostics_are_bounded_and_not_blindly_retryable() {
    for stage in [
        ErrorStage::DatabaseOpen,
        ErrorStage::DatabaseValidate,
        ErrorStage::SecretServiceRead,
        ErrorStage::SecretServiceWrite,
        ErrorStage::WriterFence,
    ] {
        let error = creation_incomplete(error(ErrorKind::SecretServiceUnavailable, stage));
        assert_eq!(error.code(), "WB-LNX-023");
        assert_eq!(error.stage(), stage);
        assert!(!error.retryable());
        assert!(format!("{error:?}").len() < 160);
        assert!(error.to_string().len() < 160);
    }
}

#[tokio::test]
async fn live_explicit_creation_resume_when_requested() {
    if std::env::var_os("WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST").is_none() {
        return;
    }
    let directory = PathBuf::from(std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT").unwrap());
    for (name, initialized) in [
        ("creation-root-only.db", false),
        ("creation-initialized.db", true),
    ] {
        let path = directory.join(name);
        let config =
            NativeRepositoryConfig::new(&path, SecretStoreHandle::generate().unwrap(), profile())
                .unwrap();
        let root = RootRecord::new_pending(&path, profile()).unwrap();
        create_root(config.secret_handle(), &root).await.unwrap();
        if initialized {
            drop(prepare_creation_database(&path, profile(), &root, false).unwrap());
            let Err(value) = Backend::open(config.clone()).await else {
                panic!("pending root opened");
            };
            assert_eq!(value.code(), "WB-LNX-023");
            super::custody_tests::wait_for_handle_release(config.secret_handle()).await;
        }
        let Err(value) = Backend::create(config.clone()).await else {
            panic!("existing root reused");
        };
        assert_eq!(value.code(), "WB-LNX-022");
        super::custody_tests::wait_for_handle_release(config.secret_handle()).await;
        let resumed = Backend::resume_creation(config.clone()).await.unwrap();
        assert_eq!(resumed.anchor(), root.anchor);
        drop(resumed);
        super::custody_tests::wait_for_handle_release(config.secret_handle()).await;
        assert_eq!(
            read_root(config.secret_handle()).await.unwrap().lifecycle,
            RootLifecycle::Ready
        );
        let Err(value) = Backend::resume_creation(config.clone()).await else {
            panic!("ready root resumed");
        };
        assert_eq!(value.code(), "WB-LNX-022");
        super::custody_tests::wait_for_handle_release(config.secret_handle()).await;
        let reopened = Backend::open(config).await.unwrap();
        assert_eq!(reopened.anchor(), root.anchor);
    }
    let path = directory.join("creation-partial.db");
    let config =
        NativeRepositoryConfig::new(&path, SecretStoreHandle::generate().unwrap(), profile())
            .unwrap();
    let root = RootRecord::new_pending(&path, profile()).unwrap();
    create_root(config.secret_handle(), &root).await.unwrap();
    drop(reserve_database(&path).unwrap());
    let Err(value) = Backend::resume_creation(config.clone()).await else {
        panic!("partial database resumed");
    };
    assert_eq!(value.code(), "WB-LNX-023");
    assert_eq!(fs::read(&path).unwrap(), [] as [u8; 0]);
    confirm_root(config.secret_handle(), &root.encode().unwrap())
        .await
        .unwrap();
}

#[cfg(feature = "profile-creation-evidence")]
mod owned_resume {
    use super::*;
    use crate::{NativeProfileRegistryV1, ProfileSlotIntentV1, ProfileSlotV1};
    use std::{
        future::{Future, poll_fn},
        task::Poll,
        time::Instant,
    };

    fn registry(config: &NativeRepositoryConfig) -> NativeProfileRegistryV1 {
        NativeProfileRegistryV1::new([
            Some((config.clone(), ProfileSlotIntentV1::ResumeInitialization)),
            None,
            None,
            None,
        ])
        .unwrap()
    }

    async fn pending_store(path: &Path, initialized: bool) -> (NativeRepositoryConfig, RootRecord) {
        let config =
            NativeRepositoryConfig::new(path, SecretStoreHandle::generate().unwrap(), profile())
                .unwrap();
        let mut root = RootRecord::new_pending(path, profile()).unwrap();
        root.wrapping_keys = Some(WrappingKeys::generate(&root).unwrap());
        create_root(config.secret_handle(), &root).await.unwrap();
        if initialized {
            drop(prepare_creation_database(path, profile(), &root, false).unwrap());
        }
        (config, root)
    }

    #[tokio::test]
    async fn live_owned_pending_resume_keeps_exact_keys_anchor_and_existing_inode() {
        let Some(directory) = super::super::custody_tests::private_native_directory() else {
            return;
        };
        for initialized in [false, true] {
            let path = directory.join(if initialized {
                "owned-resume-existing.db"
            } else {
                "owned-resume-absent.db"
            });
            let (config, mut expected) = pending_store(&path, initialized).await;
            let original = initialized.then(|| validate_database_file(&path).unwrap());
            let registry = registry(&config);
            let attached = registry.attach().unwrap();
            let watch = attached.observe_lifetime().unwrap();
            let mut returned = attached
                .resume_repository_creation(
                    ProfileSlotV1::One,
                    Instant::now() + Duration::from_secs(30),
                )
                .await
                .unwrap();
            assert!(watch.observes_owner(&returned).unwrap());
            assert_eq!(returned.selection().unwrap(), None);
            assert_eq!(
                returned.select(ProfileSlotV1::One).unwrap().intent(),
                ProfileSlotIntentV1::ResumeInitialization
            );
            expected.lifecycle = RootLifecycle::Ready;
            // Boolean-only assertion: never print root or wrapping-key bytes.
            assert!(
                read_root(config.secret_handle())
                    .await
                    .unwrap()
                    .encode()
                    .unwrap()
                    .as_slice()
                    .eq(expected.encode().unwrap().as_slice())
            );
            if let Some(original) = original {
                assert!(validate_database_file(&path).unwrap().eq(&original));
            }
            // No cleanup delay: successful resume has already retired native owners.
            let mut opened = Backend::open(config.clone()).await.unwrap();
            assert!(opened.anchor().eq(&expected.anchor));
            opened
                .with_endpoint_wrapping_keys(opened.anchor(), |_, keys| {
                    assert!(
                        keys.iter()
                            .zip(expected.wrapping_keys.as_ref().unwrap().0.iter())
                            .all(|(actual, expected)| *actual == expected)
                    );
                })
                .await
                .unwrap();
            drop(opened);
            super::super::custody_tests::wait_for_handle_release(config.secret_handle()).await;
            assert!(!registry.is_closed());
        }
    }

    #[tokio::test]
    async fn live_owned_resume_refuses_missing_ready_legacy_partial_and_nonempty_state() {
        let Some(directory) = super::super::custody_tests::private_native_directory() else {
            return;
        };
        for case in 0..6 {
            let path = directory.join(format!("owned-resume-refuse-{case}.db"));
            let config = NativeRepositoryConfig::new(
                &path,
                SecretStoreHandle::generate().unwrap(),
                profile(),
            )
            .unwrap();
            let mut root = RootRecord::new_pending(&path, profile()).unwrap();
            root.wrapping_keys = Some(WrappingKeys::generate(&root).unwrap());
            match case {
                1 => root.lifecycle = RootLifecycle::Ready,
                2 => root.wrapping_keys = None,
                3 => {
                    drop(reserve_database(&path).unwrap());
                }
                4 => {
                    let (connection, _) =
                        prepare_creation_database(&path, profile(), &root, false).unwrap();
                    connection.execute_batch("INSERT INTO sealed_commits (generation, sealed_state) VALUES (2, X'01')").unwrap();
                    drop(connection);
                }
                5 => {
                    root.path_binding =
                        path_binding(&root.anchor_key, &directory.join("other-owned-resume.db"))
                            .unwrap();
                }
                _ => {}
            }
            if case != 0 {
                create_root(config.secret_handle(), &root).await.unwrap();
            }
            let original = fs::read(&path).ok();
            let registry = registry(&config);
            assert!(
                registry
                    .attach()
                    .unwrap()
                    .resume_repository_creation(
                        ProfileSlotV1::One,
                        Instant::now() + Duration::from_secs(30)
                    )
                    .await
                    .is_err()
            );
            assert!(registry.is_closed());
            assert!(fs::read(&path).ok().eq(&original));
            if case == 0 {
                assert!(read_root(config.secret_handle()).await.is_err());
            } else {
                confirm_root(config.secret_handle(), &root.encode().unwrap())
                    .await
                    .unwrap();
            }
        }
    }

    #[tokio::test]
    async fn live_pending_resume_cancellation_revocation_and_expiry_keep_pending_custody() {
        let Some(directory) = super::super::custody_tests::private_native_directory() else {
            return;
        };
        for case in 0..3 {
            let path = directory.join(format!("owned-resume-interrupted-{case}.db"));
            let (config, expected) = pending_store(&path, true).await;
            let bytes = fs::read(&path).unwrap();
            let mut registry = registry(&config);
            let deadline = Instant::now()
                + if case == 2 {
                    Duration::from_millis(20)
                } else {
                    Duration::from_secs(30)
                };
            let mut work = Box::pin(
                registry
                    .attach()
                    .unwrap()
                    .resume_repository_creation(ProfileSlotV1::One, deadline),
            );
            assert!(poll_fn(|cx| Poll::Ready(work.as_mut().poll(cx).is_pending())).await);
            if case == 0 {
                drop(work);
            } else {
                if case == 1 {
                    registry.close();
                } else {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                }
                assert!(work.await.is_err());
            }
            assert!(registry.is_closed());
            assert!(fs::read(&path).unwrap().eq(&bytes));
            confirm_root(config.secret_handle(), &expected.encode().unwrap())
                .await
                .unwrap();
        }
    }
}
