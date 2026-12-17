use super::*;
use crate::entropy::fault::{Guard, Step};

fn profile() -> RepositoryProfile {
    RepositoryProfile::new(1, 1).unwrap()
}

fn pending_custody() -> Result<RootRecord, LinuxStorageError> {
    let mut root = RootRecord::new_pending(Path::new("/synthetic/entropy.db"), profile())?;
    root.wrapping_keys = Some(WrappingKeys::generate(&root)?);
    Ok(root)
}

fn prefix(count: u8) -> Vec<Step> {
    (0..count).map(|index| Step::Value(index + 11)).collect()
}

fn fault_cases() -> Vec<Vec<Step>> {
    let mut cases = Vec::new();
    // database key, anchor key, writer epoch, then all three custody keys.
    for index in 0..6 {
        let mut failure = prefix(index);
        failure.push(Step::FailAfterWrite(91));
        cases.push(failure);
        let mut zero = prefix(index);
        zero.extend([Step::Value(0), Step::Value(0)]);
        cases.push(zero);
    }
    // Every pair among the five key roles (the 16-byte epoch is not a key).
    for (first, second) in [
        (0, 1),
        (0, 3),
        (0, 4),
        (0, 5),
        (1, 3),
        (1, 4),
        (1, 5),
        (3, 4),
        (3, 5),
        (4, 5),
    ] {
        let mut collision = prefix(if second == 1 { 2 } else { 6 });
        collision[second] = Step::Value(u8::try_from(first).unwrap() + 11);
        cases.push(collision);
    }
    cases
}

fn assert_entropy_error<T>(result: Result<T, LinuxStorageError>) {
    let error = result
        .err()
        .expect("faulted entropy unexpectedly produced a value");
    assert_eq!(error.kind, ErrorKind::EntropyUnavailable);
    assert_eq!(error.stage(), ErrorStage::Configure);
    assert!(!error.retryable());
    assert_eq!(error.code(), "WB-LNX-003");
    assert!(error.to_string().len() < 100);
}

#[test]
fn every_native_key_draw_failure_zero_and_key_collision_is_refused() {
    let cases = fault_cases();
    assert_eq!(cases.len(), 22);
    for steps in cases {
        let guard = Guard::install(steps);
        assert_entropy_error(pending_custody());
        guard.assert_consumed();
    }
}

#[test]
fn random_nonzero_has_exact_bounded_retry_and_propagates_partial_failure() {
    for stage in [ErrorStage::Configure, ErrorStage::Commit] {
        let guard = Guard::install([
            Step::Value(0),
            Step::Value(21),
            Step::Value(0),
            Step::FailAfterWrite(91),
        ]);
        assert!(random_nonzero::<32>(stage).unwrap().eq(&[21; 32]));
        let error = random_nonzero::<32>(stage).err().unwrap();
        assert_eq!(error.kind, ErrorKind::EntropyUnavailable);
        assert_eq!(error.stage(), stage);
        guard.assert_consumed();
    }
}

#[test]
fn zero_then_fresh_entropy_keeps_all_generated_roles_distinct() {
    let guard = Guard::install((0..6).flat_map(|index| [Step::Value(0), Step::Value(index + 11)]));
    let root = pending_custody().unwrap();
    guard.assert_consumed();
    assert!(root.database_key.as_slice().eq(&[11; 32]));
    assert!(root.anchor_key.as_slice().eq(&[12; 32]));
    assert!(root.anchor.writer_epoch().as_bytes().eq(&[13; 16]));
    assert!(
        root.wrapping_keys
            .as_ref()
            .unwrap()
            .0
            .as_slice()
            .eq(&[[14; 32], [15; 32], [16; 32]])
    );
    root.wrapping_keys
        .as_ref()
        .unwrap()
        .validate(&root.database_key, &root.anchor_key)
        .unwrap();
    let bytes = root.encode().unwrap();
    assert!(
        RootRecord::decode(&bytes)
            .unwrap()
            .encode()
            .unwrap()
            .eq(&bytes)
    );
    assert_eq!(root.lifecycle, RootLifecycle::Creating);
}

#[test]
fn decoding_retained_roots_never_requests_replacement_entropy() {
    let mut root = super::tests::consistent_root();
    for (lifecycle, custody) in [
        (RootLifecycle::Legacy, false),
        (RootLifecycle::Creating, false),
        (RootLifecycle::Ready, false),
        (RootLifecycle::Creating, true),
        (RootLifecycle::Ready, true),
    ] {
        root.lifecycle = lifecycle;
        root.wrapping_keys =
            custody.then(|| WrappingKeys(Zeroizing::new([[11; 32], [12; 32], [13; 32]])));
        let bytes = root.encode().unwrap();
        let guard = Guard::install([]);
        let decoded = RootRecord::decode(&bytes).unwrap();
        assert!(decoded.encode().unwrap().eq(&bytes));
        let mut corrupt = bytes.to_vec();
        corrupt[0] ^= 1;
        assert!(RootRecord::decode(&corrupt).is_err());
        guard.assert_consumed();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn live_existing_state_refusal_and_resume_never_generate_replacement_keys_when_requested() {
    let Some(directory) = native_directory() else {
        return;
    };
    let handle = SecretStoreHandle::generate().unwrap();
    let config =
        NativeRepositoryConfig::new(directory.join("entropy-existing.db"), handle, profile())
            .unwrap();
    let created = Backend::create_custodied(config.clone()).await.unwrap();
    let expected_anchor = created.anchor();
    drop(created);
    super::custody_tests::wait_for_handle_release(handle).await;
    let expected_root = read_root(handle).await.unwrap().encode().unwrap();
    let expected_database = fs::read(&config.database_path).unwrap();
    let guard = Guard::install([]);
    // An existing file, an existing handle under a different path, and a ready
    // store offered for pending-creation continuation are all refusal paths.
    assert!(Backend::create_custodied(config.clone()).await.is_err());
    let alternate = NativeRepositoryConfig::new(
        directory.join("entropy-existing-other.db"),
        handle,
        profile(),
    )
    .unwrap();
    let error = Backend::create_custodied(alternate.clone())
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind, ErrorKind::CreationConflict);
    assert!(!alternate.database_path.exists());
    super::custody_tests::wait_for_handle_release(handle).await;
    let error = Backend::resume_creation(config.clone())
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind, ErrorKind::CreationConflict);
    super::custody_tests::wait_for_handle_release(handle).await;
    assert!(
        read_root(handle)
            .await
            .unwrap()
            .encode()
            .unwrap()
            .eq(&expected_root)
    );
    assert!(
        fs::read(&config.database_path)
            .unwrap()
            .eq(&expected_database)
    );
    let reopened = Backend::open(config).await.unwrap();
    assert_eq!(reopened.anchor(), expected_anchor);
    guard.assert_consumed();
}

fn native_directory() -> Option<PathBuf> {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_CUSTODY_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return None;
    }
    Some(PathBuf::from(
        std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT").expect("explicit private root required"),
    ))
}

// Run only under the private custody harness, never against an ambient
// keyring. Current-thread is essential to the unit-test-only entropy scope.
#[tokio::test(flavor = "current_thread")]
async fn live_entropy_faults_install_no_root_or_database_and_allow_fresh_retry_when_requested() {
    let Some(directory) = native_directory() else {
        return;
    };
    for (index, steps) in fault_cases().into_iter().enumerate() {
        let config = NativeRepositoryConfig::new(
            directory.join(format!("entropy-custody-{index}.db")),
            SecretStoreHandle::generate().unwrap(),
            profile(),
        )
        .unwrap();
        let guard = Guard::install(steps);
        assert_entropy_error(Backend::create_custodied(config.clone()).await);
        guard.assert_consumed();
        drop(guard);
        assert!(!config.database_path.exists());
        for suffix in ["-journal", "-wal", "-shm"] {
            let mut sidecar = config.database_path.as_os_str().to_owned();
            sidecar.push(suffix);
            assert!(!Path::new(&sidecar).exists());
        }
        let lock = fs::symlink_metadata(lock_path(&config.database_path)).unwrap();
        assert!(private_regular_file(&lock));
        assert_eq!(lock.len(), 0);
        let Err(missing) = read_root(config.secret_handle()).await else {
            panic!("failed entropy installed a Secret Service root");
        };
        assert_eq!(missing.kind, ErrorKind::SecureStorageMissing);
        super::custody_tests::wait_for_handle_release(config.secret_handle()).await;
        // No continuation or replacement authorization is required: there was
        // no installation. This is an explicit new creation with the OS RNG.
        let created = Backend::create_custodied(config.clone()).await.unwrap();
        let anchor = created.anchor();
        drop(created);
        super::custody_tests::wait_for_handle_release(config.secret_handle()).await;
        let guard = Guard::install([]);
        let reopened = Backend::open(config).await.unwrap();
        assert_eq!(reopened.anchor(), anchor);
        guard.assert_consumed();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn live_uncustodied_entropy_failures_are_also_inert_when_requested() {
    let Some(directory) = native_directory() else {
        return;
    };
    for index in 0..3 {
        let config = NativeRepositoryConfig::new(
            directory.join(format!("entropy-repository-{index}.db")),
            SecretStoreHandle::generate().unwrap(),
            profile(),
        )
        .unwrap();
        let mut steps = prefix(index);
        steps.push(Step::FailAfterWrite(91));
        let guard = Guard::install(steps);
        assert_entropy_error(Backend::create(config.clone()).await);
        guard.assert_consumed();
        drop(guard);
        assert!(!config.database_path.exists());
        let Err(missing) = read_root(config.secret_handle()).await else {
            panic!("failed entropy installed an uncustodied root");
        };
        assert_eq!(missing.kind, ErrorKind::SecureStorageMissing);
        super::custody_tests::wait_for_handle_release(config.secret_handle()).await;
        let created = Backend::create(config).await.unwrap();
        assert_eq!(created.anchor().generation().get(), INITIAL_GENERATION);
    }
}
