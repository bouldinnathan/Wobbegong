//! Fixed private-runner evidence only; no ambient custody or product admission.
use super::{config, set_fixture_mode, wait_for_handle_release};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{self, Metadata, OpenOptions},
    future::{Future, poll_fn},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    task::Poll,
    time::{Duration, Instant},
};
use wobbegong_secure_endpoint::integration_evidence::{
    NativeFirstDeviceSessionV1, create_native_profile_v1, initialize_native_profile_v1,
    reconcile_native_profile_v1,
};
use wobbegong_secure_repository::{
    IdentityHistoryStateRecord, IdentityStateRecord, OpaqueStateHandle, RepositoryMutation,
    RepositoryProfile, RepositoryTransaction, SealedState, StateAeadNonce,
};
use wobbegong_secure_repository_linux::{
    LinuxEncryptedRepository, NativeProfileAttachmentV1, NativeProfileRegistryV1,
    NativeRepositoryConfig, ProfileSlotIntentV1, ProfileSlotV1, SecretStoreHandle,
};

fn same_file(before: &Metadata, after: &Metadata) -> bool {
    after.is_file()
        && (
            before.dev(),
            before.ino(),
            before.uid(),
            before.mode(),
            before.nlink(),
            before.len(),
        ) == (
            after.dev(),
            after.ino(),
            after.uid(),
            after.mode(),
            after.nlink(),
            after.len(),
        )
}

fn private_marker(path: &Path, owner: u32) -> bool {
    const MARKER: &[u8] = b"wobbegong-native-custody-private-v1\n";
    let Ok(before) = fs::symlink_metadata(path) else {
        return false;
    };
    if !before.is_file()
        || before.uid() != owner
        || before.mode() & 0o7777 != 0o600
        || before.nlink() != 1
        || before.len() != u64::try_from(MARKER.len()).unwrap()
    {
        return false;
    }
    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    if !file
        .metadata()
        .is_ok_and(|opened| same_file(&before, &opened))
    {
        return false;
    }
    let mut bytes = Vec::with_capacity(65);
    Read::by_ref(&mut file)
        .take(65)
        .read_to_end(&mut bytes)
        .is_ok()
        && bytes == MARKER
        && file
            .metadata()
            .is_ok_and(|after| same_file(&before, &after))
        && fs::symlink_metadata(path).is_ok_and(|after| same_file(&before, &after))
}

fn owned_directory(path: &Path, owner: u32) -> bool {
    path.is_absolute()
        && path.canonicalize().is_ok_and(|canonical| canonical == path)
        && fs::symlink_metadata(path).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o7777 == 0o700
        })
}

pub(super) fn private_root() -> Option<PathBuf> {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_CUSTODY_TEST").as_deref() != Some(OsStr::new("1")) {
        return None;
    }
    assert!(
        std::env::var_os("WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST")
            .as_deref()
            .eq(&Some(OsStr::new("1")))
    );
    let path = PathBuf::from(
        std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT").expect("private root required"),
    );
    let root = path.parent().expect("private parent required");
    let owner = fs::symlink_metadata(root)
        .expect("private parent unavailable")
        .uid();
    let status =
        fs::read_to_string("/proc/self/status").expect("private process identity unavailable");
    let uids: Vec<_> = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .expect("private process identity unavailable")
        .split_whitespace()
        .skip(1)
        .collect();
    assert!(
        owner != 0 && uids.len() == 4 && uids.iter().all(|uid| uid.parse::<u32>() == Ok(owner))
    );
    assert!(
        path == root.join("tests") && owned_directory(root, owner) && owned_directory(&path, owner)
    );
    for (name, variable) in [
        ("data", "XDG_DATA_HOME"),
        ("config", "XDG_CONFIG_HOME"),
        ("cache", "XDG_CACHE_HOME"),
        ("state", "XDG_STATE_HOME"),
        ("runtime", "XDG_RUNTIME_DIR"),
    ] {
        let directory = root.join(name);
        assert!(owned_directory(&directory, owner));
        assert!(
            std::env::var_os(variable)
                .as_deref()
                .eq(&Some(directory.as_os_str()))
        );
    }
    assert!(private_marker(&root.join("private-marker"), owner));
    let bus = fs::symlink_metadata(root.join("bus")).expect("private bus unavailable");
    assert!(bus.file_type().is_socket() && bus.uid() == owner);
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("private bus required");
    let expected = format!("unix:path={}", root.join("bus").display());
    assert!(
        address == expected
            || address.strip_prefix(&expected).is_some_and(|suffix| {
                suffix.strip_prefix(",guid=").is_some_and(|guid| {
                    guid.len() == 32 && guid.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            })
    );
    Some(path)
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn fixture_handle(byte: u8) -> [u8; 32] {
    // The fixed runner shares one service across suites. File names alone do
    // not isolate custody handles; old lifecycle cases already use 181..194.
    let mut bytes = [byte; 32];
    bytes[..16].copy_from_slice(b"wbg-init-test-v1");
    bytes
}

#[test]
fn fixture_handles_are_unique_and_not_legacy_uniform_identifiers() {
    let mut seen = std::collections::BTreeSet::new();
    for byte in 0..=u8::MAX {
        let handle = fixture_handle(byte);
        assert!(handle.windows(2).any(|pair| pair[0] != pair[1]));
        assert!(seen.insert(handle));
    }
}

fn registry(
    config: &NativeRepositoryConfig,
    intent: ProfileSlotIntentV1,
) -> NativeProfileRegistryV1 {
    NativeProfileRegistryV1::new([Some((config.clone(), intent)), None, None, None]).unwrap()
}

fn fixture(
    root: &Path,
    name: &str,
    byte: u8,
) -> (PathBuf, NativeRepositoryConfig, NativeProfileRegistryV1) {
    let path = root.join(name);
    assert!(
        !path.exists(),
        "private initialization fixture must be fresh"
    );
    let config = config(
        &path,
        SecretStoreHandle::from_opaque_bytes(fixture_handle(byte)).unwrap(),
    );
    let registry = registry(&config, ProfileSlotIntentV1::CreateNew);
    (path, config, registry)
}

async fn empty_owner(registry: &NativeProfileRegistryV1) -> NativeProfileAttachmentV1 {
    registry
        .attach()
        .unwrap()
        .create_repository(ProfileSlotV1::One, deadline())
        .await
        .unwrap()
}

#[tokio::test]
async fn owned_genesis_returns_same_unselected_owner_after_authentication_and_native_release() {
    let Some(root) = private_root() else { return };
    let (_path, config, registry) = fixture(&root, "owned-genesis.db", 171);
    let attachment = registry.attach().unwrap();
    let watch = attachment.observe_lifetime().unwrap();
    let mut returned = create_native_profile_v1(attachment, ProfileSlotV1::One, deadline())
        .await
        .unwrap();
    assert!(watch.observes_owner(&returned).unwrap());
    assert_eq!(returned.selection(), Ok(None));
    assert_eq!(
        returned.select(ProfileSlotV1::One).unwrap().intent(),
        ProfileSlotIntentV1::OpenExisting
    );
    returned.deselect().unwrap();
    // No delay or retry: successful publication must already release the real
    // native writer and cooperative name, and the identity must authenticate.
    let mut session = NativeFirstDeviceSessionV1::locked();
    session.unlock(config.clone()).await.unwrap();
    let manifest = session.manifest().await.unwrap();
    let history = session.identity_history().await.unwrap();
    // Compare without rendering private test identity or storage material on failure.
    assert!(history.current_manifest().manifest().eq(&manifest));
    let transition_count = history.transitions().len();
    assert_eq!(
        transition_count, 0,
        "private history must have no transitions"
    );
    session.lock();
    wait_for_handle_release(fixture_handle(171)).await; // Old session drop, not initialization success.
    session.unlock(config).await.unwrap();
    assert!(session.manifest().await.unwrap().eq(&manifest));
    assert!(
        session
            .identity_history()
            .await
            .unwrap()
            .as_bytes()
            .eq(history.as_bytes())
    );
    assert!(!registry.is_closed());
}

#[tokio::test]
async fn explicit_pristine_continuation_reuses_custodied_keys_and_preserves_owner() {
    let Some(root) = private_root() else { return };
    let (_path, config, registry) = fixture(&root, "owned-continuation.db", 172);
    let attachment = empty_owner(&registry).await;
    let watch = attachment.observe_lifetime().unwrap();
    let mut before = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    let fingerprints = before
        .with_endpoint_wrapping_keys(before.anchor(), |model, keys| {
            assert!(model.identity_state().is_none());
            keys.map(|key| <[u8; 32]>::from(Sha256::digest(key)))
        })
        .await
        .unwrap();
    drop(before);
    wait_for_handle_release(fixture_handle(172)).await;
    let returned = initialize_native_profile_v1(attachment, ProfileSlotV1::One, deadline())
        .await
        .unwrap();
    assert!(watch.observes_owner(&returned).unwrap());
    assert_eq!(returned.selection(), Ok(None));
    // This first native reopen must not need a release barrier.
    let mut after = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    assert_eq!(after.anchor().generation().get(), 2);
    after
        .with_endpoint_wrapping_keys(after.anchor(), |model, keys| {
            assert!(model.identity_state().is_some() && model.identity_history_state().is_some());
            assert!(
                keys.map(|key| <[u8; 32]>::from(Sha256::digest(key)))
                    .eq(&fingerprints)
            );
        })
        .await
        .unwrap();
    drop(after);
    wait_for_handle_release(fixture_handle(172)).await;
    let mut session = NativeFirstDeviceSessionV1::locked();
    session.unlock(config).await.unwrap();
    assert_eq!(session.manifest().await.unwrap().generation(), 1);
}

#[tokio::test]
async fn installed_identity_cannot_be_reinitialized_under_resume_intent() {
    let Some(root) = private_root() else { return };
    let (_path, config, first_registry) = fixture(&root, "owned-repeated.db", 173);
    let returned = create_native_profile_v1(
        first_registry.attach().unwrap(),
        ProfileSlotV1::One,
        deadline(),
    )
    .await
    .unwrap();
    let mut session = NativeFirstDeviceSessionV1::locked();
    session.unlock(config.clone()).await.unwrap();
    let manifest = session.manifest().await.unwrap();
    let history = session.identity_history().await.unwrap();
    session.lock();
    wait_for_handle_release(fixture_handle(173)).await;
    drop(returned);
    drop(first_registry);
    let registry = registry(&config, ProfileSlotIntentV1::ResumeInitialization);
    assert!(
        initialize_native_profile_v1(registry.attach().unwrap(), ProfileSlotV1::One, deadline())
            .await
            .is_err()
    );
    assert!(registry.is_closed());
    wait_for_handle_release(fixture_handle(173)).await; // Failed operation retains uncertainty, not success.
    session.unlock(config).await.unwrap();
    assert!(session.manifest().await.unwrap().eq(&manifest));
    assert!(
        session
            .identity_history()
            .await
            .unwrap()
            .as_bytes()
            .eq(history.as_bytes())
    );
}

#[tokio::test]
async fn reentrant_revocation_discards_key_callback_result_and_retains_store() {
    let Some(root) = private_root() else { return };
    let (path, _config, mut registry) = fixture(&root, "owned-reentrant.db", 174);
    let mut store = empty_owner(&registry)
        .await
        .open_initialization(ProfileSlotV1::One, deadline())
        .await
        .unwrap();
    let mut called = false;
    assert!(
        store
            .with_endpoint_wrapping_keys(|_, _| {
                called = true;
                registry.close();
                17_u8
            })
            .await
            .is_err()
    );
    assert!(called && registry.is_closed());
    assert!(store.anchor().is_err());
    assert!(store.finish().await.is_err());
    assert!(fs::metadata(path).unwrap().len() > 0);
}

#[tokio::test]
async fn started_key_read_cancellation_fences_even_while_caller_retains_store() {
    let Some(root) = private_root() else { return };
    let (path, _config, registry) = fixture(&root, "owned-cancelled-read.db", 175);
    let mut store = empty_owner(&registry)
        .await
        .open_initialization(ProfileSlotV1::One, deadline())
        .await
        .unwrap();
    let mut called = false;
    let mut work = Box::pin(store.with_endpoint_wrapping_keys(|_, _| {
        called = true;
    }));
    let first = poll_fn(|cx| Poll::Ready(work.as_mut().poll(cx))).await;
    assert!(
        first.is_pending(),
        "native key read must yield before cancellation"
    );
    drop(work);
    assert!(!called && registry.is_closed());
    assert!(store.anchor().is_err());
    assert!(store.finish().await.is_err());
    assert!(fs::metadata(path).unwrap().len() > 0);
}

#[tokio::test]
async fn non_genesis_transaction_refuses_before_commit_and_cannot_promote() {
    let Some(root) = private_root() else { return };
    let (_path, config, registry) = fixture(&root, "owned-wrong-shape.db", 176);
    let mut store = empty_owner(&registry)
        .await
        .open_initialization(ProfileSlotV1::One, deadline())
        .await
        .unwrap();
    let original = store.anchor().unwrap();
    let wrong = RepositoryTransaction::new_canonical(
        RepositoryProfile::new(1, 1).unwrap(),
        original.as_store_anchor(),
        vec![RepositoryMutation::ClaimStateAeadNonce(
            StateAeadNonce::from_opaque_bytes([71; 12]).unwrap(),
        )],
    )
    .unwrap();
    assert!(store.commit_initialization(wrong).await.is_err());
    assert!(registry.is_closed());
    assert!(store.finish().await.is_err());
    wait_for_handle_release(fixture_handle(176)).await;
    let mut after = LinuxEncryptedRepository::open(config).await.unwrap();
    assert!(after.anchor().eq(&original));
    after
        .with_endpoint_wrapping_keys(after.anchor(), |model, _| {
            assert!(model.identity_state().is_none() && model.identity_history_state().is_none());
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn finish_without_committed_genesis_retains_empty_state_and_refuses_promotion() {
    let Some(root) = private_root() else { return };
    let (path, config, registry) = fixture(&root, "owned-uncommitted.db", 177);
    let store = empty_owner(&registry)
        .await
        .open_initialization(ProfileSlotV1::One, deadline())
        .await
        .unwrap();
    assert!(store.finish().await.is_err());
    assert!(registry.is_closed() && fs::metadata(path).unwrap().len() > 0);
    wait_for_handle_release(fixture_handle(177)).await;
    let repository = LinuxEncryptedRepository::open(config).await.unwrap();
    assert_eq!(repository.anchor().generation().get(), 1);
}

#[tokio::test]
async fn fixture_custody_loss_during_owned_initialization_never_returns_success() {
    let Some(root) = private_root() else { return };
    if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref() != Some(OsStr::new("1")) {
        return;
    }
    for (index, mode) in ["locked", "missing", "duplicate", "corrupt-read"]
        .into_iter()
        .enumerate()
    {
        let byte = 180 + u8::try_from(index).unwrap();
        let (path, config, registry) =
            fixture(&root, &format!("owned-custody-loss-{index}.db"), byte);
        let mut store = empty_owner(&registry)
            .await
            .open_initialization(ProfileSlotV1::One, deadline())
            .await
            .unwrap();
        set_fixture_mode(mode);
        let result = store.with_endpoint_wrapping_keys(|_, _| ()).await;
        set_fixture_mode("normal");
        assert!(result.is_err() && registry.is_closed());
        assert!(store.finish().await.is_err());
        assert!(fs::metadata(path).unwrap().len() > 0);
        wait_for_handle_release(fixture_handle(byte)).await;
        let repository = LinuxEncryptedRepository::open(config).await.unwrap();
        assert_eq!(repository.anchor().generation().get(), 1);
    }
}

async fn installed_fixture(
    root: &Path,
    name: &str,
    byte: u8,
) -> (NativeRepositoryConfig, NativeProfileRegistryV1) {
    let (_, config, original) = fixture(root, name, byte);
    let returned =
        create_native_profile_v1(original.attach().unwrap(), ProfileSlotV1::One, deadline())
            .await
            .unwrap();
    drop(returned);
    drop(original);
    let registry = registry(&config, ProfileSlotIntentV1::ResumeInitialization);
    (config, registry)
}

async fn history_commitment(config: NativeRepositoryConfig) -> [u8; 32] {
    let mut session = NativeFirstDeviceSessionV1::locked();
    session.unlock(config).await.unwrap();
    let history = session.identity_history().await.unwrap();
    let fingerprint = Sha256::digest(history.as_bytes()).into();
    session.lock();
    fingerprint
}

#[tokio::test]
async fn reconciliation_preserves_existing_history_anchor_keys_and_exact_owner() {
    let Some(root) = private_root() else { return };
    let (config, registry) = installed_fixture(&root, "owned-reconcile.db", 201).await;
    let fingerprint = history_commitment(config.clone()).await;
    wait_for_handle_release(fixture_handle(201)).await;
    let mut repository = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    let fingerprints = repository
        .with_endpoint_wrapping_keys(repository.anchor(), |_, keys| {
            keys.map(|key| <[u8; 32]>::from(Sha256::digest(key)))
        })
        .await
        .unwrap();
    // Existing authenticated identity need not be at genesis's store generation.
    let transaction = RepositoryTransaction::new_canonical(
        RepositoryProfile::new(1, 1).unwrap(),
        repository.anchor().as_store_anchor(),
        vec![RepositoryMutation::ClaimStateAeadNonce(
            StateAeadNonce::from_opaque_bytes([93; 12]).unwrap(),
        )],
    )
    .unwrap();
    repository
        .commit_transaction(repository.anchor(), transaction)
        .await
        .unwrap();
    let anchor = repository.anchor();
    assert_eq!(anchor.generation().get(), 3);
    drop(repository);
    wait_for_handle_release(fixture_handle(201)).await;

    let attachment = registry.attach().unwrap();
    let watch = attachment.observe_lifetime().unwrap();
    let mut returned = reconcile_native_profile_v1(attachment, ProfileSlotV1::One, deadline())
        .await
        .unwrap();
    assert!(watch.observes_owner(&returned).unwrap());
    assert_eq!(returned.selection(), Ok(None));
    assert_eq!(
        returned.select(ProfileSlotV1::One).unwrap().intent(),
        ProfileSlotIntentV1::OpenExisting
    );
    returned.deselect().unwrap();
    // First immediate reopen: success must have already retired the native owner.
    let mut repository = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    assert!(repository.anchor().eq(&anchor));
    repository
        .with_endpoint_wrapping_keys(anchor, |_, keys| {
            assert!(
                keys.map(|key| <[u8; 32]>::from(Sha256::digest(key)))
                    .eq(&fingerprints)
            );
        })
        .await
        .unwrap();
    drop(repository);
    wait_for_handle_release(fixture_handle(201)).await;
    assert!(history_commitment(config).await.eq(&fingerprint));
    assert!(!registry.is_closed());
}

#[tokio::test]
async fn reconciliation_of_empty_state_never_retries_genesis() {
    let Some(root) = private_root() else { return };
    let (path, config, registry) = fixture(&root, "owned-reconcile-empty.db", 202);
    let attachment = empty_owner(&registry).await;
    assert!(
        reconcile_native_profile_v1(attachment, ProfileSlotV1::One, deadline())
            .await
            .is_err()
    );
    assert!(registry.is_closed() && path.exists());
    wait_for_handle_release(fixture_handle(202)).await;
    let mut repository = LinuxEncryptedRepository::open(config).await.unwrap();
    assert_eq!(repository.anchor().generation().get(), 1);
    repository
        .with_endpoint_wrapping_keys(repository.anchor(), |model, _| {
            assert!(model.identity_state().is_none() && model.identity_history_state().is_none());
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn storage_authenticated_but_invalid_endpoint_ciphertext_cannot_reconcile() {
    let Some(root) = private_root() else { return };
    let (path, config, registry) = fixture(&root, "owned-reconcile-invalid.db", 203);
    let mut store = empty_owner(&registry)
        .await
        .open_initialization(ProfileSlotV1::One, deadline())
        .await
        .unwrap();
    let handle = |byte| OpaqueStateHandle::from_opaque_bytes([byte; 32]).unwrap();
    let sealed =
        || SealedState::from_sealed_bytes(b"synthetic-invalid-endpoint-ciphertext").unwrap();
    let nonces =
        [11, 12, 13, 14].map(|byte| StateAeadNonce::from_opaque_bytes([byte; 12]).unwrap());
    let identity = IdentityStateRecord::new(
        handle(1),
        handle(2),
        1,
        handle(3),
        None,
        sealed(),
        sealed(),
        nonces[0],
        nonces[1],
    )
    .unwrap();
    let history =
        IdentityHistoryStateRecord::new(handle(1), 1, handle(3), handle(4), sealed(), nonces[2])
            .unwrap();
    let mut mutations: Vec<_> = nonces
        .into_iter()
        .map(RepositoryMutation::ClaimStateAeadNonce)
        .collect();
    mutations.push(RepositoryMutation::InitializeIdentityWithHistory { identity, history });
    let transaction = RepositoryTransaction::new_canonical(
        RepositoryProfile::new(1, 1).unwrap(),
        store.anchor().unwrap().as_store_anchor(),
        mutations,
    )
    .unwrap();
    store.commit_initialization(transaction).await.unwrap();
    let anchor = store.anchor().unwrap();
    // This storage-only finish does not authenticate endpoint ciphertext. It is
    // deliberately not the endpoint operation under test.
    drop(store.finish().await.unwrap());
    drop(registry);
    let registry = self::registry(&config, ProfileSlotIntentV1::ResumeInitialization);
    assert!(
        reconcile_native_profile_v1(registry.attach().unwrap(), ProfileSlotV1::One, deadline())
            .await
            .is_err()
    );
    assert!(registry.is_closed() && path.exists());
    wait_for_handle_release(fixture_handle(203)).await;
    let repository = LinuxEncryptedRepository::open(config).await.unwrap();
    assert!(repository.anchor().eq(&anchor));
}

#[tokio::test]
async fn reconciliation_cancellation_and_reentrant_revocation_fence_retained_store() {
    let Some(root) = private_root() else { return };
    for case in 0..2 {
        let byte = 204 + case;
        let (config, mut registry) =
            installed_fixture(&root, &format!("owned-reconcile-cancel-{case}.db"), byte).await;
        let mut store = registry
            .attach()
            .unwrap()
            .open_identity_reconciliation(ProfileSlotV1::One, deadline())
            .await
            .unwrap();
        let anchor = store.anchor().unwrap();
        let mut called = false;
        if case == 0 {
            let mut work = Box::pin(store.with_endpoint_wrapping_keys(|_, _| {
                called = true;
            }));
            let first = poll_fn(|cx| Poll::Ready(work.as_mut().poll(cx))).await;
            assert!(
                first.is_pending(),
                "native reconciliation must yield before cancellation"
            );
            drop(work);
            assert!(!called);
        } else {
            assert!(
                store
                    .with_endpoint_wrapping_keys(|_, _| {
                        called = true;
                        registry.close();
                    })
                    .await
                    .is_err()
            );
            assert!(called);
        }
        assert!(registry.is_closed() && store.anchor().is_err());
        assert!(store.finish().await.is_err());
        wait_for_handle_release(fixture_handle(byte)).await;
        let repository = LinuxEncryptedRepository::open(config).await.unwrap();
        assert!(repository.anchor().eq(&anchor));
    }
}

#[tokio::test]
async fn fixture_custody_loss_refuses_reconciliation_without_new_state() {
    let Some(root) = private_root() else { return };
    if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref() != Some(OsStr::new("1")) {
        return;
    }
    for (index, mode) in ["locked", "missing", "duplicate", "corrupt-read"]
        .into_iter()
        .enumerate()
    {
        let byte = 206 + u8::try_from(index).unwrap();
        let (config, registry) =
            installed_fixture(&root, &format!("owned-reconcile-custody-{index}.db"), byte).await;
        let mut store = registry
            .attach()
            .unwrap()
            .open_identity_reconciliation(ProfileSlotV1::One, deadline())
            .await
            .unwrap();
        let anchor = store.anchor().unwrap();
        set_fixture_mode(mode);
        let result = store.with_endpoint_wrapping_keys(|_, _| ()).await;
        set_fixture_mode("normal");
        assert!(result.is_err() && registry.is_closed());
        assert!(store.finish().await.is_err());
        wait_for_handle_release(fixture_handle(byte)).await;
        let repository = LinuxEncryptedRepository::open(config).await.unwrap();
        assert!(repository.anchor().eq(&anchor));
    }
}

const OUTCOME_WORKER: &str = "profile_initialization::owned_outcome_loss_worker";
const OUTCOME_DIRECTORY: &str = "owned-initialization-outcome-loss";
const OUTCOME_DATABASE: &str = "owned-initialization-outcome-loss.db";
const OUTCOME_HANDLE: u8 = 210;

fn read_outcome_commitment(path: &Path) -> Option<[u8; 32]> {
    let before = fs::symlink_metadata(path).ok()?;
    if !before.is_file()
        || before.uid() != rustix::process::geteuid().as_raw()
        || before.mode() & 0o7777 != 0o600
        || before.nlink() != 1
        || before.len() != 32
    {
        return None;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !same_file(&before, &file.metadata().ok()?) {
        return None;
    }
    let mut bytes = Vec::with_capacity(33);
    Read::by_ref(&mut file)
        .take(33)
        .read_to_end(&mut bytes)
        .ok()?;
    if !same_file(&before, &file.metadata().ok()?)
        || !same_file(&before, &fs::symlink_metadata(path).ok()?)
    {
        return None;
    }
    bytes.try_into().ok()
}

// Exact direct child only. The successful test explicitly checks signal/reaping;
// Drop is bounded best-effort cleanup for an already failing test, not a receipt.
struct OutcomeChild(Child);
impl OutcomeChild {
    fn stop_and_reap(&mut self) -> Option<ExitStatus> {
        if let Some(status) = self.0.try_wait().ok()? {
            return Some(status);
        }
        self.0.kill().ok()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.0.try_wait().ok()? {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
impl Drop for OutcomeChild {
    fn drop(&mut self) {
        let _ = self.stop_and_reap();
    }
}

#[tokio::test]
#[ignore = "only the exact owned private-runner parent starts this worker"]
async fn owned_outcome_loss_worker() {
    let root = private_root().expect("private custody worker requires explicit runner");
    let directory = root.join(OUTCOME_DIRECTORY);
    assert!(owned_directory(
        &directory,
        rustix::process::geteuid().as_raw()
    ));
    let (_, config, registry) = fixture(&root, OUTCOME_DATABASE, OUTCOME_HANDLE);
    let returned =
        create_native_profile_v1(registry.attach().unwrap(), ProfileSlotV1::One, deadline())
            .await
            .unwrap();
    let fingerprint = history_commitment(config).await;
    wait_for_handle_release(fixture_handle(OUTCOME_HANDLE)).await;
    assert_eq!(returned.selection(), Ok(None));
    // The identity is already installed, but the caller has not published any
    // OpenExisting configuration. Only a synthetic public-history hash is saved.
    let mut marker = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(directory.join("ready"))
        .unwrap();
    marker.write_all(&fingerprint).unwrap();
    marker.sync_all().unwrap();
    drop(marker);
    loop {
        std::thread::park();
    }
}

#[tokio::test]
async fn abrupt_owned_process_loss_before_configuration_publication_reconciles_without_new_identity()
 {
    let Some(root) = private_root() else { return };
    let directory = root.join(OUTCOME_DIRECTORY);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    assert!(!root.join(OUTCOME_DATABASE).exists());
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .env_clear()
        .args(["--ignored", "--exact", OUTCOME_WORKER, "--test-threads=1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Fixed fixture inputs only; no arbitrary user environment or command crosses.
    for variable in [
        "PATH",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "WOBBEGONG_RUN_NATIVE_CUSTODY_TEST",
        "WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST",
        "WOBBEGONG_NATIVE_TEST_ROOT",
        "WOBBEGONG_NATIVE_CUSTODY_FIXTURE",
    ] {
        if let Some(value) = std::env::var_os(variable) {
            command.env(variable, value);
        }
    }
    command.env("LANG", "C.UTF-8").env("LC_ALL", "C.UTF-8");
    let mut worker = OutcomeChild(command.spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(40);
    let expected = loop {
        assert!(
            worker.0.try_wait().unwrap().is_none(),
            "owned outcome worker exited before checkpoint"
        );
        if let Some(commitment) = read_outcome_commitment(&directory.join("ready")) {
            break commitment;
        }
        assert!(
            Instant::now() < deadline,
            "owned outcome worker missed original checkpoint deadline"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let status = worker
        .stop_and_reap()
        .expect("owned outcome worker cleanup unconfirmed");
    assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
    assert!(worker.0.try_wait().unwrap().is_some());
    wait_for_handle_release(fixture_handle(OUTCOME_HANDLE)).await;
    let config = config(
        &root.join(OUTCOME_DATABASE),
        SecretStoreHandle::from_opaque_bytes(fixture_handle(OUTCOME_HANDLE)).unwrap(),
    );
    let refused = registry(&config, ProfileSlotIntentV1::ResumeInitialization);
    assert!(
        initialize_native_profile_v1(
            refused.attach().unwrap(),
            ProfileSlotV1::One,
            self::deadline()
        )
        .await
        .is_err()
    );
    assert!(refused.is_closed());
    // Closure revokes use, but deliberately does not release the process-local
    // singleton until the old registry owner itself is retired.
    assert!(
        NativeProfileRegistryV1::new([
            Some((config.clone(), ProfileSlotIntentV1::ResumeInitialization)),
            None,
            None,
            None,
        ])
        .is_err()
    );
    drop(refused);
    wait_for_handle_release(fixture_handle(OUTCOME_HANDLE)).await;
    let registry = registry(&config, ProfileSlotIntentV1::ResumeInitialization);
    let mut returned = reconcile_native_profile_v1(
        registry.attach().unwrap(),
        ProfileSlotV1::One,
        self::deadline(),
    )
    .await
    .unwrap();
    assert_eq!(returned.selection(), Ok(None));
    assert_eq!(
        returned.select(ProfileSlotV1::One).unwrap().intent(),
        ProfileSlotIntentV1::OpenExisting
    );
    returned.deselect().unwrap();
    // Immediate authenticated reopen, with no successful-path retry barrier.
    assert!(history_commitment(config.clone()).await.eq(&expected));
    wait_for_handle_release(fixture_handle(OUTCOME_HANDLE)).await;
    let repository = LinuxEncryptedRepository::open(config).await.unwrap();
    assert_eq!(repository.anchor().generation().get(), 2);
    assert!(!registry.is_closed());
}

#[cfg(feature = "native-linux-client-launcher-evidence")]
mod configuration_promotion {
    use super::*;
    use wobbegong_secure_endpoint::integration_evidence::{
        NativeProfileConfigurationOperationV1 as Operation, NativeProfileConfigurationV1,
    };

    const COMPLETED_DIRECTORY: &str = "configured-completion-loss";
    const COMPLETED_DATABASE: &str = "configured-completion-loss.db";
    const COMPLETED_WORKER: &str =
        "profile_initialization::configuration_promotion::owned_configuration_completion_worker";

    fn document(root: &Path, name: &str, byte: u8, intent: &str) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut handle = String::new();
        for octet in fixture_handle(byte) {
            write!(&mut handle, "{octet:02x}").unwrap();
        }
        format!("wobbegong.native-profile-launcher.v1\nclient=/synthetic/client\nwayland=/synthetic/wayland-0\nidle_seconds=300\nslot1={intent}:1:1:{handle}:{}\nslot2=unused\nslot3=unused\nslot4=unused\n",
            root.join(name).to_str().unwrap()).into_bytes()
    }

    fn configuration(root: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = root.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        path
    }

    async fn pending_database(root: &Path, database: &str, byte: u8) -> NativeRepositoryConfig {
        let path = root.join(database);
        let config = config(
            &path,
            SecretStoreHandle::from_opaque_bytes(fixture_handle(byte)).unwrap(),
        );
        let mut creation = Box::pin(LinuxEncryptedRepository::create_custodied(config.clone()));
        tokio::time::timeout(
            Duration::from_secs(30),
            poll_fn(|cx| {
                let result = creation.as_mut().poll(cx);
                assert!(
                    result.is_pending(),
                    "creation passed the pending database observation"
                );
                if path.exists() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .expect("pending database observation timed out");
        // The whole synchronous prepare step has returned. Cancel the remaining
        // native future, then prove its root is still pending, not merely empty.
        drop(creation);
        wait_for_handle_release(fixture_handle(byte)).await;
        assert!(fs::metadata(&path).unwrap().len() > 0);
        let Err(error) = LinuxEncryptedRepository::open(config.clone()).await else {
            panic!("interrupted creation was already ready");
        };
        assert_eq!(error.code(), "WB-LNX-023");
        wait_for_handle_release(fixture_handle(byte)).await;
        config
    }

    #[tokio::test]
    async fn configured_pending_creation_resumes_then_authenticates_one_persisted_identity() {
        let Some(root) = private_root() else { return };
        let database = "configured-pending.db";
        let config = pending_database(&root, database, 221).await;
        let before = fs::metadata(root.join(database)).unwrap();
        let bytes = document(&root, database, 221, "resume-initialization");
        let path = configuration(&root, "configured-pending", &bytes);
        // Ready initialization cannot be used as a pending-creation fallback.
        assert!(
            NativeProfileConfigurationV1::open(&path)
                .unwrap()
                .apply(ProfileSlotV1::One, Operation::InitializeReady, deadline())
                .await
                .is_err()
        );
        assert!(fs::read(&path).unwrap().eq(&bytes));
        wait_for_handle_release(fixture_handle(221)).await;
        let owner = NativeProfileConfigurationV1::open(&path)
            .unwrap()
            .apply(ProfileSlotV1::One, Operation::ResumeCreation, deadline())
            .await
            .unwrap();
        let after = fs::metadata(root.join(database)).unwrap();
        assert!((before.dev(), before.ino()).eq(&(after.dev(), after.ino())));
        assert!(
            fs::read(&path)
                .unwrap()
                .eq(&document(&root, database, 221, "open-existing"))
        );
        // No release wait after successful recovery: cleanup is part of success.
        let fingerprint = history_commitment(config.clone()).await;
        drop(owner);
        wait_for_handle_release(fixture_handle(221)).await;
        assert!(
            NativeProfileConfigurationV1::open(&path)
                .unwrap()
                .apply(ProfileSlotV1::One, Operation::ResumeCreation, deadline())
                .await
                .is_err()
        );
        assert!(history_commitment(config).await.eq(&fingerprint));
    }

    #[tokio::test]
    async fn configured_pending_cancellation_and_missing_root_never_create_replacement_custody() {
        let Some(root) = private_root() else { return };
        let database = "configured-pending-cancel.db";
        let _config = pending_database(&root, database, 222).await;
        let bytes = document(&root, database, 222, "resume-initialization");
        let path = configuration(&root, "configured-pending-cancel", &bytes);
        let mut work = Box::pin(NativeProfileConfigurationV1::open(&path).unwrap().apply(
            ProfileSlotV1::One,
            Operation::ResumeCreation,
            deadline(),
        ));
        assert!(poll_fn(|cx| Poll::Ready(work.as_mut().poll(cx).is_pending())).await);
        drop(work);
        assert!(fs::read(&path).unwrap().eq(&bytes));
        wait_for_handle_release(fixture_handle(222)).await;
        // A fresh explicit recovery after cancellation, never an automatic retry.
        drop(
            NativeProfileConfigurationV1::open(&path)
                .unwrap()
                .apply(ProfileSlotV1::One, Operation::ResumeCreation, deadline())
                .await
                .unwrap(),
        );
        let database = "configured-pending-missing.db";
        let bytes = document(&root, database, 223, "resume-initialization");
        let path = configuration(&root, "configured-pending-missing", &bytes);
        assert!(
            NativeProfileConfigurationV1::open(&path)
                .unwrap()
                .apply(ProfileSlotV1::One, Operation::ResumeCreation, deadline())
                .await
                .is_err()
        );
        assert!(fs::read(&path).unwrap().eq(&bytes));
        assert!(!root.join(database).exists());
    }

    #[tokio::test]
    async fn configured_pending_custody_loss_retains_recovery_intent_and_pending_database() {
        let Some(root) = private_root() else { return };
        if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref() != Some(OsStr::new("1"))
        {
            return;
        }
        for (index, mode) in ["locked", "missing", "duplicate", "fail-before-write"]
            .into_iter()
            .enumerate()
        {
            let byte = 224 + u8::try_from(index).unwrap();
            let database = format!("configured-pending-custody-{index}.db");
            let config = pending_database(&root, &database, byte).await;
            let original = fs::read(root.join(&database)).unwrap();
            let bytes = document(&root, &database, byte, "resume-initialization");
            let path = configuration(
                &root,
                &format!("configured-pending-custody-{index}"),
                &bytes,
            );
            let owner = NativeProfileConfigurationV1::open(&path).unwrap();
            set_fixture_mode(mode);
            let result = owner
                .apply(ProfileSlotV1::One, Operation::ResumeCreation, deadline())
                .await;
            set_fixture_mode("normal");
            assert!(result.is_err());
            assert!(fs::read(&path).unwrap().eq(&bytes));
            if mode == "fail-before-write" {
                assert!(!fs::read(root.join(&database)).unwrap().eq(&original));
            } else {
                assert!(fs::read(root.join(&database)).unwrap().eq(&original));
            }
            wait_for_handle_release(fixture_handle(byte)).await;
            let Err(error) = LinuxEncryptedRepository::open(config).await else {
                panic!("failed recovery promoted custody");
            };
            assert_eq!(error.code(), "WB-LNX-023");
            wait_for_handle_release(fixture_handle(byte)).await;
            let retry = NativeProfileConfigurationV1::open(&path)
                .unwrap()
                .apply(ProfileSlotV1::One, Operation::ResumeCreation, deadline())
                .await;
            if mode == "fail-before-write" {
                assert!(retry.is_err());
            } else {
                drop(retry.unwrap());
            }
        }
    }

    #[tokio::test]
    async fn configured_pending_uncertain_promotion_never_initializes_or_publishes() {
        let Some(root) = private_root() else { return };
        if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref() != Some(OsStr::new("1"))
        {
            return;
        }
        for (index, mode) in ["fail-after-write", "corrupt-read"].into_iter().enumerate() {
            let byte = 228 + u8::try_from(index).unwrap();
            let database = format!("configured-pending-uncertain-{index}.db");
            let config = pending_database(&root, &database, byte).await;
            let bytes = document(&root, &database, byte, "resume-initialization");
            let path = configuration(
                &root,
                &format!("configured-pending-uncertain-{index}"),
                &bytes,
            );
            let owner = NativeProfileConfigurationV1::open(&path).unwrap();
            set_fixture_mode(mode);
            let result = owner
                .apply(ProfileSlotV1::One, Operation::ResumeCreation, deadline())
                .await;
            set_fixture_mode("normal");
            assert!(result.is_err());
            assert!(fs::read(&path).unwrap().eq(&bytes));
            wait_for_handle_release(fixture_handle(byte)).await;
            // A sent write is not rolled back by an error or failed readback.
            // The fixture's corrupt-read changes wrapping material on reads;
            // its ready root is retained as uncertainty, not accepted custody.
            let mut repository = LinuxEncryptedRepository::open(config).await.unwrap();
            assert_eq!(repository.anchor().generation().get(), 1);
            repository
                .with_endpoint_wrapping_keys(repository.anchor(), |model, _| {
                    assert!(
                        model.identity_state().is_none()
                            && model.identity_history_state().is_none()
                    );
                })
                .await
                .unwrap();
            drop(repository);
            wait_for_handle_release(fixture_handle(byte)).await;
            let reconciled = fs::read(root.join(&database)).unwrap();
            // Neither explicit pending resume nor identity reconciliation can
            // turn this ready-but-empty outcome into a successful endpoint.
            for operation in [Operation::ResumeCreation, Operation::ReconcileIdentity] {
                assert!(
                    NativeProfileConfigurationV1::open(&path)
                        .unwrap()
                        .apply(ProfileSlotV1::One, operation, deadline())
                        .await
                        .is_err()
                );
                assert!(fs::read(&path).unwrap().eq(&bytes));
                assert!(fs::read(root.join(&database)).unwrap().eq(&reconciled));
                wait_for_handle_release(fixture_handle(byte)).await;
            }
        }
    }

    #[tokio::test]
    async fn owned_configuration_creates_then_persists_only_open_existing_intent() {
        let Some(root) = private_root() else { return };
        let database = "configured-genesis.db";
        let before = document(&root, database, 211, "create-new");
        let path = configuration(&root, "configured-genesis", &before);
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        assert!(NativeProfileConfigurationV1::open(&path).is_err());
        let owner = owner
            .apply(ProfileSlotV1::One, Operation::CreateNew, deadline())
            .await
            .unwrap();
        assert!(
            fs::read(&path)
                .unwrap()
                .eq(&document(&root, database, 211, "open-existing"))
        );
        let config = config(
            &root.join(database),
            SecretStoreHandle::from_opaque_bytes(fixture_handle(211)).unwrap(),
        );
        // No cleanup delay: success already authenticated and retired native storage.
        let fingerprint = history_commitment(config.clone()).await;
        drop(owner);
        wait_for_handle_release(fixture_handle(211)).await; // The separate observation session.
        let reopened = NativeProfileConfigurationV1::open(&path).unwrap();
        assert!(
            reopened
                .apply(ProfileSlotV1::One, Operation::CreateNew, deadline())
                .await
                .is_err()
        );
        assert!(
            fs::read(&path)
                .unwrap()
                .eq(&document(&root, database, 211, "open-existing"))
        );
        assert!(history_commitment(config).await.eq(&fingerprint));
    }

    #[tokio::test]
    async fn owned_configuration_reconciles_existing_identity_without_repeating_genesis() {
        let Some(root) = private_root() else { return };
        let database = "configured-reconcile.db";
        let (_, config, registry) = fixture(&root, database, 212);
        let returned =
            create_native_profile_v1(registry.attach().unwrap(), ProfileSlotV1::One, deadline())
                .await
                .unwrap();
        let before = history_commitment(config.clone()).await;
        drop(returned);
        drop(registry);
        wait_for_handle_release(fixture_handle(212)).await;
        let bytes = document(&root, database, 212, "resume-initialization");
        let path = configuration(&root, "configured-reconcile", &bytes);
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        let owner = owner
            .apply(ProfileSlotV1::One, Operation::ReconcileIdentity, deadline())
            .await
            .unwrap();
        assert!(
            fs::read(&path)
                .unwrap()
                .eq(&document(&root, database, 212, "open-existing"))
        );
        assert!(history_commitment(config.clone()).await.eq(&before));
        drop(owner);
        wait_for_handle_release(fixture_handle(212)).await;
        let repository = LinuxEncryptedRepository::open(config).await.unwrap();
        assert_eq!(repository.anchor().generation().get(), 2);
    }

    #[tokio::test]
    async fn owned_configuration_requires_explicit_empty_initialization_not_reconciliation() {
        let Some(root) = private_root() else { return };
        let database = "configured-empty.db";
        let (_, config, registry) = fixture(&root, database, 213);
        let empty = empty_owner(&registry).await;
        drop(empty);
        drop(registry);
        let bytes = document(&root, database, 213, "resume-initialization");
        let path = configuration(&root, "configured-empty", &bytes);
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        assert!(
            owner
                .apply(ProfileSlotV1::One, Operation::ReconcileIdentity, deadline())
                .await
                .is_err()
        );
        assert!(fs::read(&path).unwrap().eq(&bytes));
        wait_for_handle_release(fixture_handle(213)).await;
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        let owner = owner
            .apply(ProfileSlotV1::One, Operation::InitializeReady, deadline())
            .await
            .unwrap();
        assert!(
            fs::read(&path)
                .unwrap()
                .eq(&document(&root, database, 213, "open-existing"))
        );
        let repository = LinuxEncryptedRepository::open(config).await.unwrap();
        assert_eq!(repository.anchor().generation().get(), 2);
        drop(repository);
        drop(owner);
    }

    #[tokio::test]
    async fn cancelled_configured_creation_keeps_recovery_intent_and_never_retries() {
        let Some(root) = private_root() else { return };
        let database = "configured-cancelled.db";
        let bytes = document(&root, database, 214, "create-new");
        let path = configuration(&root, "configured-cancelled", &bytes);
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        let mut operation =
            Box::pin(owner.apply(ProfileSlotV1::One, Operation::CreateNew, deadline()));
        let pending = poll_fn(|cx| Poll::Ready(operation.as_mut().poll(cx).is_pending())).await;
        assert!(
            pending,
            "native configured creation must yield before cancellation"
        );
        assert!(fs::read(&path).unwrap().eq(&document(
            &root,
            database,
            214,
            "resume-initialization"
        )));
        drop(operation);
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        assert!(
            owner
                .apply(ProfileSlotV1::One, Operation::CreateNew, deadline())
                .await
                .is_err()
        );
        assert!(fs::read(&path).unwrap().eq(&document(
            &root,
            database,
            214,
            "resume-initialization"
        )));
    }

    #[tokio::test]
    async fn configuration_edit_during_native_work_never_gets_overwritten_or_promoted() {
        let Some(root) = private_root() else { return };
        let database = "configured-edited.db";
        let path = configuration(
            &root,
            "configured-edited",
            &document(&root, database, 215, "create-new"),
        );
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        let mut operation =
            Box::pin(owner.apply(ProfileSlotV1::One, Operation::CreateNew, deadline()));
        assert!(poll_fn(|cx| Poll::Ready(operation.as_mut().poll(cx).is_pending())).await);
        let changed = String::from_utf8(document(&root, database, 215, "resume-initialization"))
            .unwrap()
            .replace("idle_seconds=300", "idle_seconds=301")
            .into_bytes();
        // An explicit synthetic non-cooperating editor, not an admitted writer.
        fs::write(&path, &changed).unwrap();
        assert!(operation.await.is_err());
        assert!(fs::read(&path).unwrap().eq(&changed));
        wait_for_handle_release(fixture_handle(215)).await;
        // The completed identity was retained despite refused configuration publication.
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        let owner = owner
            .apply(ProfileSlotV1::One, Operation::ReconcileIdentity, deadline())
            .await
            .unwrap();
        assert!(
            fs::read(&path).unwrap().eq(&String::from_utf8(changed)
                .unwrap()
                .replace("slot1=resume-initialization:", "slot1=open-existing:")
                .into_bytes())
        );
        drop(owner);
    }

    #[tokio::test]
    async fn configured_custody_loss_keeps_resume_document_without_replacement_keys() {
        let Some(root) = private_root() else { return };
        if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref() != Some(OsStr::new("1"))
        {
            return;
        }
        for (index, mode) in ["locked", "missing", "duplicate", "corrupt-read"]
            .into_iter()
            .enumerate()
        {
            let byte = 216 + u8::try_from(index).unwrap();
            let database = format!("configured-custody-{index}.db");
            let (_, config, registry) = fixture(&root, &database, byte);
            let returned = create_native_profile_v1(
                registry.attach().unwrap(),
                ProfileSlotV1::One,
                deadline(),
            )
            .await
            .unwrap();
            let before = history_commitment(config.clone()).await;
            drop(returned);
            drop(registry);
            wait_for_handle_release(fixture_handle(byte)).await;
            let bytes = document(&root, &database, byte, "resume-initialization");
            let path = configuration(&root, &format!("configured-custody-{index}"), &bytes);
            let owner = NativeProfileConfigurationV1::open(&path).unwrap();
            set_fixture_mode(mode);
            let result = owner
                .apply(ProfileSlotV1::One, Operation::ReconcileIdentity, deadline())
                .await;
            set_fixture_mode("normal");
            assert!(result.is_err());
            assert!(fs::read(&path).unwrap().eq(&bytes));
            wait_for_handle_release(fixture_handle(byte)).await;
            assert!(history_commitment(config).await.eq(&before));
            wait_for_handle_release(fixture_handle(byte)).await;
        }
    }

    #[tokio::test]
    #[ignore = "explicit exact owned child in the private custody harness only"]
    async fn owned_configuration_completion_worker() {
        let root = private_root().expect("private configured worker context required");
        let directory = root.join(COMPLETED_DIRECTORY);
        assert!(owned_directory(
            &directory,
            rustix::process::geteuid().as_raw()
        ));
        let path = configuration(
            &directory,
            "configuration",
            &document(&root, COMPLETED_DATABASE, 220, "create-new"),
        );
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        let owner = owner
            .apply(ProfileSlotV1::One, Operation::CreateNew, deadline())
            .await
            .unwrap();
        let config = config(
            &root.join(COMPLETED_DATABASE),
            SecretStoreHandle::from_opaque_bytes(fixture_handle(220)).unwrap(),
        );
        let commitment = history_commitment(config).await;
        wait_for_handle_release(fixture_handle(220)).await;
        let mut marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(directory.join("ready"))
            .unwrap();
        marker.write_all(&commitment).unwrap();
        marker.sync_all().unwrap();
        drop(marker);
        // Retain the real configuration writer lock while the parent interrupts
        // us, after durable publication but before any caller acknowledgement.
        let _retained = owner;
        loop {
            std::thread::park();
        }
    }

    #[tokio::test]
    async fn actual_process_loss_after_publication_retains_identity_and_releases_writer_lock() {
        let Some(root) = private_root() else { return };
        let directory = root.join(COMPLETED_DIRECTORY);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .env_clear()
            .args(["--ignored", "--exact", COMPLETED_WORKER, "--test-threads=1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for variable in [
            "PATH",
            "DBUS_SESSION_BUS_ADDRESS",
            "XDG_DATA_HOME",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_STATE_HOME",
            "XDG_RUNTIME_DIR",
            "WOBBEGONG_RUN_NATIVE_CUSTODY_TEST",
            "WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST",
            "WOBBEGONG_NATIVE_TEST_ROOT",
            "WOBBEGONG_NATIVE_CUSTODY_FIXTURE",
        ] {
            if let Some(value) = std::env::var_os(variable) {
                command.env(variable, value);
            }
        }
        command.env("LANG", "C.UTF-8").env("LC_ALL", "C.UTF-8");
        let mut worker = OutcomeChild(command.spawn().unwrap());
        let until = Instant::now() + Duration::from_secs(40);
        let expected = loop {
            assert!(
                worker.0.try_wait().unwrap().is_none(),
                "owned configured worker exited before checkpoint"
            );
            if let Some(commitment) = read_outcome_commitment(&directory.join("ready")) {
                break commitment;
            }
            assert!(
                Instant::now() < until,
                "owned configured worker checkpoint deadline expired"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let path = directory.join("configuration");
        let completed = document(&root, COMPLETED_DATABASE, 220, "open-existing");
        assert!(fs::read(&path).unwrap().eq(&completed));
        // This is an actual separate-process advisory-lock conflict, not a model.
        assert!(NativeProfileConfigurationV1::open(&path).is_err());
        let status = worker
            .stop_and_reap()
            .expect("owned configured worker cleanup unconfirmed");
        assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
        assert!(worker.0.try_wait().unwrap().is_some());
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        assert!(
            owner
                .apply(ProfileSlotV1::One, Operation::CreateNew, deadline())
                .await
                .is_err()
        );
        assert!(fs::read(&path).unwrap().eq(&completed));
        let config = config(
            &root.join(COMPLETED_DATABASE),
            SecretStoreHandle::from_opaque_bytes(fixture_handle(220)).unwrap(),
        );
        assert!(history_commitment(config).await.eq(&expected));
        wait_for_handle_release(fixture_handle(220)).await;
    }
}
