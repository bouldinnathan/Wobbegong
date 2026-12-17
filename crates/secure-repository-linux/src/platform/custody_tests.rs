use super::*;

#[path = "migration_restart_tests.rs"]
mod migration_restart_tests;

#[path = "crash_observation.rs"]
mod crash_observation;

#[path = "finalization_native_tests.rs"]
mod finalization_native_tests;

#[path = "late_write_tests.rs"]
mod late_write_tests;

const CRASH_CUTS: [&str; 7] = [
    "root-pending",
    "database-reserved",
    "database-initialized",
    "root-ready",
    "commit-staged",
    "root-advanced",
    "commit-finalized",
];

// Compiled into this crate's test executable ONLY. A marker carries a fixed
// stage, never keys or contents. The parent kills the parked worker with SIGKILL.
pub(super) fn crash_cut(stage: &str) {
    use std::io::Write as _;
    if std::env::var_os("WOBBEGONG_NATIVE_CRASH_WORKER").as_deref()
        != Some(std::ffi::OsStr::new("1"))
        || std::env::var("WOBBEGONG_NATIVE_CRASH_CUT").ok().as_deref() != Some(stage)
    {
        return;
    }
    let directory = crash_observation::private_root().expect("private crash harness required");
    let index: usize = std::env::var("WOBBEGONG_NATIVE_CRASH_INDEX")
        .unwrap()
        .parse()
        .unwrap();
    assert!(index < CRASH_CUTS.len());
    assert!(CRASH_CUTS[index] == stage, "private worker stage mismatch");
    let marker = directory.join(format!("crash-ready-{index}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(marker)
        .unwrap();
    file.write_all(stage.as_bytes()).unwrap();
    file.sync_all().unwrap();
    loop {
        std::thread::park();
    }
}

#[test]
#[ignore = "private harness subprocess only"]
fn native_crash_worker() {
    assert!(
        std::env::var_os("WOBBEGONG_NATIVE_CRASH_WORKER").as_deref()
            == Some(std::ffi::OsStr::new("1")),
        "private crash worker opt-in required"
    );
    let directory = crash_observation::private_root().expect("private crash harness required");
    let index: usize = std::env::var("WOBBEGONG_NATIVE_CRASH_INDEX")
        .unwrap()
        .parse()
        .unwrap();
    assert!(index < CRASH_CUTS.len());
    assert!(
        std::env::var("WOBBEGONG_NATIVE_CRASH_CUT").ok().as_deref() == Some(CRASH_CUTS[index]),
        "private worker stage mismatch"
    );
    let handle =
        SecretStoreHandle::from_opaque_bytes([u8::try_from(index).unwrap() + 100; 32]).unwrap();
    let config = NativeRepositoryConfig::new(
        directory.join(format!("crash-{index}.db")),
        handle,
        profile(),
    )
    .unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            if index < 4 {
                let _repository = Backend::create_custodied(config).await.unwrap();
            } else {
                let mut repository = Backend::open(config).await.unwrap();
                let transaction = RepositoryTransaction::new_canonical(
                    profile(),
                    repository.anchor().as_store_anchor(),
                    vec![
                        wobbegong_secure_repository::RepositoryMutation::ConsumePrekey(
                            wobbegong_secure_repository::OpaqueStateHandle::from_opaque_bytes(
                                [99; 32],
                            )
                            .unwrap(),
                        ),
                    ],
                )
                .unwrap();
                repository
                    .commit_transaction(repository.anchor(), transaction)
                    .await
                    .unwrap();
            }
        });
    panic!("worker missed its exact crash cut");
}

#[tokio::test]
async fn live_sigkill_creation_and_commit_cuts_when_requested() {
    let Some(directory) = crash_observation::private_root() else {
        return;
    };
    for (index, cut) in CRASH_CUTS.iter().enumerate() {
        let marker = directory.join(format!("crash-ready-{index}"));
        assert!(
            crash_observation::marker_absent(&marker),
            "private crash marker already present"
        );
        let handle =
            SecretStoreHandle::from_opaque_bytes([u8::try_from(index).unwrap() + 100; 32]).unwrap();
        let config = NativeRepositoryConfig::new(
            directory.join(format!("crash-{index}.db")),
            handle,
            profile(),
        )
        .unwrap();
        if index >= 4 {
            drop(Backend::create_custodied(config.clone()).await.unwrap());
            wait_for_handle_release(handle).await;
        }
        let mut child = crash_observation::OwnedChild::new(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "platform::custody_tests::native_crash_worker",
                    "--ignored",
                    "--test-threads=1",
                ])
                .env("WOBBEGONG_NATIVE_CRASH_WORKER", "1")
                .env("WOBBEGONG_NATIVE_CRASH_CUT", cut)
                .env("WOBBEGONG_NATIVE_CRASH_INDEX", index.to_string())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        crash_observation::observe_and_kill(
            &mut child,
            &marker,
            cut.as_bytes(),
            fs::symlink_metadata(&directory).unwrap().uid(),
            Duration::from_secs(30),
        )
        .await
        .expect("private repository checkpoint SIGKILL not observed");
        wait_for_handle_release(handle).await;
        if index == 1 {
            assert!(Backend::resume_creation(config).await.is_err());
        } else if index < 3 {
            let resumed = Backend::resume_creation(config).await.unwrap();
            assert_eq!(resumed.anchor().generation().get(), 1);
        } else {
            let reopened = Backend::open(config).await.unwrap();
            assert_eq!(
                reopened.anchor().generation().get(),
                if index >= 5 { 2 } else { 1 }
            );
        }
    }
}

fn profile() -> RepositoryProfile {
    RepositoryProfile::new(1, 1).unwrap()
}

fn custody_root() -> RootRecord {
    let mut root = super::tests::consistent_root();
    root.lifecycle = RootLifecycle::Creating;
    root.wrapping_keys = Some(WrappingKeys(Zeroizing::new([[11; 32], [12; 32], [13; 32]])));
    root
}

#[test]
fn custodied_root_encoding_is_exact_bounded_and_legacy_disjoint() {
    let root = custody_root();
    let bytes = root.encode().unwrap();
    assert_eq!(bytes.len(), 257);
    assert_eq!(&bytes[..8], b"WBGSLX03");
    assert_eq!(&bytes[161..193], &[11; 32]);
    assert_eq!(&bytes[193..225], &[12; 32]);
    assert_eq!(&bytes[225..257], &[13; 32]);
    assert_eq!(RootRecord::decode(&bytes).unwrap().encode().unwrap(), bytes);
    for cut in 0..257 {
        assert!(RootRecord::decode(&bytes[..cut]).is_err());
    }
    let mut extended = bytes.to_vec();
    extended.push(0);
    assert!(RootRecord::decode(&extended).is_err());
    for magic in [ROOT_MAGIC, CREATION_ROOT_MAGIC] {
        let mut changed = bytes.to_vec();
        changed[..8].copy_from_slice(magic);
        assert!(RootRecord::decode(&changed).is_err());
    }
}

#[test]
fn all_five_key_roles_are_distinct_and_generated_without_caller_seeds() {
    let mut root = RootRecord::new_pending(Path::new("/synthetic/custody.db"), profile()).unwrap();
    root.wrapping_keys = Some(WrappingKeys::generate(&root).unwrap());
    let bytes = root.encode().unwrap();
    RootRecord::decode(&bytes).unwrap();
    for start in [161, 193, 225] {
        for replacement in [[0; 32], *root.database_key, *root.anchor_key] {
            let mut changed = bytes.to_vec();
            changed[start..start + 32].copy_from_slice(&replacement);
            assert!(RootRecord::decode(&changed).is_err());
        }
    }
    for pair in [(161, 193), (161, 225), (193, 225)] {
        let mut changed = bytes.to_vec();
        changed[pair.1..pair.1 + 32].copy_from_slice(&bytes[pair.0..pair.0 + 32]);
        assert!(RootRecord::decode(&changed).is_err());
    }
}

#[test]
fn custody_is_unchanged_by_creation_promotion_and_anchor_advancement() {
    let mut root = custody_root();
    let expected = root.encode().unwrap();
    let before = root.fingerprint().unwrap();
    root.lifecycle = RootLifecycle::Ready;
    validate_creation_promotion(&expected, &root).unwrap();
    assert_ne!(root.fingerprint().unwrap(), before);
    root.anchor = EvidenceAnchor::new(
        StoreGeneration::new(2).unwrap(),
        root.anchor.writer_epoch(),
        root.anchor.tip(),
    );
    let updated = RootRecord::decode(&root.encode().unwrap()).unwrap();
    assert_eq!(&updated.encode().unwrap()[161..], &expected[161..]);
    assert!(validate_creation_promotion(&expected, &updated).is_err());
}

#[test]
fn exact_root_observation_binds_every_encoded_field() {
    let root = custody_root();
    let bytes = root.encode().unwrap();
    let fingerprint = root.fingerprint().unwrap();
    for offset in 8..bytes.len() {
        let mut changed = bytes.to_vec();
        changed[offset] ^= 1;
        if let Ok(changed) = RootRecord::decode(&changed) {
            assert_ne!(changed.fingerprint().unwrap(), fingerprint);
        }
    }
}

#[test]
fn legacy_custody_is_never_inferred_or_generated_by_decoding() {
    let root = super::tests::consistent_root();
    let bytes = root.encode().unwrap();
    let decoded = RootRecord::decode(&bytes).unwrap();
    assert!(decoded.wrapping_keys.is_none());
    assert_eq!(decoded.encode().unwrap(), bytes);
    let mut root = custody_root();
    root.lifecycle = RootLifecycle::Legacy;
    assert!(root.encode().is_err());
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

pub(super) fn private_native_directory() -> Option<PathBuf> {
    crash_observation::private_root()
}

async fn fixture_mode(mode: &str) {
    let connection = zbus::Connection::session().await.unwrap();
    let proxy = zbus::Proxy::new(
        &connection,
        "org.freedesktop.secrets",
        "/org/freedesktop/secrets",
        "org.wobbegong.TestSecretService",
    )
    .await
    .unwrap();
    let _: () = proxy.call("SetMode", &(mode,)).await.unwrap();
}

// A dropped/killed client closes its socket, but the bus observes EOF later.
// This test-only barrier observes release; it never queues or retries creation.
pub(super) async fn wait_for_handle_release(handle: SecretStoreHandle) {
    let connection = zbus::Connection::session().await.unwrap();
    let proxy = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
    let name = format!(
        "org.wobbegong.Repository.h{}",
        encode_hex(&handle.as_bytes())
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !proxy
                .name_has_owner(name.as_str().try_into().unwrap())
                .await
                .unwrap()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("private handle release timed out");
}

#[tokio::test]
async fn live_handle_reservation_is_nonqueued_and_cross_path_when_requested() {
    let Some(directory) = native_directory() else {
        return;
    };
    let handle = SecretStoreHandle::generate().unwrap();
    let config =
        NativeRepositoryConfig::new(directory.join("custody-fence.db"), handle, profile()).unwrap();
    let mut repository = Backend::create_custodied(config.clone()).await.unwrap();
    let alternate =
        NativeRepositoryConfig::new(directory.join("custody-fence-other.db"), handle, profile())
            .unwrap();
    let Err(error) = Backend::create_custodied(alternate).await else {
        panic!("competing handle accepted");
    };
    assert_eq!(error.code(), "WB-LNX-004");
    let seen = repository
        .with_endpoint_wrapping_keys(repository.anchor(), |_, keys| {
            assert!(keys.iter().all(|value| **value != [0; 32]));
            // A failing assertion must never render the borrowed key bytes.
            assert!(!keys[0].eq(keys[1]));
            assert!(!keys[0].eq(keys[2]));
            assert!(!keys[1].eq(keys[2]));
            // Only a hash of random fixture key material, not raw keys, leaves the callback.
            <[u8; 32]>::from(Sha256::digest(keys[0]))
        })
        .await
        .unwrap();
    drop(repository);
    wait_for_handle_release(handle).await;
    let mut reopened = Backend::open(config).await.unwrap();
    let restored = reopened
        .with_endpoint_wrapping_keys(reopened.anchor(), |_, keys| {
            <[u8; 32]>::from(Sha256::digest(keys[0]))
        })
        .await
        .unwrap();
    assert_eq!(seen, restored);
}

#[tokio::test]
async fn fixture_cancel_after_sql_stage_fences_the_live_handle() {
    let Some(directory) = native_directory() else {
        return;
    };
    if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    let config = NativeRepositoryConfig::new(
        directory.join("custody-cancel.db"),
        SecretStoreHandle::generate().unwrap(),
        profile(),
    )
    .unwrap();
    let mut repository = Backend::create_custodied(config.clone()).await.unwrap();
    let expected = repository.anchor();
    fixture_mode("pause-write").await;
    let sealed = SealedState::from_sealed_bytes(b"sealed-cancellation-evidence").unwrap();
    let mut commit = Box::pin(repository.commit(expected, &sealed));
    let pending = async {
        let connection = zbus::Connection::session().await.unwrap();
        let proxy = zbus::Proxy::new(
            &connection,
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.wobbegong.TestSecretService",
        )
        .await
        .unwrap();
        loop {
            let count: u32 = proxy.call("PendingWrites", &()).await.unwrap();
            if count > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        _ = &mut commit => panic!("paused commit unexpectedly completed"),
        result = tokio::time::timeout(Duration::from_secs(15), pending) => result.unwrap(),
    }
    drop(commit);
    assert!(repository.fenced);
    assert!(repository.contract_model().is_err());
    fixture_mode("normal").await;
    drop(repository);
    wait_for_handle_release(config.secret_handle()).await;
    // Neither caller loss nor this fixture's later error response establishes
    // absence of an accepted external effect to a newly opened repository.
    let failure = Backend::open(config).await.err().unwrap();
    assert_eq!(failure.code(), ErrorKind::AmbiguousCommit.code());
}

#[tokio::test]
async fn live_replaced_missing_duplicate_and_legacy_custody_are_refused_when_requested() {
    let Some(directory) = native_directory() else {
        return;
    };
    for (name, change) in [
        ("custody-replaced.db", 0),
        ("custody-missing.db", 1),
        ("custody-duplicate.db", 2),
        ("custody-legacy.db", 3),
    ] {
        let handle = SecretStoreHandle::generate().unwrap();
        let config = NativeRepositoryConfig::new(directory.join(name), handle, profile()).unwrap();
        let mut repository = if change == 3 {
            Backend::create(config).await.unwrap()
        } else {
            Backend::create_custodied(config).await.unwrap()
        };
        let collection = encrypted_collection(ErrorStage::SecretServiceRead)
            .await
            .unwrap();
        let item = unique_item(
            collection
                .search_items(&secret_attributes(handle))
                .await
                .unwrap(),
            ErrorStage::SecretServiceRead,
        )
        .unwrap();
        if change == 0 {
            let mut root = read_root(handle).await.unwrap();
            root.wrapping_keys.as_mut().unwrap().0[0] = [88; 32];
            item.set_secret(Secret::blob(root.encode().unwrap().as_slice()))
                .await
                .unwrap();
        } else if change == 1 {
            item.delete(None).await.unwrap();
        } else if change == 2 {
            let secret = item.secret().await.unwrap();
            collection
                .create_item(
                    SECRET_LABEL,
                    &secret_attributes(handle),
                    secret,
                    false,
                    None,
                )
                .await
                .unwrap();
        }
        let mut invoked = false;
        assert!(
            repository
                .with_endpoint_wrapping_keys(repository.anchor(), |_, _| {
                    invoked = true;
                })
                .await
                .is_err()
        );
        assert!(!invoked);
        if change != 3 {
            assert!(repository.contract_model().is_err());
        }
    }
}

#[tokio::test]
async fn fixture_refusal_and_ambiguous_commit_reconcile_without_key_replacement() {
    let Some(directory) = native_directory() else {
        return;
    };
    if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    for (index, mode) in [
        "locked",
        "unavailable",
        "fail-before-write",
        "fail-after-write",
    ]
    .iter()
    .enumerate()
    {
        let config = NativeRepositoryConfig::new(
            directory.join(format!("custody-fault-{index}.db")),
            SecretStoreHandle::generate().unwrap(),
            profile(),
        )
        .unwrap();
        let mut repository = Backend::create_custodied(config.clone()).await.unwrap();
        let original = repository.anchor();
        fixture_mode(mode).await;
        let sealed = SealedState::from_sealed_bytes(b"sealed-fixture-state").unwrap();
        assert!(repository.commit(original, &sealed).await.is_err());
        if mode.starts_with("fail-") {
            assert!(repository.read_sealed(original.generation()).is_err());
        }
        fixture_mode("normal").await;
        drop(repository);
        wait_for_handle_release(config.secret_handle()).await;
        if *mode == "fail-before-write" {
            let failure = Backend::open(config).await.err().unwrap();
            assert_eq!(failure.code(), ErrorKind::AmbiguousCommit.code());
            continue;
        }
        let mut reopened = Backend::open(config).await.unwrap();
        let expected_generation = if *mode == "fail-after-write" { 2 } else { 1 };
        assert_eq!(reopened.anchor().generation().get(), expected_generation);
        reopened
            .verify_secure_state(reopened.anchor())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn fixture_observed_service_owner_change_fences_before_key_callback() {
    let Some(directory) = native_directory() else {
        return;
    };
    if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    let handle = SecretStoreHandle::generate().unwrap();
    let config =
        NativeRepositoryConfig::new(directory.join("custody-owner-change.db"), handle, profile())
            .unwrap();
    let mut repository = Backend::create_custodied(config.clone()).await.unwrap();
    let original_anchor = repository.anchor();
    let original_root = repository.root_fingerprint;
    let connection = zbus::Connection::session().await.unwrap();
    let dbus = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
    let name = "org.freedesktop.secrets";
    let prior_owner = dbus.get_name_owner(name.try_into().unwrap()).await.unwrap();
    let control = zbus::Proxy::new(
        &connection,
        name,
        "/org/freedesktop/secrets",
        "org.wobbegong.TestSecretService",
    )
    .await
    .unwrap();
    let _: () = control.call("RotateOwner", &()).await.unwrap();
    let next_owner = dbus.get_name_owner(name.try_into().unwrap()).await.unwrap();
    assert_ne!(prior_owner, next_owner);
    let mut invoked = false;
    assert!(
        repository
            .with_endpoint_wrapping_keys(original_anchor, |_, _| {
                invoked = true;
            })
            .await
            .is_err()
    );
    assert!(!invoked);
    assert!(repository.fenced);
    assert!(repository.contract_model().is_err());
    assert!(
        repository
            .verify_secure_state(original_anchor)
            .await
            .is_err()
    );
    drop(repository);
    wait_for_handle_release(handle).await;
    let mut reopened = Backend::open(config).await.unwrap();
    assert_eq!(reopened.anchor(), original_anchor);
    assert!(reopened.root_fingerprint.eq(&original_root));
    reopened.verify_secure_state(original_anchor).await.unwrap();
}

#[tokio::test]
async fn live_sqlite_page_exhaustion_preserves_anchor_and_allows_exact_retry() {
    let Some(directory) = native_directory() else {
        return;
    };
    let handle = SecretStoreHandle::generate().unwrap();
    let config =
        NativeRepositoryConfig::new(directory.join("custody-page-full.db"), handle, profile())
            .unwrap();
    let mut repository = Backend::create_custodied(config.clone()).await.unwrap();
    let original_anchor = repository.anchor();
    let original_root = repository.root_fingerprint;
    let pages: u32 = repository
        .connection
        .pragma_query_value(None, "page_count", |row| row.get(0))
        .unwrap();
    repository
        .connection
        .pragma_update(None, "max_page_count", pages)
        .unwrap();
    let payload = vec![0x55; 256 * 1024];
    // Prove the bounded limit actually yields SQLITE_FULL, without filling the
    // host filesystem. SQLite may automatically roll back this transaction.
    {
        let transaction = repository.connection.transaction().unwrap();
        let failure = transaction
            .execute(
                "INSERT INTO sealed_commits (generation, sealed_state) VALUES (2, ?1)",
                params![&payload],
            )
            .unwrap_err();
        assert_eq!(
            failure.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
    }
    assert!(repository.connection.is_autocommit());
    let sealed = SealedState::from_sealed_bytes(&payload).unwrap();
    let failure = repository
        .commit(original_anchor, &sealed)
        .await
        .unwrap_err();
    assert_eq!(failure.code(), "WB-LNX-025");
    assert_eq!(failure.stage(), ErrorStage::Commit);
    assert!(!failure.retryable());
    assert_eq!(repository.anchor(), original_anchor);
    assert!(
        read_root(handle)
            .await
            .unwrap()
            .fingerprint()
            .unwrap()
            .eq(&original_root)
    );
    let rows: u32 = repository
        .connection
        .query_row("SELECT COUNT(*) FROM sealed_commits", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
    repository
        .verify_secure_state(original_anchor)
        .await
        .unwrap();
    repository
        .connection
        .pragma_update(None, "max_page_count", pages + 512)
        .unwrap();
    repository.commit(original_anchor, &sealed).await.unwrap();
    drop(repository);
    wait_for_handle_release(handle).await;
    let mut reopened = Backend::open(config).await.unwrap();
    assert_eq!(reopened.anchor().generation().get(), 2);
    reopened
        .verify_secure_state(reopened.anchor())
        .await
        .unwrap();
    assert!(
        reopened
            .read_sealed(reopened.anchor().generation())
            .unwrap()
            .unwrap()
            .as_bytes()
            .eq(&payload)
    );
}
