//! Real encrypted fixture writes outlive the vanished original caller.
use super::*;
use wobbegong_secure_repository::{OpaqueStateHandle, RepositoryMutation};

fn fixture_directory() -> Option<PathBuf> {
    native_directory().filter(|_| {
        std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref()
            == Some(std::ffi::OsStr::new("1"))
    })
}

async fn controls() -> zbus::Proxy<'static> {
    let connection = zbus::Connection::session().await.unwrap();
    zbus::Proxy::new(
        &connection,
        "org.freedesktop.secrets",
        "/org/freedesktop/secrets",
        "org.wobbegong.TestSecretService",
    )
    .await
    .unwrap()
}

fn claim(anchor: StoreAnchor) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(
        profile(),
        anchor,
        vec![RepositoryMutation::ClaimReplay(
            OpaqueStateHandle::from_opaque_bytes([17; 32]).unwrap(),
        )],
    )
    .unwrap()
}

async fn commit_candidate(
    repository: &mut Backend,
    original: EvidenceAnchor,
    structured: bool,
) -> Result<(), LinuxStorageError> {
    if structured {
        repository
            .commit_transaction(original, claim(original.as_store_anchor()))
            .await?;
    } else {
        let sealed = SealedState::from_sealed_bytes(b"synthetic-late-write").unwrap();
        repository.commit(original, &sealed).await?;
    }
    Ok(())
}

async fn late_state(proxy: &zbus::Proxy<'_>, generation: u32, wanted: u32) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let phase: u32 = proxy.call("LateWriteState", &(generation,)).await.unwrap();
            if phase == wanted {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("bounded late-write fixture observation");
}

#[tokio::test]
async fn fixture_late_write_cannot_follow_an_accepted_rollback_reopen() {
    let Some(directory) = fixture_directory() else {
        return;
    };
    for structured in [false, true] {
        interrupted_commit(&directory, structured).await;
    }
}

async fn interrupted_commit(directory: &Path, structured: bool) {
    let config = NativeRepositoryConfig::new(
        directory.join(if structured {
            "custody-late-structured.db"
        } else {
            "custody-late-write.db"
        }),
        SecretStoreHandle::generate().unwrap(),
        profile(),
    )
    .unwrap();
    let mut repository = Backend::create_custodied(config.clone()).await.unwrap();
    let original = repository.anchor();
    let proxy = controls().await;
    let generation: u32 = proxy.call("ArmLateWrite", &()).await.unwrap();
    let mut commit = Box::pin(commit_candidate(&mut repository, original, structured));
    tokio::select! {
        _ = &mut commit => panic!("delayed fixture commit unexpectedly completed"),
        () = late_state(&proxy, generation, 2) => (),
    }
    drop(commit);
    assert!(repository.fenced);
    drop(repository);
    wait_for_handle_release(config.secret_handle()).await;
    late_state(&proxy, generation, 3).await;
    // The original caller is gone and both writer reservations are available.
    // The service still owns an accepted write, which must not be classified as
    // an unapplied operation merely because its effect is not visible yet.
    let reopened = Backend::open(config.clone()).await;
    let prematurely_reopened = reopened.is_ok();
    drop(reopened);
    wait_for_handle_release(config.secret_handle()).await;
    let _: () = proxy
        .call("ReleaseLateWrite", &(generation,))
        .await
        .unwrap();
    late_state(&proxy, generation, 4).await;
    assert!(
        !prematurely_reopened,
        "unresolved external write was accepted as a rollback reopen"
    );
    let mut reconciled = Backend::open(config).await.unwrap();
    assert_eq!(
        reconciled.anchor().generation().get(),
        original.generation().get() + 1
    );
    reconciled
        .verify_secure_state(reconciled.anchor())
        .await
        .unwrap();
    if structured {
        let mut model = reconciled.contract_model().unwrap().clone();
        assert!(
            model.transact(claim(model.anchor())).is_err(),
            "exact persisted replay claim was lost"
        );
    } else {
        assert!(
            reconciled
                .read_sealed(reconciled.anchor().generation())
                .unwrap()
                .unwrap()
                .as_bytes()
                .eq(b"synthetic-late-write")
        );
    }
}

#[tokio::test]
async fn fixture_late_creation_promotion_cannot_be_replayed_after_caller_loss() {
    let Some(directory) = fixture_directory() else {
        return;
    };
    let config = NativeRepositoryConfig::new(
        directory.join("custody-late-promotion.db"),
        SecretStoreHandle::generate().unwrap(),
        profile(),
    )
    .unwrap();
    let proxy = controls().await;
    let generation: u32 = proxy.call("ArmLateWrite", &()).await.unwrap();
    let mut creation = Box::pin(Backend::create_custodied(config.clone()));
    tokio::select! {
        _ = &mut creation => panic!("delayed fixture promotion unexpectedly completed"),
        () = late_state(&proxy, generation, 2) => (),
    }
    let mut root = read_root(config.secret_handle()).await.unwrap();
    root.lifecycle = RootLifecycle::Ready;
    let expected_fingerprint = root.fingerprint().unwrap();
    drop(root);
    drop(creation);
    wait_for_handle_release(config.secret_handle()).await;
    late_state(&proxy, generation, 3).await;
    assert!(Backend::resume_creation(config.clone()).await.is_err());
    wait_for_handle_release(config.secret_handle()).await;
    assert!(Backend::open(config.clone()).await.is_err());
    wait_for_handle_release(config.secret_handle()).await;
    let _: () = proxy
        .call("ReleaseLateWrite", &(generation,))
        .await
        .unwrap();
    let mut reconciled = Backend::open(config).await.unwrap();
    assert_eq!(reconciled.anchor().generation().get(), INITIAL_GENERATION);
    assert!(
        reconciled.root_fingerprint == expected_fingerprint,
        "promotion changed retained custody"
    );
    reconciled
        .verify_secure_state(reconciled.anchor())
        .await
        .unwrap();
}
