//! Native custody plus synthetic, connection-local SQL failures. No disk claim.
use super::super::finalization_tests::{
    CUTS, Cut, FAILURES, Failure, assert_erasure_model, assert_pending, assert_redacted,
    content_mutation, erase_mutation, install_failure, retained_rows, transaction,
};
use super::*;

async fn assert_fenced(repository: &mut Backend, expected: EvidenceAnchor) {
    assert!(repository.fenced);
    assert_eq!(repository.anchor(), expected);
    assert_eq!(
        repository.contract_model().err().unwrap().code(),
        "WB-LNX-017"
    );
    assert_eq!(
        repository
            .read_sealed(expected.generation())
            .err()
            .unwrap()
            .code(),
        "WB-LNX-017"
    );
    let mut called = false;
    assert_eq!(
        repository
            .with_endpoint_wrapping_keys(expected, |_, _| {
                called = true;
            })
            .await
            .err()
            .unwrap()
            .code(),
        "WB-LNX-017"
    );
    assert!(!called);
    assert_eq!(
        repository
            .verify_secure_state(expected)
            .await
            .err()
            .unwrap()
            .code(),
        "WB-LNX-017"
    );
    let sealed = SealedState::from_sealed_bytes(b"synthetic-never-retried").unwrap();
    assert_eq!(
        repository
            .commit(expected, &sealed)
            .await
            .err()
            .unwrap()
            .code(),
        "WB-LNX-017"
    );
    assert_eq!(
        repository
            .commit_transaction(expected, transaction(expected, content_mutation()))
            .await
            .err()
            .unwrap()
            .code(),
        "WB-LNX-017"
    );
}

// Compare the whole custody record except the one authorized anchor advance;
// do not render key bytes or key-derived fingerprints if this comparison fails.
async fn advanced_root(handle: SecretStoreHandle, prior: &RootRecord) -> RootRecord {
    let mut root = read_root(handle).await.unwrap();
    assert_eq!(
        root.anchor.generation().get(),
        prior.anchor.generation().get() + 1
    );
    assert_eq!(root.anchor.writer_epoch(), prior.anchor.writer_epoch());
    assert_ne!(root.anchor.tip(), prior.anchor.tip());
    let advanced = root.anchor;
    root.anchor = prior.anchor;
    assert!(
        root.fingerprint().unwrap() == prior.fingerprint().unwrap(),
        "synthetic custody changed"
    );
    root.anchor = advanced;
    root
}

async fn reopen(config: NativeRepositoryConfig, root: &RootRecord) -> Backend {
    wait_for_handle_release(config.secret_handle()).await;
    let mut repository = Backend::open(config).await.unwrap();
    assert_eq!(repository.anchor(), root.anchor);
    assert_eq!(
        repository.recovery_status(),
        RecoveryStatus::FinalizedAnchoredCommit
    );
    repository.verify_secure_state(root.anchor).await.unwrap();
    assert!(
        repository.root_fingerprint == root.fingerprint().unwrap(),
        "synthetic custody changed on reopen"
    );
    let triggers: u32 = repository
        .connection
        .query_row(
            "SELECT (SELECT COUNT(*) FROM main.sqlite_schema WHERE type = 'trigger') +
                (SELECT COUNT(*) FROM temp.sqlite_schema WHERE type = 'trigger')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(triggers, 0);
    repository
}

async fn structured_case(directory: &Path, index: usize, cut: Cut, failure: Failure, erase: bool) {
    let config = NativeRepositoryConfig::new(
        directory.join(format!("finalization-structured-{index}.db")),
        SecretStoreHandle::generate().unwrap(),
        profile(),
    )
    .unwrap();
    let mut repository = Backend::create_custodied(config.clone()).await.unwrap();
    if erase {
        let expected = repository.anchor();
        repository
            .commit_transaction(expected, transaction(expected, content_mutation()))
            .await
            .unwrap();
    }
    let original = read_root(config.secret_handle()).await.unwrap();
    let prior_rows = retained_rows(&repository.connection);
    let mutation = if erase {
        erase_mutation()
    } else {
        content_mutation()
    };
    let change = transaction(original.anchor, mutation);
    let mut expected_model = repository.contract_model().unwrap().clone();
    let expected_anchor =
        evidence_anchor(expected_model.transact(change.clone()).unwrap().anchor());
    let expected_snapshot = encode_snapshot_v1(&expected_model).unwrap();
    install_failure(&repository.connection, cut, failure);
    let error = repository
        .commit_transaction(original.anchor, change)
        .await
        .err()
        .unwrap();
    assert_redacted(error, "WB-LNX-016");
    let root = advanced_root(config.secret_handle(), &original).await;
    assert_eq!(root.anchor, expected_anchor);
    assert_pending(
        &repository.connection,
        &root.anchor_key,
        original.anchor,
        root.anchor,
    );
    let pending_rows = retained_rows(&repository.connection);
    assert_eq!(pending_rows.len(), prior_rows.len() + 1);
    assert!(
        pending_rows[..prior_rows.len()] == prior_rows,
        "synthetic prior snapshot changed"
    );
    assert!(
        pending_rows.last().unwrap().1 == expected_snapshot.as_bytes(),
        "synthetic pending snapshot changed"
    );
    assert_fenced(&mut repository, original.anchor).await;
    assert_pending(
        &repository.connection,
        &root.anchor_key,
        original.anchor,
        root.anchor,
    );
    assert!(
        retained_rows(&repository.connection) == pending_rows,
        "fenced operation changed synthetic rows"
    );
    drop(repository); // TEMP trigger removal is an ordinary connection close.
    let reopened = reopen(config.clone(), &root).await;
    assert_erasure_model(&reopened.connection, &root.anchor_key, root.anchor, erase);
    assert!(
        encode_snapshot_v1(reopened.contract_model().unwrap())
            .unwrap()
            .as_bytes()
            == expected_snapshot.as_bytes(),
        "synthetic restored snapshot changed"
    );
    let rows = retained_rows(&reopened.connection);
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0] == *pending_rows.last().unwrap(),
        "synthetic finalized snapshot changed"
    );
    drop(reopened);
    wait_for_handle_release(config.secret_handle()).await;
    let reopened = Backend::open(config).await.unwrap();
    assert_eq!(reopened.recovery_status(), RecoveryStatus::Clean);
    assert_eq!(reopened.anchor(), root.anchor);
}

async fn opaque_case(directory: &Path, index: usize, cut: Cut, failure: Failure) {
    let config = NativeRepositoryConfig::new(
        directory.join(format!("finalization-opaque-{index}.db")),
        SecretStoreHandle::generate().unwrap(),
        profile(),
    )
    .unwrap();
    let mut repository = Backend::create_custodied(config.clone()).await.unwrap();
    let original = read_root(config.secret_handle()).await.unwrap();
    let sealed = SealedState::from_sealed_bytes(b"synthetic-retained-opaque-finalization").unwrap();
    install_failure(&repository.connection, cut, failure);
    let failure = repository
        .commit(original.anchor, &sealed)
        .await
        .err()
        .unwrap();
    assert_redacted(failure, "WB-LNX-016");
    let root = advanced_root(config.secret_handle(), &original).await;
    assert_pending(
        &repository.connection,
        &root.anchor_key,
        original.anchor,
        root.anchor,
    );
    assert_fenced(&mut repository, original.anchor).await;
    drop(repository);
    let reopened = reopen(config.clone(), &root).await;
    assert!(
        reopened
            .read_sealed(root.anchor.generation())
            .unwrap()
            .unwrap()
            .as_bytes()
            == sealed.as_bytes(),
        "synthetic opaque bytes changed"
    );
    let rows: u32 = reopened
        .connection
        .query_row("SELECT COUNT(*) FROM sealed_commits", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
    drop(reopened);
    wait_for_handle_release(config.secret_handle()).await;
    let reopened = Backend::open(config).await.unwrap();
    assert_eq!(reopened.recovery_status(), RecoveryStatus::Clean);
    assert_eq!(reopened.anchor(), root.anchor);
}

#[tokio::test]
async fn live_finalization_failures_fence_and_reopen_exact_anchored_state() {
    let Some(directory) = crash_observation::private_root() else {
        return;
    };
    let mut index = 0;
    for cut in CUTS {
        for failure in FAILURES {
            structured_case(&directory, index, cut, failure, true).await;
            index += 1;
            if matches!(cut, Cut::BeforeMetadata | Cut::AfterMetadata) {
                structured_case(&directory, index, cut, failure, false).await;
                index += 1;
                opaque_case(&directory, index, cut, failure).await;
                index += 1;
            }
        }
    }
    assert_eq!(index, 24);
}
