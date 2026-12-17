//! Real `SQLCipher` reader contention at COMMIT, not I/O or native custody proof.
use super::finalization_tests::{
    assert_erasure_model, assert_pending, content_mutation, erase_mutation, retained_rows,
    transaction,
};
use super::tests::{consistent_root, profile};
use super::*;
use std::os::unix::fs::DirBuilderExt;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wobbegong-commit-contention-{}",
            encode_hex(&random_nonzero::<16>(ErrorStage::Configure).unwrap())
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let fixture = Self(path.canonicalize().unwrap());
        drop(reserve_database(&fixture.path()).unwrap());
        fixture
    }

    fn path(&self) -> PathBuf {
        self.0.join("store.db")
    }

    fn open(&self, root: &RootRecord) -> Connection {
        let connection = open_keyed_connection(&self.path(), &root.database_key).unwrap();
        assert_eq!(
            connection
                .pragma_query_value(None, "busy_timeout", |row| row.get::<_, u32>(0))
                .unwrap(),
            0,
        );
        assert_eq!(
            connection
                .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
                .unwrap(),
            "delete",
        );
        connection
    }

    fn finish(self) {
        fs::remove_file(self.path()).unwrap();
        // A successfully returned/rolled-back transaction must leave no journal.
        assert!(!self.0.join("store.db-journal").exists());
        fs::remove_dir(&self.0).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Only exact files inside this test's successfully create-new directory.
        // This also cleans partial fixtures on assertion failure, without a
        // recursive delete or touching an ambient repository/keyring.
        for name in ["store.db-journal", "store.db"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

fn hold_reader(connection: &Connection) {
    connection.execute_batch("BEGIN DEFERRED").unwrap();
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM repository_metadata", [], |row| row
                .get::<_, u32>(0))
            .unwrap(),
        1,
    );
    assert!(!connection.is_autocommit());
}

fn assert_metadata_equal(connection: &Connection, before: &DatabaseMetadata) {
    let after = load_metadata(connection).unwrap();
    assert_eq!(after.profile, before.profile);
    assert_eq!(after.current, before.current);
    assert_eq!(after.phase, before.phase);
    assert!(
        after.current_mac == before.current_mac && after.prior == before.prior,
        "synthetic authenticated metadata changed"
    );
}

fn assert_commit_refusal(
    connection: &Connection,
    changes_before: u64,
    failure: LinuxStorageError,
    stage: ErrorStage,
) {
    // Each tested function performs exactly two successful row mutations, with
    // its metadata UPDATE last. COMMIT is then its only remaining SQL statement.
    // total_changes includes writes later rolled back; it is not a durable count.
    assert_eq!(connection.total_changes() - changes_before, 2);
    assert!(
        connection.is_autocommit(),
        "failed COMMIT did not roll back on drop"
    );
    assert_eq!(failure.code(), "WB-LNX-011");
    assert_eq!(failure.stage(), stage);
    assert!(!failure.retryable());
    assert!(std::error::Error::source(&failure).is_none());
    for rendered in [failure.to_string(), format!("{failure:?}")] {
        assert!(rendered.len() < 160);
        for forbidden in ["SQLITE_BUSY", "locked", "COMMIT", "store.db", "SELECT"] {
            assert!(!rendered.contains(forbidden));
        }
    }
}

fn assert_empty(connection: &Connection, root: &RootRecord) {
    verify_clean_metadata(
        &load_metadata(connection).unwrap(),
        profile(),
        &root.anchor_key,
        root.anchor,
    )
    .unwrap();
    let rows: u32 = connection.query_row(
        "SELECT (SELECT COUNT(*) FROM sealed_commits) + (SELECT COUNT(*) FROM structured_commits) + (SELECT COUNT(*) FROM structured_snapshots)",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(rows, 0);
    let HistoryMode::Empty(restored) =
        load_history(connection, profile(), &root.anchor_key, root.anchor).unwrap()
    else {
        panic!("failed staging changed synthetic empty mode");
    };
    let expected = empty_contract_model(profile(), root.anchor).unwrap();
    assert!(
        encode_snapshot_v1(&restored).unwrap().as_bytes()
            == encode_snapshot_v1(&expected).unwrap().as_bytes(),
        "synthetic empty snapshot differs"
    );
}

#[test]
fn reader_lock_causes_actual_sqlite_busy_at_commit_after_successful_update() {
    let fixture = Fixture::new();
    let root = consistent_root();
    let mut writer = fixture.open(&root);
    initialize_schema(&writer, profile(), &root).unwrap();
    let reader = fixture.open(&root);
    hold_reader(&reader);
    let before = load_metadata(&writer).unwrap();
    let total = writer.total_changes();
    let sql = writer
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(
        sql.execute(
            "UPDATE repository_metadata SET phase = phase WHERE singleton = 1",
            []
        )
        .unwrap(),
        1
    );
    let failure = sql.commit().unwrap_err();
    assert_eq!(
        failure.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy)
    );
    assert_eq!(writer.total_changes() - total, 1);
    assert!(writer.is_autocommit());
    assert_metadata_equal(&writer, &before);
    assert_metadata_equal(&reader, &before);
    drop(reader);
    let sql = writer
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(
        sql.execute(
            "UPDATE repository_metadata SET phase = phase WHERE singleton = 1",
            []
        )
        .unwrap(),
        1
    );
    sql.commit().unwrap();
    drop(writer);
    let reopened = fixture.open(&root);
    assert_empty(&reopened, &root);
    drop(reopened);
    fixture.finish();
}

fn stage_snapshot(
    connection: &mut Connection,
    root: &RootRecord,
    prior: EvidenceAnchor,
    next: EvidenceAnchor,
    snapshot: &[u8],
) -> Result<(), LinuxStorageError> {
    stage_structured_snapshot(
        connection,
        profile(),
        &root.anchor_key,
        prior,
        next,
        anchor_mac(&root.anchor_key, profile(), prior).unwrap(),
        anchor_mac(&root.anchor_key, profile(), next).unwrap(),
        snapshot,
    )
}

fn staging_case(structured: bool) {
    let fixture = Fixture::new();
    let root = consistent_root();
    let mut writer = fixture.open(&root);
    initialize_schema(&writer, profile(), &root).unwrap();
    let reader = fixture.open(&root);
    hold_reader(&reader);
    let before = load_metadata(&writer).unwrap();
    let mut model = empty_contract_model(profile(), root.anchor).unwrap();
    let sealed = SealedState::from_sealed_bytes(&[97; 64]).unwrap();
    let next = if structured {
        evidence_anchor(
            model
                .transact(transaction(root.anchor, content_mutation()))
                .unwrap()
                .anchor(),
        )
    } else {
        let generation = StoreGeneration::new(2).unwrap();
        EvidenceAnchor::new(
            generation,
            root.anchor.writer_epoch(),
            advance_tip(&root.anchor_key, root.anchor, generation, sealed.as_bytes()).unwrap(),
        )
    };
    let snapshot = encode_snapshot_v1(&model).unwrap();
    let stage = |connection: &mut Connection| {
        if structured {
            stage_snapshot(connection, &root, root.anchor, next, snapshot.as_bytes())
        } else {
            stage_opaque_commit(
                connection,
                profile(),
                &root.anchor_key,
                root.anchor,
                next,
                anchor_mac(&root.anchor_key, profile(), root.anchor).unwrap(),
                anchor_mac(&root.anchor_key, profile(), next).unwrap(),
                &sealed,
            )
        }
    };
    for _ in 0..2 {
        let changes = writer.total_changes();
        let failure = stage(&mut writer).unwrap_err();
        assert_commit_refusal(&writer, changes, failure, ErrorStage::Commit);
        assert_metadata_equal(&writer, &before);
        assert_metadata_equal(&reader, &before);
        assert_empty(&writer, &root);
        assert_empty(&reader, &root);
    }
    drop(reader);
    drop(writer);
    let mut reopened = fixture.open(&root);
    assert_empty(&reopened, &root);
    stage(&mut reopened).unwrap();
    let metadata = load_metadata(&reopened).unwrap();
    let (anchor, status) =
        reconcile(&mut reopened, &metadata, next, profile(), &root.anchor_key).unwrap();
    assert_eq!(anchor, next);
    assert_eq!(status, RecoveryStatus::FinalizedAnchoredCommit);
    drop(reopened);
    let final_open = fixture.open(&root);
    verify_clean_metadata(
        &load_metadata(&final_open).unwrap(),
        profile(),
        &root.anchor_key,
        next,
    )
    .unwrap();
    if structured {
        let HistoryMode::Structured(restored) =
            load_history(&final_open, profile(), &root.anchor_key, next).unwrap()
        else {
            panic!("finalized synthetic snapshot is missing");
        };
        assert!(
            encode_snapshot_v1(&restored).unwrap().as_bytes() == snapshot.as_bytes(),
            "finalized synthetic snapshot differs"
        );
    } else {
        assert!(matches!(
            load_history(&final_open, profile(), &root.anchor_key, next).unwrap(),
            HistoryMode::Opaque
        ));
        let restored: Vec<u8> = final_open
            .query_row(
                "SELECT sealed_state FROM sealed_commits WHERE generation = 2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            restored == sealed.as_bytes(),
            "finalized synthetic opaque bytes differ"
        );
    }
    drop(final_open);
    fixture.finish();
}

#[test]
fn structured_staging_commit_refusal_rolls_back_and_reopens_for_exact_retry() {
    staging_case(true);
}

#[test]
fn opaque_staging_commit_refusal_rolls_back_and_reopens_for_exact_retry() {
    staging_case(false);
}

fn prepare_erasure(writer: &mut Connection, root: &RootRecord) -> (EvidenceAnchor, EvidenceAnchor) {
    let mut model = empty_contract_model(profile(), root.anchor).unwrap();
    let prior = evidence_anchor(
        model
            .transact(transaction(root.anchor, content_mutation()))
            .unwrap()
            .anchor(),
    );
    stage_snapshot(
        writer,
        root,
        root.anchor,
        prior,
        encode_snapshot_v1(&model).unwrap().as_bytes(),
    )
    .unwrap();
    finalize_pending(writer, prior).unwrap();
    let next = evidence_anchor(
        model
            .transact(transaction(prior, erase_mutation()))
            .unwrap()
            .anchor(),
    );
    stage_snapshot(
        writer,
        root,
        prior,
        next,
        encode_snapshot_v1(&model).unwrap().as_bytes(),
    )
    .unwrap();
    (prior, next)
}

fn reconciliation_case(external_is_next: bool) {
    let fixture = Fixture::new();
    let root = consistent_root();
    let mut writer = fixture.open(&root);
    initialize_schema(&writer, profile(), &root).unwrap();
    let (prior, next) = prepare_erasure(&mut writer, &root);
    let before = load_metadata(&writer).unwrap();
    let rows = retained_rows(&writer);
    assert_eq!(rows.len(), 2);
    let reader = fixture.open(&root);
    hold_reader(&reader);
    let external = if external_is_next { next } else { prior };
    for _ in 0..2 {
        let changes = writer.total_changes();
        let metadata = load_metadata(&writer).unwrap();
        let failure = reconcile(
            &mut writer,
            &metadata,
            external,
            profile(),
            &root.anchor_key,
        )
        .unwrap_err();
        assert_commit_refusal(&writer, changes, failure, ErrorStage::AnchorReconcile);
        assert_pending(&writer, &root.anchor_key, prior, next);
        assert_metadata_equal(&writer, &before);
        assert_metadata_equal(&reader, &before);
        assert!(
            retained_rows(&writer) == rows && retained_rows(&reader) == rows,
            "failed COMMIT lost retained synthetic rows"
        );
        assert_erasure_model(&writer, &root.anchor_key, next, true);
    }
    drop(reader);
    drop(writer);
    let mut reopened = fixture.open(&root);
    assert_pending(&reopened, &root.anchor_key, prior, next);
    assert!(
        retained_rows(&reopened) == rows,
        "reopen changed pending synthetic rows"
    );
    let metadata = load_metadata(&reopened).unwrap();
    let (anchor, status) = reconcile(
        &mut reopened,
        &metadata,
        external,
        profile(),
        &root.anchor_key,
    )
    .unwrap();
    assert_eq!(anchor, external);
    assert_eq!(
        status,
        if external_is_next {
            RecoveryStatus::FinalizedAnchoredCommit
        } else {
            RecoveryStatus::RolledBackUnanchoredCommit
        }
    );
    drop(reopened);
    let final_open = fixture.open(&root);
    verify_clean_metadata(
        &load_metadata(&final_open).unwrap(),
        profile(),
        &root.anchor_key,
        external,
    )
    .unwrap();
    assert_erasure_model(&final_open, &root.anchor_key, external, external_is_next);
    let final_rows = retained_rows(&final_open);
    assert_eq!(final_rows.len(), 1);
    let expected = &rows[usize::from(external_is_next)];
    assert!(
        final_rows[0] == *expected,
        "reconciliation changed the retained synthetic snapshot"
    );
    drop(final_open);
    fixture.finish();
}

#[test]
fn anchored_finalization_commit_refusal_preserves_pending_erasure_across_reopen() {
    reconciliation_case(true);
}

#[test]
fn unanchored_rollback_commit_refusal_preserves_both_snapshots_across_reopen() {
    reconciliation_case(false);
}
