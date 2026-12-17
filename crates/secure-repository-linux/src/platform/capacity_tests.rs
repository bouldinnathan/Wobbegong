//! Local `SQLCipher` staging tests; no Secret Service or endpoint acceptance claim.
use super::tests::{consistent_root, profile};
use super::*;
use rusqlite::{Error as SqlError, ffi};
use wobbegong_secure_repository::{EncryptedContentRecord, OpaqueStateHandle, RepositoryMutation};

fn assert_diagnostic(value: SqlError, expected: &str) {
    let mapped = map_sql_staging_error(value);
    assert_eq!(mapped.code(), expected);
    assert_eq!(mapped.stage(), ErrorStage::Commit);
    assert!(!mapped.retryable());
    assert!(std::error::Error::source(&mapped).is_none());
    for rendered in [format!("{mapped:?}"), mapped.to_string()] {
        assert!(rendered.len() < 160);
        for forbidden in ["SQLITE_FULL", "/private/", "secret=", "SELECT", "PRAGMA"] {
            assert!(!rendered.contains(forbidden));
        }
    }
}

#[test]
fn sql_staging_classifier_accepts_only_actual_disk_full() {
    for (code, expected) in [
        (ffi::SQLITE_FULL, "WB-LNX-025"),
        (ffi::SQLITE_IOERR, "WB-LNX-011"),
        (ffi::SQLITE_IOERR_WRITE, "WB-LNX-011"),
        (ffi::SQLITE_NOMEM, "WB-LNX-011"),
        (ffi::SQLITE_CORRUPT, "WB-LNX-011"),
        (ffi::SQLITE_BUSY, "WB-LNX-011"),
        (ffi::SQLITE_CONSTRAINT, "WB-LNX-011"),
    ] {
        assert_diagnostic(
            SqlError::SqliteFailure(
                ffi::Error::new(code),
                Some("SQLITE_FULL /private/example secret=fixture SELECT PRAGMA".to_owned()),
            ),
            expected,
        );
    }
    assert_diagnostic(
        SqlError::SqliteFailure(ffi::Error::new(ffi::SQLITE_FULL), None),
        "WB-LNX-025",
    );
}

#[test]
fn non_sql_errors_and_capacity_text_cannot_claim_disk_full() {
    for value in [
        SqlError::InvalidParameterName("SQLITE_FULL secret=fixture".to_owned()),
        SqlError::InvalidColumnName("SQLITE_FULL /private/example".to_owned()),
        SqlError::QueryReturnedNoRows,
    ] {
        assert_diagnostic(value, "WB-LNX-011");
    }
}

fn limited_database() -> (Connection, RootRecord, u32) {
    let root = consistent_root();
    let connection = Connection::open_in_memory().unwrap();
    apply_database_key(&connection, &root.database_key).unwrap();
    let version: String = connection
        .pragma_query_value(None, "cipher_version", |row| row.get(0))
        .unwrap();
    assert!(version.starts_with('4'));
    initialize_schema(&connection, profile(), &root).unwrap();
    let pages = connection
        .pragma_query_value(None, "page_count", |row| row.get::<_, u32>(0))
        .unwrap();
    connection
        .pragma_update(None, "max_page_count", pages)
        .unwrap();
    (connection, root, pages)
}

fn assert_pristine(connection: &Connection, root: &RootRecord) {
    assert!(connection.is_autocommit());
    let metadata = load_metadata(connection).unwrap();
    assert_eq!(metadata.current, root.anchor);
    assert_eq!(metadata.phase, 0);
    assert!(metadata.prior.is_none());
    verify_clean_metadata(&metadata, profile(), &root.anchor_key, root.anchor).unwrap();
    let rows: u32 = connection
        .query_row(
            "SELECT (SELECT COUNT(*) FROM sealed_commits) +
         (SELECT COUNT(*) FROM structured_commits) +
         (SELECT COUNT(*) FROM structured_snapshots)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0);
    let HistoryMode::Empty(model) =
        load_history(connection, profile(), &root.anchor_key, root.anchor).unwrap()
    else {
        panic!("failed stage changed repository mode");
    };
    let expected = empty_contract_model(profile(), root.anchor).unwrap();
    assert!(
        encode_snapshot_v1(&model).unwrap().as_bytes()
            == encode_snapshot_v1(&expected).unwrap().as_bytes(),
        "synthetic empty snapshot differs"
    );
}

#[test]
fn sql_staging_page_budget_rolls_back_and_exact_retry_finalizes_snapshot() {
    let (mut connection, root, pages) = limited_database();
    let target = OpaqueStateHandle::from_opaque_bytes([91; 32]).unwrap();
    let sealed = SealedState::from_sealed_bytes(&vec![0x55; 256 * 1024]).unwrap();
    let transaction = RepositoryTransaction::new_canonical(
        profile(),
        root.anchor.as_store_anchor(),
        vec![RepositoryMutation::PutEncryptedContent(
            EncryptedContentRecord::new(target, sealed.clone(), sealed),
        )],
    )
    .unwrap();
    let mut model = empty_contract_model(profile(), root.anchor).unwrap();
    let next = evidence_anchor(model.transact(transaction).unwrap().anchor());
    let snapshot = encode_snapshot_v1(&model).unwrap();
    let stage = |connection: &mut Connection| {
        stage_structured_snapshot(
            connection,
            profile(),
            &root.anchor_key,
            root.anchor,
            next,
            anchor_mac(&root.anchor_key, profile(), root.anchor).unwrap(),
            anchor_mac(&root.anchor_key, profile(), next).unwrap(),
            snapshot.as_bytes(),
        )
    };
    let failure = stage(&mut connection).unwrap_err();
    assert_eq!(failure.code(), "WB-LNX-025");
    assert_eq!(failure.stage(), ErrorStage::Commit);
    assert!(!failure.retryable());
    assert_pristine(&connection, &root);
    connection
        .pragma_update(None, "max_page_count", pages + 512)
        .unwrap();
    stage(&mut connection).unwrap();
    assert_eq!(load_metadata(&connection).unwrap().phase, 1);
    finalize_pending(&mut connection, next).unwrap();
    verify_clean_metadata(
        &load_metadata(&connection).unwrap(),
        profile(),
        &root.anchor_key,
        next,
    )
    .unwrap();
    assert!(connection.is_autocommit());
    let HistoryMode::Structured(restored) =
        load_history(&connection, profile(), &root.anchor_key, next).unwrap()
    else {
        panic!("finalized history did not reconstruct as structured");
    };
    assert_eq!(evidence_anchor(restored.anchor()), next);
    assert!(restored.has_content_material(target));
    assert!(
        encode_snapshot_v1(&restored).unwrap().as_bytes() == snapshot.as_bytes(),
        "synthetic snapshot differs"
    );
}

#[test]
fn opaque_sql_staging_full_rolls_back_then_exact_bytes_can_be_reconciled() {
    let (mut connection, root, pages) = limited_database();
    let sealed = SealedState::from_sealed_bytes(&vec![0x66; 256 * 1024]).unwrap();
    let generation = StoreGeneration::new(2).unwrap();
    let tip = advance_tip(&root.anchor_key, root.anchor, generation, sealed.as_bytes()).unwrap();
    let next = EvidenceAnchor::new(generation, root.anchor.writer_epoch(), tip);
    let stage = |connection: &mut Connection| {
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
    };
    let failure = stage(&mut connection).unwrap_err();
    assert_eq!(failure.code(), "WB-LNX-025");
    assert_pristine(&connection, &root);
    connection
        .pragma_update(None, "max_page_count", pages + 512)
        .unwrap();
    stage(&mut connection).unwrap();
    let metadata = load_metadata(&connection).unwrap();
    let (anchor, recovery) = reconcile(
        &mut connection,
        &metadata,
        next,
        profile(),
        &root.anchor_key,
    )
    .unwrap();
    assert_eq!(anchor, next);
    assert_eq!(recovery, RecoveryStatus::FinalizedAnchoredCommit);
    let persisted: Vec<u8> = connection
        .query_row(
            "SELECT sealed_state FROM sealed_commits WHERE generation = 2",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        persisted.as_slice() == sealed.as_bytes(),
        "synthetic sealed bytes differ"
    );
    assert!(connection.is_autocommit());
    verify_clean_metadata(
        &load_metadata(&connection).unwrap(),
        profile(),
        &root.anchor_key,
        next,
    )
    .unwrap();
}
