//! Local SQL/input-boundary tests, not installed custody or desktop acceptance.
use super::tests::{consistent_root, profile};
use super::*;
use rusqlite::{limits::Limit, types::Value};
use wobbegong_secure_repository::{
    EncryptedContentRecord, MAX_MUTATIONS_PER_TRANSACTION, MAX_SEALED_STATE_BYTES,
    OpaqueStateHandle, RepositoryError, RepositoryMutation,
};

fn database() -> (Connection, RootRecord) {
    let connection = Connection::open_in_memory().unwrap();
    let root = consistent_root();
    apply_database_key(&connection, &root.database_key).unwrap();
    initialize_schema(&connection, profile(), &root).unwrap();
    (connection, root)
}

fn assert_error<T>(result: Result<T, LinuxStorageError>, code: &str, stage: ErrorStage) {
    let value = match result {
        Err(value) => value,
        Ok(value) => {
            drop(value);
            panic!("expected refusal");
        }
    };
    assert_eq!(value.code(), code);
    assert_eq!(value.stage(), stage);
    assert!(!value.retryable());
    assert!(std::error::Error::source(&value).is_none());
    assert!(value.to_string().len() < 160);
}

fn claim_transaction(anchor: StoreAnchor) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(
        profile(),
        anchor,
        vec![RepositoryMutation::ConsumePrekey(
            OpaqueStateHandle::from_opaque_bytes([93; 32]).unwrap(),
        )],
    )
    .unwrap()
}

#[test]
fn keyed_connection_limits_sqlite_cells_and_rows_without_raising_lower_limits() {
    let (connection, _) = database();
    assert_eq!(
        connection.limit(Limit::SQLITE_LIMIT_LENGTH).unwrap(),
        sql_input::MAX_SQL_VALUE_BYTES
    );
    let failure = connection
        .query_row(
            "SELECT zeroblob(?1)",
            [sql_input::MAX_SQL_VALUE_BYTES + 1],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .unwrap_err();
    assert_eq!(
        failure.sqlite_error_code(),
        Some(rusqlite::ErrorCode::TooBig)
    );
    // A maximum snapshot plus MAC and generation fits the actual SQL row limit.
    connection
        .execute(
            "INSERT INTO structured_snapshots VALUES (2, zeroblob(?1), zeroblob(32))",
            [u32::try_from(MAX_ENCODED_SNAPSHOT_BYTES).unwrap()],
        )
        .unwrap();
    let length: i64 = connection
        .query_row(
            "SELECT length(snapshot_bytes) FROM structured_snapshots",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(length, i64::try_from(MAX_ENCODED_SNAPSHOT_BYTES).unwrap());
    connection
        .set_limit(Limit::SQLITE_LIMIT_LENGTH, 4096)
        .unwrap();
    sql_input::configure(&connection).unwrap();
    assert_eq!(connection.limit(Limit::SQLITE_LIMIT_LENGTH).unwrap(), 4096);
    // The row already existed: refusal also covers materialization during reads.
    assert!(
        connection
            .query_row(
                "SELECT snapshot_bytes FROM structured_snapshots",
                [],
                |row| row.get::<_, Vec<u8>>(0)
            )
            .is_err()
    );
}

#[test]
fn borrowed_blob_requires_blob_type_nonempty_and_exact_payload_bound() {
    let (connection, _) = database();
    for maximum in [
        MAX_SEALED_STATE_BYTES,
        MAX_ENCODED_TRANSACTION_BYTES,
        MAX_ENCODED_SNAPSHOT_BYTES,
    ] {
        let length = connection
            .query_row(
                "SELECT zeroblob(?1)",
                [u32::try_from(maximum).unwrap()],
                |row| Ok(sql_input::blob(row, 0, maximum, ErrorStage::Read).map(<[u8]>::len)),
            )
            .unwrap()
            .unwrap();
        assert_eq!(length, maximum);
        assert_error(
            connection
                .query_row(
                    "SELECT zeroblob(?1)",
                    [u32::try_from(maximum + 1).unwrap()],
                    |row| Ok(sql_input::blob(row, 0, maximum, ErrorStage::Read).map(<[u8]>::len)),
                )
                .unwrap(),
            "WB-LNX-011",
            ErrorStage::Read,
        );
    }
    for value in [
        Value::Null,
        Value::Integer(1),
        Value::Real(1.0),
        Value::Text("blob".into()),
        Value::Blob(vec![]),
    ] {
        assert_error(
            connection
                .query_row("SELECT ?1", [value], |row| {
                    Ok(sql_input::blob(row, 0, 32, ErrorStage::Read).map(<[u8]>::len))
                })
                .unwrap(),
            "WB-LNX-011",
            ErrorStage::Read,
        );
    }
}

#[test]
fn sealed_read_preserves_missing_exact_and_rejects_unchecked_oversize() {
    let (connection, _) = database();
    let generation = StoreGeneration::new(2).unwrap();
    assert!(
        sql_input::read_sealed(&connection, generation)
            .unwrap()
            .is_none()
    );
    connection
        .execute(
            "INSERT INTO sealed_commits VALUES (2, zeroblob(?1))",
            [u32::try_from(MAX_SEALED_STATE_BYTES).unwrap()],
        )
        .unwrap();
    assert_eq!(
        sql_input::read_sealed(&connection, generation)
            .unwrap()
            .unwrap()
            .as_bytes()
            .len(),
        MAX_SEALED_STATE_BYTES
    );
    connection
        .pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    for length in [0, MAX_SEALED_STATE_BYTES + 1] {
        connection
            .execute(
                "UPDATE sealed_commits SET sealed_state = zeroblob(?1)",
                [u32::try_from(length).unwrap()],
            )
            .unwrap();
        assert_error(
            sql_input::read_sealed(&connection, generation),
            "WB-LNX-011",
            ErrorStage::Read,
        );
    }
}

#[test]
fn metadata_fixed_arrays_refuse_each_wrong_length_and_partial_prior() {
    let (connection, root) = database();
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
    connection
        .pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    for (column, exact) in [
        ("writer_epoch", 16),
        ("tip", 32),
        ("anchor_mac", 32),
        ("prior_writer_epoch", 16),
        ("prior_tip", 32),
        ("prior_anchor_mac", 32),
    ] {
        for length in [0, exact - 1, exact + 1, 1024 * 1024] {
            connection
                .execute_batch("SAVEPOINT malformed_metadata")
                .unwrap();
            connection
                .execute(
                    &format!("UPDATE repository_metadata SET {column} = zeroblob(?1)"),
                    [length],
                )
                .unwrap();
            assert_error(
                load_metadata(&connection),
                "WB-LNX-011",
                ErrorStage::DatabaseValidate,
            );
            connection
                .execute_batch("ROLLBACK TO malformed_metadata; RELEASE malformed_metadata")
                .unwrap();
        }
    }
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
}

#[test]
fn repository_capacity_is_distinct_bounded_and_never_retryable() {
    for stage in [
        ErrorStage::Read,
        ErrorStage::DatabaseValidate,
        ErrorStage::Commit,
    ] {
        for source in [
            RepositoryError::CapacityExceeded,
            RepositoryError::InvalidSnapshotEncoding,
            RepositoryError::InvalidTransactionEncoding,
            RepositoryError::ForkOrRollback,
        ] {
            let expected = if source == RepositoryError::CapacityExceeded {
                "WB-LNX-025"
            } else if stage == ErrorStage::Commit {
                "WB-LNX-019"
            } else {
                "WB-LNX-011"
            };
            assert_error::<()>(
                Err(sql_input::repository_error(source, stage)),
                expected,
                stage,
            );
        }
    }
}

#[test]
fn uncertain_root_hash_size_failure_never_clears_pending_record() {
    let (connection, _) = database();
    let _ = external_write::begin(&connection, [1; 32], [2; 32]).unwrap();
    connection
        .pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    for column in ["expected_root", "next_root"] {
        for length in [0, 31, 33, 1024 * 1024] {
            connection
                .execute_batch("SAVEPOINT malformed_root")
                .unwrap();
            connection
                .execute(
                    &format!("UPDATE external_write SET {column} = zeroblob(?1)"),
                    [length],
                )
                .unwrap();
            assert_error(
                external_write::reconcile(&connection, [2; 32]),
                "WB-LNX-011",
                ErrorStage::AnchorReconcile,
            );
            let count: i64 = connection
                .query_row("SELECT count(*) FROM external_write", [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, 1);
            connection
                .execute_batch("ROLLBACK TO malformed_root; RELEASE malformed_root")
                .unwrap();
        }
    }
    assert_error(
        external_write::reconcile(&connection, [1; 32]),
        "WB-LNX-016",
        ErrorStage::AnchorReconcile,
    );
    external_write::reconcile(&connection, [2; 32]).unwrap();
}

// Deliberately framed but semantically invalid events must exhaust construction
// admission before the later duplicate-ownership validation. No fixture permit.
fn expensive_snapshot(root: &RootRecord, target: EvidenceAnchor) -> Vec<u8> {
    let model = RepositoryContractModel::new(
        profile(),
        target.generation(),
        target.writer_epoch(),
        target.tip(),
    );
    let empty = encode_snapshot_v1(&model).unwrap();
    let bytes = empty.as_bytes();
    assert_eq!(&bytes[..8], b"WBGRSP01");
    assert_eq!(&bytes[68..84], &[0; 16]);
    let mut result = bytes[..80].to_vec();
    result.extend(4096_u32.to_be_bytes());
    for index in 1..=4096_u64 {
        let mut claim = [0; 32];
        claim[..8].copy_from_slice(&index.to_be_bytes());
        result.extend(claim);
        result.extend([103; 32]);
        result.extend([104; 32]);
        result.extend(128_u32.to_be_bytes());
        for operation in 1..=128_u8 {
            result.extend([operation; 32]);
        }
        result.extend(&bytes[12..68]);
    }
    result.extend(&bytes[84..]);
    assert!(result.len() < MAX_ENCODED_SNAPSHOT_BYTES);
    assert!(matches!(
        decode_snapshot_v1(&result, profile()),
        Err(RepositoryError::CapacityExceeded)
    ));
    assert_eq!(root.anchor.writer_epoch(), target.writer_epoch());
    result
}

#[test]
fn snapshot_budget_refuses_before_sql_stage_and_mac_precedes_decode_on_load() {
    let (mut connection, root) = database();
    let mut model = empty_contract_model(profile(), root.anchor).unwrap();
    let next = evidence_anchor(
        model
            .transact(claim_transaction(model.anchor()))
            .unwrap()
            .anchor(),
    );
    let bytes = expensive_snapshot(&root, next);
    assert_error(
        stage_structured_snapshot(
            &mut connection,
            profile(),
            &root.anchor_key,
            root.anchor,
            next,
            anchor_mac(&root.anchor_key, profile(), root.anchor).unwrap(),
            anchor_mac(&root.anchor_key, profile(), next).unwrap(),
            &bytes,
        ),
        "WB-LNX-025",
        ErrorStage::Commit,
    );
    assert!(connection.is_autocommit());
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM structured_snapshots", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(rows, 0);
    let mac = snapshot_mac(&root.anchor_key, profile(), next, &bytes).unwrap();
    connection
        .execute(
            "INSERT INTO structured_snapshots VALUES (2, ?1, ?2)",
            params![bytes, mac.as_slice()],
        )
        .unwrap();
    assert_error(
        load_snapshot_history(&connection, profile(), &root.anchor_key, next),
        "WB-LNX-025",
        ErrorStage::DatabaseValidate,
    );
    connection
        .execute(
            "UPDATE structured_snapshots SET snapshot_mac = zeroblob(32)",
            [],
        )
        .unwrap();
    assert_error(
        load_snapshot_history(&connection, profile(), &root.anchor_key, next),
        "WB-LNX-011",
        ErrorStage::DatabaseValidate,
    );
}

#[test]
fn legacy_transaction_decode_capacity_leaves_database_and_metadata_unchanged() {
    let (connection, root) = database();
    let original =
        encode_transaction_v1(profile(), &claim_transaction(root.anchor.as_store_anchor()))
            .unwrap();
    let mut bytes = original.as_bytes()[..100].to_vec();
    bytes.extend(
        u32::try_from(MAX_MUTATIONS_PER_TRANSACTION)
            .unwrap()
            .to_be_bytes(),
    );
    for _ in 0..MAX_MUTATIONS_PER_TRANSACTION {
        bytes.push(3); // RecordEventCommit
        bytes.extend((100_u32 + 128 * 32).to_be_bytes());
        bytes.extend([61; 32]);
        bytes.extend([62; 32]);
        bytes.extend([63; 32]);
        bytes.extend(128_u32.to_be_bytes());
        for operation in 1..=128_u8 {
            bytes.extend([operation; 32]);
        }
    }
    assert!(bytes.len() < MAX_ENCODED_TRANSACTION_BYTES);
    // Admission must reject construction before later canonical-tip checks.
    assert_eq!(
        decode_transaction_v1(&bytes, profile()),
        Err(RepositoryError::CapacityExceeded)
    );
    connection
        .execute("INSERT INTO structured_commits VALUES (2, ?1)", [&bytes])
        .unwrap();
    assert_error(
        load_structured_history(
            &connection,
            profile(),
            root.anchor,
            empty_contract_model(profile(), root.anchor).unwrap(),
        ),
        "WB-LNX-025",
        ErrorStage::DatabaseValidate,
    );
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
    assert!(connection.is_autocommit());
    let retained: Vec<u8> = connection
        .query_row(
            "SELECT transaction_bytes FROM structured_commits",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained, bytes);
}

#[test]
fn legacy_replay_clone_admission_refuses_oversized_retained_model() {
    let (connection, root) = database();
    let mut model = empty_contract_model(profile(), root.anchor).unwrap();
    let sealed = SealedState::from_sealed_bytes(&vec![31; MAX_SEALED_STATE_BYTES]).unwrap();
    for number in 1..=33_u8 {
        let transaction = RepositoryTransaction::new_canonical(
            profile(),
            model.anchor(),
            vec![RepositoryMutation::PutEncryptedContent(
                EncryptedContentRecord::new(
                    OpaqueStateHandle::from_opaque_bytes([number; 32]).unwrap(),
                    sealed.clone(),
                    sealed.clone(),
                ),
            )],
        )
        .unwrap();
        model.transact(transaction).unwrap();
    }
    assert!(model.clone_backing_bound_v1().unwrap() > MAX_NATIVE_MODEL_CLONE_BYTES);
    let transaction = claim_transaction(model.anchor());
    let bytes = encode_transaction_v1(profile(), &transaction).unwrap();
    connection
        .execute(
            "INSERT INTO structured_commits VALUES (2, ?1)",
            [bytes.as_bytes()],
        )
        .unwrap();
    // Exercise the replay application boundary directly with an excessive source;
    // this does not claim that the ordinary history-total gate admits that source.
    assert_error(
        load_structured_history(&connection, profile(), root.anchor, model),
        "WB-LNX-025",
        ErrorStage::DatabaseValidate,
    );
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
}
