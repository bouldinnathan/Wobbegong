use super::*;

fn database() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(TABLE_SQL).unwrap();
    validate_table(&connection).unwrap();
    connection
}

#[test]
fn dropped_attempt_retains_uncertainty_until_the_exact_effect_is_observed() {
    let connection = database();
    {
        let _pending = begin(&connection, [1; 32], [2; 32]).unwrap();
    }
    for _ in 0..3 {
        assert!(reconcile(&connection, [1; 32]).is_err());
        assert!(reconcile(&connection, [3; 32]).is_err());
        assert!(begin(&connection, [1; 32], [2; 32]).is_err());
        assert!(begin(&connection, [1; 32], [3; 32]).is_err());
        assert!(load(&connection).unwrap().is_some());
    }
    reconcile(&connection, [2; 32]).unwrap();
    assert!(load(&connection).unwrap().is_none());
}

#[test]
fn exact_completion_clears_only_the_original_record() {
    let connection = database();
    begin(&connection, [1; 32], [2; 32])
        .unwrap()
        .complete()
        .unwrap();
    assert!(load(&connection).unwrap().is_none());
    let pending = begin(&connection, [2; 32], [3; 32]).unwrap();
    connection
        .execute(
            "UPDATE external_write SET next_root = ?1",
            [[4_u8; 32].as_slice()],
        )
        .unwrap();
    assert!(pending.complete().is_err());
    assert!(load(&connection).unwrap().is_some());
}

#[test]
fn malformed_or_weak_table_never_supplies_reconciliation() {
    let connection = database();
    for (before, after) in [([0; 32], [2; 32]), ([1; 32], [0; 32]), ([1; 32], [1; 32])] {
        assert!(begin(&connection, before, after).is_err());
        connection
            .execute(
                "INSERT INTO external_write(singleton, expected_root, next_root) VALUES (1, ?1, ?2)",
                params![before.as_slice(), after.as_slice()],
            )
            .unwrap();
        assert!(validate_table(&connection).is_err());
        assert!(reconcile(&connection, after).is_err());
        connection
            .execute("DELETE FROM external_write", [])
            .unwrap();
    }
    connection.execute_batch("DROP TABLE external_write; CREATE TABLE external_write(singleton, expected_root, next_root);").unwrap();
    assert!(validate_table(&connection).is_err());
    for singleton in [0, 2] {
        connection
            .execute(
                "INSERT INTO external_write(singleton, expected_root, next_root) VALUES (?1, ?2, ?3)",
                params![singleton, [1_u8; 32].as_slice(), [2_u8; 32].as_slice()],
            )
            .unwrap();
        assert!(reconcile(&connection, [2; 32]).is_err());
        connection
            .execute("DELETE FROM external_write", [])
            .unwrap();
    }
    for _ in 0..2 {
        connection
            .execute(
                "INSERT INTO external_write(singleton, expected_root, next_root) VALUES (1, ?1, ?2)",
                params![[1_u8; 32].as_slice(), [2_u8; 32].as_slice()],
            )
            .unwrap();
    }
    assert!(reconcile(&connection, [2; 32]).is_err());
}

#[test]
fn failed_cleanup_keeps_the_exact_pending_record() {
    let connection = database();
    let pending = begin(&connection, [1; 32], [2; 32]).unwrap();
    connection.execute_batch("CREATE TEMP TRIGGER refuse_cleanup BEFORE DELETE ON external_write BEGIN SELECT RAISE(ABORT, 'synthetic refusal'); END;").unwrap();
    assert!(pending.complete().is_err());
    assert!(reconcile(&connection, [2; 32]).is_err());
    assert!(load(&connection).unwrap().is_some());
    connection
        .execute_batch("DROP TRIGGER refuse_cleanup;")
        .unwrap();
    reconcile(&connection, [2; 32]).unwrap();
    assert!(load(&connection).unwrap().is_none());
}

fn legacy_database() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(LEGACY_TABLE_SQL).unwrap();
    connection.pragma_update(None, "user_version", 4).unwrap();
    connection
        .execute(
            "INSERT INTO external_write VALUES(1,?1,?2)",
            params![[1u8; 32].as_slice(), [2u8; 32].as_slice()],
        )
        .unwrap();
    connection
}

#[test]
fn v4_migration_preserves_pending_without_inventing_witness() {
    let connection = legacy_database();
    migrate_v4(&connection).unwrap();
    validate_table(&connection).unwrap();
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, super::super::DATABASE_SCHEMA_VERSION);
    let absent: bool = connection
        .query_row(
            "SELECT attempt IS NULL AND witness IS NULL FROM external_write",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(absent);
    assert_eq!(
        reconcile(&connection, [1; 32]).unwrap_err().code(),
        ErrorKind::AmbiguousCommit.code()
    );
    reconcile(&connection, [2; 32]).unwrap();
    assert!(load(&connection).unwrap().is_none());
}

#[test]
fn v4_migration_refuses_foreign_objects_without_removing_them() {
    let connection = legacy_database();
    connection.execute_batch("CREATE TRIGGER foreign_write BEFORE INSERT ON external_write BEGIN SELECT RAISE(ABORT,'foreign'); END;").unwrap();
    assert!(migrate_v4(&connection).is_err());
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 4);
    let count: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name='foreign_write'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn v4_migration_collision_rolls_back_schema_and_version() {
    let connection = legacy_database();
    connection.execute_batch("CREATE TABLE external_write_legacy(marker TEXT); INSERT INTO external_write_legacy VALUES('foreign');").unwrap();
    assert!(migrate_v4(&connection).is_err());
    let sql: String = connection
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='external_write'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(sql, LEGACY_TABLE_SQL.trim_end_matches(';'));
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 4);
    let marker: String = connection
        .query_row("SELECT marker FROM external_write_legacy", [], |r| r.get(0))
        .unwrap();
    assert_eq!(marker, "foreign");
    let root: Vec<u8> = connection
        .query_row("SELECT next_root FROM external_write", [], |r| r.get(0))
        .unwrap();
    assert_eq!(root, [2; 32]);
}

#[test]
fn v4_migration_refuses_corrupt_legacy_row() {
    let connection = legacy_database();
    connection.execute_batch("PRAGMA ignore_check_constraints=ON; UPDATE external_write SET expected_root=zeroblob(32);").unwrap();
    assert!(migrate_v4(&connection).is_err());
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 4);
}

#[test]
fn unverified_witness_never_authorizes_completion() {
    let connection = database();
    let pending = begin(&connection, [1; 32], [2; 32]).unwrap();
    connection
        .execute_batch("UPDATE external_write SET attempt=zeroblob(16),witness=zeroblob(250);")
        .unwrap();
    assert_eq!(
        reconcile(&connection, [2; 32]).unwrap_err().code(),
        ErrorKind::AmbiguousCommit.code()
    );
    assert!(pending.complete().is_err());
    let count: i64 = connection
        .query_row("SELECT count(*) FROM external_write", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn malformed_witness_lengths_and_pairs_refuse_without_cleanup() {
    for sql in [
        "attempt=zeroblob(16)",
        "witness=zeroblob(250)",
        "attempt=zeroblob(15),witness=zeroblob(250)",
        "attempt=zeroblob(16),witness=zeroblob(1048576)",
        "attempt=zeroblob(16),witness=zeroblob(0)",
    ] {
        let connection = database();
        let _pending = begin(&connection, [1; 32], [2; 32]).unwrap();
        connection
            .execute_batch("PRAGMA ignore_check_constraints=ON;")
            .unwrap();
        connection
            .execute_batch(&format!("UPDATE external_write SET {sql};"))
            .unwrap();
        assert_eq!(
            reconcile(&connection, [2; 32]).unwrap_err().code(),
            ErrorKind::DatabaseCorrupt.code()
        );
        let count: i64 = connection
            .query_row("SELECT count(*) FROM external_write", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }
}

fn context(key: u8, repository: u8, schema: u16) -> WitnessContext {
    WitnessContext::new(
        &[key; 32],
        [repository; 32],
        super::super::RepositoryProfile::new(schema, 1).unwrap(),
    )
    .unwrap()
}

fn authenticated_pending(connection: &Connection, context: &WitnessContext) {
    let record = witness::Record {
        binding: witness::Binding {
            attempt: [3; 16],
            expected: [1; 32],
            next: [2; 32],
            repository: context.repository,
            backend: REVIEWED_BACKEND,
        },
        writer: witness::Writer {
            boot: [4; 16],
            namespace_device: 5,
            namespace_inode: 6,
            pid: 7,
            start_ticks: 8,
            bus_epoch: [9; 16],
            unique_owner: ":1.10".into(),
        },
    };
    let bytes = record.seal(&context.key).unwrap();
    connection
        .execute(
            "INSERT INTO external_write VALUES(1,?1,?2,?3,?4)",
            params![
                [1u8; 32].as_slice(),
                [2u8; 32].as_slice(),
                [3u8; 16].as_slice(),
                bytes
            ],
        )
        .unwrap();
}

#[test]
fn authenticated_next_root_cleanup_obeys_transaction_commit() {
    let mut connection = database();
    let context = context(11, 12, 1);
    authenticated_pending(&connection, &context);
    {
        let transaction = connection.transaction().unwrap();
        reconcile_in(&transaction, [2; 32], Some(&context)).unwrap();
        assert!(load(&transaction).unwrap().is_none());
    }
    assert!(load(&connection).unwrap().is_some());
    let transaction = connection.transaction().unwrap();
    reconcile_in(&transaction, [2; 32], Some(&context)).unwrap();
    transaction.commit().unwrap();
    assert!(load(&connection).unwrap().is_none());
}

#[test]
fn authenticated_record_does_not_prove_writer_termination() {
    let mut connection = database();
    let context = context(11, 12, 1);
    authenticated_pending(&connection, &context);
    for root in [[1; 32], [99; 32]] {
        let transaction = connection.transaction().unwrap();
        assert!(reconcile_in(&transaction, root, Some(&context)).is_err());
    }
    assert!(load(&connection).unwrap().is_some());
}

#[test]
fn witness_key_repository_profile_and_row_binding_fail_closed() {
    let mut connection = database();
    let valid = context(11, 12, 1);
    authenticated_pending(&connection, &valid);
    for invalid in [context(10, 12, 1), context(11, 13, 1), context(11, 12, 2)] {
        let transaction = connection.transaction().unwrap();
        assert!(reconcile_in(&transaction, [2; 32], Some(&invalid)).is_err());
    }
    for mutation in [
        "attempt=zeroblob(16)",
        "expected_root=zeroblob(32)",
        "witness=zeroblob(250)",
    ] {
        let transaction = connection.transaction().unwrap();
        transaction
            .execute(&format!("UPDATE external_write SET {mutation}"), [])
            .unwrap();
        assert!(reconcile_in(&transaction, [2; 32], Some(&valid)).is_err());
    }
    assert!(load(&connection).unwrap().is_some());
}

#[test]
fn witnessed_begin_persists_exact_record_and_completion_rejects_replacement() {
    let connection = database();
    let context = context(11, 12, 1);
    authenticated_pending(&connection, &context);
    let original = load(&connection).unwrap().unwrap();
    connection
        .execute("DELETE FROM external_write", [])
        .unwrap();
    let pending = begin_record(&connection, original).unwrap();
    let current = load(&connection).unwrap().unwrap();
    assert_eq!(current.attempt, Some([3; 16]));
    authenticate(&current, Some(&context)).unwrap();
    assert!(begin(&connection, [1; 32], [2; 32]).is_err());
    connection
        .execute(
            "UPDATE external_write SET attempt=?1",
            [[42u8; 16].as_slice()],
        )
        .unwrap();
    assert!(pending.complete().is_err());
    assert_eq!(load(&connection).unwrap().unwrap().attempt, Some([42; 16]));
}

// These tokens isolate transaction behavior; they do not establish native
// process termination. Production tokens come only from prepare_recovery.
fn resolution(connection: &Connection, observed_root: [u8; 32]) -> TerminalResolution {
    TerminalResolution {
        record: load(connection).unwrap().unwrap(),
        observed_root,
    }
}

#[test]
fn terminal_resolution_old_root_requires_commit_and_exact_attempt() {
    let mut connection = database();
    let context = context(11, 12, 1);
    authenticated_pending(&connection, &context);
    let proof = resolution(&connection, [1; 32]);
    {
        let tx = connection.transaction().unwrap();
        reconcile_with_resolution_in(&tx, [1; 32], Some(&context), Some(&proof)).unwrap();
        assert!(load(&tx).unwrap().is_none());
    }
    assert!(load(&connection).unwrap().is_some());
    connection
        .execute(
            "UPDATE external_write SET attempt=?1",
            [[44u8; 16].as_slice()],
        )
        .unwrap();
    let tx = connection.transaction().unwrap();
    assert!(reconcile_with_resolution_in(&tx, [1; 32], Some(&context), Some(&proof)).is_err());
    assert!(load(&tx).unwrap().is_some());
}

#[test]
fn terminal_resolution_does_not_bless_legacy_absence_or_other_roots() {
    let mut connection = database();
    let context = context(11, 12, 1);
    let _ = begin(&connection, [1; 32], [2; 32]).unwrap();
    let legacy = resolution(&connection, [1; 32]);
    {
        let tx = connection.transaction().unwrap();
        assert!(reconcile_with_resolution_in(&tx, [1; 32], Some(&context), Some(&legacy)).is_err());
    }
    connection
        .execute("DELETE FROM external_write", [])
        .unwrap();
    authenticated_pending(&connection, &context);
    let wrong = resolution(&connection, [99; 32]);
    {
        let tx = connection.transaction().unwrap();
        assert!(reconcile_with_resolution_in(&tx, [99; 32], Some(&context), Some(&wrong)).is_err());
        assert!(reconcile_with_resolution_in(&tx, [1; 32], Some(&context), Some(&wrong)).is_err());
    }
    connection
        .execute("DELETE FROM external_write", [])
        .unwrap();
    let tx = connection.transaction().unwrap();
    assert!(reconcile_with_resolution_in(&tx, [99; 32], Some(&context), Some(&wrong)).is_err());
}

#[test]
fn terminal_journal_and_actual_candidate_rollback_are_one_transaction() {
    use super::super::{
        ReconciliationInput, RecoveryStatus, load_metadata, reconcile_open_admitted, tests,
    };
    let (mut connection, root, next, _) = tests::pending_structured_commit();
    let metadata = load_metadata(&connection).unwrap();
    let context =
        WitnessContext::new(&root.anchor_key, root.path_binding, tests::profile()).unwrap();
    authenticated_pending(&connection, &context);
    let proof = resolution(&connection, [1; 32]);
    connection.execute_batch("CREATE TRIGGER fail_terminal_rollback BEFORE UPDATE ON repository_metadata BEGIN SELECT RAISE(ABORT, 'injected rollback failure'); END;").unwrap();
    let input = || ReconciliationInput {
        metadata: &metadata,
        observed_root: [1; 32],
        external: root.anchor,
        profile: tests::profile(),
        anchor_key: &root.anchor_key,
        repository: root.path_binding,
    };
    assert!(reconcile_open_admitted(&mut connection, &input(), Some(&proof)).is_err());
    assert!(load(&connection).unwrap().is_some());
    assert_eq!(load_metadata(&connection).unwrap().current, next);
    assert_eq!(load_metadata(&connection).unwrap().phase, 1);
    connection
        .execute_batch("DROP TRIGGER fail_terminal_rollback;")
        .unwrap();
    let (anchor, status) =
        reconcile_open_admitted(&mut connection, &input(), Some(&proof)).unwrap();
    assert_eq!(anchor, root.anchor);
    assert_eq!(status, RecoveryStatus::RolledBackUnanchoredCommit);
    assert_eq!(load_metadata(&connection).unwrap().phase, 0);
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
    assert!(load(&connection).unwrap().is_none());
}

#[test]
fn changed_metadata_cannot_use_a_prepared_terminal_resolution() {
    use super::super::{ReconciliationInput, load_metadata, reconcile_open_admitted, tests};
    let (mut connection, root, _, _) = tests::pending_structured_commit();
    let mut metadata = load_metadata(&connection).unwrap();
    let context =
        WitnessContext::new(&root.anchor_key, root.path_binding, tests::profile()).unwrap();
    authenticated_pending(&connection, &context);
    let proof = resolution(&connection, [1; 32]);
    metadata.current_mac[0] ^= 1;
    let input = ReconciliationInput {
        metadata: &metadata,
        observed_root: [1; 32],
        external: root.anchor,
        profile: tests::profile(),
        anchor_key: &root.anchor_key,
        repository: root.path_binding,
    };
    assert!(reconcile_open_admitted(&mut connection, &input, Some(&proof)).is_err());
    assert!(load(&connection).unwrap().is_some());
    assert_eq!(load_metadata(&connection).unwrap().phase, 1);
}

#[tokio::test]
async fn recovery_preparation_refuses_live_writer_before_replacement_access() {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    let connection = database();
    let context = context(11, 12, 1);
    let pid = std::process::id();
    let fd = pidfd_open(
        Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
        PidfdFlags::empty(),
    )
    .unwrap();
    let writer = witness::process::capture(&fd, pid, [8; 16], ":1.9".into()).unwrap();
    let signed = witness::Record {
        binding: witness::Binding {
            attempt: [3; 16],
            expected: [1; 32],
            next: [2; 32],
            repository: context.repository,
            backend: REVIEWED_BACKEND,
        },
        writer,
    };
    let bytes = signed.seal(&context.key).unwrap();
    let _pending = begin_record(
        &connection,
        Record {
            expected: [1; 32],
            next: [2; 32],
            attempt: Some([3; 16]),
            witness: Some(bytes),
        },
    )
    .unwrap();
    let handle = super::super::SecretStoreHandle::from_opaque_bytes([93; 32]).unwrap();
    assert!(
        prepare_recovery(&connection, [1; 32], &context, handle)
            .await
            .is_err()
    );
    assert!(load(&connection).unwrap().is_some());
}

#[tokio::test]
async fn legacy_uncertainty_cannot_be_upgraded_into_terminal_authority() {
    let connection = database();
    let context = context(11, 12, 1);
    let _pending = begin(&connection, [1; 32], [2; 32]).unwrap();
    let handle = super::super::SecretStoreHandle::from_opaque_bytes([93; 32]).unwrap();
    assert!(
        prepare_recovery(&connection, [1; 32], &context, handle)
            .await
            .unwrap()
            .is_none()
    );
    assert!(load(&connection).unwrap().is_some());
}
