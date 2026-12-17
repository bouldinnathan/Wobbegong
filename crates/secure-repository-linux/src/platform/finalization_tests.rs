//! Synthetic SQL write failures, not disk/power-loss evidence or runtime hooks.
use super::tests::{consistent_root, profile};
use super::*;
use wobbegong_secure_repository::{
    EncryptedContentRecord, OpaqueStateHandle, RepositoryMutation, TombstoneRecord,
};

pub(super) const TARGET_BYTES: [u8; 32] = [101; 32];

#[derive(Clone, Copy)]
pub(super) enum Cut {
    BeforeDelete,
    AfterDelete,
    BeforeMetadata,
    AfterMetadata,
}

pub(super) const CUTS: [Cut; 4] = [
    Cut::BeforeDelete,
    Cut::AfterDelete,
    Cut::BeforeMetadata,
    Cut::AfterMetadata,
];

#[derive(Clone, Copy)]
pub(super) enum Failure {
    Abort,
    Fail,
    Rollback,
}

pub(super) const FAILURES: [Failure; 3] = [Failure::Abort, Failure::Fail, Failure::Rollback];

// TEMP triggers attach only to this connection and disappear on close. The
// main schema, database bytes, runtime configuration and dependencies do not
// gain a fault-control surface. All interpolated fragments are closed enums.
pub(super) fn install_failure(connection: &Connection, cut: Cut, failure: Failure) {
    let (timing, event, table, condition) = match cut {
        Cut::BeforeDelete => ("BEFORE", "DELETE", "structured_snapshots", ""),
        Cut::AfterDelete => ("AFTER", "DELETE", "structured_snapshots", ""),
        Cut::BeforeMetadata => (
            "BEFORE",
            "UPDATE",
            "repository_metadata",
            "WHEN OLD.phase = 1 AND NEW.phase = 0",
        ),
        Cut::AfterMetadata => (
            "AFTER",
            "UPDATE",
            "repository_metadata",
            "WHEN OLD.phase = 1 AND NEW.phase = 0",
        ),
    };
    let action = match failure {
        Failure::Abort => "ABORT",
        Failure::Fail => "FAIL",
        Failure::Rollback => "ROLLBACK",
    };
    connection
        .execute_batch(&format!(
            "CREATE TEMP TRIGGER finalization_fault {timing} {event} ON main.{table}
         {condition} BEGIN SELECT RAISE({action}, 'synthetic-finalization-private-detail'); END;"
        ))
        .unwrap();
    assert_eq!(trigger_count(connection, "main"), 0);
    assert_eq!(trigger_count(connection, "temp"), 1);
}

fn trigger_count(connection: &Connection, schema: &str) -> u32 {
    assert!(matches!(schema, "main" | "temp"));
    connection
        .query_row(
            &format!("SELECT COUNT(*) FROM {schema}.sqlite_schema WHERE type = 'trigger'"),
            [],
            |row| row.get(0),
        )
        .unwrap()
}

pub(super) fn remove_failure(connection: &Connection) {
    connection
        .execute_batch("DROP TRIGGER temp.finalization_fault")
        .unwrap();
    assert_eq!(trigger_count(connection, "temp"), 0);
}

pub(super) fn content_mutation() -> RepositoryMutation {
    RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
        OpaqueStateHandle::from_opaque_bytes(TARGET_BYTES).unwrap(),
        SealedState::from_sealed_bytes(&[102; 64]).unwrap(),
        SealedState::from_sealed_bytes(&[103; 64]).unwrap(),
    ))
}

pub(super) fn erase_mutation() -> RepositoryMutation {
    let target = OpaqueStateHandle::from_opaque_bytes(TARGET_BYTES).unwrap();
    RepositoryMutation::CryptoEraseOwned {
        target,
        tombstone: TombstoneRecord::new(
            target,
            SealedState::from_sealed_bytes(&[104; 32]).unwrap(),
        ),
    }
}

pub(super) fn transaction(
    anchor: EvidenceAnchor,
    mutation: RepositoryMutation,
) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(profile(), anchor.as_store_anchor(), vec![mutation])
        .unwrap()
}

fn stage_model(
    connection: &mut Connection,
    root: &RootRecord,
    model: &mut RepositoryContractModel,
    mutation: RepositoryMutation,
) -> EvidenceAnchor {
    let prior = evidence_anchor(model.anchor());
    let next = evidence_anchor(
        model
            .transact(transaction(prior, mutation))
            .unwrap()
            .anchor(),
    );
    let snapshot = encode_snapshot_v1(model).unwrap();
    stage_structured_snapshot(
        connection,
        profile(),
        &root.anchor_key,
        prior,
        next,
        anchor_mac(&root.anchor_key, profile(), prior).unwrap(),
        anchor_mac(&root.anchor_key, profile(), next).unwrap(),
        snapshot.as_bytes(),
    )
    .unwrap();
    next
}

fn pending_erasure() -> (Connection, RootRecord, EvidenceAnchor, EvidenceAnchor) {
    let root = consistent_root();
    let mut connection = Connection::open_in_memory().unwrap();
    apply_database_key(&connection, &root.database_key).unwrap();
    let version: String = connection
        .pragma_query_value(None, "cipher_version", |row| row.get(0))
        .unwrap();
    assert!(version.starts_with('4'));
    initialize_schema(&connection, profile(), &root).unwrap();
    let mut model = empty_contract_model(profile(), root.anchor).unwrap();
    let prior = stage_model(&mut connection, &root, &mut model, content_mutation());
    finalize_pending(&mut connection, prior).unwrap();
    let next = stage_model(&mut connection, &root, &mut model, erase_mutation());
    (connection, root, prior, next)
}

pub(super) fn assert_redacted(failure: LinuxStorageError, code: &str) {
    assert_eq!(failure.code(), code);
    assert_eq!(failure.stage(), ErrorStage::AnchorReconcile);
    assert!(!failure.retryable());
    assert!(std::error::Error::source(&failure).is_none());
    for rendered in [format!("{failure:?}"), failure.to_string()] {
        assert!(rendered.len() < 160);
        for forbidden in [
            "synthetic-finalization",
            "private-detail",
            "TRIGGER",
            "RAISE",
        ] {
            assert!(!rendered.contains(forbidden));
        }
    }
}

// Captures exact synthetic SQL rows internally. Never serialize or print this
// observation; equality assertions deliberately do not render its bytes.
pub(super) fn retained_rows(connection: &Connection) -> Vec<(i64, Vec<u8>, Vec<u8>)> {
    connection.prepare(
        "SELECT generation, snapshot_bytes, snapshot_mac FROM structured_snapshots ORDER BY generation"
    ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap().collect::<Result<_, _>>().unwrap()
}

pub(super) fn assert_pending(
    connection: &Connection,
    anchor_key: &[u8; 32],
    prior: EvidenceAnchor,
    next: EvidenceAnchor,
) {
    assert!(connection.is_autocommit());
    let metadata = load_metadata(connection).unwrap();
    assert_eq!(metadata.phase, 1);
    assert_eq!(metadata.current, next);
    assert_eq!(metadata.prior.unwrap().0, prior);
    validate_reconciliation_candidate(&metadata, next, profile(), anchor_key).unwrap();
    validate_reconciliation_candidate(&metadata, prior, profile(), anchor_key).unwrap();
}

pub(super) fn assert_erasure_model(
    connection: &Connection,
    anchor_key: &[u8; 32],
    anchor: EvidenceAnchor,
    erased: bool,
) {
    let HistoryMode::Structured(model) =
        load_history(connection, profile(), anchor_key, anchor).unwrap()
    else {
        panic!("synthetic structured history missing");
    };
    let target = OpaqueStateHandle::from_opaque_bytes(TARGET_BYTES).unwrap();
    assert_eq!(evidence_anchor(model.anchor()), anchor);
    assert_eq!(model.has_content_material(target), !erased);
    assert_eq!(model.has_tombstone(target), erased);
}

fn exercise_reconciliation(external_is_next: bool) {
    for cut in CUTS {
        for failure in FAILURES {
            let (mut connection, root, prior, next) = pending_erasure();
            let retained = retained_rows(&connection);
            assert_eq!(retained.len(), 2);
            install_failure(&connection, cut, failure);
            let external = if external_is_next { next } else { prior };
            // Repeating a failed reconciliation cannot silently consume rows.
            for _ in 0..2 {
                let metadata = load_metadata(&connection).unwrap();
                let failure = reconcile(
                    &mut connection,
                    &metadata,
                    external,
                    profile(),
                    &root.anchor_key,
                )
                .unwrap_err();
                assert_redacted(failure, "WB-LNX-011");
                assert_pending(&connection, &root.anchor_key, prior, next);
                assert!(
                    retained_rows(&connection) == retained,
                    "synthetic retained rows changed"
                );
                assert_erasure_model(&connection, &root.anchor_key, next, true);
            }
            remove_failure(&connection);
            let metadata = load_metadata(&connection).unwrap();
            let (observed, status) = reconcile(
                &mut connection,
                &metadata,
                external,
                profile(),
                &root.anchor_key,
            )
            .unwrap();
            assert_eq!(observed, external);
            assert_eq!(
                status,
                if external_is_next {
                    RecoveryStatus::FinalizedAnchoredCommit
                } else {
                    RecoveryStatus::RolledBackUnanchoredCommit
                }
            );
            verify_clean_metadata(
                &load_metadata(&connection).unwrap(),
                profile(),
                &root.anchor_key,
                external,
            )
            .unwrap();
            assert_erasure_model(&connection, &root.anchor_key, external, external_is_next);
            let rows = retained_rows(&connection);
            assert_eq!(rows.len(), 1);
            let index = usize::from(external_is_next);
            assert!(
                rows[0] == retained[index],
                "synthetic retained snapshot changed"
            );
            let metadata = load_metadata(&connection).unwrap();
            assert_eq!(
                reconcile(
                    &mut connection,
                    &metadata,
                    external,
                    profile(),
                    &root.anchor_key
                )
                .unwrap()
                .1,
                RecoveryStatus::Clean
            );
        }
    }
}

#[test]
fn anchored_erasure_write_failures_preserve_pending_rows_and_finalize_exactly() {
    exercise_reconciliation(true);
}

#[test]
fn unanchored_erasure_write_failures_preserve_pending_rows_and_roll_back_exactly() {
    exercise_reconciliation(false);
}

#[test]
fn temporary_failures_leave_no_persistent_trigger_and_explicit_removal_recovers() {
    for cut in CUTS {
        for failure in FAILURES {
            let (mut connection, root, prior, next) = pending_erasure();
            install_failure(&connection, cut, failure);
            assert_eq!(trigger_count(&connection, "main"), 0);
            // The shape remains accepted; only the private connection has the trigger.
            validate_schema(&connection, profile()).unwrap();
            remove_failure(&connection);
            finalize_pending(&mut connection, next).unwrap();
            assert_erasure_model(&connection, &root.anchor_key, next, true);
            assert_eq!(retained_rows(&connection).len(), 1);
            assert_ne!(prior, next);
        }
    }
}

#[test]
fn exact_trigger_constraints_prove_partial_fail_effects_before_transaction_rollback() {
    for cut in CUTS {
        for failure in FAILURES {
            let (mut connection, root, prior, next) = pending_erasure();
            let retained = retained_rows(&connection);
            install_failure(&connection, cut, failure);
            {
                let transaction = connection.transaction().unwrap();
                let sql = if matches!(cut, Cut::BeforeDelete | Cut::AfterDelete) {
                    "DELETE FROM structured_snapshots WHERE generation = 2"
                } else {
                    "UPDATE repository_metadata SET phase = 0, prior_generation = NULL,
                     prior_writer_epoch = NULL, prior_tip = NULL, prior_anchor_mac = NULL
                     WHERE singleton = 1 AND phase = 1"
                };
                let error = transaction.execute(sql, []).unwrap_err();
                assert_eq!(
                    error.sqlite_error().unwrap().extended_code,
                    rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER
                );
                let rusqlite::Error::SqliteFailure(_, Some(detail)) = error else {
                    panic!("synthetic trigger diagnostic missing");
                };
                assert!(
                    detail
                        .as_bytes()
                        .eq(b"synthetic-finalization-private-detail"),
                    "synthetic trigger diagnostic differs"
                );
                assert_eq!(
                    transaction.is_autocommit(),
                    matches!(failure, Failure::Rollback)
                );
                let partial_delete = matches!((cut, failure), (Cut::AfterDelete, Failure::Fail));
                assert_eq!(
                    retained_rows(&transaction).len(),
                    if partial_delete { 1 } else { 2 }
                );
                let phase: u32 = transaction
                    .query_row("SELECT phase FROM repository_metadata", [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                let partial_metadata =
                    matches!((cut, failure), (Cut::AfterMetadata, Failure::Fail));
                assert_eq!(phase, u32::from(!partial_metadata));
            }
            assert_pending(&connection, &root.anchor_key, prior, next);
            assert!(
                retained_rows(&connection) == retained,
                "synthetic direct-fault rows changed"
            );
        }
    }
}
