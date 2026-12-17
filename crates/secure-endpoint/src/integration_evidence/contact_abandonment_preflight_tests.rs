//! Real sealed model records; no native custody or fresh authentication claim.
use super::*;
use crate::integration_evidence::owned_contact::{
    ContactOperation, ContactOperationResult, prepare_operation,
};

#[test]
fn abandonment_preflight_preserves_exact_authenticated_snapshot_without_transaction() {
    let (model, _, _, _) = prepared();
    let entry = page(&model).pop().unwrap();
    let before = snapshot(&model);
    let checked =
        recovery::check_abandonment(&model, model.anchor(), &entry, &storage_keys()).unwrap();
    assert!(checked.entry().claim().eq(&entry.claim()));
    assert!(checked.entry().binding().eq(&entry.binding()));
    assert_eq!(
        checked.entry().phase(),
        ContactConfirmationPhaseV1::Prepared
    );
    assert!(checked.entry().result_commit().is_none());
    assert_eq!(
        format!("{checked:?}"),
        "ContactAbandonmentCheckV1([redacted])"
    );
    let local = open_identity_history_record_v2(&model, &storage_keys()).unwrap();
    let operation = ContactOperation::CheckAbandonment(&entry);
    assert!(!operation.pinning());
    let mut operation =
        prepare_operation(&model, model.anchor(), operation, &local, &storage_keys()).unwrap();
    assert!(!operation.needs_contact_application());
    assert!(operation.take_transaction().is_none());
    assert!(operation.take_transaction().is_none());
    assert!(matches!(
        operation.finish(None),
        Ok(ContactOperationResult::AbandonmentChecked(_))
    ));
    assert!(before.eq(&snapshot(&model)));
    assert!(model.pinned_contact_histories().next().is_none());
}

#[test]
fn abandonment_preflight_refuses_foreign_stale_and_every_terminal_phase() {
    let (mut model, _, _, _) = prepared();
    let entry = page(&model).pop().unwrap();
    let other = fixture().0;
    assert!(recovery::check_abandonment(&other, other.anchor(), &entry, &storage_keys()).is_err());
    assert!(recovery::check_abandonment(&model, other.anchor(), &entry, &storage_keys()).is_err());
    model
        .transact(
            RepositoryTransaction::new_canonical(
                model.profile(),
                model.anchor(),
                vec![RepositoryMutation::ClaimReplay(
                    opaque_state_handle().unwrap(),
                )],
            )
            .unwrap(),
        )
        .unwrap();
    let before = snapshot(&model);
    assert!(recovery::check_abandonment(&model, model.anchor(), &entry, &storage_keys()).is_err());
    assert!(before.eq(&snapshot(&model)));
    // Same original operation is still Prepared; only the store snapshot changed.
    let current = page(&model).pop().unwrap();
    assert!(current.claim().eq(&entry.claim()));
    assert!(recovery::check_abandonment(&model, model.anchor(), &current, &storage_keys()).is_ok());
    let model = journal_model(4);
    let before = snapshot(&model);
    let mut terminals = 0;
    for entry in page(&model) {
        let checked = recovery::check_abandonment(&model, model.anchor(), &entry, &storage_keys());
        if entry.phase() == ContactConfirmationPhaseV1::Prepared {
            assert!(checked.is_ok());
        } else {
            terminals += 1;
            assert!(checked.is_err());
        }
    }
    assert_eq!(terminals, 3);
    assert!(before.eq(&snapshot(&model)));
}

#[test]
fn abandonment_preflight_reauthenticates_sealed_intent_and_storage_key() {
    let (model, _, _, id) = prepared();
    let entry = page(&model).pop().unwrap();
    let original = model
        .contact_confirmation(id.operation)
        .unwrap()
        .intent()
        .sealed_intent()
        .as_bytes();
    for offset in [0, 1, original.len() - 1] {
        let mut bytes = original.to_vec();
        bytes[offset] ^= 1;
        let corrupt = changed_snapshot(&model, original, &bytes);
        let before = snapshot(&corrupt);
        assert!(
            recovery::check_abandonment(&corrupt, corrupt.anchor(), &entry, &storage_keys())
                .is_err()
        );
        assert!(before.eq(&snapshot(&corrupt)));
    }
    let keys = storage_keys();
    let mut wrong = *keys.ratchet;
    wrong[0] ^= 1;
    let wrong = EvidenceStorageKeys::new(keys.pickle, &wrong, keys.content_wrap).unwrap();
    assert!(recovery::check_abandonment(&model, model.anchor(), &entry, &wrong).is_err());
}

#[test]
fn abandonment_preflight_cannot_launder_a_commit_or_bypass_later_snapshot_validation() {
    let (mut model, _, _, _) = prepared();
    let entry = page(&model).pop().unwrap();
    let checked =
        recovery::check_abandonment(&model, model.anchor(), &entry, &storage_keys()).unwrap();
    let local = open_identity_history_record_v2(&model, &storage_keys()).unwrap();
    let read_only = prepare_operation(
        &model,
        model.anchor(),
        ContactOperation::CheckAbandonment(&entry),
        &local,
        &storage_keys(),
    )
    .unwrap();
    let commit = model
        .transact(
            RepositoryTransaction::new_canonical(
                model.profile(),
                model.anchor(),
                vec![RepositoryMutation::ClaimReplay(
                    opaque_state_handle().unwrap(),
                )],
            )
            .unwrap(),
        )
        .unwrap();
    assert!(read_only.finish(Some(commit)).is_err());
    let before = snapshot(&model);
    assert!(
        recovery::prepare_abandon(&model, model.anchor(), checked.entry(), &storage_keys())
            .is_err()
    );
    assert!(before.eq(&snapshot(&model)));
    assert!(model.pinned_contact_histories().next().is_none());
}
