//! Model tests authenticate real sealed intents; native custody is tested separately.
#[path = "contact_abandonment_preflight_tests.rs"]
mod preflight_tests;
use super::super::recovery::{self, ContactJournalEntryV1, ContactJournalRequestV1};
use super::*;

fn page(model: &RepositoryContractModel) -> Vec<ContactJournalEntryV1> {
    let (entries, next) = recovery::read(
        model,
        model.anchor(),
        &ContactJournalRequestV1::first(),
        &storage_keys(),
    )
    .unwrap()
    .into_parts();
    assert!(next.is_none());
    entries
}

fn prepared() -> (
    RepositoryContractModel,
    ClientContactComparisonV1,
    VerifiedContact,
    Identity,
) {
    let (mut model, data, verified) = fixture();
    let id = identity(81);
    let mut plan = start(&model, &data, verified, id);
    begin(&mut model, &mut plan);
    (model, data, verified, id)
}

#[test]
fn authenticated_prepared_abandonment_never_pins_or_replays_the_ceremony() {
    let (mut model, data, verified, id) = prepared();
    let before = model.anchor();
    let original = model
        .contact_confirmation(id.operation)
        .unwrap()
        .intent()
        .clone();
    let entry = page(&model).pop().unwrap();
    let mut plan = recovery::prepare_abandon(&model, before, &entry, &storage_keys()).unwrap();
    assert!(model.pinned_contact_histories().next().is_none());
    let commit = model.transact(plan.take_transaction().unwrap()).unwrap();
    let result = plan.finish(Some(commit)).unwrap();
    assert_eq!(result.phase(), ContactConfirmationPhaseV1::Abandoned);
    assert_eq!(result.result_commit(), Some(commit));
    assert_eq!(commit.generation().get(), before.generation().get() + 1);
    assert!(model.pinned_contact_histories().next().is_none());
    assert!(
        model
            .contact_confirmation(id.operation)
            .unwrap()
            .intent()
            .eq(&original)
    );
    model = reopen(&model);
    assert_eq!(
        page(&model)[0].phase(),
        ContactConfirmationPhaseV1::Abandoned
    );
    assert!(recovery::prepare_abandon(&model, model.anchor(), &entry, &storage_keys()).is_err());
    start_refused(&model, &data, verified, id);
}

#[test]
fn terminal_journal_states_are_readable_but_never_abandonable() {
    let (mut model, _, _) = fixture();
    let (root, history) = contact_history();
    for (index, (n, expected)) in [
        (82, ContactConfirmationPhaseV1::Applied),
        (83, ContactConfirmationPhaseV1::AlreadyApplied),
    ]
    .into_iter()
    .enumerate()
    {
        let (data, verified) =
            comparison_for_expiration(&model, 900 + index as u64, root, &history);
        let id = identity(n);
        let mut plan = start(&model, &data, verified, id);
        let begun = begin(&mut model, &mut plan);
        let plan = advance(plan, begun, &model, &data, verified).unwrap();
        let (_, committed) = finish(&mut model, plan);
        let entry = page(&model)
            .into_iter()
            .find(|e| e.claim().operation() == id.operation)
            .unwrap();
        assert_eq!(entry.phase(), expected);
        assert_eq!(entry.result_commit(), Some(committed));
        let before = snapshot(&model);
        assert!(
            recovery::prepare_abandon(&model, model.anchor(), &entry, &storage_keys()).is_err()
        );
        assert!(before.eq(&snapshot(&model)));
    }
}

#[test]
fn abandonment_needs_unchanged_anchor_exact_record_and_actual_commit() {
    let (mut model, _, _, _) = prepared();
    let entry = page(&model).pop().unwrap();
    let plan = recovery::prepare_abandon(&model, model.anchor(), &entry, &storage_keys()).unwrap();
    assert!(plan.finish(None).is_err());
    let mut plan =
        recovery::prepare_abandon(&model, model.anchor(), &entry, &storage_keys()).unwrap();
    let transaction = plan.take_transaction().unwrap();
    let other = fixture().0;
    assert!(recovery::prepare_abandon(&other, other.anchor(), &entry, &storage_keys()).is_err());
    assert!(recovery::prepare_abandon(&model, other.anchor(), &entry, &storage_keys()).is_err());
    let mut unchanged = model.clone();
    let commit = model.transact(transaction).unwrap();
    assert!(recovery::prepare_abandon(&model, model.anchor(), &entry, &storage_keys()).is_err());
    let second =
        recovery::prepare_abandon(&unchanged, unchanged.anchor(), &entry, &storage_keys()).unwrap();
    assert!(
        second.finish(Some(commit)).is_err(),
        "unconsumed transaction fabricated completion"
    );
    unchanged
        .transact(
            RepositoryTransaction::new_canonical(
                unchanged.profile(),
                unchanged.anchor(),
                vec![RepositoryMutation::ClaimReplay(
                    opaque_state_handle().unwrap(),
                )],
            )
            .unwrap(),
        )
        .unwrap();
    assert!(
        recovery::prepare_abandon(&unchanged, unchanged.anchor(), &entry, &storage_keys()).is_err()
    );
    assert!(plan.finish(Some(commit)).is_ok());
}

#[test]
fn journal_read_and_abandonment_authenticate_sealed_intent_before_returning_data() {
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
        assert!(
            recovery::read(
                &corrupt,
                corrupt.anchor(),
                &ContactJournalRequestV1::first(),
                &storage_keys()
            )
            .is_err()
        );
        assert!(
            recovery::prepare_abandon(&corrupt, corrupt.anchor(), &entry, &storage_keys()).is_err()
        );
    }
    let keys = storage_keys();
    let mut wrong = *keys.ratchet;
    wrong[0] ^= 1;
    let wrong = EvidenceStorageKeys::new(keys.pickle, &wrong, keys.content_wrap).unwrap();
    assert!(
        recovery::read(
            &model,
            model.anchor(),
            &ContactJournalRequestV1::first(),
            &wrong
        )
        .is_err()
    );
    assert!(recovery::prepare_abandon(&model, model.anchor(), &entry, &wrong).is_err());
}

#[test]
fn bounded_pages_cover_exact_journal_once_and_reject_stale_or_foreign_continuation() {
    let (mut model, data, verified) = fixture();
    assert!(page(&model).is_empty());
    for n in 1..=33 {
        let id = identity(n);
        let mut plan = start(&model, &data, verified, id);
        let begun = begin(&mut model, &mut plan);
        model
            .transact(
                RepositoryTransaction::new_canonical(
                    model.profile(),
                    model.anchor(),
                    vec![RepositoryMutation::AbandonContactConfirmation(
                        ContactConfirmationClaimV1::new(id.operation, begun),
                    )],
                )
                .unwrap(),
            )
            .unwrap();
    }
    let first = || {
        recovery::read(
            &model,
            model.anchor(),
            &ContactJournalRequestV1::first(),
            &storage_keys(),
        )
        .unwrap()
    };
    let (entries, cursor) = first().into_parts();
    assert_eq!(entries.len(), 32);
    let second = recovery::read(
        &model,
        model.anchor(),
        &ContactJournalRequestV1::continue_from(cursor.unwrap()),
        &storage_keys(),
    )
    .unwrap();
    let (last, cursor) = second.into_parts();
    assert_eq!(last.len(), 1);
    assert!(cursor.is_none());
    let actual: Vec<_> = entries
        .iter()
        .chain(&last)
        .map(ContactJournalEntryV1::claim)
        .collect();
    let expected: Vec<_> = model
        .contact_confirmations()
        .map(ContactConfirmationRecordV1::claim)
        .collect();
    assert!(actual.eq(&expected));
    let foreign = fixture().0;
    let request = ContactJournalRequestV1::continue_from(first().into_parts().1.unwrap());
    assert!(recovery::read(&foreign, foreign.anchor(), &request, &storage_keys()).is_err());
    let request = ContactJournalRequestV1::continue_from(first().into_parts().1.unwrap());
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
    assert!(recovery::read(&model, model.anchor(), &request, &storage_keys()).is_err());
}
