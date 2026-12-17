//! Actual sealed model intents, never a synthetic human/native confirmation grant.
use super::*;
use crate::integration_evidence::{
    ContactJournalEntryV1, ContactJournalPageV1, ContactJournalRequestV1,
    contact_confirmation_intent::{self, Identity},
    restored_roles,
};
use wobbegong_secure_repository::{ContactConfirmationPhaseV1, ContractCommit};

fn start(
    case: &Case,
    data: &ClientContactComparisonV1,
    verified: VerifiedContact,
    identity: Identity,
) -> Result<Prepared, EndpointError> {
    let working = Working::begin()?;
    // Borrow actual native restoration before preparing a genuine model Plan.
    // This fixture has no ConfirmedContact and cannot execute a native ceremony.
    drop(raw(
        case,
        ContactOperation::Compare(data.candidate(), InviteDirectionV1::Offer, 800),
        &working,
    )?);
    let plan = contact_confirmation_intent::prepare_start(
        &case.model,
        case.model.anchor(),
        case.local(),
        data,
        verified,
        identity,
        &case.keys,
    )?;
    working.bind(PreparedContactOperation::Confirmed(Box::new(plan)))
}

fn begin(case: &mut Case, prepared: &mut Prepared) -> ContractCommit {
    let transaction = prepared.take_transaction().unwrap().unwrap();
    let commit = case.model.transact(transaction).unwrap();
    assert!(native_role_admission::working().is_err());
    install(case, prepared.working()).unwrap();
    commit
}

fn journal(case: &mut Case, request: &ContactJournalRequestV1) -> ContactJournalPageV1 {
    let ContactOperationResult::Journal(page) = complete(case, ContactOperation::Journal(request))
    else {
        panic!("journal required");
    };
    *page
}

fn seed_prepared(
    case: &mut Case,
    data: &ClientContactComparisonV1,
    verified: VerifiedContact,
    n: u8,
) -> Identity {
    let identity = Identity::fresh([n; 32]).unwrap();
    let mut prepared = start(case, data, verified, identity).unwrap();
    begin(case, &mut prepared);
    drop(prepared);
    available();
    identity
}

fn comparison_for_expiration(
    case: &mut Case,
    history: &CanonicalIdentityHistoryV2,
    expiry: u64,
) -> (ClientContactComparisonV1, VerifiedContact) {
    let bytes = contact_capacity_fixture::invite(history, expiry);
    let invite = decode_canonical_contact_invite_v1(
        &bytes,
        crate::integration_evidence::MAX_CONTACT_INVITE_BYTES_V1,
    )
    .unwrap()
    .to_invite();
    let root = history.current_manifest().manifest().identity_root();
    let verified = verify_expiring_contact_v1(
        root,
        root.safety_code(),
        &invite,
        InviteDirectionV1::Offer,
        800,
    )
    .unwrap();
    let candidate = ClientContactCandidateV1::from_canonical(&bytes, history.as_bytes()).unwrap();
    let ContactOperationResult::Comparison(current) = complete(
        case,
        ContactOperation::Compare(&candidate, InviteDirectionV1::Offer, 800),
    ) else {
        panic!("comparison result required");
    };
    (
        ClientContactComparisonV1::from_current(candidate, *current),
        verified,
    )
}

#[test]
fn both_contact_owners_retain_work_across_two_real_model_commits_and_exact_retry() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CONTACT_TWO_COMMIT_CHILD",
        concat!(
            module_path!(),
            "::both_contact_owners_retain_work_across_two_real_model_commits_and_exact_retry"
        ),
        "contact two commits passed",
    ) {
        return;
    }
    let history = peer_history();
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let (mut data, mut verified) = comparison_for_expiration(&mut case, &history, 900);
        for (n, phase) in [
            (11, ContactConfirmationPhaseV1::Applied),
            (12, ContactConfirmationPhaseV1::AlreadyApplied),
        ] {
            if phase == ContactConfirmationPhaseV1::AlreadyApplied {
                // A different confirmation cannot reuse the already-consumed
                // signed invite, including after reopening the repository.
                let before = snapshot(&case.model);
                let mut replay =
                    start(&case, &data, verified, Identity::fresh([n; 32]).unwrap()).unwrap();
                let transaction = replay.take_transaction().unwrap().unwrap();
                assert!(matches!(
                    case.model.transact(transaction),
                    Err(wobbegong_secure_repository::RepositoryError::InvalidContactConfirmation)
                ));
                drop(replay);
                available();
                unchanged(&case, &before);
                // The next real ceremony has a distinct, freshly verified
                // signed invite for the same history. Its exact retry below
                // retains that same invite and original confirmation identity.
                (data, verified) = comparison_for_expiration(&mut case, &history, 901);
            }
            let identity = Identity::fresh([n; 32]).unwrap();
            let before = snapshot(&case.model);
            cancellation(|| start(&case, &data, verified, identity));
            unchanged(&case, &before);
            let mut prepared = start(&case, &data, verified, identity).unwrap();
            assert!(prepared.needs_contact_application());
            let begun = begin(&mut case, &mut prepared);
            let mut prepared = prepared
                .advance_model_for_test(
                    begun,
                    &case.model,
                    case.local(),
                    &data,
                    (verified, identity),
                    &case.keys,
                )
                .unwrap();
            assert!(!prepared.needs_contact_application());
            assert!(native_role_admission::working().is_err());
            let applied = begin(&mut case, &mut prepared);
            let committed = prepared.finish(Some(applied)).unwrap();
            assert!(native_role_admission::working().is_err());
            let ContactOperationResult::Pinned(outcome) = committed.publish().unwrap() else {
                panic!("confirmed pin required");
            };
            assert!(outcome.matches_confirmation(identity));
            assert_eq!(outcome.contract_commit(), Some(applied));
            available();
            case.reopen();
            let before = snapshot(&case.model);
            cancellation(|| start(&case, &data, verified, identity)?.finish(None));
            let mut prepared = start(&case, &data, verified, identity).unwrap();
            assert!(prepared.take_transaction().unwrap().is_none());
            let ContactOperationResult::Pinned(retry) =
                prepared.finish(None).unwrap().publish().unwrap()
            else {
                panic!("confirmed exact retry required");
            };
            assert!(retry.matches_confirmation(identity));
            assert!(retry.contract_commit().is_none());
            available();
            let page = journal(&mut case, &ContactJournalRequestV1::first());
            assert!(
                page.entries()
                    .iter()
                    .any(|entry| entry.phase() == phase && entry.result_commit() == Some(applied))
            );
            for entry in page.entries() {
                assert!(prepare(&case, ContactOperation::Abandon(entry)).is_err());
                available();
            }
            unchanged(&case, &before);
        }
    }
    println!("contact two commits passed");
}

#[test]
fn both_contact_owners_preserve_prepared_journals_after_drop_and_abandon_exact_state() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CONTACT_ABANDON_CHILD",
        concat!(
            module_path!(),
            "::both_contact_owners_preserve_prepared_journals_after_drop_and_abandon_exact_state"
        ),
        "contact abandonment passed",
    ) {
        return;
    }
    let history = peer_history();
    let verified = peer_verified(&history);
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let data = comparison(&mut case, &history);
        let identity = seed_prepared(&mut case, &data, verified, 21);
        assert!(case.model.pinned_contact_histories().next().is_none());
        case.reopen();
        assert!(start(&case, &data, verified, identity).is_err());
        available();
        let request = ContactJournalRequestV1::first();
        cancellation(|| prepare(&case, ContactOperation::Journal(&request))?.finish(None));
        let (mut entries, next) = journal(&mut case, &request).into_parts();
        assert!(next.is_none());
        assert_eq!(entries.len(), 1);
        let entry = entries.pop().unwrap();
        assert_eq!(entry.phase(), ContactConfirmationPhaseV1::Prepared);
        let before = snapshot(&case.model);
        cancellation(|| prepare(&case, ContactOperation::CheckAbandonment(&entry))?.finish(None));
        cancellation(|| prepare(&case, ContactOperation::Abandon(&entry)));
        let ContactOperationResult::AbandonmentChecked(checked) =
            complete(&mut case, ContactOperation::CheckAbandonment(&entry))
        else {
            panic!("checked entry required");
        };
        assert!(checked.entry().same_snapshot(&entry));
        unchanged(&case, &before);
        assert!(
            prepare(&case, ContactOperation::Abandon(&entry))
                .unwrap()
                .finish(None)
                .is_err()
        );
        available();
        let ContactOperationResult::Abandoned(outcome) =
            complete(&mut case, ContactOperation::Abandon(&entry))
        else {
            panic!("abandonment required");
        };
        assert_eq!(outcome.phase(), ContactConfirmationPhaseV1::Abandoned);
        assert_eq!(outcome.claim(), entry.claim());
        assert!(outcome.result_commit().is_some());
        case.reopen();
        let before = snapshot(&case.model);
        assert!(prepare(&case, ContactOperation::Abandon(&entry)).is_err());
        available();
        assert!(prepare(&case, ContactOperation::CheckAbandonment(&entry)).is_err());
        available();
        assert!(start(&case, &data, verified, identity).is_err());
        available();
        assert!(case.model.pinned_contact_histories().next().is_none());
        assert_eq!(
            journal(&mut case, &request).entries()[0].phase(),
            ContactConfirmationPhaseV1::Abandoned
        );
        unchanged(&case, &before);
    }
    println!("contact abandonment passed");
}

#[test]
fn both_contact_owners_bound_actual_journal_capacity_and_preserve_snapshot_continuations() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CONTACT_JOURNAL_CAPACITY_CHILD",
        concat!(
            module_path!(),
            "::both_contact_owners_bound_actual_journal_capacity_and_preserve_snapshot_continuations"
        ),
        "contact journal capacity passed",
    ) {
        return;
    }
    let history = peer_history();
    let verified = peer_verified(&history);
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let data = comparison(&mut case, &history);
        for n in 1..=33 {
            seed_prepared(&mut case, &data, verified, n);
            // Only one operation per peer may remain Prepared. Fill the journal
            // with genuine terminal entries before leaving the final one pending.
            if n < 33 {
                let page = journal(&mut case, &ContactJournalRequestV1::first());
                let pending = page
                    .entries()
                    .iter()
                    .find(|entry| entry.phase() == ContactConfirmationPhaseV1::Prepared)
                    .unwrap();
                complete(&mut case, ContactOperation::Abandon(pending));
            }
        }
        case.reopen();
        let before = snapshot(&case.model);
        let request = ContactJournalRequestV1::first();
        let (entries, next) = journal(&mut case, &request).into_parts();
        assert_eq!(entries.len(), 32);
        let next = ContactJournalRequestV1::continue_from(next.unwrap());
        let (last, end) = journal(&mut case, &next).into_parts();
        assert_eq!(last.len(), 1);
        assert!(end.is_none());
        assert!(
            entries
                .iter()
                .all(|entry| entry.claim().operation() != last[0].claim().operation())
        );
        let working = Working::begin().unwrap();
        let PreparedContactOperation::Journal(mut page) =
            raw(&case, ContactOperation::Journal(&request), &working).unwrap()
        else {
            panic!("raw page required");
        };
        let bound = page.native_backing_bound().unwrap();
        let limit = restored_roles::contact_output_limit().unwrap();
        page.reserve_backing_for_test(limit / size_of::<ContactJournalEntryV1>() + 1);
        assert_eq!(page.entries().len(), 32);
        assert!(page.native_backing_bound().unwrap() > bound);
        assert!(page.native_backing_bound().unwrap() > limit);
        assert!(
            working
                .bind(PreparedContactOperation::Journal(page))
                .is_err()
        );
        available();
        unchanged(&case, &before);
        let pending = entries
            .iter()
            .chain(&last)
            .find(|entry| entry.phase() == ContactConfirmationPhaseV1::Prepared)
            .unwrap();
        complete(&mut case, ContactOperation::Abandon(pending));
        assert!(prepare(&case, ContactOperation::Journal(&next)).is_err());
        available();
    }
    println!("contact journal capacity passed");
}

#[test]
fn both_contact_owners_reject_changed_confirmation_and_corrupt_sealed_journal() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CONTACT_CONFIRM_REFUSAL_CHILD",
        concat!(
            module_path!(),
            "::both_contact_owners_reject_changed_confirmation_and_corrupt_sealed_journal"
        ),
        "contact confirmation refusal passed",
    ) {
        return;
    }
    let history = peer_history();
    let verified = peer_verified(&history);
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let data = comparison(&mut case, &history);
        let identity = Identity::fresh([41; 32]).unwrap();
        let mut prepared = start(&case, &data, verified, identity).unwrap();
        let begun = begin(&mut case, &mut prepared);
        let before = snapshot(&case.model);
        let other = Identity::fresh([41; 32]).unwrap();
        assert!(
            prepared
                .advance_model_for_test(
                    begun,
                    &case.model,
                    case.local(),
                    &data,
                    (verified, other),
                    &case.keys
                )
                .is_err()
        );
        available();
        unchanged(&case, &before);
        assert!(case.model.pinned_contact_histories().next().is_none());
        let (mut entries, _) = journal(&mut case, &ContactJournalRequestV1::first()).into_parts();
        let entry = entries.pop().unwrap();
        let original = case
            .model
            .contact_confirmations()
            .next()
            .unwrap()
            .intent()
            .sealed_intent()
            .as_bytes()
            .to_vec();
        let positions = before
            .windows(original.len())
            .enumerate()
            .filter_map(|(index, bytes)| (bytes == original).then_some(index))
            .collect::<Vec<_>>();
        assert_eq!(positions.len(), 1);
        let mut corrupt = before.clone();
        corrupt[positions[0] + original.len() - 1] ^= 1;
        case.model = decode_snapshot_v1(&corrupt, case.model.profile()).unwrap();
        let request = ContactJournalRequestV1::first();
        for operation in [
            ContactOperation::Journal(&request),
            ContactOperation::CheckAbandonment(&entry),
            ContactOperation::Abandon(&entry),
        ] {
            assert!(prepare(&case, operation).is_err());
            available();
        }
        unchanged(&case, &corrupt);
    }
    println!("contact confirmation refusal passed");
}
