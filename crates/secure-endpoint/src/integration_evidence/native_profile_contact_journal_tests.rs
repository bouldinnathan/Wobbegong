//! Actual prompt child with controlled native/model state, not human acceptance.
use super::*;
use wobbegong_secure_repository::ContactConfirmationPhaseV1;

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn actual_prompt_refuses_same_contact_pin_without_exact_journal_receipt() {
    use crate::integration_evidence::{
        ClientContactCandidateV1, OwnedContactPinRequestV1, owned_contact,
    };

    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    assert!(poll(&mut read, &f).is_pending());
    let mut model = f.replies.respond_contact_commit_before(ceiling);
    let Poll::Ready(Ok(data)) = poll(&mut read, &f) else {
        panic!("missing comparison");
    };
    let mut result = read.finish(data).unwrap();
    let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
    owner
        .start_component(&f.native, &f.intent, &desktop(), peer())
        .unwrap();
    finish(&mut f, &mut owner);
    owner
        .begin_commit_component(&f.native, &f.intent, renderer())
        .unwrap();
    assert!(poll_commit(&mut owner, &f).is_pending());
    let request = f.replies.take_confirmed_contact();
    let Command::ConfirmContact(confirmed) = request.command else {
        unreachable!();
    };
    // This valid lower-level pin installs the same peer and history. It does not
    // carry the original ceremony's exact persisted operation and receipt.
    let (invite, history) = inputs();
    let candidate = ClientContactCandidateV1::from_canonical(&invite, &history).unwrap();
    let verified = candidate.verify_at(InviteDirectionV1::Offer, 800).unwrap();
    let pin = OwnedContactPinRequestV1::new(verified, candidate.history(), None).unwrap();
    let mut prepared =
        owned_contact::prepare(&model, model.anchor(), &pin, &storage_keys()).unwrap();
    let commit = model
        .transact(prepared.take_transaction().unwrap())
        .unwrap();
    let outcome = prepared.finish(Some(commit)).unwrap();
    assert!(outcome.contract_commit().is_some());
    assert!(model.pinned_contact_histories().next().is_some());
    assert!(model.contact_confirmations().next().is_none());
    assert!(
        request
            .reply
            .send(Ok(Response::PinnedContact(outcome)))
            .is_ok()
    );
    assert!(matches!(poll_commit(&mut owner, &f), Poll::Ready(Err(_))));
    assert!(confirmed.check_operation_backing(0).is_err());
    refuse_attempt(&mut f, &mut owner);
    f.core.close();
    drop((result, confirmation, read, intake, owner));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(confirmed);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn actual_prompt_interrupted_after_intent_cannot_apply_or_replay_a_pin() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    assert!(poll(&mut read, &f).is_pending());
    let mut model = f.replies.respond_contact_commit_before(ceiling);
    let Poll::Ready(Ok(data)) = poll(&mut read, &f) else {
        panic!("missing comparison");
    };
    let mut result = read.finish(data).unwrap();
    let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
    owner
        .start_component(&f.native, &f.intent, &desktop(), peer())
        .unwrap();
    finish(&mut f, &mut owner);
    owner
        .begin_commit_component(&f.native, &f.intent, renderer())
        .unwrap();
    assert!(poll_commit(&mut owner, &f).is_pending());
    let request = f.replies.take_confirmed_contact();
    let Command::ConfirmContact(confirmed) = request.command else {
        unreachable!();
    };
    let keys = storage_keys();
    let history = open_identity_history_record_v2(&model, &keys).unwrap();
    let mut plan = prepare_operation(
        &model,
        model.anchor(),
        ContactOperation::Confirmed(&confirmed),
        &history,
        &keys,
    )
    .unwrap();
    let begin = model.transact(plan.take_transaction().unwrap()).unwrap();
    assert!(plan.needs_contact_application());
    assert_eq!(
        model.contact_confirmations().next().unwrap().phase(),
        ContactConfirmationPhaseV1::Prepared
    );
    assert!(model.pinned_contact_histories().next().is_none());
    refuse_attempt(&mut f, &mut owner);
    assert!(request.reply.is_closed());
    assert!(
        plan.advance_contact_application(
            begin,
            &model,
            &history,
            ContactOperation::Confirmed(&confirmed),
            &keys
        )
        .is_err()
    );
    assert!(
        prepare_operation(
            &model,
            model.anchor(),
            ContactOperation::Confirmed(&confirmed),
            &history,
            &keys
        )
        .is_err()
    );
    assert!(model.pinned_contact_histories().next().is_none());
    f.core.close();
    drop((request.reply, result, confirmation, read, intake, owner));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(confirmed);
    assert!(StoragePoolV1::new().is_ok());
}
