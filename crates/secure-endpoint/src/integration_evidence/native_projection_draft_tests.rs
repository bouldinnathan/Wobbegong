//! Actual private native custody; opt-in execution is required for acceptance.
use super::*;
use crate::integration_evidence::{
    ClientConversationV1, ClientMessageDraftRequestV1, ClientMessageDraftV1, client_conversation,
    native_carrier_admission::tests::available, retain_pinned_contact_history_v2,
};

const DRAFTS: &str = "native-projection-drafts.ready";
const CANCEL: &str = "native-projection-draft-cancellation.ready";
const REFUSE: &str = "native-projection-draft-refusal.ready";
const REVOKE: &str = "native-projection-draft-publication.ready";

fn body() -> String {
    let mut text = "é".repeat((crate::MAX_TEXT_BODY_BYTES - 2) / 2);
    text.push('\0');
    text.push('x');
    assert_eq!(text.len(), crate::MAX_TEXT_BODY_BYTES);
    text
}

fn request(context: &ClientConversationV1) -> ClientMessageDraftRequestV1 {
    checked(ClientMessageDraftRequestV1::new(context, &body()))
}

async fn resolve(owner: &mut Owner, peer: VerifiedContact) -> ClientConversationV1 {
    match owner {
        Owner::First(owner) => checked(owner.resolve_client_conversation_v1(peer).await),
        Owner::Recovered(owner) => checked(owner.resolve_client_conversation_v1(peer).await),
    }
}

async fn prepare(
    owner: &mut Owner,
    request: ClientMessageDraftRequestV1,
) -> Result<ClientMessageDraftV1, NativeLifecycleErrorV1> {
    match owner {
        Owner::First(owner) => owner
            .prepare_client_message_draft_v1(request)
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Owner::Recovered(owner) => owner
            .prepare_client_message_draft_v1(request)
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }
}

async fn prepare_control(
    owner: &Controller,
    request: ClientMessageDraftRequestV1,
) -> Result<ClientMessageDraftV1, NativeLifecycleErrorV1> {
    match owner {
        Controller::First(owner) => owner.prepare_client_message_draft_v1(request).await,
        Controller::Recovered(owner) => owner.prepare_client_message_draft_v1(request).await,
    }
}

async fn sealed_snapshot(party: &Party) -> Vec<u8> {
    incoming_released(party.id).await;
    let repository = checked(LinuxEncryptedRepository::open(party.config.clone()).await);
    let bytes = snapshot(&repository);
    drop(repository);
    incoming_released(party.id).await;
    bytes
}

fn assert_draft(draft: &ClientMessageDraftV1, fixture: &Fixture, context: &ClientConversationV1) {
    assert!(draft.body() == body(), "private fixture draft text differs");
    assert_eq!(
        draft.conversation().conversation_id(),
        context.conversation_id()
    );
    assert_eq!(
        draft.conversation().local_identity(),
        fixture.receiver.contact.identity_root()
    );
    assert_eq!(
        draft.author_manifest_hash(),
        fixture
            .receiver
            .history
            .current_manifest()
            .manifest()
            .manifest_hash()
    );
    assert_eq!(
        draft.peer_manifest_hash(),
        fixture
            .sender
            .history
            .current_manifest()
            .manifest()
            .manifest_hash()
    );
    available();
}

async fn roundtrip(fixture: &Fixture, kind: Kind) -> ClientConversationV1 {
    let before = sealed_snapshot(&fixture.receiver).await;
    let mut owner = Owner::open(&fixture.receiver).await;
    let context = resolve(&mut owner, fixture.sender.contact).await;
    // Unpolled work must not start or consume the original owner.
    drop(prepare(&mut owner, request(&context)));
    available();
    assert_draft(
        &checked(prepare(&mut owner, request(&context)).await),
        fixture,
        &context,
    );
    owner.lock();
    incoming_released(fixture.receiver.id).await;
    assert_refused(kind, prepare(&mut owner, request(&context)).await, false);
    let mut owner = Owner::open(&fixture.receiver).await;
    assert_draft(
        &checked(prepare(&mut owner, request(&context)).await),
        fixture,
        &context,
    );
    owner.lock();
    fixture.released().await;
    assert!(
        sealed_snapshot(&fixture.receiver).await == before,
        "native draft changed storage"
    );
    context
}

async fn cancellation(fixture: &Fixture, kind: Kind, context: &ClientConversationV1) {
    let before = sealed_snapshot(&fixture.receiver).await;
    for point in [
        Point::ClientMessageDraftBegun,
        Point::ClientMessageDraftChecked,
    ] {
        let mut owner = Owner::open(&fixture.receiver).await;
        cancel_at(point, prepare(&mut owner, request(context))).await;
        owner.assert_cleared(true);
        incoming_released(fixture.receiver.id).await;
        available();
        assert_refused(kind, prepare(&mut owner, request(context)).await, true);
        owner.assert_sticky(&fixture.receiver).await;
    }
    assert!(
        sealed_snapshot(&fixture.receiver).await == before,
        "cancelled draft changed storage"
    );
}

// A genuine descriptor from an authenticated COPY with a pin absent from the
// actual native store. Only the descriptor leaves custody; the copy is discarded.
// This can supply adversarial input, never a successful native result or permit.
async fn missing_pin_context(party: &Party, missing: &Party) -> ClientConversationV1 {
    incoming_released(party.id).await;
    let mut repository = checked(LinuxEncryptedRepository::open(party.config.clone()).await);
    let expected = repository.anchor();
    let context = checked(
        repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                let mut copy = model.clone();
                let anchor = copy.anchor();
                checked(retain_pinned_contact_history_v2(
                    &mut copy,
                    anchor,
                    missing.contact,
                    &missing.history,
                    None,
                    &keys,
                ));
                checked(client_conversation::resolve(
                    &copy,
                    copy.anchor(),
                    &party.history,
                    party.device,
                    missing.contact,
                    &keys,
                ))
            })
            .await,
    );
    drop(repository);
    incoming_released(party.id).await;
    context
}

async fn refusal(fixture: &Fixture, kind: Kind, missing: &Party) {
    let before = sealed_snapshot(&fixture.receiver).await;
    let context = missing_pin_context(&fixture.receiver, missing).await;
    let mut owner = Owner::open(&fixture.receiver).await;
    assert_refused(kind, prepare(&mut owner, request(&context)).await, true);
    owner.assert_cleared(true);
    incoming_released(fixture.receiver.id).await;
    available();
    owner.assert_sticky(&fixture.receiver).await;
    assert!(
        sealed_snapshot(&fixture.receiver).await == before,
        "missing-pin draft changed storage"
    );
    incoming_released(missing.id).await;
}

async fn publication(
    fixture: &Fixture,
    kind: Kind,
    context: &ClientConversationV1,
    local: &LocalSet,
) {
    let before = sealed_snapshot(&fixture.receiver).await;
    let (owner, observer) = Controller::new(local, kind);
    assert!(matches!(
        prepare_control(&owner, request(context)).await,
        Err(NativeLifecycleErrorV1::NotReady)
    ));
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    owner.unlock(&fixture.receiver).await;
    assert_draft(
        &checked(prepare_control(&owner, request(context)).await),
        fixture,
        context,
    );
    let (guard, reached) = recovery_faults::revoke_checked_client_message_draft(observer.clone());
    assert!(matches!(
        prepare_control(&owner, request(context)).await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    incoming_released(fixture.receiver.id).await;
    available();
    owner.assert_locked();
    assert_refused(kind, prepare_control(&owner, request(context)).await, false);
    owner.unlock(&fixture.receiver).await;
    assert_draft(
        &checked(prepare_control(&owner, request(context)).await),
        fixture,
        context,
    );
    owner.shutdown().await;
    fixture.released().await;
    assert!(
        sealed_snapshot(&fixture.receiver).await == before,
        "revoked draft changed storage"
    );
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a separately selected disposable native custody campaign"]
async fn native_projection_drafts_restart_cancel_refuse_and_revoke_both_roles() {
    let Some(root) = test_root(DRAFTS) else {
        return;
    };
    let mut fixtures = Vec::with_capacity(2);
    for (index, kind) in [Kind::First, Kind::Recovered].into_iter().enumerate() {
        let id = 28_000 + u16::try_from(index).unwrap() * 10;
        let (fixture, context, missing) = checked(
            Box::pin(timeout(CASE_BOUND, async {
                let fixture = Box::pin(Fixture::new(&root, id, kind)).await;
                let context = roundtrip(&fixture, kind).await;
                let missing = Party::first(&root, id + 3).await;
                (fixture, context, missing)
            }))
            .await,
        );
        fixtures.push((kind, fixture, context, missing));
    }
    complete(&root, DRAFTS, b"native-projection-drafts-v1:2\n");
    for (kind, fixture, context, _) in &fixtures {
        checked(Box::pin(timeout(CASE_BOUND, cancellation(fixture, *kind, context))).await);
    }
    complete(
        &root,
        CANCEL,
        b"native-projection-draft-cancellation-v1:4\n",
    );
    for (kind, fixture, _, missing) in &fixtures {
        checked(Box::pin(timeout(CASE_BOUND, refusal(fixture, *kind, missing))).await);
    }
    complete(&root, REFUSE, b"native-projection-draft-refusal-v1:2\n");
    let local = LocalSet::new();
    for (kind, fixture, context, _) in &fixtures {
        checked(
            Box::pin(timeout(
                CASE_BOUND,
                local.run_until(publication(fixture, *kind, context, &local)),
            ))
            .await,
        );
    }
    complete(&root, REVOKE, b"native-projection-draft-publication-v1:2\n");
}
