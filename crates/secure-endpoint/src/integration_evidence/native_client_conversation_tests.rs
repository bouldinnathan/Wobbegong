//! Follow-on controls using the same two private native fixture pairs. No new
//! fixture identities, installed keyring, GUI grant or runtime test constructor.
use super::*;
use crate::integration_evidence::{
    ClientConversationListRequestV1, ClientConversationListV1, ClientConversationV1,
    ClientConversationViewV1, ClientMessageViewV1,
};
use wobbegong_secure_client_contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    decode_canonical_response_v1, encode_response_into_v1, encoded_response_len_v1,
    response::{
        AuthorV1, ResponseDecodeLimitsV1, UntrustedResponseEnvelopeV1, UntrustedResponseV1,
        UntrustedViewV1,
    },
};
use wobbegong_secure_identity::VerifiedContact;

const CONTEXT: &str = "native-client-conversation.ready";
const CANCEL: &str = "native-client-conversation-cancellation.ready";
const REVOKE: &str = "native-client-conversation-publication.ready";
const CATALOGUE: &str = "native-client-catalogue.ready";

fn catalogue_query() -> ClientConversationListRequestV1 {
    checked(ClientConversationListRequestV1::new(1, None))
}

async fn list(owner: &mut Owner) -> Result<ClientConversationListV1, NativeLifecycleErrorV1> {
    match owner {
        Owner::First(owner) => owner
            .list_client_conversations_v1(&catalogue_query())
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Owner::Recovered(owner) => owner
            .list_client_conversations_v1(&catalogue_query())
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }
}

fn list_control(
    owner: &Controller,
) -> std::pin::Pin<Box<dyn Future<Output = Result<ClientConversationListV1, NativeLifecycleErrorV1>>>>
{
    match owner {
        Controller::First(owner) => Box::pin(owner.list_client_conversations_v1(catalogue_query())),
        Controller::Recovered(owner) => {
            Box::pin(owner.list_client_conversations_v1(catalogue_query()))
        }
    }
}

fn assert_catalogue(page: &mut ClientConversationListV1, fixture: &Fixture) {
    assert_eq!(page.conversations().len(), 1);
    assert!(page.history_bytes() > 0);
    assert_eq!(
        page.conversations()[0].local_identity(),
        fixture.receiver.contact.identity_root()
    );
    assert_eq!(
        page.conversations()[0].peer_identity(),
        fixture.sender.contact.identity_root()
    );
    assert!(page.take_next_cursor().is_none());
}

// Actual native first/recovered pages, but these are explicitly unissued names.
// Encoding/decoding exercises data conversion, not core/GUI output admission.
fn assert_catalogue_projection(page: ClientConversationListV1, fixture: &Fixture) {
    let allocation = page.conversations().as_ptr();
    let (view, next) = checked(ClientConversationViewV1::from_page(page));
    assert_eq!(view.len(), 1);
    assert_eq!(view.conversations().as_ptr(), allocation);
    assert!(next.is_none());
    assert_eq!(
        view.conversations()[0].local_identity(),
        fixture.receiver.contact.identity_root()
    );
    let name = [235; 16];
    let refs = [checked(UntrustedReferenceV1::new(
        ReferenceKindV1::Conversation,
        &name,
    ))];
    checked(view.with_view(&refs, None, |payload| {
        let response = checked(UntrustedResponseEnvelopeV1::new(
            &[236; 16],
            UntrustedResponseV1::ViewDelivery {
                control_number: u64::MAX,
                view_token: &[237; 16],
                projection_generation: u64::MAX,
                remaining_age_ms: 5000,
                payload,
            },
        ));
        let length = checked(encoded_response_len_v1(&response));
        assert!(length <= wobbegong_secure_client_contract::response::MAX_RESPONSE_BYTES_V1);
        let mut bytes = zeroize::Zeroizing::new(vec![0; length]);
        assert_eq!(
            checked(encode_response_into_v1(&response, &mut bytes)),
            length
        );
        let decoded = checked(decode_canonical_response_v1(
            &bytes,
            ResponseDecodeLimitsV1::default(),
        ));
        let UntrustedResponseV1::ViewDelivery {
            payload: UntrustedViewV1::ConversationList { entries, cursor },
            ..
        } = decoded.record()
        else {
            panic!("wrong native catalogue projection")
        };
        assert_eq!(entries.len(), 1);
        assert!(cursor.is_none());
        let entry = entries.get(0).unwrap();
        assert_eq!(entry.ordinal, 1);
        assert_eq!(entry.conversation.opaque(), &name);
        assert_eq!(
            entry.peer_identity,
            &fixture.sender.contact.identity_root().to_bytes()
        );
    }));
}

async fn catalogue(fixture: &Fixture, kind: Kind, local: &LocalSet) {
    let before = sealed_snapshot(&fixture.receiver).await;
    // Neither request contains a peer/root/manifest supplied by the caller.
    for _ in 0..2 {
        let mut owner = Owner::open(&fixture.receiver).await;
        let mut page = checked(list(&mut owner).await);
        assert_catalogue(&mut page, fixture);
        let descriptor = &page.conversations()[0];
        let resolved = checked(resolve(&mut owner, fixture.sender.contact).await);
        assert_eq!(descriptor.conversation_id(), resolved.conversation_id());
        let messages = checked(read(&mut owner, &query(descriptor)).await);
        assert_page(&messages, fixture);
        assert_client_view(messages, descriptor, AuthorV1::Peer);
        assert_catalogue_projection(checked(list(&mut owner).await), fixture);
        owner.lock();
        incoming_released(fixture.receiver.id).await;
        assert_refused(kind, list(&mut owner).await, false);
    }
    for point in [Point::ClientCatalogueBegun, Point::ClientCatalogueChecked] {
        let mut owner = Owner::open(&fixture.receiver).await;
        cancel_at(point, list(&mut owner)).await;
        owner.assert_cleared(true);
        incoming_released(fixture.receiver.id).await;
        assert_refused(kind, list(&mut owner).await, true);
        owner.assert_sticky(&fixture.receiver).await;
    }
    let (owner, observer) = Controller::new(local, kind);
    assert!(matches!(
        list_control(&owner).await,
        Err(NativeLifecycleErrorV1::NotReady)
    ));
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    owner.unlock(&fixture.receiver).await;
    let stale = list_control(&owner);
    observer.observe(NativeLifecycleObservationV1::SessionLocked);
    observer.observe(NativeLifecycleObservationV1::Active);
    assert!(matches!(
        stale.await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    incoming_released(fixture.receiver.id).await;
    owner.assert_locked();
    owner.unlock(&fixture.receiver).await;
    assert_catalogue(&mut checked(list_control(&owner).await), fixture);
    assert_catalogue_projection(checked(list_control(&owner).await), fixture);
    let (guard, reached) = recovery_faults::revoke_checked_client_catalogue(observer.clone());
    assert!(matches!(
        list_control(&owner).await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    incoming_released(fixture.receiver.id).await;
    owner.assert_locked();
    assert_refused(kind, list_control(&owner).await, false);
    owner.unlock(&fixture.receiver).await;
    let mut page = checked(list_control(&owner).await);
    assert_catalogue(&mut page, fixture);
    assert_page(
        &checked(read_control(&owner, &page.conversations()[0]).await),
        fixture,
    );
    // Both public facades must release their immutable borrow at invocation.
    // A retained, never-polled read cannot keep the actual native owner alive.
    let retained = list_control(&owner);
    owner.shutdown().await;
    assert!(matches!(
        retained.await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    incoming_released(fixture.receiver.id).await;
    catalogue_retained_cancellation(fixture, kind, local).await;
    assert!(
        sealed_snapshot(&fixture.receiver).await == before,
        "catalogue changed native state"
    );
    fixture.released().await;
}

async fn catalogue_retained_cancellation(fixture: &Fixture, kind: Kind, local: &LocalSet) {
    for point in [Point::ClientCatalogueBegun, Point::ClientCatalogueChecked] {
        for shutdown in [false, true] {
            let (owner, observer) = Controller::new(local, kind);
            observer.observe(NativeLifecycleObservationV1::Active);
            tokio::task::yield_now().await;
            owner.unlock(&fixture.receiver).await;
            let (guard, reached) = recovery_faults::arm(point);
            let mut retained = list_control(&owner);
            checked(
                timeout(BOUND, async {
                    tokio::select! { biased;
                        result = reached => checked(result),
                        _ = &mut retained => panic!("catalogue missed its fixed cancellation cut"),
                    }
                })
                .await,
            );
            if shutdown {
                owner.shutdown().await;
                assert!(matches!(
                    retained.await,
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
            } else {
                drop(retained);
                incoming_released(fixture.receiver.id).await;
                // Cancelling an already-started native read leaves a sticky
                // fence, not merely an ordinary locked/reunlockable session.
                match &owner {
                    Controller::First(owner) => {
                        assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced);
                    }
                    Controller::Recovered(owner) => {
                        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
                    }
                }
                assert_refused(kind, list_control(&owner).await, true);
                owner.shutdown().await;
            }
            drop(guard);
            incoming_released(fixture.receiver.id).await;
        }
    }
}

async fn resolve(
    owner: &mut Owner,
    peer: VerifiedContact,
) -> Result<ClientConversationV1, NativeLifecycleErrorV1> {
    match owner {
        Owner::First(owner) => owner
            .resolve_client_conversation_v1(peer)
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Owner::Recovered(owner) => owner
            .resolve_client_conversation_v1(peer)
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }
}

async fn resolve_control(
    owner: &Controller,
    peer: VerifiedContact,
) -> Result<ClientConversationV1, NativeLifecycleErrorV1> {
    match owner {
        Controller::First(owner) => owner.resolve_client_conversation_v1(peer).await,
        Controller::Recovered(owner) => owner.resolve_client_conversation_v1(peer).await,
    }
}

fn query(context: &ClientConversationV1) -> MessagePageRequestV1 {
    checked(MessagePageRequestV1::for_conversation(context, 64, None))
}

async fn read_control(
    owner: &Controller,
    context: &ClientConversationV1,
) -> Result<MessagePageV1, NativeLifecycleErrorV1> {
    match owner {
        Controller::First(owner) => owner.read_message_page_v1(query(context)).await,
        Controller::Recovered(owner) => owner.read_message_page_v1(query(context)).await,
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

// Existing pairwise sessions are already bootstrapped by the prior page cases.
// New IDs do not relabel their legacy conversation or change the wire codec.
async fn exchange(fixture: &Fixture, context: &ClientConversationV1, id: u8) {
    let event = EventId::from_bytes([id; 32]);
    let request = checked(OwnedDmRequestV1::new(
        context.conversation_id(),
        event,
        fixture
            .sender
            .history
            .current_manifest()
            .manifest()
            .generation(),
        BODY,
        fixture.receiver.contact,
        checked(ExpiryBucket::new(800)),
        &fixture.routes,
        &[],
        800,
    ));
    let mut sender = Owner::open(&fixture.sender).await;
    let sent = match &mut sender {
        Owner::First(owner) => checked(Box::pin(owner.prepare_and_commit_dm_v1(&request)).await),
        Owner::Recovered(owner) => {
            checked(Box::pin(owner.prepare_and_commit_dm_v1(&request)).await)
        }
    };
    assert_eq!(sent.submissions().len(), fixture.routes.len());
    assert!(!sent.may_report_local_durable());
    sender.lock();
    incoming_released(fixture.sender.id).await;
    let submission = &sent.submissions()[0];
    let incoming = checked(OwnedIncomingRequestV1::new(
        context.conversation_id(),
        fixture.sender.contact,
        fixture.sender.device,
        checked(ExpiryBucket::new(800)),
        &fixture.routes[0],
        submission.durable_operation_id(),
        submission.ciphertext().as_bytes(),
    ));
    let mut receiver = Owner::open(&fixture.receiver).await;
    let outcome = checked(receiver.receive(&incoming).await);
    assert!(!outcome.may_report_local_durable());
    assert!(!outcome.is_duplicate());
    receiver.lock();
    fixture.released().await;
}

fn assert_page(page: &MessagePageV1, fixture: &Fixture) {
    assert_eq!(page.messages().len(), 2);
    for id in [85, 86] {
        assert!(
            page.messages()
                .iter()
                .any(|item| item.event_id() == EventId::from_bytes([id; 32])
                    && item.body() == BODY
                    && item.author_identity() == fixture.sender.contact.identity_root()
                    && item.author_device() == fixture.sender.device),
            "bound native fixture message missing"
        );
    }
}

fn assert_client_view(page: MessagePageV1, context: &ClientConversationV1, author: AuthorV1) {
    let (view, next) = checked(ClientMessageViewV1::from_page(context, page));
    assert!(next.is_none());
    assert_eq!(view.len(), 2);
    checked(view.with_view(
        checked(UntrustedReferenceV1::new(
            ReferenceKindV1::Conversation,
            &[221; 16],
        )),
        None,
        |payload| {
            let response = checked(UntrustedResponseEnvelopeV1::new(
                &[222; 16],
                UntrustedResponseV1::ViewDelivery {
                    control_number: 1,
                    view_token: &[223; 16],
                    projection_generation: 1,
                    remaining_age_ms: 1,
                    payload,
                },
            ));
            let mut bytes =
                zeroize::Zeroizing::new(vec![0; checked(encoded_response_len_v1(&response))]);
            checked(encode_response_into_v1(&response, &mut bytes));
            let decoded = checked(decode_canonical_response_v1(
                &bytes,
                ResponseDecodeLimitsV1::default(),
            ));
            let UntrustedResponseV1::ViewDelivery {
                payload: UntrustedViewV1::MessagePage { items, cursor, .. },
                ..
            } = decoded.record()
            else {
                panic!("native fixture projection kind differs")
            };
            assert!(cursor.is_none());
            assert_eq!(items.len(), 2);
            for index in 0..2 {
                let item = items.get(index).unwrap();
                assert_eq!(usize::from(item.ordinal), index + 1);
                assert_eq!(item.author, author);
                assert!(
                    item.body == BODY && item.owned_event.is_none(),
                    "native fixture projection differs"
                );
            }
        },
    ));
}

async fn roundtrip(fixture: &Fixture, kind: Kind) {
    let mut sender = Owner::open(&fixture.sender).await;
    let context = checked(resolve(&mut sender, fixture.receiver.contact).await);
    sender.lock();
    incoming_released(fixture.sender.id).await;
    assert_refused(
        Kind::First,
        resolve(&mut sender, fixture.receiver.contact).await,
        false,
    );
    for id in [85, 86] {
        exchange(fixture, &context, id).await;
    }
    let before = sealed_snapshot(&fixture.receiver).await;
    for _ in 0..2 {
        let mut owner = Owner::open(&fixture.receiver).await;
        let receiver = checked(resolve(&mut owner, fixture.sender.contact).await);
        assert_eq!(receiver.conversation_id(), context.conversation_id());
        assert_eq!(receiver.local_identity(), context.peer_identity());
        assert_eq!(receiver.peer_identity(), context.local_identity());
        let page = checked(read(&mut owner, &query(&receiver)).await);
        assert_page(&page, fixture);
        assert_client_view(page, &receiver, AuthorV1::Peer);
        owner.lock();
        incoming_released(fixture.receiver.id).await;
    }
    assert!(
        sealed_snapshot(&fixture.receiver).await == before,
        "bound reads changed native state"
    );
    let mut sender = Owner::open(&fixture.sender).await;
    let page = checked(read(&mut sender, &query(&context)).await);
    assert_page(&page, fixture);
    assert_client_view(page, &context, AuthorV1::SelfAuthored);
    sender.lock();
    incoming_released(fixture.sender.id).await;
    // Same logical conversation, but descriptor belongs to the other local
    // device/root. Even the first page must reject and retire native custody.
    let mut receiver = Owner::open(&fixture.receiver).await;
    assert!(read(&mut receiver, &query(&context)).await.is_err());
    receiver.assert_cleared(true);
    receiver.assert_sticky(&fixture.receiver).await;
    assert_refused(
        kind,
        resolve(&mut receiver, fixture.sender.contact).await,
        true,
    );
    fixture.released().await;
}

async fn cancellation(fixture: &Fixture, kind: Kind) {
    let before = sealed_snapshot(&fixture.receiver).await;
    for point in [
        Point::ClientConversationBegun,
        Point::ClientConversationChecked,
    ] {
        let mut owner = Owner::open(&fixture.receiver).await;
        cancel_at(point, resolve(&mut owner, fixture.sender.contact)).await;
        owner.assert_cleared(true);
        incoming_released(fixture.receiver.id).await;
        assert_refused(
            kind,
            resolve(&mut owner, fixture.sender.contact).await,
            true,
        );
        owner.assert_sticky(&fixture.receiver).await;
    }
    assert!(
        sealed_snapshot(&fixture.receiver).await == before,
        "cancelled resolver changed state"
    );
    let mut fresh = Owner::open(&fixture.receiver).await;
    let context = checked(resolve(&mut fresh, fixture.sender.contact).await);
    assert_page(&checked(read(&mut fresh, &query(&context)).await), fixture);
    fresh.lock();
    fixture.released().await;
}

async fn publication(fixture: &Fixture, kind: Kind, local: &LocalSet) {
    let before = sealed_snapshot(&fixture.receiver).await;
    let (owner, observer) = Controller::new(local, kind);
    assert!(matches!(
        resolve_control(&owner, fixture.sender.contact).await,
        Err(NativeLifecycleErrorV1::NotReady)
    ));
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    owner.unlock(&fixture.receiver).await;
    let context = checked(resolve_control(&owner, fixture.sender.contact).await);
    assert_page(&checked(read_control(&owner, &context).await), fixture);
    let (guard, reached) = recovery_faults::revoke_checked_client_conversation(observer.clone());
    assert!(matches!(
        resolve_control(&owner, fixture.sender.contact).await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    incoming_released(fixture.receiver.id).await;
    owner.assert_locked();
    assert_refused(
        kind,
        resolve_control(&owner, fixture.sender.contact).await,
        false,
    );
    owner.unlock(&fixture.receiver).await;
    let context = checked(resolve_control(&owner, fixture.sender.contact).await);
    // Keep the actual observation source alive through the fresh re-unlock;
    // revocation and source loss are distinct lifecycle events.
    let (guard, reached) = recovery_faults::revoke_checked_message_page(observer.clone());
    assert!(matches!(
        read_control(&owner, &context).await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    incoming_released(fixture.receiver.id).await;
    owner.assert_locked();
    owner.unlock(&fixture.receiver).await;
    assert_page(&checked(read_control(&owner, &context).await), fixture);
    owner.shutdown().await;
    assert!(
        sealed_snapshot(&fixture.receiver).await == before,
        "publication resolver changed state"
    );
    fixture.released().await;
}

pub(super) async fn run(root: &Path, fixtures: &[(Kind, Fixture)]) {
    for (kind, fixture) in fixtures {
        checked(Box::pin(timeout(CASE_BOUND, roundtrip(fixture, *kind))).await);
    }
    complete(root, CONTEXT, b"native-client-conversation-v1:2\n");
    for (kind, fixture) in fixtures {
        checked(Box::pin(timeout(CASE_BOUND, cancellation(fixture, *kind))).await);
    }
    complete(
        root,
        CANCEL,
        b"native-client-conversation-cancellation-v1:4\n",
    );
    let local = LocalSet::new();
    for (kind, fixture) in fixtures {
        checked(
            Box::pin(timeout(
                CASE_BOUND,
                local.run_until(publication(fixture, *kind, &local)),
            ))
            .await,
        );
    }
    complete(
        root,
        REVOKE,
        b"native-client-conversation-publication-v1:2\n",
    );
    for (kind, fixture) in fixtures {
        checked(
            Box::pin(timeout(
                CASE_BOUND,
                local.run_until(catalogue(fixture, *kind, &local)),
            ))
            .await,
        );
    }
    complete(root, CATALOGUE, b"native-client-catalogue-v1:2\n");
}
