//! Real native custody in the existing opt-in private fixture; no GUI authority.
#[path = "native_client_conversation_tests.rs"]
mod conversation_tests;
use super::*;
use crate::integration_evidence::{MessagePageRequestV1, MessagePageV1};

const PAGES: &str = "native-message-pages.ready";
const CANCEL: &str = "native-message-page-cancellation.ready";
const REVOKE: &str = "native-message-page-publication.ready";

fn query() -> MessagePageRequestV1 {
    checked(MessagePageRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        64,
        None,
    ))
}

async fn read(
    owner: &mut Owner,
    query: &MessagePageRequestV1,
) -> Result<MessagePageV1, NativeLifecycleErrorV1> {
    match owner {
        Owner::First(owner) => owner
            .read_message_page_v1(query)
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Owner::Recovered(owner) => owner
            .read_message_page_v1(query)
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }
}

async fn read_control(owner: &Controller) -> Result<MessagePageV1, NativeLifecycleErrorV1> {
    match owner {
        Controller::First(owner) => owner.read_message_page_v1(query()).await,
        Controller::Recovered(owner) => owner.read_message_page_v1(query()).await,
    }
}

fn assert_contains(page: &MessagePageV1, packet: &Packet) {
    let message = page
        .messages()
        .iter()
        .find(|item| item.event_id() == packet.event)
        .unwrap();
    assert!(
        message.body() == packet.body,
        "private fixture body differs"
    );
    assert!(
        message.author_identity() == packet.peer.identity_root(),
        "fixture author differs"
    );
    assert!(
        message.author_device() == packet.sender,
        "fixture device differs"
    );
    assert_eq!(message.retained_bucket(), 800);
    assert_eq!(format!("{page:?}"), "MessagePageV1([redacted])");
}

async fn roundtrip(fixture: &Fixture, kind: Kind) {
    let first = fixture.send(81, true).await;
    fixture.receiver.receive(&first).await;
    let second = fixture.send(82, false).await;
    fixture.receiver.receive(&second).await;
    let before = fixture.receiver.stored(&second).await;
    for _ in 0..2 {
        // Release custody and reopen the actual encrypted database.
        let mut owner = Owner::open(&fixture.receiver).await;
        let page = checked(read(&mut owner, &query()).await);
        assert_contains(&page, &first);
        assert_contains(&page, &second);
        owner.lock();
        owner.assert_cleared(false);
        incoming_released(fixture.receiver.id).await;
        assert_refused(kind, read(&mut owner, &query()).await, false);
    }
    unchanged(&before, &fixture.receiver.stored(&second).await);
    let mut sender = Owner::open(&fixture.sender).await;
    let outbound = checked(read(&mut sender, &query()).await);
    assert!(
        outbound
            .messages()
            .iter()
            .any(|item| item.event_id() == second.event && item.body() == second.body)
    );
    sender.lock();
    fixture.released().await;
}

async fn cancellation(fixture: &Fixture, kind: Kind) {
    let packet = fixture.send(83, false).await;
    fixture.receiver.receive(&packet).await;
    let before = fixture.receiver.stored(&packet).await;
    for point in [Point::MessagePageBegun, Point::MessagePageChecked] {
        // Each cut still receives a fresh owner and requires sticky fencing.
        let mut owner = Owner::open(&fixture.receiver).await;
        cancel_at(point, read(&mut owner, &query())).await;
        owner.assert_cleared(true);
        incoming_released(fixture.receiver.id).await;
        assert_refused(kind, read(&mut owner, &query()).await, true);
        owner.assert_sticky(&fixture.receiver).await;
        unchanged(&before, &fixture.receiver.stored(&packet).await);
    }
    let mut fresh = Owner::open(&fixture.receiver).await;
    assert_contains(&checked(read(&mut fresh, &query()).await), &packet);
    fresh.lock();
    fixture.released().await;
}

async fn publication(fixture: &Fixture, kind: Kind, local: &LocalSet) {
    let packet = fixture.send(84, false).await;
    fixture.receiver.receive(&packet).await;
    let before = fixture.receiver.stored(&packet).await;
    let (owner, observer) = Controller::new(local, kind);
    assert!(matches!(
        read_control(&owner).await,
        Err(NativeLifecycleErrorV1::NotReady)
    ));
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    owner.unlock(&fixture.receiver).await;
    assert_contains(&checked(read_control(&owner).await), &packet);
    let (guard, reached) = recovery_faults::revoke_checked_message_page(observer.clone());
    assert!(matches!(
        read_control(&owner).await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    incoming_released(fixture.receiver.id).await;
    owner.assert_locked();
    assert_refused(kind, read_control(&owner).await, false);
    owner.unlock(&fixture.receiver).await;
    assert_contains(&checked(read_control(&owner).await), &packet);
    owner.shutdown().await;
    unchanged(&before, &fixture.receiver.stored(&packet).await);
    fixture.released().await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_message_pages_restart_cancel_and_revoke_both_roles() {
    let Some(root) = test_root(PAGES) else {
        return;
    };
    // Reuse two fixture pairs, not six: the shared private service deliberately
    // caps retained items at 512. Keep all scenarios and their original bounds;
    // every cancellation/reopen still creates a fresh native owner.
    let mut fixtures = Vec::with_capacity(2);
    for (index, kind) in [Kind::First, Kind::Recovered].into_iter().enumerate() {
        let fixture = checked(
            Box::pin(timeout(CASE_BOUND, async {
                let fixture = Box::pin(Fixture::new(
                    &root,
                    7000 + u16::try_from(index).unwrap() * 10,
                    kind,
                ))
                .await;
                roundtrip(&fixture, kind).await;
                fixture
            }))
            .await,
        );
        fixtures.push((kind, fixture));
    }
    complete(&root, PAGES, b"native-message-pages-v1:2\n");
    for (kind, fixture) in &fixtures {
        checked(Box::pin(timeout(CASE_BOUND, cancellation(fixture, *kind))).await);
    }
    complete(&root, CANCEL, b"native-message-page-cancellation-v1:4\n");
    let local = LocalSet::new();
    checked(
        Box::pin(timeout(
            CASE_BOUND,
            local.run_until(async {
                for (kind, fixture) in &fixtures {
                    publication(fixture, *kind, &local).await;
                }
            }),
        ))
        .await,
    );
    complete(&root, REVOKE, b"native-message-page-publication-v1:2\n");
    conversation_tests::run(&root, &fixtures).await;
}

#[tokio::test(flavor = "current_thread")]
async fn portable_message_page_never_implicitly_unlocks_either_native_role() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut owner = Owner::locked(kind);
        assert_refused(kind, read(&mut owner, &query()).await, false);
        owner.assert_cleared(false);
    }
}
