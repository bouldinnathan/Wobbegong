//! Actual core ancestry with controlled queue replies, not native custody acceptance.
use super::*;
#[path = "native_profile_draft_delivery_tests.rs"]
mod delivery;
#[path = "native_client_draft_tests.rs"]
mod dispatch;
#[path = "native_profile_draft_send_tests.rs"]
mod send;
use crate::integration_evidence::NativeProfileMessageDraftReadV1;
use wobbegong_secure_client_session::{CoreMessageDraftHandoffV1, CoreMessageDraftWorkV1};

#[test]
fn charged_draft_actual_worker_futures_fit_original_backing_for_both_roles() {
    Manual::assert_draft_worker_bounds();
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn valid_draft_data_with_another_requests_charge_is_refused() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(
        &files,
        &[
            (0, "one.db", ProfileSlotIntentV1::OpenExisting),
            (1, "two.db", ProfileSlotIntentV1::OpenExisting),
        ],
    );
    let local = LocalSet::new();
    let mut a = Fixture::new(&local, &registry);
    let mut b = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, a.pool.clone());
    a.replies.seed_message_snapshot();
    b.replies.seed_message_snapshot();
    let mut ap = populated(&mut a, 2);
    let an = lookup_names(&mut ap, &a);
    publish_catalogue(&mut ap, &mut a);
    let mut bp = populated(&mut b, 2);
    let bn = lookup_names(&mut bp, &b);
    publish_catalogue(&mut bp, &mut b);
    let mut ah = a.core.install_message_draft_handoff(&a.handoff).unwrap();
    let mut bh = b.core.install_message_draft_handoff(&b.handoff).unwrap();
    let aw = work(&mut a, &mut ah, &an[0]);
    let bw = work(&mut b, &mut bh, &bn[0]);
    let mut ar = ap
        .prepare_draft_component(&a.native, &a.intent, aw)
        .unwrap();
    let mut br = bp
        .prepare_draft_component(&b.native, &b.intent, bw)
        .unwrap();
    assert!(poll(&mut ar, &ap, &a).is_pending());
    assert!(poll(&mut br, &bp, &b).is_pending());
    a.replies.respond_swapped_draft_charges(&mut b.replies);
    assert!(matches!(poll(&mut ar, &ap, &a), Poll::Ready(Err(_))));
    assert!(matches!(poll(&mut br, &bp, &b), Poll::Ready(Err(_))));
    a.core.close();
    b.core.close();
    drop((ar, br, ap, bp, ah, bh));
    a.finish(&local).await;
    b.finish(&local).await;
}
fn work(
    f: &mut Fixture,
    handoff: &mut CoreMessageDraftHandoffV1,
    name: &LookupName,
) -> CoreMessageDraftWorkV1 {
    queue(
        &mut f.core,
        &mut f.client,
        5,
        UntrustedCommandV1::PrepareDraft {
            conversation: name.reference(),
            body: "literal é\0 draft",
        },
    );
    accepted(&mut f.core, &mut f.client, 5, CommandKindV1::PrepareDraft);
    let mut captured = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        captured = handoff.take_request().unwrap();
        captured.is_some()
    });
    captured.unwrap()
}
fn poll(
    read: &mut NativeProfileMessageDraftReadV1,
    page: &NativeProfileCatalogueV1,
    f: &Fixture,
) -> Poll<Result<crate::integration_evidence::NativeProfileMessageDraftV1>> {
    read.poll_component(
        &mut Context::from_waker(Waker::noop()),
        page,
        &f.native,
        &f.intent,
    )
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn charged_catalogue_draft_uses_exact_reply_then_refuses_without_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    f.replies.seed_message_snapshot();
    let mut page = populated(&mut f, 2);
    let names = lookup_names(&mut page, &f);
    publish_catalogue(&mut page, &mut f);
    let mut handoff = f.core.install_message_draft_handoff(&f.handoff).unwrap();
    let work = work(&mut f, &mut handoff, &names[0]);
    let ceiling = Instant::now() + work.remaining().unwrap();
    assert!(page.matches_draft_request(&work).unwrap());
    let mut read = page
        .prepare_draft_component(&f.native, &f.intent, work)
        .unwrap();
    f.replies.assert_empty();
    assert!(poll(&mut read, &page, &f).is_pending());
    f.replies.respond_charged_draft(ceiling);
    let Poll::Ready(Ok(mut draft)) = poll(&mut read, &page, &f) else {
        panic!("missing actual draft reply")
    };
    draft.check_component(&page, &f.native, &f.intent).unwrap();
    assert!(poll(&mut read, &page, &f).is_ready());
    draft.refuse_unavailable().unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            command: CommandKindV1::PrepareDraft,
            completion: CompletionV1::Refused,
            ..
        }
    ));
    ack(&mut f.core, &mut f.client, 5);
    f.core.close();
    drop((read, page, handoff));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn charged_draft_cancellation_keeps_actual_queue_data_charged_until_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    f.replies.seed_message_snapshot();
    let mut page = populated(&mut f, 2);
    let names = lookup_names(&mut page, &f);
    publish_catalogue(&mut page, &mut f);
    let mut handoff = f.core.install_message_draft_handoff(&f.handoff).unwrap();
    let work = work(&mut f, &mut handoff, &names[0]);
    let mut read = page
        .prepare_draft_component(&f.native, &f.intent, work)
        .unwrap();
    assert!(poll(&mut read, &page, &f).is_pending());
    let queued = f.replies.take_charged_draft();
    drop(read);
    f.core.close();
    drop((page, handoff));
    assert!(queued.reply.is_closed());
    f.finish(&local).await;
    assert!(
        StoragePoolV1::new().is_err(),
        "queued charge must retain the original pool reservation"
    );
    drop(queued);
    drop(StoragePoolV1::new().expect("actual queued-data disposal releases the pool"));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn charged_draft_parent_release_or_native_expiry_discards_buffered_reply() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for expiry in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        f.replies.seed_message_snapshot();
        let mut page = populated(&mut f, 2);
        let names = lookup_names(&mut page, &f);
        publish_catalogue(&mut page, &mut f);
        let mut handoff = f.core.install_message_draft_handoff(&f.handoff).unwrap();
        let work = work(&mut f, &mut handoff, &names[0]);
        let ceiling = Instant::now() + work.remaining().unwrap();
        let mut read = page
            .prepare_draft_component(&f.native, &f.intent, work)
            .unwrap();
        assert!(poll(&mut read, &page, &f).is_pending());
        let deadline = f.replies.respond_charged_draft(ceiling);
        if expiry {
            tokio::time::advance(deadline - Instant::now()).await;
        } else {
            release_lookup_name(&mut f.core, &mut f.client, &names[0]);
        }
        assert!(matches!(poll(&mut read, &page, &f), Poll::Ready(Err(_))));
        assert!(matches!(poll(&mut read, &page, &f), Poll::Ready(Err(_))));
        f.core.close();
        drop((read, page, handoff));
        f.finish(&local).await;
    }
}
