//! Exact native cursor movement under inherited core/native fences.
use super::*;

fn first_message(
    f: &mut Fixture,
) -> (
    NativeProfileCatalogueV1,
    Vec<LookupName>,
    CoreMessagePageHandoffV1,
    NativeProfileMessagePageV1,
    [u8; 16],
    Instant,
) {
    f.replies.seed_message_snapshot();
    let mut catalogue = populated(f, 2);
    let names = lookup_names(&mut catalogue, f);
    publish_catalogue(&mut catalogue, f);
    let mut handoff = f.core.install_message_page_handoff(&f.handoff).unwrap();
    let work = message_work(f, &mut handoff, &names[0], 1, 5);
    let mut read = catalogue
        .prepare_message(&f.native, &f.intent, work)
        .unwrap();
    assert!(poll_message(&mut read, &catalogue, f).is_pending());
    let deadline = f
        .replies
        .respond_message_before(Instant::now() + Duration::from_secs(30), false);
    let Poll::Ready(Ok(mut page)) = poll_message(&mut read, &catalogue, f) else {
        panic!("missing first message");
    };
    page.record_core_completion(&catalogue, &mut f.core, &f.native, &f.intent)
        .unwrap();
    let cursor = consume_message(f, 5, 1, true).unwrap();
    (catalogue, names, handoff, page, cursor, deadline)
}

fn consume_message(f: &mut Fixture, number: u64, count: usize, more: bool) -> Option<[u8; 16]> {
    completed(
        &mut f.core,
        &mut f.client,
        number,
        CommandKindV1::ReadPage,
        ViewKindV1::MessagePage,
    );
    assert_eq!(
        f.client.consume_view(number),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(
        matches!(event(&mut f.core, &mut f.client), PeerRequestEventV1::View(PeerViewEventV1::Available { request_number, kind: ViewKindV1::MessagePage }) if request_number == number)
    );
    f.client
        .with_peer_view(number, |view| {
            let UntrustedViewV1::MessagePage { items, cursor, .. } = view else {
                panic!("wrong message view");
            };
            assert_eq!(items.len(), count);
            assert_eq!(cursor.is_some(), more);
            assert!(
                (0..items.len())
                    .all(|i| items.get(i).unwrap().body == "controlled literal message")
            );
            cursor.as_ref().map(|c| *c.opaque())
        })
        .unwrap()
        .unwrap()
}

fn continuation_work(
    f: &mut Fixture,
    handoff: &mut CoreMessagePageHandoffV1,
    name: &LookupName,
    cursor: &[u8; 16],
    number: u64,
) -> CoreMessagePageWorkV1 {
    queue(
        &mut f.core,
        &mut f.client,
        number,
        UntrustedCommandV1::ReadPage {
            conversation: name.reference(),
            count: 1,
            cursor: Some(UntrustedReferenceV1::new(ReferenceKindV1::Cursor, cursor).unwrap()),
        },
    );
    accepted(&mut f.core, &mut f.client, number, CommandKindV1::ReadPage);
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = handoff.take_request().unwrap();
        work.is_some()
    });
    let work = work.unwrap();
    assert_eq!(work.is_continuation(), Ok(true));
    work
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_message_cursor_advances_snapshot_after_predecessor_retirement_without_renewal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (catalogue, names, mut handoff, mut first, cursor, deadline) = first_message(&mut f);
    let mut old_guard = first
        .native_output_constraint(&catalogue, &f.native, &f.intent)
        .unwrap();
    ack(&mut f.core, &mut f.client, 5);
    tokio::time::advance(Duration::from_secs(3)).await;
    let work = continuation_work(&mut f, &mut handoff, &names[0], &cursor, 6);
    first
        .check_native(&catalogue, &f.native, &f.intent)
        .unwrap();
    let mut read = first
        .prepare_continuation(&catalogue, &f.native, &f.intent, work)
        .unwrap();
    assert_eq!(
        first.check_native(&catalogue, &f.native, &f.intent),
        Ok((1, false))
    );
    bounded(|| {
        f.core.poll_once().unwrap();
        first
            .check_native(&catalogue, &f.native, &f.intent)
            .is_err()
    });
    assert!(old_guard.check_current().is_err());
    drop((first, old_guard));
    assert!(poll_message(&mut read, &catalogue, &f).is_pending());
    let continued_deadline = f.replies.respond_message_before(deadline, false);
    assert!(continued_deadline <= deadline);
    let Poll::Ready(Ok(mut second)) = poll_message(&mut read, &catalogue, &f) else {
        panic!("missing continued message");
    };
    assert_eq!(
        second.check_native(&catalogue, &f.native, &f.intent),
        Ok((1, true))
    );
    second
        .record_core_completion(&catalogue, &mut f.core, &f.native, &f.intent)
        .unwrap();
    let cursor = consume_message(&mut f, 6, 1, true).unwrap();
    ack(&mut f.core, &mut f.client, 6);
    let work = continuation_work(&mut f, &mut handoff, &names[0], &cursor, 7);
    let mut last_read = second
        .prepare_continuation(&catalogue, &f.native, &f.intent, work)
        .unwrap();
    bounded(|| {
        f.core.poll_once().unwrap();
        second
            .check_native(&catalogue, &f.native, &f.intent)
            .is_err()
    });
    drop(second);
    assert!(poll_message(&mut last_read, &catalogue, &f).is_pending());
    assert!(f.replies.respond_message_before(deadline, false) <= deadline);
    let Poll::Ready(Ok(mut last)) = poll_message(&mut last_read, &catalogue, &f) else {
        panic!("missing final scan page");
    };
    assert_eq!(
        last.check_native(&catalogue, &f.native, &f.intent),
        Ok((0, false))
    );
    last.record_core_completion(&catalogue, &mut f.core, &f.native, &f.intent)
        .unwrap();
    assert!(consume_message(&mut f, 7, 0, false).is_none());
    ack(&mut f.core, &mut f.client, 7);
    f.replies.assert_empty();
    f.core.close();
    drop((last, last_read, read, catalogue, handoff));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_message_continuation_never_falls_back_to_first_page_query() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (mut catalogue, names, mut handoff, first, cursor, _deadline) = first_message(&mut f);
    let work = continuation_work(&mut f, &mut handoff, &names[0], &cursor, 6);
    assert!(
        catalogue
            .prepare_message(&f.native, &f.intent, work)
            .is_err()
    );
    f.replies.assert_empty();
    assert!(f.core.poll_once().is_err());
    drop((first, catalogue, handoff));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_message_continuation_preserves_original_pending_buffered_and_returned_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (catalogue, names, mut handoff, mut first, cursor, deadline) = first_message(&mut f);
        let work = continuation_work(&mut f, &mut handoff, &names[0], &cursor, 6);
        let mut read = first
            .prepare_continuation(&catalogue, &f.native, &f.intent, work)
            .unwrap();
        assert!(poll_message(&mut read, &catalogue, &f).is_pending());
        if cut != 0 {
            f.replies.respond_message_before(deadline, false);
        }
        let mut page = if cut == 2 {
            let Poll::Ready(Ok(page)) = poll_message(&mut read, &catalogue, &f) else {
                panic!("missing continued page");
            };
            Some(page)
        } else {
            None
        };
        f.replies.advance_epoch();
        if let Some(page) = page.as_mut() {
            assert!(
                page.record_core_completion(&catalogue, &mut f.core, &f.native, &f.intent)
                    .is_err()
            );
        } else {
            assert!(matches!(
                poll_message(&mut read, &catalogue, &f),
                Poll::Ready(Err(_))
            ));
        }
        if cut == 0 {
            f.replies.assert_cancelled_message();
        } else {
            f.replies.assert_empty();
        }
        assert!(f.core.poll_once().is_err());
        drop((page, read, first, catalogue, handoff));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_message_continuation_cannot_substitute_equal_numbered_foreign_predecessor() {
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
    let mut a = Fixture::for_slot(&local, &registry, ProfileSlotV1::One);
    let mut b = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, a.pool.clone());
    let (catalogue_a, _names_a, handoff_a, mut first_a, _cursor_a, _) = first_message(&mut a);
    let (catalogue_b, names_b, mut handoff_b, first_b, cursor_b, _) = first_message(&mut b);
    let work = continuation_work(&mut b, &mut handoff_b, &names_b[0], &cursor_b, 6);
    assert!(
        first_a
            .prepare_continuation(&catalogue_a, &a.native, &a.intent, work)
            .is_err()
    );
    a.replies.assert_empty();
    b.replies.assert_empty();
    assert!(a.core.poll_once().is_err());
    assert!(b.core.poll_once().is_err());
    drop((
        first_a,
        first_b,
        catalogue_a,
        catalogue_b,
        handoff_a,
        handoff_b,
    ));
    a.finish(&local).await;
    b.finish(&local).await;
}
