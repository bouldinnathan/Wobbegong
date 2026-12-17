// Original issued cursor transfer, never caller-provided native continuation.
use super::*;

#[test]
fn message_cursor_cannot_switch_to_another_valid_published_conversation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let catalogue_cursor = f.names[1];
    let catalogue = continue_page(
        &mut f.core,
        &mut f.client,
        &mut f.catalogue,
        5,
        &catalogue_cursor,
    );
    catalogue.claim_continuation_from(&f.page).unwrap();
    let names = publish_page(&mut f.core, &mut f.client, &catalogue, 5);
    f.accepted(6);
    let page = f.take().reserve_message_resources().unwrap();
    let cursor = stage(&mut f, &page, &["first"], true, &Rc::new(Cell::new(false)))
        .unwrap()
        .unwrap();
    delivered(&mut f, 6);
    assert!(
        f.core
            .state
            .as_ref()
            .unwrap()
            .catalogue_reference(ReferenceKindV1::Conversation, &names[0])
    );
    f.queue(7, &names[0], Some(&cursor), 1);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            request_number: 7,
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    assert!(
        f.core
            .state
            .as_ref()
            .unwrap()
            .message_reference(ReferenceKindV1::Cursor, &cursor)
    );
    let next = successor(&mut f, &cursor, 8);
    next.claim_continuation_from(&page).unwrap();
    next.refuse_unavailable().unwrap();
    f.refused(8, RefusalV1::Unavailable);
    drop((page, catalogue));
    f.finish();
}

fn first(f: &mut Fixture) -> (CoreMessagePageReservationV1, [u8; 16]) {
    f.accepted(5);
    let page = f.take().reserve_message_resources().unwrap();
    let cursor = stage(f, &page, &["first"], true, &Rc::new(Cell::new(false)))
        .unwrap()
        .unwrap();
    ready(f);
    consume(f);
    (page, cursor)
}

fn successor(f: &mut Fixture, cursor: &[u8; 16], number: u64) -> CoreMessagePageReservationV1 {
    let target = f.names[0];
    f.queue(number, &target, Some(cursor), 1);
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Accepted { request_number, command: CommandKindV1::ReadPage } if request_number == number)
    );
    let work = f.take();
    assert_eq!(work.is_continuation(), Ok(true));
    work.reserve_message_resources().unwrap()
}

fn delivered(f: &mut Fixture, number: u64) {
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Terminal { request_number, completion: CompletionV1::Succeeded, .. } if request_number == number)
    );
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::View(PeerViewEventV1::Ready { request_number, kind: ViewKindV1::MessagePage }) if request_number == number)
    );
    assert_eq!(
        f.client.consume_view(number),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::View(PeerViewEventV1::Available { request_number, kind: ViewKindV1::MessagePage }) if request_number == number)
    );
}

#[test]
fn message_cursor_moves_once_and_acknowledged_predecessor_survives_until_actual_claim() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let (source, cursor) = first(&mut f);
    let original = source.remaining().unwrap();
    let old_guard = source.reserve_output_fence().unwrap();
    acknowledge(&mut f.core, &mut f.client, 5);
    let next = successor(&mut f, &cursor, 6);
    assert!(next.remaining().unwrap() <= original);
    assert!(
        !f.core
            .state
            .as_ref()
            .unwrap()
            .message_reference(ReferenceKindV1::Cursor, &cursor)
    );
    for _ in 0..3 {
        f.core.poll_once().unwrap();
    }
    source.check_current().unwrap();
    old_guard.check_current().unwrap();
    next.claim_continuation_from(&source).unwrap();
    assert!(next.claim_continuation_from(&source).is_err());
    bounded(|| {
        f.core.poll_once().unwrap();
        source.check_current().is_err()
    });
    assert!(old_guard.check_current().is_err());
    next.check_current().unwrap();
    drop((source, old_guard));
    let next_cursor = stage(&mut f, &next, &["second"], true, &Rc::new(Cell::new(false)))
        .unwrap()
        .unwrap();
    assert_ne!(cursor, next_cursor);
    delivered(&mut f, 6);
    let target = f.names[0];
    f.queue(7, &target, Some(&cursor), 1);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            request_number: 7,
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    acknowledge(&mut f.core, &mut f.client, 6);
    release_delivery_reference(
        &mut f.core,
        &mut f.client,
        ReferenceKindV1::Cursor,
        &next_cursor,
    );
    bounded(|| {
        f.core.poll_once().unwrap();
        next.check_current().is_err()
    });
    drop(next);
    f.finish();
}

#[test]
fn message_two_page_capacity_preserves_cursor_until_ack_and_actual_owner_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let (source, cursor) = first(&mut f);
    let next = successor(&mut f, &cursor, 6);
    next.claim_continuation_from(&source).unwrap();
    let cursor = stage(&mut f, &next, &["second"], true, &Rc::new(Cell::new(false)))
        .unwrap()
        .unwrap();
    delivered(&mut f, 6);
    let target = f.names[0];
    for number in [7, 8] {
        if number == 8 {
            acknowledge(&mut f.core, &mut f.client, 5);
            bounded(|| {
                f.core.poll_once().unwrap();
                source.check_current().is_err()
            });
        }
        f.queue(number, &target, Some(&cursor), 1);
        assert!(
            matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Rejected { request_number, refusal: RefusalV1::Busy, .. } if request_number == number)
        );
        assert!(
            f.core
                .state
                .as_ref()
                .unwrap()
                .message_reference(ReferenceKindV1::Cursor, &cursor)
        );
    }
    drop(source);
    f.core.poll_once().unwrap();
    let last = successor(&mut f, &cursor, 9);
    last.claim_continuation_from(&next).unwrap();
    last.refuse_unavailable().unwrap();
    f.refused(9, RefusalV1::Unavailable);
    acknowledge(&mut f.core, &mut f.client, 6);
    bounded(|| {
        f.core.poll_once().unwrap();
        next.check_current().is_err()
    });
    drop(next);
    f.finish();
}

#[test]
fn message_success_requires_exact_predecessor_claim() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let (source, cursor) = first(&mut f);
    assert!(source.claim_continuation_from(&source).is_err());
    let next = successor(&mut f, &cursor, 6);
    assert!(
        stage(
            &mut f,
            &next,
            &["unclaimed"],
            false,
            &Rc::new(Cell::new(false))
        )
        .is_err()
    );
    assert!(f.core.is_closed());
    drop((source, next));
    f.finish();
}

#[test]
fn message_cursor_and_claim_cannot_cross_equal_numbered_cores() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, true, 0);
    let mut b = Fixture::new(&registry, true, 1);
    let (source, cursor) = first(&mut a);
    let (foreign, foreign_cursor) = first(&mut b);
    let target = a.names[0];
    a.queue(6, &target, Some(&foreign_cursor), 1);
    assert!(matches!(
        next_event(&mut a.core, &mut a.client),
        PeerRequestEventV1::Rejected {
            request_number: 6,
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    let next = successor(&mut a, &cursor, 7);
    assert!(next.claim_continuation_from(&foreign).is_err());
    next.claim_continuation_from(&source).unwrap();
    next.refuse_unavailable().unwrap();
    a.refused(7, RefusalV1::Unavailable);
    drop((source, foreign));
    a.finish();
    b.finish();
}

#[test]
fn message_cursor_inherits_original_deadline_before_and_after_claim() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for claim in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let state = f.core.state.as_mut().unwrap();
        let i = state.index(5).unwrap();
        state.requests[i].as_mut().unwrap().work_deadline = state.check().unwrap() + 300_000_000;
        let source = f.take().reserve_message_resources().unwrap();
        let cursor = stage(
            &mut f,
            &source,
            &["first"],
            true,
            &Rc::new(Cell::new(false)),
        )
        .unwrap()
        .unwrap();
        ready(&mut f);
        consume(&mut f);
        let next = successor(&mut f, &cursor, 6);
        if claim {
            next.claim_continuation_from(&source).unwrap();
        }
        thread::sleep(Duration::from_millis(310));
        assert!(next.check_current().is_err());
        assert!(source.check_current().is_err());
        assert!(f.core.poll_once().is_err());
        drop((source, next));
        f.finish();
    }
}

#[test]
fn message_ack_disposes_core_text_once_but_keeps_cursor_and_original_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let (source, cursor) = first(&mut f);
    let original = source.remaining().unwrap();
    for _ in 0..3 {
        f.core.poll_once().unwrap();
    }
    let delivered_usage = f.pool.test_usage();
    for _ in 0..3 {
        f.core.poll_once().unwrap();
    }
    assert_eq!(f.pool.test_usage(), delivered_usage);
    source.check_current().unwrap();
    acknowledge(&mut f.core, &mut f.client, 5);
    bounded(|| {
        f.core.poll_once().unwrap();
        f.pool.test_usage().0 + 48 * 1024 <= delivered_usage.0
    });
    let retained_usage = f.pool.test_usage();
    for _ in 0..3 {
        f.core.poll_once().unwrap();
    }
    assert_eq!(f.pool.test_usage(), retained_usage);
    source.check_current().unwrap();
    assert!(source.remaining().unwrap() <= original);
    assert!(
        f.core
            .state
            .as_ref()
            .unwrap()
            .message_reference(ReferenceKindV1::Cursor, &cursor)
    );
    let next = successor(&mut f, &cursor, 6);
    assert!(next.remaining().unwrap() <= original);
    next.claim_continuation_from(&source).unwrap();
    assert!(next.claim_continuation_from(&source).is_err());
    next.refuse_unavailable().unwrap();
    f.refused(6, RefusalV1::Unavailable);
    drop(source);
    f.finish();
}
