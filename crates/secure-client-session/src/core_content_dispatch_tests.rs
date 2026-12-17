// Exact routing observations and normal retirement are never read/output grants.
use super::*;

#[test]
fn catalogue_dispatch_match_is_exact_and_does_not_claim_the_cursor() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, true, 0);
    let b = Fixture::new(&registry, true, 1);
    queue_continuation(&mut a.core, &mut a.client, 5, &a.names[1]);
    assert!(matches!(
        next_event(&mut a.core, &mut a.client),
        PeerRequestEventV1::Accepted {
            request_number: 5,
            ..
        }
    ));
    let work = take(&mut a.core, &mut a.catalogue);
    for _ in 0..2 {
        assert_eq!(work.is_continuation_of(&a.page), Ok(true));
        assert_eq!(work.is_continuation_of(&b.page), Ok(false));
    }
    let next = work.reserve_catalogue_resources().unwrap();
    next.claim_continuation_from(&a.page).unwrap();
    assert!(next.claim_continuation_from(&a.page).is_err());
    next.refuse_unavailable().unwrap();
    a.core.close();
    a.finish();
    b.finish();
}

#[test]
fn message_dispatch_matches_original_catalogue_without_exporting_or_consuming_target() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, true, 0);
    let b = Fixture::new(&registry, true, 1);
    a.accepted(5);
    let work = a.take();
    for _ in 0..2 {
        assert_eq!(work.belongs_to_catalogue(&a.page), Ok(true));
        assert_eq!(work.belongs_to_catalogue(&b.page), Ok(false));
    }
    let page = work.reserve_message_resources().unwrap();
    assert!(page.is_core_current().is_err()); // No successful completion yet.
    page.refuse_unavailable().unwrap();
    a.refused(5, RefusalV1::Unavailable);
    a.finish();
    b.finish();
}

fn staged(f: &mut Fixture, more: bool) -> (CoreMessagePageReservationV1, Option<[u8; 16]>) {
    f.accepted(5);
    let page = f.take().reserve_message_resources().unwrap();
    let cursor = stage(f, &page, &["literal"], more, &Rc::new(Cell::new(false))).unwrap();
    assert_eq!(page.is_core_current(), Ok(true));
    ready(f);
    consume(f);
    (page, cursor)
}

#[test]
fn message_dispatch_predecessor_match_never_spends_transfer_or_accepts_foreign_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, true, 0);
    let mut b = Fixture::new(&registry, true, 1);
    let (source, cursor) = staged(&mut a, true);
    let (foreign, _) = staged(&mut b, true);
    let target = a.names[0];
    a.queue(6, &target, cursor.as_ref(), 1);
    assert!(matches!(
        next_event(&mut a.core, &mut a.client),
        PeerRequestEventV1::Accepted {
            request_number: 6,
            ..
        }
    ));
    let work = a.take();
    for _ in 0..2 {
        assert_eq!(work.is_continuation_of(&source), Ok(true));
        assert_eq!(work.is_continuation_of(&foreign), Ok(false));
        assert_eq!(source.is_core_current(), Ok(true));
    }
    let next = work.reserve_message_resources().unwrap();
    next.claim_continuation_from(&source).unwrap();
    next.refuse_unavailable().unwrap();
    a.refused(6, RefusalV1::Unavailable);
    a.core.close();
    b.core.close();
    drop((source, foreign));
    a.finish();
    b.finish();
}

#[test]
fn completed_message_retirement_waits_for_ack_and_retains_charge_until_owner_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let (page, _) = staged(&mut f, false);
    for _ in 0..3 {
        f.core.poll_once().unwrap();
    }
    assert_eq!(page.is_core_current(), Ok(true));
    acknowledge(&mut f.core, &mut f.client, 5);
    bounded(|| {
        f.core.poll_once().unwrap();
        !page.is_core_current().unwrap()
    });
    assert_eq!(page.is_core_current(), Ok(false));
    assert!(page.check_current().is_err());
    let held = f.pool.test_usage().0;
    drop(page);
    f.core.poll_once().unwrap();
    assert!(f.pool.test_usage().0 + 128 * 1024 <= held);
    f.finish();
}

#[test]
fn acknowledged_message_cursor_stays_current_until_release_and_storage_loss_is_error() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let (page, cursor) = staged(&mut f, true);
    acknowledge(&mut f.core, &mut f.client, 5);
    for _ in 0..3 {
        f.core.poll_once().unwrap();
    }
    assert_eq!(page.is_core_current(), Ok(true));
    release_delivery_reference(
        &mut f.core,
        &mut f.client,
        ReferenceKindV1::Cursor,
        &cursor.unwrap(),
    );
    bounded(|| {
        f.core.poll_once().unwrap();
        !page.is_core_current().unwrap()
    });
    f.pool.close();
    assert!(page.is_core_current().is_err());
    drop(page);
    f.finish();
}

#[test]
fn expired_message_is_never_reported_as_normal_retirement_even_after_failed_observation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    f.accepted(5);
    let state = f.core.state.as_mut().unwrap();
    let index = state.index(5).unwrap();
    state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + 300_000_000;
    let page = f.take().reserve_message_resources().unwrap();
    stage(
        &mut f,
        &page,
        &["literal"],
        true,
        &Rc::new(Cell::new(false)),
    )
    .unwrap();
    ready(&mut f);
    consume(&mut f);
    thread::sleep(Duration::from_millis(310));
    for _ in 0..2 {
        assert!(page.is_core_current().is_err());
    }
    assert!(f.core.poll_once().is_err());
    drop(page);
    f.finish();
}

#[test]
fn released_message_parent_is_not_normal_completed_page_retirement() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let (page, _) = staged(&mut f, true);
    // Exercise the exact release transition directly: the retained message guard
    // closes subsequent I/O before a release receipt can be observed by the peer.
    f.core
        .state
        .as_mut()
        .unwrap()
        .release_catalogue_reference(ReferenceKindV1::Conversation, &f.names[0])
        .unwrap();
    for _ in 0..2 {
        assert!(page.is_core_current().is_err());
    }
    assert!(f.core.poll_once().is_err());
    drop(page);
    f.finish();
}

#[test]
fn unpublished_message_view_disposal_retires_only_its_page_without_abandoning_intake() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for operation in 0..3 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let page = f.take().reserve_message_resources().unwrap();
        let cursor = stage(
            &mut f,
            &page,
            &["literal"],
            true,
            &Rc::new(Cell::new(false)),
        )
        .unwrap()
        .unwrap();
        ready(&mut f);
        match operation {
            0 => acknowledge(&mut f.core, &mut f.client, 5),
            1 => {
                assert_eq!(f.client.release_view(5), Ok(ViewControlResultV1::Queued));
                bounded(|| {
                    f.core.poll_once().unwrap();
                    f.client.poll_once().unwrap();
                    !page.is_core_current().unwrap()
                });
            }
            _ => {
                let state = f.core.state.as_mut().unwrap();
                let index = state.index(5).unwrap();
                // This cuts only the undisplayed view, not its work or native clock.
                state.requests[index]
                    .as_mut()
                    .unwrap()
                    .snapshot
                    .as_mut()
                    .unwrap()
                    .deadline = 0;
            }
        }
        bounded(|| {
            f.core.poll_once().unwrap();
            !page.is_core_current().unwrap()
        });
        assert!(
            !f.core
                .state
                .as_ref()
                .unwrap()
                .message_reference(ReferenceKindV1::Cursor, &cursor)
        );
        assert!(f.messages.as_ref().unwrap().is_current().unwrap());
        drop(page);
        f.finish();
    }
}
