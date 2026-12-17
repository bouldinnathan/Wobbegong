// Exact message names and original-scope charges; no native/output authority.
use super::*;

#[test]
fn message_reservation_names_are_exact_unpublished_and_never_reissued() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    f.accepted(5);
    let reservation = f.take().reserve_message_resources().unwrap();
    reservation.check_completed_unlock(&f.intent).unwrap();
    reservation.check_catalogue(&f.page).unwrap();
    let cursor = reservation
        .with_reserved_names(true, |conversation, cursor| {
            assert_eq!(conversation.opaque(), &f.names[0]);
            let cursor = cursor.unwrap();
            assert_eq!(cursor.kind(), ReferenceKindV1::Cursor);
            assert!(!f.names.iter().any(|n| n == cursor.opaque()));
            *cursor.opaque()
        })
        .unwrap();
    reservation
        .with_reserved_names(false, |conversation, cursor| {
            assert_eq!(conversation.opaque(), &f.names[0]);
            assert!(cursor.is_none());
        })
        .unwrap();
    let target = f.names[0];
    f.queue(6, &target, Some(&cursor), 1);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            request_number: 6,
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    assert_eq!(
        format!("{reservation:?}"),
        "CoreMessagePageReservationV1([redacted])"
    );
    reservation.refuse_unavailable().unwrap();
    f.refused(5, RefusalV1::Unavailable);
    f.accepted(7);
    let later = f.take().reserve_message_resources().unwrap();
    later
        .with_reserved_names(true, |_, later| {
            assert_ne!(later.unwrap().opaque(), &cursor);
        })
        .unwrap();
    later.refuse_unavailable().unwrap();
    f.refused(7, RefusalV1::Unavailable);
    f.finish();
}

#[test]
fn message_reserved_preparation_refuses_overlap_and_resets_after_unwind() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    f.accepted(5);
    let reservation = f.take().reserve_message_resources().unwrap();
    reservation
        .with_reserved_names(true, |_, _| {
            assert!(
                reservation
                    .with_reserved_names(false, |_, _| panic!("nested preparation ran"))
                    .is_err()
            );
        })
        .unwrap();
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _ = reservation.with_reserved_names::<()>(true, |_, _| panic!("controlled unwind"));
        }))
        .is_err()
    );
    reservation.with_reserved_names(false, |_, _| ()).unwrap();
    reservation.refuse_unavailable().unwrap();
    f.refused(5, RefusalV1::Unavailable);
    f.finish();
}

#[test]
fn message_reserved_preparation_drops_result_on_parent_release() {
    struct Prepared(Rc<Cell<bool>>);
    impl Drop for Prepared {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    f.accepted(5);
    let reservation = f.take().reserve_message_resources().unwrap();
    let fence = reservation.reserve_output_fence().unwrap();
    let dropped = Rc::new(Cell::new(false));
    assert!(
        reservation
            .with_reserved_names(true, |conversation, _| {
                f.core
                    .state
                    .as_mut()
                    .unwrap()
                    .release_catalogue_reference(
                        ReferenceKindV1::Conversation,
                        conversation.opaque(),
                    )
                    .unwrap();
                Prepared(Rc::clone(&dropped))
            })
            .is_err()
    );
    assert!(dropped.get());
    assert!(fence.check_current().is_err());
    drop(reservation);
    f.refused(5, RefusalV1::Unavailable);
    drop(fence);
    f.finish();
}

#[test]
fn message_fences_lose_work_on_drop_refusal_release_and_scope_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..6 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let reservation = f.take().reserve_message_resources().unwrap();
        let fence = reservation.reserve_output_fence().unwrap();
        let sibling = reservation.reserve_output_fence().unwrap();
        assert_eq!(
            format!("{fence:?}"),
            "CoreMessagePageOutputFenceV1([redacted])"
        );
        fence.check_current().unwrap();
        match loss {
            0 => drop(reservation),
            1 => reservation.refuse_unavailable().unwrap(),
            2 => {
                f.core
                    .state
                    .as_mut()
                    .unwrap()
                    .release_catalogue_reference(ReferenceKindV1::Conversation, &f.names[0])
                    .unwrap();
                assert!(fence.check_current().is_err());
                drop(reservation);
            }
            3 => {
                f.pool.close();
                drop(reservation);
            }
            4 => {
                f.intent.cancel();
                drop(reservation);
            }
            5 => {
                f.core.close();
                drop(reservation);
            }
            _ => unreachable!(),
        }
        assert!(fence.check_current().is_err());
        assert!(sibling.check_current().is_err());
        drop((fence, sibling));
        f.finish();
    }
}

#[test]
fn message_fence_budget_failure_returns_no_partial_charge_and_can_retry() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    f.accepted(5);
    let reservation = f.take().reserve_message_resources().unwrap();
    let mut guards = Vec::new();
    while let Ok(guard) = reservation.reserve_output_fence() {
        guards.push(guard);
    }
    assert!(!guards.is_empty());
    let full = f.pool.test_usage();
    assert!(reservation.reserve_output_fence().is_err());
    assert_eq!(f.pool.test_usage(), full);
    reservation.check_current().unwrap();
    drop(guards);
    let before = f.pool.test_usage().0;
    let fence = reservation.reserve_output_fence().unwrap();
    assert!(f.pool.test_usage().0 >= before + fence.backing_limit());
    reservation.refuse_unavailable().unwrap();
    f.refused(5, RefusalV1::Unavailable);
    assert!(fence.check_current().is_err());
    let held = f.pool.test_usage().0;
    let limit = fence.backing_limit();
    drop(fence);
    assert!(f.pool.test_usage().0 + limit <= held);
    f.finish();
}

#[test]
fn message_output_fence_cannot_cross_equal_numbered_core_or_renew_deadline() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut first = Fixture::new(&registry, true, 0);
    let mut second = Fixture::new(&registry, true, 1);
    first.accepted(5);
    second.accepted(5);
    let a = first.take().reserve_message_resources().unwrap();
    let b = second.take().reserve_message_resources().unwrap();
    assert!(a.check_catalogue(&second.page).is_err());
    assert!(a.check_completed_unlock(&second.intent).is_err());
    let guard = a.reserve_output_fence().unwrap();
    let original = a.remaining().unwrap();
    let second_guard = b.reserve_output_fence().unwrap();
    assert!(a.remaining().unwrap() <= original);
    a.refuse_unavailable().unwrap();
    first.refused(5, RefusalV1::Unavailable);
    assert!(guard.check_current().is_err());
    second_guard.check_current().unwrap();
    b.refuse_unavailable().unwrap();
    second.refused(5, RefusalV1::Unavailable);
    drop((guard, second_guard));
    first.finish();
    second.finish();
}

#[test]
fn message_reserved_names_and_output_fences_expire_without_core_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    f.accepted(5);
    let state = f.core.state.as_mut().unwrap();
    let index = state.index(5).unwrap();
    state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + 200_000_000;
    let reservation = f.take().reserve_message_resources().unwrap();
    let fence = reservation.reserve_output_fence().unwrap();
    let sibling = reservation.reserve_output_fence().unwrap();
    thread::sleep(Duration::from_millis(210));
    assert!(fence.check_current().is_err());
    assert!(sibling.check_current().is_err());
    assert!(
        reservation
            .with_reserved_names(true, |_, _| panic!("expired names borrowed"))
            .is_err()
    );
    assert!(reservation.remaining().is_err());
    assert!(f.core.poll_once().is_err());
    drop((reservation, fence, sibling));
    f.finish();
}

#[test]
fn message_preparation_release_requires_exclusive_native_disposal_and_is_once_only() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    f.accepted(5);
    let mut reservation = f.take().reserve_message_resources().unwrap();
    let original = reservation.remaining().unwrap();
    let charged = f.pool.test_usage();
    assert!(reservation.finish_native_preparation(80 * 1024).is_err());
    assert_eq!(f.pool.test_usage(), charged);
    let native = reservation.reserve_native_data().unwrap();
    assert!(reservation.finish_native_preparation(80 * 1024).is_err());
    assert_eq!(f.pool.test_usage(), charged);
    drop(native);
    assert!(
        reservation
            .finish_native_preparation(80 * 1024 + 1)
            .is_err()
    );
    assert_eq!(f.pool.test_usage(), charged);
    reservation.finish_native_preparation(80 * 1024).unwrap();
    assert_eq!(charged.0 - f.pool.test_usage().0, 48 * 1024);
    let retained = f.pool.test_usage();
    assert!(reservation.finish_native_preparation(0).is_err());
    assert!(reservation.reserve_native_data().is_err());
    assert_eq!(f.pool.test_usage(), retained);
    reservation.check_current().unwrap();
    assert!(reservation.remaining().unwrap() <= original);
    reservation.refuse_unavailable().unwrap();
    f.refused(5, RefusalV1::Unavailable);
    f.finish();
}

#[test]
fn message_preparation_cancellation_keeps_native_payload_charged_until_disposal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    f.accepted(5);
    let mut reservation = f.take().reserve_message_resources().unwrap();
    let native = reservation.reserve_native_data().unwrap();
    f.intent.cancel();
    assert!(reservation.finish_native_preparation(0).is_err());
    drop(reservation);
    let held = f.pool.test_usage().0;
    assert!(held >= native.backing_limit());
    drop(native);
    assert!(held - f.pool.test_usage().0 >= 128 * 1024);
    f.finish();
}
