// Real encrypted core/client records with controlled local completion evidence.
use super::*;
use crate::CoreMessagePageReservationV1;
use contract::response::{AuthorV1, MessageItemV1, MessageItemsV1};

mod continuation {
    include!("core_message_continuation_tests.rs");
}

fn guards(
    reservation: &CoreMessagePageReservationV1,
    revoked: &Rc<Cell<bool>>,
) -> [channel::TlsOutputConstraintV1; 4] {
    std::array::from_fn(|_| {
        let core = reservation.reserve_output_fence().unwrap();
        let revoked = Rc::clone(revoked);
        channel::TlsOutputConstraintV1::new(move || {
            if revoked.get() {
                return Err(channel::TlsChannelErrorV1);
            }
            core.check_current().map_err(|_| channel::TlsChannelErrorV1)
        })
    })
}

fn stage(
    f: &mut Fixture,
    reservation: &CoreMessagePageReservationV1,
    bodies: &[&str],
    more: bool,
    revoked: &Rc<Cell<bool>>,
) -> Result<Option<[u8; 16]>> {
    let constraints = guards(reservation, revoked);
    reservation.with_reserved_names(more, |conversation, cursor| {
        let name = cursor.as_ref().map(|c| *c.opaque());
        let items: Vec<_> = bodies
            .iter()
            .enumerate()
            .map(|(index, body)| MessageItemV1 {
                ordinal: u8::try_from(index + 1).unwrap(),
                author: AuthorV1::SelfAuthored,
                body,
                owned_event: None,
            })
            .collect();
        f.core.record_owned_message_completion(
            reservation,
            &UntrustedViewV1::MessagePage {
                conversation,
                items: MessageItemsV1::new(&items).unwrap(),
                cursor,
            },
            constraints,
        )?;
        Ok(name)
    })?
}

fn ready(f: &mut Fixture) {
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 5,
            command: CommandKindV1::ReadPage,
            completion: CompletionV1::Succeeded,
            refusal: None,
            ..
        }
    ));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 5,
            kind: ViewKindV1::MessagePage,
        })
    ));
}

fn consume(f: &mut Fixture) {
    assert_eq!(f.client.consume_view(5), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            kind: ViewKindV1::MessagePage,
        })
    ));
}

#[test]
fn owned_message_delivery_preserves_literal_text_and_publishes_only_after_queue_acceptance() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let text = "x".repeat(1024);
    for (bodies, more) in [
        (vec![], false),
        (vec![], true),
        (vec!["<b>literal</b>", "second\nline"], true),
        (vec![text.as_str(); 48], true),
    ] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let reservation = f.take().reserve_message_resources().unwrap();
        let before = f.pool.test_usage().0;
        let cursor = stage(
            &mut f,
            &reservation,
            &bodies,
            more,
            &Rc::new(Cell::new(false)),
        )
        .unwrap();
        assert!(f.pool.test_usage().0 >= before + 48 * 1024 + 4 * 4096);
        let state = f.core.state.as_ref().unwrap();
        let request = state.requests[state.index(5).unwrap()].as_ref().unwrap();
        assert!(request.snapshot.as_ref().unwrap().deadline <= request.work_deadline);
        assert!(request.work_deadline <= f.deadline);
        if let Some(cursor) = cursor {
            assert!(!state.message_reference(ReferenceKindV1::Cursor, &cursor));
        }
        ready(&mut f);
        if let Some(cursor) = cursor {
            assert!(
                !f.core
                    .state
                    .as_ref()
                    .unwrap()
                    .message_reference(ReferenceKindV1::Cursor, &cursor)
            );
        }
        consume(&mut f);
        assert_view(&mut f, &bodies, cursor);
        if let Some(cursor) = cursor {
            assert!(
                f.core
                    .state
                    .as_ref()
                    .unwrap()
                    .message_reference(ReferenceKindV1::Cursor, &cursor)
            );
        }
        let release_first = !bodies.is_empty();
        if !release_first {
            acknowledge(&mut f.core, &mut f.client, 5);
        }
        if let Some(cursor) = cursor {
            reservation.check_current().unwrap();
            release_delivery_reference(
                &mut f.core,
                &mut f.client,
                ReferenceKindV1::Cursor,
                &cursor,
            );
        }
        if release_first {
            reservation.check_current().unwrap();
            acknowledge(&mut f.core, &mut f.client, 5);
        }
        bounded(|| {
            f.core.poll_once().unwrap();
            reservation.check_current().is_err()
        });
        assert!(
            f.core
                .state
                .as_ref()
                .unwrap()
                .message_completions
                .iter()
                .all(Option::is_none)
        );
        let held = f.pool.test_usage().0;
        drop(reservation);
        f.core.poll_once().unwrap();
        assert!(f.pool.test_usage().0 + 128 * 1024 <= held);
        let later = 6;
        f.accepted(later);
        f.take().refuse_unavailable().unwrap();
        f.refused(later, RefusalV1::Unavailable);
        f.finish();
    }
}

fn assert_view(f: &mut Fixture, bodies: &[&str], cursor: Option<[u8; 16]>) {
    f.client
        .with_peer_view(5, |view| {
            let UntrustedViewV1::MessagePage {
                conversation,
                items,
                cursor: received,
            } = view
            else {
                panic!("wrong view");
            };
            assert_eq!(conversation.opaque(), &f.names[0]);
            assert_eq!(received.as_ref().map(|c| *c.opaque()), cursor);
            assert_eq!(items.len(), bodies.len());
            for (index, expected) in bodies.iter().enumerate() {
                let item = items.get(index).unwrap();
                assert_eq!(item.body, *expected);
                assert_eq!(usize::from(item.ordinal), index + 1);
                assert!(item.owned_event.is_none());
            }
        })
        .unwrap()
        .unwrap();
}

#[test]
fn owned_message_completion_refuses_wrong_names_ordinals_and_owned_event_grants() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for wrong in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let reservation = f.take().reserve_message_resources().unwrap();
        let constraints = guards(&reservation, &Rc::new(Cell::new(false)));
        let other = [91; 16];
        let result = reservation.with_reserved_names(true, |conversation, cursor| {
            let items = [MessageItemV1 {
                ordinal: if wrong == 2 { 2 } else { 1 },
                author: AuthorV1::SelfAuthored,
                body: "candidate",
                owned_event: (wrong == 3).then(|| {
                    UntrustedReferenceV1::new(ReferenceKindV1::OwnedEvent, &other).unwrap()
                }),
            }];
            f.core.record_owned_message_completion(
                &reservation,
                &UntrustedViewV1::MessagePage {
                    conversation: if wrong == 0 {
                        UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &other).unwrap()
                    } else {
                        conversation
                    },
                    items: MessageItemsV1::new(&items).unwrap(),
                    cursor: if wrong == 1 {
                        Some(UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &other).unwrap())
                    } else {
                        cursor
                    },
                },
                constraints,
            )
        });
        assert!(result.is_err() || result.unwrap().is_err());
        assert!(f.core.is_closed());
        drop(reservation);
        f.finish();
    }
}

#[test]
fn message_completion_cannot_cross_equal_numbered_cores_or_repeat() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, true, 0);
    let mut b = Fixture::new(&registry, true, 1);
    a.accepted(5);
    b.accepted(5);
    let reservation = a.take().reserve_message_resources().unwrap();
    let other = b.take().reserve_message_resources().unwrap();
    assert!(
        stage(
            &mut b,
            &reservation,
            &["candidate"],
            true,
            &Rc::new(Cell::new(false))
        )
        .is_err()
    );
    assert!(b.core.is_closed());
    reservation.check_current().unwrap();
    stage(
        &mut a,
        &reservation,
        &["candidate"],
        true,
        &Rc::new(Cell::new(false)),
    )
    .unwrap();
    assert!(
        stage(
            &mut a,
            &reservation,
            &["candidate"],
            true,
            &Rc::new(Cell::new(false))
        )
        .is_err()
    );
    assert!(a.core.is_closed());
    drop((reservation, other));
    a.finish();
    b.finish();
}

#[test]
fn message_completion_and_delivery_revoke_on_original_owner_or_guard_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..6 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let reservation = f.take().reserve_message_resources().unwrap();
        let revoked = Rc::new(Cell::new(false));
        stage(&mut f, &reservation, &["private candidate"], true, &revoked).unwrap();
        if cut >= 2 {
            ready(&mut f);
        }
        if cut >= 4 {
            consume(&mut f);
        }
        if cut % 2 == 0 {
            revoked.set(true);
            assert!(f.core.poll_once().is_err());
            drop(reservation);
        } else {
            drop(reservation);
            assert!(f.core.poll_once().is_err());
        }
        assert!(f.core.is_closed());
        f.finish();
    }
}

#[test]
fn completed_message_current_refuses_original_owner_loss_without_core_poll() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let reservation = f.take().reserve_message_resources().unwrap();
        stage(
            &mut f,
            &reservation,
            &["retained message"],
            true,
            &Rc::new(Cell::new(false)),
        )
        .unwrap();
        ready(&mut f);
        assert_eq!(reservation.is_core_current(), Ok(true));
        match cut {
            0 => f.intent.cancel(),
            1 => f.selected.close(),
            2 => f.pool.close(),
            3 => f.core.close(),
            _ => unreachable!(),
        }
        // Observe through the retained page itself, with no core polling to
        // discover the loss on its behalf. Refusal must remain irreversible.
        for _ in 0..3 {
            assert_ne!(reservation.is_core_current(), Ok(true));
        }
        drop(reservation);
        f.finish();
    }
}

#[test]
fn oversized_or_unfunded_message_copy_never_completes_successfully() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for exhausted in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let reservation = f.take().reserve_message_resources().unwrap();
        let constraints = guards(&reservation, &Rc::new(Cell::new(false)));
        let mut held = Vec::new();
        if exhausted {
            while let Ok(guard) = reservation.reserve_output_fence() {
                held.push(guard);
            }
        }
        let body = "a".repeat(1024);
        let count = if exhausted { 1 } else { 49 };
        let result = reservation.with_reserved_names(false, |conversation, cursor| {
            let items: Vec<_> = (0..count)
                .map(|i| MessageItemV1 {
                    ordinal: i + 1,
                    author: AuthorV1::Peer,
                    body: &body,
                    owned_event: None,
                })
                .collect();
            f.core.record_owned_message_completion(
                &reservation,
                &UntrustedViewV1::MessagePage {
                    conversation,
                    items: MessageItemsV1::new(&items).unwrap(),
                    cursor,
                },
                constraints,
            )
        });
        assert!(result.is_err() || result.unwrap().is_err());
        assert!(f.core.is_closed());
        assert!(held.iter().all(|guard| guard.check_current().is_err()));
        drop((held, reservation));
        f.finish();
    }
}

#[test]
fn message_completion_cannot_exceed_the_actual_accepted_count() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let conversation = f.names[0];
    f.queue(5, &conversation, None, 1);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Accepted {
            request_number: 5,
            ..
        }
    ));
    let reservation = f.take().reserve_message_resources().unwrap();
    assert!(
        stage(
            &mut f,
            &reservation,
            &["one", "two"],
            false,
            &Rc::new(Cell::new(false))
        )
        .is_err()
    );
    assert!(f.core.is_closed());
    drop(reservation);
    f.finish();
}

#[test]
fn successful_message_completion_cannot_renew_the_original_request_deadline() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    f.accepted(5);
    let state = f.core.state.as_mut().unwrap();
    let index = state.index(5).unwrap();
    state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + 200_000_000;
    let reservation = f.take().reserve_message_resources().unwrap();
    let guard = reservation.reserve_output_fence().unwrap();
    stage(
        &mut f,
        &reservation,
        &["candidate"],
        true,
        &Rc::new(Cell::new(false)),
    )
    .unwrap();
    thread::sleep(Duration::from_millis(210));
    assert!(guard.check_current().is_err());
    assert!(reservation.check_current().is_err());
    assert!(f.core.poll_once().is_err());
    drop((guard, reservation));
    f.finish();
}
