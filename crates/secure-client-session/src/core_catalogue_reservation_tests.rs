//! Real encrypted request/retention checks; no native authentication or output.
use super::*;
use crate::CoreConversationListReservationV1;
use std::{boxed::Box, cell::Cell, collections::BTreeSet, rc::Rc, vec};

mod message_requests {
    use super::*;
    use crate::{CoreMessagePageHandoffV1, CoreMessagePageWorkV1};

    mod drafts {
        include!("core_message_draft_tests.rs");
    }

    mod reservations {
        include!("core_message_reservation_tests.rs");
    }

    mod delivery {
        include!("core_message_delivery_tests.rs");

        mod dispatch {
            include!("core_content_dispatch_tests.rs");
        }
    }

    #[test]
    fn message_requires_explicit_same_core_installation() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0, 1]);
        let (pool, mut core, mut client) = fixture_owners(&registry);
        let selected = select_index(&mut core, &mut client, 0);
        let (intent, mut catalogue) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 1);
        let page = take(&mut core, &mut catalogue)
            .reserve_catalogue_resources()
            .unwrap();
        let names = publish_page(&mut core, &mut client, &page, 4);
        queue(
            &mut core,
            &mut client,
            &request(
                5,
                UntrustedCommandV1::ReadPage {
                    conversation: UntrustedReferenceV1::new(
                        ReferenceKindV1::Conversation,
                        &names[0],
                    )
                    .unwrap(),
                    count: 1,
                    cursor: None,
                },
            ),
        );
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Rejected {
                refusal: RefusalV1::Unavailable,
                ..
            }
        ));
        let mut other = Fixture::new(&registry, true, 1);
        assert!(core.install_message_page_handoff(&other.catalogue).is_err());
        assert!(core.is_closed());
        assert_eq!(other.messages.as_ref().unwrap().is_current(), Ok(true));
        other.accepted(5);
        other.take().refuse_unavailable().unwrap();
        other.refused(5, RefusalV1::Unavailable);
        drop((catalogue, intent, page, selected));
        close_and_check(&pool, &mut core, &mut client);
        other.finish();
    }

    #[test]
    fn message_budget_exhaustion_refuses_without_partial_work_or_uncharge() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        f.core.poll_once().unwrap();
        let mut buffers = Vec::new();
        while let Ok(buffer) = f.core.state.as_mut().unwrap().storage.capture(
            BufferClassV1::Data,
            16 * 1024,
            |bytes| {
                bytes.fill(0);
                Ok(())
            },
        ) {
            buffers.push(buffer);
        }
        let full = f.pool.test_usage();
        assert!(f.messages.as_mut().unwrap().take_request().is_err());
        assert_eq!(f.pool.test_usage(), full);
        assert!(
            f.messages
                .as_mut()
                .unwrap()
                .take_request()
                .unwrap()
                .is_none()
        );
        drop(buffers);
        f.refused(5, RefusalV1::Unavailable);
        f.accepted(6);
        f.take().refuse_unavailable().unwrap();
        f.refused(6, RefusalV1::Unavailable);
        f.finish();
    }

    #[test]
    fn message_actual_release_control_revokes_before_any_native_poll() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let work = f.take();
        let reference =
            UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &f.names[0]).unwrap();
        assert_eq!(
            f.client.release_resource(&reference),
            Ok(crate::ProtocolQueueResultV1::Queued)
        );
        let (mut receipt, mut terminal, mut invalidated) = (false, false, false);
        while !receipt || !terminal || !invalidated {
            match next_event(&mut f.core, &mut f.client) {
                PeerRequestEventV1::ResourceReleaseReceipt {
                    disposition: ControlDispositionV1::Applied,
                    ..
                } => receipt = true,
                PeerRequestEventV1::Terminal {
                    request_number: 5,
                    completion: CompletionV1::Refused,
                    refusal: Some(RefusalV1::Stale),
                    ..
                } => terminal = true,
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => invalidated = true,
                _ => panic!("unexpected message release event"),
            }
            assert!(work.check_current().is_err());
        }
        assert_eq!(f.client.consume_view(5), Ok(ViewControlResultV1::NoView));
        acknowledge(&mut f.core, &mut f.client, 5);
        drop(work);
        f.finish();
    }

    #[test]
    fn message_release_during_preparation_drops_value_and_stays_retired() {
        struct Value(Rc<Cell<bool>>);
        impl Drop for Value {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let work = f.take();
        let dropped = Rc::new(Cell::new(false));
        let result = work.with_conversation_reference(|reference, _| {
            f.core
                .state
                .as_mut()
                .unwrap()
                .release_catalogue_reference(ReferenceKindV1::Conversation, reference.opaque())
                .unwrap();
            Value(Rc::clone(&dropped))
        });
        assert!(result.is_err());
        assert!(dropped.get());
        assert!(work.check_current().is_err());
        drop(work);
        f.refused(5, RefusalV1::Unavailable);
        f.finish();
    }

    fn fixture_owners(
        registry: &NativeProfileRegistryV1,
    ) -> (
        StoragePoolV1,
        Box<LinuxCoreSessionV1>,
        Box<LinuxRequestClientV1>,
    ) {
        let (pool, core, client) = intent_fixture(registry, true);
        (pool, Box::new(core), Box::new(client))
    }

    struct Fixture {
        pool: StoragePoolV1,
        core: Box<LinuxCoreSessionV1>,
        client: Box<LinuxRequestClientV1>,
        selected: NativeProfileAttachmentV1,
        intent: CoreUnlockIntentV1,
        catalogue: CoreConversationListHandoffV1,
        messages: Option<CoreMessagePageHandoffV1>,
        page: CoreConversationListReservationV1,
        names: Vec<[u8; 16]>,
        deadline: u64,
    }
    impl Fixture {
        fn new(registry: &NativeProfileRegistryV1, publish: bool, slot: usize) -> Self {
            let (pool, mut core, mut client) = fixture_owners(registry);
            let selected = select_index(&mut core, &mut client, slot);
            let (intent, mut catalogue) = install(&mut core, &mut client, &selected);
            let messages = Some(core.install_message_page_handoff(&catalogue).unwrap());
            let deadline = accepted(&mut core, &mut client, 4, 1);
            let page = take(&mut core, &mut catalogue)
                .reserve_catalogue_resources()
                .unwrap();
            let names = if publish {
                publish_page(&mut core, &mut client, &page, 4)
            } else {
                names(&page, 1, true)
            };
            Self {
                pool,
                core,
                client,
                selected,
                intent,
                catalogue,
                messages,
                page,
                names,
                deadline,
            }
        }

        fn queue(&mut self, number: u64, target: &[u8; 16], cursor: Option<&[u8; 16]>, count: u8) {
            queue(
                &mut self.core,
                &mut self.client,
                &request(
                    number,
                    UntrustedCommandV1::ReadPage {
                        conversation: UntrustedReferenceV1::new(
                            ReferenceKindV1::Conversation,
                            target,
                        )
                        .unwrap(),
                        count,
                        cursor: cursor.map(|c| {
                            UntrustedReferenceV1::new(ReferenceKindV1::Cursor, c).unwrap()
                        }),
                    },
                ),
            );
        }

        fn accepted(&mut self, number: u64) {
            let target = self.names[0];
            self.queue(number, &target, None, 64);
            bounded(|| {
                self.core.poll_once().unwrap();
                let state = self.core.state.as_ref().unwrap();
                state
                    .requests
                    .iter()
                    .flatten()
                    .any(|r| r.number == number && r.phase == Phase::Capture)
            });
            bounded(|| {
                self.core
                    .state
                    .as_mut()
                    .unwrap()
                    .protocol
                    .poll_once()
                    .unwrap();
                let Some(event) = self.client.with_next_event(|event| event).unwrap() else {
                    return false;
                };
                assert!(
                    matches!(event, PeerRequestEventV1::Accepted { request_number, command: CommandKindV1::ReadPage } if request_number == number)
                );
                true
            });
        }

        fn take(&mut self) -> CoreMessagePageWorkV1 {
            self.core.poll_once().unwrap();
            self.messages
                .as_mut()
                .unwrap()
                .take_request()
                .unwrap()
                .unwrap()
        }

        fn refused(&mut self, number: u64, refusal: RefusalV1) {
            assert!(
                matches!(next_event(&mut self.core, &mut self.client), PeerRequestEventV1::Terminal {
                request_number, command: CommandKindV1::ReadPage, completion: CompletionV1::Refused,
                effect: EffectDispositionV1::NotApplicable, refusal: Some(found),
            } if request_number == number && found == refusal)
            );
            assert_eq!(
                self.client.consume_view(number),
                Ok(ViewControlResultV1::NoView)
            );
            acknowledge(&mut self.core, &mut self.client, number);
        }

        fn finish(mut self) {
            self.core.close();
            self.client.close();
            drop((
                self.messages,
                self.catalogue,
                self.intent,
                self.page,
                self.selected,
            ));
            close_and_check(&self.pool, &mut self.core, &mut self.client);
        }
    }

    #[test]
    fn message_intake_is_once_only_exact_charged_and_inherits_parent_deadline() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        assert!(
            f.messages
                .as_mut()
                .unwrap()
                .take_request()
                .unwrap()
                .is_none()
        );
        let before = f.pool.test_usage().0;
        let work = f.take();
        assert!(f.pool.test_usage().0 >= before + work.backing_limit());
        assert!(
            f.messages
                .as_mut()
                .unwrap()
                .take_request()
                .unwrap()
                .is_none()
        );
        work.check_catalogue(&f.page).unwrap();
        work.check_completed_unlock(&f.intent).unwrap();
        work.with_conversation_reference(|reference, count| {
            assert_eq!(reference.opaque(), &f.names[0]);
            assert_eq!(count, 64);
        })
        .unwrap();
        let state = f.core.state.as_ref().unwrap();
        assert_eq!(
            state.requests[state.index(5).unwrap()]
                .as_ref()
                .unwrap()
                .work_deadline,
            f.deadline
        );
        assert_eq!(format!("{work:?}"), "CoreMessagePageWorkV1([redacted])");
        work.refuse_unavailable().unwrap();
        f.refused(5, RefusalV1::Unavailable);
        assert!(published(&f.page, ReferenceKindV1::Conversation, &f.names[0]).unwrap());
        f.accepted(6);
        f.take().refuse_unavailable().unwrap();
        f.refused(6, RefusalV1::Unavailable);
        f.finish();
    }

    #[test]
    fn message_unpublished_unknown_wrong_kind_and_catalogue_cursor_are_stale() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for publish in [false, true] {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, publish, 0);
            for (index, (target, cursor)) in [
                ([0x5a; 16], None),
                (f.names[1], None),
                (f.names[0], Some(f.names[1])),
            ]
            .into_iter()
            .enumerate()
            {
                f.queue(5 + index as u64, &target, cursor.as_ref(), 1);
                assert!(matches!(
                    next_event(&mut f.core, &mut f.client),
                    PeerRequestEventV1::Rejected {
                        command: CommandKindV1::ReadPage,
                        refusal: RefusalV1::Stale,
                        ..
                    }
                ));
            }
            if !publish {
                let target = f.names[0];
                f.queue(8, &target, None, 1);
                assert!(matches!(
                    next_event(&mut f.core, &mut f.client),
                    PeerRequestEventV1::Rejected {
                        refusal: RefusalV1::Stale,
                        ..
                    }
                ));
            }
            assert!(
                f.messages
                    .as_mut()
                    .unwrap()
                    .take_request()
                    .unwrap()
                    .is_none()
            );
            f.finish();
        }
    }

    #[test]
    fn message_release_between_admission_and_capture_cannot_resolve_later() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        // Exact control mutation at the capture edge, without driving the read.
        f.core
            .state
            .as_mut()
            .unwrap()
            .release_catalogue_reference(ReferenceKindV1::Conversation, &f.names[0])
            .unwrap();
        f.refused(5, RefusalV1::Stale);
        assert!(
            f.messages
                .as_mut()
                .unwrap()
                .take_request()
                .unwrap()
                .is_none()
        );
        f.finish();
    }

    #[test]
    fn message_release_retires_held_work_and_cannot_be_restored() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        f.accepted(5);
        let work = f.take();
        f.core
            .state
            .as_mut()
            .unwrap()
            .release_catalogue_reference(ReferenceKindV1::Conversation, &f.names[0])
            .unwrap();
        assert!(work.check_current().is_err());
        assert!(
            work.with_conversation_reference(|_, _| panic!("released target borrowed"))
                .is_err()
        );
        assert!(work.check_catalogue(&f.page).is_err());
        f.refused(5, RefusalV1::Unavailable);
        drop(work);
        f.finish();
    }

    #[test]
    fn message_busy_keeps_original_work_and_guards_cannot_cross_equal_numbered_cores() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, true, 0);
        let mut b = Fixture::new(&registry, true, 1);
        a.accepted(5);
        b.accepted(5);
        let wa = a.take();
        let wb = b.take();
        assert!(wa.check_catalogue(&b.page).is_err());
        assert!(wa.check_completed_unlock(&b.intent).is_err());
        wa.check_catalogue(&a.page).unwrap();
        wb.check_catalogue(&b.page).unwrap();
        let target = a.names[0];
        a.queue(6, &target, None, 1);
        assert!(matches!(
            next_event(&mut a.core, &mut a.client),
            PeerRequestEventV1::Rejected {
                request_number: 6,
                refusal: RefusalV1::Busy,
                ..
            }
        ));
        wa.check_current().unwrap();
        wa.refuse_unavailable().unwrap();
        wb.refuse_unavailable().unwrap();
        a.refused(5, RefusalV1::Unavailable);
        b.refused(5, RefusalV1::Unavailable);
        a.finish();
        b.finish();
    }

    #[test]
    fn message_work_retains_charges_but_not_scope_or_native_selection() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for cut in 0..5 {
            let (_files, mut registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, true, 0);
            f.accepted(5);
            let work = f.take();
            match cut {
                0 => f.pool.close(),
                1 => registry.close(),
                2 => {
                    f.selected.deselect().unwrap();
                    f.selected.select(ProfileSlotV1::One).unwrap();
                }
                3 => f.intent.cancel(),
                _ => f.core.close(),
            }
            assert!(work.check_current().is_err());
            assert!(work.remaining().is_err());
            f.core.close();
            f.client.close();
            assert!(f.pool.test_usage().0 >= work.backing_limit());
            drop(work);
            f.finish();
        }
    }

    #[test]
    fn message_original_deadline_covers_unclaimed_and_held_work() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for taken in [false, true] {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, true, 0);
            f.accepted(5);
            let state = f.core.state.as_mut().unwrap();
            let index = state.index(5).unwrap();
            state.requests[index].as_mut().unwrap().work_deadline =
                state.check().unwrap() + 200_000_000;
            f.core.poll_once().unwrap();
            let work = taken.then(|| {
                f.messages
                    .as_mut()
                    .unwrap()
                    .take_request()
                    .unwrap()
                    .unwrap()
            });
            thread::sleep(Duration::from_millis(210));
            if taken {
                assert!(
                    f.messages
                        .as_mut()
                        .unwrap()
                        .take_request()
                        .unwrap()
                        .is_none()
                );
            } else {
                assert!(f.messages.as_mut().unwrap().take_request().is_err());
            }
            if let Some(work) = &work {
                assert!(work.remaining().is_err());
            }
            assert!(f.core.poll_once().is_err());
            drop(work);
            f.finish();
        }
    }

    #[test]
    fn message_intake_and_unfinished_work_drop_close_core_but_lock_retires_normally() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for cut in 0..3 {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, true, 0);
            f.accepted(5);
            let work = f.take();
            match cut {
                0 => drop(work),
                1 => {
                    drop(f.messages.take());
                    drop(work);
                }
                _ => {
                    queue(
                        &mut f.core,
                        &mut f.client,
                        &request(6, UntrustedCommandV1::Lock),
                    );
                    bounded(|| {
                        f.core.poll_once().unwrap();
                        !f.intent.is_current().unwrap()
                    });
                    assert_eq!(f.messages.as_ref().unwrap().is_current(), Ok(false));
                    assert!(work.check_current().is_err());
                    assert!(f.core.state.as_ref().unwrap().message_handoff.is_none());
                    drop(work);
                }
            }
            if cut < 2 {
                assert!(f.core.poll_once().is_err());
            }
            f.finish();
        }
    }
}

fn queue_continuation(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    cursor: &[u8; 16],
) {
    queue(
        core,
        client,
        &request(
            number,
            UntrustedCommandV1::ListConversations {
                count: 1,
                cursor: Some(UntrustedReferenceV1::new(ReferenceKindV1::Cursor, cursor).unwrap()),
            },
        ),
    );
}

fn continue_page(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    handoff: &mut CoreConversationListHandoffV1,
    number: u64,
    cursor: &[u8; 16],
) -> CoreConversationListReservationV1 {
    queue_continuation(core, client, number, cursor);
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Accepted {
        request_number, command: CommandKindV1::ListConversations,
    } if request_number == number)
    );
    let work = take(core, handoff);
    assert_eq!(work.is_continuation(), Ok(true));
    work.reserve_catalogue_resources().unwrap()
}

fn publish_page(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    reservation: &CoreConversationListReservationV1,
    number: u64,
) -> Vec<[u8; 16]> {
    let refs = names(reservation, 1, true);
    stage_delivery(core, reservation, 1, true, &Rc::new(Cell::new(false))).unwrap();
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Terminal {
        request_number, completion: CompletionV1::Succeeded, ..
    } if request_number == number)
    );
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::View(PeerViewEventV1::Ready {
        request_number, kind: ViewKindV1::ConversationList,
    }) if request_number == number)
    );
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::View(PeerViewEventV1::Available {
        request_number, kind: ViewKindV1::ConversationList,
    }) if request_number == number)
    );
    acknowledge(core, client, number);
    refs
}

#[test]
fn continuation_moves_one_cursor_keeps_old_names_and_inherits_original_deadline() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    let deadline = accepted(&mut core, &mut client, 4, 1);
    let first = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let old = publish_page(&mut core, &mut client, &first, 4);
    let second = continue_page(&mut core, &mut client, &mut handoff, 5, &old[1]);
    assert_eq!(
        published(&first, ReferenceKindV1::Cursor, &old[1]),
        Ok(false)
    );
    assert_eq!(
        published(&first, ReferenceKindV1::Conversation, &old[0]),
        Ok(true)
    );
    assert!(first.claim_continuation_from(&second).is_err());
    second.claim_continuation_from(&first).unwrap();
    assert!(second.claim_continuation_from(&first).is_err());
    let state = core.state.as_ref().unwrap();
    assert_eq!(
        state.requests[state.index(5).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline,
        deadline
    );
    let new = publish_page(&mut core, &mut client, &second, 5);
    assert!(old.iter().all(|name| !new.contains(name)));
    queue_continuation(&mut core, &mut client, 6, &old[1]);
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 6,
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    assert!(handoff.take_request().unwrap().is_none());
    release_delivery_reference(
        &mut core,
        &mut client,
        ReferenceKindV1::Conversation,
        &old[0],
    );
    bounded(|| {
        core.poll_once().unwrap();
        first.is_current() == Ok(false)
    });
    drop(first);
    core.poll_once().unwrap();
    assert_eq!(
        published(&second, ReferenceKindV1::Conversation, &new[0]),
        Ok(true)
    );
    assert_eq!(
        published(&second, ReferenceKindV1::Cursor, &new[1]),
        Ok(true)
    );
    core.close();
    drop(second);
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn continuation_completion_requires_exact_parent_claim() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 1);
    let first = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let names = publish_page(&mut core, &mut client, &first, 4);
    let second = continue_page(&mut core, &mut client, &mut handoff, 5, &names[1]);
    assert!(stage_delivery(&mut core, &second, 1, false, &Rc::new(Cell::new(false))).is_err());
    assert!(core.is_closed());
    assert_eq!(first.is_current(), Ok(false));
    assert_eq!(second.is_current(), Ok(false));
    drop(first);
    drop(second);
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn continuation_cursor_only_parent_survives_capture_until_claim_then_retires_independently() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 1);
    let first = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let refs = publish_page(&mut core, &mut client, &first, 4);
    release_delivery_reference(
        &mut core,
        &mut client,
        ReferenceKindV1::Conversation,
        &refs[0],
    );
    let next = continue_page(&mut core, &mut client, &mut handoff, 5, &refs[1]);
    for _ in 0..3 {
        core.poll_once().unwrap();
        assert_eq!(first.is_current(), Ok(true));
        assert_eq!(
            published(&first, ReferenceKindV1::Cursor, &refs[1]),
            Ok(false)
        );
    }
    next.claim_continuation_from(&first).unwrap();
    bounded(|| {
        core.poll_once().unwrap();
        first.is_current() == Ok(false)
    });
    drop(first);
    publish_page(&mut core, &mut client, &next, 5);
    core.close();
    drop(next);
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn continuation_preserves_total_conversation_reference_limit_and_does_not_spend_refused_cursor() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 32);
    let first = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let refs = names(&first, 32, true);
    stage_delivery(&mut core, &first, 32, true, &Rc::new(Cell::new(false))).unwrap();
    delivery_ready(&mut core, &mut client);
    assert_eq!(client.consume_view(4), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Available { .. })
    ));
    acknowledge(&mut core, &mut client, 4);
    queue_continuation(&mut core, &mut client, 5, &refs[32]);
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 5,
            refusal: RefusalV1::Limit,
            ..
        }
    ));
    assert_eq!(
        published(&first, ReferenceKindV1::Cursor, &refs[32]),
        Ok(true)
    );
    assert!(handoff.take_request().unwrap().is_none());
    release_delivery_reference(
        &mut core,
        &mut client,
        ReferenceKindV1::Conversation,
        &refs[0],
    );
    let next = continue_page(&mut core, &mut client, &mut handoff, 6, &refs[32]);
    next.claim_continuation_from(&first).unwrap();
    publish_page(&mut core, &mut client, &next, 6);
    assert_eq!(core.state.as_ref().unwrap().catalogue_reference_count(), 33);
    core.close();
    drop(next);
    drop(first);
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn continuation_claim_rejects_foreign_core_with_matching_request_number() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let (other_pool, mut other, mut peer) = intent_fixture(&registry, true);
    let selected = select_index(&mut core, &mut client, 0);
    let selected_other = select_index(&mut other, &mut peer, 1);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    let (other_intent, mut other_handoff) = install(&mut other, &mut peer, &selected_other);
    accepted(&mut core, &mut client, 4, 1);
    accepted(&mut other, &mut peer, 4, 1);
    let first = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let foreign = take(&mut other, &mut other_handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let refs = publish_page(&mut core, &mut client, &first, 4);
    publish_page(&mut other, &mut peer, &foreign, 4);
    let next = continue_page(&mut core, &mut client, &mut handoff, 5, &refs[1]);
    assert!(next.claim_continuation_from(&foreign).is_err());
    next.claim_continuation_from(&first).unwrap();
    publish_page(&mut core, &mut client, &next, 5);
    core.close();
    other.close();
    drop(next);
    drop(first);
    drop(foreign);
    drop(handoff);
    drop(other_handoff);
    drop(intent);
    drop(other_intent);
    close_and_check(&pool, &mut core, &mut client);
    close_and_check(&other_pool, &mut other, &mut peer);
}

#[test]
fn continuation_retained_page_capacity_refuses_without_consuming_cursor_then_reuses_retired_slot() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 1);
    let first = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let mut refs = vec![publish_page(&mut core, &mut client, &first, 4)];
    let mut pages = vec![first];
    for number in 5..12 {
        let next = continue_page(
            &mut core,
            &mut client,
            &mut handoff,
            number,
            &refs.last().unwrap()[1],
        );
        next.claim_continuation_from(pages.last().unwrap()).unwrap();
        refs.push(publish_page(&mut core, &mut client, &next, number));
        pages.push(next);
    }
    let cursor = refs.last().unwrap()[1];
    queue_continuation(&mut core, &mut client, 12, &cursor);
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 12,
            refusal: RefusalV1::Busy,
            ..
        }
    ));
    assert_eq!(
        published(pages.last().unwrap(), ReferenceKindV1::Cursor, &cursor),
        Ok(true)
    );
    release_delivery_reference(
        &mut core,
        &mut client,
        ReferenceKindV1::Conversation,
        &refs[0][0],
    );
    bounded(|| {
        core.poll_once().unwrap();
        pages[0].is_current() == Ok(false)
    });
    drop(pages.remove(0));
    core.poll_once().unwrap();
    let next = continue_page(&mut core, &mut client, &mut handoff, 13, &cursor);
    next.claim_continuation_from(pages.last().unwrap()).unwrap();
    publish_page(&mut core, &mut client, &next, 13);
    core.close();
    assert!(pages.iter().all(|page| page.is_current() == Ok(false)));
    assert_eq!(next.is_current(), Ok(false));
    drop(next);
    drop(pages);
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

fn delivery_constraints(
    reservation: &CoreConversationListReservationV1,
    revoked: &Rc<Cell<bool>>,
) -> [channel::TlsOutputConstraintV1; 4] {
    std::array::from_fn(|_| {
        let fence = reservation.reserve_output_fence().unwrap();
        let revoked = Rc::clone(revoked);
        channel::TlsOutputConstraintV1::new(move || {
            if revoked.get() {
                return Err(channel::TlsChannelErrorV1);
            }
            fence
                .check_current()
                .map_err(|_| channel::TlsChannelErrorV1)
        })
    })
}

fn stage_delivery(
    core: &mut LinuxCoreSessionV1,
    reservation: &CoreConversationListReservationV1,
    count: usize,
    cursor: bool,
    revoked: &Rc<Cell<bool>>,
) -> Result<()> {
    let peers: [[u8; 32]; 32] = std::array::from_fn(|i| [u8::try_from(i + 1).unwrap(); 32]);
    let constraints = delivery_constraints(reservation, revoked);
    reservation.with_reserved_names(count, cursor, |names, cursor| {
        let entries: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| contract::response::ConversationEntryV1 {
                conversation: UntrustedReferenceV1::new(
                    ReferenceKindV1::Conversation,
                    name.opaque(),
                )
                .unwrap(),
                ordinal: u8::try_from(i + 1).unwrap(),
                peer_identity: &peers[i],
            })
            .collect();
        core.record_owned_catalogue_completion(
            reservation,
            &UntrustedViewV1::ConversationList {
                entries: contract::response::ConversationEntriesV1::new(&entries).unwrap(),
                cursor,
            },
            constraints,
        )
    })?
}

fn delivery_ready(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1) {
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Terminal {
            request_number: 4,
            command: CommandKindV1::ListConversations,
            completion: CompletionV1::Succeeded,
            refusal: None,
            ..
        }
    ));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 4,
            kind: ViewKindV1::ConversationList,
        })
    ));
}

fn release_delivery_reference(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    kind: ReferenceKindV1,
    name: &[u8; 16],
) {
    let reference = UntrustedReferenceV1::new(kind, name).unwrap();
    assert_eq!(
        client.release_resource(&reference),
        Ok(crate::ProtocolQueueResultV1::Queued)
    );
    let mut receipt = false;
    let mut invalidated = false;
    while !receipt || !invalidated {
        match next_event(core, client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                resource_kind,
                ..
            } => {
                assert_eq!(resource_kind, kind);
                assert!(!receipt);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("unexpected release event"),
        }
    }
}

fn refuse_unpublished_reference(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    name: &[u8; 16],
) {
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Conversation, name).unwrap();
    assert_eq!(
        client.release_resource(&reference),
        Ok(crate::ProtocolQueueResultV1::Queued)
    );
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::ResourceReleaseReceipt {
            disposition: ControlDispositionV1::NoCurrentTarget,
            resource_kind: ReferenceKindV1::Conversation,
            ..
        }
    ));
}

fn published(
    reservation: &CoreConversationListReservationV1,
    kind: ReferenceKindV1,
    name: &[u8; 16],
) -> Result<bool> {
    reservation.is_published_reference(&UntrustedReferenceV1::new(kind, name).unwrap())
}

fn assert_unpublished_names(reservation: &CoreConversationListReservationV1, refs: &[[u8; 16]]) {
    for name in refs {
        for kind in [ReferenceKindV1::Conversation, ReferenceKindV1::Cursor] {
            assert_eq!(published(reservation, kind, name), Ok(false));
        }
    }
}

#[test]
fn published_lookup_requires_delivery_and_tracks_each_exact_release_without_compaction() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for (count, more) in [(1, false), (1, true), (32, true)] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 32);
        let reservation = take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap();
        let refs = names(&reservation, 32, true);
        assert_unpublished_names(&reservation, &refs);
        stage_delivery(
            &mut core,
            &reservation,
            count,
            more,
            &Rc::new(Cell::new(false)),
        )
        .unwrap();
        delivery_ready(&mut core, &mut client);
        assert_unpublished_names(&reservation, &refs);
        assert_eq!(client.consume_view(4), Ok(ViewControlResultV1::Queued));
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 4,
                ..
            })
        ));
        let usage = pool.test_usage();
        for (index, name) in refs.iter().enumerate() {
            assert_eq!(
                published(&reservation, ReferenceKindV1::Conversation, name),
                Ok(index < count)
            );
            assert_eq!(
                published(&reservation, ReferenceKindV1::Cursor, name),
                Ok(more && index == 32)
            );
            assert_eq!(
                published(&reservation, ReferenceKindV1::Profile, name),
                Ok(false)
            );
        }
        assert_eq!(
            published(&reservation, ReferenceKindV1::Conversation, &[239; 16]),
            Ok(false)
        );
        assert_eq!(pool.test_usage(), usage, "lookup grew charged backing");
        // Release in original order, checking later positions do not shift to
        // the released name. Defer ACK so even the empty mask remains current.
        for (index, name) in refs.iter().take(count).enumerate() {
            release_delivery_reference(&mut core, &mut client, ReferenceKindV1::Conversation, name);
            for (other, name) in refs.iter().take(count).enumerate() {
                assert_eq!(
                    published(&reservation, ReferenceKindV1::Conversation, name),
                    Ok(other > index)
                );
            }
            assert_eq!(
                published(&reservation, ReferenceKindV1::Cursor, &refs[32]),
                Ok(more)
            );
        }
        if more {
            // ACK retires only the request, not the independently retained cursor.
            acknowledge(&mut core, &mut client, 4);
            assert_eq!(
                published(&reservation, ReferenceKindV1::Cursor, &refs[32]),
                Ok(true)
            );
            release_delivery_reference(&mut core, &mut client, ReferenceKindV1::Cursor, &refs[32]);
        } else {
            acknowledge(&mut core, &mut client, 4);
        }
        bounded(|| {
            core.poll_once().unwrap();
            !reservation.is_current().unwrap()
        });
        assert!(published(&reservation, ReferenceKindV1::Conversation, &refs[0]).is_err());
        assert!(published(&reservation, ReferenceKindV1::Cursor, &refs[32]).is_err());
        drop(reservation);
        core.close();
        drop((handoff, intent));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn published_lookup_does_not_outlive_unpolled_request_scope_or_storage() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..4 {
        let (_files, registry) = registry(&[0]);
        let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (mut intent, mut handoff) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 1);
        if loss == 3 {
            let state = core.state.as_mut().unwrap();
            let index = state.index(4).unwrap();
            state.requests[index].as_mut().unwrap().work_deadline =
                state.check().unwrap() + 2_000_000_000;
        }
        let reservation = take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap();
        let name = names(&reservation, 1, false)[0];
        stage_delivery(
            &mut core,
            &reservation,
            1,
            false,
            &Rc::new(Cell::new(false)),
        )
        .unwrap();
        delivery_ready(&mut core, &mut client);
        assert_eq!(client.consume_view(4), Ok(ViewControlResultV1::Queued));
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::View(PeerViewEventV1::Available { .. })
        ));
        assert_eq!(
            published(&reservation, ReferenceKindV1::Conversation, &name),
            Ok(true)
        );
        match loss {
            0 => core.close(),
            1 => intent.cancel(),
            2 => pool.close(),
            3 => {
                let before = reservation.remaining().unwrap();
                assert!(before <= Duration::from_secs(2));
                for _ in 0..4 {
                    assert_eq!(
                        published(&reservation, ReferenceKindV1::Conversation, &name),
                        Ok(true)
                    );
                    assert!(reservation.remaining().unwrap() <= before);
                }
                thread::sleep(reservation.remaining().unwrap() + Duration::from_millis(5));
            }
            _ => unreachable!(),
        }
        assert!(published(&reservation, ReferenceKindV1::Conversation, &name).is_err());
        assert!(core.poll_once().is_err());
        assert!(core.is_closed());
        drop((reservation, handoff, intent));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn catalogue_guard_and_deadline_survive_backpressure_without_publication() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for expiry in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 1);
        let reservation = take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap();
        let revoked = Rc::new(Cell::new(false));
        stage_delivery(&mut core, &reservation, 1, false, &revoked).unwrap();
        let state = core.state.as_mut().unwrap();
        state.advance().unwrap();
        let mut output = state.data.take().unwrap();
        let deadline = output.deadline;
        // Occupy the real TLS queue with synthetic syntax; it is never driven
        // to the peer. This tests exclusive queue admission, not native output.
        state
            .storage
            .with_bytes(&output.bytes, |bytes| {
                assert_eq!(
                    state
                        .protocol
                        .queue_retained_response(bytes, deadline)
                        .unwrap(),
                    crate::ProtocolQueueResultV1::Queued
                );
                Ok(())
            })
            .unwrap();
        assert!(!state.protocol.data_output_idle().unwrap());
        assert!(!state.flush(&mut output).unwrap());
        assert!(output.constraint.is_some());
        assert_eq!(output.deadline, deadline);
        assert_eq!(state.catalogue_reference_count(), 0);
        if expiry {
            let index = state.index(4).unwrap();
            state.requests[index]
                .as_mut()
                .unwrap()
                .snapshot
                .as_mut()
                .unwrap()
                .deadline = 0;
        } else {
            revoked.set(true);
        }
        assert!(core.run(|state| state.flush(&mut output)).is_err());
        assert!(core.is_closed());
        drop((output, reservation, handoff, intent));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn catalogue_completion_cannot_adopt_another_core_with_matching_request_numbers() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut core_a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut core_b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_index(&mut core_a, &mut client_a, 0);
    let selected_b = select_index(&mut core_b, &mut client_b, 1);
    let (intent_a, mut handoff_a) = install(&mut core_a, &mut client_a, &selected_a);
    let (intent_b, mut handoff_b) = install(&mut core_b, &mut client_b, &selected_b);
    accepted(&mut core_a, &mut client_a, 4, 1);
    accepted(&mut core_b, &mut client_b, 4, 1);
    let reservation_a = take(&mut core_a, &mut handoff_a)
        .reserve_catalogue_resources()
        .unwrap();
    let reservation_b = take(&mut core_b, &mut handoff_b)
        .reserve_catalogue_resources()
        .unwrap();
    assert!(
        stage_delivery(
            &mut core_b,
            &reservation_a,
            1,
            false,
            &Rc::new(Cell::new(false))
        )
        .is_err()
    );
    assert!(core_b.is_closed());
    assert!(reservation_a.is_current().unwrap());
    core_a.close();
    drop((
        reservation_a,
        reservation_b,
        handoff_a,
        handoff_b,
        intent_a,
        intent_b,
    ));
    close_and_check(&pool_a, &mut core_a, &mut client_a);
    close_and_check(&pool_b, &mut core_b, &mut client_b);
}

#[test]
fn guarded_catalogue_delivery_publishes_exact_names_then_ack_preserves_them_until_release() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for count in [0, 1, 32] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        let limit = u8::try_from(count.max(1)).unwrap();
        let deadline = accepted(&mut core, &mut client, 4, limit);
        let reservation = take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap();
        let refs = names(&reservation, count, count > 0);
        let before = pool.test_usage().0;
        stage_delivery(
            &mut core,
            &reservation,
            count,
            count > 0,
            &Rc::new(Cell::new(false)),
        )
        .unwrap();
        assert!(pool.test_usage().0 > before + 4 * 4096);
        let state = core.state.as_ref().unwrap();
        assert_eq!(
            state.requests[state.index(4).unwrap()]
                .as_ref()
                .unwrap()
                .work_deadline,
            deadline
        );
        for name in &refs {
            assert!(!state.catalogue_reference(ReferenceKindV1::Conversation, name));
        }
        delivery_ready(&mut core, &mut client);
        if let Some(name) = refs.first() {
            refuse_unpublished_reference(&mut core, &mut client, name);
        }
        for name in &refs {
            assert!(
                !core
                    .state
                    .as_ref()
                    .unwrap()
                    .catalogue_reference(ReferenceKindV1::Conversation, name)
            );
        }
        assert_eq!(client.consume_view(4), Ok(ViewControlResultV1::Queued));
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 4,
                kind: ViewKindV1::ConversationList,
            })
        ));
        client
            .with_peer_view(4, |view| {
                let UntrustedViewV1::ConversationList { entries, cursor } = view else {
                    panic!("wrong catalogue view");
                };
                assert_eq!(entries.len(), count);
                for (i, expected) in refs.iter().take(count).enumerate() {
                    let entry = entries.get(i).unwrap();
                    assert_eq!(entry.conversation.opaque(), expected);
                    assert_eq!(entry.peer_identity, &[u8::try_from(i + 1).unwrap(); 32]);
                }
                assert_eq!(cursor.is_some(), count > 0);
                if let Some(cursor) = cursor {
                    assert_eq!(cursor.opaque(), refs.last().unwrap());
                }
            })
            .unwrap()
            .unwrap();
        acknowledge(&mut core, &mut client, 4);
        for (i, name) in refs.iter().enumerate() {
            let kind = if i == count {
                ReferenceKindV1::Cursor
            } else {
                ReferenceKindV1::Conversation
            };
            assert!(core.state.as_ref().unwrap().catalogue_reference(kind, name));
            release_delivery_reference(&mut core, &mut client, kind, name);
            assert!(!core.state.as_ref().unwrap().catalogue_reference(kind, name));
        }
        bounded(|| {
            core.poll_once().unwrap();
            !reservation.is_current().unwrap()
        });
        drop(reservation);
        core.poll_once().unwrap();
        assert!(handoff.take_request().unwrap().is_none());
        // Successful disposal releases intake: it is not a permanent one-shot lock.
        accepted(&mut core, &mut client, 5, 1);
        take(&mut core, &mut handoff).refuse_unavailable().unwrap();
        refused(&mut core, &mut client, 5);
        core.close();
        drop((handoff, intent));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn catalogue_ack_release_and_expiry_discard_unpublished_names_without_abandoning_intake() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for operation in 0..3 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 1);
        let reservation = take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap();
        let refs = names(&reservation, 1, true);
        stage_delivery(&mut core, &reservation, 1, true, &Rc::new(Cell::new(false))).unwrap();
        delivery_ready(&mut core, &mut client);
        match operation {
            0 => acknowledge(&mut core, &mut client, 4),
            1 => {
                assert_eq!(client.release_view(4), Ok(ViewControlResultV1::Queued));
                bounded(|| {
                    core.poll_once().unwrap();
                    client.poll_once().unwrap();
                    !reservation.is_current().unwrap()
                });
            }
            _ => {
                // Private expiry cut; no OS clock manipulation or timeout reset.
                let state = core.state.as_mut().unwrap();
                let index = state.index(4).unwrap();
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
            core.poll_once().unwrap();
            !reservation.is_current().unwrap()
        });
        for token in refs {
            assert!(
                !core
                    .state
                    .as_ref()
                    .unwrap()
                    .catalogue_reference(ReferenceKindV1::Conversation, &token)
            );
        }
        drop(reservation);
        core.poll_once().unwrap();
        assert!(handoff.is_current().unwrap());
        core.close();
        drop((handoff, intent));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn catalogue_completion_rejects_foreign_names_repeat_and_failed_constraint() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in 0..3 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 1);
        let reservation = take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap();
        let revoked = Rc::new(Cell::new(false));
        let result = match fault {
            0 => {
                let entry = [contract::response::ConversationEntryV1 {
                    conversation: UntrustedReferenceV1::new(
                        ReferenceKindV1::Conversation,
                        &[0xe7; 16],
                    )
                    .unwrap(),
                    ordinal: 1,
                    peer_identity: &[7; 32],
                }];
                core.record_owned_catalogue_completion(
                    &reservation,
                    &UntrustedViewV1::ConversationList {
                        entries: contract::response::ConversationEntriesV1::new(&entry).unwrap(),
                        cursor: None,
                    },
                    delivery_constraints(&reservation, &revoked),
                )
            }
            1 => {
                stage_delivery(&mut core, &reservation, 1, false, &revoked).unwrap();
                stage_delivery(&mut core, &reservation, 1, false, &revoked)
            }
            _ => {
                revoked.set(true);
                stage_delivery(&mut core, &reservation, 1, false, &revoked)
            }
        };
        assert!(result.is_err());
        assert!(core.is_closed());
        drop((reservation, handoff, intent));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn catalogue_retained_guard_revokes_staged_and_delivered_names_without_native_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for delivered in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 1);
        let reservation = take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap();
        let revoked = Rc::new(Cell::new(false));
        stage_delivery(&mut core, &reservation, 1, false, &revoked).unwrap();
        if delivered {
            delivery_ready(&mut core, &mut client);
            client.consume_view(4).unwrap();
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::View(PeerViewEventV1::Available { .. })
            ));
            acknowledge(&mut core, &mut client, 4);
        }
        revoked.set(true);
        assert!(core.poll_once().is_err());
        assert!(core.is_closed());
        revoked.set(false);
        assert!(core.poll_once().is_err());
        drop((reservation, handoff, intent));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn output_fence_preserves_original_unpolled_request_expiry() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 1);
    let state = core.state.as_mut().unwrap();
    let index = state.index(4).unwrap();
    state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + 300_000_000;
    let reservation = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let first = reservation.reserve_output_fence().unwrap();
    let remaining = reservation.remaining().unwrap();
    assert!(remaining <= Duration::from_millis(300));
    let second = reservation.reserve_output_fence().unwrap();
    assert_eq!(first.check_current(), Ok(()));
    assert_eq!(second.check_current(), Ok(()));
    thread::sleep(remaining + Duration::from_millis(5));
    assert!(first.check_current().is_err());
    assert!(second.check_current().is_err());
    assert!(reservation.reserve_output_fence().is_err());
    core.close();
    drop((first, second, reservation, handoff, intent));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn output_fence_retains_fixed_charge_not_work_eligibility_after_drop_or_refusal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for refuse in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 1);
        let reservation = take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap();
        let before = pool.test_usage().0;
        let fence = reservation.reserve_output_fence().unwrap();
        assert!(pool.test_usage().0 >= before + fence.backing_limit());
        assert_eq!(fence.backing_limit(), 4096);
        assert_eq!(fence.check_current(), Ok(()));
        assert_eq!(
            format!("{fence:?}"),
            "CoreConversationListOutputFenceV1([redacted])"
        );
        if refuse {
            reservation.refuse_unavailable().unwrap();
        } else {
            drop(reservation);
        }
        assert!(fence.check_current().is_err());
        assert!(fence.check_current().is_err());
        core.close();
        client.close();
        drop((handoff, intent));
        assert!(pool.test_usage().0 >= fence.backing_limit());
        drop(fence);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn output_fence_cannot_adopt_later_work_after_original_refusal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 1);
    let first = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let old = first.reserve_output_fence().unwrap();
    first.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 4);
    accepted(&mut core, &mut client, 5, 1);
    let second = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let current = second.reserve_output_fence().unwrap();
    assert!(old.check_current().is_err());
    assert_eq!(current.check_current(), Ok(()));
    second.refuse_unavailable().unwrap();
    assert!(current.check_current().is_err());
    refused(&mut core, &mut client, 5);
    core.close();
    drop((old, current, handoff, intent));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn output_fence_detects_each_lifetime_loss_without_core_progress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..5 {
        let (_files, mut registry) = registry(&[0]);
        let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
        let mut selected = select_first(&mut core, &mut client);
        let (mut intent, mut handoff) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 1);
        let reservation = take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap();
        let fence = reservation.reserve_output_fence().unwrap();
        match cut {
            0 => pool.close(),
            1 => registry.close(),
            2 => {
                selected.deselect().unwrap();
                selected.select(ProfileSlotV1::One).unwrap();
            }
            3 => intent.cancel(),
            _ => core.close(),
        }
        assert!(fence.check_current().is_err());
        assert!(reservation.reserve_output_fence().is_err());
        core.close();
        drop((reservation, fence, handoff, intent));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn output_fence_allocations_remain_bounded_and_return_their_exact_charges() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    let original = accepted(&mut core, &mut client, 4, 1);
    let reservation = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let before = pool.test_usage();
    let mut fences = Vec::new();
    for _ in 0..256 {
        let Ok(fence) = reservation.reserve_output_fence() else {
            break;
        };
        fences.push(fence);
    }
    assert!(!fences.is_empty() && fences.len() < 256);
    let full = pool.test_usage();
    assert!(reservation.reserve_output_fence().is_err());
    assert_eq!(pool.test_usage(), full);
    let state = core.state.as_ref().unwrap();
    assert_eq!(
        state.requests[state.index(4).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline,
        original
    );
    drop(fences);
    assert_eq!(pool.test_usage(), before);
    let fence = reservation.reserve_output_fence().unwrap();
    assert_eq!(fence.check_current(), Ok(()));
    drop(fence);
    reservation.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 4);
    core.close();
    drop((handoff, intent));
    close_and_check(&pool, &mut core, &mut client);
}

fn names(value: &CoreConversationListReservationV1, count: usize, more: bool) -> Vec<[u8; 16]> {
    value
        .with_reserved_names(count, more, |entries, cursor| {
            let mut names = Vec::new();
            for entry in entries {
                assert_eq!(entry.kind(), ReferenceKindV1::Conversation);
                names.push(*entry.opaque());
            }
            if let Some(cursor) = cursor {
                assert_eq!(cursor.kind(), ReferenceKindV1::Cursor);
                names.push(*cursor.opaque());
            }
            names
        })
        .unwrap()
}

#[test]
fn native_join_requires_exact_completed_unlock_allocation_before_and_after_reservation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    let (other_pool, mut other_core, mut other_client) = intent_fixture(&registry, true);
    let other_selected = select_index(&mut other_core, &mut other_client, 1);
    // Both cores use Unlock request number 3. Equality of that number is not
    // equality of the retained unlock allocation or its selected owner.
    let other_intent = completed_unlock(&mut other_core, &mut other_client, &other_selected);
    accepted(&mut core, &mut client, 4, 32);
    let work = take(&mut core, &mut handoff);
    assert!(work.check_completed_unlock(&other_intent).is_err());
    assert!(work.check_completed_unlock(&intent).is_ok());
    let reserved = work.reserve_catalogue_resources().unwrap();
    assert!(reserved.check_completed_unlock(&other_intent).is_err());
    assert!(reserved.check_completed_unlock(&intent).is_ok());
    reserved.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 4);
    core.close();
    other_core.close();
    drop((handoff, intent, other_intent));
    close_and_check(&pool, &mut core, &mut client);
    close_and_check(&other_pool, &mut other_core, &mut other_client);
}

#[test]
fn profile_owner_match_cannot_adopt_a_different_owner_or_reselected_incarnation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let mut selected = select_first(&mut core, &mut client);
    let intent = completed_unlock(&mut core, &mut client, &selected);
    let mut other = registry.attach().unwrap();
    other.select(ProfileSlotV1::Two).unwrap();
    assert!(intent.check_profile_owner(&other).is_err());
    assert!(intent.check_profile_owner(&selected).is_ok());
    selected.deselect().unwrap();
    selected.select(ProfileSlotV1::One).unwrap();
    assert!(intent.check_profile_owner(&selected).is_err());
    core.close();
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn cancelled_exact_unlock_refuses_unpolled_work_and_reserved_work_without_core_progress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for reserve in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (mut intent, mut handoff) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 1);
        let work = take(&mut core, &mut handoff);
        if reserve {
            let reserved = work.reserve_catalogue_resources().unwrap();
            assert!(reserved.check_completed_unlock(&intent).is_ok());
            intent.cancel();
            assert!(reserved.check_completed_unlock(&intent).is_err());
        } else {
            assert!(work.check_completed_unlock(&intent).is_ok());
            intent.cancel();
            assert!(work.check_completed_unlock(&intent).is_err());
            drop(work);
        }
        core.close();
        drop((handoff, intent));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn names_share_actual_core_issuer_without_reuse_after_refusal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for count in [1, 32] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        let mut seen = BTreeSet::new();
        for number in 4..7 {
            let original_deadline = accepted(&mut core, &mut client, number, count);
            let work = take(&mut core, &mut handoff);
            let before = pool.test_usage().0;
            let reservation = work.reserve_catalogue_resources().unwrap();
            assert!(pool.test_usage().0 >= before + reservation.backing_limit());
            assert_eq!(reservation.limit(), Ok(usize::from(count)));
            let current = names(&reservation, usize::from(count), true);
            assert_eq!(current.len(), usize::from(count) + 1);
            assert_eq!(current, names(&reservation, usize::from(count), true));
            let state = core.state.as_ref().unwrap();
            let request = state.requests[state.index(number).unwrap()]
                .as_ref()
                .unwrap();
            assert_eq!(request.work_deadline, original_deadline);
            let mut local = BTreeSet::from([*request.reference, *request.terminal, *request.view]);
            for value in current {
                assert!(value != [0; 16] && local.insert(value) && seen.insert(value));
            }
            assert!(reservation.remaining().unwrap() <= Duration::from_secs(30));
            assert_eq!(
                format!("{reservation:?}"),
                "CoreConversationListReservationV1([redacted])"
            );
            reservation.refuse_unavailable().unwrap();
            refused(&mut core, &mut client, number);
        }
        core.close();
        drop(handoff);
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn wrong_page_shape_never_calls_preparation_and_valid_prefix_is_stable() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 3);
    let reservation = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let called = Cell::new(false);
    for (count, more) in [(4, false), (33, true), (usize::MAX, false), (0, true)] {
        assert!(
            reservation
                .with_reserved_names(count, more, |_, _| called.set(true))
                .is_err()
        );
    }
    assert!(!called.get());
    assert_eq!(names(&reservation, 0, false).len(), 0);
    let full = names(&reservation, 3, true);
    let short = names(&reservation, 1, true);
    assert_eq!(short, [full[0], full[3]]);
    reservation.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 4);
    core.close();
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn correctly_guessed_reserved_names_never_resolve_or_publish_a_view() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 2);
    let reservation = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let actual = names(&reservation, 2, true);
    queue(
        &mut core,
        &mut client,
        &UntrustedRequestV1::new(
            &ATTACHMENT,
            5,
            UntrustedCommandV1::ListConversations {
                count: 1,
                cursor: Some(
                    UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &actual[2]).unwrap(),
                ),
            },
        )
        .unwrap(),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 5,
            command: CommandKindV1::ListConversations,
            refusal: RefusalV1::Stale,
        }
    ));
    for (kind, name) in [
        (ReferenceKindV1::Conversation, &actual[0]),
        (ReferenceKindV1::Cursor, &actual[2]),
    ] {
        assert_eq!(
            client.release_resource(&UntrustedReferenceV1::new(kind, name).unwrap()),
            Ok(ProtocolQueueResultV1::Queued)
        );
        assert!(
            matches!(next_event(&mut core, &mut client), PeerRequestEventV1::ResourceReleaseReceipt {
            resource_kind, disposition: ControlDispositionV1::NoCurrentTarget, ..
        } if resource_kind == kind)
        );
    }
    assert!(
        core.state
            .as_ref()
            .unwrap()
            .requests
            .iter()
            .flatten()
            .all(
                |request| request.command != CommandKindV1::ListConversations
                    || request.snapshot.is_none()
            )
    );
    assert!(reservation.check_current().is_ok());
    reservation.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 4);
    core.close();
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn reentrant_preparation_cannot_overlap_the_fixed_scratch_allowance() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 32);
    let reservation = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let expected = names(&reservation, 32, true);
    let called = Cell::new(false);
    reservation
        .with_reserved_names(32, true, |entries, _| {
            for _ in 0..2 {
                assert!(
                    reservation
                        .with_reserved_names(32, true, |_, _| called.set(true))
                        .is_err()
                );
            }
            assert_eq!(*entries[0].opaque(), expected[0]);
        })
        .unwrap();
    assert!(!called.get());
    assert_eq!(names(&reservation, 32, true), expected);
    reservation.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 4);
    core.close();
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn preparation_unwind_does_not_strand_the_scratch_borrow_or_release_its_charge() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 1);
    let reservation = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let expected = names(&reservation, 1, false);
    let usage = pool.test_usage();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = reservation.with_reserved_names(1, false, |_, _| {
            panic!("owned preparation fixture");
        });
    }));
    assert!(result.is_err());
    assert_eq!(pool.test_usage(), usage);
    assert_eq!(names(&reservation, 1, false), expected);
    reservation.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 4);
    core.close();
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn reservation_detects_all_owner_loss_without_core_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..5 {
        let (_files, mut registry) = registry(&[0]);
        let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
        let mut selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        let mut intent = Some(intent);
        accepted(&mut core, &mut client, 4, 2);
        let reservation = take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap();
        names(&reservation, 2, true);
        match cut {
            0 => pool.close(),
            1 => registry.close(),
            2 => {
                selected.deselect().unwrap();
                selected.select(ProfileSlotV1::One).unwrap();
            }
            3 => drop(intent.take()),
            _ => core.close(),
        }
        let called = Cell::new(false);
        assert!(
            reservation
                .with_reserved_names(2, true, |_, _| called.set(true))
                .is_err()
        );
        assert!(!called.get());
        assert!(reservation.remaining().is_err());
        drop(reservation);
        core.close();
        drop(handoff);
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn reentrant_storage_loss_is_rechecked_after_preparation_without_claiming_rollback() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 1);
    let reservation = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let called = Cell::new(false);
    assert!(
        reservation
            .with_reserved_names(1, false, |_, _| {
                called.set(true);
                pool.close();
            })
            .is_err()
    );
    assert!(called.get());
    assert!(reservation.check_current().is_err());
    drop(reservation);
    core.close();
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn reservation_retains_charge_after_core_cancellation_until_its_actual_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 32);
    let reservation = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    core.close();
    client.close();
    drop(handoff);
    drop(intent);
    assert!(reservation.check_current().is_err());
    assert!(pool.test_usage().0 >= reservation.backing_limit());
    drop(reservation);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn dropping_live_unfinished_reservation_abandons_core_intake() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 1);
    drop(
        take(&mut core, &mut handoff)
            .reserve_catalogue_resources()
            .unwrap(),
    );
    assert!(handoff.is_current().is_err());
    assert!(core.poll_once().is_err() && core.is_closed());
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn fixed_backing_exhaustion_cannot_return_partial_reservation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 32);
    let work = take(&mut core, &mut handoff);
    let mut charges = Vec::new();
    while let Ok(charge) = core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(16 * 1024)
    {
        charges.push(charge);
    }
    assert!(work.check_current().is_ok());
    assert!(work.reserve_catalogue_resources().is_err());
    assert!(handoff.is_current().is_err());
    assert!(core.poll_once().is_err());
    drop(charges);
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn reservation_preserves_expiry_even_with_an_unpolled_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 1);
    let state = core.state.as_mut().unwrap();
    let index = state.index(4).unwrap();
    state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + 300_000_000;
    let reservation = take(&mut core, &mut handoff)
        .reserve_catalogue_resources()
        .unwrap();
    let before = reservation.remaining().unwrap();
    assert!(before <= Duration::from_millis(300));
    names(&reservation, 1, true);
    assert!(reservation.remaining().unwrap() <= before);
    thread::sleep(before + Duration::from_millis(5));
    let called = Cell::new(false);
    assert!(
        reservation
            .with_reserved_names(1, false, |_, _| called.set(true))
            .is_err()
    );
    assert!(!called.get());
    assert!(core.poll_once().is_err());
    drop(reservation);
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}
