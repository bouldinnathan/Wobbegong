//! Actual core/registry ownership with controlled portable native replies.
//! No authentication, installed custody or public child/desktop acceptance.
use super::*;
use crate::integration_evidence::{NativeProfileMessagePageV1, NativeProfileMessageReadV1};
use wobbegong_secure_client_session::{CoreMessagePageHandoffV1, CoreMessagePageWorkV1};

#[path = "native_profile_message_continuation_tests.rs"]
mod continuation;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn message_data_charge_is_once_only_and_matches_original_work() {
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
    let (ap, _, ah, mut aw) = setup(&mut a);
    let (bp, _, bh, mut bw) = setup(&mut b);
    let ad = aw.reserve_native_data().unwrap();
    assert!(aw.reserve_native_data().is_err());
    assert!(bw.check_native_data(&ad).is_err());
    let bd = bw.reserve_native_data().unwrap();
    assert_eq!(aw.check_native_data(&ad), Ok(()));
    assert_eq!(bw.check_native_data(&bd), Ok(()));
    assert!(aw.check_native_data(&bd).is_err());
    assert!(bw.check_native_data(&ad).is_err());
    assert_eq!(ad.backing_limit(), aw.backing_limit());
    a.core.close();
    assert!(aw.check_native_data(&ad).is_err());
    b.core.close();
    drop((aw, bw, ap, bp, ah, bh));
    a.finish(&local).await;
    b.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(ad);
    assert!(StoragePoolV1::new().is_err());
    drop(bd);
    drop(StoragePoolV1::new().expect("last actual data charge releases the pool"));
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn failed_message_reply_retains_core_charge_until_failed_payload_disposal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let (mut catalogue, _, handoff, work) = setup(&mut fixture);
    let mut read = catalogue
        .prepare_message(&fixture.native, &fixture.intent, work)
        .unwrap();
    assert!(poll_message(&mut read, &catalogue, &fixture).is_pending());
    let queued = fixture.replies.take_selected_messages();
    drop(read);
    fixture.core.close();
    drop((catalogue, handoff));
    drop(queued.command);
    let failed = queued.reply.send(Err(
        crate::integration_evidence::NativeLifecycleErrorV1::Interrupted,
    ));
    assert!(failed.is_err());
    fixture.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(failed);
    drop(StoragePoolV1::new().expect("failed reply disposal releases the original charge"));
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelled_message_request_retains_core_charge_until_actual_queue_disposal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let (mut catalogue, _, handoff, work) = setup(&mut fixture);
    let mut read = catalogue
        .prepare_message(&fixture.native, &fixture.intent, work)
        .unwrap();
    assert!(poll_message(&mut read, &catalogue, &fixture).is_pending());
    let queued = fixture.replies.take_selected_messages();
    drop(read);
    fixture.core.close();
    drop((catalogue, handoff));
    assert!(queued.reply.is_closed());
    fixture.finish(&local).await;
    assert!(
        StoragePoolV1::new().is_err(),
        "queued message must retain the original core pool charge"
    );
    drop(queued);
    drop(StoragePoolV1::new().expect("actual message queue disposal releases the pool"));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn fixed_native_message_completion_delivers_its_actual_literal_page_and_cursor_shape() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for count in [1, 64] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        fixture.replies.seed_message_snapshot();
        let mut catalogue = populated(&mut fixture, 2);
        let names = lookup_names(&mut catalogue, &fixture);
        publish_catalogue(&mut catalogue, &mut fixture);
        let mut handoff = fixture
            .core
            .install_message_page_handoff(&fixture.handoff)
            .unwrap();
        let work = message_work(&mut fixture, &mut handoff, &names[0], count, 5);
        if count == 1 {
            assert!(work.backing_limit() <= 64 * 1024);
        } else {
            assert_eq!(work.backing_limit(), 128 * 1024);
        }
        let mut read = catalogue
            .prepare_message(&fixture.native, &fixture.intent, work)
            .unwrap();
        let mut page = finish_message(&mut read, &catalogue, &mut fixture);
        page.record_core_completion(
            &catalogue,
            &mut fixture.core,
            &fixture.native,
            &fixture.intent,
        )
        .unwrap();
        completed(
            &mut fixture.core,
            &mut fixture.client,
            5,
            CommandKindV1::ReadPage,
            ViewKindV1::MessagePage,
        );
        assert_eq!(
            fixture.client.consume_view(5),
            Ok(ViewControlResultV1::Queued)
        );
        assert!(matches!(
            event(&mut fixture.core, &mut fixture.client),
            PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 5,
                kind: ViewKindV1::MessagePage,
            })
        ));
        let cursor = fixture
            .client
            .with_peer_view(5, |view| {
                let UntrustedViewV1::MessagePage {
                    conversation,
                    items,
                    cursor,
                } = view
                else {
                    panic!("wrong message view");
                };
                assert_eq!(conversation.opaque(), names[0].reference().opaque());
                assert_eq!(items.len(), if count == 1 { 1 } else { 2 });
                assert_eq!(cursor.is_some(), count == 1);
                for i in 0..items.len() {
                    let item = items.get(i).unwrap();
                    assert_ne!(item.body.len(), 0);
                    assert_eq!(usize::from(item.ordinal), i + 1);
                    assert!(item.owned_event.is_none());
                }
                cursor.as_ref().map(|cursor| *cursor.opaque())
            })
            .unwrap()
            .unwrap();
        ack(&mut fixture.core, &mut fixture.client, 5);
        if let Some(cursor) = cursor {
            assert_eq!(
                page.check_native(&catalogue, &fixture.native, &fixture.intent),
                Ok((1, true))
            );
            release_message_cursor(&mut fixture, &cursor);
        }
        bounded(|| {
            fixture.core.poll_once().unwrap();
            page.check_native(&catalogue, &fixture.native, &fixture.intent)
                .is_err()
        });
        drop((page, read));
        let later = message_work(&mut fixture, &mut handoff, &names[0], 1, 6);
        later.refuse_unavailable().unwrap();
        fixture.core.close();
        drop((catalogue, handoff));
        fixture.finish(&local).await;
    }
}

fn release_message_cursor(fixture: &mut Fixture, cursor: &[u8; 16]) {
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Cursor, cursor).unwrap();
    assert_eq!(
        fixture.client.release_resource(&reference),
        Ok(ProtocolQueueResultV1::Queued)
    );
    let mut receipt = false;
    let mut invalidation = false;
    while !receipt || !invalidation {
        match event(&mut fixture.core, &mut fixture.client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            } => receipt = true,
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => invalidation = true,
            _ => panic!("unexpected message release event"),
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_message_completion_repetition_and_post_ready_owner_loss_close_composed_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let original = *fixture.native.controller.as_ref().unwrap().status.borrow();
        let (status, receive) = tokio::sync::watch::channel(original);
        fixture.native.controller.as_mut().unwrap().status = receive;
        let (mut catalogue, _names, handoff, work) = setup(&mut fixture);
        let mut read = catalogue
            .prepare_message(&fixture.native, &fixture.intent, work)
            .unwrap();
        let mut page = finish_message(&mut read, &catalogue, &mut fixture);
        page.record_core_completion(
            &catalogue,
            &mut fixture.core,
            &fixture.native,
            &fixture.intent,
        )
        .unwrap();
        if loss == 0 {
            assert!(
                page.record_core_completion(
                    &catalogue,
                    &mut fixture.core,
                    &fixture.native,
                    &fixture.intent
                )
                .is_err()
            );
        } else {
            completed(
                &mut fixture.core,
                &mut fixture.client,
                5,
                CommandKindV1::ReadPage,
                ViewKindV1::MessagePage,
            );
            if loss == 1 {
                fixture.intent.cancel();
            } else {
                status.send_modify(|s| s.epoch += 1);
            }
            assert!(fixture.core.poll_once().is_err());
        }
        assert!(fixture.core.is_closed());
        drop((page, read, catalogue, handoff));
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn message_output_constraint_positive_control_drains_only_synthetic_bytes() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let (mut catalogue, _, handoff, work) = setup(&mut fixture);
    let mut read = catalogue
        .prepare_message(&fixture.native, &fixture.intent, work)
        .unwrap();
    let mut page = finish_message(&mut read, &catalogue, &mut fixture);
    let constraint = page
        .native_output_constraint(&catalogue, &fixture.native, &fixture.intent)
        .unwrap();
    let mut pair = OutputPair::new();
    pair.core
        .queue_constrained_data(&[0xdb; 32], constraint)
        .unwrap();
    let mut received = false;
    bounded(|| {
        pair.core.poll_once().unwrap();
        pair.gui.poll_once().unwrap();
        if let Some(bytes) = pair.gui.take_application(TlsLaneV1::Data).unwrap() {
            assert!(!received);
            assert_eq!(bytes.as_bytes(), [0xdb; 32]);
            received = true;
        }
        received && pair.core.is_output_idle(TlsLaneV1::Data).unwrap()
    });
    assert_eq!(
        page.check_native(&catalogue, &fixture.native, &fixture.intent),
        Ok((0, false))
    );
    page.refuse_unavailable().unwrap();
    fixture.core.close();
    drop((pair, read, catalogue, handoff));
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn message_constraints_revoke_queued_and_partial_tls_without_native_progress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for partial in [false, true] {
        for loss in 0..6 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut fixture = Fixture::new(&local, &registry);
            let (mut catalogue, names, handoff, work) = setup(&mut fixture);
            let mut read = catalogue
                .prepare_message(&fixture.native, &fixture.intent, work)
                .unwrap();
            let mut page = Some(finish_message(&mut read, &catalogue, &mut fixture));
            let constraint = page
                .as_mut()
                .unwrap()
                .native_output_constraint(&catalogue, &fixture.native, &fixture.intent)
                .unwrap();
            let mut pair = OutputPair::new();
            pair.core
                .queue_constrained_data(&[0xdc; 8192], constraint)
                .unwrap();
            if partial {
                assert!(pair.drive(false));
                assert!(pair.drive(false));
                assert_eq!(pair.read(), Ok(4096));
                pair.core.begin_output_retirement().unwrap();
            }
            assert_eq!(pair.read(), Err(rustix::io::Errno::AGAIN));
            match loss {
                0 => drop(page.take()),
                1 => fixture.replies.advance_epoch(),
                2 => fixture.intent.cancel(),
                3 => fixture.core.close(),
                4 => release_lookup_name(&mut fixture.core, &mut fixture.client, &names[0]),
                5 => tokio::time::advance(Duration::from_secs(21)).await,
                _ => unreachable!(),
            }
            assert!(!pair.drive(partial));
            assert!(pair.core.is_closed());
            assert_eq!(pair.read(), Ok(0), "later ciphertext escaped revocation");
            if let Some(mut held) = page.take() {
                assert!(
                    held.native_output_constraint(&catalogue, &fixture.native, &fixture.intent)
                        .is_err()
                );
            }
            fixture.replies.assert_empty();
            fixture.core.close();
            drop((pair, read, catalogue, handoff));
            fixture.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn message_constraint_native_loss_is_sticky_across_queued_siblings_and_restoration() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let original = *fixture.native.controller.as_ref().unwrap().status.borrow();
    let (status, receive) = tokio::sync::watch::channel(original);
    fixture.native.controller.as_mut().unwrap().status = receive;
    let (mut catalogue, _, handoff, work) = setup(&mut fixture);
    let mut read = catalogue
        .prepare_message(&fixture.native, &fixture.intent, work)
        .unwrap();
    let mut page = finish_message(&mut read, &catalogue, &mut fixture);
    let a = page
        .native_output_constraint(&catalogue, &fixture.native, &fixture.intent)
        .unwrap();
    let b = page
        .native_output_constraint(&catalogue, &fixture.native, &fixture.intent)
        .unwrap();
    let mut first = OutputPair::new();
    let mut second = OutputPair::new();
    first.core.queue_constrained_data(&[0xdc; 32], a).unwrap();
    second.core.queue_constrained_data(&[0xdc; 32], b).unwrap();
    status.send_modify(|value| value.state = FirstDeviceUnlockStateV1::Locked);
    assert!(!first.drive(false));
    status.send_replace(original);
    assert!(!second.drive(false));
    assert_eq!(first.read(), Ok(0));
    assert_eq!(second.read(), Ok(0));
    assert!(
        page.check_native(&catalogue, &fixture.native, &fixture.intent)
            .is_err()
    );
    fixture.core.close();
    drop((first, second, page, read, catalogue, handoff));
    fixture.finish(&local).await;
}

fn message_work(
    fixture: &mut Fixture,
    handoff: &mut CoreMessagePageHandoffV1,
    name: &LookupName,
    count: u8,
    number: u64,
) -> CoreMessagePageWorkV1 {
    queue(
        &mut fixture.core,
        &mut fixture.client,
        number,
        UntrustedCommandV1::ReadPage {
            conversation: name.reference(),
            count,
            cursor: None,
        },
    );
    accepted(
        &mut fixture.core,
        &mut fixture.client,
        number,
        CommandKindV1::ReadPage,
    );
    let mut work = None;
    bounded(|| {
        fixture.core.poll_once().unwrap();
        work = handoff.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}

fn setup(
    fixture: &mut Fixture,
) -> (
    NativeProfileCatalogueV1,
    Vec<LookupName>,
    CoreMessagePageHandoffV1,
    CoreMessagePageWorkV1,
) {
    let mut catalogue = populated(fixture, 2);
    let names = lookup_names(&mut catalogue, fixture);
    publish_catalogue(&mut catalogue, fixture);
    let mut handoff = fixture
        .core
        .install_message_page_handoff(&fixture.handoff)
        .unwrap();
    let work = message_work(fixture, &mut handoff, &names[0], 64, 5);
    (catalogue, names, handoff, work)
}

fn poll_message(
    read: &mut NativeProfileMessageReadV1,
    catalogue: &NativeProfileCatalogueV1,
    fixture: &Fixture,
) -> Poll<Result<NativeProfileMessagePageV1>> {
    read.poll_native(
        &mut Context::from_waker(Waker::noop()),
        catalogue,
        &fixture.native,
        &fixture.intent,
    )
}

fn finish_message(
    read: &mut NativeProfileMessageReadV1,
    catalogue: &NativeProfileCatalogueV1,
    fixture: &mut Fixture,
) -> NativeProfileMessagePageV1 {
    assert!(poll_message(read, catalogue, fixture).is_pending());
    fixture
        .replies
        .respond_message_before(Instant::now() + Duration::from_secs(30), false);
    let Poll::Ready(Ok(page)) = poll_message(read, catalogue, fixture) else {
        panic!("expected exact bound message result");
    };
    page
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn populated_message_result_keeps_exact_count_and_intact_native_continuation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for count in [1, 64] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        fixture.replies.seed_message_snapshot();
        let mut catalogue = populated(&mut fixture, 2);
        let names = lookup_names(&mut catalogue, &fixture);
        publish_catalogue(&mut catalogue, &mut fixture);
        let mut handoff = fixture
            .core
            .install_message_page_handoff(&fixture.handoff)
            .unwrap();
        let work = message_work(&mut fixture, &mut handoff, &names[0], count, 5);
        let mut read = catalogue
            .prepare_message(&fixture.native, &fixture.intent, work)
            .unwrap();
        let mut page = finish_message(&mut read, &catalogue, &mut fixture);
        assert_eq!(
            page.check_native(&catalogue, &fixture.native, &fixture.intent),
            Ok((if count == 1 { 1 } else { 2 }, count == 1))
        );
        page.refuse_unavailable().unwrap();
        fixture.core.close();
        drop((read, catalogue, handoff));
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retained_message_charge_outlives_native_cleanup_and_closed_pool_until_actual_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let (mut catalogue, _, handoff, work) = setup(&mut fixture);
    let mut read = catalogue
        .prepare_message(&fixture.native, &fixture.intent, work)
        .unwrap();
    let page = finish_message(&mut read, &catalogue, &mut fixture);
    fixture.finish(&local).await;
    drop((catalogue, handoff, read));
    assert!(
        StoragePoolV1::new().is_err(),
        "retained cancelled work still owns its charge"
    );
    drop(page);
    assert!(
        StoragePoolV1::new().is_ok(),
        "last data/work owner releases the closed pool"
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn exact_message_read_retains_charge_and_typed_result_without_successful_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let (mut catalogue, _, handoff, work) = setup(&mut fixture);
    let mut read = catalogue
        .prepare_message(&fixture.native, &fixture.intent, work)
        .unwrap();
    assert_eq!(
        format!("{read:?}"),
        "NativeProfileMessageReadV1([redacted])"
    );
    fixture.replies.assert_empty();
    let mut page = finish_message(&mut read, &catalogue, &mut fixture);
    assert_eq!(
        page.check_native(&catalogue, &fixture.native, &fixture.intent),
        Ok((0, false))
    );
    assert_eq!(
        format!("{page:?}"),
        "NativeProfileMessagePageV1([redacted])"
    );
    assert!(matches!(
        poll_message(&mut read, &catalogue, &fixture),
        Poll::Ready(Err(_))
    ));
    for _ in 0..8 {
        fixture.core.poll_once().unwrap();
        assert!(
            fixture
                .client
                .with_next_event(|event| event)
                .unwrap()
                .is_none()
        );
    }
    page.refuse_unavailable().unwrap();
    assert!(matches!(
        event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::Terminal {
            request_number: 5,
            completion: CompletionV1::Refused,
            ..
        }
    ));
    assert_eq!(
        fixture.client.consume_view(5),
        Ok(ViewControlResultV1::NoView)
    );
    fixture.core.close();
    drop((handoff, read, catalogue));
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn original_parent_deadline_survives_delayed_message_preparation_and_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let controller = fixture.native.controller.as_mut().unwrap();
    let mut original = *controller.status.borrow();
    original.idle_deadline = Some(Instant::now() + Duration::from_secs(120));
    let (status, receive) = tokio::sync::watch::channel(original);
    controller.status = receive;
    let catalogue_work = fixture.work(2);
    let ceiling = Instant::now() + catalogue_work.remaining().unwrap();
    let catalogue_read =
        NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, catalogue_work)
            .unwrap();
    let (mut catalogue, parent_deadline) = populated_read(&mut fixture, catalogue_read, ceiling);
    let names = lookup_names(&mut catalogue, &fixture);
    publish_catalogue(&mut catalogue, &mut fixture);
    let mut handoff = fixture
        .core
        .install_message_page_handoff(&fixture.handoff)
        .unwrap();
    let work = message_work(&mut fixture, &mut handoff, &names[0], 1, 5);
    tokio::time::advance(Duration::from_secs(3)).await;
    let mut read = catalogue
        .prepare_message(&fixture.native, &fixture.intent, work)
        .unwrap();
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(poll_message(&mut read, &catalogue, &fixture).is_pending());
    // Tokio's test clock advances independently of the core BOOTTIME clock.
    // Compare against the original native parent's actual recorded deadline.
    let deadline = fixture
        .replies
        .respond_message_before(parent_deadline, false);
    assert!(deadline < Instant::now() + Duration::from_secs(26));
    status
        .send_modify(|value| value.idle_deadline = Some(Instant::now() + Duration::from_secs(120)));
    tokio::time::advance(deadline.duration_since(Instant::now())).await;
    assert!(matches!(
        poll_message(&mut read, &catalogue, &fixture),
        Poll::Ready(Err(_))
    ));
    drop((read, catalogue));
    fixture.core.close();
    drop(handoff);
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn exact_message_parent_cannot_be_replaced_by_another_published_page_of_same_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut first = populated(&mut fixture, 1);
    let old = lookup_names(&mut first, &fixture);
    publish_catalogue(&mut first, &mut fixture);
    ack(&mut fixture.core, &mut fixture.client, 4);
    let work = continuation_work(&mut fixture, &old[1]);
    let read = first
        .prepare_continuation(&fixture.native, &fixture.intent, work)
        .unwrap();
    let (mut second, _) =
        populated_read(&mut fixture, read, Instant::now() + Duration::from_secs(30));
    second
        .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
        .unwrap();
    completed(
        &mut fixture.core,
        &mut fixture.client,
        5,
        CommandKindV1::ListConversations,
        ViewKindV1::ConversationList,
    );
    assert_eq!(
        fixture.client.consume_view(5),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(
        event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            ..
        })
    ));
    ack(&mut fixture.core, &mut fixture.client, 5);
    let mut handoff = fixture
        .core
        .install_message_page_handoff(&fixture.handoff)
        .unwrap();
    let work = message_work(&mut fixture, &mut handoff, &old[0], 1, 6);
    assert!(
        second
            .prepare_message(&fixture.native, &fixture.intent, work)
            .is_err()
    );
    fixture.replies.assert_empty();
    assert!(fixture.core.poll_once().is_err());
    drop((handoff, first, second));
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn foreign_native_owner_cannot_prepare_poll_or_use_original_message_result() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for stage in 0..3 {
        let files = Files::new();
        let registry = registry(
            &files,
            &[
                (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                (1, "two.db", ProfileSlotIntentV1::OpenExisting),
            ],
        );
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let (mut catalogue, _, handoff, work) = setup(&mut fixture);
        let (mut other, _source) = NativeProfileLifecycleV1::prepare(
            &local,
            Duration::from_secs(60),
            registry.attach().unwrap(),
            ProfileSlotV1::Two,
        )
        .unwrap();
        let mut replies = Manual::new(&local);
        replies.replace_io(other.controller.as_mut().unwrap());
        if stage == 0 {
            assert!(
                catalogue
                    .prepare_message(&other, &fixture.intent, work)
                    .is_err()
            );
        } else {
            let mut read = catalogue
                .prepare_message(&fixture.native, &fixture.intent, work)
                .unwrap();
            if stage == 1 {
                assert!(poll_message(&mut read, &catalogue, &fixture).is_pending());
                assert!(matches!(
                    read.poll_native(
                        &mut Context::from_waker(Waker::noop()),
                        &catalogue,
                        &other,
                        &fixture.intent
                    ),
                    Poll::Ready(Err(_))
                ));
                assert!(matches!(
                    poll_message(&mut read, &catalogue, &fixture),
                    Poll::Ready(Err(_))
                ));
                fixture.replies.assert_cancelled_message();
            } else {
                let mut page = finish_message(&mut read, &catalogue, &mut fixture);
                assert!(
                    page.check_native(&catalogue, &other, &fixture.intent)
                        .is_err()
                );
                assert!(
                    page.check_native(&catalogue, &fixture.native, &fixture.intent)
                        .is_err()
                );
            }
        }
        fixture.replies.assert_empty();
        replies.assert_empty();
        assert!(fixture.core.poll_once().is_err());
        other.begin_cleanup();
        replies.finish(&local).await;
        local
            .run_until(other.wait_for_cleanup(Duration::from_secs(1)))
            .await
            .unwrap();
        local.run_until(other.detach()).await.unwrap();
        drop((handoff, catalogue));
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn message_pending_and_buffered_loss_cannot_use_released_or_changed_owners() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for stage in 0..3 {
        for loss in 0..6 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut fixture = Fixture::new(&local, &registry);
            let (mut catalogue, names, handoff, work) = setup(&mut fixture);
            let mut read = catalogue
                .prepare_message(&fixture.native, &fixture.intent, work)
                .unwrap();
            if stage > 0 {
                assert!(poll_message(&mut read, &catalogue, &fixture).is_pending());
            }
            if stage == 2 {
                fixture
                    .replies
                    .respond_message_before(Instant::now() + Duration::from_secs(30), false);
            }
            match loss {
                0 => release_lookup_name(&mut fixture.core, &mut fixture.client, &names[0]),
                1 => fixture.core.close(),
                2 => fixture.pool.close(),
                3 => fixture.intent.cancel(),
                4 => fixture.replies.advance_epoch(),
                5 => fixture
                    .native
                    .controller
                    .as_ref()
                    .unwrap()
                    .lock_source
                    .upgrade()
                    .unwrap()
                    .send_modify(|source| {
                        source.revision += 1;
                        source.value = NativeLifecycleObservationV1::SessionLocked;
                    }),
                _ => unreachable!(),
            }
            assert!(matches!(
                poll_message(&mut read, &catalogue, &fixture),
                Poll::Ready(Err(_))
            ));
            assert!(matches!(
                poll_message(&mut read, &catalogue, &fixture),
                Poll::Ready(Err(_))
            ));
            if stage == 1 {
                fixture.replies.assert_cancelled_message();
            } else {
                fixture.replies.assert_empty();
            }
            fixture.core.close();
            drop((read, handoff, catalogue));
            fixture.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn returned_message_result_rechecks_release_and_native_loss_irreversibly() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..4 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let original = *fixture.native.controller.as_ref().unwrap().status.borrow();
        let (status, receive) = tokio::sync::watch::channel(original);
        fixture.native.controller.as_mut().unwrap().status = receive;
        let (mut catalogue, names, handoff, work) = setup(&mut fixture);
        let mut read = catalogue
            .prepare_message(&fixture.native, &fixture.intent, work)
            .unwrap();
        let mut page = finish_message(&mut read, &catalogue, &mut fixture);
        match loss {
            0 => release_lookup_name(&mut fixture.core, &mut fixture.client, &names[0]),
            1 => status.send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked),
            2 => status.send_modify(|s| s.epoch += 1),
            3 => status.send_modify(|s| s.idle_deadline = Some(Instant::now())),
            _ => unreachable!(),
        }
        assert!(
            page.check_native(&catalogue, &fixture.native, &fixture.intent)
                .is_err()
        );
        status.send_replace(original);
        assert!(
            page.check_native(&catalogue, &fixture.native, &fixture.intent)
                .is_err()
        );
        fixture.core.close();
        drop((page, read, handoff, catalogue));
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn wrong_typed_native_reply_cannot_be_relabelled_by_published_conversation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let (mut catalogue, _, handoff, work) = setup(&mut fixture);
    let mut read = catalogue
        .prepare_message(&fixture.native, &fixture.intent, work)
        .unwrap();
    assert!(poll_message(&mut read, &catalogue, &fixture).is_pending());
    fixture
        .replies
        .respond_message_before(Instant::now() + Duration::from_secs(30), true);
    assert!(matches!(
        poll_message(&mut read, &catalogue, &fixture),
        Poll::Ready(Err(_))
    ));
    assert!(fixture.core.poll_once().is_err());
    drop((read, handoff, catalogue));
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dropping_unpolled_pending_or_returned_message_owner_releases_charge_and_abandons() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for stage in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let (mut catalogue, _, handoff, work) = setup(&mut fixture);
        let mut read = catalogue
            .prepare_message(&fixture.native, &fixture.intent, work)
            .unwrap();
        match stage {
            0 => (),
            1 => assert!(poll_message(&mut read, &catalogue, &fixture).is_pending()),
            2 => drop(finish_message(&mut read, &catalogue, &mut fixture)),
            _ => unreachable!(),
        }
        drop(read);
        if stage == 1 {
            fixture.replies.assert_cancelled_message();
        } else {
            fixture.replies.assert_empty();
        }
        assert!(fixture.core.poll_once().is_err());
        drop((handoff, catalogue));
        fixture.finish(&local).await;
    }
}
