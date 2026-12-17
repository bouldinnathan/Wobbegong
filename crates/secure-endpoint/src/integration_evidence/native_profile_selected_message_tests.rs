//! Actual encrypted requests and portable authenticated replies; controlled
//! unlock/native source/prompt/renderer, not installed custody or GUI acceptance.
use super::*;
use crate::integration_evidence::{
    NativeProfileSelectedMessagePageV1, NativeProfileSelectedMessageReadV1,
};
use wobbegong_secure_client_session::{CoreMessagePageHandoffV1, CoreMessagePageWorkV1};

#[path = "native_profile_selected_draft_tests.rs"]
mod drafts;

#[path = "native_profile_selection_dispatch_tests.rs"]
mod dispatch;

#[test]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
fn selected_message_owner_brackets_reject_foreign_unlock_and_original_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let files = Files::new();
                let registry = registry(
                    &files,
                    &[
                        (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                        (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                    ],
                );
                let local = LocalSet::new();
                let mut f = Fixture::for_slot(&local, &registry, ProfileSlotV1::One);
                let mut foreign =
                    Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, f.pool.clone());
                let mut p = pin(&mut f);
                let (selection, selected, name) = publish(&mut f, &mut p);
                let mut selected = Some(selected);
                let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
                let accepted = work(&mut f, &mut intake, &name, None, 1, 10);
                let read = selected
                    .as_ref()
                    .unwrap()
                    .prepare_selected_message(&f.native, &f.intent, accepted)
                    .unwrap();
                read.check_message_owner_for_test(&f.intent).unwrap();
                match loss {
                    0 => (),
                    1 => drop(selected.take()),
                    2 => f.replies.advance_epoch(),
                    3 => release_selected(&mut f, &name),
                    4 => tokio::time::advance(Duration::from_secs(31)).await,
                    _ => unreachable!(),
                }
                let intent = if loss == 0 {
                    &foreign.intent
                } else {
                    &f.intent
                };
                assert!(read.check_message_owner_for_test(intent).is_err());
                f.core.close();
                foreign.core.close();
                drop((read, intake, selection, selected, p));
                f.finish(&local).await;
                foreign.finish(&local).await;
                assert!(StoragePoolV1::new().is_ok());
            });
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_message_cancellation_keeps_actual_queue_charged_until_disposal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut p = pin(&mut f);
    let (selection, selected, name) = publish(&mut f, &mut p);
    let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
    let accepted = work(&mut f, &mut intake, &name, None, 1, 10);
    let mut read = selected
        .prepare_selected_message(&f.native, &f.intent, accepted)
        .unwrap();
    assert!(poll_messages(&mut read, &f).is_pending());
    let queued = f.replies.take_selected_messages();
    drop(read);
    f.core.close();
    drop((selection, selected, intake, p));
    assert!(queued.reply.is_closed());
    f.finish(&local).await;
    assert!(
        StoragePoolV1::new().is_err(),
        "selected queue must retain original core charge"
    );
    drop(queued);
    drop(StoragePoolV1::new().expect("selected queue disposal releases original charge"));
}

fn seed(p: &mut Pinned) {
    seed_pages(p, false);
}
fn seed_pages(p: &mut Pinned, trailing_filtered: bool) {
    seed_page_count(p, 2, trailing_filtered);
}
fn seed_page_count(p: &mut Pinned, count: u8, trailing_filtered: bool) {
    use crate::integration_evidence::{
        dm_text_authorization_statement, encode_dm_text_event, retain_recovery_live_item_v2,
        seal_content_with_capability,
    };
    use ed25519_dalek::Signer;
    use wobbegong_secure_repository::{
        EncryptedContentRecord, OpaqueStateHandle, RepositoryMutation, RepositoryTransaction,
    };
    assert!(matches!(count, 2 | 5));
    let keys = storage_keys();
    let mut session = crate::integration_evidence::NativeFirstDeviceSessionV1::locked();
    session
        .roles
        .unlock(&p.model, p.model.anchor(), Some(&keys))
        .unwrap();
    let held = session.roles.unlocked.as_ref().unwrap();
    let manifest = held.history.current_manifest().manifest();
    let list = client_conversation::list(
        &p.model,
        p.model.anchor(),
        &held.history,
        held.roles.device,
        &crate::integration_evidence::ClientConversationListRequestV1::new(1, None).unwrap(),
        &keys,
    )
    .unwrap();
    assert_eq!(list.conversations().len(), 1);
    let conversation = &list.conversations()[0];
    let final_record = 100 + count + u8::from(trailing_filtered);
    for id in 101..=final_record {
        // A trailing authenticated record from another conversation makes the
        // final empty scan real; an exhausted two-record catalogue has no cursor.
        let conversation_id = if trailing_filtered && id == final_record {
            let other = crate::ConversationId::from_bytes([0x35; 32]);
            assert_ne!(other, conversation.conversation_id());
            other
        } else {
            conversation.conversation_id()
        };
        let event = crate::EventId::from_bytes([id; 32]);
        let body = "controlled selected message";
        let statement = dm_text_authorization_statement(
            conversation_id,
            event,
            manifest.identity_root(),
            held.roles.device,
            manifest.generation(),
            body,
        )
        .unwrap();
        let signed = crate::DmTextEventV1::from_signed_parts(
            conversation_id,
            event,
            manifest.identity_root(),
            held.roles.device,
            manifest.generation(),
            body.to_owned(),
            held.roles.authorization.sign(&statement).to_bytes(),
        )
        .unwrap();
        let canonical = encode_dm_text_event(&signed);
        let target = OpaqueStateHandle::from_opaque_bytes([id; 32]).unwrap();
        let (content, wrapped, nonces) =
            seal_content_with_capability(target, &canonical, &[0x81; 32], &keys).unwrap();
        let transaction = RepositoryTransaction::new_canonical(
            p.model.profile(),
            p.model.anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(nonces[0]),
                RepositoryMutation::ClaimStateAeadNonce(nonces[1]),
                RepositoryMutation::PutRecoverableEncryptedContent {
                    record: EncryptedContentRecord::new(target, content, wrapped),
                    wrapping_nonce: nonces[1],
                },
            ],
        )
        .unwrap();
        p.model.transact(transaction).unwrap();
        let anchor = p.model.anchor();
        retain_recovery_live_item_v2(&mut p.model, anchor, target, 400, &canonical, &keys).unwrap();
    }
}
fn publish(
    f: &mut Fixture,
    p: &mut Pinned,
) -> (
    CoreConversationSelectionHandoffV1,
    NativeProfileConversationV1,
    [u8; 16],
) {
    let (intake, mut selected, contact) = resolved(f, p);
    selected
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    selected_ready(f);
    let name = selected_delivery(f, &contact);
    ack(&mut f.core, &mut f.client, 9);
    (intake, selected, name)
}
fn work(
    f: &mut Fixture,
    intake: &mut CoreMessagePageHandoffV1,
    name: &[u8; 16],
    cursor: Option<&[u8; 16]>,
    count: u8,
    number: u64,
) -> CoreMessagePageWorkV1 {
    queue(
        &mut f.core,
        &mut f.client,
        number,
        UntrustedCommandV1::ReadPage {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, name).unwrap(),
            count,
            cursor: cursor
                .map(|name| UntrustedReferenceV1::new(ReferenceKindV1::Cursor, name).unwrap()),
        },
    );
    accepted(&mut f.core, &mut f.client, number, CommandKindV1::ReadPage);
    let mut captured = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        captured = intake.take_request().unwrap();
        captured.is_some()
    });
    let captured = captured.unwrap();
    assert_eq!(captured.is_continuation(), Ok(cursor.is_some()));
    captured
}
fn poll_messages(
    read: &mut NativeProfileSelectedMessageReadV1,
    f: &Fixture,
) -> Poll<Result<NativeProfileSelectedMessagePageV1>> {
    read.poll_component(
        &mut Context::from_waker(Waker::noop()),
        &f.native,
        &f.intent,
    )
}
fn reply(f: &mut Fixture, p: &Pinned, ceiling: Instant, raw: bool) -> Instant {
    let request = f.replies.take_selected_messages();
    assert!(request.deadline <= ceiling && request.deadline > Instant::now());
    let Command::ReadMessagePage(query) = request.command else {
        unreachable!();
    };
    let keys = storage_keys();
    let mut session = crate::integration_evidence::NativeFirstDeviceSessionV1::locked();
    session
        .roles
        .unlock(&p.model, p.model.anchor(), Some(&keys))
        .unwrap();
    let unbound = crate::integration_evidence::MessagePageRequestV1::new(
        crate::ConversationId::from_bytes([0x35; 32]),
        1,
        None,
    )
    .unwrap();
    let page = crate::integration_evidence::message_page::read(
        &p.model,
        p.model.anchor(),
        session.roles.identity_history().unwrap(),
        session.roles.local_device().unwrap(),
        if raw { &unbound } else { &query },
        &keys,
    )
    .unwrap();
    assert!(
        request
            .reply
            .send(Ok(Response::MessagePage(Box::new(page))))
            .is_ok()
    );
    request.deadline
}
fn consume(
    f: &mut Fixture,
    name: &[u8; 16],
    number: u64,
    count: usize,
    more: bool,
) -> Option<[u8; 16]> {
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
        matches!(event(&mut f.core, &mut f.client), PeerRequestEventV1::View(PeerViewEventV1::Available {
        request_number, kind: ViewKindV1::MessagePage,
    }) if request_number == number)
    );
    f.client
        .with_peer_view(number, |view| {
            let UntrustedViewV1::MessagePage {
                conversation,
                items,
                cursor,
            } = view
            else {
                panic!("wrong selected message view");
            };
            assert_eq!(conversation.opaque(), name);
            assert_eq!(items.len(), count);
            assert_eq!(cursor.is_some(), more);
            for i in 0..items.len() {
                let item = items.get(i).unwrap();
                assert_eq!(item.body, "controlled selected message");
                assert_eq!(usize::from(item.ordinal), i + 1);
                assert!(item.owned_event.is_none());
            }
            cursor.as_ref().map(|c| *c.opaque())
        })
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_messages_move_actual_cursor_and_survive_predecessor_disposal_without_renewal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut p = pin(&mut f);
    seed_pages(&mut p, true);
    let (selection, selected, name) = publish(&mut f, &mut p);
    let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
    let first_work = work(&mut f, &mut intake, &name, None, 1, 10);
    assert!(selected.matches_message_request(&first_work).unwrap());
    let mut read = selected
        .prepare_selected_message(&f.native, &f.intent, first_work)
        .unwrap();
    let mut ceiling = Instant::now() + Duration::from_secs(30);
    for (number, count, more) in [(10, 1, true), (11, 1, true), (12, 0, false)] {
        assert!(poll_messages(&mut read, &f).is_pending());
        ceiling = reply(&mut f, &p, ceiling, false);
        let Poll::Ready(Ok(mut page)) = poll_messages(&mut read, &f) else {
            panic!("missing selected page");
        };
        assert_eq!(
            page.check_component(&f.native, &f.intent),
            Ok((count, more))
        );
        assert!(poll_messages(&mut read, &f).is_ready());
        page.record_core_completion(&mut f.core, &f.native, &f.intent)
            .unwrap();
        let cursor = consume(&mut f, &name, number, count, more);
        ack(&mut f.core, &mut f.client, number);
        if let Some(cursor) = cursor {
            tokio::time::advance(Duration::from_secs(1)).await;
            let successor = work(&mut f, &mut intake, &name, Some(&cursor), 1, number + 1);
            assert!(page.matches_continuation(&successor).unwrap());
            read = page
                .prepare_continuation_component(&f.native, &f.intent, successor)
                .unwrap();
            assert_eq!(
                page.check_component(&f.native, &f.intent),
                Ok((count, false))
            );
        }
        bounded(|| {
            f.core.poll_once().unwrap();
            !page.is_core_current().unwrap()
        });
        drop(page);
    }
    assert!(selected.check_component(&f.native, &f.intent).is_ok());
    f.replies.assert_empty();
    f.core.close();
    drop((read, intake, selection, selected, p));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_messages_four_item_pages_keep_predecessor_charged_until_cursor_transfer() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut p = pin(&mut f);
    seed_page_count(&mut p, 5, false);
    let (selection, selected, name) = publish(&mut f, &mut p);
    let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
    let first_work = work(&mut f, &mut intake, &name, None, 4, 10);
    assert!(selected.matches_message_request(&first_work).unwrap());
    let mut read = selected
        .prepare_selected_message(&f.native, &f.intent, first_work)
        .unwrap();
    let mut ceiling = Instant::now() + Duration::from_secs(30);
    for (number, count, more) in [(10, 4, true), (11, 1, false)] {
        assert!(poll_messages(&mut read, &f).is_pending());
        ceiling = reply(&mut f, &p, ceiling, false);
        let Poll::Ready(Ok(mut page)) = poll_messages(&mut read, &f) else {
            panic!("missing selected page");
        };
        assert_eq!(
            page.check_component(&f.native, &f.intent),
            Ok((count, more))
        );
        assert!(poll_messages(&mut read, &f).is_ready());
        page.record_core_completion(&mut f.core, &f.native, &f.intent)
            .unwrap();
        let cursor = consume(&mut f, &name, number, count, more);
        ack(&mut f.core, &mut f.client, number);
        if let Some(cursor) = cursor {
            tokio::time::advance(Duration::from_secs(1)).await;
            let successor = work(&mut f, &mut intake, &name, Some(&cursor), 4, number + 1);
            assert!(page.matches_continuation(&successor).unwrap());
            read = page
                .prepare_continuation_component(&f.native, &f.intent, successor)
                .unwrap();
            assert_eq!(
                page.check_component(&f.native, &f.intent),
                Ok((count, false))
            );
        }
        bounded(|| {
            f.core.poll_once().unwrap();
            !page.is_core_current().unwrap()
        });
        drop(page);
    }
    assert!(selected.check_component(&f.native, &f.intent).is_ok());
    f.replies.assert_empty();
    f.core.close();
    drop((read, intake, selection, selected, p));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_ok());
}

// A fresh paused runtime keeps independent native fixtures on a fresh clock.
#[test]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
fn selected_messages_reject_original_owner_loss_before_poll_and_buffered_reply() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..6 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let files = Files::new();
                let registry =
                    registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
                let local = LocalSet::new();
                let mut f = Fixture::new(&local, &registry);
                let mut p = pin(&mut f);
                let (selection, selected, name) = publish(&mut f, &mut p);
                let mut selected = Some(selected);
                let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
                let accepted = work(&mut f, &mut intake, &name, None, 1, 10);
                let mut read = selected
                    .as_ref()
                    .unwrap()
                    .prepare_selected_message(&f.native, &f.intent, accepted)
                    .unwrap();
                if loss >= 3 {
                    assert!(poll_messages(&mut read, &f).is_pending());
                    reply(&mut f, &p, Instant::now() + Duration::from_secs(30), false);
                }
                match loss % 3 {
                    0 => drop(selected.take()),
                    1 => f.replies.advance_epoch(),
                    2 => release_selected(&mut f, &name),
                    _ => unreachable!(),
                }
                assert!(matches!(poll_messages(&mut read, &f), Poll::Ready(Err(_))));
                assert!(matches!(poll_messages(&mut read, &f), Poll::Ready(Err(_))));
                f.replies.assert_empty();
                f.core.close();
                drop((read, intake, selection, selected, p));
                f.finish(&local).await;
                assert!(StoragePoolV1::new().is_ok());
            });
    }
}

// A fresh paused runtime keeps independent native fixtures on a fresh clock.
#[test]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
fn selected_message_output_revokes_on_parent_drop_epoch_loss_and_repeated_recording() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let files = Files::new();
                let registry =
                    registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
                let local = LocalSet::new();
                let mut f = Fixture::new(&local, &registry);
                let mut p = pin(&mut f);
                seed(&mut p);
                let (selection, selected, name) = publish(&mut f, &mut p);
                let mut selected = Some(selected);
                let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
                let accepted = work(&mut f, &mut intake, &name, None, 64, 10);
                let mut read = selected
                    .as_ref()
                    .unwrap()
                    .prepare_selected_message(&f.native, &f.intent, accepted)
                    .unwrap();
                assert!(poll_messages(&mut read, &f).is_pending());
                reply(&mut f, &p, Instant::now() + Duration::from_secs(30), false);
                let Poll::Ready(Ok(mut page)) = poll_messages(&mut read, &f) else {
                    panic!("missing page");
                };
                assert_eq!(page.check_component(&f.native, &f.intent), Ok((2, false)));
                page.record_core_completion(&mut f.core, &f.native, &f.intent)
                    .unwrap();
                if loss >= 3 {
                    completed(
                        &mut f.core,
                        &mut f.client,
                        10,
                        CommandKindV1::ReadPage,
                        ViewKindV1::MessagePage,
                    );
                    f.client.consume_view(10).unwrap();
                }
                match loss {
                    0 | 3 => drop(selected.take()),
                    1 | 4 => f.replies.advance_epoch(),
                    2 => assert!(
                        page.record_core_completion(&mut f.core, &f.native, &f.intent)
                            .is_err()
                    ),
                    _ => unreachable!(),
                }
                assert!(f.core.poll_once().is_err() && f.core.is_closed());
                f.replies.assert_empty();
                drop((page, read, intake, selection, selected, p));
                f.finish(&local).await;
                assert!(StoragePoolV1::new().is_ok());
            });
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_message_rejects_unbound_native_reply_and_original_expiry() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for expired in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let mut p = pin(&mut f);
        let (selection, selected, name) = publish(&mut f, &mut p);
        let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
        let accepted = work(&mut f, &mut intake, &name, None, 1, 10);
        let mut read = selected
            .prepare_selected_message(&f.native, &f.intent, accepted)
            .unwrap();
        if expired {
            tokio::time::advance(Duration::from_secs(31)).await;
        } else {
            assert!(poll_messages(&mut read, &f).is_pending());
            reply(&mut f, &p, Instant::now() + Duration::from_secs(30), true);
        }
        assert!(matches!(poll_messages(&mut read, &f), Poll::Ready(Err(_))));
        f.replies.assert_empty();
        f.core.close();
        drop((read, intake, selection, selected, p));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_message_first_page_work_cannot_claim_retained_cursor() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut p = pin(&mut f);
    seed(&mut p);
    let (selection, selected, name) = publish(&mut f, &mut p);
    let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
    let accepted = work(&mut f, &mut intake, &name, None, 1, 10);
    let mut read = selected
        .prepare_selected_message(&f.native, &f.intent, accepted)
        .unwrap();
    assert!(poll_messages(&mut read, &f).is_pending());
    reply(&mut f, &p, Instant::now() + Duration::from_secs(30), false);
    let Poll::Ready(Ok(mut page)) = poll_messages(&mut read, &f) else {
        panic!("missing page");
    };
    page.record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    consume(&mut f, &name, 10, 1, true);
    ack(&mut f.core, &mut f.client, 10);
    // Admission refuses another first page while this cursor remains retained.
    // Such a request cannot produce the unrelated work the old setup expected.
    // Core continuation tests separately exercise self/foreign claim refusal.
    queue(
        &mut f.core,
        &mut f.client,
        11,
        UntrustedCommandV1::ReadPage {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &name).unwrap(),
            count: 1,
            cursor: None,
        },
    );
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            request_number: 11,
            command: CommandKindV1::ReadPage,
            refusal: wobbegong_secure_client_contract::response::RefusalV1::Busy,
        }
    ));
    assert!(intake.take_request().unwrap().is_none());
    page.check_component(&f.native, &f.intent).unwrap();
    f.replies.assert_empty();
    f.core.close();
    drop((page, read, intake, selection, selected, p));
    f.finish(&local).await;
}

#[test]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
fn selected_message_each_output_guard_rechecks_original_losses() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..4 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let files = Files::new();
                let registry =
                    registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
                let local = LocalSet::new();
                let mut f = Fixture::new(&local, &registry);
                let mut p = pin(&mut f);
                seed(&mut p);
                let (selection, selected, name) = publish(&mut f, &mut p);
                let mut selected = Some(selected);
                let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
                let accepted = work(&mut f, &mut intake, &name, None, 64, 10);
                let mut read = selected
                    .as_ref()
                    .unwrap()
                    .prepare_selected_message(&f.native, &f.intent, accepted)
                    .unwrap();
                assert!(poll_messages(&mut read, &f).is_pending());
                reply(&mut f, &p, Instant::now() + Duration::from_secs(30), false);
                let Poll::Ready(Ok(page)) = poll_messages(&mut read, &f) else {
                    panic!("missing page");
                };
                let mut guards = page.output_constraints_for_test().unwrap();
                for guard in &mut guards {
                    guard.check_current().unwrap();
                }
                match loss {
                    0 => drop(selected.take()),
                    1 => f.replies.advance_epoch(),
                    2 => tokio::time::advance(Duration::from_secs(31)).await,
                    3 => f.core.close(),
                    _ => unreachable!(),
                }
                // No intervening core poll or page getter discovers the loss.
                // Each separately charged output edge must refuse on its own.
                for guard in &mut guards {
                    assert!(guard.check_current().is_err());
                    assert!(guard.check_current().is_err());
                }
                f.replies.assert_empty();
                f.core.close();
                drop((guards, page, read, intake, selection, selected, p));
                f.finish(&local).await;
                assert!(StoragePoolV1::new().is_ok());
            });
    }
}
