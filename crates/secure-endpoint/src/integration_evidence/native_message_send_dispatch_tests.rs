//! Actual encrypted intake/drain and controlled queue; no custody/desktop success.
use super::*;
use crate::integration_evidence::first_device::native_custody::lifecycle::{
    Command, Response, owners,
};
use crate::integration_evidence::{
    CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1, NativeProfileMessageSendV1,
};

fn poll_send(
    send: &mut NativeProfileMessageSendV1,
    parent: &NativeProfileCatalogueV1,
    f: &Fixture,
) -> Poll<std::result::Result<(), crate::integration_evidence::NativeProfileLifecycleErrorV1>> {
    send.poll_component(
        &mut Context::from_waker(std::task::Waker::noop()),
        parent,
        &f.native,
        &f.intent,
    )
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn send_requires_actual_drain_before_reservation_or_queue() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (drafts, sends, parent, mut draft, work, _) = prepare(&mut f);
    draft
        .begin_send_core(&parent, &mut f.core, &f.native, &f.intent, work)
        .unwrap();
    assert!(
        draft
            .prepare_send_component(&parent, &f.native, &f.intent)
            .is_err()
    );
    f.replies.assert_empty();
    f.core.close();
    drop((parent, drafts, sends));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn queued_send_keeps_original_context_and_charge_until_actual_cleanup() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (drafts, sends, parent, mut draft, work, deadline) = prepare(&mut f);
    draft
        .begin_send_core(&parent, &mut f.core, &f.native, &f.intent, work)
        .unwrap();
    drain(&mut f, &parent, &mut draft);
    let mut send = draft
        .prepare_send_component(&parent, &f.native, &f.intent)
        .unwrap();
    f.replies.assert_empty();
    assert_eq!(
        format!("{send:?}"),
        "NativeProfileMessageSendV1([redacted])"
    );
    assert!(poll_send(&mut send, &parent, &f).is_pending());
    let request = f.replies.take_stored_send(deadline);
    let Command::CommitStoredDraft(shared) = &request.command else {
        unreachable!()
    };
    let (event, now, backing) = shared.test_context().unwrap();
    let (same, later, _) = shared.test_context().unwrap();
    assert_ne!(event, [0; 32]);
    assert_eq!(event, same);
    assert!(later >= now);
    assert_eq!(backing, CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1);
    let weak = Rc::downgrade(shared);
    drop(send);
    assert!(request.reply.is_closed());
    assert!(weak.upgrade().unwrap().check().is_err());
    f.core.close();
    drop((parent, drafts, sends));
    assert!(
        weak.upgrade().is_some(),
        "queued command must retain charged data after cancellation"
    );
    drop(request);
    assert!(weak.upgrade().is_none());
    f.replies.assert_empty();
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn send_rejects_epoch_deadline_and_parent_loss_before_and_after_enqueue() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for queued in [false, true] {
        for loss in 0..3 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (drafts, sends, parent, mut draft, work, deadline) = prepare(&mut f);
            draft
                .begin_send_core(&parent, &mut f.core, &f.native, &f.intent, work)
                .unwrap();
            drain(&mut f, &parent, &mut draft);
            let mut send = draft
                .prepare_send_component(&parent, &f.native, &f.intent)
                .unwrap();
            let request = if queued {
                assert!(poll_send(&mut send, &parent, &f).is_pending());
                Some(f.replies.take_stored_send(deadline))
            } else {
                None
            };
            match loss {
                0 => f.replies.advance_epoch(),
                1 => tokio::time::advance(deadline - Instant::now()).await,
                _ => f.core.close(),
            }
            assert!(matches!(
                poll_send(&mut send, &parent, &f),
                Poll::Ready(Err(_))
            ));
            assert!(matches!(
                poll_send(&mut send, &parent, &f),
                Poll::Ready(Err(_))
            ));
            if let Some(request) = &request {
                assert!(request.reply.is_closed());
                let Command::CommitStoredDraft(shared) = &request.command else {
                    unreachable!()
                };
                assert!(shared.check().is_err());
            }
            f.replies.assert_empty();
            f.core.close();
            drop((request, send, parent, drafts, sends));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn send_refuses_wrong_reply_missing_route_and_both_locked_native_roles() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in 0..5 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (drafts, sends, parent, mut draft, work, deadline) = prepare(&mut f);
        draft
            .begin_send_core(&parent, &mut f.core, &f.native, &f.intent, work)
            .unwrap();
        drain(&mut f, &parent, &mut draft);
        let mut send = draft
            .prepare_send_component(&parent, &f.native, &f.intent)
            .unwrap();
        assert!(poll_send(&mut send, &parent, &f).is_pending());
        let request = f.replies.take_stored_send(deadline);
        match fault {
            0 => {
                assert!(request.reply.send(Ok(Response::Done)).is_ok());
            }
            1 => {
                let Command::CommitStoredDraft(shared) = &request.command else {
                    unreachable!()
                };
                f.replies.refuse_missing_send_route(shared);
            }
            2 => {
                let Command::CommitStoredDraft(shared) = &request.command else {
                    unreachable!()
                };
                assert!(shared.check_operation_backing(usize::MAX).is_err());
                assert!(shared.check().is_err());
            }
            _ => {
                let mut owner = if fault == 3 {
                    owners::Session::first()
                } else {
                    owners::Session::recovered()
                };
                let result = owner.execute(request.command).await;
                assert!(result.is_err());
                assert!(request.reply.send(result).is_ok());
            }
        }
        assert!(matches!(
            poll_send(&mut send, &parent, &f),
            Poll::Ready(Err(_))
        ));
        f.replies.assert_empty();
        f.core.close();
        drop((send, parent, drafts, sends));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn send_model_commit_and_waiting_effect_keep_original_guard_without_output_grant() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (drafts, sends, parent, mut draft, work, deadline) = prepare(&mut f);
        draft
            .begin_send_core(&parent, &mut f.core, &f.native, &f.intent, work)
            .unwrap();
        drain(&mut f, &parent, &mut draft);
        let mut send = draft
            .prepare_send_component(&parent, &f.native, &f.intent)
            .unwrap();
        assert!(poll_send(&mut send, &parent, &f).is_pending());
        let request = f.replies.take_stored_send(deadline);
        let Command::CommitStoredDraft(shared) = request.command else {
            unreachable!()
        };
        let prepared = f.replies.prepare_stored_send(&shared);
        let (release, entered) = tokio::sync::oneshot::channel();
        let reached_effect = std::cell::Cell::new(false);
        let operation = async {
            entered.await.unwrap();
            reached_effect.set(true);
        };
        let mut guarded = Box::pin(crate::integration_evidence::PreparedSend::during_effect(
            Some(&shared),
            operation,
        ));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(guarded.as_mut().poll(&mut cx).is_pending());
        if fault == 1 {
            f.replies.advance_epoch();
        }
        release.send(()).unwrap();
        let result = guarded.as_mut().poll(&mut cx);
        if fault == 1 {
            assert!(matches!(result, Poll::Ready(Err(_))));
            assert!(!reached_effect.get());
            drop(prepared);
            assert!(
                request
                    .reply
                    .send(Err(
                        crate::integration_evidence::NativeLifecycleErrorV1::Interrupted
                    ))
                    .is_ok()
            );
            assert!(matches!(
                poll_send(&mut send, &parent, &f),
                Poll::Ready(Err(_))
            ));
        } else {
            assert!(matches!(result, Poll::Ready(Ok(()))));
            assert!(reached_effect.get());
            let outcome = f.replies.commit_stored_send(prepared);
            shared.check_effect().unwrap();
            if fault == 2 {
                f.replies.advance_epoch();
            }
            assert!(
                request
                    .reply
                    .send(Ok(Response::CommittedClientDm(outcome)))
                    .is_ok()
            );
            let result = poll_send(&mut send, &parent, &f);
            if fault == 2 {
                assert!(matches!(result, Poll::Ready(Err(_))));
                assert!(shared.check().is_err());
            } else {
                assert!(matches!(result, Poll::Ready(Ok(()))));
            }
            // No core completion/view is recorded by this private commit result.
            assert!(f.client.with_next_event(|event| event).unwrap().is_none());
        }
        f.replies.assert_empty();
        f.core.close();
        drop((send, parent, drafts, sends));
        drop(guarded);
        drop(shared);
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn original_catalogue_drop_revokes_queued_send_and_retains_charge_until_worker_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (drafts, sends, parent, mut draft, work, deadline) = prepare(&mut f);
    draft
        .begin_send_core(&parent, &mut f.core, &f.native, &f.intent, work)
        .unwrap();
    drain(&mut f, &parent, &mut draft);
    let mut send = draft
        .prepare_send_component(&parent, &f.native, &f.intent)
        .unwrap();
    assert!(poll_send(&mut send, &parent, &f).is_pending());
    let request = f.replies.take_stored_send(deadline);
    let Command::CommitStoredDraft(shared) = &request.command else {
        unreachable!()
    };
    shared.check().unwrap();
    let weak = Rc::downgrade(shared);
    drop(parent);
    assert!(shared.check().is_err());
    drop(send);
    assert!(weak.upgrade().is_some());
    drop(request);
    assert!(weak.upgrade().is_none());
    f.core.close();
    drop((drafts, sends));
    f.finish(&local).await;
}
