//! Actual encrypted core and model commit; controlled queue, not native custody.
use super::*;
use crate::integration_evidence::NativeProfileMessageSendV1;
use crate::integration_evidence::first_device::native_custody::lifecycle::{Command, Response};
use wobbegong_secure_client_contract::response::{
    ApplicationDispositionV1, CompletionV1, DeliveryStateV1, EffectDispositionV1,
};

fn committed(
    f: &mut Fixture,
) -> (
    CoreMessageDraftHandoffV1,
    CoreMessageSendHandoffV1,
    NativeProfileCatalogueV1,
    NativeProfileMessageSendV1,
) {
    let (drafts, sends, parent, send, worker) = committed_with_worker(f);
    drop(worker);
    (drafts, sends, parent, send)
}

fn committed_with_worker(
    f: &mut Fixture,
) -> (
    CoreMessageDraftHandoffV1,
    CoreMessageSendHandoffV1,
    NativeProfileCatalogueV1,
    NativeProfileMessageSendV1,
    Rc<crate::integration_evidence::PreparedSend>,
) {
    let (drafts, sends, parent, mut draft, work, deadline) = prepare(f);
    draft
        .begin_send_core(&parent, &mut f.core, &f.native, &f.intent, work)
        .unwrap();
    drain(f, &parent, &mut draft);
    let mut send = draft
        .prepare_send_component(&parent, &f.native, &f.intent)
        .unwrap();
    assert!(
        send.poll_component(
            &mut Context::from_waker(std::task::Waker::noop()),
            &parent,
            &f.native,
            &f.intent
        )
        .is_pending()
    );
    let request = f.replies.take_stored_send(deadline);
    let Command::CommitStoredDraft(shared) = request.command else {
        panic!("wrong fixed work")
    };
    let prepared = f.replies.prepare_stored_send(&shared);
    let outcome = f.replies.commit_stored_send(prepared);
    assert!(!outcome.may_report_local_durable());
    assert!(
        request
            .reply
            .send(Ok(Response::CommittedClientDm(outcome)))
            .is_ok()
    );
    assert!(matches!(
        send.poll_component(
            &mut Context::from_waker(std::task::Waker::noop()),
            &parent,
            &f.native,
            &f.intent
        ),
        Poll::Ready(Ok(()))
    ));
    (drafts, sends, parent, send, shared)
}
fn ready(f: &mut Fixture) {
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 6,
            command: CommandKindV1::SendDm,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::Committed,
            refusal: None,
        }
    ));
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 6,
            kind: ViewKindV1::Operation
        })
    ));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn original_send_receipt_reservation_and_source_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (drafts, sends, parent, mut send) = committed(&mut f);
    assert!(send.read_delivery_receipt_v1().await.is_err());
    f.replies.assert_empty();
    send.record_core_completion(&parent, &mut f.core, &f.native, &f.intent)
        .unwrap();
    // Reservation happens at invocation, even before the caller first polls.
    let first = send.read_delivery_receipt_v1();
    assert!(send.read_delivery_receipt_v1().await.is_err());
    f.replies.assert_empty();
    drop(first);
    ready(&mut f);
    let name = delivered(&mut f);
    let command = UntrustedCommandV1::ObserveDelivery {
        operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
    };
    // Dropping an unpolled read releases its slot. Its replacement must reach
    // the actual queue rather than merely returning a reservation error.
    let mut second = Box::pin(send.observe_delivery_receipt_v1(&command));
    assert!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    f.replies.advance_epoch();
    assert!(second.await.is_err());
    assert!(send.observe_delivery_receipt_v1(&command).await.is_err());
    assert!(send.read_delivery_receipt_v1().await.is_err());
    f.core.close();
    drop((send, parent, drafts, sends));
    f.finish(&local).await;
}
fn delivered(f: &mut Fixture) -> [u8; 16] {
    f.client.consume_view(6).unwrap();
    let delivered = event(&mut f.core, &mut f.client);
    match delivered {
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 6,
            kind: ViewKindV1::Operation,
        }) => {}
        PeerRequestEventV1::View(PeerViewEventV1::Unavailable { refusal, .. }) => {
            panic!("send delivery unavailable: {refusal:?}")
        }
        PeerRequestEventV1::View(PeerViewEventV1::Invalidated { terminal, .. }) => {
            panic!("send delivery invalidated; terminal={terminal}")
        }
        _ => panic!("unexpected send delivery transition"),
    }
    f.client
        .with_peer_view(6, |v| {
            let UntrustedViewV1::Operation {
                operation,
                application,
                delivery,
            } = v
            else {
                panic!("wrong result")
            };
            assert_eq!(*application, ApplicationDispositionV1::Applied);
            assert_eq!(*delivery, DeliveryStateV1::LocalQueued);
            *operation.opaque()
        })
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn authenticated_native_receipt_records_only_its_bound_core_delivery_view() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (drafts, sends, parent, mut send) = committed(&mut f);
    send.record_core_completion(&parent, &mut f.core, &f.native, &f.intent)
        .unwrap();
    ready(&mut f);
    let name = delivered(&mut f);
    let mut handoff = send
        .install_delivery_observation_handoff_v1(&mut f.core)
        .unwrap();
    queue(
        &mut f.core,
        &mut f.client,
        7,
        UntrustedCommandV1::ObserveDelivery {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
        },
    );
    accepted(
        &mut f.core,
        &mut f.client,
        7,
        CommandKindV1::ObserveDelivery,
    );
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = handoff.take_request().unwrap();
        work.is_some()
    });
    let work = work.unwrap();
    let mut record = Box::pin(send.record_delivery_observation_v1(&mut f.core, &work));
    assert!(
        record
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    let request = f.replies.take_receipt_read();
    let scan = f.replies.authenticate_receipt_page(*match request.command {
        Command::ReadDeliveryReceipt(scan) => scan,
        _ => panic!("wrong fixed receipt work"),
    });
    assert!(
        request
            .reply
            .send(Ok(Response::DeliveryReceipt(Box::new(scan))))
            .is_ok()
    );
    record.await.unwrap();
    assert!(work.remaining().is_ok());
    f.core.close();
    drop((handoff, send, parent, drafts, sends));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn exact_send_delivery_state_requires_bound_complete_current_scan() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (drafts, sends, parent, mut send) = committed(&mut f);
    send.record_core_completion(&parent, &mut f.core, &f.native, &f.intent)
        .unwrap();
    ready(&mut f);
    let name = delivered(&mut f);
    let command = UntrustedCommandV1::ObserveDelivery {
        operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
    };
    let mut read = Box::pin(send.observe_delivery_receipt_v1(&command));
    assert!(
        read.as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    let request = f.replies.take_receipt_read();
    let Command::ReadDeliveryReceipt(scan) = request.command else {
        panic!("wrong fixed read")
    };
    assert!(send.delivery_state_v1(&scan).is_err());
    let mut scan = f.replies.authenticate_receipt_page(*scan);
    assert_eq!(scan.authenticated_receipt(), Some(false));
    let restriction = scan.restriction.take();
    assert!(send.delivery_state_v1(&scan).is_err());
    scan.restriction = restriction;
    assert!(
        request
            .reply
            .send(Ok(Response::DeliveryReceipt(Box::new(scan))))
            .is_ok()
    );
    let scan = read.await.unwrap();
    assert_eq!(
        send.delivery_state_v1(&scan).unwrap(),
        DeliveryStateV1::LocalQueued
    );
    let (state, mut output) = send.delivery_output_v1(scan).unwrap();
    assert_eq!(state, DeliveryStateV1::LocalQueued);
    assert!(output.check_current().is_ok());
    assert!(send.observe_delivery_receipt_v1(&command).await.is_err());
    f.replies.advance_epoch();
    assert!(output.check_current().is_err());
    assert!(output.check_current().is_err());
    f.core.close();
    drop((send, parent, drafts, sends));
    assert!(output.check_current().is_err());
    drop(output);
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn actual_send_receipt_publishes_local_queue_and_releases_original_owners() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (mut drafts, sends, parent, mut send) = committed(&mut f);
    assert!(f.client.with_next_event(|e| e).unwrap().is_none());
    send.record_core_completion(&parent, &mut f.core, &f.native, &f.intent)
        .unwrap();
    ready(&mut f);
    let name = delivered(&mut f);
    assert!(send.is_outcome_current().unwrap());
    ack(&mut f.core, &mut f.client, 6);
    f.client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap())
        .unwrap();
    let mut receipt = false;
    let mut invalidated = false;
    bounded(|| {
        match event(&mut f.core, &mut f.client) {
            PeerRequestEventV1::ResourceReleaseReceipt { .. } => receipt = true,
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                terminal: false, ..
            }) => invalidated = true,
            _ => panic!("unexpected disposal event"),
        }
        receipt && invalidated
    });
    bounded(|| {
        f.core.poll_once().unwrap();
        !send.is_outcome_current().unwrap()
    });
    send.retire_completed_component(&mut f.core).unwrap();
    f.core.poll_once().unwrap();
    assert!(drafts.take_request().unwrap().is_none());
    assert!(sends.is_current().unwrap());
    f.replies.assert_empty();
    f.core.close();
    drop((parent, drafts, sends));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn send_outcome_cannot_retire_preparation_while_worker_still_owns_it() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (drafts, sends, parent, mut send, worker) = committed_with_worker(&mut f);
    assert!(
        send.record_core_completion(&parent, &mut f.core, &f.native, &f.intent)
            .is_err()
    );
    assert!(f.client.with_next_event(|e| e).unwrap().is_none());
    let weak = Rc::downgrade(&worker);
    assert!(weak.upgrade().is_some());
    drop(worker);
    assert!(weak.upgrade().is_none());
    assert!(f.core.poll_once().is_err());
    drop((send, parent, drafts, sends));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn actual_send_outcome_native_loss_revokes_every_publication_stage() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..4 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (drafts, sends, parent, mut send) = committed(&mut f);
        send.record_core_completion(&parent, &mut f.core, &f.native, &f.intent)
            .unwrap();
        if phase > 0 {
            assert!(matches!(
                event(&mut f.core, &mut f.client),
                PeerRequestEventV1::Terminal { .. }
            ));
        }
        if phase > 1 {
            assert!(matches!(
                event(&mut f.core, &mut f.client),
                PeerRequestEventV1::View(PeerViewEventV1::Ready { .. })
            ));
        }
        if phase > 2 {
            delivered(&mut f);
        }
        f.replies.advance_epoch();
        assert!(f.core.poll_once().is_err());
        assert!(f.core.is_closed());
        drop((send, parent, drafts, sends));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn actual_send_outcome_repeated_record_and_premature_disposal_fail_closed() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for repeat in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (drafts, sends, parent, mut send) = committed(&mut f);
        send.record_core_completion(&parent, &mut f.core, &f.native, &f.intent)
            .unwrap();
        if repeat {
            assert!(
                send.record_core_completion(&parent, &mut f.core, &f.native, &f.intent)
                    .is_err()
            );
            assert!(f.core.poll_once().is_err());
            drop(send);
        } else {
            assert!(send.retire_completed_component(&mut f.core).is_err());
        }
        assert!(f.core.is_closed());
        drop((parent, drafts, sends));
        f.finish(&local).await;
    }
}
