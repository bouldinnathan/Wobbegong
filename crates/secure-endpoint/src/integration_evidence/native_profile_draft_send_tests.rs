//! Actual core drain with a controlled native draft; not native custody acceptance.
use super::*;
use crate::integration_evidence::NativeProfileMessageDraftV1;
use wobbegong_secure_client_session::{CoreMessageSendHandoffV1, CoreMessageSendWorkV1};
#[path = "native_message_send_dispatch_tests.rs"]
mod dispatch;
#[path = "native_client_send_tests.rs"]
mod ordinary;
#[path = "native_message_send_outcome_tests.rs"]
mod outcomes;

fn prepare(
    f: &mut Fixture,
) -> (
    CoreMessageDraftHandoffV1,
    CoreMessageSendHandoffV1,
    NativeProfileCatalogueV1,
    NativeProfileMessageDraftV1,
    CoreMessageSendWorkV1,
    Instant,
) {
    f.replies.seed_message_snapshot();
    let mut parent = populated(f, 2);
    let names = lookup_names(&mut parent, f);
    publish_catalogue(&mut parent, f);
    let mut drafts = f.core.install_message_draft_handoff(&f.handoff).unwrap();
    let mut sends = f.core.install_message_send_handoff(&drafts).unwrap();
    let original = work(f, &mut drafts, &names[0]);
    let ceiling = Instant::now() + original.remaining().unwrap();
    let mut read = parent
        .prepare_draft_component(&f.native, &f.intent, original)
        .unwrap();
    assert!(poll(&mut read, &parent, f).is_pending());
    let deadline = f.replies.respond_charged_draft(ceiling);
    let Poll::Ready(Ok(mut draft)) = poll(&mut read, &parent, f) else {
        panic!("draft missing")
    };
    draft
        .record_core_completion(&parent, &mut f.core, &f.native, &f.intent)
        .unwrap();
    completed(
        &mut f.core,
        &mut f.client,
        5,
        CommandKindV1::PrepareDraft,
        ViewKindV1::DraftPreview,
    );
    f.client.consume_view(5).unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            ..
        })
    ));
    let name = f
        .client
        .with_peer_view(5, |v| {
            let UntrustedViewV1::DraftPreview { draft, body, .. } = v else {
                panic!("preview missing")
            };
            assert_eq!(*body, "literal é\0 draft");
            *draft.opaque()
        })
        .unwrap()
        .unwrap();
    ack(&mut f.core, &mut f.client, 5);
    queue(
        &mut f.core,
        &mut f.client,
        6,
        UntrustedCommandV1::SendDm {
            draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &name).unwrap(),
        },
    );
    accepted(&mut f.core, &mut f.client, 6, CommandKindV1::SendDm);
    let mut send = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        send = sends.take_request().unwrap();
        send.is_some()
    });
    (drafts, sends, parent, draft, send.unwrap(), deadline)
}

fn drain(
    f: &mut Fixture,
    parent: &NativeProfileCatalogueV1,
    draft: &mut NativeProfileMessageDraftV1,
) {
    let mut drained = false;
    let mut invalidated = false;
    bounded(|| {
        drained |= draft
            .poll_send_core(parent, &mut f.core, &f.native, &f.intent)
            .unwrap();
        if let Some(event) = f.client.with_next_event(|event| event).unwrap() {
            assert!(matches!(
                event,
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                    terminal: false,
                    ..
                })
            ));
            assert!(!invalidated);
            invalidated = true;
        }
        drained && invalidated
    });
    assert!(
        draft.is_core_current().unwrap(),
        "preview retirement cannot collect the native send"
    );
    assert!(
        draft
            .poll_send_core(parent, &mut f.core, &f.native, &f.intent)
            .unwrap()
    );
    f.replies.assert_empty();
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_send_retains_exact_draft_through_drain_and_refuses_native_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for after_drain in [false, true] {
        for expiry in [false, true] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (drafts, sends, parent, mut draft, work, deadline) = prepare(&mut f);
            draft
                .begin_send_core(&parent, &mut f.core, &f.native, &f.intent, work)
                .unwrap();
            if after_drain {
                drain(&mut f, &parent, &mut draft);
            }
            if expiry {
                tokio::time::advance(deadline - Instant::now()).await;
            } else {
                f.replies.advance_epoch();
            }
            assert!(
                draft
                    .poll_send_core(&parent, &mut f.core, &f.native, &f.intent)
                    .is_err()
            );
            assert!(
                draft
                    .poll_send_core(&parent, &mut f.core, &f.native, &f.intent)
                    .is_err()
            );
            assert!(draft.is_core_current().is_err());
            f.replies.assert_empty();
            f.core.close();
            drop((draft, parent, drafts, sends));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_send_rejects_foreign_request_and_never_queues_a_native_effect() {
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
    let (ad, ai, ap, mut av, aw, _) = prepare(&mut a);
    let (bd, bi, bp, bv, bw, _) = prepare(&mut b);
    assert!(
        av.begin_send_core(&ap, &mut a.core, &a.native, &a.intent, bw)
            .is_err()
    );
    assert!(av.is_core_current().is_err());
    a.replies.assert_empty();
    b.replies.assert_empty();
    a.core.close();
    b.core.close();
    drop((ad, ai, ap, av, aw, bd, bi, bp, bv));
    a.finish(&local).await;
    b.finish(&local).await;
}
