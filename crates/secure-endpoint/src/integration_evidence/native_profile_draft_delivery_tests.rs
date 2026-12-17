//! Controlled native reply plus actual encrypted core preview; no custody acceptance.
use super::*;
fn release_draft(fixture: &mut Fixture, name: &[u8; 16]) {
    fixture
        .client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Draft, name).unwrap())
        .unwrap();
    let mut receipt = false;
    let mut invalidated = false;
    bounded(|| {
        match event(&mut fixture.core, &mut fixture.client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            } => {
                assert!(!receipt);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("unexpected draft release"),
        }
        receipt && invalidated
    });
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_draft_records_actual_literal_preview_and_consumes_only_after_core_collection() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for ack_first in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        fixture.replies.seed_message_snapshot();
        let mut parent = populated(&mut fixture, 2);
        let names = lookup_names(&mut parent, &fixture);
        publish_catalogue(&mut parent, &mut fixture);
        let mut intake = fixture
            .core
            .install_message_draft_handoff(&fixture.handoff)
            .unwrap();
        let work = work(&mut fixture, &mut intake, &names[0]);
        let ceiling = Instant::now() + work.remaining().unwrap();
        let mut read = parent
            .prepare_draft_component(&fixture.native, &fixture.intent, work)
            .unwrap();
        assert!(poll(&mut read, &parent, &fixture).is_pending());
        fixture.replies.respond_charged_draft(ceiling);
        let Poll::Ready(Ok(mut draft)) = poll(&mut read, &parent, &fixture) else {
            panic!("missing draft")
        };
        assert!(draft.is_core_current().is_err());
        draft
            .record_core_completion(&parent, &mut fixture.core, &fixture.native, &fixture.intent)
            .unwrap();
        assert!(draft.is_core_current().unwrap());
        completed(
            &mut fixture.core,
            &mut fixture.client,
            5,
            CommandKindV1::PrepareDraft,
            ViewKindV1::DraftPreview,
        );
        fixture.client.consume_view(5).unwrap();
        assert!(matches!(
            event(&mut fixture.core, &mut fixture.client),
            PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 5,
                kind: ViewKindV1::DraftPreview
            })
        ));
        let name = fixture
            .client
            .with_peer_view(5, |v| {
                let UntrustedViewV1::DraftPreview {
                    draft,
                    conversation,
                    body,
                } = v
                else {
                    panic!("wrong preview")
                };
                assert_eq!(conversation.opaque(), names[0].reference().opaque());
                assert_eq!(*body, "literal é\0 draft");
                *draft.opaque()
            })
            .unwrap()
            .unwrap();
        if ack_first {
            ack(&mut fixture.core, &mut fixture.client, 5);
        }
        assert!(draft.is_core_current().unwrap());
        release_draft(&mut fixture, &name);
        if !ack_first {
            assert!(draft.is_core_current().unwrap());
            ack(&mut fixture.core, &mut fixture.client, 5);
        }
        bounded(|| {
            fixture.core.poll_once().unwrap();
            !draft.is_core_current().unwrap()
        });
        draft.finish().unwrap();
        fixture.core.poll_once().unwrap();
        fixture.core.close();
        drop((intake, parent, read));
        fixture.finish(&local).await;
    }
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_draft_repeated_record_early_finish_and_owner_loss_revoke_preview() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..5 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        fixture.replies.seed_message_snapshot();
        let mut parent = populated(&mut fixture, 2);
        let names = lookup_names(&mut parent, &fixture);
        publish_catalogue(&mut parent, &mut fixture);
        let mut intake = fixture
            .core
            .install_message_draft_handoff(&fixture.handoff)
            .unwrap();
        let work = work(&mut fixture, &mut intake, &names[0]);
        let ceiling = Instant::now() + work.remaining().unwrap();
        let mut read = parent
            .prepare_draft_component(&fixture.native, &fixture.intent, work)
            .unwrap();
        assert!(poll(&mut read, &parent, &fixture).is_pending());
        let deadline = fixture.replies.respond_charged_draft(ceiling);
        let Poll::Ready(Ok(mut draft)) = poll(&mut read, &parent, &fixture) else {
            panic!("missing draft")
        };
        draft
            .record_core_completion(&parent, &mut fixture.core, &fixture.native, &fixture.intent)
            .unwrap();
        completed(
            &mut fixture.core,
            &mut fixture.client,
            5,
            CommandKindV1::PrepareDraft,
            ViewKindV1::DraftPreview,
        );
        let mut parent = Some(parent);
        let mut draft = Some(draft);
        match cut {
            0 => assert!(draft.take().unwrap().finish().is_err()),
            1 => assert!(
                draft
                    .as_mut()
                    .unwrap()
                    .record_core_completion(
                        parent.as_ref().unwrap(),
                        &mut fixture.core,
                        &fixture.native,
                        &fixture.intent
                    )
                    .is_err()
            ),
            2 => drop(parent.take()),
            3 => fixture.intent.cancel(),
            _ => tokio::time::advance(deadline - Instant::now()).await,
        }
        assert!(fixture.core.poll_once().is_err());
        assert!(fixture.core.is_closed());
        drop((draft, parent, read, intake));
        fixture.finish(&local).await;
    }
}
