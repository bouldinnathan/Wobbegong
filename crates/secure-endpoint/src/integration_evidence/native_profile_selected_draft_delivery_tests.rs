//! Selected-contact controlled model and peer fixture; actual native acceptance separate.
use super::*;

#[test]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
fn selected_draft_each_output_guard_rechecks_original_losses() {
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
                let mut fixture = Fixture::new(&local, &registry);
                let mut pinned = pin(&mut fixture);
                let (selection, selected, name) = publish(&mut fixture, &mut pinned);
                let mut selected = Some(selected);
                let mut intake = fixture
                    .core
                    .install_message_draft_handoff(&fixture.handoff)
                    .unwrap();
                let work = draft_work(&mut fixture, &mut intake, &name);
                let ceiling = Instant::now() + work.remaining().unwrap();
                let mut read = selected
                    .as_ref()
                    .unwrap()
                    .prepare_draft_component(&fixture.native, &fixture.intent, work)
                    .unwrap();
                assert!(poll_draft(&mut read, &fixture).is_pending());
                reply_draft(&mut fixture, &pinned, ceiling);
                let Poll::Ready(Ok(mut draft)) = poll_draft(&mut read, &fixture) else {
                    panic!("missing draft");
                };
                let mut guards = draft
                    .output_constraints_for_test(&fixture.native, &fixture.intent)
                    .unwrap();
                for guard in &mut guards {
                    guard.check_current().unwrap();
                }
                match loss {
                    0 => drop(selected.take()),
                    1 => fixture.replies.advance_epoch(),
                    2 => tokio::time::advance(Duration::from_secs(31)).await,
                    3 => fixture.core.close(),
                    _ => unreachable!(),
                }
                // No core poll or draft getter discovers loss on their behalf.
                // Each original, separately charged output guard must refuse.
                for guard in &mut guards {
                    assert!(guard.check_current().is_err());
                    assert!(guard.check_current().is_err());
                }
                fixture.replies.assert_empty();
                fixture.core.close();
                drop((guards, draft, read, intake, selection, selected, pinned));
                fixture.finish(&local).await;
                assert!(StoragePoolV1::new().is_ok());
            });
    }
}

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
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_draft_actual_preview_waits_for_collection_and_refuses_parent_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let mut pinned = pin(&mut fixture);
        let (selection, selected, name) = publish(&mut fixture, &mut pinned);
        let mut intake = fixture
            .core
            .install_message_draft_handoff(&fixture.handoff)
            .unwrap();
        let work = draft_work(&mut fixture, &mut intake, &name);
        let ceiling = Instant::now() + work.remaining().unwrap();
        let mut read = selected
            .prepare_draft_component(&fixture.native, &fixture.intent, work)
            .unwrap();
        assert!(poll_draft(&mut read, &fixture).is_pending());
        reply_draft(&mut fixture, &pinned, ceiling);
        let Poll::Ready(Ok(mut draft)) = poll_draft(&mut read, &fixture) else {
            panic!("missing draft")
        };
        draft
            .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
            .unwrap();
        completed(
            &mut fixture.core,
            &mut fixture.client,
            10,
            CommandKindV1::PrepareDraft,
            ViewKindV1::DraftPreview,
        );
        let mut selected = Some(selected);
        if loss {
            drop(selected.take());
            assert!(fixture.core.poll_once().is_err());
            drop(draft);
        } else {
            fixture.client.consume_view(10).unwrap();
            assert!(matches!(
                event(&mut fixture.core, &mut fixture.client),
                PeerRequestEventV1::View(PeerViewEventV1::Available {
                    request_number: 10,
                    kind: ViewKindV1::DraftPreview
                })
            ));
            let draft_name = fixture
                .client
                .with_peer_view(10, |v| {
                    let UntrustedViewV1::DraftPreview {
                        draft,
                        conversation,
                        body,
                    } = v
                    else {
                        panic!("wrong preview")
                    };
                    assert_eq!(conversation.opaque(), &name);
                    assert_eq!(*body, "selected literal é\0 draft");
                    *draft.opaque()
                })
                .unwrap()
                .unwrap();
            ack(&mut fixture.core, &mut fixture.client, 10);
            assert!(draft.is_core_current().unwrap());
            release_draft(&mut fixture, &draft_name);
            bounded(|| {
                fixture.core.poll_once().unwrap();
                !draft.is_core_current().unwrap()
            });
            draft.finish().unwrap();
        }
        fixture.core.close();
        drop((read, intake, selection, selected, pinned));
        fixture.finish(&local).await;
    }
}
