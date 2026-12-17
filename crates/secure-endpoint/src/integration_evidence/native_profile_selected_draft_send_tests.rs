//! Controlled selected ancestry plus actual encrypted drain, not native acceptance.
use super::*;

fn drain(f: &mut Fixture, draft: &mut crate::integration_evidence::NativeProfileSelectedDraftV1) {
    let mut drained = false;
    let mut invalidated = false;
    bounded(|| {
        drained |= draft
            .poll_send_core(&mut f.core, &f.native, &f.intent)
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
}

// A fresh paused runtime keeps independent native fixtures on a fresh clock.
#[test]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
fn selected_native_send_preserves_draft_through_drain_and_refuses_parent_or_epoch_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for lose_parent in [false, true] {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(selected_send_owner_loss(lose_parent));
    }
}

async fn selected_send_owner_loss(lose_parent: bool) {
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut pinned = pin(&mut f);
    let (selection, selected, name) = publish(&mut f, &mut pinned);
    let mut selected = Some(selected);
    let mut drafts = f.core.install_message_draft_handoff(&f.handoff).unwrap();
    let mut sends = f.core.install_message_send_handoff(&drafts).unwrap();
    let work = draft_work(&mut f, &mut drafts, &name);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let mut read = selected
        .as_ref()
        .unwrap()
        .prepare_draft_component(&f.native, &f.intent, work)
        .unwrap();
    assert!(poll_draft(&mut read, &f).is_pending());
    reply_draft(&mut f, &pinned, ceiling);
    let Poll::Ready(Ok(mut draft)) = poll_draft(&mut read, &f) else {
        panic!("draft missing")
    };
    draft
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    completed(
        &mut f.core,
        &mut f.client,
        10,
        CommandKindV1::PrepareDraft,
        ViewKindV1::DraftPreview,
    );
    f.client.consume_view(10).unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 10,
            ..
        })
    ));
    let name = f
        .client
        .with_peer_view(10, |v| {
            let UntrustedViewV1::DraftPreview { draft, body, .. } = v else {
                panic!("preview missing")
            };
            assert_eq!(*body, "selected literal é\0 draft");
            *draft.opaque()
        })
        .unwrap()
        .unwrap();
    ack(&mut f.core, &mut f.client, 10);
    queue(
        &mut f.core,
        &mut f.client,
        11,
        UntrustedCommandV1::SendDm {
            draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &name).unwrap(),
        },
    );
    accepted(&mut f.core, &mut f.client, 11, CommandKindV1::SendDm);
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = sends.take_request().unwrap();
        work.is_some()
    });
    draft
        .begin_send_core(&mut f.core, &f.native, &f.intent, work.unwrap())
        .unwrap();
    drain(&mut f, &mut draft);
    assert!(draft.is_core_current().unwrap());
    assert!(
        draft
            .poll_send_core(&mut f.core, &f.native, &f.intent)
            .unwrap()
    );
    f.replies.assert_empty();
    if lose_parent {
        drop(selected.take());
    } else {
        f.replies.advance_epoch();
    }
    assert!(
        draft
            .poll_send_core(&mut f.core, &f.native, &f.intent)
            .is_err()
    );
    assert!(
        draft
            .poll_send_core(&mut f.core, &f.native, &f.intent)
            .is_err()
    );
    assert!(draft.is_core_current().is_err());
    f.replies.assert_empty();
    f.core.close();
    drop((draft, read, drafts, sends, selected, selection, pinned));
    f.finish(&local).await;
}

// Constructor-only evidence; never substitute it for actual child/desktop checks.
#[test]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
fn selected_native_send_constructs_only_after_drain_with_original_parent() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for mode in 0..3 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(selected_send_construction(mode));
    }
}

async fn selected_send_construction(mode: u8) {
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut pinned = pin(&mut f);
    let (selection, selected, name) = publish(&mut f, &mut pinned);
    let mut selected = Some(selected);
    let mut drafts = f.core.install_message_draft_handoff(&f.handoff).unwrap();
    let mut sends = f.core.install_message_send_handoff(&drafts).unwrap();
    let work = draft_work(&mut f, &mut drafts, &name);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let mut read = selected
        .as_ref()
        .unwrap()
        .prepare_draft_component(&f.native, &f.intent, work)
        .unwrap();
    assert!(poll_draft(&mut read, &f).is_pending());
    reply_draft(&mut f, &pinned, ceiling);
    let Poll::Ready(Ok(mut draft)) = poll_draft(&mut read, &f) else {
        panic!("draft missing")
    };
    draft
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    completed(
        &mut f.core,
        &mut f.client,
        10,
        CommandKindV1::PrepareDraft,
        ViewKindV1::DraftPreview,
    );
    f.client.consume_view(10).unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 10,
            ..
        })
    ));
    let name = f
        .client
        .with_peer_view(10, |v| {
            let UntrustedViewV1::DraftPreview { draft, body, .. } = v else {
                panic!("preview missing")
            };
            assert_eq!(*body, "selected literal é\0 draft");
            *draft.opaque()
        })
        .unwrap()
        .unwrap();
    ack(&mut f.core, &mut f.client, 10);
    queue(
        &mut f.core,
        &mut f.client,
        11,
        UntrustedCommandV1::SendDm {
            draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &name).unwrap(),
        },
    );
    accepted(&mut f.core, &mut f.client, 11, CommandKindV1::SendDm);
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = sends.take_request().unwrap();
        work.is_some()
    });
    draft
        .begin_send_core(&mut f.core, &f.native, &f.intent, work.unwrap())
        .unwrap();
    if mode != 1 {
        drain(&mut f, &mut draft);
    }
    if mode == 2 {
        drop(selected.take());
    }
    let result = draft.prepare_send_component_for_test(&f.native, &f.intent);
    if mode == 0 {
        let send = result.expect("drained selected draft must construct its fixed send");
        f.replies.assert_empty();
        drop(send);
    } else {
        assert!(result.is_err());
    }
    f.replies.assert_empty();
    f.core.close();
    drop((read, drafts, sends, selected, selection, pinned));
    f.finish(&local).await;
}
