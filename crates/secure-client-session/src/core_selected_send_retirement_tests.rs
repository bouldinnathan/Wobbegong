//! Selected ancestry through actual encrypted drain, with controlled native output.
use super::*;

fn prepare_draft(
    f: &mut Fixture,
    drafts: &mut CoreMessageDraftHandoffV1,
    number: u64,
    conversation: &[u8; 16],
) -> (
    crate::CoreMessageDraftWorkV1,
    crate::CoreMessageDraftResourcesV1,
    [u8; 16],
) {
    queue_draft(f, number, conversation);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Accepted {
            command: CommandKindV1::PrepareDraft,
            ..
        }
    ));
    let draft = take_draft(f, drafts);
    let resources = draft.reserve_draft_resources().unwrap();
    let constraints = std::array::from_fn(|_| {
        let fence = resources.reserve_output_fence().unwrap();
        channel::TlsOutputConstraintV1::new(move || {
            fence
                .check_current()
                .map_err(|_| channel::TlsChannelErrorV1)
        })
    });
    let name = resources
        .with_references(|name, parent| {
            let value = *name.opaque();
            f.core
                .record_owned_draft_completion(
                    &resources,
                    &UntrustedViewV1::DraftPreview {
                        draft: name,
                        conversation: parent,
                        body: "selected literal é\0",
                    },
                    constraints,
                )
                .unwrap();
            value
        })
        .unwrap();
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            command: CommandKindV1::PrepareDraft,
            completion: CompletionV1::Succeeded,
            ..
        }
    ));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            kind: ViewKindV1::DraftPreview,
            ..
        })
    ));
    f.client.consume_view(number).unwrap();
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            kind: ViewKindV1::DraftPreview,
            ..
        })
    ));
    (draft, resources, name)
}

#[test]
fn selected_send_retirement_keeps_exact_parent_and_refuses_its_later_release() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let selection = Selected::new(&mut f);
    selection.stage(&mut f, &flags());
    ready(&mut f, selection.number);
    delivered(&mut f, &selection);
    let (conversation, _) = selection.names();
    let number = selection.number + 1;
    let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
    let mut sends = f.core.install_message_send_handoff(&drafts).unwrap();
    let (draft, resources, name) = prepare_draft(&mut f, &mut drafts, number, &conversation);
    queue(
        &mut f.core,
        &mut f.client,
        &request(
            number + 1,
            UntrustedCommandV1::SendDm {
                draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &name).unwrap(),
            },
        ),
    );
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Accepted {
            command: CommandKindV1::SendDm,
            ..
        }
    ));
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = sends.take_request().unwrap();
        work.is_some()
    });
    let mut work = work.unwrap();
    let charge = work.reserve_native_data().unwrap();
    acknowledge(&mut f.core, &mut f.client, number);
    let id = work
        .with_context(&resources, &charge, |id, _| Ok(*id))
        .unwrap();
    f.core
        .begin_message_send_output_retirement(&work, &resources, &charge)
        .unwrap();
    let mut drained = false;
    let mut invalidated = false;
    bounded(|| {
        drained |= f
            .core
            .poll_message_send_output_retirement(&work, &resources, &charge)
            .unwrap();
        if let Some(event) = f.client.with_next_event(|e| e).unwrap() {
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
    work.check_retired_output().unwrap();
    work.check_completed_unlock(&f.intent).unwrap();
    work.with_context(&resources, &charge, |found, _| {
        assert_eq!(*found, id);
        Ok(())
    })
    .unwrap();
    assert!(!resources.is_core_current().unwrap());
    assert!(draft.with_inputs(|_, _| ()).is_err());
    f.core
        .state
        .as_mut()
        .unwrap()
        .release_conversation_reference(ReferenceKindV1::Conversation, &conversation)
        .unwrap();
    assert!(work.check_retired_output().is_err());
    assert!(
        work.with_context::<()>(&resources, &charge, |_, _| panic!(
            "released parent admitted"
        ))
        .is_err()
    );
    assert!(work.begin_dispatch_attempt(&resources, &charge).is_err());
    f.core.close();
    drop((work, charge, resources, draft, sends, drafts, selection));
    f.finish();
}
