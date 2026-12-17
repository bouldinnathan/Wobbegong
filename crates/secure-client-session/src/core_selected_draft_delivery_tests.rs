// Exact selected parent through recorded preview and source release.
use super::*;
#[path = "core_selected_send_retirement_tests.rs"]
mod send_retirement;
#[test]
fn selected_draft_preview_keeps_original_selection_through_publication_and_release() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut fixture = Fixture::new(&registry, 0);
    let selection = Selected::new(&mut fixture);
    selection.stage(&mut fixture, &flags());
    ready(&mut fixture, selection.number);
    delivered(&mut fixture, &selection);
    let (name, _) = selection.names();
    let number = selection.number + 1;
    let mut intake = fixture
        .core
        .install_message_draft_handoff(&fixture.catalogue)
        .unwrap();
    queue_draft(&mut fixture, number, &name);
    assert!(matches!(
        next_event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::Accepted {
            command: CommandKindV1::PrepareDraft,
            ..
        }
    ));
    let work = take_draft(&mut fixture, &mut intake);
    let resources = work.reserve_draft_resources().unwrap();
    let constraints = std::array::from_fn(|_| {
        let fence = resources.reserve_output_fence().unwrap();
        channel::TlsOutputConstraintV1::new(move || {
            fence
                .check_current()
                .map_err(|_| channel::TlsChannelErrorV1)
        })
    });
    let draft_name = resources
        .with_references(|draft, conversation| {
            assert_eq!(conversation.opaque(), &name);
            let value = *draft.opaque();
            fixture
                .core
                .record_owned_draft_completion(
                    &resources,
                    &UntrustedViewV1::DraftPreview {
                        draft,
                        conversation,
                        body: "selected literal é\0",
                    },
                    constraints,
                )
                .unwrap();
            value
        })
        .unwrap();
    assert!(matches!(
        next_event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::Terminal {
            command: CommandKindV1::PrepareDraft,
            completion: CompletionV1::Succeeded,
            ..
        }
    ));
    assert!(matches!(
        next_event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            kind: ViewKindV1::DraftPreview,
            ..
        })
    ));
    fixture.client.consume_view(number).unwrap();
    assert!(matches!(
        next_event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            kind: ViewKindV1::DraftPreview,
            ..
        })
    ));
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Draft, &draft_name).unwrap();
    assert!(resources.is_published_draft(&reference).unwrap());
    fixture
        .core
        .state
        .as_mut()
        .unwrap()
        .release_conversation_reference(ReferenceKindV1::Conversation, &name)
        .unwrap();
    assert!(resources.check_current().is_err());
    assert!(fixture.core.poll_once().is_err());
    drop((resources, work, intake, selection));
    fixture.finish();
}
