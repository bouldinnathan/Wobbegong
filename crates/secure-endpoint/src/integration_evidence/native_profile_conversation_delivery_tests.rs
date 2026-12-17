//! Actual prompt and encrypted publication with controlled native/model replies.
//! These are component cases, not ordinary child/desktop or installed custody acceptance.
use super::*;

#[path = "native_profile_selected_message_tests.rs"]
mod messages;

fn resolved(
    f: &mut Fixture,
    p: &mut Pinned,
) -> (
    CoreConversationSelectionHandoffV1,
    NativeProfileConversationV1,
    [u8; 16],
) {
    let (intake, work, contact) = select(f, p);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let mut read =
        NativeProfileConversationReadV1::prepare(&mut p.owner, &f.native, &f.intent, work).unwrap();
    assert!(poll_selected(&mut read, f).is_pending());
    respond(f, p, ceiling);
    let Poll::Ready(Ok(result)) = poll_selected(&mut read, f) else {
        panic!("missing conversation");
    };
    assert!(result.is_core_current().is_err());
    (intake, result, contact)
}
fn terminal(f: &mut Fixture) {
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 9,
            command: CommandKindV1::SelectConversation,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        }
    ));
}
fn selected_ready(f: &mut Fixture) {
    terminal(f);
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 9,
            kind: ViewKindV1::Conversation,
        })
    ));
}
fn selected_delivery(f: &mut Fixture, original: &[u8; 16]) -> [u8; 16] {
    assert_eq!(f.client.consume_view(9), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 9,
            kind: ViewKindV1::Conversation,
        })
    ));
    f.client
        .with_peer_view(9, |view| {
            let UntrustedViewV1::Conversation {
                conversation,
                contact,
            } = view
            else {
                panic!("wrong view");
            };
            assert_eq!(conversation.kind(), ReferenceKindV1::Conversation);
            assert_eq!(contact.kind(), ReferenceKindV1::Contact);
            assert_eq!(contact.opaque(), original);
            assert_ne!(conversation.opaque(), original);
            *conversation.opaque()
        })
        .unwrap()
        .unwrap()
}
fn release_selected(f: &mut Fixture, name: &[u8; 16]) {
    f.client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Conversation, name).unwrap())
        .unwrap();
    let mut receipt = false;
    let mut invalidated = false;
    bounded(|| {
        match event(&mut f.core, &mut f.client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            } => {
                assert!(!receipt);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                terminal: false, ..
            }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("unexpected conversation release event"),
        }
        receipt && invalidated
    });
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_native_publication_waits_for_ack_release_and_original_owner_disposal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for ack_first in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let mut p = pin(&mut f);
        let (intake, mut result, contact) = resolved(&mut f, &mut p);
        result
            .record_core_completion(&mut f.core, &f.native, &f.intent)
            .unwrap();
        selected_ready(&mut f);
        let name = selected_delivery(&mut f, &contact);
        if ack_first {
            ack(&mut f.core, &mut f.client, 9);
        }
        assert!(result.is_core_current().unwrap());
        release_selected(&mut f, &name);
        if !ack_first {
            assert!(result.is_core_current().unwrap());
            ack(&mut f.core, &mut f.client, 9);
        }
        bounded(|| {
            f.core.poll_once().unwrap();
            !result.is_core_current().unwrap()
        });
        assert!(intake.is_current().unwrap());
        assert!(p.owner.is_outcome_current().unwrap());
        drop(result);
        f.core.poll_once().unwrap();
        ack(&mut f.core, &mut f.client, 8);
        release_source(&mut f, &contact);
        bounded(|| {
            f.core.poll_once().unwrap();
            !p.owner.is_outcome_current().unwrap()
        });
        assert!(!intake.is_current().unwrap());
        let Pinned {
            owner,
            model,
            _comparison_intake: comparison_intake,
            _read: read,
            _comparison: comparison,
            _confirmation: confirmation,
        } = p;
        owner
            .retire_completed_component(&mut f.core, &f.native, &f.intent)
            .unwrap();
        f.replies.assert_empty();
        f.core.close();
        drop((
            intake,
            comparison_intake,
            read,
            comparison,
            confirmation,
            model,
        ));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_ok());
    }
}

// Each independent native fixture needs its own paused clock origin.
#[test]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
fn selected_native_output_rejects_epoch_loss_repeated_recording_and_active_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..6 {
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
                let (intake, mut result, contact) = resolved(&mut f, &mut p);
                result
                    .record_core_completion(&mut f.core, &f.native, &f.intent)
                    .unwrap();
                if phase == 1 {
                    terminal(&mut f);
                }
                if phase == 2 {
                    selected_ready(&mut f);
                    f.client.consume_view(9).unwrap();
                }
                if phase == 3 {
                    selected_ready(&mut f);
                    selected_delivery(&mut f, &contact);
                }
                if phase == 4 {
                    assert!(
                        result
                            .record_core_completion(&mut f.core, &f.native, &f.intent)
                            .is_err()
                    );
                } else if phase < 4 {
                    f.replies.advance_epoch();
                    assert!(result.check_component(&f.native, &f.intent).is_err());
                    assert!(result.check_component(&f.native, &f.intent).is_err());
                }
                if phase == 5 {
                    drop(result);
                } else {
                    assert!(f.core.poll_once().is_err());
                    drop(result);
                }
                assert!(f.core.poll_once().is_err() && f.core.is_closed());
                f.replies.assert_empty();
                drop((intake, p));
                f.finish(&local).await;
                assert!(StoragePoolV1::new().is_ok());
            });
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_native_source_release_revokes_publication_and_retained_owner_prevents_job_disposal()
 {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut p = pin(&mut f);
    let (intake, mut result, contact) = resolved(&mut f, &mut p);
    result
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    selected_ready(&mut f);
    selected_delivery(&mut f, &contact);
    ack(&mut f.core, &mut f.client, 9);
    ack(&mut f.core, &mut f.client, 8);
    release_source(&mut f, &contact);
    assert!(!result.is_core_current().unwrap());
    assert!(!intake.is_current().unwrap());
    assert!(result.check_component(&f.native, &f.intent).is_err());
    assert!(result.check_component(&f.native, &f.intent).is_err());
    bounded(|| {
        f.core.poll_once().unwrap();
        !p.owner.is_outcome_current().unwrap()
    });
    // Core retirement does not make the strong native descriptor owner disappear.
    let Pinned {
        owner,
        model,
        _comparison_intake: comparison_intake,
        _read: read,
        _comparison: comparison,
        _confirmation: confirmation,
    } = p;
    assert!(
        owner
            .retire_completed_component(&mut f.core, &f.native, &f.intent)
            .is_err()
    );
    f.core.close();
    drop((
        result,
        intake,
        comparison_intake,
        read,
        comparison,
        confirmation,
        model,
    ));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_ok());
}
