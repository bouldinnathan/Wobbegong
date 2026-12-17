//! Actual core/client pipes with disposable registry topology; NOT native custody,
//! human authentication, source/desktop admission or successful private output.
#[path = "core_contact_journal_request_tests.rs"]
mod contact_journal_request_tests;
#[path = "core_contact_request_tests.rs"]
mod contact_request_tests;
#[path = "core_history_ingress_tests.rs"]
mod history_ingress_tests;
#[path = "core_catalogue_reservation_tests.rs"]
mod reservation_tests;
use super::*;
use crate::{CoreConversationListHandoffV1, CoreConversationListWorkV1};
#[cfg(all(
    feature = "linux-core-unlock-intent-evidence",
    feature = "linux-gui-peer-evidence"
))]
use crate::{
    CoreRecoveryHandoffV1, CoreRecoveryInputV1, CoreRecoveryOutcomeV1, CoreRecoveryPreviewV1,
    CoreRecoveryWorkV1,
};
#[cfg(all(
    feature = "linux-core-unlock-intent-evidence",
    feature = "linux-gui-peer-evidence"
))]
use contract::command::RecoveryReferencesV1;

fn install(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    selected: &NativeProfileAttachmentV1,
) -> (CoreUnlockIntentV1, CoreConversationListHandoffV1) {
    let intent = completed_unlock(core, client, selected);
    let scope = core
        .take_completed_unlock_scope(&intent, selected)
        .unwrap()
        .unwrap();
    let handoff = core.install_conversation_list_handoff(scope).unwrap();
    (intent, handoff)
}

fn accepted(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    count: u8,
) -> u64 {
    queue(
        core,
        client,
        &request(
            number,
            UntrustedCommandV1::ListConversations {
                count,
                cursor: None,
            },
        ),
    );
    bounded(|| {
        core.poll_once().unwrap();
        let state = core.state.as_ref().unwrap();
        state
            .requests
            .iter()
            .flatten()
            .any(|request| request.number == number && request.phase == Phase::Capture)
    });
    let state = core.state.as_ref().unwrap();
    let deadline = state.requests[state.index(number).unwrap()]
        .as_ref()
        .unwrap()
        .work_deadline;
    // Only TLS progresses here. Receipt of Accepted does not itself make work.
    bounded(|| {
        core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = client.with_next_event(|event| event).unwrap() else {
            return false;
        };
        assert!(matches!(event, PeerRequestEventV1::Accepted {
            request_number, command: CommandKindV1::ListConversations
        } if request_number == number));
        true
    });
    deadline
}

fn take(
    core: &mut LinuxCoreSessionV1,
    handoff: &mut CoreConversationListHandoffV1,
) -> CoreConversationListWorkV1 {
    core.poll_once().unwrap();
    handoff.take_request().unwrap().unwrap()
}

fn refused(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1, number: u64) {
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Terminal {
        request_number, command: CommandKindV1::ListConversations,
        completion: CompletionV1::Refused, effect: EffectDispositionV1::NotApplicable,
        refusal: Some(RefusalV1::Unavailable),
    } if request_number == number)
    );
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::NoView));
    acknowledge(core, client, number);
}

#[cfg(all(
    feature = "linux-core-unlock-intent-evidence",
    feature = "linux-gui-peer-evidence"
))]
fn recovery_handoff(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    selected: &NativeProfileAttachmentV1,
) -> (
    CoreUnlockIntentV1,
    CoreConversationListHandoffV1,
    CoreRecoveryHandoffV1,
) {
    let intent = completed_unlock(core, client, selected);
    let scope = core
        .take_completed_unlock_scope(&intent, selected)
        .unwrap()
        .unwrap();
    let catalogue = core.install_conversation_list_handoff(scope).unwrap();
    let recovery_scope = catalogue.sibling_unlock_scope().unwrap();
    let handoff = core.install_recovery_handoff(recovery_scope).unwrap();
    (intent, catalogue, handoff)
}

#[cfg(all(
    feature = "linux-core-unlock-intent-evidence",
    feature = "linux-gui-peer-evidence"
))]
fn recovery_accepted(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    request: &UntrustedRequestV1<'_>,
) {
    queue(core, client, request);
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Accepted { request_number, command: kind }
            if request_number == number && matches!(kind, CommandKindV1::PrepareRecovery | CommandKindV1::ConfirmRecovery)
    ));
}

#[cfg(all(
    feature = "linux-core-unlock-intent-evidence",
    feature = "linux-gui-peer-evidence"
))]
fn take_recovery(
    core: &mut LinuxCoreSessionV1,
    handoff: &mut CoreRecoveryHandoffV1,
) -> CoreRecoveryWorkV1 {
    let mut work = None;
    bounded(|| {
        core.poll_once().unwrap();
        work = handoff.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}

#[cfg(all(
    feature = "linux-core-unlock-intent-evidence",
    feature = "linux-gui-peer-evidence"
))]
#[test]
#[allow(clippy::too_many_lines)] // Keep the original typed peer-session lifecycle in one trace.
fn recovery_preview_approval_and_outcome_stay_on_the_same_typed_peer_session() {
    use contract::response::{ApplicationDispositionV1, PropagationStateV1, UntrustedViewV1};

    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected_profile = select_first(&mut core, &mut client);
    let (unlock, catalogue, mut handoff) =
        recovery_handoff(&mut core, &mut client, &selected_profile);
    assert!(catalogue.is_current().unwrap());

    let candidate = [0x21; 16];
    let conversation = [0x31; 16];
    let range = [0x41; 16];
    let candidate_ref =
        UntrustedReferenceV1::new(ReferenceKindV1::RecoveryCandidate, &candidate).unwrap();
    let conversation_ref =
        UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &conversation).unwrap();
    let range_ref = UntrustedReferenceV1::new(ReferenceKindV1::Range, &range).unwrap();
    let selected_refs = [conversation_ref];
    let conversations = RecoveryReferencesV1::new(&selected_refs).unwrap();
    let prepare = UntrustedRequestV1::new(
        &tests::ATTACHMENT,
        4,
        UntrustedCommandV1::PrepareRecovery {
            candidate: candidate_ref,
            conversations,
            range: range_ref,
        },
    )
    .unwrap();
    recovery_accepted(&mut core, &mut client, 4, &prepare);
    let work = take_recovery(&mut core, &mut handoff);
    let intent = match *work.input().unwrap() {
        CoreRecoveryInputV1::Prepare {
            intent,
            candidate: captured_candidate,
            conversations: captured_conversations,
            conversation_count,
            range: captured_range,
        } => {
            assert_eq!(captured_candidate, candidate);
            assert_eq!(captured_conversations[0], conversation);
            assert_eq!(conversation_count, 1);
            assert_eq!(captured_range, range);
            intent
        }
        CoreRecoveryInputV1::Confirm { .. } => panic!("wrong recovery request kind"),
    };
    work.complete_preview(
        CoreRecoveryPreviewV1::new([0x51; 32], [0x61; 32], [0x71; 32], 900, 100, 200, 17, 3)
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Terminal {
            request_number: 4,
            command: CommandKindV1::PrepareRecovery,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        }
    ));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 4,
            kind: ViewKindV1::RecoveryPreview,
        })
    ));
    assert_eq!(client.consume_view(4), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 4,
            kind: ViewKindV1::RecoveryPreview,
        })
    ));
    let mut preview = None;
    bounded(|| {
        core.poll_once().unwrap();
        preview = client
            .with_expiring_peer_view(4, |view| match view {
                UntrustedViewV1::RecoveryPreview {
                    intent: found_intent,
                    target_device,
                    source_device,
                    recovery_authority,
                    expiry_bucket,
                    conversations,
                    range_start,
                    range_end,
                    live_count,
                    tombstone_count,
                } => Some((
                    *found_intent.opaque(),
                    **target_device,
                    **source_device,
                    **recovery_authority,
                    *expiry_bucket,
                    *conversations.get(0).unwrap().opaque(),
                    *range_start,
                    *range_end,
                    *live_count,
                    *tombstone_count,
                )),
                _ => None,
            })
            .unwrap()
            .flatten();
        preview.is_some()
    });
    let (
        preview_intent,
        target,
        source,
        authority,
        expiry,
        preview_conversation,
        range_start,
        range_end,
        live_count,
        tombstone_count,
    ) = preview.unwrap();
    assert_eq!(preview_intent, intent);
    assert_eq!(target, [0x51; 32]);
    assert_eq!(source, [0x61; 32]);
    assert_eq!(authority, [0x71; 32]);
    assert_eq!(expiry, 900);
    assert_eq!(preview_conversation, conversation);
    assert_eq!(
        (range_start, range_end, live_count, tombstone_count),
        (100, 200, 17, 3)
    );
    acknowledge(&mut core, &mut client, 4);

    let intent_ref = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &intent).unwrap();
    let confirm = UntrustedRequestV1::new(
        &tests::ATTACHMENT,
        5,
        UntrustedCommandV1::ConfirmRecovery { intent: intent_ref },
    )
    .unwrap();
    recovery_accepted(&mut core, &mut client, 5, &confirm);
    let work = take_recovery(&mut core, &mut handoff);
    assert!(matches!(
        work.input().unwrap(),
        CoreRecoveryInputV1::Confirm { intent: found } if found == &intent
    ));
    work.complete_outcome(
        CoreRecoveryOutcomeV1::new(
            [0x81; 16],
            ApplicationDispositionV1::Applied,
            PropagationStateV1::Pending,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Terminal {
            request_number: 5,
            command: CommandKindV1::ConfirmRecovery,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::Committed,
            refusal: None,
        }
    ));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 5,
            kind: ViewKindV1::RecoveryOutcome,
        })
    ));
    assert_eq!(client.consume_view(5), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            kind: ViewKindV1::RecoveryOutcome,
        })
    ));
    let mut outcome = None;
    bounded(|| {
        core.poll_once().unwrap();
        outcome = client
            .with_expiring_peer_view(5, |view| match view {
                UntrustedViewV1::RecoveryOutcome {
                    operation,
                    application,
                    propagation,
                } => Some((*operation.opaque(), *application, *propagation)),
                _ => None,
            })
            .unwrap()
            .flatten();
        outcome.is_some()
    });
    assert_eq!(
        outcome,
        Some((
            [0x81; 16],
            ApplicationDispositionV1::Applied,
            PropagationStateV1::Pending
        ))
    );
    acknowledge(&mut core, &mut client, 5);

    let replayed_intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &intent).unwrap();
    let replay = UntrustedRequestV1::new(
        &tests::ATTACHMENT,
        6,
        UntrustedCommandV1::ConfirmRecovery {
            intent: replayed_intent,
        },
    )
    .unwrap();
    recovery_accepted(&mut core, &mut client, 6, &replay);
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Terminal {
            request_number: 6,
            command: CommandKindV1::ConfirmRecovery,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::NotApplied,
            refusal: Some(RefusalV1::Stale),
        }
    ));
    assert_eq!(client.consume_view(6), Ok(ViewControlResultV1::NoView));
    acknowledge(&mut core, &mut client, 6);
    assert!(handoff.take_request().unwrap().is_none());

    core.close();
    assert!(handoff.is_current().is_err());
    drop(handoff);
    drop(catalogue);
    drop(unlock);
    drop(selected_profile);
    close_and_check(&pool, &mut core, &mut client);
}

#[cfg(all(
    feature = "linux-core-unlock-intent-evidence",
    feature = "linux-gui-peer-evidence"
))]
#[test]
fn recovery_confirmation_with_unissued_intent_refuses_before_native_dispatch() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected_profile = select_first(&mut core, &mut client);
    let (unlock, catalogue, mut handoff) =
        recovery_handoff(&mut core, &mut client, &selected_profile);
    assert!(catalogue.is_current().unwrap());

    let guessed_intent = [0xa7; 16];
    let intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &guessed_intent).unwrap();
    let confirm = UntrustedRequestV1::new(
        &tests::ATTACHMENT,
        4,
        UntrustedCommandV1::ConfirmRecovery { intent },
    )
    .unwrap();
    recovery_accepted(&mut core, &mut client, 4, &confirm);
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Terminal {
            request_number: 4,
            command: CommandKindV1::ConfirmRecovery,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::NotApplied,
            refusal: Some(RefusalV1::Stale),
        }
    ));
    assert_eq!(client.consume_view(4), Ok(ViewControlResultV1::NoView));
    acknowledge(&mut core, &mut client, 4);
    assert!(handoff.take_request().unwrap().is_none());

    core.close();
    drop(handoff);
    drop(catalogue);
    drop(unlock);
    drop(selected_profile);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn handoff_takes_original_request_once_after_capture_and_only_refuses() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for count in [1, 32] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        assert!(handoff.take_request().unwrap().is_none());
        let deadline = accepted(&mut core, &mut client, 4, count);
        assert!(handoff.take_request().unwrap().is_none());
        let work = take(&mut core, &mut handoff);
        assert!(handoff.take_request().unwrap().is_none());
        assert_eq!(work.limit(), Ok(usize::from(count)));
        assert_eq!(
            format!("{handoff:?}"),
            "CoreConversationListHandoffV1([redacted])"
        );
        assert_eq!(
            format!("{work:?}"),
            "CoreConversationListWorkV1([redacted])"
        );
        let remaining = work.remaining().unwrap();
        assert!(remaining <= Duration::from_secs(30));
        assert!(work.remaining().unwrap() <= remaining);
        let state = core.state.as_mut().unwrap();
        assert_eq!(
            state.requests[state.index(4).unwrap()]
                .as_ref()
                .unwrap()
                .work_deadline,
            deadline
        );
        assert!(
            state.requests[state.index(4).unwrap()]
                .as_ref()
                .unwrap()
                .phase
                == Phase::NativePending
        );
        assert!(
            state.requests[state.index(4).unwrap()]
                .as_ref()
                .unwrap()
                .snapshot
                .is_none()
        );
        work.refuse_unavailable().unwrap();
        refused(&mut core, &mut client, 4);
        assert!(handoff.take_request().unwrap().is_none());
        // The same live handoff accepts a later actual request only after the
        // previous work returned and its refusal was collected, not by reuse.
        accepted(&mut core, &mut client, 5, count);
        take(&mut core, &mut handoff).refuse_unavailable().unwrap();
        refused(&mut core, &mut client, 5);
        core.close();
        assert_eq!(handoff.is_current(), Ok(false));
        drop(handoff);
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn completed_unlock_alone_does_not_enable_discovery() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for witness in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let intent = completed_unlock(&mut core, &mut client, &selected);
        let scope = witness.then(|| {
            core.take_completed_unlock_scope(&intent, &selected)
                .unwrap()
                .unwrap()
        });
        queue(
            &mut core,
            &mut client,
            &request(
                4,
                UntrustedCommandV1::ListConversations {
                    count: 32,
                    cursor: None,
                },
            ),
        );
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Rejected {
                request_number: 4,
                command: CommandKindV1::ListConversations,
                refusal: RefusalV1::Unavailable,
            }
        ));
        assert!(core.state.as_ref().unwrap().catalogue_handoff.is_none());
        core.close();
        drop(scope);
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn installation_rejects_foreign_completed_scope_even_with_matching_request_numbers() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut core_a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut core_b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_index(&mut core_a, &mut client_a, 0);
    let selected_b = select_index(&mut core_b, &mut client_b, 1);
    let intent_a = completed_unlock(&mut core_a, &mut client_a, &selected_a);
    let intent_b = completed_unlock(&mut core_b, &mut client_b, &selected_b);
    let scope = core_a
        .take_completed_unlock_scope(&intent_a, &selected_a)
        .unwrap()
        .unwrap();
    assert!(core_b.install_conversation_list_handoff(scope).is_err());
    assert!(core_b.is_closed());
    assert_eq!(intent_b.is_current(), Ok(false));
    assert_eq!(intent_a.is_current(), Ok(true));
    core_a.close();
    drop(intent_a);
    drop(intent_b);
    close_and_check(&pool_a, &mut core_a, &mut client_a);
    close_and_check(&pool_b, &mut core_b, &mut client_b);
}

#[test]
fn unknown_cursor_is_stale_and_second_outstanding_request_is_busy() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    let bytes = [0x59; 16];
    queue(
        &mut core,
        &mut client,
        &request(
            4,
            UntrustedCommandV1::ListConversations {
                count: 1,
                cursor: Some(UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &bytes).unwrap()),
            },
        ),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 4,
            command: CommandKindV1::ListConversations,
            refusal: RefusalV1::Stale,
        }
    ));
    assert!(handoff.take_request().unwrap().is_none());
    accepted(&mut core, &mut client, 5, 17);
    let work = take(&mut core, &mut handoff);
    queue(
        &mut core,
        &mut client,
        &request(
            6,
            UntrustedCommandV1::ListConversations {
                count: 2,
                cursor: None,
            },
        ),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 6,
            command: CommandKindV1::ListConversations,
            refusal: RefusalV1::Busy,
        }
    ));
    assert_eq!(work.limit(), Ok(17));
    work.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 5);
    core.close();
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn active_handoff_or_work_drop_is_abandonment_not_silent_retry() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, handoff) = install(&mut core, &mut client, &selected);
        let mut handoff = Some(handoff);
        if cut != 0 {
            accepted(&mut core, &mut client, 4, 1);
        }
        if cut == 2 {
            drop(take(&mut core, handoff.as_mut().unwrap()));
            assert!(handoff.as_ref().unwrap().is_current().is_err());
        } else {
            drop(handoff.take());
        }
        assert!(core.poll_once().is_err());
        assert!(core.is_closed());
        drop(handoff);
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn held_work_detects_storage_registry_reselection_and_intent_loss_without_core_progress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..4 {
        let (_files, mut registry) = registry(&[0]);
        let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
        let mut selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        let mut intent = Some(intent);
        accepted(&mut core, &mut client, 4, 2);
        let work = take(&mut core, &mut handoff);
        match cut {
            0 => pool.close(),
            1 => registry.close(),
            2 => {
                selected.deselect().unwrap();
                selected.select(ProfileSlotV1::One).unwrap();
            }
            _ => drop(intent.take()),
        }
        assert!(work.check_current().is_err());
        assert!(work.limit().is_err());
        assert!(core.poll_once().is_err());
        drop(work);
        drop(handoff);
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn control_cancellation_retires_accepted_or_taken_work_before_native_transition() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for taken in [false, true] {
        for cut in 0..3 {
            let (_files, registry) = registry(&[0]);
            let (pool, mut core, mut client) = intent_fixture(&registry, true);
            let selected = select_first(&mut core, &mut client);
            let (intent, mut handoff) = install(&mut core, &mut client, &selected);
            accepted(&mut core, &mut client, 4, 3);
            let work = taken.then(|| take(&mut core, &mut handoff));
            let unknown = [0x58; 16];
            let command = match cut {
                0 => UntrustedCommandV1::Lock,
                1 => UntrustedCommandV1::Detach,
                _ => UntrustedCommandV1::SelectProfile {
                    profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &unknown).unwrap(),
                },
            };
            queue(&mut core, &mut client, &request(5, command));
            bounded(|| {
                core.poll_once().unwrap();
                !intent.is_current().unwrap()
            });
            assert_eq!(handoff.is_current(), Ok(false));
            assert!(handoff.take_request().is_err());
            if let Some(work) = &work {
                assert_eq!(work.is_current(), Ok(false));
            }
            // No native selection/lock work was completed in this test. Even a
            // refused switch to an unissued name must retire discovery first.
            assert!(core.state.as_ref().unwrap().catalogue_handoff.is_none());
            core.close();
            drop(work);
            drop(handoff);
            drop(intent);
            close_and_check(&pool, &mut core, &mut client);
        }
    }
}

#[test]
fn original_deadline_expires_with_unpolled_core_before_and_after_take() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for taken in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, mut handoff) = install(&mut core, &mut client, &selected);
        accepted(&mut core, &mut client, 4, 5);
        let state = core.state.as_mut().unwrap();
        let index = state.index(4).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline =
            state.check().unwrap() + 300_000_000;
        core.poll_once().unwrap();
        let work = taken.then(|| handoff.take_request().unwrap().unwrap());
        let duration = work
            .as_ref()
            .map_or(Duration::from_millis(300), |work| work.remaining().unwrap());
        assert!(duration <= Duration::from_millis(300));
        thread::sleep(duration + Duration::from_millis(5));
        assert!(handoff.take_request().is_err());
        if let Some(work) = &work {
            assert!(work.check_current().is_err());
            assert!(work.remaining().is_err());
        }
        assert!(core.poll_once().is_err());
        drop(work);
        drop(handoff);
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn retained_work_keeps_metadata_charged_after_core_and_handoff_close() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 8);
    let work = take(&mut core, &mut handoff);
    core.close();
    client.close();
    assert_eq!(work.is_current(), Ok(false));
    drop(handoff);
    drop(intent);
    assert!(pool.test_usage().0 > 0);
    drop(work);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn expired_before_core_capture_cannot_create_late_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, mut handoff) = install(&mut core, &mut client, &selected);
    accepted(&mut core, &mut client, 4, 4);
    let state = core.state.as_mut().unwrap();
    let index = state.index(4).unwrap();
    state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap();
    // Intake still contains no work. The expired accepted request remains owned
    // by the core, which must close instead of starting a new thirty seconds.
    assert!(handoff.take_request().unwrap().is_none());
    assert!(core.poll_once().is_err());
    assert_eq!(handoff.is_current(), Ok(false));
    assert!(handoff.take_request().is_err());
    drop(handoff);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn cancelled_completed_scope_cannot_install_intake() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let mut intent = completed_unlock(&mut core, &mut client, &selected);
    let scope = core
        .take_completed_unlock_scope(&intent, &selected)
        .unwrap()
        .unwrap();
    intent.cancel();
    assert!(core.install_conversation_list_handoff(scope).is_err());
    assert!(core.is_closed());
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn metadata_exhaustion_cannot_install_partial_intake() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let intent = completed_unlock(&mut core, &mut client, &selected);
    let scope = core
        .take_completed_unlock_scope(&intent, &selected)
        .unwrap()
        .unwrap();
    let mut charges = Vec::new();
    for size in [16 * 1024, 512] {
        while let Ok(charge) = core
            .state
            .as_mut()
            .unwrap()
            .storage
            .charge_core_work_metadata(size)
        {
            charges.push(charge);
        }
    }
    assert!(!charges.is_empty());
    assert!(!core.state.as_ref().unwrap().storage.is_closed());
    scope.check_current().unwrap();
    core.run(|_| Ok(())).unwrap();
    assert!(core.state.as_ref().unwrap().catalogue_handoff.is_none());
    assert!(core.install_conversation_list_handoff(scope).is_err());
    assert!(core.is_closed());
    drop(charges);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}
