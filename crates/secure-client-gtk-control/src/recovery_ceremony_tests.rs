use super::*;
use contract::command::{RecoveryReferencesV1, UntrustedReferenceV1};

// Pure scheduling/projection fixtures only. Real foreign-owner/equal-number
// rejection composes with the separately qualified opaque SDK binding tests;
// these fixtures never create a peer binding, GTK approval or native authority.
fn queued_recovery() -> RecoveryEvents {
    let mut events = RecoveryEvents::new();
    events
        .queue_result(GuiCommandQueuedV1::Queued { request_number: 9 }, 7)
        .unwrap();
    events
}

fn accepted() -> PeerRequestEventV1 {
    PeerRequestEventV1::Accepted {
        request_number: 9,
        command: CommandKindV1::ConfirmRecovery,
    }
}

fn terminal(value: RecoveryTerminal) -> PeerRequestEventV1 {
    PeerRequestEventV1::Terminal {
        request_number: 9,
        command: CommandKindV1::ConfirmRecovery,
        completion: value.completion,
        effect: value.effect,
        refusal: value.refusal,
    }
}

fn ready() -> PeerRequestEventV1 {
    PeerRequestEventV1::View(PeerViewEventV1::Ready {
        request_number: 9,
        kind: ViewKindV1::RecoveryOutcome,
    })
}

fn available() -> PeerRequestEventV1 {
    PeerRequestEventV1::View(PeerViewEventV1::Available {
        request_number: 9,
        kind: ViewKindV1::RecoveryOutcome,
    })
}

fn success() -> RecoveryTerminal {
    RecoveryTerminal {
        completion: CompletionV1::Succeeded,
        effect: EffectDispositionV1::Committed,
        refusal: None,
    }
}

fn outcome() -> UntrustedViewV1<'static> {
    UntrustedViewV1::RecoveryOutcome {
        operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &[8; 16]).unwrap(),
        application: ApplicationDispositionV1::Applied,
        propagation: PropagationStateV1::Pending,
    }
}

#[test]
fn recovery_event_orders_require_both_terminal_and_ready_before_consumption() {
    for ready_first in [false, true] {
        for value in [
            success(),
            RecoveryTerminal {
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::NotApplied,
                refusal: Some(RefusalV1::Stale),
            },
            RecoveryTerminal {
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::Committed,
                refusal: Some(RefusalV1::Unavailable),
            },
            RecoveryTerminal {
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::Indeterminate,
                refusal: Some(RefusalV1::Unavailable),
            },
        ] {
            let mut events = queued_recovery();
            events.event(accepted()).unwrap();
            let (first, second) = if ready_first {
                (ready(), terminal(value))
            } else {
                (terminal(value), ready())
            };
            events.event(first).unwrap();
            assert!(matches!(
                events.phase,
                EventPhase::Accepted | EventPhase::Terminal
            ));
            assert!(events.outcome.is_none());
            events.event(second).unwrap();
            assert!(events.phase == EventPhase::Consume);
            events.consume_result(ViewControlResultV1::Queued).unwrap();
            assert!(events.phase == EventPhase::Available);
            events.event(available()).unwrap();
            assert!(events.phase == EventPhase::Delivered && events.terminal == Some(value));
            // Even a complete raw event trace cannot create a paint projection.
            assert!(events.outcome.is_none());
            assert!(
                RecoveryOutcome::capture(&outcome())
                    .unwrap()
                    .text(value)
                    .is_ok()
            );
        }
    }
}

#[test]
fn recovery_terminal_relationships_preserve_all_contract_valid_refusal_effects() {
    for completion in [CompletionV1::Succeeded, CompletionV1::Refused] {
        for effect in [
            EffectDispositionV1::NotApplicable,
            EffectDispositionV1::NotApplied,
            EffectDispositionV1::Committed,
            EffectDispositionV1::Indeterminate,
        ] {
            for refusal in [None, Some(RefusalV1::Unavailable)] {
                let value = RecoveryTerminal {
                    completion,
                    effect,
                    refusal,
                };
                let expected = if completion == CompletionV1::Succeeded {
                    effect == EffectDispositionV1::Committed && refusal.is_none()
                } else {
                    effect != EffectDispositionV1::NotApplicable && refusal.is_some()
                };
                let mut events = queued_recovery();
                events.event(accepted()).unwrap();
                assert_eq!(events.event(terminal(value)).is_ok(), expected);
                if !expected {
                    assert!(events.phase == EventPhase::Closed && events.terminal.is_none());
                }
            }
        }
    }
}

#[test]
fn recovery_wrong_request_command_kind_order_and_replays_close_the_projection() {
    for wrong in [
        PeerRequestEventV1::Accepted {
            request_number: 8,
            command: CommandKindV1::ConfirmRecovery,
        },
        PeerRequestEventV1::Accepted {
            request_number: 9,
            command: CommandKindV1::PrepareRecovery,
        },
        terminal(success()),
        ready(),
        available(),
    ] {
        let mut events = queued_recovery();
        assert!(events.event(wrong).is_err());
        assert!(events.phase == EventPhase::Closed && events.request.is_none());
    }
    for duplicate in [accepted(), ready(), terminal(success())] {
        let mut events = queued_recovery();
        events.event(accepted()).unwrap();
        if duplicate == ready() {
            events.event(ready()).unwrap();
        }
        if duplicate == terminal(success()) {
            events.event(terminal(success())).unwrap();
        }
        assert!(events.event(duplicate).is_err());
        assert!(events.outcome.is_none() && events.terminal.is_none());
    }
    for wrong in [
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 9,
            kind: ViewKindV1::RecoveryPreview,
        }),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 9,
            kind: ViewKindV1::RecoveryPreview,
        }),
    ] {
        let mut events = queued_recovery();
        events.event(accepted()).unwrap();
        events.event(terminal(success())).unwrap();
        assert!(events.event(wrong).is_err());
    }
}

#[test]
fn recovery_correlation_classifies_unrelated_controls_and_requests_without_mutation() {
    let mut events = queued_recovery();
    events.event(accepted()).unwrap();
    events.event(ready()).unwrap();
    events.event(terminal(success())).unwrap();
    for unrelated in [
        PeerRequestEventV1::Accepted {
            request_number: 10,
            command: CommandKindV1::ConfirmRecovery,
        },
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 7,
            kind: ViewKindV1::RecoveryPreview,
        }),
        PeerRequestEventV1::RetirementReceipt {
            control_number: 41,
            disposition: contract::response::ControlDispositionV1::Applied,
        },
        PeerRequestEventV1::ResourceReleaseReceipt {
            control_number: 42,
            resource_kind: ReferenceKindV1::Intent,
            disposition: contract::response::ControlDispositionV1::Applied,
        },
    ] {
        assert!(!events.owns(unrelated));
        assert!(events.phase == EventPhase::Consume && events.request == Some(9));
    }
    // A backpressured consume leaves this phase intact while real unrelated
    // receipts are drained/returned; only SDK Queued calls consumed().
    events.consume_result(ViewControlResultV1::Queued).unwrap();
    events.event(available()).unwrap();
    assert!(events.phase == EventPhase::Delivered && events.outcome.is_none());
}

#[test]
fn recovery_local_failure_preserves_foreign_event_only_with_original_source_fence() {
    let foreign = PeerRequestEventV1::RetirementReceipt {
        control_number: 41,
        disposition: contract::response::ControlDispositionV1::Applied,
    };
    // Scripted typed results test the production forwarding classifier only;
    // they are not a healthy peer fixture or permission to paint anything.
    assert!(
        matches!(finish_poll(Err(GtkControlErrorV1), Some(foreign), Ok(())),
        Ok(Some(actual)) if actual == foreign)
    );
    assert!(
        finish_poll(
            Err(GtkControlErrorV1),
            Some(foreign),
            Err(GtkControlErrorV1)
        )
        .is_err()
    );
    assert!(finish_poll(Err(GtkControlErrorV1), None, Ok(())).is_err());
    assert!(
        matches!(finish_poll(Ok(Some(foreign)), Some(foreign), Ok(())),
        Ok(Some(actual)) if actual == foreign)
    );
    assert!(finish_poll(Ok(Some(foreign)), Some(foreign), Err(GtkControlErrorV1)).is_err());
}

#[test]
fn recovery_unknown_external_lineage_and_equal_numbers_never_authorize_projection() {
    let mut unknown = RecoveryEvents::new();
    assert!(!unknown.owns(accepted()));
    assert!(unknown.event(accepted()).is_err());
    assert!(unknown.outcome.is_none());
    let mut one = queued_recovery();
    let mut other = queued_recovery();
    for events in [&mut one, &mut other] {
        events.event(accepted()).unwrap();
        events.event(ready()).unwrap();
        events.event(terminal(success())).unwrap();
        events.consume_result(ViewControlResultV1::Queued).unwrap();
        events.event(available()).unwrap();
        assert!(events.outcome.is_none());
    }
    // Number equality is only scheduling correlation. It supplies neither the
    // real opaque peer owner nor a checked currently valid view for painting.
}

#[test]
fn recovery_queue_boundary_and_loss_clear_lineage_without_retry_or_undo() {
    for (number, preview) in [(0, 7), (7, 7), (6, 7), (9, 0)] {
        let mut events = RecoveryEvents::new();
        assert!(
            events
                .queue_result(
                    GuiCommandQueuedV1::Queued {
                        request_number: number
                    },
                    preview
                )
                .is_err()
        );
        assert!(events.request.is_none() && events.phase == EventPhase::Closed);
    }
    let mut events = queued_recovery();
    assert!(
        events
            .queue_result(GuiCommandQueuedV1::Queued { request_number: 10 }, 7)
            .is_err()
    );
    assert!(events.request.is_none());
    events.outcome = Some(RecoveryOutcome::capture(&outcome()).unwrap());
    events.close();
    assert!(events.outcome.is_none() && events.terminal.is_none() && !events.ready_seen);
    assert!(
        events
            .queue_result(GuiCommandQueuedV1::Queued { request_number: 11 }, 7)
            .is_err()
    );
    for phase in [Phase::Ready, Phase::Approved, Phase::Stale] {
        assert!(phase.after_loss(false) == Phase::Stale);
        assert!(phase.after_loss(true) == Phase::Indeterminate);
    }
    for phase in [
        Phase::Submitted,
        Phase::Outcome,
        Phase::Refused,
        Phase::Indeterminate,
    ] {
        assert!(phase.after_loss(false) == Phase::Indeterminate);
    }
    assert!(Phase::Cancelled.after_loss(false) == Phase::Cancelled);
}

#[test]
fn recovery_invalidation_unavailable_and_repeated_delivery_clear_every_live_stage() {
    let trace = [accepted(), ready(), terminal(success()), available()];
    for prefix in 0..=trace.len() {
        for loss in [
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                generation: 2,
                state: contract::response::LifecycleStateV1::Unavailable,
                terminal: false,
            }),
            PeerRequestEventV1::View(PeerViewEventV1::Unavailable {
                request_number: 9,
                refusal: RefusalV1::Expired,
            }),
            PeerRequestEventV1::View(PeerViewEventV1::Released {
                request_number: 9,
                disposition: contract::response::ControlDispositionV1::Applied,
            }),
        ] {
            let mut events = queued_recovery();
            for event in trace.iter().take(prefix) {
                if *event == available() {
                    events.consume_result(ViewControlResultV1::Queued).unwrap();
                }
                events.event(*event).unwrap();
            }
            assert!(events.event(loss).is_err());
            assert!(events.phase == EventPhase::Closed && events.request.is_none());
            assert!(events.terminal.is_none() && events.outcome.is_none() && !events.ready_seen);
            assert!(events.event(available()).is_err());
        }
    }
    let mut events = queued_recovery();
    for event in trace {
        if event == available() {
            events.consume_result(ViewControlResultV1::Queued).unwrap();
        }
        events.event(event).unwrap();
    }
    assert!(events.event(available()).is_err());
    assert!(events.phase == EventPhase::Closed && events.outcome.is_none());
}

#[test]
fn recovery_checked_rejection_has_no_outcome_or_retry_lineage() {
    let mut events = queued_recovery();
    let rejected = PeerRequestEventV1::Rejected {
        request_number: 9,
        command: CommandKindV1::ConfirmRecovery,
        refusal: RefusalV1::Stale,
    };
    assert!(events.owns(rejected));
    events.event(rejected).unwrap();
    assert!(events.phase == EventPhase::Rejected && events.outcome.is_none());
    assert!(events.terminal.is_none());
    assert!(events.event(rejected).is_err());
    assert!(events.phase == EventPhase::Closed && events.request.is_none());
}

#[test]
fn recovery_queue_adapter_records_only_actual_queued_admission() {
    let mut events = RecoveryEvents::new();
    for _ in 0..2 {
        events
            .queue_result(GuiCommandQueuedV1::Backpressure, 7)
            .unwrap();
        assert!(events.phase == EventPhase::Unobserved && events.request.is_none());
        assert!(events.terminal.is_none() && events.outcome.is_none());
    }
    events
        .queue_result(GuiCommandQueuedV1::Queued { request_number: 9 }, 7)
        .unwrap();
    assert!(events.phase == EventPhase::Sent && events.request == Some(9));
    assert!(
        events
            .queue_result(GuiCommandQueuedV1::Backpressure, 7)
            .is_err()
    );
    assert!(events.phase == EventPhase::Closed && events.request.is_none());
}

#[test]
fn recovery_consume_adapter_preserves_backpressure_and_invalidates_missing_view() {
    for result in [
        ViewControlResultV1::Queued,
        ViewControlResultV1::Backpressure,
        ViewControlResultV1::NoView,
    ] {
        let mut events = queued_recovery();
        for event in [accepted(), ready(), terminal(success())] {
            events.event(event).unwrap();
        }
        let applied = events.consume_result(result);
        match result {
            ViewControlResultV1::Queued => {
                assert!(applied.is_ok() && events.phase == EventPhase::Available);
                events.event(available()).unwrap();
            }
            ViewControlResultV1::Backpressure => {
                assert!(applied.is_ok() && events.phase == EventPhase::Consume);
                assert!(
                    events.request == Some(9)
                        && events.terminal == Some(success())
                        && events.ready_seen
                );
                assert!(events.outcome.is_none());
                events
                    .consume_result(ViewControlResultV1::Backpressure)
                    .unwrap();
                events.consume_result(ViewControlResultV1::Queued).unwrap();
                events.event(available()).unwrap();
            }
            ViewControlResultV1::NoView => {
                assert!(applied.is_err() && events.phase == EventPhase::Closed);
                assert!(events.request.is_none() && events.terminal.is_none());
                assert!(events.outcome.is_none() && !events.ready_seen);
            }
        }
    }
}

#[test]
fn recovery_wrong_available_kind_and_repeated_published_delivery_clear_projection() {
    let mut events = queued_recovery();
    for event in [accepted(), terminal(success()), ready()] {
        events.event(event).unwrap();
    }
    events.consume_result(ViewControlResultV1::Queued).unwrap();
    assert!(events.phase == EventPhase::Available);
    assert!(
        events
            .event(PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 9,
                kind: ViewKindV1::RecoveryPreview,
            }))
            .is_err()
    );
    assert!(events.phase == EventPhase::Closed && events.outcome.is_none());

    let mut events = queued_recovery();
    for event in [accepted(), ready(), terminal(success())] {
        events.event(event).unwrap();
    }
    events.consume_result(ViewControlResultV1::Queued).unwrap();
    events.event(available()).unwrap();
    // Inert model fixture representing a prior checked staged copy, never
    // a real peer or permission to paint the GTK surface.
    events.outcome = Some(RecoveryOutcome::capture(&outcome()).unwrap());
    assert!(events.event(available()).is_err());
    assert!(events.phase == EventPhase::Closed && events.outcome.is_none());
    assert!(events.request.is_none() && events.terminal.is_none());
}

#[test]
fn recovery_outcome_projection_is_bounded_and_preserves_refusal_and_unknown_effect() {
    let staged = RecoveryOutcome::capture(&outcome()).unwrap();
    let success_text = staged.text(success()).unwrap();
    assert!(success_text.starts_with("Peer reports recovery applied."));
    assert!(!success_text.contains(&hex(&[8; 16])));
    for (effect, expected) in [
        (
            EffectDispositionV1::NotApplied,
            "no new effect was reported",
        ),
        (EffectDispositionV1::Committed, "a commit was reported"),
        (EffectDispositionV1::Indeterminate, "its effect is unknown"),
    ] {
        let value = RecoveryTerminal {
            completion: CompletionV1::Refused,
            effect,
            refusal: Some(RefusalV1::Unavailable),
        };
        let text = staged.text(value).unwrap();
        assert!(text.contains("request refused") && text.contains(expected));
        assert!(text.contains("before any retry") && text.len() < 512);
        assert!(!text.starts_with("Recovery applied"));
    }
    let wrong = UntrustedViewV1::InertNavigation {
        action: contract::response::NavigationActionV1::Dismiss,
        profile: None,
        conversation: None,
    };
    assert!(RecoveryOutcome::capture(&wrong).is_err());
    assert!(
        RecoveryOutcome::capture(&UntrustedViewV1::RecoveryOutcome {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &[8; 16]).unwrap(),
            application: ApplicationDispositionV1::Applied,
            propagation: PropagationStateV1::Pending,
        })
        .is_err()
    );
    assert!(UntrustedReferenceV1::new(ReferenceKindV1::Operation, &[0; 16]).is_err());
}

#[test]
fn recovery_preview_fixed_selection_and_range_boundaries_do_not_select_a_lifetime() {
    let selected: [[u8; 16]; 32] = std::array::from_fn(|i| [u8::try_from(i + 1).unwrap(); 16]);
    let view = UntrustedViewV1::RecoveryPreview {
        intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &[7; 16]).unwrap(),
        target_device: &[9; 32],
        source_device: &[4; 32],
        recovery_authority: &[5; 32],
        expiry_bucket: u64::MAX,
        conversations: RecoveryReferencesV1::from_opaque_conversations(&selected).unwrap(),
        range_start: u64::MAX,
        range_end: u64::MAX,
        live_count: 1,
        tombstone_count: 0,
    };
    let snapshot = RecoverySnapshot::capture(&view).unwrap();
    assert_eq!(snapshot.conversation_count, 32);
    assert!(snapshot.matches_view(&view) && snapshot.text().len() < 4096);
    let too_many = [[1; 16]; 33];
    assert!(RecoveryReferencesV1::from_opaque_conversations(&too_many).is_err());
}

#[test]
fn recovery_snapshot_captures_bounded_public_preview_and_confirmation_is_typed() {
    let intent_bytes = [7; 16];
    let target = [9; 32];
    let source = [4; 32];
    let authority = [5; 32];
    let conversation_bytes = [[2; 16], [3; 16]];
    let references = conversation_bytes
        .iter()
        .map(|bytes| UntrustedReferenceV1::new(ReferenceKindV1::Conversation, bytes).unwrap())
        .collect::<std::vec::Vec<_>>();
    let conversations = RecoveryReferencesV1::new(&references).unwrap();
    let intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &intent_bytes).unwrap();
    let view = UntrustedViewV1::RecoveryPreview {
        intent,
        target_device: &target,
        source_device: &source,
        recovery_authority: &authority,
        expiry_bucket: 99,
        conversations,
        range_start: 11,
        range_end: 19,
        live_count: 4,
        tombstone_count: 1,
    };
    let snapshot = RecoverySnapshot::capture(&view).unwrap();
    let text = snapshot.text();
    assert!(text.contains(&hex(&target)));
    assert!(!text.contains(&hex(&intent_bytes)));
    assert!(text.contains(&format!("Approving source device: {}", hex(&source))));
    assert!(text.contains(&format!("Recovery authority: {}", hex(&authority))));
    assert!(text.contains("2 conversation(s), range 11–19, 4 live item(s), 1 deletion record(s)"));
    assert!(text.contains(&hex(&conversation_bytes[0])));
    assert!(text.contains("Offer expires at recovery bucket 99."));
    assert!(text.contains(LOST_DEVICES_DISCLOSURE));
    assert!(snapshot.matches_view(&view));
    let intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &intent_bytes).unwrap();
    let conversations = RecoveryReferencesV1::new(&references).unwrap();
    let stale = UntrustedViewV1::RecoveryPreview {
        intent,
        target_device: &target,
        source_device: &source,
        recovery_authority: &authority,
        expiry_bucket: 100,
        conversations,
        range_start: 11,
        range_end: 20,
        live_count: 4,
        tombstone_count: 1,
    };
    assert!(!snapshot.matches_view(&stale));
}

#[test]
fn recovery_preview_rejects_wrong_view_empty_selection_and_reversed_range() {
    let wrong = UntrustedViewV1::InertNavigation {
        action: contract::response::NavigationActionV1::Dismiss,
        profile: None,
        conversation: None,
    };
    assert!(RecoverySnapshot::capture(&wrong).is_err());

    let intent_bytes = [7; 16];
    let target = [9; 32];
    let source = [4; 32];
    let authority = [5; 32];
    let conversation_bytes = [2; 16];
    let intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &intent_bytes).unwrap();
    let conversation =
        UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &conversation_bytes).unwrap();
    let references = [conversation];
    let conversations = RecoveryReferencesV1::new(&references).unwrap();
    let view = UntrustedViewV1::RecoveryPreview {
        intent,
        target_device: &target,
        source_device: &source,
        recovery_authority: &authority,
        expiry_bucket: 99,
        conversations,
        range_start: 20,
        range_end: 19,
        live_count: 0,
        tombstone_count: 0,
    };
    assert!(RecoverySnapshot::capture(&view).is_err());
}

#[test]
#[ignore = "requires a mapped GTK display in the disposable GUI session"]
fn gtk_recovery_surface_maps_but_unbound_fixtures_cannot_approve_or_publish_outcomes() {
    gtk::init().expect("test display must initialize GTK");
    let context = gtk::glib::MainContext::default();
    let _guard = context.acquire().expect("test owns GTK main context");
    let parent = gtk::Window::new();
    parent.present();
    for _ in 0..50 {
        while context.pending() {
            context.iteration(false);
        }
        if parent.is_mapped() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(parent.is_mapped());

    let preview = preview_snapshot();
    let approved = GtkRecoveryCeremonyV1::from_snapshot(preview, &parent, None).unwrap();
    // Widget-only fixture. This does not bypass present(peer)'s source/view
    // fences or establish actual owner, approval, outcome or native admission.
    approved.inner.window.present();
    for _ in 0..50 {
        while context.pending() {
            context.iteration(false);
        }
        if approved.inner.window.is_mapped() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(approved.inner.window.is_mapped());
    assert!(!approved.inner.approve.is_sensitive());
    approved.inner.approve.set_sensitive(true);
    approved.inner.approve.emit_clicked();
    assert_eq!(approved.status(), GtkRecoveryStatusV1::Stale);
    assert!(approved.inner.events.borrow().request.is_none());
    let approval = GtkRecoveryApprovalV1 { intent: [7; 16] };
    assert!(matches!(
        approval.command().unwrap(),
        UntrustedCommandV1::ConfirmRecovery { .. }
    ));

    let cancelled =
        GtkRecoveryCeremonyV1::from_snapshot(preview_snapshot(), &parent, None).unwrap();
    cancelled.inner.cancel.emit_clicked();
    assert_eq!(cancelled.status(), GtkRecoveryStatusV1::Cancelled);
    assert!(cancelled.inner.snapshot.borrow().is_none());

    let stale = GtkRecoveryCeremonyV1::from_snapshot(preview_snapshot(), &parent, None).unwrap();
    stale.invalidate();
    assert_eq!(stale.status(), GtkRecoveryStatusV1::Stale);
    assert!(stale.inner.snapshot.borrow().is_none());

    let interrupted =
        GtkRecoveryCeremonyV1::from_snapshot(preview_snapshot(), &parent, None).unwrap();
    interrupted.inner.phase.set(Phase::Submitted);
    interrupted.mark_interrupted();
    assert_eq!(interrupted.status(), GtkRecoveryStatusV1::Indeterminate);

    assert!(interrupted.inner.events.borrow().outcome.is_none());
    assert!(interrupted.inner.peer.borrow().is_none());
    parent.close();
}

fn preview_snapshot() -> RecoverySnapshot {
    let intent_bytes = [7; 16];
    let target = [9; 32];
    let source = [4; 32];
    let authority = [5; 32];
    let conversation_bytes = [2; 16];
    let intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &intent_bytes).unwrap();
    let conversation =
        UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &conversation_bytes).unwrap();
    let references = [conversation];
    let conversations = RecoveryReferencesV1::new(&references).unwrap();
    RecoverySnapshot::capture(&UntrustedViewV1::RecoveryPreview {
        intent,
        target_device: &target,
        source_device: &source,
        recovery_authority: &authority,
        expiry_bucket: 99,
        conversations,
        range_start: 1,
        range_end: 4,
        live_count: 2,
        tombstone_count: 1,
    })
    .unwrap()
}
