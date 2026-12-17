//! Display-free state regressions; these do not establish native or GTK acceptance.
use super::*;
use crate::profiles::{Abandonment, content::*, observations::Observation};
use contract::{
    command::{CommandKindV1, UntrustedReferenceV1},
    response::*,
};
use session::{PeerObservationEventV1, PeerRequestEventV1, PeerViewEventV1};

fn name(kind: ReferenceKindV1, byte: u8) -> Name {
    Name::read(&UntrustedReferenceV1::new(kind, &[byte; 16]).unwrap(), kind).unwrap()
}
fn draft(selected: bool) -> Contents {
    let mut value = Contents::new();
    value.kind = Kind::Draft;
    value.phase = Phase::Visible;
    value.number = 21;
    value.selected = Some(name(ReferenceKindV1::Conversation, 1));
    value.names[0] = Some(name(ReferenceKindV1::Draft, 2));
    value.compose.text = Some(zeroize::Zeroizing::new("literal é".to_owned()));
    if selected {
        value.contact.number = Some(18);
        value.contact.source = Some(name(ReferenceKindV1::Contact, 3));
        value.preview_number = Some(17);
        value.mutation_queued = true;
        value.intent = Some(name(ReferenceKindV1::Intent, 4));
        value.contact.history = Some(name(ReferenceKindV1::HistoryCandidate, 5));
    }
    value
}
fn receipt() -> PeerRequestEventV1 {
    PeerRequestEventV1::RetirementReceipt {
        control_number: 1,
        disposition: ControlDispositionV1::Applied,
    }
}
fn invalidation() -> PeerRequestEventV1 {
    PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
        state: LifecycleStateV1::Unlocked,
        terminal: false,
        generation: 3,
    })
}
fn terminal(effect: EffectDispositionV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::Terminal {
        request_number: 22,
        command: CommandKindV1::SendDm,
        completion: CompletionV1::Succeeded,
        effect,
        refusal: None,
    }
}
fn queued(selected: bool) -> Contents {
    let mut value = draft(selected);
    value.stage_send(value.paint_state().unwrap()).unwrap();
    value.phase = Phase::Receipt; // ACK has been queued, not yet acknowledged.
    value.advance(receipt()).unwrap();
    value.release_drained().unwrap();
    assert!(value.phase == Phase::Queue);
    assert!(
        matches!(value.send_command().unwrap(), UntrustedCommandV1::SendDm { draft } if draft.opaque() == &[2;16])
    );
    // Stand in for queue admission; no peer authority is fabricated by this model.
    value.kind = Kind::Send;
    value.number = 22;
    value.after = None;
    value.send.queued = true;
    value.invalidated = false;
    value.phase = Phase::Sent;
    value
        .advance(PeerRequestEventV1::Accepted {
            request_number: 22,
            command: CommandKindV1::SendDm,
        })
        .unwrap();
    value
}
fn outcome(
    bytes: &[u8; 16],
    application: ApplicationDispositionV1,
    delivery: DeliveryStateV1,
) -> UntrustedViewV1<'_> {
    UntrustedViewV1::Operation {
        operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, bytes).unwrap(),
        application,
        delivery,
    }
}
fn visible(selected: bool) -> Contents {
    let mut value = queued(selected);
    value.advance(invalidation()).unwrap();
    value
        .advance(terminal(EffectDispositionV1::Committed))
        .unwrap();
    value
        .advance(PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 22,
            kind: ViewKindV1::Operation,
        }))
        .unwrap();
    value.phase = Phase::Available; // Consume control queued.
    value
        .capture(&outcome(
            &[6; 16],
            ApplicationDispositionV1::Applied,
            DeliveryStateV1::LocalQueued,
        ))
        .unwrap();
    value
        .advance(PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 22,
            kind: ViewKindV1::Operation,
        }))
        .unwrap();
    value
}
fn release(value: &mut Contents, kind: ReferenceKindV1) {
    assert!(value.phase == Phase::Release);
    let slot = value
        .releasing
        .iter_mut()
        .find(|slot| slot.is_some())
        .unwrap();
    assert_eq!(slot.as_ref().unwrap().kind, kind);
    *slot = None;
    value.release_kind = Some(kind);
    value.invalidated = false;
    value.phase = Phase::ReleaseReceipt;
    assert!(value.release_drained().is_err());
    assert!(value.send_may_have_effect());
    value
        .advance(PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
            state: LifecycleStateV1::Unavailable,
            terminal: false,
            generation: 4,
        }))
        .unwrap();
    value
        .advance(PeerRequestEventV1::ResourceReleaseReceipt {
            control_number: 2,
            resource_kind: kind,
            disposition: ControlDispositionV1::Applied,
        })
        .unwrap();
}

#[test]
fn send_binds_original_paint_and_rejects_replacement_or_second_submission() {
    for selected in [false, true] {
        let mut value = draft(selected);
        let painting = value.paint_state().unwrap();
        value.number += 1;
        assert!(!value.send_identity(painting));
        assert!(value.stage_send(painting).is_err());
        value.number -= 1;
        value.stage_send(painting).unwrap();
        assert!(value.stage_send(painting).is_err());
        assert!(value.compose.text.is_none() && value.names.iter().all(Option::is_none));
        assert!(value.releasing.iter().all(Option::is_none));
        assert_eq!(value.number, 21);
        assert_eq!(value.preview_number, selected.then_some(17));
        assert_eq!(value.contact.number, selected.then_some(18));
        assert!(!value.send_may_have_effect());
        assert_eq!(
            value.send.draft.as_ref().unwrap().kind,
            ReferenceKindV1::Draft
        );
    }
}
#[test]
fn preview_ack_preserves_original_draft_and_parents_until_send_queue() {
    for selected in [false, true] {
        let mut value = draft(selected);
        value.stage_send(value.paint_state().unwrap()).unwrap();
        assert!(value.phase == Phase::Retire);
        value.phase = Phase::Receipt;
        assert!(
            value
                .advance(PeerRequestEventV1::RetirementReceipt {
                    control_number: 1,
                    disposition: ControlDispositionV1::NoCurrentTarget
                })
                .is_err()
        );
        value.advance(receipt()).unwrap();
        value.release_drained().unwrap();
        assert!(value.phase == Phase::Queue && value.selected.is_some());
        assert_eq!(value.contact.number, selected.then_some(18));
        assert!(
            matches!(value.send_command().unwrap(), UntrustedCommandV1::SendDm { draft } if draft.kind() == ReferenceKindV1::Draft && draft.opaque() == &[2;16])
        );
    }
}
#[test]
fn send_admission_rejects_missing_parent_input_or_extra_live_names() {
    for case in 0..5 {
        let mut value = draft(false);
        match case {
            0 => value.selected = None,
            1 => value.compose.text = None,
            2 => value.names[0] = None,
            3 => value.names[1] = Some(name(ReferenceKindV1::Draft, 7)),
            _ => value.cursor = Some(name(ReferenceKindV1::Cursor, 8)),
        }
        assert!(!value.can(Action::Send));
        assert!(value.stage_send(value.paint_state().unwrap()).is_err());
    }
    assert!(Contents::backing_bytes() < 6 * 65_536 + 16 * 1024);
}
#[test]
fn observation_stop_cannot_renew_expired_or_replaced_draft() {
    let mut observation = Observation::new();
    observation.arm(13).unwrap();
    observation
        .installed(13, LifecycleStateV1::Unlocked)
        .unwrap();
    let mut flow = Abandonment::Idle;
    let mut value = draft(false);
    let painting = value.paint_state().unwrap();
    flow.begin(&mut observation).unwrap();
    assert!(!flow.ready(&observation));
    assert!(flow.submitted(&observation).is_err());
    value.expire().unwrap();
    observation
        .event(PeerObservationEventV1::Ended {
            installation_request_number: 13,
            sequence: 2,
            reason: ObservationEndReasonV1::Stopped,
        })
        .unwrap();
    assert!(flow.ready(&observation));
    assert!(!value.send_identity(painting));
    assert!(value.stage_send(painting).is_err());
    assert!(!value.send_may_have_effect());
    assert!(value.after.is_none());
}
#[test]
fn send_requires_exact_invalidation_and_committed_terminal_before_ready() {
    let mut value = queued(false);
    assert!(
        value
            .advance(terminal(EffectDispositionV1::Committed))
            .is_err()
    );
    value.advance(invalidation()).unwrap();
    assert!(value.advance(invalidation()).is_err());
    for effect in [
        EffectDispositionV1::NotApplicable,
        EffectDispositionV1::NotApplied,
        EffectDispositionV1::Indeterminate,
    ] {
        assert!(value.advance(terminal(effect)).is_err());
    }
    assert!(
        value
            .advance(PeerRequestEventV1::Terminal {
                request_number: 23,
                command: CommandKindV1::SendDm,
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::Committed,
                refusal: None
            })
            .is_err()
    );
    value
        .advance(terminal(EffectDispositionV1::Committed))
        .unwrap();
    assert!(value.phase == Phase::Terminal && value.send_may_have_effect());
}
#[test]
fn queued_send_refusal_never_becomes_success_or_automatic_retry() {
    let mut value = queued(false);
    assert!(
        value
            .advance(PeerRequestEventV1::Terminal {
                request_number: 22,
                command: CommandKindV1::SendDm,
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::NotApplied,
                refusal: Some(RefusalV1::Stale)
            })
            .is_err()
    );
    assert!(value.send_may_have_effect() && value.may_have_effect());
    assert!(value.send_command().is_err());
    assert!(!value.can(Action::Send) && !value.can(Action::PrepareDraft));
    assert!(value.after.is_none());
}
#[test]
fn operation_requires_local_queue_and_nonaliased_stable_original_name() {
    let mut value = queued(true);
    let good = outcome(
        &[6; 16],
        ApplicationDispositionV1::AlreadyApplied,
        DeliveryStateV1::LocalQueued,
    );
    assert!(value.validate(&good).is_err());
    value.advance(invalidation()).unwrap();
    value.validate(&good).unwrap();
    for byte in 1..=5 {
        assert!(
            value
                .validate(&outcome(
                    &[byte; 16],
                    ApplicationDispositionV1::Applied,
                    DeliveryStateV1::LocalQueued
                ))
                .is_err()
        );
    }
    for delivery in [
        DeliveryStateV1::SubmissionIndeterminate,
        DeliveryStateV1::CarrierAccepted,
        DeliveryStateV1::CarrierStored,
        DeliveryStateV1::RecipientAcknowledged,
        DeliveryStateV1::Cancelled,
    ] {
        assert!(
            value
                .validate(&outcome(
                    &[6; 16],
                    ApplicationDispositionV1::Applied,
                    delivery
                ))
                .is_err()
        );
    }
    value.capture(&good).unwrap();
    assert!(value.capture(&good).is_err());
    assert!(
        value
            .validate(&outcome(
                &[7; 16],
                ApplicationDispositionV1::Applied,
                DeliveryStateV1::LocalQueued
            ))
            .is_err()
    );
}
#[test]
fn visible_queue_outcome_allows_only_clear_and_makes_no_delivery_claim() {
    for selected in [false, true] {
        let value = visible(selected);
        assert!(value.can(Action::Clear));
        assert!(Abandonment::Running.allows_clear(Action::Clear, &value));
        for action in [
            Action::List,
            Action::Journal,
            Action::Send,
            Action::BackMessages,
            Action::PrepareDraft,
            Action::OpenContact,
            Action::Confirm,
        ] {
            assert!(!value.can(action));
        }
        assert!(value.label().contains("Peer delivery is not confirmed"));
        let text = value
            .project_row(
                &outcome(
                    &[6; 16],
                    ApplicationDispositionV1::Applied,
                    DeliveryStateV1::LocalQueued,
                ),
                0,
            )
            .unwrap()
            .unwrap();
        assert!(text.contains("queued locally") && text.contains("Peer delivery is not confirmed"));
        assert!(!Abandonment::Running.complete(&value));
    }
}
#[test]
fn outcome_disposal_preserves_uncertainty_until_operation_and_all_ancestors_retire() {
    for selected in [false, true] {
        let mut value = visible(selected);
        value.after = None;
        value.prepare_release(Action::Clear).unwrap();
        value.phase = Phase::Receipt;
        value.advance(receipt()).unwrap();
        release(&mut value, ReferenceKindV1::Operation);
        release(&mut value, ReferenceKindV1::Conversation);
        value.release_drained().unwrap();
        if selected {
            assert!(value.phase == Phase::ContactRetire && value.send_may_have_effect());
            value.phase = Phase::ContactReceipt;
            value.advance(receipt()).unwrap();
            release(&mut value, ReferenceKindV1::Contact);
            release(&mut value, ReferenceKindV1::Intent);
            release(&mut value, ReferenceKindV1::HistoryCandidate);
            value.release_drained().unwrap();
            assert!(value.phase == Phase::PreviewRetire && value.send_may_have_effect());
            value.phase = Phase::PreviewReceipt;
            value.advance(receipt()).unwrap();
            assert!(value.send_may_have_effect() && !Abandonment::Running.complete(&value));
            value.release_drained().unwrap();
        }
        assert!(value.phase == Phase::Idle && !value.may_have_effect());
        assert!(Abandonment::Running.complete(&value));
        assert!(value.send.draft.is_none());
        assert!(value.can(Action::List));
    }
}
#[test]
fn selected_send_retains_original_confirmation_and_stopped_observation() {
    let value = draft(true);
    assert!(Abandonment::Running.allows_contact(Action::Send, &value));
    assert!(!Abandonment::Idle.allows_contact(Action::Send, &value));
    let value = queued(true);
    assert!(value.contact_may_have_effect() && value.send_may_have_effect());
    assert_eq!(value.contact.number, Some(18));
    assert_eq!(value.preview_number, Some(17));
    assert!(!Abandonment::Running.complete(&value));
}

#[test]
fn closure_preserves_send_uncertainty_after_state_clear_and_repeated_close() {
    use crate::profiles::Status;
    for selected in [false, true] {
        let mut value = draft(selected);
        assert_eq!(
            Status::Unavailable.after_close(&value),
            if selected {
                Status::ContactUncertain
            } else {
                Status::Unavailable
            }
        );
        value = queued(selected);
        let status = Status::Unavailable.after_close(&value);
        assert_eq!(status, Status::SendUncertain);
        value.clear();
        assert_eq!(status.after_close(&value), Status::SendUncertain);
        assert!(status.label().contains("may have completed"));
        assert_eq!(
            Status::ContactUncertain.after_close(&value),
            Status::ContactUncertain
        );
        assert_eq!(
            Status::AbandonmentUncertain.after_close(&value),
            Status::AbandonmentUncertain
        );
    }
}
