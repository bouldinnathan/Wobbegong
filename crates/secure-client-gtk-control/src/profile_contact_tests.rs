//! Synthetic state/projection cases; no native pin or displayed GTK claim.
use super::super::{
    CommandKindV1, CompletionV1, ControlDispositionV1, EffectDispositionV1, LifecycleStateV1,
    PeerRequestEventV1, PeerViewEventV1, UntrustedReferenceV1,
};
use super::*;
use contract::response::RefusalV1;

fn name(kind: ReferenceKindV1, byte: u8) -> Name {
    Name::read(&UntrustedReferenceV1::new(kind, &[byte; 16]).unwrap(), kind).unwrap()
}
fn comparison() -> Contents {
    let mut value = Contents::new();
    value.phase = Phase::Visible;
    value.kind = Kind::Comparison;
    value.number = 41;
    value.contact.history = Some(name(ReferenceKindV1::HistoryCandidate, 1));
    value.intent = Some(name(ReferenceKindV1::Intent, 2));
    value
}

#[test]
fn import_and_picker_admission_is_bounded_to_the_live_local_input() {
    let mut value = Contents::new();
    assert!(value.can(Action::Import));
    assert!(!value.can(Action::Compare));
    value.input_action(Action::Import).unwrap();
    assert!(value.active() && !value.visible());
    assert!(value.can(Action::ChooseInvite) && value.can(Action::ChooseHistory));
    value.input_action(Action::ChooseInvite).unwrap();
    assert!(!value.can(Action::ChooseHistory) && !value.can(Action::Compare));
    value
        .picked(Pick::History, Some(Path::new("/not-opened")))
        .unwrap();
    assert!(value.picking() == Some(Pick::Invite));
    value.input_action(Action::Clear).unwrap();
    value
        .picked(Pick::Invite, Some(Path::new("/not-opened")))
        .unwrap();
    assert!(value.contact.input.is_none() && value.contact.picking.is_none());
    assert!(!value.may_have_effect());
    assert!(Contents::backing_bytes() < 6 * 65_536 + 16 * 1024);
}

#[test]
fn comparison_is_only_a_preview_with_all_code_bytes_and_exact_intent() {
    let value = comparison();
    let intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &[2; 16]).unwrap();
    let code = [0xAB; 32];
    let view = UntrustedViewV1::ContactComparison {
        intent,
        safety_code: &code,
    };
    assert!(value.can(Action::Confirm));
    assert!(!value.can(Action::Abandon));
    assert!(!value.may_have_effect());
    let text = value.project_row(&view, 0).unwrap().unwrap();
    assert_eq!(
        &*text,
        "ABABABAB ABABABAB ABABABAB ABABABAB ABABABAB ABABABAB ABABABAB ABABABAB"
    );
    assert!(value.project_row(&view, 1).unwrap().is_none());
    assert!(UntrustedReferenceV1::new(ReferenceKindV1::Intent, &[0; 16]).is_err());
    for byte in [1, 3] {
        let bytes = [byte; 16];
        let intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &bytes).unwrap();
        assert!(
            value
                .validate(&UntrustedViewV1::ContactComparison {
                    intent,
                    safety_code: &code
                })
                .is_err()
        );
    }
}

#[test]
fn comparison_expiry_retires_history_and_intent_without_confirmation() {
    let mut value = comparison();
    let paint = value.paint_state();
    value.expire().unwrap();
    assert!(paint.is_some() && value.paint_state().is_none());
    assert!(!value.can(Action::Confirm) && !value.may_have_effect());
    assert!(value.contact.history.is_none() && value.intent.is_none());
    assert_eq!(value.releasing.iter().flatten().count(), 2);
    assert!(value.after.is_none() && value.phase == Phase::Retire);
}

#[test]
fn contact_success_requires_original_withdrawal_exact_command_and_committed_effect() {
    let mut value = comparison();
    value.kind = Kind::Contact;
    value.phase = Phase::Sent;
    value.preview_number = Some(41);
    value.number = 42;
    value.mutation_queued = true;
    let accepted = PeerRequestEventV1::Accepted {
        request_number: 42,
        command: CommandKindV1::ConfirmContact,
    };
    let terminal = |effect, completion, refusal| PeerRequestEventV1::Terminal {
        request_number: 42,
        command: CommandKindV1::ConfirmContact,
        completion,
        effect,
        refusal,
    };
    value.advance(accepted).unwrap();
    assert!(
        value
            .advance(terminal(
                EffectDispositionV1::Committed,
                CompletionV1::Succeeded,
                None
            ))
            .is_err()
    );
    let invalidated = PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
        state: LifecycleStateV1::Unlocked,
        terminal: false,
        generation: 2,
    });
    assert!(value.expects_abandonment_invalidation(invalidated));
    value.advance(invalidated).unwrap();
    assert!(
        value
            .advance(terminal(
                EffectDispositionV1::NotApplicable,
                CompletionV1::Succeeded,
                None
            ))
            .is_err()
    );
    assert!(
        value
            .advance(terminal(
                EffectDispositionV1::Indeterminate,
                CompletionV1::Refused,
                Some(RefusalV1::Unavailable)
            ))
            .is_err()
    );
    assert!(value.contact_may_have_effect());
    value
        .advance(terminal(
            EffectDispositionV1::Committed,
            CompletionV1::Succeeded,
            None,
        ))
        .unwrap();
    assert!(value.phase == Phase::Terminal && !value.visible());
}

#[test]
fn contact_result_is_fresh_and_keeps_preview_and_all_names_until_disposal() {
    let mut value = comparison();
    value.kind = Kind::Contact;
    value.preview_number = Some(41);
    value.number = 42;
    value.mutation_queued = true;
    assert!(UntrustedReferenceV1::new(ReferenceKindV1::Contact, &[0; 16]).is_err());
    for byte in [1, 2] {
        let bytes = [byte; 16];
        let contact = UntrustedReferenceV1::new(ReferenceKindV1::Contact, &bytes).unwrap();
        assert!(
            value
                .validate(&UntrustedViewV1::Contact {
                    contact,
                    application: ApplicationDispositionV1::Applied
                })
                .is_err()
        );
    }
    let contact_bytes = [3; 16];
    let contact = UntrustedReferenceV1::new(ReferenceKindV1::Contact, &contact_bytes).unwrap();
    let view = UntrustedViewV1::Contact {
        contact,
        application: ApplicationDispositionV1::AlreadyApplied,
    };
    value.capture(&view).unwrap();
    assert!(
        value
            .project_row(&view, 0)
            .unwrap()
            .unwrap()
            .contains("already pinned")
    );
    assert!(value.can_clear_outcome());
    value.prepare_release(Action::Clear).unwrap();
    assert_eq!(value.releasing.iter().flatten().count(), 3);
    assert_eq!(value.preview_number, Some(41));
    assert!(value.contact_may_have_effect());
    assert!(value.names.iter().all(Option::is_none));
}

#[test]
fn contact_uncertainty_only_clears_after_original_preview_retirement() {
    let mut value = comparison();
    value.kind = Kind::Contact;
    value.number = 42;
    value.preview_number = Some(41);
    value.mutation_queued = true;
    value.phase = Phase::PreviewReceipt;
    let receipt = |disposition| PeerRequestEventV1::RetirementReceipt {
        control_number: 12,
        disposition,
    };
    assert!(
        value
            .advance(receipt(ControlDispositionV1::NoCurrentTarget))
            .is_err()
    );
    assert!(value.contact_may_have_effect());
    value
        .advance(receipt(ControlDispositionV1::Applied))
        .unwrap();
    assert!(!value.may_have_effect() && value.preview_number.is_none());
    assert!(value.phase == Phase::Release && !value.can(Action::Import));
}
