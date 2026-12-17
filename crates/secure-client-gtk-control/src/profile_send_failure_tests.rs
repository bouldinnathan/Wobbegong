//! Model checks for definitive refusal versus uncertain submission; no native authority.
use super::*;
use crate::profiles::Status;
use contract::{command::CommandKindV1, response::*};
use session::PeerRequestEventV1;

fn pending(phase: Phase) -> Contents {
    let mut value = Contents::new();
    value.kind = Kind::Send;
    value.phase = phase;
    value.number = 31;
    value.send.queued = true;
    value
}

#[test]
fn closure_notice_exports_only_fixed_historical_feedback() {
    for status in [
        Status::SendQueuedDisconnected,
        Status::SendUncertain,
        Status::SendRefused,
        Status::Unsupported,
        Status::ContactUncertain,
        Status::AbandonmentUncertain,
    ] {
        assert_eq!(status.closure_notice().message(), status.label());
    }
    for status in [
        Status::Connected,
        Status::Listed,
        Status::Unlocked(1),
        Status::Selected(2),
        Status::WatchingUnlocked(3),
        Status::Unavailable,
        Status::Busy,
        Status::Stale,
        Status::Expired,
    ] {
        assert_eq!(
            status.closure_notice().message(),
            "Connection closed. Private actions unavailable."
        );
    }
}

#[test]
fn captured_queue_remains_uncertain_until_exact_availability() {
    use session::PeerViewEventV1;
    let reference = |kind, byte| {
        Name::read(
            &contract::command::UntrustedReferenceV1::new(kind, &[byte; 16]).unwrap(),
            kind,
        )
        .unwrap()
    };
    for (number, kind, matches) in [
        (30, ViewKindV1::Operation, false),
        (31, ViewKindV1::DraftPreview, false),
        (31, ViewKindV1::Operation, true),
    ] {
        // Model queue admission only; no native peer or closing fence is fabricated.
        let mut contents = pending(Phase::Sent);
        contents.send.draft = Some(reference(ReferenceKindV1::Draft, 2));
        contents.selected = Some(reference(ReferenceKindV1::Conversation, 3));
        for event in [
            PeerRequestEventV1::Accepted {
                request_number: 31,
                command: CommandKindV1::SendDm,
            },
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                state: LifecycleStateV1::Unlocked,
                terminal: false,
                generation: 3,
            }),
            PeerRequestEventV1::Terminal {
                request_number: 31,
                command: CommandKindV1::SendDm,
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::Committed,
                refusal: None,
            },
            PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number: 31,
                kind: ViewKindV1::Operation,
            }),
        ] {
            contents.advance(event).unwrap();
            assert_eq!(
                Status::Unavailable.after_close(&contents),
                Status::SendUncertain
            );
        }
        assert!(contents.phase == Phase::Consume);
        contents.phase = Phase::Available; // Model Consume control queue admission.
        contents
            .capture(&UntrustedViewV1::Operation {
                operation: contract::command::UntrustedReferenceV1::new(
                    ReferenceKindV1::Operation,
                    &[7; 16],
                )
                .unwrap(),
                application: ApplicationDispositionV1::Applied,
                delivery: DeliveryStateV1::LocalQueued,
            })
            .unwrap();
        // A captured view whose closing check has not succeeded is not visible.
        assert!(!contents.send_was_locally_queued());
        assert_eq!(
            Status::Unavailable.after_close(&contents),
            Status::SendUncertain
        );
        let result = contents.advance(PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: number,
            kind,
        }));
        assert_eq!(result.is_ok(), matches);
        let status = Status::Unavailable.after_close(&contents);
        assert_eq!(
            status,
            if matches {
                Status::SendQueuedDisconnected
            } else {
                Status::SendUncertain
            }
        );
        contents.clear();
        assert_eq!(status.after_close(&contents), status);
        assert!(!contents.can(Action::Send));
    }
}

#[test]
fn closed_visible_queue_retains_only_historical_local_status() {
    let mut contents = pending(Phase::Visible);
    contents.invalidated = true;
    contents.names[0] = Some(
        Name::read(
            &contract::command::UntrustedReferenceV1::new(ReferenceKindV1::Operation, &[7; 16])
                .unwrap(),
            ReferenceKindV1::Operation,
        )
        .unwrap(),
    );
    assert!(contents.send_was_locally_queued());
    let status = Status::Unavailable.after_close(&contents);
    assert_eq!(status, Status::SendQueuedDisconnected);
    contents.clear();
    assert_eq!(status.after_close(&contents), status);
    assert!(status.label().contains("was queued locally"));
    assert!(
        status
            .label()
            .contains("current delivery status is unknown")
    );
    assert!(!contents.can(Action::Send));
    assert_eq!(
        Status::SendRefused.after_close(&contents),
        Status::SendRefused
    );
}

#[test]
fn unconfirmed_submission_cannot_claim_a_historical_queue() {
    for phase in [
        Phase::Sent,
        Phase::Accepted,
        Phase::Terminal,
        Phase::Available,
        Phase::Visible,
    ] {
        let contents = pending(phase);
        assert!(!contents.send_was_locally_queued());
        assert_eq!(
            Status::Unavailable.after_close(&contents),
            Status::SendUncertain
        );
    }
    let mut contents = pending(Phase::Visible);
    contents.invalidated = true;
    contents.names[0] = Some(
        Name::read(
            &contract::command::UntrustedReferenceV1::new(ReferenceKindV1::Draft, &[7; 16])
                .unwrap(),
            ReferenceKindV1::Draft,
        )
        .unwrap(),
    );
    assert!(!contents.send_was_locally_queued());
}

fn terminal(effect: EffectDispositionV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::Terminal {
        request_number: 31,
        command: CommandKindV1::SendDm,
        completion: CompletionV1::Refused,
        effect,
        refusal: Some(RefusalV1::Unavailable),
    }
}

#[test]
fn only_not_applied_refusal_replaces_send_uncertainty() {
    for effect in [
        EffectDispositionV1::NotApplied,
        EffectDispositionV1::NotApplicable,
        EffectDispositionV1::Committed,
        EffectDispositionV1::Indeterminate,
    ] {
        let mut contents = pending(Phase::Accepted);
        let event = terminal(effect);
        assert!(contents.advance(event).is_err());
        assert!(contents.send.queued);
        assert!(contents.phase == Phase::Accepted);
        let status = Status::Unavailable
            .after_content_failure(&contents, event)
            .after_close(&contents);
        assert_eq!(
            status,
            if effect == EffectDispositionV1::NotApplied {
                Status::SendRefused
            } else {
                Status::SendUncertain
            }
        );
        assert_eq!(status.after_close(&Contents::new()), status);
    }
}

#[test]
fn rejected_send_requires_original_number_command_and_pending_phase() {
    for phase in [
        Phase::Idle,
        Phase::Queue,
        Phase::Sent,
        Phase::Accepted,
        Phase::Terminal,
        Phase::Visible,
        Phase::Retire,
        Phase::Receipt,
        Phase::Release,
    ] {
        for number in [0, 30, 31, 32] {
            for command in [CommandKindV1::SendDm, CommandKindV1::PrepareDraft] {
                let contents = pending(phase);
                let event = PeerRequestEventV1::Rejected {
                    request_number: number,
                    command,
                    refusal: RefusalV1::Unavailable,
                };
                let expected =
                    phase == Phase::Sent && number == 31 && command == CommandKindV1::SendDm;
                assert_eq!(contents.send_refused(event), expected);
                let status = Status::Unavailable
                    .after_content_failure(&contents, event)
                    .after_close(&contents);
                assert_eq!(
                    status,
                    if expected {
                        Status::SendRefused
                    } else {
                        Status::SendUncertain
                    }
                );
            }
        }
    }
}

#[test]
fn unqueued_wrong_kind_and_indeterminate_events_cannot_claim_definite_refusal() {
    let event = terminal(EffectDispositionV1::NotApplied);
    let mut contents = pending(Phase::Accepted);
    contents.send.queued = false;
    assert!(!contents.send_refused(event));
    contents.send.queued = true;
    contents.kind = Kind::Draft;
    assert!(!contents.send_refused(event));
    contents.kind = Kind::Send;
    for phase in [Phase::Sent, Phase::Accepted] {
        contents.phase = phase;
        for event in [
            PeerRequestEventV1::Rejected {
                request_number: 31,
                command: CommandKindV1::SendDm,
                refusal: RefusalV1::Indeterminate,
            },
            PeerRequestEventV1::Terminal {
                request_number: 31,
                command: CommandKindV1::SendDm,
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::NotApplied,
                refusal: Some(RefusalV1::Indeterminate),
            },
            PeerRequestEventV1::Terminal {
                request_number: 31,
                command: CommandKindV1::SendDm,
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::NotApplied,
                refusal: Some(RefusalV1::Unavailable),
            },
        ] {
            assert!(!contents.send_refused(event));
        }
    }
    assert!(!Status::SendRefused.label().contains("offline"));
    assert!(!Status::SendRefused.label().contains("delivered"));
}
