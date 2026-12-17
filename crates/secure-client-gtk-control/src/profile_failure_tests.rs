//! Failure presentation never relaxes correlation, effects, or uncertainty.
use super::*;

#[test]
fn rejected_profile_reason_requires_exact_request_and_command() {
    for reason in [
        RefusalV1::Busy,
        RefusalV1::Stale,
        RefusalV1::Expired,
        RefusalV1::Unavailable,
    ] {
        for (number, command) in [
            (72, CommandKindV1::ListProfiles),
            (73, CommandKindV1::Unlock),
        ] {
            let mut trace = Trace::new();
            trace.begin(Action::List, 73).unwrap();
            assert!(
                trace
                    .event(PeerRequestEventV1::Rejected {
                        request_number: number,
                        command,
                        refusal: reason,
                    })
                    .is_err()
            );
            assert_eq!(trace.phase, Phase::Sent);
            assert_eq!(trace.refusal, None);
        }
        let mut trace = Trace::new();
        trace.begin(Action::List, 73).unwrap();
        assert_eq!(
            trace.event(PeerRequestEventV1::Rejected {
                request_number: 73,
                command: CommandKindV1::ListProfiles,
                refusal: reason,
            }),
            Ok(Event::Finished)
        );
        assert_eq!(trace.phase, Phase::Idle);
        assert_eq!(trace.refusal, Some(reason));
        let status = Status::from_refusal(trace.refusal.unwrap());
        assert_ne!(status.label(), Status::Selected(1).label());
        assert_ne!(status.label(), Status::Unlocked(1).label());
    }
    let labels = [
        RefusalV1::Busy,
        RefusalV1::Stale,
        RefusalV1::Expired,
        RefusalV1::Unavailable,
    ]
    .map(|reason| Status::from_refusal(reason).label());
    for (index, label) in labels.iter().enumerate() {
        assert!(!labels[..index].contains(label));
    }
}

#[test]
fn failure_labels_do_not_make_unsupported_or_uncertain_refusals_recoverable() {
    for reason in [
        RefusalV1::Unsupported,
        RefusalV1::Locked,
        RefusalV1::NotAuthorized,
        RefusalV1::Indeterminate,
        RefusalV1::Cancelled,
        RefusalV1::Fenced,
    ] {
        let mut trace = Trace::new();
        trace.begin(Action::List, 73).unwrap();
        assert!(
            trace
                .event(PeerRequestEventV1::Rejected {
                    request_number: 73,
                    command: CommandKindV1::ListProfiles,
                    refusal: reason,
                })
                .is_err()
        );
        assert_eq!(trace.phase, Phase::Sent);
        assert_eq!(trace.refusal, None);
    }
}

#[test]
fn closed_connection_does_not_preserve_retryable_failure_presentation() {
    let contents = content::Contents::new();
    for status in [Status::Busy, Status::Stale, Status::Expired] {
        assert_eq!(status.after_close(&contents), Status::Unavailable);
    }
    for status in [
        Status::SendUncertain,
        Status::ContactUncertain,
        Status::AbandonmentUncertain,
    ] {
        assert_eq!(status.after_close(&contents), status);
    }
}

#[test]
fn unsupported_diagnostic_requires_exact_phase_request_and_command() {
    for phase in [
        Phase::Idle,
        Phase::Sent,
        Phase::Accepted,
        Phase::Terminal,
        Phase::Receipt,
    ] {
        for number in [0, 72, 73, 74] {
            for command in [CommandKindV1::ListProfiles, CommandKindV1::Unlock] {
                let mut trace = Trace::new();
                trace.begin(Action::List, 73).unwrap();
                trace.phase = phase;
                let event = PeerRequestEventV1::Rejected {
                    request_number: number,
                    command,
                    refusal: RefusalV1::Unsupported,
                };
                let expected =
                    phase == Phase::Sent && number == 73 && command == CommandKindV1::ListProfiles;
                assert_eq!(trace.unsupported(event), expected);
                assert!(trace.event(event).is_err());
                assert_eq!(trace.phase, phase);
                assert_eq!(trace.refusal, None);
            }
        }
    }
}

#[test]
fn unsupported_terminal_is_fatal_and_does_not_hide_possible_effects() {
    let mut trace = Trace::new();
    trace.begin(Action::List, 73).unwrap();
    trace.phase = Phase::Accepted;
    for number in [72, 73] {
        for command in [CommandKindV1::ListProfiles, CommandKindV1::Unlock] {
            for effect in [
                EffectDispositionV1::NotApplicable,
                EffectDispositionV1::NotApplied,
                EffectDispositionV1::Committed,
                EffectDispositionV1::Indeterminate,
            ] {
                let event = PeerRequestEventV1::Terminal {
                    request_number: number,
                    command,
                    completion: CompletionV1::Refused,
                    effect,
                    refusal: Some(RefusalV1::Unsupported),
                };
                assert_eq!(
                    trace.unsupported(event),
                    number == 73
                        && command == CommandKindV1::ListProfiles
                        && effect == EffectDispositionV1::NotApplicable
                );
                assert!(trace.event(event).is_err());
                assert_eq!(trace.phase, Phase::Accepted);
            }
        }
    }
    assert_eq!(
        Status::Unsupported.after_close(&content::Contents::new()),
        Status::Unsupported
    );
    let label = Status::Unsupported.label();
    assert!(label.contains("unsupported"));
    assert!(label.contains("Connection closed"));
    assert!(label.contains("Private actions unavailable"));
    assert!(!label.contains("retry"));
}
