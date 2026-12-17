use super::*;
use contract::response::RefusalV1;

fn accepted(number: u64) -> PeerRequestEventV1 {
    PeerRequestEventV1::Accepted {
        request_number: number,
        command: CommandKindV1::ExportDiagnostics,
    }
}

fn terminal(number: u64) -> PeerRequestEventV1 {
    PeerRequestEventV1::Terminal {
        request_number: number,
        command: CommandKindV1::ExportDiagnostics,
        completion: CompletionV1::Succeeded,
        effect: EffectDispositionV1::NotApplicable,
        refusal: None,
    }
}

fn ready(number: u64, kind: ViewKindV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::View(PeerViewEventV1::Ready {
        request_number: number,
        kind,
    })
}

fn available(number: u64, kind: ViewKindV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::View(PeerViewEventV1::Available {
        request_number: number,
        kind,
    })
}

fn receipt(number: u64, disposition: ControlDispositionV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::RetirementReceipt {
        control_number: number,
        disposition,
    }
}

fn assert_rejected_without_change(trace: &mut Trace, event: PeerRequestEventV1) {
    let before = (trace.phase, trace.number);
    assert_eq!(trace.event(event), Err(()));
    assert_eq!((trace.phase, trace.number), before);
}

#[test]
fn one_flight_diagnostics_trace_is_ordered() {
    let mut trace = Trace::new();
    assert_eq!(trace.phase, Phase::Idle);
    assert!(trace.begin(7).is_ok());
    assert_eq!(trace.phase, Phase::Sent);
    assert!(!trace.event(accepted(7)).unwrap());
    assert_eq!(trace.phase, Phase::Accepted);
    assert!(!trace.event(terminal(7)).unwrap());
    assert_eq!(trace.phase, Phase::Terminal);
    assert!(
        !trace
            .event(ready(7, ViewKindV1::RedactedDiagnostics))
            .unwrap()
    );
    assert_eq!(trace.phase, Phase::Consume);

    // These are the local successful consume/read/retire transitions. They are
    // deliberately synthetic: no peer, display, bootstrap, or native service
    // is involved in this state-machine test.
    trace.phase = Phase::Available;
    assert!(
        !trace
            .event(available(7, ViewKindV1::RedactedDiagnostics))
            .unwrap()
    );
    assert_eq!(trace.phase, Phase::Read);
    trace.phase = Phase::Receipt;
    // Only the request owner can emit this private event; it already correlated
    // its control number. Control and application request numbers are distinct.
    assert!(
        trace
            .event(receipt(11, ControlDispositionV1::Applied))
            .unwrap()
    );
    assert_eq!((trace.phase, trace.number), (Phase::Idle, 0));
}

#[test]
fn begin_rejects_zero_and_duplicate_requests() {
    let mut trace = Trace::new();
    assert_eq!(trace.begin(0), Err(()));
    assert_eq!((trace.phase, trace.number), (Phase::Idle, 0));
    assert!(trace.begin(3).is_ok());
    assert_eq!(trace.begin(4), Err(()));
    assert_eq!((trace.phase, trace.number), (Phase::Sent, 3));
}

#[test]
fn malformed_events_are_rejected_without_phase_change() {
    let mut trace = Trace::new();
    assert!(trace.begin(9).is_ok());

    assert_rejected_without_change(&mut trace, accepted(8));
    assert_rejected_without_change(
        &mut trace,
        PeerRequestEventV1::Accepted {
            request_number: 9,
            command: CommandKindV1::Unlock,
        },
    );
    assert_rejected_without_change(&mut trace, terminal(9));

    assert!(!trace.event(accepted(9)).unwrap());
    assert_rejected_without_change(
        &mut trace,
        PeerRequestEventV1::Terminal {
            request_number: 9,
            command: CommandKindV1::ExportDiagnostics,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::NotApplicable,
            refusal: Some(RefusalV1::Busy),
        },
    );
    assert_rejected_without_change(
        &mut trace,
        PeerRequestEventV1::Terminal {
            request_number: 9,
            command: CommandKindV1::ExportDiagnostics,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::Committed,
            refusal: None,
        },
    );
    assert_rejected_without_change(
        &mut trace,
        PeerRequestEventV1::Terminal {
            request_number: 9,
            command: CommandKindV1::Unlock,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        },
    );
    assert_rejected_without_change(&mut trace, ready(8, ViewKindV1::RedactedDiagnostics));
    assert_rejected_without_change(
        &mut trace,
        PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
            generation: 1,
            state: LifecycleStateV1::Locked,
            terminal: false,
        }),
    );

    assert!(!trace.event(terminal(9)).unwrap());
    assert_rejected_without_change(&mut trace, ready(8, ViewKindV1::RedactedDiagnostics));
    assert_rejected_without_change(&mut trace, ready(9, ViewKindV1::ProfileList));
    assert!(
        !trace
            .event(ready(9, ViewKindV1::RedactedDiagnostics))
            .unwrap()
    );
    trace.phase = Phase::Available;
    assert_rejected_without_change(&mut trace, available(8, ViewKindV1::RedactedDiagnostics));
    assert_rejected_without_change(&mut trace, available(9, ViewKindV1::ProfileList));
    assert!(
        !trace
            .event(available(9, ViewKindV1::RedactedDiagnostics))
            .unwrap()
    );
    trace.phase = Phase::Receipt;
    assert_rejected_without_change(&mut trace, receipt(12, ControlDispositionV1::Refused));
    assert_rejected_without_change(
        &mut trace,
        receipt(12, ControlDispositionV1::NoCurrentTarget),
    );
    assert!(
        trace
            .event(receipt(12, ControlDispositionV1::Applied))
            .unwrap()
    );
    assert_rejected_without_change(&mut trace, receipt(12, ControlDispositionV1::Applied));
}

#[test]
fn stale_records_are_rejected_outside_their_phase() {
    let mut trace = Trace::new();
    assert!(trace.begin(21).is_ok());
    assert_rejected_without_change(&mut trace, receipt(20, ControlDispositionV1::Applied));
    assert_rejected_without_change(&mut trace, available(20, ViewKindV1::RedactedDiagnostics));
    assert_eq!((trace.phase, trace.number), (Phase::Sent, 21));
}

#[test]
fn every_nonidle_phase_refuses_another_flight_and_invalidation() {
    for phase in [
        Phase::Sent,
        Phase::Accepted,
        Phase::Terminal,
        Phase::Consume,
        Phase::Available,
        Phase::Read,
        Phase::Retire,
        Phase::Receipt,
    ] {
        let mut trace = Trace { phase, number: 37 };
        assert_eq!(trace.begin(38), Err(()));
        assert_eq!((trace.phase, trace.number), (phase, 37));
        for terminal in [false, true] {
            assert_rejected_without_change(
                &mut trace,
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                    generation: 1,
                    state: LifecycleStateV1::Locked,
                    terminal,
                }),
            );
        }
    }
}
