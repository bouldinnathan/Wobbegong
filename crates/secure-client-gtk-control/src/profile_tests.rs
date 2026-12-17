//! Synthetic profile-controller state tests; no GTK, native service, or authority.
use super::*;
use contract::response::{CleanupStateV1, ProfileEntriesV1, ProfileEntryV1};

fn accepted(number: u64, command: CommandKindV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::Accepted {
        request_number: number,
        command,
    }
}

fn succeeded(number: u64, command: CommandKindV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::Terminal {
        request_number: number,
        command,
        completion: CompletionV1::Succeeded,
        effect: EffectDispositionV1::NotApplicable,
        refusal: None,
    }
}

fn refused(number: u64, command: CommandKindV1, refusal: RefusalV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::Terminal {
        request_number: number,
        command,
        completion: CompletionV1::Refused,
        effect: EffectDispositionV1::NotApplicable,
        refusal: Some(refusal),
    }
}

fn rejected(number: u64, command: CommandKindV1, refusal: RefusalV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::Rejected {
        request_number: number,
        command,
        refusal,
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

fn installed(number: u64, state: LifecycleStateV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::Observation(PeerObservationEventV1::Installed {
        installation_request_number: number,
        state,
    })
}

fn invalidated(state: LifecycleStateV1, terminal: bool) -> PeerRequestEventV1 {
    PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
        generation: 7,
        state,
        terminal,
    })
}

fn receipt(disposition: ControlDispositionV1) -> PeerRequestEventV1 {
    PeerRequestEventV1::RetirementReceipt {
        // The request owner has already correlated this private event before it
        // reaches Trace; this state machine does not accept a caller number.
        control_number: 41,
        disposition,
    }
}

fn release_receipt(
    control_number: u64,
    resource_kind: ReferenceKindV1,
    disposition: ControlDispositionV1,
) -> PeerRequestEventV1 {
    // These are synthetic already-correlated client events, not wire admission
    // or a claim that this trace independently verifies control identities.
    PeerRequestEventV1::ResourceReleaseReceipt {
        control_number,
        resource_kind,
        disposition,
    }
}

const PHASES: [Phase; 14] = [
    Phase::Idle,
    Phase::DetachStart,
    Phase::Detached,
    Phase::Release,
    Phase::ReleaseReceipt,
    Phase::Relist,
    Phase::Sent,
    Phase::Accepted,
    Phase::Terminal,
    Phase::Consume,
    Phase::Available,
    Phase::Read,
    Phase::Retire,
    Phase::Receipt,
];

fn awaiting_release() -> Trace {
    let mut trace = Trace::new();
    trace.refresh().unwrap();
    // Model successful admission of exactly one local release control. No peer
    // transport, resource retirement, or native effect is manufactured here.
    trace.phase = Phase::ReleaseReceipt;
    trace
}

fn state(trace: &Trace) -> (Phase, Action, u64, Option<RefusalV1>, bool) {
    (
        trace.phase,
        trace.action,
        trace.number,
        trace.refusal,
        trace.invalidated,
    )
}

#[test]
fn ordinary_close_joins_only_idle_or_existing_detach_without_mutation() {
    for connected in [false, true] {
        for action in [
            Action::List,
            Action::Select(1),
            Action::Observe(1),
            Action::Unlock(1),
            Action::ObserveUnlocked(1),
            Action::Detach,
        ] {
            for phase in PHASES {
                let mut trace = Trace::new();
                trace.action = action;
                trace.phase = phase;
                trace.number = 29;
                trace.invalidated = true;
                let before = state(&trace);
                let expected = if !connected {
                    WindowClose::Immediate
                } else if phase == Phase::Idle {
                    WindowClose::Detach
                } else if action == Action::Detach {
                    WindowClose::Pending
                } else {
                    WindowClose::Immediate
                };
                for _ in 0..3 {
                    assert_eq!(trace.window_close(connected), expected);
                    assert_eq!(state(&trace), before);
                }
            }
        }
    }
}

fn rejects_without_change(trace: &mut Trace, event: PeerRequestEventV1) {
    let before = state(trace);
    assert_eq!(trace.event(event), Err(()));
    assert_eq!(state(trace), before);
}

fn resume_names(mask: u8) -> Names {
    Names(std::array::from_fn(|index| {
        (mask & (1_u8 << index) != 0).then_some(TOKENS[index])
    }))
}

fn check_resume_masks(template: &Trace, permitted: bool) {
    for mask in 0..16 {
        let names = resume_names(mask);
        let original_names = names.0;
        let mut trace = Trace {
            phase: template.phase,
            action: template.action,
            number: template.number,
            refusal: template.refusal,
            invalidated: template.invalidated,
        };
        let before = state(&trace);
        let mut expected = before;
        if permitted && mask == 0 {
            expected.0 = Phase::Relist;
        }
        assert_eq!(
            trace.resume_refresh(&names),
            if permitted { Ok(()) } else { Err(()) }
        );
        assert_eq!(state(&trace), expected);
        assert_eq!(names.0, original_names);

        // Nonempty retirement may be observed repeatedly, but completing the
        // local transition does not make Relist a second permitted entry point.
        assert_eq!(
            trace.resume_refresh(&names),
            if permitted && mask != 0 {
                Ok(())
            } else {
                Err(())
            }
        );
        assert_eq!(state(&trace), expected);
        assert_eq!(names.0, original_names);
    }
}

#[test]
fn resume_refresh_checks_every_phase_action_and_name_mask_without_mutating_names() {
    for phase in PHASES {
        for action in [Action::List, Action::Detach]
            .into_iter()
            .chain((0..=u8::MAX).map(Action::Select))
            .chain((0..=u8::MAX).map(Action::Observe))
            .chain((0..=u8::MAX).map(Action::Unlock))
            .chain((0..=u8::MAX).map(Action::ObserveUnlocked))
        {
            let trace = Trace {
                phase,
                action,
                number: 0,
                refusal: None,
                invalidated: false,
            };
            check_resume_masks(&trace, phase == Phase::Release && action == Action::List);
        }
    }
}

fn check_resume_histories(number: u64) {
    for refusal in [
        None,
        Some(RefusalV1::Unsupported),
        Some(RefusalV1::Invalid),
        Some(RefusalV1::Limit),
        Some(RefusalV1::Busy),
        Some(RefusalV1::Stale),
        Some(RefusalV1::Closed),
        Some(RefusalV1::Locked),
        Some(RefusalV1::Unavailable),
        Some(RefusalV1::Fenced),
        Some(RefusalV1::NotAuthorized),
        Some(RefusalV1::Expired),
        Some(RefusalV1::Cancelled),
        Some(RefusalV1::Indeterminate),
    ] {
        for invalidated in [false, true] {
            let trace = Trace {
                phase: Phase::Release,
                action: Action::List,
                number,
                refusal,
                invalidated,
            };
            check_resume_masks(&trace, number == 0 && refusal.is_none() && !invalidated);
        }
    }
}

#[test]
fn resume_refresh_checks_number_refusal_and_invalidation_history_unchanged() {
    for number in [0, 1, 2, u64::MAX - 1, u64::MAX] {
        check_resume_histories(number);
    }
}

fn rejects_resume_without_change(trace: &mut Trace, names: &Names) {
    let before = state(trace);
    let original_names = names.0;
    assert_eq!(trace.resume_refresh(names), Err(()));
    assert_eq!(state(trace), before);
    assert_eq!(names.0, original_names);
}

fn apply_pure_release(trace: &mut Trace, remaining: &mut Names, index: usize, number: u64) {
    assert_eq!(trace.phase, Phase::Release);
    assert!(remaining.0[index].take().is_some());
    // Model only the existing Queued bookkeeping cut. Removing the last local
    // name is not a receipt, transport success, or actual resource retirement.
    trace.phase = Phase::ReleaseReceipt;
    rejects_resume_without_change(trace, remaining);
    rejects_without_change(
        trace,
        release_receipt(
            number,
            ReferenceKindV1::Profile,
            ControlDispositionV1::Applied,
        ),
    );
    rejects_without_change(trace, receipt(ControlDispositionV1::Applied));
    assert_eq!(
        trace.event(invalidated(LifecycleStateV1::Unavailable, false)),
        Ok(Event::Invalidated)
    );
    rejects_resume_without_change(trace, remaining);
    rejects_without_change(trace, invalidated(LifecycleStateV1::Unavailable, false));
    for event in [
        release_receipt(0, ReferenceKindV1::Profile, ControlDispositionV1::Applied),
        release_receipt(
            number,
            ReferenceKindV1::Request,
            ControlDispositionV1::Applied,
        ),
        release_receipt(
            number,
            ReferenceKindV1::Profile,
            ControlDispositionV1::Refused,
        ),
        release_receipt(
            number,
            ReferenceKindV1::Profile,
            ControlDispositionV1::NoCurrentTarget,
        ),
    ] {
        rejects_without_change(trace, event);
    }
    // Exact control correlation is performed by the real client, not this pure
    // trace. Supply its already-correlated event using the same control number.
    assert_eq!(
        trace.event(release_receipt(
            number,
            ReferenceKindV1::Profile,
            ControlDispositionV1::Applied,
        )),
        Ok(Event::Released)
    );
    assert_eq!(trace.phase, Phase::Release);
    assert!(!trace.invalidated);
}

#[test]
fn resume_refresh_requires_last_release_receipt_before_relisting() {
    let mut trace = Trace::new();
    trace.refresh().unwrap();
    let mut remaining = resume_names(15);
    for (index, number) in (0..4).zip(81..85) {
        let before = remaining.0;
        assert_eq!(trace.resume_refresh(&remaining), Ok(()));
        assert_eq!(remaining.0, before);
        assert_eq!(trace.phase, Phase::Release);
        apply_pure_release(&mut trace, &mut remaining, index, number);
        let after = remaining.0;
        assert_eq!(trace.resume_refresh(&remaining), Ok(()));
        assert_eq!(remaining.0, after);
        assert_eq!(
            trace.phase,
            if index == 3 {
                Phase::Relist
            } else {
                Phase::Release
            }
        );
        rejects_without_change(
            &mut trace,
            release_receipt(
                number,
                ReferenceKindV1::Profile,
                ControlDispositionV1::Applied,
            ),
        );
    }
    assert_eq!(remaining.0, [None; 4]);
    rejects_resume_without_change(&mut trace, &remaining);
    assert_eq!(trace.begin(Action::List, 82), Ok(()));
    assert_eq!(trace.phase, Phase::Sent);
    rejects_resume_without_change(&mut trace, &remaining);
}

#[test]
fn resume_refresh_accepts_last_missing_target_receipt_without_invalidation() {
    let mut trace = Trace::new();
    trace.refresh().unwrap();
    let mut remaining = resume_names(1);
    let original_names = remaining.0;
    assert_eq!(trace.resume_refresh(&remaining), Ok(()));
    assert_eq!(trace.phase, Phase::Release);
    assert_eq!(remaining.0, original_names);

    // Model only the final Queued bookkeeping cut; an empty local array is not
    // evidence of peer retirement. No native or transport result is created.
    assert_eq!(remaining.0[0].take(), Some(TOKENS[0]));
    trace.phase = Phase::ReleaseReceipt;
    let empty_names = remaining.0;
    assert_eq!(empty_names, [None; 4]);
    rejects_resume_without_change(&mut trace, &remaining);
    assert!(!trace.invalidated);
    assert_eq!(
        trace.event(release_receipt(
            91,
            ReferenceKindV1::Profile,
            ControlDispositionV1::NoCurrentTarget,
        )),
        Ok(Event::Released)
    );
    assert_eq!(
        state(&trace),
        (Phase::Release, Action::List, 0, None, false)
    );
    assert_eq!(remaining.0, empty_names);
    rejects_without_change(
        &mut trace,
        release_receipt(
            91,
            ReferenceKindV1::Profile,
            ControlDispositionV1::NoCurrentTarget,
        ),
    );
    assert_eq!(trace.resume_refresh(&remaining), Ok(()));
    assert_eq!(state(&trace), (Phase::Relist, Action::List, 0, None, false));
    assert_eq!(remaining.0, empty_names);
    rejects_without_change(
        &mut trace,
        release_receipt(
            91,
            ReferenceKindV1::Profile,
            ControlDispositionV1::NoCurrentTarget,
        ),
    );
    assert_eq!(trace.begin(Action::List, 92), Ok(()));
    assert_eq!(state(&trace), (Phase::Sent, Action::List, 92, None, false));
    assert_eq!(remaining.0, empty_names);
}

#[test]
fn list_trace_requires_the_exact_success_view_and_retirement_order() {
    let mut trace = Trace::new();
    assert_eq!(trace.begin(Action::List, 9), Ok(()));
    assert_eq!(
        trace.event(accepted(9, CommandKindV1::ListProfiles)),
        Ok(Event::None)
    );
    assert_eq!(
        trace.event(succeeded(9, CommandKindV1::ListProfiles)),
        Ok(Event::None)
    );
    assert_eq!(
        trace.event(ready(9, ViewKindV1::ProfileList)),
        Ok(Event::None)
    );
    assert_eq!(trace.phase, Phase::Consume);

    // These assignments represent successful local control admission/read. The
    // peer APIs, wire codec, and native effects are outside this pure trace test.
    trace.phase = Phase::Available;
    assert_eq!(
        trace.event(available(9, ViewKindV1::ProfileList)),
        Ok(Event::None)
    );
    trace.phase = Phase::Receipt;
    assert_eq!(
        trace.event(receipt(ControlDispositionV1::Applied)),
        Ok(Event::Finished)
    );
    assert_eq!(trace.phase, Phase::Idle);
}

#[test]
fn select_accepts_one_unavailable_invalidation_even_before_accepted() {
    for phase in [
        Phase::Sent,
        Phase::Accepted,
        Phase::Terminal,
        Phase::Consume,
        Phase::Available,
    ] {
        let mut trace = Trace::new();
        trace.begin(Action::Select(2), 12).unwrap();
        trace.phase = phase;
        assert_eq!(
            trace.event(invalidated(LifecycleStateV1::Unavailable, false)),
            Ok(Event::Invalidated)
        );
        assert!(trace.invalidated);
        assert_eq!(trace.phase, phase);
    }

    let mut trace = Trace::new();
    trace.begin(Action::Select(2), 12).unwrap();
    assert_eq!(
        trace.event(invalidated(LifecycleStateV1::Unavailable, false)),
        Ok(Event::Invalidated)
    );
    assert_eq!(
        trace.event(accepted(12, CommandKindV1::SelectProfile)),
        Ok(Event::None)
    );
    assert_eq!(
        trace.event(succeeded(12, CommandKindV1::SelectProfile)),
        Ok(Event::None)
    );
    assert_eq!(
        trace.event(ready(12, ViewKindV1::Lifecycle)),
        Ok(Event::None)
    );
    trace.phase = Phase::Available;
    assert_eq!(
        trace.event(available(12, ViewKindV1::Lifecycle)),
        Ok(Event::None)
    );
    trace.phase = Phase::Receipt;
    assert_eq!(
        trace.event(receipt(ControlDispositionV1::Applied)),
        Ok(Event::Finished)
    );
}

#[test]
fn wrong_request_kind_order_and_terminal_shape_are_rejected_without_progress() {
    let mut trace = Trace::new();
    trace.begin(Action::Select(1), 17).unwrap();
    rejects_without_change(&mut trace, accepted(16, CommandKindV1::SelectProfile));
    rejects_without_change(&mut trace, accepted(17, CommandKindV1::ListProfiles));
    rejects_without_change(
        &mut trace,
        rejected(16, CommandKindV1::SelectProfile, RefusalV1::Busy),
    );
    rejects_without_change(
        &mut trace,
        rejected(17, CommandKindV1::ListProfiles, RefusalV1::Busy),
    );
    rejects_without_change(
        &mut trace,
        rejected(17, CommandKindV1::SelectProfile, RefusalV1::Invalid),
    );
    rejects_without_change(&mut trace, succeeded(17, CommandKindV1::SelectProfile));
    rejects_without_change(&mut trace, ready(17, ViewKindV1::Lifecycle));
    trace
        .event(accepted(17, CommandKindV1::SelectProfile))
        .unwrap();
    rejects_without_change(
        &mut trace,
        PeerRequestEventV1::Terminal {
            request_number: 16,
            command: CommandKindV1::SelectProfile,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        },
    );
    rejects_without_change(
        &mut trace,
        PeerRequestEventV1::Terminal {
            request_number: 17,
            command: CommandKindV1::ListProfiles,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        },
    );
    rejects_without_change(
        &mut trace,
        PeerRequestEventV1::Terminal {
            request_number: 17,
            command: CommandKindV1::SelectProfile,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::Committed,
            refusal: None,
        },
    );
    rejects_without_change(
        &mut trace,
        PeerRequestEventV1::Terminal {
            request_number: 17,
            command: CommandKindV1::SelectProfile,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: Some(RefusalV1::Busy),
        },
    );
    trace
        .event(succeeded(17, CommandKindV1::SelectProfile))
        .unwrap();
    rejects_without_change(&mut trace, succeeded(17, CommandKindV1::SelectProfile));
    rejects_without_change(&mut trace, ready(17, ViewKindV1::ProfileList));
    rejects_without_change(&mut trace, available(17, ViewKindV1::Lifecycle));
}

#[test]
fn selection_invalidations_require_single_exact_shape() {
    let mut list = Trace::new();
    list.begin(Action::List, 2).unwrap();
    rejects_without_change(&mut list, invalidated(LifecycleStateV1::Unavailable, false));

    let mut select = Trace::new();
    select.begin(Action::Select(4), 3).unwrap();
    rejects_without_change(&mut select, invalidated(LifecycleStateV1::Locked, false));
    rejects_without_change(
        &mut select,
        invalidated(LifecycleStateV1::Unavailable, true),
    );
    assert_eq!(
        select.event(invalidated(LifecycleStateV1::Unavailable, false)),
        Ok(Event::Invalidated)
    );
    rejects_without_change(
        &mut select,
        invalidated(LifecycleStateV1::Unavailable, false),
    );
    for phase in [Phase::Read, Phase::Retire, Phase::Receipt, Phase::Idle] {
        let mut late = Trace {
            phase,
            action: Action::Select(1),
            number: 3,
            refusal: None,
            invalidated: false,
        };
        rejects_without_change(&mut late, invalidated(LifecycleStateV1::Unavailable, false));
    }
}

#[test]
fn recoverable_rejection_and_refused_terminal_have_distinct_retirement_paths() {
    for refusal in [
        RefusalV1::Busy,
        RefusalV1::Stale,
        RefusalV1::Unavailable,
        RefusalV1::Expired,
    ] {
        let mut pre_admission = Trace::new();
        pre_admission.begin(Action::List, 5).unwrap();
        assert_eq!(
            pre_admission.event(rejected(5, CommandKindV1::ListProfiles, refusal)),
            Ok(Event::Finished)
        );
        assert_eq!(pre_admission.phase, Phase::Idle);
        assert_eq!(pre_admission.refusal, Some(refusal));

        let mut accepted_then_refused = Trace::new();
        accepted_then_refused.begin(Action::Select(1), 6).unwrap();
        accepted_then_refused
            .event(accepted(6, CommandKindV1::SelectProfile))
            .unwrap();
        assert_eq!(
            accepted_then_refused.event(refused(6, CommandKindV1::SelectProfile, refusal)),
            Ok(Event::None)
        );
        assert_eq!(accepted_then_refused.phase, Phase::Retire);
        accepted_then_refused.phase = Phase::Receipt;
        rejects_without_change(
            &mut accepted_then_refused,
            receipt(ControlDispositionV1::Refused),
        );
        rejects_without_change(
            &mut accepted_then_refused,
            receipt(ControlDispositionV1::NoCurrentTarget),
        );
        assert_eq!(
            accepted_then_refused.event(receipt(ControlDispositionV1::Applied)),
            Ok(Event::Finished)
        );
    }
}

#[test]
fn begin_refuses_zero_invalid_slots_and_concurrent_flights() {
    let mut trace = Trace::new();
    assert_eq!(trace.begin(Action::List, 0), Err(()));
    for slot in [0, 5, u8::MAX] {
        assert_eq!(trace.begin(Action::Select(slot), 1), Err(()));
    }
    assert_eq!(state(&trace), (Phase::Idle, Action::List, 0, None, false));
    trace.begin(Action::Select(1), 1).unwrap();
    assert_eq!(trace.begin(Action::List, 2), Err(()));
    assert_eq!(trace.begin(Action::Select(2), 2), Err(()));
    assert_eq!(
        state(&trace),
        (Phase::Sent, Action::Select(1), 1, None, false)
    );
}

#[test]
fn refresh_resets_completed_state_and_rejects_every_in_flight_phase_unchanged() {
    for phase in PHASES {
        let mut trace = Trace {
            phase,
            action: Action::Select(4),
            number: 29,
            refusal: Some(RefusalV1::Busy),
            invalidated: true,
        };
        let before = state(&trace);
        if phase == Phase::Idle {
            assert_eq!(trace.refresh(), Ok(()));
            assert_eq!(
                state(&trace),
                (Phase::Release, Action::List, 0, None, false)
            );
        } else {
            assert_eq!(trace.refresh(), Err(()));
            assert_eq!(state(&trace), before);
        }
    }
}

#[test]
fn begin_admits_only_exact_action_phase_pairs_and_never_mutates_a_refusal() {
    for phase in PHASES {
        for action in [
            Action::List,
            Action::Select(1),
            Action::Select(4),
            Action::Observe(1),
            Action::Unlock(1),
            Action::ObserveUnlocked(1),
            Action::Observe(4),
            Action::Unlock(4),
            Action::ObserveUnlocked(4),
            Action::Detach,
        ] {
            let mut trace = Trace {
                phase,
                action: Action::Select(2),
                number: 39,
                refusal: Some(RefusalV1::Expired),
                invalidated: true,
            };
            let before = state(&trace);
            if phase == Phase::Idle && action != Action::Detach
                || phase == Phase::Relist && action == Action::List
                || phase == Phase::DetachStart && action == Action::Detach
            {
                assert_eq!(trace.begin(action, 40), Ok(()));
                assert_eq!(state(&trace), (Phase::Sent, action, 40, None, false));
            } else {
                assert_eq!(trace.begin(action, 40), Err(()));
                assert_eq!(state(&trace), before);
            }
        }
    }
    for phase in [Phase::Idle, Phase::Relist, Phase::DetachStart] {
        for (action, number) in [
            (Action::List, 0),
            (Action::Select(1), 0),
            (Action::Observe(1), 0),
            (Action::Detach, 0),
            (Action::Select(0), 1),
            (Action::Select(5), 1),
            (Action::Select(u8::MAX), 1),
            (Action::Observe(0), 1),
            (Action::Observe(5), 1),
            (Action::Observe(u8::MAX), 1),
            (Action::Unlock(1), 0),
            (Action::Unlock(0), 1),
            (Action::Unlock(5), 1),
            (Action::Unlock(u8::MAX), 1),
            (Action::ObserveUnlocked(1), 0),
            (Action::ObserveUnlocked(0), 1),
            (Action::ObserveUnlocked(5), 1),
            (Action::ObserveUnlocked(u8::MAX), 1),
        ] {
            let mut trace = Trace::new();
            trace.phase = phase;
            let before = state(&trace);
            assert_eq!(trace.begin(action, number), Err(()));
            assert_eq!(state(&trace), before);
        }
    }
}

#[test]
fn observe_trace_requires_locked_installation_then_exact_read_and_ack() {
    let mut trace = Trace::new();
    trace.begin(Action::Observe(2), 77).unwrap();
    assert_eq!(
        trace.event(accepted(77, CommandKindV1::ObserveLifecycle)),
        Ok(Event::None)
    );
    assert_eq!(
        trace.event(succeeded(77, CommandKindV1::ObserveLifecycle)),
        Ok(Event::None)
    );
    assert_eq!(
        trace.event(ready(77, ViewKindV1::LifecycleSubscription)),
        Ok(Event::None)
    );
    // The peer's initial subscription delivery is projected as Installed,
    // not as an ordinary Available view event.
    trace.phase = Phase::Available;
    rejects_without_change(&mut trace, installed(77, LifecycleStateV1::Unlocked));
    rejects_without_change(&mut trace, installed(76, LifecycleStateV1::Locked));
    rejects_without_change(&mut trace, available(77, ViewKindV1::LifecycleSubscription));
    assert_eq!(
        trace.event(installed(77, LifecycleStateV1::Locked)),
        Ok(Event::None)
    );
    assert_eq!(trace.phase, Phase::Read);
    assert!(trace.fixed_view(&UntrustedViewV1::LifecycleSubscription {
        subscription_token: &[9; 16],
        state: LifecycleStateV1::Locked,
    }));
    trace.phase = Phase::Receipt;
    assert_eq!(
        trace.event(receipt(ControlDispositionV1::Applied)),
        Ok(Event::Finished)
    );
    assert_eq!(trace.phase, Phase::Idle);
    rejects_without_change(&mut trace, installed(77, LifecycleStateV1::Locked));
}

#[test]
fn observation_installation_label_does_not_claim_a_fresh_locked_snapshot() {
    for ordinal in 1..=4 {
        let installed = Status::Watching(ordinal).label();
        assert!(installed.contains("Lifecycle observation installed."));
        assert!(!installed.contains("locked"));
        assert!(!installed.contains("snapshot received"));
        let snapshot = Status::Selected(ordinal).label();
        assert!(snapshot.contains("locked. Lifecycle snapshot received."));
        for label in [installed, snapshot, Status::ObservationUnavailable.label()] {
            assert!(label.ends_with("Private actions unavailable."));
        }
    }
    for ordinal in [0, 5, u8::MAX] {
        assert_eq!(
            Status::Watching(ordinal).label(),
            Status::Unavailable.label()
        );
        assert_eq!(
            Status::Selected(ordinal).label(),
            Status::Unavailable.label()
        );
    }
}

#[test]
fn observe_refusal_cannot_leave_a_recoverable_installation() {
    for refusal in [
        RefusalV1::Busy,
        RefusalV1::Stale,
        RefusalV1::Unavailable,
        RefusalV1::Expired,
    ] {
        let mut trace = Trace::new();
        trace.begin(Action::Observe(1), 77).unwrap();
        rejects_without_change(
            &mut trace,
            rejected(77, CommandKindV1::ObserveLifecycle, refusal),
        );
        trace
            .event(accepted(77, CommandKindV1::ObserveLifecycle))
            .unwrap();
        rejects_without_change(
            &mut trace,
            refused(77, CommandKindV1::ObserveLifecycle, refusal),
        );
    }
}

#[test]
fn release_invalidation_requires_exact_waiting_phase_state_and_nonterminal_shape() {
    for phase in PHASES {
        for lifecycle in [
            LifecycleStateV1::Locked,
            LifecycleStateV1::Unlocking,
            LifecycleStateV1::Unlocked,
            LifecycleStateV1::Unavailable,
            LifecycleStateV1::Fenced,
        ] {
            for terminal in [false, true] {
                let mut trace = Trace::new();
                trace.phase = phase;
                if phase == Phase::ReleaseReceipt
                    && lifecycle == LifecycleStateV1::Unavailable
                    && !terminal
                {
                    assert_eq!(
                        trace.event(invalidated(lifecycle, terminal)),
                        Ok(Event::Invalidated)
                    );
                    assert_eq!(state(&trace), (phase, Action::List, 0, None, true));
                    rejects_without_change(&mut trace, invalidated(lifecycle, terminal));
                } else {
                    rejects_without_change(&mut trace, invalidated(lifecycle, terminal));
                }
            }
        }
    }
    for action in [
        Action::Select(1),
        Action::Select(4),
        Action::Observe(1),
        Action::Unlock(1),
        Action::ObserveUnlocked(1),
        Action::Observe(4),
        Action::Unlock(4),
        Action::ObserveUnlocked(4),
        Action::Detach,
    ] {
        let mut trace = awaiting_release();
        trace.action = action;
        rejects_without_change(
            &mut trace,
            invalidated(LifecycleStateV1::Unavailable, false),
        );
    }
}

#[test]
fn release_receipt_disposition_requires_the_matching_invalidation_history() {
    for seen_invalidation in [false, true] {
        for disposition in [
            ControlDispositionV1::Applied,
            ControlDispositionV1::NoCurrentTarget,
            ControlDispositionV1::Refused,
        ] {
            let mut trace = awaiting_release();
            if seen_invalidation {
                trace
                    .event(invalidated(LifecycleStateV1::Unavailable, false))
                    .unwrap();
            }
            let event = release_receipt(51, ReferenceKindV1::Profile, disposition);
            if matches!(
                (disposition, seen_invalidation),
                (ControlDispositionV1::Applied, true)
                    | (ControlDispositionV1::NoCurrentTarget, false)
            ) {
                assert_eq!(trace.event(event), Ok(Event::Released));
                assert_eq!(
                    state(&trace),
                    (Phase::Release, Action::List, 0, None, false)
                );
                rejects_without_change(
                    &mut trace,
                    release_receipt(51, ReferenceKindV1::Profile, disposition),
                );
            } else {
                rejects_without_change(&mut trace, event);
            }
        }
    }
}

#[test]
fn release_receipt_rejects_zero_and_every_nonprofile_kind_unchanged() {
    for seen_invalidation in [false, true] {
        let mut trace = awaiting_release();
        let disposition = if seen_invalidation {
            trace
                .event(invalidated(LifecycleStateV1::Unavailable, false))
                .unwrap();
            ControlDispositionV1::Applied
        } else {
            ControlDispositionV1::NoCurrentTarget
        };
        rejects_without_change(
            &mut trace,
            release_receipt(0, ReferenceKindV1::Profile, disposition),
        );
        for kind in [
            ReferenceKindV1::Contact,
            ReferenceKindV1::Conversation,
            ReferenceKindV1::Cursor,
            ReferenceKindV1::Draft,
            ReferenceKindV1::Operation,
            ReferenceKindV1::Request,
            ReferenceKindV1::Intent,
            ReferenceKindV1::HistoryCandidate,
            ReferenceKindV1::RecoveryCandidate,
            ReferenceKindV1::Range,
            ReferenceKindV1::Device,
            ReferenceKindV1::OwnedEvent,
        ] {
            rejects_without_change(&mut trace, release_receipt(52, kind, disposition));
        }
        assert_eq!(
            trace.event(release_receipt(52, ReferenceKindV1::Profile, disposition)),
            Ok(Event::Released)
        );
    }
}

#[test]
fn release_receipts_cannot_advance_other_phases_or_selection() {
    for phase in PHASES {
        for action in [
            Action::List,
            Action::Select(1),
            Action::Observe(1),
            Action::Unlock(1),
            Action::ObserveUnlocked(1),
            Action::Detach,
        ] {
            if phase == Phase::ReleaseReceipt && action == Action::List {
                continue;
            }
            for seen_invalidation in [false, true] {
                let mut trace = Trace {
                    phase,
                    action,
                    number: 61,
                    refusal: Some(RefusalV1::Stale),
                    invalidated: seen_invalidation,
                };
                let disposition = if seen_invalidation {
                    ControlDispositionV1::Applied
                } else {
                    ControlDispositionV1::NoCurrentTarget
                };
                rejects_without_change(
                    &mut trace,
                    release_receipt(62, ReferenceKindV1::Profile, disposition),
                );
            }
        }
    }
}

#[test]
fn release_and_relist_reject_request_view_and_terminal_receipt_events() {
    for phase in [Phase::Release, Phase::ReleaseReceipt, Phase::Relist] {
        for seen_invalidation in [false, true] {
            let mut trace = Trace {
                phase,
                action: Action::List,
                number: 71,
                refusal: None,
                invalidated: seen_invalidation,
            };
            for event in [
                accepted(71, CommandKindV1::ListProfiles),
                succeeded(71, CommandKindV1::ListProfiles),
                rejected(71, CommandKindV1::ListProfiles, RefusalV1::Busy),
                refused(71, CommandKindV1::ListProfiles, RefusalV1::Stale),
                ready(71, ViewKindV1::ProfileList),
                available(71, ViewKindV1::ProfileList),
                receipt(ControlDispositionV1::Applied),
                receipt(ControlDispositionV1::NoCurrentTarget),
                receipt(ControlDispositionV1::Refused),
            ] {
                rejects_without_change(&mut trace, event);
            }
        }
    }
}

#[test]
fn repeated_four_reference_release_cycles_reset_history_before_relisting() {
    let mut trace = Trace::new();
    for cycle in 0..3_u64 {
        trace.refresh().unwrap();
        for slot in 0..4_u64 {
            assert_eq!(
                state(&trace),
                (Phase::Release, Action::List, 0, None, false)
            );
            let before = state(&trace);
            assert_eq!(trace.begin(Action::List, cycle + 1), Err(()));
            assert_eq!(trace.refresh(), Err(()));
            assert_eq!(state(&trace), before);

            // Each slot models successful admission of one of four reference
            // releases; no real reference lookup or transport is exercised.
            trace.phase = Phase::ReleaseReceipt;
            let before = state(&trace);
            assert_eq!(trace.begin(Action::Select(1), cycle + 1), Err(()));
            assert_eq!(trace.refresh(), Err(()));
            assert_eq!(state(&trace), before);
            let disposition = if (cycle + slot).is_multiple_of(2) {
                assert_eq!(
                    trace.event(invalidated(LifecycleStateV1::Unavailable, false)),
                    Ok(Event::Invalidated)
                );
                ControlDispositionV1::Applied
            } else {
                ControlDispositionV1::NoCurrentTarget
            };
            assert_eq!(
                trace.event(release_receipt(
                    80 + cycle * 4 + slot,
                    ReferenceKindV1::Profile,
                    disposition,
                )),
                Ok(Event::Released)
            );
            assert_eq!(
                state(&trace),
                (Phase::Release, Action::List, 0, None, false)
            );
        }

        // Model exhaustion of the four local retiring slots, then successful
        // ListProfiles, consume/read, and terminal-ACK admission separately.
        trace.phase = Phase::Relist;
        let number = cycle + 1;
        trace.begin(Action::List, number).unwrap();
        assert_eq!(
            trace.event(accepted(number, CommandKindV1::ListProfiles)),
            Ok(Event::None)
        );
        assert_eq!(
            trace.event(succeeded(number, CommandKindV1::ListProfiles)),
            Ok(Event::None)
        );
        assert_eq!(
            trace.event(ready(number, ViewKindV1::ProfileList)),
            Ok(Event::None)
        );
        assert_eq!(trace.phase, Phase::Consume);
        trace.phase = Phase::Available;
        assert_eq!(
            trace.event(available(number, ViewKindV1::ProfileList)),
            Ok(Event::None)
        );
        assert_eq!(trace.phase, Phase::Read);
        trace.phase = Phase::Receipt;
        assert_eq!(
            trace.event(receipt(ControlDispositionV1::Applied)),
            Ok(Event::Finished)
        );
        assert_eq!(
            state(&trace),
            (Phase::Idle, Action::List, number, None, false)
        );
    }
}

fn sent_detach(number: u64) -> Trace {
    let mut trace = Trace::new();
    trace.detach().unwrap();
    trace.begin(Action::Detach, number).unwrap();
    trace
}

#[test]
fn detach_intent_resets_idle_state_and_latches_before_command_admission() {
    assert_eq!(Action::Detach.command(), CommandKindV1::Detach);
    assert_eq!(Action::Detach.view(), ViewKindV1::Detached);
    for phase in PHASES {
        let mut trace = Trace {
            phase,
            action: Action::Select(4),
            number: 91,
            refusal: Some(RefusalV1::Busy),
            invalidated: true,
        };
        let before = state(&trace);
        if phase == Phase::Idle {
            assert_eq!(trace.detach(), Ok(()));
            assert_eq!(
                state(&trace),
                (Phase::DetachStart, Action::Detach, 0, None, false)
            );
            let latched = state(&trace);
            assert_eq!(trace.detach(), Err(()));
            assert_eq!(trace.refresh(), Err(()));
            for action in [
                Action::List,
                Action::Select(1),
                Action::Select(4),
                Action::Observe(1),
                Action::Unlock(1),
                Action::ObserveUnlocked(1),
                Action::Observe(4),
                Action::Unlock(4),
                Action::ObserveUnlocked(4),
            ] {
                assert_eq!(trace.begin(action, 92), Err(()));
                assert_eq!(state(&trace), latched);
            }
            assert_eq!(trace.begin(Action::Detach, 0), Err(()));
            assert_eq!(state(&trace), latched);
            assert_eq!(trace.begin(Action::Detach, 92), Ok(()));
            assert_eq!(
                state(&trace),
                (Phase::Sent, Action::Detach, 92, None, false)
            );
        } else {
            assert_eq!(trace.detach(), Err(()));
            assert_eq!(state(&trace), before);
        }
    }
    let mut trace = Trace::new();
    let before = state(&trace);
    assert_eq!(trace.begin(Action::Detach, 93), Err(()));
    assert_eq!(state(&trace), before);
}

#[test]
fn detach_invalidation_requires_one_exact_nonterminal_unavailable_in_flight() {
    for phase in PHASES {
        for lifecycle in [
            LifecycleStateV1::Locked,
            LifecycleStateV1::Unlocking,
            LifecycleStateV1::Unlocked,
            LifecycleStateV1::Unavailable,
            LifecycleStateV1::Fenced,
        ] {
            for terminal in [false, true] {
                let mut trace = sent_detach(94);
                trace.phase = phase; // Private state-matrix fixture only.
                if matches!(
                    phase,
                    Phase::Sent
                        | Phase::Accepted
                        | Phase::Terminal
                        | Phase::Consume
                        | Phase::Available
                ) && lifecycle == LifecycleStateV1::Unavailable
                    && !terminal
                {
                    assert_eq!(
                        trace.event(invalidated(lifecycle, terminal)),
                        Ok(Event::Invalidated)
                    );
                    assert_eq!(state(&trace), (phase, Action::Detach, 94, None, true));
                    rejects_without_change(&mut trace, invalidated(lifecycle, terminal));
                } else {
                    rejects_without_change(&mut trace, invalidated(lifecycle, terminal));
                }
            }
        }
    }
}

#[test]
fn detach_rejections_and_refused_terminals_never_recover_to_idle_or_retirement() {
    for refusal in [
        RefusalV1::Unsupported,
        RefusalV1::Invalid,
        RefusalV1::Limit,
        RefusalV1::Busy,
        RefusalV1::Stale,
        RefusalV1::Closed,
        RefusalV1::Locked,
        RefusalV1::Unavailable,
        RefusalV1::Fenced,
        RefusalV1::NotAuthorized,
        RefusalV1::Expired,
        RefusalV1::Cancelled,
        RefusalV1::Indeterminate,
    ] {
        for phase in PHASES {
            for seen_invalidation in [false, true] {
                let mut trace = sent_detach(95);
                trace.phase = phase;
                trace.invalidated = seen_invalidation;
                rejects_without_change(&mut trace, rejected(95, CommandKindV1::Detach, refusal));
                rejects_without_change(&mut trace, refused(95, CommandKindV1::Detach, refusal));
            }
        }
    }
}

#[test]
fn detach_success_requires_matching_request_view_and_terminal_shape() {
    let mut trace = sent_detach(96);
    rejects_without_change(&mut trace, accepted(95, CommandKindV1::Detach));
    rejects_without_change(&mut trace, accepted(96, CommandKindV1::SelectProfile));
    rejects_without_change(&mut trace, succeeded(96, CommandKindV1::Detach));
    rejects_without_change(&mut trace, ready(96, ViewKindV1::Detached));
    rejects_without_change(&mut trace, receipt(ControlDispositionV1::Applied));
    trace.event(accepted(96, CommandKindV1::Detach)).unwrap();
    rejects_without_change(&mut trace, accepted(96, CommandKindV1::Detach));
    rejects_without_change(&mut trace, succeeded(95, CommandKindV1::Detach));
    rejects_without_change(&mut trace, succeeded(96, CommandKindV1::ListProfiles));
    for effect in [
        EffectDispositionV1::NotApplied,
        EffectDispositionV1::Committed,
        EffectDispositionV1::Indeterminate,
    ] {
        rejects_without_change(
            &mut trace,
            PeerRequestEventV1::Terminal {
                request_number: 96,
                command: CommandKindV1::Detach,
                completion: CompletionV1::Succeeded,
                effect,
                refusal: None,
            },
        );
    }
    rejects_without_change(
        &mut trace,
        PeerRequestEventV1::Terminal {
            request_number: 96,
            command: CommandKindV1::Detach,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: Some(RefusalV1::Busy),
        },
    );
    trace.event(succeeded(96, CommandKindV1::Detach)).unwrap();
    rejects_without_change(&mut trace, succeeded(96, CommandKindV1::Detach));
    rejects_without_change(&mut trace, ready(95, ViewKindV1::Detached));
    rejects_without_change(&mut trace, ready(96, ViewKindV1::Lifecycle));
    rejects_without_change(&mut trace, available(96, ViewKindV1::Detached));
    trace.event(ready(96, ViewKindV1::Detached)).unwrap();
    rejects_without_change(&mut trace, ready(96, ViewKindV1::Detached));
    rejects_without_change(&mut trace, available(96, ViewKindV1::Detached));
    trace.phase = Phase::Available; // Successful local ConsumeView admission.
    rejects_without_change(&mut trace, available(95, ViewKindV1::Detached));
    rejects_without_change(&mut trace, available(96, ViewKindV1::Lifecycle));
    trace.event(available(96, ViewKindV1::Detached)).unwrap();
    assert_eq!(trace.phase, Phase::Read);
    assert!(!trace.fixed_view(&UntrustedViewV1::Detached {
        cleanup: CleanupStateV1::Unacknowledged,
    })); // The required invalidation was never observed.
}

#[test]
fn detach_read_accepts_only_exact_unacknowledged_payload_after_invalidation() {
    let rows = [];
    let payloads = [
        UntrustedViewV1::Detached {
            cleanup: CleanupStateV1::Unacknowledged,
        },
        UntrustedViewV1::Detached {
            cleanup: CleanupStateV1::Quiesced,
        },
        UntrustedViewV1::Lifecycle {
            state: LifecycleStateV1::Locked,
        },
        UntrustedViewV1::Lifecycle {
            state: LifecycleStateV1::Unlocking,
        },
        UntrustedViewV1::Lifecycle {
            state: LifecycleStateV1::Unlocked,
        },
        UntrustedViewV1::Lifecycle {
            state: LifecycleStateV1::Unavailable,
        },
        UntrustedViewV1::Lifecycle {
            state: LifecycleStateV1::Fenced,
        },
        UntrustedViewV1::LifecycleSubscription {
            state: LifecycleStateV1::Locked,
            subscription_token: &[8; 16],
        },
        UntrustedViewV1::LifecycleSubscription {
            state: LifecycleStateV1::Unlocked,
            subscription_token: &[8; 16],
        },
        UntrustedViewV1::ProfileList {
            entries: ProfileEntriesV1::new(&rows).unwrap(),
        },
    ];
    for phase in PHASES {
        for action in [
            Action::List,
            Action::Select(1),
            Action::Select(4),
            Action::Observe(1),
            Action::Unlock(1),
            Action::ObserveUnlocked(1),
            Action::Observe(4),
            Action::Unlock(4),
            Action::ObserveUnlocked(4),
            Action::Detach,
        ] {
            for seen_invalidation in [false, true] {
                let trace = Trace {
                    phase,
                    action,
                    number: 97,
                    refusal: None,
                    invalidated: seen_invalidation,
                };
                let before = state(&trace);
                for (index, view) in payloads.iter().enumerate() {
                    let expected = if matches!(action, Action::Observe(_)) {
                        phase == Phase::Read && index == 7
                    } else if matches!(action, Action::ObserveUnlocked(_)) {
                        phase == Phase::Read && index == 8
                    } else {
                        phase == Phase::Read
                            && seen_invalidation
                            && (action == Action::Detach && index == 0
                                || matches!(action, Action::Select(_)) && index == 2
                                || matches!(action, Action::Unlock(_)) && index == 4)
                    };
                    assert_eq!(trace.fixed_view(view), expected);
                    assert_eq!(state(&trace), before);
                }
            }
        }
    }
}

#[test]
fn detach_finishes_only_after_applied_receipt_and_stays_terminal() {
    for invalidation_phase in [
        Phase::Sent,
        Phase::Accepted,
        Phase::Terminal,
        Phase::Consume,
        Phase::Available,
    ] {
        let mut trace = sent_detach(98);
        for event in [
            accepted(98, CommandKindV1::Detach),
            succeeded(98, CommandKindV1::Detach),
            ready(98, ViewKindV1::Detached),
        ] {
            if trace.phase == invalidation_phase {
                assert_eq!(
                    trace.event(invalidated(LifecycleStateV1::Unavailable, false)),
                    Ok(Event::Invalidated)
                );
            }
            assert_eq!(trace.event(event), Ok(Event::None));
        }
        assert_eq!(trace.phase, Phase::Consume);
        if invalidation_phase == Phase::Consume {
            trace
                .event(invalidated(LifecycleStateV1::Unavailable, false))
                .unwrap();
        }
        trace.phase = Phase::Available; // Local ConsumeView queued, not delivery.
        if invalidation_phase == Phase::Available {
            trace
                .event(invalidated(LifecycleStateV1::Unavailable, false))
                .unwrap();
        }
        assert_eq!(
            trace.event(available(98, ViewKindV1::Detached)),
            Ok(Event::None)
        );
        assert_eq!(trace.phase, Phase::Read);
        assert!(trace.fixed_view(&UntrustedViewV1::Detached {
            cleanup: CleanupStateV1::Unacknowledged,
        }));
        for phase in [Phase::Read, Phase::Retire] {
            trace.phase = phase;
            rejects_without_change(&mut trace, receipt(ControlDispositionV1::Applied));
        }
        trace.phase = Phase::Receipt; // Queued ACK alone is not completion.
        assert_ne!(trace.phase, Phase::Detached);
        rejects_without_change(&mut trace, receipt(ControlDispositionV1::NoCurrentTarget));
        rejects_without_change(&mut trace, receipt(ControlDispositionV1::Refused));
        assert_eq!(
            trace.event(receipt(ControlDispositionV1::Applied)),
            Ok(Event::Finished)
        );
        assert_eq!(trace.phase, Phase::Detached);
        let terminal = state(&trace);
        assert_eq!(trace.detach(), Err(()));
        assert_eq!(trace.refresh(), Err(()));
        for action in [
            Action::List,
            Action::Select(1),
            Action::Select(4),
            Action::Observe(1),
            Action::Unlock(1),
            Action::ObserveUnlocked(1),
            Action::Observe(4),
            Action::Unlock(4),
            Action::ObserveUnlocked(4),
            Action::Detach,
        ] {
            assert_eq!(trace.begin(action, 99), Err(()));
            assert_eq!(state(&trace), terminal);
        }
        for event in [
            receipt(ControlDispositionV1::Applied),
            accepted(98, CommandKindV1::Detach),
            succeeded(98, CommandKindV1::Detach),
            ready(98, ViewKindV1::Detached),
            available(98, ViewKindV1::Detached),
            invalidated(LifecycleStateV1::Unavailable, false),
            release_receipt(99, ReferenceKindV1::Profile, ControlDispositionV1::Applied),
        ] {
            rejects_without_change(&mut trace, event);
        }
    }
}

const TOKENS: [[u8; 16]; 5] = [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16]];

#[test]
fn unlock_invalidations_require_exact_unlocked_state_and_original_phase() {
    assert_eq!(Action::Unlock(1).command(), CommandKindV1::Unlock);
    assert_eq!(Action::Unlock(1).view(), ViewKindV1::Lifecycle);
    for phase in PHASES {
        for lifecycle in [
            LifecycleStateV1::Locked,
            LifecycleStateV1::Unlocking,
            LifecycleStateV1::Unlocked,
            LifecycleStateV1::Unavailable,
            LifecycleStateV1::Fenced,
        ] {
            for terminal in [false, true] {
                let mut trace = Trace::new();
                trace.begin(Action::Unlock(1), 31).unwrap();
                trace.phase = phase;
                if matches!(
                    phase,
                    Phase::Sent
                        | Phase::Accepted
                        | Phase::Terminal
                        | Phase::Consume
                        | Phase::Available
                ) && lifecycle == LifecycleStateV1::Unlocked
                    && !terminal
                {
                    assert_eq!(
                        trace.event(invalidated(lifecycle, terminal)),
                        Ok(Event::Invalidated)
                    );
                    assert_eq!(trace.phase, phase);
                    rejects_without_change(&mut trace, invalidated(lifecycle, terminal));
                } else {
                    rejects_without_change(&mut trace, invalidated(lifecycle, terminal));
                }
            }
        }
    }
}

#[test]
fn unlock_success_requires_exact_request_view_and_applied_retirement() {
    let mut trace = Trace::new();
    trace.begin(Action::Unlock(2), 32).unwrap();
    rejects_without_change(&mut trace, accepted(31, CommandKindV1::Unlock));
    rejects_without_change(&mut trace, accepted(32, CommandKindV1::SelectProfile));
    rejects_without_change(&mut trace, succeeded(32, CommandKindV1::Unlock));
    trace.event(accepted(32, CommandKindV1::Unlock)).unwrap();
    trace.event(succeeded(32, CommandKindV1::Unlock)).unwrap();
    rejects_without_change(&mut trace, ready(32, ViewKindV1::LifecycleSubscription));
    trace.event(ready(32, ViewKindV1::Lifecycle)).unwrap();
    trace.phase = Phase::Available; // Local consumption admission only.
    trace.event(available(32, ViewKindV1::Lifecycle)).unwrap();
    let view = UntrustedViewV1::Lifecycle {
        state: LifecycleStateV1::Unlocked,
    };
    assert!(!trace.fixed_view(&view));
    // A missing earlier invalidation cannot be repaired after delivery.
    rejects_without_change(&mut trace, invalidated(LifecycleStateV1::Unlocked, false));
    trace.invalidated = true; // Model the separately tested earlier invalidation.
    assert!(trace.fixed_view(&view));
    for state in [
        LifecycleStateV1::Locked,
        LifecycleStateV1::Unlocking,
        LifecycleStateV1::Unavailable,
        LifecycleStateV1::Fenced,
    ] {
        assert!(!trace.fixed_view(&UntrustedViewV1::Lifecycle { state }));
    }
    for phase in [Phase::Read, Phase::Retire] {
        trace.phase = phase;
        rejects_without_change(&mut trace, receipt(ControlDispositionV1::Applied));
        let before = state(&trace);
        assert!(trace.begin(Action::ObserveUnlocked(2), 33).is_err());
        assert_eq!(state(&trace), before);
    }
    trace.phase = Phase::Receipt;
    rejects_without_change(&mut trace, receipt(ControlDispositionV1::NoCurrentTarget));
    rejects_without_change(&mut trace, receipt(ControlDispositionV1::Refused));
    assert_eq!(
        trace.event(receipt(ControlDispositionV1::Applied)),
        Ok(Event::Finished)
    );
    assert_eq!(trace.phase, Phase::Idle);
    trace.begin(Action::ObserveUnlocked(2), 33).unwrap();
}

#[test]
fn unlocked_observation_requires_matching_installation_and_historical_label() {
    for action in [Action::Observe(2), Action::ObserveUnlocked(2)] {
        let expected = action.observation_state().unwrap();
        let mut trace = Trace::new();
        trace.begin(action, 34).unwrap();
        trace
            .event(accepted(34, CommandKindV1::ObserveLifecycle))
            .unwrap();
        trace
            .event(succeeded(34, CommandKindV1::ObserveLifecycle))
            .unwrap();
        trace
            .event(ready(34, ViewKindV1::LifecycleSubscription))
            .unwrap();
        trace.phase = Phase::Available;
        for state in [
            LifecycleStateV1::Locked,
            LifecycleStateV1::Unlocking,
            LifecycleStateV1::Unlocked,
            LifecycleStateV1::Unavailable,
            LifecycleStateV1::Fenced,
        ] {
            if state != expected {
                rejects_without_change(&mut trace, installed(34, state));
            }
        }
        rejects_without_change(&mut trace, installed(33, expected));
        trace.event(installed(34, expected)).unwrap();
        for state in [
            LifecycleStateV1::Locked,
            LifecycleStateV1::Unlocking,
            LifecycleStateV1::Unlocked,
            LifecycleStateV1::Unavailable,
            LifecycleStateV1::Fenced,
        ] {
            assert_eq!(
                trace.fixed_view(&UntrustedViewV1::LifecycleSubscription {
                    subscription_token: &[8; 16],
                    state
                }),
                state == expected
            );
        }
    }
    for ordinal in 1..=4 {
        let label = Status::WatchingUnlocked(ordinal).label();
        assert!(label.contains("unlock completed"));
        assert!(label.contains("observation installed"));
        assert!(!label.contains("unlocked"));
        assert!(!label.contains("snapshot received"));
        assert!(
            Status::Unlocked(ordinal)
                .label()
                .contains("unlocked. Lifecycle snapshot received")
        );
    }
}

#[test]
fn lock_requires_one_unavailable_invalidation_then_exact_locked_view_and_ack() {
    assert_eq!(Action::Lock(1).command(), CommandKindV1::Lock);
    assert_eq!(Action::Lock(1).view(), ViewKindV1::LockStatus);
    for early_invalidation in [false, true] {
        let mut trace = Trace::new();
        trace.begin(Action::Lock(1), 37).unwrap();
        rejects_without_change(&mut trace, accepted(36, CommandKindV1::Lock));
        rejects_without_change(&mut trace, accepted(37, CommandKindV1::Unlock));
        rejects_without_change(&mut trace, succeeded(37, CommandKindV1::Lock));
        if early_invalidation {
            trace
                .event(invalidated(LifecycleStateV1::Unavailable, false))
                .unwrap();
        }
        trace.event(accepted(37, CommandKindV1::Lock)).unwrap();
        for state in [
            LifecycleStateV1::Locked,
            LifecycleStateV1::Unlocked,
            LifecycleStateV1::Unlocking,
            LifecycleStateV1::Fenced,
        ] {
            rejects_without_change(&mut trace, invalidated(state, false));
        }
        if !early_invalidation {
            trace
                .event(invalidated(LifecycleStateV1::Unavailable, false))
                .unwrap();
        }
        rejects_without_change(
            &mut trace,
            invalidated(LifecycleStateV1::Unavailable, false),
        );
        trace.event(succeeded(37, CommandKindV1::Lock)).unwrap();
        rejects_without_change(&mut trace, ready(37, ViewKindV1::Lifecycle));
        trace.event(ready(37, ViewKindV1::LockStatus)).unwrap();
        trace.phase = Phase::Available;
        trace.event(available(37, ViewKindV1::LockStatus)).unwrap();
        for state in [
            LifecycleStateV1::Locked,
            LifecycleStateV1::Unlocked,
            LifecycleStateV1::Unlocking,
            LifecycleStateV1::Unavailable,
            LifecycleStateV1::Fenced,
        ] {
            assert_eq!(
                trace.fixed_view(&UntrustedViewV1::LockStatus {
                    state,
                    cleanup: CleanupStateV1::Unacknowledged
                }),
                state == LifecycleStateV1::Locked
            );
        }
        assert!(!trace.fixed_view(&UntrustedViewV1::LockStatus {
            state: LifecycleStateV1::Locked,
            cleanup: CleanupStateV1::Quiesced,
        }));
        for phase in [Phase::Read, Phase::Retire] {
            trace.phase = phase;
            rejects_without_change(&mut trace, receipt(ControlDispositionV1::Applied));
            assert!(trace.begin(Action::Observe(1), 38).is_err());
        }
        trace.phase = Phase::Receipt;
        rejects_without_change(&mut trace, receipt(ControlDispositionV1::NoCurrentTarget));
        rejects_without_change(&mut trace, receipt(ControlDispositionV1::Refused));
        assert_eq!(
            trace.event(receipt(ControlDispositionV1::Applied)),
            Ok(Event::Finished)
        );
        trace.begin(Action::Observe(1), 38).unwrap();
    }
}

#[cfg(feature = "linux-gtk-profile-window-tests")]
#[test]
fn fixture_phase_is_only_a_fixed_label_and_does_not_advance_unlock() {
    let mut trace = Trace::new();
    assert_eq!(trace.fixture_phase(), "gtk-other");
    trace.begin(Action::Unlock(1), 37).unwrap();
    for (phase, label) in [
        (Phase::Sent, "gtk-unlock-sent"),
        (Phase::Accepted, "gtk-unlock-accepted"),
        (Phase::Terminal, "gtk-unlock-terminal"),
        (Phase::Consume, "gtk-unlock-consume"),
        (Phase::Available, "gtk-unlock-await-view"),
        (Phase::Read, "gtk-unlock-read"),
        (Phase::Retire, "gtk-unlock-retire"),
        (Phase::Receipt, "gtk-unlock-await-ack"),
    ] {
        trace.phase = phase;
        assert_eq!(trace.fixture_phase(), label);
        assert_eq!(trace.phase, phase);
        assert_eq!(trace.number, 37);
        assert!(!trace.invalidated && trace.refusal.is_none());
    }
    trace.action = Action::ObserveUnlocked(1);
    assert_eq!(trace.fixture_phase(), "gtk-observation");
    trace.action = Action::Lock(1);
    assert_eq!(trace.fixture_phase(), "gtk-other");
}

#[test]
fn lock_refusal_and_invalid_ordinals_cannot_become_locked_success() {
    for ordinal in [0, 5, u8::MAX] {
        assert!(Trace::new().begin(Action::Lock(ordinal), 39).is_err());
    }
    for refusal in [
        RefusalV1::Busy,
        RefusalV1::Unavailable,
        RefusalV1::Expired,
        RefusalV1::Stale,
    ] {
        let mut trace = Trace::new();
        trace.begin(Action::Lock(1), 39).unwrap();
        assert_eq!(
            trace.event(rejected(39, CommandKindV1::Lock, refusal)),
            Ok(Event::Finished)
        );
        assert_eq!(trace.refusal, Some(refusal));
        trace.begin(Action::Lock(1), 40).unwrap();
        trace.event(accepted(40, CommandKindV1::Lock)).unwrap();
        trace
            .event(refused(40, CommandKindV1::Lock, refusal))
            .unwrap();
        assert_eq!(trace.phase, Phase::Retire);
        rejects_without_change(&mut trace, succeeded(40, CommandKindV1::Lock));
        rejects_without_change(&mut trace, receipt(ControlDispositionV1::Applied));
        trace.phase = Phase::Receipt;
        trace.event(receipt(ControlDispositionV1::Applied)).unwrap();
        assert_eq!(trace.refusal, Some(refusal));
    }
}

#[test]
fn unlock_refusal_requires_retirement_and_never_becomes_success() {
    for refusal in [
        RefusalV1::Busy,
        RefusalV1::Unavailable,
        RefusalV1::Expired,
        RefusalV1::Stale,
    ] {
        let mut trace = Trace::new();
        trace.begin(Action::Unlock(1), 35).unwrap();
        assert_eq!(
            trace.event(rejected(35, CommandKindV1::Unlock, refusal)),
            Ok(Event::Finished)
        );
        assert_eq!(trace.refusal, Some(refusal));
        trace.begin(Action::Unlock(1), 36).unwrap();
        trace.event(accepted(36, CommandKindV1::Unlock)).unwrap();
        trace
            .event(refused(36, CommandKindV1::Unlock, refusal))
            .unwrap();
        assert_eq!(trace.phase, Phase::Retire);
        assert_eq!(trace.refusal, Some(refusal));
        rejects_without_change(&mut trace, succeeded(36, CommandKindV1::Unlock));
        rejects_without_change(&mut trace, receipt(ControlDispositionV1::Applied));
        trace.phase = Phase::Receipt;
        trace.event(receipt(ControlDispositionV1::Applied)).unwrap();
        assert_eq!(trace.refusal, Some(refusal));
    }
}

fn entry(index: usize, ordinal: u8, kind: ReferenceKindV1) -> ProfileEntryV1<'static> {
    ProfileEntryV1 {
        profile: UntrustedReferenceV1::new(kind, &TOKENS[index]).unwrap(),
        ordinal,
    }
}

#[test]
fn names_read_accepts_empty_and_sparse_bounded_profile_lists() {
    let empty_rows = [];
    let empty_entries = ProfileEntriesV1::new(&empty_rows).unwrap();
    let empty_view = UntrustedViewV1::ProfileList {
        entries: empty_entries,
    };
    let empty = Names::read(&empty_view).unwrap();
    assert_eq!(empty.0, [None; 4]);

    let rows = [
        entry(0, 1, ReferenceKindV1::Profile),
        entry(1, 3, ReferenceKindV1::Profile),
        entry(2, 4, ReferenceKindV1::Profile),
    ];
    let entries = ProfileEntriesV1::new(&rows).unwrap();
    let view = UntrustedViewV1::ProfileList { entries };
    let mut names = Names::read(&view).unwrap();
    assert_eq!(names.0[0], Some(TOKENS[0]));
    assert_eq!(names.0[1], None);
    assert_eq!(names.0[2], Some(TOKENS[1]));
    assert_eq!(names.0[3], Some(TOKENS[2]));
    names.clear();
    assert_eq!(names.0, [None; 4]);
}

#[test]
fn profile_entry_contract_and_names_reject_invalid_shapes() {
    let lifecycle = UntrustedViewV1::Lifecycle {
        state: LifecycleStateV1::Locked,
    };
    assert!(Names::read(&lifecycle).is_err());
    assert!(UntrustedReferenceV1::new(ReferenceKindV1::Profile, &[0; 16]).is_err());

    let too_many = [
        entry(0, 1, ReferenceKindV1::Profile),
        entry(1, 2, ReferenceKindV1::Profile),
        entry(2, 3, ReferenceKindV1::Profile),
        entry(3, 4, ReferenceKindV1::Profile),
        entry(4, 4, ReferenceKindV1::Profile),
    ];
    assert!(ProfileEntriesV1::new(&too_many).is_err());
    let wrong_kind = [entry(0, 1, ReferenceKindV1::Conversation)];
    assert!(ProfileEntriesV1::new(&wrong_kind).is_err());
    let unordered = [
        entry(0, 2, ReferenceKindV1::Profile),
        entry(1, 1, ReferenceKindV1::Profile),
    ];
    assert!(ProfileEntriesV1::new(&unordered).is_err());
    let duplicate_name = [
        entry(0, 1, ReferenceKindV1::Profile),
        entry(0, 2, ReferenceKindV1::Profile),
    ];
    assert!(ProfileEntriesV1::new(&duplicate_name).is_err());
    for ordinal in [0, 5, u8::MAX] {
        let rows = [entry(0, ordinal, ReferenceKindV1::Profile)];
        assert!(ProfileEntriesV1::new(&rows).is_err());
    }
}
