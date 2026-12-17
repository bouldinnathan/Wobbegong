//! Synthetic lifecycle-observation state tests; no GTK, native service, or authority.
use super::*;
use contract::response::{
    ControlDispositionV1, LifecycleStateV1, ObservationEndReasonV1, RefusalV1, UntrustedViewV1,
};
use session::{PeerObservationEventV1, ViewControlResultV1};

const INSTALL: u64 = 17;

fn installed(observation: &mut Observation) {
    observation.arm(INSTALL).unwrap();
    observation
        .installed(INSTALL, LifecycleStateV1::Locked)
        .unwrap();
}

fn ready(number: u64, sequence: u64) -> PeerObservationEventV1 {
    PeerObservationEventV1::Ready {
        installation_request_number: number,
        sequence,
    }
}

fn available(number: u64, sequence: u64) -> PeerObservationEventV1 {
    PeerObservationEventV1::Available {
        installation_request_number: number,
        sequence,
    }
}

fn unavailable(number: u64, sequence: u64) -> PeerObservationEventV1 {
    PeerObservationEventV1::Unavailable {
        installation_request_number: number,
        sequence,
        refusal: RefusalV1::Unavailable,
    }
}

fn stopped(number: u64, sequence: u64) -> PeerObservationEventV1 {
    PeerObservationEventV1::Ended {
        installation_request_number: number,
        sequence,
        reason: ObservationEndReasonV1::Stopped,
    }
}

#[test]
fn arm_and_install_require_one_stable_selected_profile() {
    let mut observation = Observation::new();
    assert!(observation.arm(0).is_err());
    assert!(observation.arm(INSTALL).is_ok());
    assert!(observation.arm(INSTALL + 1).is_err());
    assert!(
        observation
            .installed(INSTALL, LifecycleStateV1::Unlocking)
            .is_err()
    );
    assert!(
        observation
            .installed(INSTALL + 1, LifecycleStateV1::Locked)
            .is_err()
    );
    assert!(
        observation
            .installed(INSTALL, LifecycleStateV1::Locked)
            .is_ok()
    );
    assert!(observation.live());
    for state in [LifecycleStateV1::Locked, LifecycleStateV1::Unlocked] {
        let mut value = Observation::new();
        value.arm(INSTALL).unwrap();
        for invalid in [
            LifecycleStateV1::Unlocking,
            LifecycleStateV1::Unavailable,
            LifecycleStateV1::Fenced,
        ] {
            let before = value;
            assert!(value.installed(INSTALL, invalid).is_err());
            assert_eq!(value, before);
        }
        value.installed(INSTALL, state).unwrap();
        let before = value;
        assert!(value.installed(INSTALL, state).is_err());
        assert_eq!(value, before);
    }
}

#[test]
fn successful_install_read_refresh_and_stop_order_is_exact() {
    let mut observation = Observation::new();
    installed(&mut observation);

    assert_eq!(
        observation.event(ready(INSTALL, 2)),
        Ok(Change::Unavailable)
    );
    assert_eq!(observation.phase, Phase::Consume);
    observation.consumed(ViewControlResultV1::Queued).unwrap();
    assert_eq!(observation.event(available(INSTALL, 2)), Ok(Change::None));
    assert_eq!(
        observation.read(Some(Ok(Snapshot::Locked))),
        Ok(Some(Snapshot::Locked))
    );

    assert!(observation.stop().is_ok());
    observation.stopped(ViewControlResultV1::Queued).unwrap();
    assert!(observation.event(stopped(INSTALL, 3)).is_ok());
    assert!(observation.empty());
    assert!(observation.arm(INSTALL + 1).is_ok());
}

#[test]
fn updates_supersede_late_available_and_unavailable_without_resurrection() {
    let mut observation = Observation::new();
    installed(&mut observation);
    assert_eq!(
        observation.event(ready(INSTALL, 2)),
        Ok(Change::Unavailable)
    );
    observation.consumed(ViewControlResultV1::Queued).unwrap();
    assert_eq!(
        observation.event(ready(INSTALL, 3)),
        Ok(Change::Unavailable)
    );
    assert_eq!(observation.event(available(INSTALL, 2)), Ok(Change::None));
    assert_eq!(observation.event(unavailable(INSTALL, 2)), Ok(Change::None));
    observation.consumed(ViewControlResultV1::Queued).unwrap();
    assert_eq!(observation.event(available(INSTALL, 3)), Ok(Change::None));
    assert_eq!(
        observation.read(Some(Ok(Snapshot::Locked))),
        Ok(Some(Snapshot::Locked))
    );
}

#[test]
fn invalid_events_and_stop_backpressure_leave_state_unchanged() {
    let mut observation = Observation::new();
    installed(&mut observation);
    assert!(observation.event(ready(INSTALL + 1, 2)).is_err());
    assert!(observation.event(available(INSTALL, 2)).is_err());
    assert!(
        observation
            .event(PeerObservationEventV1::StopReceipt {
                installation_request_number: INSTALL,
                disposition: ControlDispositionV1::NoCurrentTarget,
            })
            .is_err()
    );
    assert!(observation.stop().is_ok());
    let before = observation;
    observation
        .stopped(ViewControlResultV1::Backpressure)
        .unwrap();
    assert_eq!(observation, before);
    assert!(observation.event(ready(INSTALL, 2)).is_ok());
}

#[test]
fn missing_target_receipt_is_not_end_and_only_stopped_end_resets() {
    let mut observation = Observation::new();
    installed(&mut observation);
    assert!(observation.stop().is_ok());
    observation.stopped(ViewControlResultV1::Queued).unwrap();
    assert!(
        observation
            .event(PeerObservationEventV1::StopReceipt {
                installation_request_number: INSTALL,
                disposition: ControlDispositionV1::NoCurrentTarget,
            })
            .is_err()
    );
    assert!(!observation.empty());
    assert!(
        observation
            .event(PeerObservationEventV1::Ended {
                installation_request_number: INSTALL,
                sequence: 2,
                reason: ObservationEndReasonV1::AuthorizationLost,
            })
            .is_err()
    );
    assert!(observation.event(stopped(INSTALL, 2)).is_ok());
    assert!(observation.empty());
}

#[test]
fn spontaneous_wrong_end_and_post_end_events_fail_closed() {
    let mut observation = Observation::new();
    assert!(observation.event(stopped(INSTALL, 2)).is_err());
    installed(&mut observation);
    assert!(
        observation
            .event(PeerObservationEventV1::Ended {
                installation_request_number: INSTALL,
                sequence: 2,
                reason: ObservationEndReasonV1::Stopped,
            })
            .is_err()
    );
    observation.stop().unwrap();
    observation.stopped(ViewControlResultV1::Queued).unwrap();
    observation.event(stopped(INSTALL, 2)).unwrap();
    assert!(observation.event(ready(INSTALL, 3)).is_err());
    assert!(observation.event(unavailable(INSTALL, 3)).is_err());
}

#[test]
fn fixed_view_accepts_only_stable_nonterminal_observation() {
    let locked = UntrustedViewV1::LifecycleObservation {
        state: LifecycleStateV1::Locked,
        terminal: false,
    };
    assert_eq!(Observation::fixed_view(&locked), Ok(Snapshot::Locked));
    assert_eq!(
        Observation::fixed_view(&UntrustedViewV1::LifecycleObservation {
            state: LifecycleStateV1::Unlocked,
            terminal: false,
        }),
        Ok(Snapshot::Unlocked)
    );
    for state in [
        LifecycleStateV1::Unlocking,
        LifecycleStateV1::Unavailable,
        LifecycleStateV1::Fenced,
    ] {
        assert!(
            Observation::fixed_view(&UntrustedViewV1::LifecycleObservation {
                state,
                terminal: false,
            })
            .is_err()
        );
    }
    assert!(
        Observation::fixed_view(&UntrustedViewV1::LifecycleSubscription {
            subscription_token: &[1; 16],
            state: LifecycleStateV1::Locked,
        })
        .is_err()
    );
    assert!(
        Observation::fixed_view(&UntrustedViewV1::LifecycleObservation {
            state: LifecycleStateV1::Locked,
            terminal: true,
        })
        .is_err()
    );
    assert!(
        Observation::fixed_view(&UntrustedViewV1::Lifecycle {
            state: LifecycleStateV1::Locked,
        })
        .is_err()
    );
    assert!(
        Observation::fixed_view(&UntrustedViewV1::LifecycleObservation {
            state: LifecycleStateV1::Unlocked,
            terminal: true,
        })
        .is_err()
    );
}

#[test]
fn fresh_unlocked_projection_expires_and_cannot_survive_reinstallation() {
    let mut value = Observation::new();
    value.arm(INSTALL).unwrap();
    value
        .installed(INSTALL, LifecycleStateV1::Unlocked)
        .unwrap();
    value.event(ready(INSTALL, 2)).unwrap();
    value.consumed(ViewControlResultV1::Queued).unwrap();
    value.event(available(INSTALL, 2)).unwrap();
    assert_eq!(
        value.read(Some(Ok(Snapshot::Unlocked))),
        Ok(Some(Snapshot::Unlocked))
    );
    assert_eq!(value.phase, Phase::Fresh);
    let before = value;
    assert_eq!(value.read(Some(Ok(Snapshot::Unavailable))), Err(()));
    assert_eq!(value, before);
    assert_eq!(value.read(None), Ok(Some(Snapshot::Unavailable)));
    assert_eq!(value.phase, Phase::Idle);
    value.stop().unwrap();
    value.stopped(ViewControlResultV1::Queued).unwrap();
    value.event(stopped(INSTALL, 3)).unwrap();
    value.arm(INSTALL + 1).unwrap();
    for after_install in [false, true] {
        if after_install {
            value
                .installed(INSTALL + 1, LifecycleStateV1::Locked)
                .unwrap();
        }
        let before = value;
        assert!(
            value
                .installed(INSTALL, LifecycleStateV1::Unlocked)
                .is_err()
        );
        for event in [
            ready(INSTALL, 4),
            available(INSTALL, 4),
            unavailable(INSTALL, 4),
            stopped(INSTALL, 4),
        ] {
            assert!(value.event(event).is_err());
            assert_eq!(value, before);
        }
    }
}

#[test]
fn invalidate_has_explicit_phase_behavior_and_never_invents_liveness() {
    for phase in [Phase::Empty, Phase::Installing] {
        let mut value = Observation {
            number: INSTALL,
            sequence: 2,
            phase,
        };
        let before = value;
        assert!(value.invalidate().is_err());
        assert_eq!(value, before);
    }
    for phase in [Phase::Idle, Phase::Available, Phase::Stop, Phase::End] {
        let mut value = Observation {
            number: INSTALL,
            sequence: 2,
            phase,
        };
        assert!(value.invalidate().is_ok());
        assert_eq!(value.phase, phase);
    }
    for phase in [Phase::Consume, Phase::Read, Phase::Fresh] {
        let mut value = Observation {
            number: INSTALL,
            sequence: 2,
            phase,
        };
        assert!(value.invalidate().is_ok());
        assert_eq!(value.phase, Phase::Idle);
    }
}

#[test]
fn consume_and_stop_results_preserve_backpressure_and_reject_wrong_phases() {
    for result in [
        ViewControlResultV1::Backpressure,
        ViewControlResultV1::NoView,
    ] {
        let mut consume = Observation {
            number: INSTALL,
            sequence: 2,
            phase: Phase::Consume,
        };
        assert_eq!(consume.consumed(result), Ok(()));
        assert_eq!(
            consume.phase,
            if result == ViewControlResultV1::NoView {
                Phase::Idle
            } else {
                Phase::Consume
            }
        );
    }
    for phase in [Phase::Empty, Phase::Idle, Phase::Available, Phase::Read] {
        let mut consume = Observation {
            number: INSTALL,
            sequence: 2,
            phase,
        };
        assert!(consume.consumed(ViewControlResultV1::Queued).is_err());
        assert_eq!(consume.phase, phase);
    }
    let mut stop = Observation {
        number: INSTALL,
        sequence: 2,
        phase: Phase::Stop,
    };
    assert_eq!(stop.stopped(ViewControlResultV1::Backpressure), Ok(()));
    assert_eq!(stop.phase, Phase::Stop);
    for phase in [Phase::Empty, Phase::Idle, Phase::Available, Phase::Read] {
        let mut value = Observation {
            number: INSTALL,
            sequence: 2,
            phase,
        };
        assert!(value.stopped(ViewControlResultV1::Queued).is_err());
        assert_eq!(value.phase, phase);
    }
    let mut no_view = Observation {
        number: INSTALL,
        sequence: 2,
        phase: Phase::Stop,
    };
    assert!(no_view.stopped(ViewControlResultV1::NoView).is_err());
    assert_eq!(no_view.phase, Phase::Stop);
}

#[test]
fn read_accepts_only_fresh_success_and_clears_on_empty_result() {
    let mut wrong = Observation {
        number: INSTALL,
        sequence: 2,
        phase: Phase::Idle,
    };
    assert!(wrong.read(Some(Ok(Snapshot::Locked))).is_err());
    assert_eq!(wrong.phase, Phase::Idle);
    let mut value = Observation {
        number: INSTALL,
        sequence: 2,
        phase: Phase::Read,
    };
    assert!(value.read(Some(Err(()))).is_err());
    assert_eq!(value.phase, Phase::Read);
    assert_eq!(value.read(None), Ok(Some(Snapshot::Unavailable)));
    assert_eq!(value.phase, Phase::Idle);
    value.phase = Phase::Read;
    assert_eq!(
        value.read(Some(Ok(Snapshot::Locked))),
        Ok(Some(Snapshot::Locked))
    );
    assert_eq!(value.phase, Phase::Fresh);
    assert_eq!(
        value.read(Some(Ok(Snapshot::Locked))),
        Ok(Some(Snapshot::Locked))
    );
    assert_eq!(value.phase, Phase::Fresh);
    let before = value;
    assert_eq!(value.read(Some(Err(()))), Err(()));
    assert_eq!(value, before);
    assert_eq!(value.read(None), Ok(Some(Snapshot::Unavailable)));
    assert_eq!(value.phase, Phase::Idle);
}

#[test]
fn invalidation_then_old_delivery_cannot_create_a_snapshot_without_a_checked_read() {
    let mut value = Observation::new();
    installed(&mut value);
    value.event(ready(INSTALL, 2)).unwrap();
    value.consumed(ViewControlResultV1::Queued).unwrap();
    value.invalidate().unwrap();
    assert_eq!(value.phase, Phase::Available);
    value.event(available(INSTALL, 2)).unwrap();
    assert_eq!(value.phase, Phase::Read);
    // The actual peer has already erased invalidated bytes. An old notification
    // is not a readable snapshot and is never taken as a substitute for borrowing.
    assert_eq!(value.read(None), Ok(Some(Snapshot::Unavailable)));
    assert_eq!(value.phase, Phase::Idle);
    value.event(ready(INSTALL, 3)).unwrap();
    value.invalidate().unwrap();
    assert_eq!(value.phase, Phase::Idle);
    assert_eq!(value.consumed(ViewControlResultV1::NoView), Err(()));
}

#[test]
fn stop_wait_accepts_no_update_as_completion_and_rejects_other_end_reasons() {
    for phase in [Phase::Stop, Phase::End] {
        let mut value = Observation {
            number: INSTALL,
            sequence: 2,
            phase,
        };
        for event in [
            ready(INSTALL, 4),
            available(INSTALL, 3),
            unavailable(INSTALL, 4),
        ] {
            assert_eq!(value.event(event), Ok(Change::None));
            assert_eq!(value.phase, phase);
            assert_eq!(value.sequence, 4);
        }
        for reason in [
            ObservationEndReasonV1::AuthorizationLost,
            ObservationEndReasonV1::ProfileChanged,
            ObservationEndReasonV1::Unavailable,
            ObservationEndReasonV1::Fenced,
            ObservationEndReasonV1::Expired,
            ObservationEndReasonV1::SequenceExhausted,
        ] {
            let before = value;
            assert_eq!(
                value.event(PeerObservationEventV1::Ended {
                    installation_request_number: INSTALL,
                    sequence: u64::MAX,
                    reason,
                }),
                Err(())
            );
            assert_eq!(value, before);
        }
        let before = value;
        assert_eq!(value.event(stopped(INSTALL, 4)), Err(()));
        assert_eq!(value, before);
        assert_eq!(value.event(stopped(INSTALL, 5)), Ok(Change::Ended));
        assert_eq!(value, Observation::new());
    }
}

#[test]
fn event_numbers_and_sequence_bounds_fail_without_mutating_state() {
    let mut value = Observation::new();
    value.arm(INSTALL).unwrap();
    value.installed(INSTALL, LifecycleStateV1::Locked).unwrap();
    for event in [
        ready(0, 2),
        ready(INSTALL + 1, 2),
        ready(INSTALL, 0),
        ready(INSTALL, 1),
        ready(INSTALL, u64::MAX),
    ] {
        let before = value;
        assert!(value.event(event).is_err());
        assert_eq!(value, before);
    }
    assert!(value.event(ready(INSTALL, 2)).is_ok());
    value.consumed(ViewControlResultV1::Queued).unwrap();
    for event in [available(INSTALL, 1), available(INSTALL, u64::MAX)] {
        let before = value;
        assert!(value.event(event).is_err());
        assert_eq!(value, before);
    }
}
