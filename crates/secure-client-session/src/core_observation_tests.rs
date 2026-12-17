//! Core bookkeeping faults with a real registry and encrypted pipes. The manual
//! selection/capture here is synthetic; actual native admission has separate tests.
use super::super::{
    profile_tests::{Files, PROFILE_TEST, registry},
    tests::{ATTACHMENT, bounded, queue, ready_protocols},
};
use super::*;
use crate::{LinuxRequestClientV1, StoragePoolV1};
use ::profiles::{NativeProfileAttachmentV1, NativeProfileRegistryV1, ProfileSlotV1};
use contract::command::{UntrustedCommandV1, UntrustedRequestV1};

struct Fixture {
    core: LinuxCoreSessionV1,
    client: LinuxRequestClientV1,
    owner: NativeProfileAttachmentV1,
    registry: NativeProfileRegistryV1,
    _files: Files,
    _pool: StoragePoolV1,
    // Hold the same process-global registry test lock through all owner drops.
    _serial: std::sync::MutexGuard<'static, ()>,
}
fn fixture() -> Fixture {
    let serial = PROFILE_TEST.lock().unwrap();
    let (files, registry) = registry(&[0]);
    let (protocol, client) = ready_protocols();
    let mut pool = StoragePoolV1::test_isolated();
    let mut core = LinuxCoreSessionV1::with_profile_handoff(
        protocol,
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    )
    .unwrap();
    let owner = core
        .run(|state| {
            let profiles = state.profiles.as_mut().unwrap();
            let mut owner = profiles.begin_work()?.unwrap();
            owner.select(ProfileSlotV1::One).unwrap();
            profiles.finish_selection(ProfileSlotV1::One)?;
            Ok(owner)
        })
        .unwrap();
    let client = LinuxRequestClientV1::new(client, pool.attach().unwrap()).unwrap();
    Fixture {
        core,
        client,
        owner,
        registry,
        _files: files,
        _pool: pool,
        _serial: serial,
    }
}
fn sink(fixture: &mut Fixture, number: u64) -> CoreLifecycleObservationV1 {
    let request =
        UntrustedRequestV1::new(&ATTACHMENT, number, UntrustedCommandV1::ObserveLifecycle).unwrap();
    queue(&mut fixture.core, &mut fixture.client, &request);
    let mut result = None;
    bounded(|| {
        fixture.core.poll_once().unwrap();
        fixture.client.poll_once().unwrap();
        result = fixture.core.take_lifecycle_observation().unwrap();
        result.is_some()
    });
    result.unwrap()
}

fn pending_observation(fixture: &mut Fixture, number: u64) {
    let request =
        UntrustedRequestV1::new(&ATTACHMENT, number, UntrustedCommandV1::ObserveLifecycle).unwrap();
    queue(&mut fixture.core, &mut fixture.client, &request);
    bounded(|| {
        fixture.core.poll_once().unwrap();
        fixture.client.poll_once().unwrap();
        fixture
            .core
            .state
            .as_ref()
            .unwrap()
            .observations
            .iter()
            .flatten()
            .any(|value| value.request == number && !value.shared.taken.get())
    });
}

fn assert_handoff_hint_refuses(fixture: &mut Fixture) {
    assert!(fixture.core.has_pending_profile_handoff().is_err());
    assert!(fixture.core.is_closed());
    assert!(fixture.core.has_pending_profile_handoff().is_err());
    assert!(fixture.core.take_lifecycle_observation().is_err());
    assert!(fixture.client.poll_once().is_err());
}

#[test]
fn selected_core_refuses_unobserved_same_slot_reselection() {
    let mut fixture = fixture();
    let original = fixture.owner.selection().unwrap();
    fixture.owner.deselect().unwrap();
    fixture.owner.select(ProfileSlotV1::One).unwrap();
    assert_eq!(fixture.owner.selection().unwrap(), original);
    // No observation sink or Unlock intent exists to supply an incidental fence.
    assert!(fixture.core.profile_transition_pending().is_err());
    assert_handoff_hint_refuses(&mut fixture);
}

#[test]
fn independent_sink_refuses_unobserved_same_slot_reselection() {
    for installed in [false, true] {
        let mut fixture = fixture();
        let mut sink = sink(&mut fixture, 1);
        if installed {
            sink.begin_capture().unwrap().record_locked().unwrap();
            assert!(fixture.core.run(State::collect_observations).unwrap());
        }
        assert_eq!(sink.shared.installed.get(), installed);
        fixture.owner.deselect().unwrap();
        fixture.owner.select(ProfileSlotV1::One).unwrap();
        // Neither the core nor the sink observed the intervening empty selection.
        assert!(sink.is_current().is_err());
        assert!(!fixture.core.is_closed());
        assert!(sink.is_current().is_err());
        assert!(sink.begin_capture().is_err());
        assert_handoff_hint_refuses(&mut fixture);
    }
}

#[test]
fn retained_capture_refuses_unobserved_same_slot_reselection() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    let capture = sink.begin_capture().unwrap();
    fixture.owner.deselect().unwrap();
    fixture.owner.select(ProfileSlotV1::One).unwrap();
    assert!(capture.record_locked().is_err());
    assert!(sink.shared.capture.get().is_none());
    assert!(sink.is_current().is_err());
    assert!(!fixture.core.is_closed());
    assert_handoff_hint_refuses(&mut fixture);
}

#[test]
fn untaken_sink_refuses_unobserved_same_slot_reselection() {
    let mut fixture = fixture();
    pending_observation(&mut fixture, 1);
    fixture.owner.deselect().unwrap();
    fixture.owner.select(ProfileSlotV1::One).unwrap();
    assert_handoff_hint_refuses(&mut fixture);
}

#[test]
fn recorded_capture_refuses_unobserved_same_slot_reselection_before_collection() {
    for installed in [false, true] {
        let mut fixture = fixture();
        let mut sink = sink(&mut fixture, 1);
        if installed {
            sink.begin_capture().unwrap().record_locked().unwrap();
            assert!(fixture.core.run(State::collect_observations).unwrap());
        }
        sink.begin_capture().unwrap().record_locked().unwrap();
        assert!(sink.shared.capture.get().is_some());
        fixture.owner.deselect().unwrap();
        fixture.owner.select(ProfileSlotV1::One).unwrap();
        assert!(fixture.core.run(State::collect_observations).is_err());
        assert_eq!(sink.is_current(), Ok(false));
        assert_handoff_hint_refuses(&mut fixture);
    }
}

#[test]
fn repeated_noop_selection_preserves_sink_and_capture() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    for _ in 0..3 {
        let capture = sink.begin_capture().unwrap();
        fixture.owner.select(ProfileSlotV1::One).unwrap();
        capture.record_locked().unwrap();
        assert_eq!(sink.is_current(), Ok(true));
        assert_eq!(fixture.core.has_pending_profile_handoff(), Ok(false));
    }
    assert!(fixture.core.run(State::collect_observations).unwrap());
    fixture.core.close();
    assert_eq!(sink.is_current(), Ok(false));
}

#[test]
fn handoff_hint_does_not_publish_take_or_collect_lifecycle_work() {
    let mut fixture = fixture();
    assert_eq!(fixture.core.has_pending_profile_handoff(), Ok(false));
    let request =
        UntrustedRequestV1::new(&ATTACHMENT, 1, UntrustedCommandV1::ObserveLifecycle).unwrap();
    queue(&mut fixture.core, &mut fixture.client, &request);
    bounded(|| {
        fixture.core.poll_once().unwrap();
        fixture.client.poll_once().unwrap();
        fixture.core.state.as_ref().unwrap().count() == 1
    });
    // Admission can queue Accepted, but sink creation still needs core progress.
    assert_eq!(fixture.core.state.as_ref().unwrap().observation_count(), 0);
    for _ in 0..3 {
        assert_eq!(fixture.core.has_pending_profile_handoff(), Ok(false));
        assert_eq!(fixture.core.state.as_ref().unwrap().observation_count(), 0);
    }
    bounded(|| {
        fixture.core.poll_once().unwrap();
        fixture.client.poll_once().unwrap();
        fixture.core.state.as_ref().unwrap().observation_count() == 1
    });
    let shared = Rc::clone(
        &fixture.core.state.as_ref().unwrap().observations[0]
            .as_ref()
            .unwrap()
            .shared,
    );
    let original_deadline = shared.work_deadline;
    for _ in 0..3 {
        assert_eq!(fixture.core.has_pending_profile_handoff(), Ok(true));
        assert!(!shared.taken.get());
        assert!(shared.capture.get().is_none());
        assert_eq!(shared.work_deadline, original_deadline);
    }
    let mut sink = fixture.core.take_lifecycle_observation().unwrap().unwrap();
    assert!(Rc::ptr_eq(&sink.shared, &shared));
    for _ in 0..3 {
        assert_eq!(fixture.core.has_pending_profile_handoff(), Ok(false));
        assert_eq!(sink.is_current(), Ok(true));
        assert_eq!(sink.shared.work_deadline, original_deadline);
    }
    assert!(fixture.core.take_lifecycle_observation().unwrap().is_none());
    sink.begin_capture().unwrap().record_locked().unwrap();
    let capture = shared.capture.get();
    assert!(capture.is_some());
    assert_eq!(fixture.core.has_pending_profile_handoff(), Ok(false));
    assert_eq!(shared.capture.get(), capture);
    assert!(!shared.installed.get());
    assert!(fixture.core.run(State::collect_observations).unwrap());
    assert_eq!(sink.is_current(), Ok(true));
    fixture.core.close();
    assert_eq!(sink.is_current(), Ok(false));
}

#[test]
fn handoff_hint_refuses_closed_core_with_a_previously_taken_lifecycle_sink() {
    let mut fixture = fixture();
    let sink = sink(&mut fixture, 1);
    assert_eq!(fixture.core.has_pending_profile_handoff(), Ok(false));
    fixture.core.close();
    assert_handoff_hint_refuses(&mut fixture);
    assert_eq!(sink.is_current(), Ok(false));
}

#[test]
fn handoff_hint_refuses_revoked_registry_attachment_or_observed_selection_loss() {
    for cut in 0..3 {
        let mut fixture = fixture();
        pending_observation(&mut fixture, 1);
        assert_eq!(fixture.core.has_pending_profile_handoff(), Ok(true));
        match cut {
            0 => fixture.registry.close(),
            1 => fixture.owner.close(),
            2 => {
                fixture.owner.deselect().unwrap();
                // Registry selection is an ordinal/intent, not an incarnation.
                // Observe the actual loss first; returning the ordinal must not
                // revive this already-fenced core or its old observation sink.
                assert_handoff_hint_refuses(&mut fixture);
                fixture.owner.select(ProfileSlotV1::One).unwrap();
            }
            _ => unreachable!(),
        }
        assert_handoff_hint_refuses(&mut fixture);
    }
}

#[test]
fn handoff_hint_refuses_expired_request_before_and_after_lifecycle_take() {
    for taken in [false, true] {
        let mut fixture = fixture();
        pending_observation(&mut fixture, 1);
        let sink = taken.then(|| fixture.core.take_lifecycle_observation().unwrap().unwrap());
        assert_eq!(fixture.core.has_pending_profile_handoff(), Ok(!taken));
        // Private fault only: callers cannot supply or renew the request deadline.
        let state = fixture.core.state.as_mut().unwrap();
        let index = state.index(1).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline = 0;
        assert_handoff_hint_refuses(&mut fixture);
        if let Some(sink) = sink {
            assert_eq!(sink.is_current(), Ok(false));
        }
    }
}

#[test]
fn handoff_hint_refuses_expired_untaken_lifecycle_sink_original_deadline() {
    let mut fixture = fixture();
    pending_observation(&mut fixture, 1);
    assert_eq!(fixture.core.has_pending_profile_handoff(), Ok(true));
    // Only the sink's original bound is shortened; the request remains pending.
    let state = fixture.core.state.as_mut().unwrap();
    let entry = state.observations[0].as_mut().unwrap();
    Rc::get_mut(&mut entry.shared).unwrap().work_deadline = 0;
    assert_handoff_hint_refuses(&mut fixture);
}

#[test]
fn original_capture_start_survives_later_collection() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    let capture = sink.begin_capture().unwrap();
    let original = capture.began;
    capture.record_locked().unwrap();
    fixture.core.run(State::collect_observations).unwrap();
    let state = fixture.core.state.as_ref().unwrap();
    let entry = state.observations[0].as_ref().unwrap();
    assert_eq!(entry.install_deadline, Some(original + CONTROL_NS));
    let request = state.requests[state.index(1).unwrap()].as_ref().unwrap();
    assert_eq!(
        request.snapshot.as_ref().unwrap().deadline,
        original + CONTROL_NS
    );
    fixture.core.close();
    assert_eq!(sink.is_current(), Ok(false));
}

#[test]
fn dropped_pending_capture_records_nothing_and_abandoned_sink_closes_core() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    {
        let _capture = sink.begin_capture().unwrap();
    }
    assert!(sink.shared.capture.get().is_none());
    assert!(!fixture.core.run(State::collect_observations).unwrap());
    drop(sink);
    assert!(fixture.core.poll_once().is_err());
    assert!(fixture.core.is_closed());
    assert!(fixture.client.poll_once().is_err());
}

#[test]
fn private_shortened_install_expiry_releases_sink_without_core_loss() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    sink.begin_capture().unwrap().record_locked().unwrap();
    fixture.core.run(State::collect_observations).unwrap();
    // Private fault injection only; the public API cannot supply a deadline.
    fixture.core.state.as_mut().unwrap().observations[0]
        .as_mut()
        .unwrap()
        .install_deadline = Some(0);
    fixture
        .core
        .run(|state| {
            assert_eq!(state.observation_count(), 0);
            Ok(())
        })
        .unwrap();
    assert_eq!(sink.is_current(), Ok(false));
    drop(sink);
    assert!(!fixture.core.is_closed());
}

#[test]
fn expired_original_capture_is_rejected_without_core_poll() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    // Private fault injection only; public callers cannot provide capture times.
    let now = sink.shared.time().unwrap();
    let mut capture = sink.begin_capture().unwrap();
    capture.began = now.saturating_sub(CONTROL_NS);
    assert!(capture.record_locked().is_err());
    assert!(sink.shared.capture.get().is_none());
    assert!(sink.is_current().is_err());
    assert!(sink.begin_capture().is_err());
    fixture.core.close();
}

#[test]
fn repeated_native_captures_preserve_earliest_uncollected_deadline() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    let mut first = sink.begin_capture().unwrap();
    // Same-module fault provides a visibly older still-valid capture start.
    first.began -= MS;
    let original = first.began;
    first.record_locked().unwrap();
    sink.begin_capture().unwrap().record_locked().unwrap();
    assert_eq!(sink.shared.capture.get(), Some(original));
    fixture.core.run(State::collect_observations).unwrap();
    assert_eq!(
        fixture.core.state.as_ref().unwrap().observations[0]
            .as_ref()
            .unwrap()
            .install_deadline,
        Some(original + CONTROL_NS)
    );
    fixture.core.close();
}

#[test]
fn failed_selection_fence_stays_closed_after_same_ordinal_returns() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    fixture.owner.deselect().unwrap();
    assert!(sink.is_current().is_err());
    fixture.owner.select(ProfileSlotV1::One).unwrap();
    assert!(sink.is_current().is_err());
    assert!(sink.begin_capture().is_err());
    assert!(fixture.core.poll_once().is_err());
    assert!(fixture.core.is_closed());
}

#[test]
fn final_sequence_is_reserved_for_end_not_an_update() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    sink.begin_capture().unwrap().record_locked().unwrap();
    fixture
        .core
        .run(|state| {
            state.collect_observations()?;
            // Private publication/sequence fault; no peer or production authority.
            state.publish_observation(1)?;
            state.observations[0].as_mut().unwrap().sequence = u64::MAX - 1;
            Ok(())
        })
        .unwrap();
    sink.begin_capture().unwrap().record_locked().unwrap();
    fixture
        .core
        .run(|state| {
            state.collect_observations()?;
            let value = state.observations[0].as_ref().unwrap();
            assert_eq!(value.sequence, u64::MAX);
            assert_eq!(
                value.end.unwrap().0,
                ObservationEndReasonV1::SequenceExhausted
            );
            assert!(value.view.is_none());
            assert!(state.data.is_none());
            Ok(())
        })
        .unwrap();
    assert!(!sink.is_current().unwrap());
}

#[test]
fn ending_cancels_retained_update_before_end_can_be_queued() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    sink.begin_capture().unwrap().record_locked().unwrap();
    fixture
        .core
        .run(|state| {
            state.collect_observations()?;
            // Synthetic publication isolates retained-output retirement, not peer delivery.
            state.publish_observation(1)
        })
        .unwrap();
    sink.begin_capture().unwrap().record_locked().unwrap();
    fixture
        .core
        .run(|state| {
            state.collect_observations()?;
            assert!(state.advance_observations()?);
            assert!(matches!(
                state.data.as_ref().unwrap().after,
                After::ObservationReady(0)
            ));
            let now = state.check()?;
            state.end_observation(0, ObservationEndReasonV1::Stopped, now)?;
            assert!(state.data.is_none());
            assert!(state.observations[0].as_ref().unwrap().view.is_none());
            assert!(state.advance_observations()?);
            assert_eq!(state.observation_count(), 0);
            assert_eq!(state.controls.iter().flatten().count(), 1);
            Ok(())
        })
        .unwrap();
    assert!(!sink.is_current().unwrap());
}

#[test]
fn ending_cancels_retained_consume_delivery_with_exact_stale_receipt_then_end() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    sink.begin_capture().unwrap().record_locked().unwrap();
    fixture
        .core
        .run(|state| {
            state.collect_observations()?;
            // Private publication cut, not a claim of peer/native admission.
            state.publish_observation(1)
        })
        .unwrap();
    sink.begin_capture().unwrap().record_locked().unwrap();
    fixture
        .core
        .run(|state| {
            state.collect_observations()?;
            assert!(state.advance_observations()?);
            let output = state.data.take().unwrap();
            // Private output-queued cut isolates the still-retained consume reply.
            state.after(output.after)?;
            drop(output);
            let token = *state.observations[0]
                .as_ref()
                .unwrap()
                .view
                .as_ref()
                .unwrap()
                .token;
            let now = state.check()?;
            state.consume_observation_view(1, &token, now)?;
            assert!(matches!(
                state.data.as_ref().unwrap().after,
                After::ObservationDelivery(0, 1)
            ));
            state.end_observation(0, ObservationEndReasonV1::Stopped, now)?;
            assert!(state.data.is_none());
            assert!(state.advance_observations()?);
            assert_eq!(state.observation_count(), 0);
            assert_eq!(state.controls.iter().flatten().count(), 2);
            for (index, output) in state.controls.iter().flatten().enumerate() {
                state
                    .storage
                    .with_bytes(&output.bytes, |bytes| {
                        let response = contract::decode_canonical_response_v1(
                            bytes,
                            contract::response::ResponseDecodeLimitsV1::default(),
                        )
                        .unwrap();
                        assert!(matches!(
                            (index, response.record()),
                            (
                                0,
                                UntrustedResponseV1::ViewUnavailable {
                                    control_number: 1,
                                    refusal: RefusalV1::Stale,
                                },
                            ) | (
                                1,
                                UntrustedResponseV1::ObservationEnded {
                                    sequence: 3,
                                    reason: ObservationEndReasonV1::Stopped,
                                    ..
                                },
                            )
                        ));
                        Ok(())
                    })
                    .unwrap();
            }
            Ok(())
        })
        .unwrap();
    assert!(!sink.is_current().unwrap());
}

#[test]
fn replacement_retires_old_sink_even_when_same_ordinal_is_selected_again() {
    let mut fixture = fixture();
    let mut sink = sink(&mut fixture, 1);
    sink.begin_capture().unwrap().record_locked().unwrap();
    fixture.core.run(State::collect_observations).unwrap();
    fixture
        .core
        .run(|state| {
            let now = state.check()?;
            state.end_all_observations(ObservationEndReasonV1::ProfileChanged, now)?;
            state.profiles.as_mut().unwrap().begin_work()?;
            Ok(())
        })
        .unwrap();
    fixture.owner.deselect().unwrap();
    fixture.owner.select(ProfileSlotV1::One).unwrap();
    fixture
        .core
        .run(|state| {
            state
                .profiles
                .as_mut()
                .unwrap()
                .finish_selection(ProfileSlotV1::One)
        })
        .unwrap();
    assert_eq!(sink.is_current(), Ok(false));
    assert!(sink.begin_capture().is_err());
}

#[test]
fn exactly_two_sinks_are_retained_and_initial_refusal_releases_reservation() {
    let mut fixture = fixture();
    let first = sink(&mut fixture, 1);
    let second = sink(&mut fixture, 2);
    assert_eq!(fixture.core.state.as_ref().unwrap().observation_count(), 2);
    first.refuse_unavailable().unwrap();
    fixture.core.run(State::collect_observations).unwrap();
    assert_eq!(fixture.core.state.as_ref().unwrap().observation_count(), 1);
    assert!(second.is_current().unwrap());
    fixture.core.close();
    assert!(!second.is_current().unwrap());
}
