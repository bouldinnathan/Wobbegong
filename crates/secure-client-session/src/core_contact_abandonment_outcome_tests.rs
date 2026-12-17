//! Actual encrypted core output with synthetic endpoint restrictions, never native proof.
use super::*;
use crate::{CoreContactAbandonmentOutcomeResourcesV1, CoreContactAuthenticationBackingV1};
#[path = "core_contact_abandonment_finish_tests.rs"]
mod finish_tests;

struct Outcome {
    work: CoreContactAbandonmentConfirmationWorkV1,
    resources: CoreContactAbandonmentOutcomeResourcesV1,
    original: Prepared,
    _intake: CoreContactAbandonmentConfirmationHandoffV1,
    _backing: CoreContactAuthenticationBackingV1,
}
impl Outcome {
    fn new(f: &mut Fixture, lifetime: Option<u64>) -> Self {
        let (original, intake, mut work, _) = prepared(f, lifetime);
        let backing = work.reserve_authentication_backing().unwrap();
        f.core.begin_abandonment_output_retirement(&work).unwrap();
        drain(f, &work);
        work.begin_dispatch_attempt(&backing).unwrap();
        let resources = work.reserve_outcome_resources().unwrap();
        Self {
            work,
            resources,
            original,
            _intake: intake,
            _backing: backing,
        }
    }
    fn name(&self) -> [u8; 16] {
        self.resources
            .with_outcome_reference(|reference| *reference.opaque())
            .unwrap()
    }
    fn stage(&self, f: &mut Fixture, failed: &Rc<Cell<bool>>) {
        let guards = guards(&self.resources, failed);
        self.resources
            .with_outcome_reference(|operation| {
                f.core
                    .record_owned_abandonment_outcome(
                        &self.resources,
                        &UntrustedViewV1::ContactAbandonmentOutcome { operation },
                        guards,
                    )
                    .unwrap();
            })
            .unwrap();
    }
}
fn guards(
    resources: &CoreContactAbandonmentOutcomeResourcesV1,
    failed: &Rc<Cell<bool>>,
) -> [channel::TlsOutputConstraintV1; 4] {
    std::array::from_fn(|_| {
        let core = resources.reserve_output_fence().unwrap();
        let failed = Rc::clone(failed);
        channel::TlsOutputConstraintV1::new(move || {
            core.check_current()
                .map_err(|_| channel::TlsChannelErrorV1)?;
            if failed.get() {
                return Err(channel::TlsChannelErrorV1);
            }
            Ok(())
        })
    })
}
fn outcome_event(f: &mut Fixture, stage: &str) -> PeerRequestEventV1 {
    let mut event = None;
    bounded(|| {
        f.core.poll_once().expect(stage);
        event = f.client.with_next_event(|value| value).expect(stage);
        event.is_some()
    });
    event.unwrap()
}
fn ready(f: &mut Fixture) {
    assert!(matches!(
        outcome_event(f, "outcome terminal"),
        PeerRequestEventV1::Terminal {
            request_number: 6,
            command: CommandKindV1::AbandonContactOperation,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::Committed,
            refusal: None,
        }
    ));
    assert!(matches!(
        outcome_event(f, "outcome ready"),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 6,
            kind: ViewKindV1::ContactAbandonmentOutcome,
        })
    ));
}
fn release_outcome(f: &mut Fixture, name: &[u8; 16], expected: ControlDispositionV1) {
    f.client
        .release_resource(
            &UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, name).unwrap(),
        )
        .unwrap();
    let mut receipt = false;
    let mut invalidated = expected != ControlDispositionV1::Applied;
    while !receipt || !invalidated {
        match outcome_event(f, "outcome resource release") {
            PeerRequestEventV1::ResourceReleaseReceipt { disposition, .. } => {
                assert!(!receipt && disposition == expected);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("unexpected outcome release event"),
        }
    }
}
fn delivered(f: &mut Fixture, name: &[u8; 16]) {
    assert_eq!(f.client.consume_view(6), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        outcome_event(f, "outcome delivery"),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 6,
            kind: ViewKindV1::ContactAbandonmentOutcome,
        })
    ));
    f.client
        .with_peer_view(6, |view| {
            let UntrustedViewV1::ContactAbandonmentOutcome { operation } = view else {
                panic!("wrong outcome family");
            };
            assert_eq!(operation.kind(), ReferenceKindV1::ContactOperation);
            assert!(operation.opaque().eq(name));
        })
        .unwrap()
        .unwrap();
}

#[test]
fn abandonment_outcome_publishes_fresh_name_and_collects_after_ack_and_release() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let outcome = Outcome::new(&mut f, None);
    let name = outcome.name();
    assert!(name != outcome.original.name && name != outcome.original.operation);
    assert_eq!(
        f.core
            .state
            .as_ref()
            .unwrap()
            .abandonment_outcome_reference_count(),
        0
    );
    let original = outcome.work.remaining().unwrap();
    outcome.resources.check_completed_unlock(&f.intent).unwrap();
    outcome.stage(&mut f, &Rc::new(Cell::new(false)));
    assert!(outcome.work.remaining().unwrap() <= original);
    assert_eq!(
        f.core
            .state
            .as_ref()
            .unwrap()
            .abandonment_outcome_reference_count(),
        0
    );
    ready(&mut f);
    release_outcome(&mut f, &name, ControlDispositionV1::NoCurrentTarget);
    delivered(&mut f, &name);
    assert_eq!(
        f.core
            .state
            .as_ref()
            .unwrap()
            .abandonment_outcome_reference_count(),
        1
    );
    f.ack(6);
    assert!(outcome.resources.is_core_current().unwrap());
    release_outcome(&mut f, &name, ControlDispositionV1::Applied);
    bounded(|| {
        f.core.poll_once().unwrap();
        !outcome.resources.is_core_current().unwrap()
    });
    assert!(outcome.resources.with_outcome_reference(|_| ()).is_err());
    let state = f.core.state.as_ref().unwrap();
    assert_eq!(state.abandonment_outcome_reference_count(), 0);
    assert!(
        state.abandonment_confirmation_handoff.is_none()
            && state.abandonment_output_retirement.is_none()
    );
    release_outcome(&mut f, &name, ControlDispositionV1::NoCurrentTarget);
    f.core.close();
    drop(outcome);
    f.finish();
}

#[test]
fn abandonment_outcome_requires_exact_drained_attempt_and_reserves_only_once() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..3 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let (p, intake, mut work, _) = prepared(&mut f, None);
        let backing = work.reserve_authentication_backing().unwrap();
        if phase > 0 {
            f.core.begin_abandonment_output_retirement(&work).unwrap();
            drain(&mut f, &work);
        }
        if phase == 2 {
            work.begin_dispatch_attempt(&backing).unwrap();
        }
        if phase < 2 {
            assert!(work.reserve_outcome_resources().is_err());
        } else {
            let resources = work.reserve_outcome_resources().unwrap();
            assert!(work.reserve_outcome_resources().is_err());
            resources.check_current().unwrap();
            f.core.close();
            drop(resources);
        }
        f.core.close();
        drop((p, intake, work, backing));
        f.finish();
    }
}

#[test]
fn abandonment_outcome_fences_are_bounded_charged_and_revoked_by_owner_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let outcome = Outcome::new(&mut f, None);
    let before = f.pool.test_usage().0;
    let fences: [_; 4] = std::array::from_fn(|_| outcome.resources.reserve_output_fence().unwrap());
    assert!(f.pool.test_usage().0 >= before + 4 * fences[0].backing_limit());
    let [a, b, c, last] = fences;
    drop((a, b, c));
    assert!(outcome.resources.reserve_output_fence().is_err());
    last.check_current().unwrap();
    drop(outcome);
    assert!(last.check_current().is_err());
    f.core.close();
    assert!(f.pool.test_usage().0 >= last.backing_limit());
    drop(last);
    f.finish();
}

#[test]
fn abandonment_outcome_borrow_unwind_revokes_existing_guards() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let outcome = Outcome::new(&mut f, None);
    let fence = outcome.resources.reserve_output_fence().unwrap();
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = outcome
                .resources
                .with_outcome_reference(|_| panic!("controlled borrow unwind"));
        }))
        .is_err()
    );
    assert!(outcome.work.check_current().is_err() && fence.check_current().is_err());
    f.core.close();
    drop((outcome, fence));
    f.finish();
}

#[test]
fn abandonment_outcome_refuses_foreign_equal_numbered_core_and_unlock() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut f = Fixture::new(&registry, 0);
    let mut other = Fixture::new(&registry, 1);
    let first = Outcome::new(&mut f, None);
    let second = Outcome::new(&mut other, None);
    assert!(
        first
            .resources
            .check_completed_unlock(&other.intent)
            .is_err()
    );
    let name = first.name();
    let constraints = guards(&first.resources, &Rc::new(Cell::new(false)));
    assert!(
        other
            .core
            .record_owned_abandonment_outcome(
                &first.resources,
                &UntrustedViewV1::ContactAbandonmentOutcome {
                    operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &name)
                        .unwrap()
                },
                constraints,
            )
            .is_err()
    );
    assert!(other.core.is_closed());
    first.resources.check_current().unwrap();
    f.core.close();
    drop((first, second));
    f.finish();
    other.finish();
}

#[test]
fn abandonment_outcome_refuses_wrong_name_kind_family_guards_and_repeated_completion() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..6 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let mut outcome = Outcome::new(&mut f, None);
        let name = outcome.name();
        let constraints = guards(&outcome.resources, &Rc::new(Cell::new(case == 3)));
        let operation = UntrustedReferenceV1::new(
            if case == 1 {
                ReferenceKindV1::Intent
            } else {
                ReferenceKindV1::ContactOperation
            },
            if case == 0 {
                &outcome.original.operation
            } else {
                &name
            },
        )
        .unwrap();
        let view = if case == 2 {
            UntrustedViewV1::ContactComparison {
                intent: operation,
                safety_code: &[17; 32],
            }
        } else {
            UntrustedViewV1::ContactAbandonmentOutcome { operation }
        };
        if case == 4 {
            f.core
                .record_owned_abandonment_outcome(&outcome.resources, &view, constraints)
                .unwrap();
            let repeated = std::array::from_fn(|_| channel::TlsOutputConstraintV1::new(|| Ok(())));
            assert!(
                f.core
                    .record_owned_abandonment_outcome(&outcome.resources, &view, repeated)
                    .is_err()
            );
        } else {
            if case == 5 {
                outcome.work.refuse_unavailable().unwrap();
            }
            assert!(
                f.core
                    .record_owned_abandonment_outcome(&outcome.resources, &view, constraints)
                    .is_err()
            );
        }
        assert!(f.core.is_closed());
        drop(outcome);
        f.finish();
    }
}

#[test]
fn abandonment_outcome_disposal_before_delivery_never_publishes() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for release_view in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let outcome = Outcome::new(&mut f, None);
        let name = outcome.name();
        outcome.stage(&mut f, &Rc::new(Cell::new(false)));
        ready(&mut f);
        if release_view {
            assert_eq!(f.client.release_view(6), Ok(ViewControlResultV1::Queued));
            assert!(matches!(
                next_event(&mut f.core, &mut f.client),
                PeerRequestEventV1::View(PeerViewEventV1::Released {
                    request_number: 6,
                    ..
                })
            ));
        } else {
            f.ack(6);
        }
        bounded(|| {
            f.core.poll_once().unwrap();
            let _ = f.client.with_next_event(|v| v).unwrap();
            !outcome.resources.is_core_current().unwrap()
        });
        assert!(
            !f.core
                .state
                .as_ref()
                .unwrap()
                .abandonment_outcome_reference(ReferenceKindV1::ContactOperation, &name)
        );
        f.core.close();
        drop(outcome);
        f.finish();
    }
}

#[test]
fn abandonment_outcome_keeps_original_deadline_for_buffered_success() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let outcome = Outcome::new(&mut f, Some(400_000_000));
    outcome.stage(&mut f, &Rc::new(Cell::new(false)));
    let remaining = outcome.work.remaining().unwrap();
    assert!(remaining <= Duration::from_millis(400));
    std::thread::sleep(remaining + Duration::from_millis(5));
    assert!(outcome.resources.check_current().is_err());
    assert!(f.core.poll_once().is_err() && f.core.is_closed());
    drop(outcome);
    f.finish();
}

#[test]
fn abandonment_outcome_exhausted_output_backing_closes_without_success() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let outcome = Outcome::new(&mut f, None);
    let name = outcome.name();
    let constraints = guards(&outcome.resources, &Rc::new(Cell::new(false)));
    let mut charges = Vec::new();
    while let Ok(charge) = f
        .core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(512)
    {
        charges.push(charge);
    }
    outcome.resources.check_current().unwrap();
    assert!(
        f.core
            .record_owned_abandonment_outcome(
                &outcome.resources,
                &UntrustedViewV1::ContactAbandonmentOutcome {
                    operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &name)
                        .unwrap(),
                },
                constraints,
            )
            .is_err()
    );
    assert!(f.core.is_closed());
    drop((outcome, charges));
    f.finish();
}

#[test]
fn abandonment_outcome_queued_guard_loss_closes_before_success_write() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let outcome = Outcome::new(&mut f, None);
    let failed = Rc::new(Cell::new(false));
    outcome.stage(&mut f, &failed);
    let state = f.core.state.as_mut().unwrap();
    assert!(state.advance().unwrap());
    assert!(state.flush_outputs().unwrap());
    assert!(!state.protocol.data_output_idle().unwrap());
    failed.set(true);
    assert!(f.core.poll_once().is_err() && f.core.is_closed());
    drop(outcome);
    f.finish();
}
