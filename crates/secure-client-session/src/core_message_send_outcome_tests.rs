//! Real encrypted output bookkeeping with controlled endpoint guards, not custody.
#[path = "core_message_send_closure_tests.rs"]
mod closure_tests;

#[path = "core_delivery_observation_tests.rs"]
mod delivery_tests;

use super::*;
use crate::CoreMessageSendOutcomeResourcesV1;
use contract::response::{ApplicationDispositionV1, DeliveryStateV1};

struct Outcome {
    prepared: Prepared,
    resources: CoreMessageSendOutcomeResourcesV1,
}
impl Outcome {
    fn new(f: &mut Fixture) -> Self {
        Self::with_lifetime(f, None)
    }
    fn with_lifetime(f: &mut Fixture, lifetime: Option<u64>) -> Self {
        let mut prepared = prepare(f, lifetime);
        prepared.begin(f).unwrap();
        prepared.drain(f);
        prepared
            .work
            .begin_dispatch_attempt(prepared.resources.as_ref().unwrap(), &prepared.charge)
            .unwrap();
        let resources = prepared.work.reserve_outcome_resources().unwrap();
        Self {
            prepared,
            resources,
        }
    }
    fn name(&self) -> [u8; 16] {
        self.resources
            .with_outcome_reference(|r| {
                assert_eq!(r.kind(), ReferenceKindV1::Operation);
                *r.opaque()
            })
            .unwrap()
    }
    fn stage(
        &self,
        f: &mut Fixture,
        application: ApplicationDispositionV1,
        failed: &Rc<Cell<bool>>,
    ) {
        let constraints = guards(&self.resources, failed);
        self.resources
            .with_outcome_reference(|operation| {
                f.core
                    .record_owned_message_send_outcome(
                        &self.resources,
                        &UntrustedViewV1::Operation {
                            operation,
                            application,
                            delivery: DeliveryStateV1::LocalQueued,
                        },
                        constraints,
                    )
                    .unwrap();
            })
            .unwrap();
    }
}
fn guards(
    r: &CoreMessageSendOutcomeResourcesV1,
    failed: &Rc<Cell<bool>>,
) -> [channel::TlsOutputConstraintV1; 4] {
    std::array::from_fn(|_| {
        let core = r.reserve_output_fence().unwrap();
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
fn ready(f: &mut Fixture) {
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 6,
            command: CommandKindV1::SendDm,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::Committed,
            refusal: None,
        }
    ));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 6,
            kind: ViewKindV1::Operation
        })
    ));
}
fn delivered(f: &mut Fixture, name: &[u8; 16], application: ApplicationDispositionV1) {
    assert_eq!(f.client.consume_view(6), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 6,
            kind: ViewKindV1::Operation
        })
    ));
    f.client
        .with_peer_view(6, |v| {
            let UntrustedViewV1::Operation {
                operation,
                application: actual,
                delivery,
            } = v
            else {
                panic!("wrong result")
            };
            assert_eq!(operation.opaque(), name);
            assert_eq!(*actual, application);
            assert_eq!(*delivery, DeliveryStateV1::LocalQueued);
        })
        .unwrap()
        .unwrap();
}
fn collect(f: &mut Fixture, o: &Outcome) {
    let name = o.name();
    acknowledge(&mut f.core, &mut f.client, 6);
    release_delivery_reference(
        &mut f.core,
        &mut f.client,
        ReferenceKindV1::Operation,
        &name,
    );
    bounded(|| {
        f.core.poll_once().unwrap();
        !o.resources.is_core_current().unwrap()
    });
}

#[test]
fn send_receipt_read_keeps_original_lifetime_and_charge_until_last_alias_drops() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    assert!(o.resources.reserve_receipt_read().is_err());
    o.stage(
        &mut f,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    let before = f.pool.test_usage().0;
    let remaining = o.prepared.work.remaining().unwrap();
    let read = Rc::new(o.resources.reserve_receipt_read().unwrap());
    assert!(read.remaining().unwrap() <= remaining);
    assert_eq!(read.backing_limit(), 32 * 1024);
    let charged = f.pool.test_usage().0;
    assert!(charged >= before + read.backing_limit());
    assert!(o.resources.reserve_receipt_read().is_err());
    let worker = Rc::clone(&read);
    drop(read);
    assert_eq!(f.pool.test_usage().0, charged);
    assert!(o.resources.reserve_receipt_read().is_err());
    drop(worker);
    assert_eq!(f.pool.test_usage().0, before);
    let read = o.resources.reserve_receipt_read().unwrap();
    ready(&mut f);
    delivered(&mut f, &o.name(), ApplicationDispositionV1::Applied);
    collect(&mut f, &o);
    assert!(read.remaining().is_err());
    assert!(o.resources.reserve_receipt_read().is_err());
    f.core.close();
    drop(o);
    assert!(read.remaining().is_err());
    drop(read);
    f.finish();
}

#[test]
fn delivery_observation_requires_exact_published_operation_and_revokes_on_release() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    let name = o.name();
    let operation = UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap();
    let command = UntrustedCommandV1::ObserveDelivery { operation };
    assert!(o.resources.reserve_delivery_observation(&command).is_err());
    o.stage(
        &mut f,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    assert!(o.resources.reserve_delivery_observation(&command).is_err());
    ready(&mut f);
    assert!(o.resources.reserve_delivery_observation(&command).is_err());
    delivered(&mut f, &name, ApplicationDispositionV1::Applied);
    let mut foreign = name;
    foreign[0] ^= 1;
    for invalid in [
        UntrustedCommandV1::ObserveDelivery {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &foreign).unwrap(),
        },
        UntrustedCommandV1::ObserveDelivery {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &name).unwrap(),
        },
        UntrustedCommandV1::Retry {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
        },
    ] {
        assert!(o.resources.reserve_delivery_observation(&invalid).is_err());
    }
    let before = f.pool.test_usage().0;
    let remaining = o.prepared.work.remaining().unwrap();
    let read = o.resources.reserve_delivery_observation(&command).unwrap();
    assert!(read.remaining().unwrap() <= remaining);
    assert!(f.pool.test_usage().0 >= before + read.backing_limit());
    assert!(o.resources.reserve_delivery_observation(&command).is_err());
    assert!(o.resources.reserve_receipt_read().is_err());
    collect(&mut f, &o);
    assert!(read.remaining().is_err());
    assert!(o.resources.reserve_delivery_observation(&command).is_err());
    drop(read);
    f.core.close();
    drop(o);
    f.finish();
}

#[test]
fn send_outcome_publishes_exact_local_queue_then_drains_and_allows_new_draft() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for application in [
        ApplicationDispositionV1::Applied,
        ApplicationDispositionV1::AlreadyApplied,
    ] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        let name = o.name();
        assert_ne!(name, o.prepared.name);
        assert!(
            !f.core
                .state
                .as_ref()
                .unwrap()
                .message_send_outcome_reference(ReferenceKindV1::Operation, &name)
        );
        let remaining = o.prepared.work.remaining().unwrap();
        o.stage(&mut f, application, &Rc::new(Cell::new(false)));
        assert!(o.prepared.work.remaining().unwrap() <= remaining);
        ready(&mut f);
        delivered(&mut f, &name, application);
        assert_eq!(
            f.core
                .state
                .as_ref()
                .unwrap()
                .message_send_outcome_reference_count(),
            1
        );
        collect(&mut f, &o);
        assert!(o.resources.check_current().is_err());
        assert!(o.resources.check_finished().is_err());
        assert!(o.prepared.work.check_current().is_err());
        f.core
            .finish_owned_message_send_outcome(&o.resources)
            .unwrap();
        o.resources.check_finished().unwrap();
        let Outcome {
            prepared,
            resources,
        } = o;
        let Prepared {
            mut drafts,
            intake,
            draft,
            resources: old,
            work,
            charge,
            ..
        } = prepared;
        drop((resources, work, charge, old, draft));
        f.core.poll_once().unwrap();
        accepted_draft(&mut f, 7);
        let next = take_draft(&mut f, &mut drafts);
        next.check_current().unwrap();
        assert!(intake.is_current().unwrap());
        f.core.close();
        drop((next, intake, drafts));
        f.finish();
    }
}

#[test]
fn send_outcome_reservation_requires_drain_attempt_and_four_once_only_fences() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut p = prepare(&mut f, None);
    assert!(p.work.reserve_outcome_resources().is_err());
    p.begin(&mut f).unwrap();
    assert!(p.work.reserve_outcome_resources().is_err());
    p.drain(&mut f);
    assert!(p.work.reserve_outcome_resources().is_err());
    p.work
        .begin_dispatch_attempt(p.resources.as_ref().unwrap(), &p.charge)
        .unwrap();
    let r = p.work.reserve_outcome_resources().unwrap();
    assert!(p.work.reserve_outcome_resources().is_err());
    let fences = guards(&r, &Rc::new(Cell::new(false)));
    assert!(r.reserve_output_fence().is_err());
    drop(fences);
    assert!(r.reserve_output_fence().is_err());
    f.core.close();
    drop((r, p));
    f.finish();
}

#[test]
fn send_outcome_rejects_foreign_core_name_delivery_and_repeated_recording() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in 0..4 {
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, true, 0);
        let mut b = Fixture::new(&registry, true, 1);
        let p = Outcome::new(&mut a);
        let q = Outcome::new(&mut b);
        let name = if fault == 1 { q.name() } else { p.name() };
        let view = UntrustedViewV1::Operation {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
            application: ApplicationDispositionV1::Applied,
            delivery: if fault == 2 {
                DeliveryStateV1::CarrierAccepted
            } else {
                DeliveryStateV1::LocalQueued
            },
        };
        let fences = guards(&p.resources, &Rc::new(Cell::new(false)));
        if fault == 3 {
            a.core
                .record_owned_message_send_outcome(&p.resources, &view, fences)
                .unwrap();
            assert!(
                a.core
                    .record_owned_message_send_outcome(
                        &p.resources,
                        &view,
                        std::array::from_fn(|_| channel::TlsOutputConstraintV1::new(|| Ok(())))
                    )
                    .is_err()
            );
        } else {
            let core = if fault == 0 { &mut b.core } else { &mut a.core };
            assert!(
                core.record_owned_message_send_outcome(&p.resources, &view, fences)
                    .is_err()
            );
            assert!(core.is_closed());
        }
        a.core.close();
        b.core.close();
        drop((p, q));
        a.finish();
        b.finish();
    }
}

#[test]
fn send_outcome_rechecks_each_output_phase_and_preserves_dispatch_uncertainty() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        let failed = Rc::new(Cell::new(false));
        o.stage(&mut f, ApplicationDispositionV1::Applied, &failed);
        if phase > 0 {
            assert!(matches!(
                next_event(&mut f.core, &mut f.client),
                PeerRequestEventV1::Terminal { .. }
            ));
        }
        if phase > 1 {
            assert!(matches!(
                next_event(&mut f.core, &mut f.client),
                PeerRequestEventV1::View(PeerViewEventV1::Ready { .. })
            ));
        }
        if phase > 2 {
            delivered(&mut f, &o.name(), ApplicationDispositionV1::Applied);
        }
        let state = f.core.state.as_ref().unwrap();
        assert_eq!(
            state.requests[state.index(6).unwrap()]
                .as_ref()
                .unwrap()
                .effect(false)
                .unwrap(),
            EffectDispositionV1::Indeterminate
        );
        failed.set(true);
        assert!(f.core.poll_once().is_err());
        assert!(f.core.is_closed());
        drop(o);
        f.finish();
    }
}

#[test]
fn send_outcome_original_owner_loss_and_expiry_never_reopen_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut o = Outcome::with_lifetime(&mut f, (fault == 3).then_some(800_000_000));
        o.stage(
            &mut f,
            ApplicationDispositionV1::Applied,
            &Rc::new(Cell::new(false)),
        );
        ready(&mut f);
        delivered(&mut f, &o.name(), ApplicationDispositionV1::Applied);
        match fault {
            0 => drop(o.prepared.draft.take()),
            1 => drop(o.prepared.resources.take()),
            2 => {
                f.core.state.as_mut().unwrap().cancel_draft_handoff();
            }
            _ => std::thread::sleep(Duration::from_millis(850)),
        }
        assert!(o.resources.check_current().is_err());
        assert!(o.prepared.work.check_current().is_err());
        f.core.close();
        drop(o);
        f.finish();
    }
}

#[test]
fn send_outcome_disposal_rejects_premature_foreign_and_repeated_finish() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in 0..3 {
        let (_files, registry) = registry(&[0, 1]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut other = Fixture::new(&registry, true, 1);
        let o = Outcome::new(&mut f);
        o.stage(
            &mut f,
            ApplicationDispositionV1::Applied,
            &Rc::new(Cell::new(false)),
        );
        if fault > 0 {
            ready(&mut f);
            delivered(&mut f, &o.name(), ApplicationDispositionV1::Applied);
            collect(&mut f, &o);
        }
        if fault == 1 {
            assert!(
                other
                    .core
                    .finish_owned_message_send_outcome(&o.resources)
                    .is_err()
            );
        } else {
            if fault == 2 {
                f.core
                    .finish_owned_message_send_outcome(&o.resources)
                    .unwrap();
            }
            assert!(
                f.core
                    .finish_owned_message_send_outcome(&o.resources)
                    .is_err()
            );
        }
        f.core.close();
        other.core.close();
        drop(o);
        f.finish();
        other.finish();
    }
}

#[test]
fn send_outcome_releases_completed_preparation_before_guarded_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut prepared = prepare(&mut f, None);
    prepared.begin(&mut f).unwrap();
    prepared.drain(&mut f);
    let preparation = prepared
        .work
        .reserve_preparation_backing(
            prepared.resources.as_ref().unwrap(),
            &prepared.charge,
            768 * 1024,
        )
        .unwrap();
    prepared
        .work
        .begin_dispatch_attempt(prepared.resources.as_ref().unwrap(), &prepared.charge)
        .unwrap();
    let resources = prepared.work.reserve_outcome_resources().unwrap();
    let o = Outcome {
        prepared,
        resources,
    };
    o.stage(
        &mut f,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    let held = f.pool.test_usage().0;
    drop(preparation);
    assert!(held - f.pool.test_usage().0 >= 768 * 1024);
    ready(&mut f);
    delivered(&mut f, &o.name(), ApplicationDispositionV1::Applied);
    f.core.close();
    drop(o);
    f.finish();
}

#[test]
fn collected_send_outcome_drop_without_finished_disposal_abandons_the_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    o.stage(
        &mut f,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    ready(&mut f);
    delivered(&mut f, &o.name(), ApplicationDispositionV1::Applied);
    collect(&mut f, &o);
    assert!(!o.resources.is_core_current().unwrap());
    let Outcome {
        prepared,
        resources,
    } = o;
    drop(resources);
    // Hold the original work/draft: the unfinished outcome drop itself must
    // abandon the core, not an incidental later work-owner drop.
    assert!(f.core.poll_once().is_err());
    assert!(f.core.is_closed());
    drop(prepared);
    f.finish();
}

#[test]
fn send_outcome_drop_or_callback_unwind_abandons_original_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for unwind in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        if unwind {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| o
                    .resources
                    .with_outcome_reference(|_| panic!("controlled unwind"))))
                .is_err()
            );
        }
        drop(o);
        assert!(f.core.poll_once().is_err());
        assert!(f.core.is_closed());
        f.finish();
    }
}
