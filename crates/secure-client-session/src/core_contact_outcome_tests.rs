//! Real encrypted outcome bookkeeping with synthetic endpoint guards, not a pin.
use super::*;
use crate::CoreContactOutcomeResourcesV1;
use contract::response::ApplicationDispositionV1;

#[path = "core_conversation_selection_tests.rs"]
mod selection;

struct Outcome {
    prepared: Prepared,
    resources: CoreContactOutcomeResourcesV1,
    intent: [u8; 16],
}
impl Outcome {
    fn new(f: &mut Fixture, lifetime: Option<u64>) -> Self {
        let mut prepared = prepare(f, lifetime);
        let intent = prepared
            .reservation
            .with_reserved_intent(|name| *name.opaque())
            .unwrap();
        f.core
            .begin_contact_output_retirement(&prepared.work, &prepared.backing)
            .unwrap();
        drain(
            &mut f.core,
            &mut f.client,
            &prepared.work,
            &prepared.backing,
        );
        prepared
            .work
            .begin_dispatch_attempt(&prepared.backing)
            .unwrap();
        let resources = prepared.work.reserve_outcome_resources().unwrap();
        Self {
            prepared,
            resources,
            intent,
        }
    }
    fn name(&self) -> [u8; 16] {
        self.resources
            .with_outcome_reference(|r| {
                assert_eq!(r.kind(), ReferenceKindV1::Contact);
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
            .with_outcome_reference(|contact| {
                f.core
                    .record_owned_contact_outcome(
                        &self.resources,
                        &UntrustedViewV1::Contact {
                            contact,
                            application,
                        },
                        constraints,
                    )
                    .unwrap();
            })
            .unwrap();
    }
}
fn guards(
    resources: &CoreContactOutcomeResourcesV1,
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
fn ready(f: &mut Fixture, n: u64) {
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Terminal {
        request_number, command: CommandKindV1::ConfirmContact, completion: CompletionV1::Succeeded,
        effect: EffectDispositionV1::Committed, refusal: None,
    } if request_number == n)
    );
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::View(
        PeerViewEventV1::Ready { request_number, kind: ViewKindV1::Contact }) if request_number == n)
    );
}
fn delivered(f: &mut Fixture, o: &Outcome, application: ApplicationDispositionV1) {
    let n = o.prepared.number;
    assert_eq!(f.client.consume_view(n), Ok(ViewControlResultV1::Queued));
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::View(
        PeerViewEventV1::Available { request_number, kind: ViewKindV1::Contact }) if request_number == n)
    );
    f.client
        .with_peer_view(n, |view| {
            let UntrustedViewV1::Contact {
                contact,
                application: actual,
            } = view
            else {
                panic!("wrong outcome");
            };
            assert_eq!(*actual, application);
            assert_eq!(contact.opaque(), &o.name());
        })
        .unwrap()
        .unwrap();
}
fn release(f: &mut Fixture, name: &[u8; 16], expected: ControlDispositionV1) {
    f.client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Contact, name).unwrap())
        .unwrap();
    let mut receipt = false;
    let mut invalidated = expected != ControlDispositionV1::Applied;
    bounded(|| {
        match next_event(&mut f.core, &mut f.client) {
            PeerRequestEventV1::ResourceReleaseReceipt { disposition, .. } => {
                assert!(!receipt && disposition == expected);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                terminal: false, ..
            }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("unexpected release event"),
        }
        receipt && invalidated
    });
}
fn collect(f: &mut Fixture, o: &Outcome) {
    acknowledge(&mut f.core, &mut f.client, o.prepared.number);
    release(f, &o.name(), ControlDispositionV1::Applied);
    bounded(|| {
        f.core.poll_once().unwrap();
        !o.resources.is_core_current().unwrap()
    });
}

#[test]
fn contact_outcome_publishes_exact_application_and_disposes_only_after_ack_and_release() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for application in [
        ApplicationDispositionV1::Applied,
        ApplicationDispositionV1::AlreadyApplied,
    ] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let o = Outcome::new(&mut f, None);
        let earlier = o.prepared.work.remaining().unwrap();
        let name = o.name();
        assert_ne!(name, o.intent);
        assert_ne!(name, o.prepared.history);
        assert!(
            !f.core
                .state
                .as_ref()
                .unwrap()
                .contact_outcome_reference(ReferenceKindV1::Contact, &name)
        );
        o.resources.check_completed_unlock(&f.intent).unwrap();
        o.stage(&mut f, application, &Rc::new(Cell::new(false)));
        assert!(o.prepared.work.remaining().unwrap() <= earlier);
        ready(&mut f, o.prepared.number);
        release(&mut f, &name, ControlDispositionV1::NoCurrentTarget);
        delivered(&mut f, &o, application);
        assert_eq!(
            f.core
                .state
                .as_ref()
                .unwrap()
                .contact_outcome_reference_count(),
            1
        );
        // Completed output no longer leaves the core in projection-drain Busy.
        // Conversation selection still has no installed native handler; the
        // contact handle cannot silently enable it.
        queue(
            &mut f.core,
            &mut f.client,
            &request(
                o.prepared.number + 1,
                UntrustedCommandV1::SelectConversation {
                    contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &name).unwrap(),
                },
            ),
        );
        assert!(matches!(
            next_event(&mut f.core, &mut f.client),
            PeerRequestEventV1::Rejected {
                command: CommandKindV1::SelectConversation,
                refusal: RefusalV1::Unavailable,
                ..
            }
        ));
        assert!(o.resources.is_core_current().unwrap());
        collect(&mut f, &o);
        assert!(o.resources.check_current().is_err());
        assert!(o.resources.check_finished().is_err());
        assert!(
            o.prepared
                .reservation
                .with_candidate_inputs(|_, _| ())
                .is_err()
        );
        f.core.finish_owned_contact_outcome(&o.resources).unwrap();
        o.resources.check_finished().unwrap();
        assert!(f.core.finish_owned_contact_outcome(&o.resources).is_err());
        assert!(f.core.is_closed());
        drop(o);
        f.finish();
    }
}

#[test]
fn contact_outcome_requires_drained_attempted_work_and_one_resource_reservation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let mut p = prepare(&mut f, None);
    assert!(p.work.reserve_outcome_resources().is_err());
    f.core
        .begin_contact_output_retirement(&p.work, &p.backing)
        .unwrap();
    assert!(p.work.reserve_outcome_resources().is_err());
    drain(&mut f.core, &mut f.client, &p.work, &p.backing);
    assert!(p.work.reserve_outcome_resources().is_err());
    p.work.begin_dispatch_attempt(&p.backing).unwrap();
    let resources = p.work.reserve_outcome_resources().unwrap();
    assert!(p.work.reserve_outcome_resources().is_err());
    let constraints = guards(&resources, &Rc::new(Cell::new(false)));
    assert!(resources.reserve_output_fence().is_err());
    drop(constraints);
    assert!(resources.reserve_output_fence().is_err());
    f.core.close();
    drop((p, resources));
    f.finish();
}

#[test]
fn contact_outcome_rejects_foreign_completion_names_and_repeated_recording() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..3 {
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, 0);
        let mut b = Fixture::new(&registry, 1);
        let p = Outcome::new(&mut a, None);
        let q = Outcome::new(&mut b, None);
        let constraints = guards(&p.resources, &Rc::new(Cell::new(false)));
        let name = if case == 1 { q.name() } else { p.name() };
        let view = UntrustedViewV1::Contact {
            contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &name).unwrap(),
            application: ApplicationDispositionV1::Applied,
        };
        if case == 0 {
            assert!(
                b.core
                    .record_owned_contact_outcome(&p.resources, &view, constraints)
                    .is_err()
            );
        } else if case == 1 {
            assert!(
                a.core
                    .record_owned_contact_outcome(&p.resources, &view, constraints)
                    .is_err()
            );
        } else {
            a.core
                .record_owned_contact_outcome(&p.resources, &view, constraints)
                .unwrap();
            let extra = std::array::from_fn(|_| channel::TlsOutputConstraintV1::new(|| Ok(())));
            assert!(
                a.core
                    .record_owned_contact_outcome(&p.resources, &view, extra)
                    .is_err()
            );
        }
        a.core.close();
        b.core.close();
        drop((p, q));
        a.finish();
        b.finish();
    }
}

#[test]
fn contact_outcome_rechecks_original_guards_at_every_output_phase() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let o = Outcome::new(&mut f, None);
        let failed = Rc::new(Cell::new(false));
        o.stage(&mut f, ApplicationDispositionV1::Applied, &failed);
        if phase > 0 {
            ready(&mut f, o.prepared.number);
        }
        if phase > 1 {
            delivered(&mut f, &o, ApplicationDispositionV1::Applied);
        }
        if phase > 2 {
            acknowledge(&mut f.core, &mut f.client, o.prepared.number);
        }
        failed.set(true);
        assert!(f.core.poll_once().is_err() && f.core.is_closed());
        assert!(o.resources.check_finished().is_err());
        drop(o);
        f.finish();
    }
}

#[test]
fn contact_outcome_preserves_input_unlock_and_original_deadline_after_delivery() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..6 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let o = Outcome::new(&mut f, if loss == 5 { Some(500_000_000) } else { None });
        o.stage(
            &mut f,
            ApplicationDispositionV1::Applied,
            &Rc::new(Cell::new(false)),
        );
        ready(&mut f, o.prepared.number);
        delivered(&mut f, &o, ApplicationDispositionV1::Applied);
        match loss {
            0 => f
                .core
                .state
                .as_ref()
                .unwrap()
                .release_history_reference(ReferenceKindV1::HistoryCandidate, &o.prepared.history)
                .unwrap(),
            1 => f
                .core
                .state
                .as_ref()
                .unwrap()
                .history_ingress
                .as_ref()
                .unwrap()
                .test_expire(),
            2 => f.intent.cancel(),
            3 => f.pool.close(),
            4 => f.core.close(),
            5 => {
                std::thread::sleep(o.prepared.work.remaining().unwrap() + Duration::from_millis(5));
            }
            _ => unreachable!(),
        }
        assert!(o.resources.check_current().is_err());
        assert!(o.resources.with_outcome_reference(|_| ()).is_err());
        assert!(f.core.finish_owned_contact_outcome(&o.resources).is_err());
        f.core.close();
        drop(o);
        f.finish();
    }
}

#[test]
fn contact_outcome_disposal_refuses_premature_or_foreign_collection() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for stage in 0..6 {
        let (_files, registry) = registry(&[0, 1]);
        let mut f = Fixture::new(&registry, 0);
        let mut other = Fixture::new(&registry, 1);
        let o = Outcome::new(&mut f, None);
        if stage > 0 {
            o.stage(
                &mut f,
                ApplicationDispositionV1::Applied,
                &Rc::new(Cell::new(false)),
            );
            ready(&mut f, o.prepared.number);
        }
        if stage > 1 {
            delivered(&mut f, &o, ApplicationDispositionV1::Applied);
        }
        if stage == 3 {
            acknowledge(&mut f.core, &mut f.client, o.prepared.number);
        }
        if stage == 4 {
            release(&mut f, &o.name(), ControlDispositionV1::Applied);
        }
        if stage == 5 {
            collect(&mut f, &o);
            assert!(
                other
                    .core
                    .finish_owned_contact_outcome(&o.resources)
                    .is_err()
            );
            f.core.finish_owned_contact_outcome(&o.resources).unwrap();
        } else {
            assert!(f.core.finish_owned_contact_outcome(&o.resources).is_err());
            assert!(o.resources.check_finished().is_err());
        }
        f.core.close();
        other.core.close();
        drop(o);
        f.finish();
        other.finish();
    }
}

#[test]
fn contact_outcome_active_drop_and_callback_unwind_abandon_the_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for unwind in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let o = Outcome::new(&mut f, None);
        if unwind {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = o
                        .resources
                        .with_outcome_reference(|_| panic!("controlled borrow unwind"));
                }))
                .is_err()
            );
        }
        drop(o);
        assert!(f.core.poll_once().is_err() && f.core.is_closed());
        f.finish();
    }
}
