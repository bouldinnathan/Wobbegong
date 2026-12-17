//! Actual encrypted bookkeeping with synthetic native fences; no native provenance.
#[path = "core_selected_draft_tests.rs"]
mod drafts;
#[path = "core_conversation_message_tests.rs"]
mod messages;
use super::*;
use crate::{CoreConversationOutputFenceV1, CoreConversationResourcesV1};

struct Selected {
    source: Outcome,
    intake: CoreConversationSelectionHandoffV1,
    resources: CoreConversationResourcesV1,
    number: u64,
}
impl Selected {
    fn new(f: &mut Fixture) -> Self {
        let source = Outcome::new(f, None);
        source.stage(
            f,
            ApplicationDispositionV1::Applied,
            &Rc::new(Cell::new(false)),
        );
        let mut intake = f
            .core
            .install_conversation_selection_handoff(&source.resources)
            .unwrap();
        super::super::ready(f, source.prepared.number);
        super::super::delivered(f, &source, ApplicationDispositionV1::Applied);
        let number = source.prepared.number + 1;
        let resources = selected(f, &source, &mut intake, number)
            .reserve_conversation_resources()
            .unwrap();
        Self {
            source,
            intake,
            resources,
            number,
        }
    }
    fn names(&self) -> ([u8; 16], [u8; 16]) {
        self.resources
            .with_references(|conversation, contact| (*conversation.opaque(), *contact.opaque()))
            .unwrap()
    }
    fn stage(&self, f: &mut Fixture, failed: &[Rc<Cell<bool>>; 4]) {
        let constraints = constraints(&self.resources, failed);
        self.resources
            .with_references(|conversation, contact| {
                f.core
                    .record_owned_conversation_completion(
                        &self.resources,
                        &UntrustedViewV1::Conversation {
                            conversation,
                            contact,
                        },
                        constraints,
                    )
                    .unwrap();
            })
            .unwrap();
    }
    fn finish(self, f: &mut Fixture) {
        let Self {
            source,
            intake,
            resources,
            ..
        } = self;
        assert!(!resources.is_core_current().unwrap());
        drop(resources);
        f.core.poll_once().unwrap();
        collect(f, &source);
        assert!(!intake.is_current().unwrap());
        f.core
            .finish_owned_contact_outcome(&source.resources)
            .unwrap();
        drop((source, intake));
    }
}
fn flags() -> [Rc<Cell<bool>>; 4] {
    std::array::from_fn(|_| Rc::new(Cell::new(false)))
}
fn constraints(
    r: &CoreConversationResourcesV1,
    failed: &[Rc<Cell<bool>>; 4],
) -> [channel::TlsOutputConstraintV1; 4] {
    std::array::from_fn(|i| {
        let core = r.reserve_output_fence().unwrap();
        let failed = Rc::clone(&failed[i]);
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
fn terminal(f: &mut Fixture, n: u64) {
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::Terminal {
        request_number, command:CommandKindV1::SelectConversation,completion:CompletionV1::Succeeded,
        effect:EffectDispositionV1::NotApplicable,refusal:None } if request_number==n)
    );
}
fn ready(f: &mut Fixture, n: u64) {
    terminal(f, n);
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::View(PeerViewEventV1::Ready {
        request_number,kind:ViewKindV1::Conversation }) if request_number==n)
    );
}
fn delivered(f: &mut Fixture, s: &Selected) {
    assert_eq!(
        f.client.consume_view(s.number),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::View(PeerViewEventV1::Available {
        request_number,kind:ViewKindV1::Conversation }) if request_number==s.number)
    );
    let names = s.names();
    f.client
        .with_peer_view(s.number, |view| {
            let UntrustedViewV1::Conversation {
                conversation,
                contact,
            } = view
            else {
                panic!("wrong selection view");
            };
            assert_eq!(conversation.opaque(), &names.0);
            assert_eq!(contact.opaque(), &names.1);
        })
        .unwrap()
        .unwrap();
}
fn release(f: &mut Fixture, name: &[u8; 16], expected: ControlDispositionV1) {
    f.client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Conversation, name).unwrap())
        .unwrap();
    let mut receipt = false;
    let mut invalidated = expected != ControlDispositionV1::Applied;
    bounded(|| {
        match next_event(&mut f.core, &mut f.client) {
            PeerRequestEventV1::ResourceReleaseReceipt { disposition, .. } => {
                assert!(!receipt);
                assert_eq!(disposition, expected);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                terminal: false, ..
            }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("unexpected selection release event"),
        }
        receipt && invalidated
    });
}

#[test]
fn conversation_publication_keeps_original_contact_and_waits_for_ack_and_release() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for ack_first in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let s = Selected::new(&mut f);
        let (name, contact) = s.names();
        assert_ne!(name, contact);
        assert_eq!(contact, s.source.name());
        let reference = UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &name).unwrap();
        assert!(!s.resources.is_published_conversation(&reference).unwrap());
        s.stage(&mut f, &flags());
        ready(&mut f, s.number);
        release(&mut f, &name, ControlDispositionV1::NoCurrentTarget);
        assert!(!s.resources.is_published_conversation(&reference).unwrap());
        delivered(&mut f, &s);
        assert!(s.resources.is_published_conversation(&reference).unwrap());
        assert_eq!(
            f.core
                .state
                .as_ref()
                .unwrap()
                .conversation_reference_count(),
            1
        );
        if ack_first {
            acknowledge(&mut f.core, &mut f.client, s.number);
            assert!(s.resources.is_core_current().unwrap());
        }
        release(&mut f, &name, ControlDispositionV1::Applied);
        assert_eq!(
            f.core
                .state
                .as_ref()
                .unwrap()
                .conversation_reference_count(),
            0
        );
        assert!(
            f.core
                .state
                .as_ref()
                .unwrap()
                .contact_outcome_reference(ReferenceKindV1::Contact, &contact)
        );
        if !ack_first {
            assert!(s.resources.is_core_current().unwrap());
            acknowledge(&mut f.core, &mut f.client, s.number);
        }
        bounded(|| {
            f.core.poll_once().unwrap();
            !s.resources.is_core_current().unwrap()
        });
        assert!(s.resources.check_current().is_err());
        assert!(
            s.resources
                .with_references(|_, _| panic!("collected data used"))
                .is_err()
        );
        assert!(s.intake.is_current().unwrap());
        s.finish(&mut f);
        f.finish();
    }
}

#[test]
fn conversation_completion_rejects_foreign_core_wrong_names_and_repeated_recording() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..4 {
        let (_files, registry) = registry(&[0, 1]);
        let mut f = Fixture::new(&registry, 0);
        let mut other = Fixture::new(&registry, 1);
        let s = Selected::new(&mut f);
        let (mut name, mut contact) = s.names();
        if case == 1 {
            name = [0x71; 16];
        }
        if case == 2 {
            contact = [0x72; 16];
        }
        let view = UntrustedViewV1::Conversation {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &name).unwrap(),
            contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &contact).unwrap(),
        };
        let guards = constraints(&s.resources, &flags());
        if case == 0 {
            assert!(
                other
                    .core
                    .record_owned_conversation_completion(&s.resources, &view, guards)
                    .is_err()
            );
        } else if case == 3 {
            f.core
                .record_owned_conversation_completion(&s.resources, &view, guards)
                .unwrap();
            let again = std::array::from_fn(|_| channel::TlsOutputConstraintV1::new(|| Ok(())));
            assert!(
                f.core
                    .record_owned_conversation_completion(&s.resources, &view, again)
                    .is_err()
            );
        } else {
            assert!(
                f.core
                    .record_owned_conversation_completion(&s.resources, &view, guards)
                    .is_err()
            );
        }
        f.core.close();
        other.core.close();
        drop(s);
        f.finish();
        other.finish();
    }
}

#[test]
fn conversation_output_checks_all_four_original_restrictions() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let s = Selected::new(&mut f);
        let failed = flags();
        s.stage(&mut f, &failed);
        if phase == 1 {
            terminal(&mut f, s.number);
        }
        if phase >= 2 {
            ready(&mut f, s.number);
        }
        if phase == 2 {
            f.client.consume_view(s.number).unwrap();
        }
        if phase == 3 {
            delivered(&mut f, &s);
        }
        failed[phase].set(true);
        bounded(|| {
            if f.core.poll_once().is_err() {
                return true;
            }
            let _ = f.client.poll_once();
            false
        });
        assert!(f.core.is_closed());
        drop(s);
        f.finish();
    }
}

#[test]
fn conversation_source_release_revokes_retained_names_and_all_native_fences() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let s = Selected::new(&mut f);
    let (name, contact) = s.names();
    s.stage(&mut f, &flags());
    ready(&mut f, s.number);
    delivered(&mut f, &s);
    acknowledge(&mut f.core, &mut f.client, s.number);
    super::super::release(&mut f, &contact, ControlDispositionV1::Applied);
    assert!(!s.resources.is_core_current().unwrap());
    assert!(!s.intake.is_current().unwrap());
    assert!(
        !f.core
            .state
            .as_ref()
            .unwrap()
            .conversation_reference(ReferenceKindV1::Conversation, &name)
    );
    assert!(s.resources.check_current().is_err());
    release(&mut f, &name, ControlDispositionV1::NoCurrentTarget);
    acknowledge(&mut f.core, &mut f.client, s.source.prepared.number);
    bounded(|| {
        f.core.poll_once().unwrap();
        !s.source.resources.is_core_current().unwrap()
    });
    f.core
        .finish_owned_contact_outcome(&s.source.resources)
        .unwrap();
    drop(s);
    f.finish();
}

#[test]
fn conversation_resources_charge_four_fences_and_abandon_on_active_drop_or_unwind() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for unwind in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let s = Selected::new(&mut f);
        let fences: [CoreConversationOutputFenceV1; 4] =
            std::array::from_fn(|_| s.resources.reserve_output_fence().unwrap());
        assert!(s.resources.reserve_output_fence().is_err());
        drop(fences);
        assert!(s.resources.reserve_output_fence().is_err());
        if unwind {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = s
                        .resources
                        .with_references::<()>(|_, _| panic!("controlled unwind"));
                }))
                .is_err()
            );
        }
        drop(s.resources);
        assert!(f.core.poll_once().is_err());
        drop((s.source, s.intake));
        f.finish();
    }
}

#[test]
fn conversation_preparation_suppresses_a_value_when_its_original_contact_is_released() {
    struct Prepared(Rc<Cell<bool>>);
    impl Drop for Prepared {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let s = Selected::new(&mut f);
    let fence = s.resources.reserve_output_fence().unwrap();
    let dropped = Rc::new(Cell::new(false));
    assert!(
        s.resources
            .with_references(|_, contact| {
                f.core
                    .state
                    .as_mut()
                    .unwrap()
                    .release_contact_outcome_reference(ReferenceKindV1::Contact, contact.opaque())
                    .unwrap();
                Prepared(Rc::clone(&dropped))
            })
            .is_err()
    );
    assert!(dropped.get());
    assert!(fence.check_current().is_err());
    assert!(fence.check_current().is_err());
    f.core.close();
    drop((s, fence));
    f.finish();
}

#[test]
fn resource_delegation_directly_rejects_original_and_foreign_owner_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for observation in 0..3 {
        for foreign_loss in [false, true] {
            if foreign_loss && observation != 0 {
                continue;
            }
            for loss in 0..5 {
                let (_files, registry) = registry(&[0, 1]);
                let mut f = Fixture::new(&registry, 0);
                let mut other = Fixture::new(&registry, 1);
                // Both account fixtures must be ready before testing expiry. This
                // allowance is fixed at construction and never refreshed below.
                let deadline = (loss == 4).then_some(5_000_000_000);
                let o = Outcome::new(&mut f, if foreign_loss { None } else { deadline });
                let foreign = Outcome::new(&mut other, if foreign_loss { deadline } else { None });
                o.stage(
                    &mut f,
                    ApplicationDispositionV1::Applied,
                    &Rc::new(Cell::new(false)),
                );
                let mut handoff = f
                    .core
                    .install_conversation_selection_handoff(&o.resources)
                    .unwrap();
                super::super::ready(&mut f, o.prepared.number);
                super::super::delivered(&mut f, &o, ApplicationDispositionV1::Applied);
                let work = selected(&mut f, &o, &mut handoff, o.prepared.number + 1)
                    .reserve_conversation_resources()
                    .unwrap();
                assert!(work.matches_outcome(&o.resources).unwrap());
                assert!(!work.matches_outcome(&foreign.resources).unwrap());
                work.check_completed_unlock(&f.intent).unwrap();
                assert!(work.check_completed_unlock(&other.intent).is_err());
                let original_remaining = o.prepared.work.remaining().unwrap();
                assert!(work.remaining().unwrap() <= original_remaining);
                let (lost, outcome) = if foreign_loss {
                    (&mut other, &foreign)
                } else {
                    (&mut f, &o)
                };
                match loss {
                    0 => lost
                        .core
                        .state
                        .as_ref()
                        .unwrap()
                        .history_ingress
                        .as_ref()
                        .unwrap()
                        .test_expire(),
                    1 => lost.intent.cancel(),
                    2 => lost.pool.close(),
                    3 => lost.core.close(),
                    4 => std::thread::sleep(
                        outcome.prepared.work.remaining().unwrap() + Duration::from_millis(5),
                    ),
                    _ => unreachable!(),
                }
                // The delegated operation must discover loss without a prior check making
                // the shared owner's refusal sticky. Foreign loss is an error,
                // not a successful report that the two live owners differ.
                let refused = match observation {
                    0 => work.matches_outcome(&outcome.resources).is_err(),
                    1 => work.check_completed_unlock(&lost.intent).is_err(),
                    2 => work.remaining().is_err(),
                    _ => unreachable!(),
                };
                assert!(refused);
                if foreign_loss {
                    work.check_current().unwrap();
                }
                f.core.close();
                other.core.close();
                drop((work, handoff, o, foreign));
                f.finish();
                other.finish();
            }
        }
    }
}

#[test]
fn resource_current_first_observes_history_unlock_storage_core_and_deadline_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let o = Outcome::new(&mut f, (loss == 4).then_some(5_000_000_000));
        o.stage(
            &mut f,
            ApplicationDispositionV1::Applied,
            &Rc::new(Cell::new(false)),
        );
        let mut handoff = f
            .core
            .install_conversation_selection_handoff(&o.resources)
            .unwrap();
        super::super::ready(&mut f, o.prepared.number);
        super::super::delivered(&mut f, &o, ApplicationDispositionV1::Applied);
        let work = selected(&mut f, &o, &mut handoff, o.prepared.number + 1)
            .reserve_conversation_resources()
            .unwrap();
        assert!(work.is_core_current().unwrap());
        match loss {
            0 => f
                .core
                .state
                .as_ref()
                .unwrap()
                .history_ingress
                .as_ref()
                .unwrap()
                .test_expire(),
            1 => f.intent.cancel(),
            2 => f.pool.close(),
            3 => f.core.close(),
            4 => {
                std::thread::sleep(o.prepared.work.remaining().unwrap() + Duration::from_millis(5));
            }
            _ => unreachable!(),
        }
        // No intervening owner check may make refusal sticky for this observer.
        assert!(!matches!(work.is_core_current(), Ok(true)));
        assert!(!matches!(work.is_core_current(), Ok(true)));
        f.core.close();
        drop((work, handoff, o));
        f.finish();
    }
}
