//! Encrypted intake with synthetic endpoint guards, not native resolution.
#[path = "core_conversation_delivery_tests.rs"]
mod delivery;
use super::*;
use crate::{CoreConversationSelectionHandoffV1, CoreConversationSelectionWorkV1};

fn selected(
    f: &mut Fixture,
    o: &Outcome,
    handoff: &mut CoreConversationSelectionHandoffV1,
    number: u64,
) -> CoreConversationSelectionWorkV1 {
    let name = o.name();
    queue(
        &mut f.core,
        &mut f.client,
        &request(
            number,
            UntrustedCommandV1::SelectConversation {
                contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &name).unwrap(),
            },
        ),
    );
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Accepted { request_number, command:CommandKindV1::SelectConversation } if request_number==number)
    );
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = handoff.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}
fn refused(f: &mut Fixture, number: u64) {
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Terminal {
        request_number, command:CommandKindV1::SelectConversation, completion:CompletionV1::Refused,
        effect:EffectDispositionV1::NotApplicable, refusal:Some(RefusalV1::Unavailable),
    } if request_number==number)
    );
    acknowledge(&mut f.core, &mut f.client, number);
}

#[test]
fn selection_requires_recording_publication_exact_contact_and_single_taken_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let o = Outcome::new(&mut f, None);
    o.stage(
        &mut f,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    let mut handoff = f
        .core
        .install_conversation_selection_handoff(&o.resources)
        .unwrap();
    ready(&mut f, o.prepared.number);
    let name = o.name();
    let n = o.prepared.number + 1;
    queue(
        &mut f.core,
        &mut f.client,
        &request(
            n,
            UntrustedCommandV1::SelectConversation {
                contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &name).unwrap(),
            },
        ),
    );
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    delivered(&mut f, &o, ApplicationDispositionV1::Applied);
    let work = selected(&mut f, &o, &mut handoff, n + 1);
    assert!(handoff.take_request().unwrap().is_none());
    assert!(work.matches_outcome(&o.resources).unwrap());
    work.check_completed_unlock(&f.intent).unwrap();
    let original = o.prepared.work.remaining().unwrap();
    assert!(work.remaining().unwrap() <= original);
    assert_eq!(
        format!("{work:?}"),
        "CoreConversationSelectionWorkV1([redacted])"
    );
    queue(
        &mut f.core,
        &mut f.client,
        &request(
            n + 2,
            UntrustedCommandV1::SelectConversation {
                contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &name).unwrap(),
            },
        ),
    );
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Busy,
            ..
        }
    ));
    work.refuse_unavailable().unwrap();
    refused(&mut f, n + 1);
    collect(&mut f, &o);
    assert!(!handoff.is_current().unwrap());
    drop(handoff);
    f.core.finish_owned_contact_outcome(&o.resources).unwrap();
    drop(o);
    f.finish();
}

#[test]
fn selection_installation_rejects_unrecorded_and_duplicate_outcomes() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for duplicate in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let o = Outcome::new(&mut f, None);
        let handoff = if duplicate {
            o.stage(
                &mut f,
                ApplicationDispositionV1::AlreadyApplied,
                &Rc::new(Cell::new(false)),
            );
            Some(
                f.core
                    .install_conversation_selection_handoff(&o.resources)
                    .unwrap(),
            )
        } else {
            None
        };
        assert!(
            f.core
                .install_conversation_selection_handoff(&o.resources)
                .is_err()
        );
        assert!(f.core.is_closed());
        drop((handoff, o));
        f.finish();
    }
}

#[test]
fn selection_matches_exact_outcome_and_unlock_owners() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut f = Fixture::new(&registry, 0);
    let mut other = Fixture::new(&registry, 1);
    let o = Outcome::new(&mut f, None);
    let foreign = Outcome::new(&mut other, None);
    o.stage(
        &mut f,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    let mut handoff = f
        .core
        .install_conversation_selection_handoff(&o.resources)
        .unwrap();
    ready(&mut f, o.prepared.number);
    delivered(&mut f, &o, ApplicationDispositionV1::Applied);
    let n = o.prepared.number + 1;
    let work = selected(&mut f, &o, &mut handoff, n);
    assert!(!work.matches_outcome(&foreign.resources).unwrap());
    assert!(work.check_completed_unlock(&other.intent).is_err());
    work.check_current().unwrap();
    work.refuse_unavailable().unwrap();
    refused(&mut f, n);
    collect(&mut f, &o);
    drop(handoff);
    drop(o);
    f.finish();
    drop(foreign);
    other.finish();
}

#[test]
fn selection_matching_directly_rejects_original_and_foreign_owner_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for foreign_loss in [false, true] {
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
            ready(&mut f, o.prepared.number);
            delivered(&mut f, &o, ApplicationDispositionV1::Applied);
            let work = selected(&mut f, &o, &mut handoff, o.prepared.number + 1);
            assert!(work.matches_outcome(&o.resources).unwrap());
            assert!(!work.matches_outcome(&foreign.resources).unwrap());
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
            // Matching itself must discover loss, without a prior check making
            // the shared owner's refusal sticky. Foreign loss is an error,
            // not a successful report that the two live owners differ.
            assert!(work.matches_outcome(&outcome.resources).is_err());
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

#[test]
fn unfinished_selection_or_intake_drop_closes_its_original_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for abandon_work in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let o = Outcome::new(&mut f, None);
        o.stage(
            &mut f,
            ApplicationDispositionV1::Applied,
            &Rc::new(Cell::new(false)),
        );
        let mut handoff = f
            .core
            .install_conversation_selection_handoff(&o.resources)
            .unwrap();
        ready(&mut f, o.prepared.number);
        delivered(&mut f, &o, ApplicationDispositionV1::Applied);
        if abandon_work {
            drop(selected(&mut f, &o, &mut handoff, o.prepared.number + 1));
            assert!(f.core.poll_once().is_err());
        }
        drop(handoff);
        assert!(f.core.poll_once().is_err());
        assert!(f.core.is_closed());
        drop(o);
        f.finish();
    }
}

#[test]
fn selection_installation_rejects_another_cores_recorded_outcome() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut f = Fixture::new(&registry, 0);
    let mut other = Fixture::new(&registry, 1);
    let o = Outcome::new(&mut f, None);
    let foreign = Outcome::new(&mut other, None);
    o.stage(
        &mut f,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    foreign.stage(
        &mut other,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    assert!(
        other
            .core
            .install_conversation_selection_handoff(&o.resources)
            .is_err()
    );
    assert!(other.core.is_closed());
    o.resources.check_current().unwrap();
    f.core.close();
    drop((o, foreign));
    f.finish();
    other.finish();
}

#[test]
fn held_selection_cannot_outlive_input_unlock_storage_core_or_original_deadline() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let o = Outcome::new(&mut f, if loss == 4 { Some(500_000_000) } else { None });
        o.stage(
            &mut f,
            ApplicationDispositionV1::Applied,
            &Rc::new(Cell::new(false)),
        );
        let mut handoff = f
            .core
            .install_conversation_selection_handoff(&o.resources)
            .unwrap();
        ready(&mut f, o.prepared.number);
        delivered(&mut f, &o, ApplicationDispositionV1::Applied);
        let work = selected(&mut f, &o, &mut handoff, o.prepared.number + 1);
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
        assert!(work.check_current().is_err());
        assert!(work.remaining().is_err());
        assert!(work.matches_outcome(&o.resources).is_err());
        f.core.close();
        drop((work, handoff, o));
        f.finish();
    }
}

#[test]
fn contact_release_revokes_held_selection_and_refuses_without_a_result() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let o = Outcome::new(&mut f, None);
    o.stage(
        &mut f,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    let mut handoff = f
        .core
        .install_conversation_selection_handoff(&o.resources)
        .unwrap();
    ready(&mut f, o.prepared.number);
    delivered(&mut f, &o, ApplicationDispositionV1::Applied);
    let n = o.prepared.number + 1;
    let work = selected(&mut f, &o, &mut handoff, n);
    let name = o.name();
    let generation = f.core.state.as_ref().unwrap().generation;
    f.client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Contact, &name).unwrap())
        .unwrap();
    let (mut invalidated, mut receipt, mut terminal) = (false, false, false);
    bounded(|| {
        match next_event(&mut f.core, &mut f.client) {
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                terminal: false, ..
            }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            } => {
                assert!(!receipt);
                receipt = true;
            }
            PeerRequestEventV1::Terminal {
                request_number,
                command: CommandKindV1::SelectConversation,
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::NotApplicable,
                // Resource release invalidates the attachment generation.
                refusal: Some(RefusalV1::Stale),
            } if request_number == n => {
                assert!(!terminal);
                terminal = true;
            }
            _ => panic!("unexpected selection retirement event"),
        }
        invalidated && receipt && terminal
    });
    assert_eq!(f.core.state.as_ref().unwrap().generation, generation + 1);
    assert!(work.check_current().is_err());
    assert!(!handoff.is_current().unwrap());
    drop((work, handoff));
    acknowledge(&mut f.core, &mut f.client, n);
    acknowledge(&mut f.core, &mut f.client, o.prepared.number);
    bounded(|| {
        f.core.poll_once().unwrap();
        !o.resources.is_core_current().unwrap()
    });
    f.core.finish_owned_contact_outcome(&o.resources).unwrap();
    drop(o);
    f.finish();
}
