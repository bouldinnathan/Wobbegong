// Full encrypted intake with the existing controlled completed-unlock/draft
// fixture. These tests establish no native send, queueing, encryption or consent.
use super::*;
use crate::{CoreMessageSendHandoffV1, CoreMessageSendWorkV1};

#[path = "core_message_send_context_tests.rs"]
mod context_tests;
#[path = "core_message_send_retirement_tests.rs"]
mod retirement_tests;

fn queue_send(f: &mut Fixture, number: u64, name: &[u8; 16]) {
    queue(
        &mut f.core,
        &mut f.client,
        &request(
            number,
            UntrustedCommandV1::SendDm {
                draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, name).unwrap(),
            },
        ),
    );
}
fn accept(f: &mut Fixture, number: u64, name: &[u8; 16]) {
    queue_send(f, number, name);
    bounded(|| {
        f.core.poll_once().unwrap();
        f.core
            .state
            .as_ref()
            .unwrap()
            .requests
            .iter()
            .flatten()
            .any(|r| r.number == number && r.phase == Phase::Capture)
    });
    bounded(|| {
        f.core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = f.client.with_next_event(|e| e).unwrap() else {
            return false;
        };
        assert!(
            matches!(event, PeerRequestEventV1::Accepted { request_number, command: CommandKindV1::SendDm } if request_number == number)
        );
        true
    });
}
fn take(f: &mut Fixture, handoff: &mut CoreMessageSendHandoffV1) -> CoreMessageSendWorkV1 {
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = handoff.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}
fn prepared(
    f: &mut Fixture,
    handoff: &mut CoreMessageDraftHandoffV1,
    published: bool,
) -> (
    CoreMessageDraftWorkV1,
    CoreMessageDraftResourcesV1,
    [u8; 16],
) {
    accepted_draft(f, 5);
    let work = take_draft(f, handoff);
    let resources = work.reserve_draft_resources().unwrap();
    let name = stage(f, &resources, &flags()).unwrap();
    ready(f);
    if published {
        consume(f);
    }
    (work, resources, name)
}
fn refused(f: &mut Fixture, number: u64, attempted: bool) {
    let PeerRequestEventV1::Terminal {
        request_number,
        command,
        completion,
        effect,
        refusal,
    } = next_event(&mut f.core, &mut f.client)
    else {
        panic!("expected send terminal");
    };
    assert_eq!(
        (request_number, command, completion, effect, refusal),
        (
            number,
            CommandKindV1::SendDm,
            CompletionV1::Refused,
            if attempted {
                EffectDispositionV1::Indeterminate
            } else {
                EffectDispositionV1::NotApplied
            },
            Some(if attempted {
                RefusalV1::Indeterminate
            } else {
                RefusalV1::Unavailable
            }),
        )
    );
    assert_eq!(
        f.client.consume_view(number).unwrap(),
        ViewControlResultV1::NoView
    );
    acknowledge(&mut f.core, &mut f.client, number);
}

#[test]
fn core_send_check_first_observes_original_loss_and_foreign_draft_parent() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, true, 0);
        let mut b = Fixture::new(&registry, true, 1);
        let ad = a.core.install_message_draft_handoff(&a.catalogue).unwrap();
        let bd = b.core.install_message_draft_handoff(&b.catalogue).unwrap();
        let intake = a.core.install_message_send_handoff(&ad).unwrap();
        a.core.poll_once().unwrap();
        let mut ad = Some(ad);
        let mut intake = Some(intake);
        let mut displaced = None;
        match loss {
            0 => drop(ad.take()),
            1 => drop(intake.take()),
            2 => a.intent.cancel(),
            3 => a.pool.close(),
            4 => {
                let foreign = b.core.state.as_ref().unwrap().draft_handoff.clone();
                displaced =
                    std::mem::replace(&mut a.core.state.as_mut().unwrap().draft_handoff, foreign);
            }
            _ => unreachable!(),
        }
        // Validation must be the first observer; no work/intake check may
        // pre-retire the original owner on its behalf.
        if loss == 4 {
            // Deliberately corrupt only the private parent slot. Restore it
            // before teardown so closing A cannot retire B's injected intake.
            let state = a.core.state.as_mut().unwrap();
            assert!(state.check().is_err());
            state.draft_handoff = displaced.take();
            a.core.close();
        } else {
            assert!(a.core.poll_once().is_err());
        }
        assert!(a.core.is_closed());
        b.core.poll_once().unwrap();
        b.core.close();
        drop((ad, bd, intake, displaced));
        a.finish();
        b.finish();
    }
}

#[test]
fn send_is_once_only_exact_draft_bound_charged_and_never_a_success() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
    let (draft, resources, name) = prepared(&mut f, &mut drafts, true);
    queue_send(&mut f, 6, &name);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Unavailable,
            ..
        }
    ));
    let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
    assert!(intake.take_request().unwrap().is_none());
    let remaining = draft.remaining().unwrap();
    accept(&mut f, 7, &name);
    assert!(intake.take_request().unwrap().is_none());
    let before = f.pool.test_usage().0;
    let mut work = take(&mut f, &mut intake);
    assert!(f.pool.test_usage().0 >= before + work.backing_limit());
    assert!(intake.take_request().unwrap().is_none());
    work.check_draft_resources(&resources).unwrap();
    work.check_completed_unlock(&f.intent).unwrap();
    assert!(work.remaining().unwrap() <= remaining);
    assert_eq!(
        f.core
            .state
            .as_ref()
            .unwrap()
            .requests
            .iter()
            .flatten()
            .find(|r| r.number == 7)
            .unwrap()
            .work_deadline,
        f.deadline
    );
    let charge = work.reserve_native_data().unwrap();
    assert_eq!(charge.backing_limit(), work.backing_limit());
    assert!(work.reserve_native_data().is_err());
    work.check_native_data(&charge).unwrap();
    acknowledge(&mut f.core, &mut f.client, 5);
    work.check_current().unwrap();
    for number in [8, 9] {
        queue_send(&mut f, number, &name);
        assert!(matches!(
            next_event(&mut f.core, &mut f.client),
            PeerRequestEventV1::Rejected {
                refusal: RefusalV1::Stale,
                ..
            }
        ));
    }
    work.refuse_unavailable().unwrap();
    refused(&mut f, 7, false);
    let before = f.pool.test_usage().0;
    drop(charge);
    assert!(before - f.pool.test_usage().0 >= 32 * 1024);
    queue_send(&mut f, 10, &name);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    release_delivery_reference(&mut f.core, &mut f.client, ReferenceKindV1::Draft, &name);
    bounded(|| {
        f.core.poll_once().unwrap();
        !resources.is_core_current().unwrap()
    });
    drop((resources, draft));
    f.core.close();
    assert!(!intake.is_current().unwrap());
    drop((intake, drafts));
    f.finish();
}

#[test]
fn send_refuses_unknown_unpublished_released_and_release_before_capture() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
        let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
        let (draft, resources, name) = prepared(&mut f, &mut drafts, cut != 1);
        if cut == 3 {
            accept(&mut f, 6, &name);
        }
        if cut >= 2 {
            f.core
                .state
                .as_mut()
                .unwrap()
                .release_draft_reference(ReferenceKindV1::Draft, &name)
                .unwrap();
        }
        if cut == 3 {
            assert!(matches!(
                next_event(&mut f.core, &mut f.client),
                PeerRequestEventV1::Terminal {
                    completion: CompletionV1::Refused,
                    effect: EffectDispositionV1::NotApplied,
                    refusal: Some(RefusalV1::Stale),
                    ..
                }
            ));
        } else {
            queue_send(&mut f, 6, if cut == 0 { &[8; 16] } else { &name });
            assert!(matches!(
                next_event(&mut f.core, &mut f.client),
                PeerRequestEventV1::Rejected {
                    refusal: RefusalV1::Stale,
                    ..
                }
            ));
        }
        assert!(intake.take_request().unwrap().is_none());
        f.core.close();
        drop((draft, resources, intake, drafts));
        f.finish();
    }
}

#[test]
fn send_installation_cannot_cross_cores_or_duplicate_the_original_intake() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for duplicate in [false, true] {
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, true, 0);
        let mut b = Fixture::new(&registry, true, 1);
        let ad = a.core.install_message_draft_handoff(&a.catalogue).unwrap();
        let bd = b.core.install_message_draft_handoff(&b.catalogue).unwrap();
        let intake = a.core.install_message_send_handoff(&ad).unwrap();
        assert!(
            a.core
                .install_message_send_handoff(if duplicate { &ad } else { &bd })
                .is_err()
        );
        assert!(a.core.is_closed());
        b.core.close();
        drop((intake, ad, bd));
        a.finish();
        b.finish();
    }
}

#[test]
fn send_backing_exhaustion_refuses_without_renewing_consumed_draft_eligibility() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
    let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
    let (draft, resources, name) = prepared(&mut f, &mut drafts, true);
    accept(&mut f, 6, &name);
    f.core.poll_once().unwrap();
    let state = f.core.state.as_mut().unwrap();
    let mut charges = std::vec::Vec::new();
    while let Ok(charge) = state.storage.charge_core_work_metadata(1024) {
        charges.push(charge);
    }
    assert!(intake.take_request().is_err());
    drop(charges);
    assert!(intake.take_request().unwrap().is_none());
    refused(&mut f, 6, false);
    queue_send(&mut f, 7, &name);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    f.core.close();
    drop((draft, resources, intake, drafts));
    f.finish();
}

#[test]
fn send_rejects_foreign_draft_charge_and_unlock_without_marking_dispatch() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, true, 0);
    let mut b = Fixture::new(&registry, true, 1);
    let mut ad = a.core.install_message_draft_handoff(&a.catalogue).unwrap();
    let mut bd = b.core.install_message_draft_handoff(&b.catalogue).unwrap();
    let mut ah = a.core.install_message_send_handoff(&ad).unwrap();
    let mut bh = b.core.install_message_send_handoff(&bd).unwrap();
    let (aw, ar, an) = prepared(&mut a, &mut ad, true);
    let (bw, br, bn) = prepared(&mut b, &mut bd, true);
    accept(&mut a, 6, &an);
    accept(&mut b, 6, &bn);
    let mut send_a = take(&mut a, &mut ah);
    let mut send_b = take(&mut b, &mut bh);
    let ac = send_a.reserve_native_data().unwrap();
    let bc = send_b.reserve_native_data().unwrap();
    assert!(send_a.check_draft_resources(&br).is_err());
    assert!(send_a.check_completed_unlock(&b.intent).is_err());
    assert!(send_a.begin_dispatch_attempt(&br, &ac).is_err());
    assert!(send_a.begin_dispatch_attempt(&ar, &bc).is_err());
    send_a.refuse_unavailable().unwrap();
    send_b.refuse_unavailable().unwrap();
    refused(&mut a, 6, false);
    refused(&mut b, 6, false);
    a.core.close();
    b.core.close();
    drop((ac, bc, aw, ar, bw, br, ah, bh, ad, bd));
    a.finish();
    b.finish();
}

#[test]
fn send_dispatch_uncertainty_survives_repeat_refusal_source_release_and_cancellation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
        let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
        let (draft, resources, name) = prepared(&mut f, &mut drafts, true);
        accept(&mut f, 6, &name);
        let mut work = take(&mut f, &mut intake);
        let charge = work.reserve_native_data().unwrap();
        work.begin_dispatch_attempt(&resources, &charge).unwrap();
        match cut {
            0 => work.refuse_unavailable().unwrap(),
            1 => {
                assert!(work.begin_dispatch_attempt(&resources, &charge).is_err());
                drop(work);
            }
            2 => {
                f.core
                    .state
                    .as_mut()
                    .unwrap()
                    .release_draft_reference(ReferenceKindV1::Draft, &name)
                    .unwrap();
                assert!(work.check_current().is_err());
                drop(work);
            }
            _ => {
                f.core.state.as_mut().unwrap().cancel_send_handoff();
                assert!(work.check_current().is_err());
                drop(work);
            }
        }
        refused(&mut f, 6, true);
        f.core.close();
        drop((charge, draft, resources, intake, drafts));
        f.finish();
    }
}

#[test]
fn unfinished_send_work_or_intake_drop_abandons_the_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for drop_work in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
        let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
        let (draft, resources, name) = prepared(&mut f, &mut drafts, true);
        accept(&mut f, 6, &name);
        let work = take(&mut f, &mut intake);
        let mut work = Some(work);
        let mut intake = Some(intake);
        if drop_work {
            drop(work.take());
        } else {
            drop(intake.take());
        }
        assert!(f.core.poll_once().is_err());
        assert!(f.core.is_closed());
        drop((work, intake, draft, resources, drafts));
        f.finish();
    }
}

#[test]
fn send_source_release_or_expiry_before_dispatch_cannot_mark_an_attempt() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for expiry in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
        let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
        let (draft, resources, name) = prepared(&mut f, &mut drafts, true);
        accept(&mut f, 6, &name);
        if expiry {
            let state = f.core.state.as_mut().unwrap();
            let i = state.index(6).unwrap();
            state.requests[i].as_mut().unwrap().work_deadline =
                state.check().unwrap() + 300_000_000;
        }
        let mut work = take(&mut f, &mut intake);
        let charge = work.reserve_native_data().unwrap();
        if expiry {
            std::thread::sleep(Duration::from_millis(350));
        } else {
            f.core
                .state
                .as_mut()
                .unwrap()
                .release_draft_reference(ReferenceKindV1::Draft, &name)
                .unwrap();
        }
        assert!(work.begin_dispatch_attempt(&resources, &charge).is_err());
        let state = f.core.state.as_ref().unwrap();
        let r = state.requests[state.index(6).unwrap()].as_ref().unwrap();
        assert_eq!(r.effect(false).unwrap(), EffectDispositionV1::NotApplied);
        drop(work);
        f.core.close();
        drop((charge, draft, resources, intake, drafts));
        f.finish();
    }
}
