//! Real encrypted intake with synthetic unlock/native previews; no authentication.
#[path = "core_contact_authentication_backing_tests.rs"]
mod authentication_backing_tests;
#[path = "core_contact_abandonment_retirement_tests.rs"]
mod retirement_tests;
use super::*;
use crate::{
    CoreContactAbandonmentConfirmationHandoffV1, CoreContactAbandonmentConfirmationWorkV1,
};

fn confirm(name: &[u8; 16]) -> UntrustedCommandV1<'_> {
    UntrustedCommandV1::AbandonContactOperation {
        intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, name).unwrap(),
    }
}
fn install(f: &mut Fixture, p: &Prepared) -> CoreContactAbandonmentConfirmationHandoffV1 {
    f.core
        .install_contact_abandonment_confirmation_handoff(&p.intake)
        .unwrap()
}
fn deliver(f: &mut Fixture, p: &Prepared) {
    p.stage(f, &Rc::new(Cell::new(false)));
    preview_ready(f);
    preview_delivered(f, p);
}
fn accept(f: &mut Fixture, name: &[u8; 16]) {
    queue(&mut f.core, &mut f.client, &request(6, confirm(name)));
    bounded(|| {
        f.core.poll_once().unwrap();
        f.core
            .state
            .as_ref()
            .unwrap()
            .requests
            .iter()
            .flatten()
            .any(|r| r.number == 6 && r.phase == Phase::Capture)
    });
    bounded(|| {
        f.core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = f.client.with_next_event(|e| e).unwrap() else {
            return false;
        };
        assert!(matches!(
            event,
            PeerRequestEventV1::Accepted {
                request_number: 6,
                command: CommandKindV1::AbandonContactOperation
            }
        ));
        true
    });
}
fn take(
    f: &mut Fixture,
    intake: &mut CoreContactAbandonmentConfirmationHandoffV1,
) -> CoreContactAbandonmentConfirmationWorkV1 {
    f.core.poll_once().unwrap();
    intake.take_request().unwrap().unwrap()
}
fn terminal(f: &mut Fixture, refusal: RefusalV1) {
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Terminal {
        request_number: 6, command: CommandKindV1::AbandonContactOperation,
        completion: CompletionV1::Refused, effect: EffectDispositionV1::NotApplied,
        refusal: Some(actual),
    } if actual == refusal)
    );
    assert_eq!(f.client.consume_view(6), Ok(ViewControlResultV1::NoView));
    f.ack(6);
}

#[test]
fn abandonment_confirmation_consumes_once_and_retains_exact_source_after_ack() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let mut p = Prepared::new(&mut f, true);
    let mut intake = install(&mut f, &p);
    deliver(&mut f, &p);
    let before = p.resources.remaining().unwrap();
    accept(&mut f, &p.name);
    assert!(intake.take_request().unwrap().is_none());
    let mut work = take(&mut f, &mut intake);
    assert!(intake.take_request().unwrap().is_none());
    assert!(work.remaining().unwrap() <= before);
    work.matches_preview(&p.resources).unwrap();
    work.check_completed_unlock(&f.intent).unwrap();
    assert!(!p.resources.is_published_intent(&p.reference()).unwrap());
    f.ack(5);
    assert!(p.resources.is_core_current().unwrap());
    work.check_current().unwrap();
    queue(&mut f.core, &mut f.client, &request(7, confirm(&p.name)));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            request_number: 7,
            command: CommandKindV1::AbandonContactOperation,
            refusal: RefusalV1::Stale,
        }
    ));
    let state = f.core.state.as_ref().unwrap();
    assert!(
        state.requests[state.index(6).unwrap()]
            .as_ref()
            .unwrap()
            .effect(true)
            .is_err()
    );
    work.refuse_unavailable().unwrap();
    assert!(work.refuse_unavailable().is_err());
    terminal(&mut f, RefusalV1::Unavailable);
    bounded(|| {
        f.core.poll_once().unwrap();
        !p.resources.is_core_current().unwrap()
    });
    accept_preparation(&mut f, 8, &p.operation);
    let next = take_preparation(&mut f, &mut p.intake)
        .reserve_native_resources()
        .unwrap();
    assert!(
        next.with_preview_references(|name, _| !name.opaque().eq(&p.name))
            .unwrap()
    );
    next.refuse_unavailable().unwrap();
    super::terminal(&mut f, 8, RefusalV1::Unavailable);
    f.core.close();
    drop((work, intake, p));
    f.finish();
}

#[test]
fn abandonment_confirmation_rejects_unknown_unpublished_released_and_capture_race() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let p = Prepared::new(&mut f, true);
        let mut intake = install(&mut f, &p);
        p.stage(&mut f, &Rc::new(Cell::new(false)));
        preview_ready(&mut f);
        if case != 1 {
            preview_delivered(&mut f, &p);
        }
        if case == 3 {
            accept(&mut f, &p.name);
        }
        if case >= 2 {
            f.core
                .state
                .as_mut()
                .unwrap()
                .release_abandonment_reference(ReferenceKindV1::Intent, &p.name)
                .unwrap();
        }
        if case == 3 {
            terminal(&mut f, RefusalV1::Stale);
        } else {
            queue(
                &mut f.core,
                &mut f.client,
                &request(6, confirm(if case == 0 { &[0xda; 16] } else { &p.name })),
            );
            assert!(matches!(
                next_event(&mut f.core, &mut f.client),
                PeerRequestEventV1::Rejected {
                    request_number: 6,
                    command: CommandKindV1::AbandonContactOperation,
                    refusal: RefusalV1::Stale,
                }
            ));
        }
        assert!(intake.take_request().unwrap().is_none());
        f.core.close();
        drop((p, intake));
        f.finish();
    }
}

#[test]
fn abandonment_confirmation_refuses_foreign_and_duplicate_installation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for foreign in [false, true] {
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, 0);
        let mut b = Fixture::new(&registry, 1);
        let p = Prepared::new(&mut a, true);
        let q = Prepared::new(&mut b, true);
        let intake = (!foreign).then(|| install(&mut a, &p));
        assert!(
            a.core
                .install_contact_abandonment_confirmation_handoff(if foreign {
                    &q.intake
                } else {
                    &p.intake
                })
                .is_err()
        );
        assert!(a.core.is_closed());
        b.core.close();
        drop((intake, p, q));
        a.finish();
        b.finish();
    }
}

#[test]
fn abandonment_confirmation_equal_numbered_foreign_preview_or_unlock_cannot_substitute() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let p = Prepared::new(&mut a, true);
    let q = Prepared::new(&mut b, true);
    let mut intake = install(&mut a, &p);
    deliver(&mut a, &p);
    deliver(&mut b, &q);
    accept(&mut a, &p.name);
    let mut work = take(&mut a, &mut intake);
    assert!(work.matches_preview(&q.resources).is_err());
    assert!(work.check_completed_unlock(&b.intent).is_err());
    work.matches_preview(&p.resources).unwrap();
    work.refuse_unavailable().unwrap();
    terminal(&mut a, RefusalV1::Unavailable);
    a.core.close();
    b.core.close();
    drop((work, intake, p, q));
    a.finish();
    b.finish();
}

#[test]
fn abandonment_confirmation_original_release_scope_and_storage_loss_revoke_without_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let p = Prepared::new(&mut f, true);
        let mut intake = install(&mut f, &p);
        deliver(&mut f, &p);
        accept(&mut f, &p.name);
        let work = take(&mut f, &mut intake);
        match cut {
            0 => f
                .core
                .state
                .as_mut()
                .unwrap()
                .release_journal_reference(ReferenceKindV1::ContactOperation, &p.operation)
                .unwrap(),
            1 => f.core.state.as_mut().unwrap().cancel_catalogue_handoff(),
            2 => f.core.state.as_mut().unwrap().storage.close(),
            _ => f.core.close(),
        }
        assert!(work.check_current().is_err());
        assert!(work.remaining().is_err());
        f.core.close();
        drop((work, intake, p));
        f.finish();
    }
}

#[test]
fn abandonment_confirmation_original_deadline_expires_queued_and_held() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for held in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let p = Prepared::new(&mut f, true);
        let mut intake = install(&mut f, &p);
        deliver(&mut f, &p);
        accept(&mut f, &p.name);
        let state = f.core.state.as_mut().unwrap();
        let index = state.index(6).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline =
            state.check().unwrap() + 300_000_000;
        f.core.poll_once().unwrap();
        let work = held.then(|| intake.take_request().unwrap().unwrap());
        std::thread::sleep(Duration::from_millis(305));
        if let Some(work) = &work {
            assert!(work.remaining().is_err());
        } else {
            assert!(intake.take_request().is_err());
        }
        f.core.close();
        drop((work, intake, p));
        f.finish();
    }
}

#[test]
fn abandonment_confirmation_drop_fails_closed_and_live_work_retains_its_charge() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for drop_intake in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let p = Prepared::new(&mut f, true);
        let mut intake = install(&mut f, &p);
        deliver(&mut f, &p);
        accept(&mut f, &p.name);
        let work = take(&mut f, &mut intake);
        let bound = work.backing_limit();
        assert_eq!(
            format!("{work:?}"),
            "CoreContactAbandonmentConfirmationWorkV1([redacted])"
        );
        let mut work = Some(work);
        let mut intake = Some(intake);
        if drop_intake {
            drop(intake.take());
        } else {
            drop(work.take());
        }
        assert!(f.core.poll_once().is_err());
        assert!(f.core.is_closed());
        drop((p, intake));
        if drop_intake {
            assert!(f.pool.test_usage().0 >= bound);
            let before = f.pool.test_usage().0;
            drop(work.take());
            assert!(before - f.pool.test_usage().0 >= bound);
        }
        f.finish();
    }
}

#[test]
fn abandonment_confirmation_exhaustion_installs_no_partial_intake_or_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for capture in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let p = Prepared::new(&mut f, true);
        let mut intake = capture.then(|| install(&mut f, &p));
        if capture {
            deliver(&mut f, &p);
            accept(&mut f, &p.name);
        }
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
        p.resources.check_current().unwrap();
        if capture {
            assert!(p.resources.is_published_intent(&p.reference()).unwrap());
            assert!(f.core.poll_once().is_err());
            assert!(intake.as_mut().unwrap().take_request().is_err());
        } else {
            assert!(
                f.core
                    .install_contact_abandonment_confirmation_handoff(&p.intake)
                    .is_err()
            );
        }
        assert!(f.core.is_closed());
        drop((charges, intake, p));
        f.finish();
    }
}

// Actual encrypted request/terminal paths with controlled dispatch bookkeeping.
// No account result, human consent, output retirement or storage write is supplied.
mod dispatch_effect_tests {
    use super::*;
    use crate::core_session::catalogue_request::contact_journal::abandonment::confirmation::DispatchEffect;

    fn prepared(
        f: &mut Fixture,
    ) -> (
        Prepared,
        CoreContactAbandonmentConfirmationHandoffV1,
        CoreContactAbandonmentConfirmationWorkV1,
    ) {
        let p = Prepared::new(f, true);
        let mut intake = install(f, &p);
        deliver(f, &p);
        accept(f, &p.name);
        let work = take(f, &mut intake);
        (p, intake, work)
    }

    fn effect(f: &Fixture) -> Rc<DispatchEffect> {
        let state = f.core.state.as_ref().unwrap();
        Rc::clone(
            state.requests[state.index(6).unwrap()]
                .as_ref()
                .unwrap()
                .abandonment_dispatch_effect
                .as_ref()
                .unwrap(),
        )
    }

    fn uncertain_terminal(f: &mut Fixture) {
        assert!(matches!(
            next_event(&mut f.core, &mut f.client),
            PeerRequestEventV1::Terminal {
                request_number: 6,
                command: CommandKindV1::AbandonContactOperation,
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::Indeterminate,
                refusal: Some(RefusalV1::Indeterminate),
            }
        ));
        assert_eq!(f.client.consume_view(6), Ok(ViewControlResultV1::NoView));
    }

    #[test]
    fn abandonment_dispatch_backing_alone_keeps_refusal_not_applied() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let (p, intake, mut work) = prepared(&mut f);
        let backing = work.reserve_authentication_backing().unwrap();
        let marker = effect(&f);
        assert!(!marker.attempted());
        work.refuse_unavailable().unwrap();
        drop((backing, work));
        terminal(&mut f, RefusalV1::Unavailable);
        assert!(!marker.attempted());
        f.core.close();
        drop((marker, intake, p));
        f.finish();
    }

    #[test]
    fn abandonment_dispatch_once_only_survives_refused_owner_drop() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for repeat in [false, true] {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, 0);
            let (p, mut intake, mut work) = prepared(&mut f);
            let backing = work.reserve_authentication_backing().unwrap();
            let earlier = work.remaining().unwrap();
            let before = f.pool.test_usage();
            work.begin_dispatch_attempt(&backing).unwrap();
            assert_eq!(f.pool.test_usage(), before);
            assert!(work.remaining().unwrap() <= earlier);
            work.matches_preview(&p.resources).unwrap();
            work.check_completed_unlock(&f.intent).unwrap();
            let state = f.core.state.as_ref().unwrap();
            assert!(
                state.requests[state.index(6).unwrap()]
                    .as_ref()
                    .unwrap()
                    .effect(true)
                    .is_err()
            );
            if repeat {
                assert!(work.begin_dispatch_attempt(&backing).is_err());
                assert!(work.check_current().is_err());
            } else {
                work.refuse_unavailable().unwrap();
            }
            let marker = Rc::downgrade(&effect(&f));
            drop((backing, work));
            uncertain_terminal(&mut f);
            assert!(intake.take_request().unwrap().is_none());
            assert!(marker.upgrade().unwrap().attempted());
            f.ack(6);
            assert!(marker.upgrade().is_none());
            f.core.close();
            drop((intake, p));
            f.finish();
        }
    }

    #[test]
    fn abandonment_dispatch_foreign_equal_numbered_backing_cannot_mark_either_request() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, 0);
        let mut b = Fixture::new(&registry, 1);
        let (p, intake, mut work) = prepared(&mut a);
        let (q, other_intake, mut other_work) = prepared(&mut b);
        let backing = work.reserve_authentication_backing().unwrap();
        let other_backing = other_work.reserve_authentication_backing().unwrap();
        assert!(work.begin_dispatch_attempt(&other_backing).is_err());
        assert!(other_work.begin_dispatch_attempt(&other_backing).is_err());
        assert!(!effect(&a).attempted());
        assert!(!effect(&b).attempted());
        backing.check_work(&work).unwrap();
        work.refuse_unavailable().unwrap();
        other_work.refuse_unavailable().unwrap();
        terminal(&mut a, RefusalV1::Unavailable);
        terminal(&mut b, RefusalV1::Unavailable);
        a.core.close();
        b.core.close();
        drop((
            backing,
            other_backing,
            work,
            other_work,
            intake,
            other_intake,
            p,
            q,
        ));
        a.finish();
        b.finish();
    }

    #[test]
    fn abandonment_dispatch_original_loss_before_marking_remains_not_applied() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for loss in 0..5 {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, 0);
            let (p, intake, mut work) = prepared(&mut f);
            let backing = work.reserve_authentication_backing().unwrap();
            let marker = effect(&f);
            match loss {
                0 => work.refuse_unavailable().unwrap(),
                1 => f
                    .core
                    .state
                    .as_mut()
                    .unwrap()
                    .cancel_abandonment_confirmation_handoff(),
                2 => f.core.close(),
                3 => f
                    .core
                    .state
                    .as_mut()
                    .unwrap()
                    .release_journal_reference(ReferenceKindV1::ContactOperation, &p.operation)
                    .unwrap(),
                4 => f.pool.close(),
                _ => unreachable!(),
            }
            assert!(work.begin_dispatch_attempt(&backing).is_err());
            assert!(!marker.attempted());
            f.core.close();
            drop((backing, work, intake, p));
            assert!(f.pool.test_usage().0 > 0);
            drop(marker);
            f.finish();
        }
    }

    #[test]
    fn abandonment_dispatch_uncertainty_survives_cancellation_and_boundary_loss() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for loss in 0..6 {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, 0);
            let (p, intake, mut work) = prepared(&mut f);
            let backing = work.reserve_authentication_backing().unwrap();
            work.begin_dispatch_attempt(&backing).unwrap();
            let marker = effect(&f);
            match loss {
                0 => f
                    .core
                    .state
                    .as_mut()
                    .unwrap()
                    .cancel_abandonment_confirmation_handoff(),
                1 => f
                    .core
                    .state
                    .as_mut()
                    .unwrap()
                    .invalidate_observation_views()
                    .unwrap(),
                2 => f.intent.cancel(),
                3 => f
                    .core
                    .state
                    .as_mut()
                    .unwrap()
                    .release_journal_reference(ReferenceKindV1::ContactOperation, &p.operation)
                    .unwrap(),
                4 => f.pool.close(),
                5 => f.core.close(),
                _ => unreachable!(),
            }
            assert!(work.begin_dispatch_attempt(&backing).is_err());
            assert!(marker.attempted());
            if loss == 0 {
                uncertain_terminal(&mut f);
            } else if loss != 5 {
                // Retain the existing output fence: lost source/transport closes
                // instead of manufacturing any replacement success/refusal view.
                assert!(f.core.poll_once().is_err());
                assert!(f.core.is_closed());
            }
            f.core.close();
            drop((backing, work, intake, p));
            assert!(marker.attempted());
            drop(marker);
            f.finish();
        }
    }

    #[test]
    fn abandonment_dispatch_deadline_never_renews_or_clears_prior_uncertainty() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for attempt in [false, true] {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, 0);
            let p = Prepared::new(&mut f, true);
            let mut intake = install(&mut f, &p);
            deliver(&mut f, &p);
            accept(&mut f, &p.name);
            let state = f.core.state.as_mut().unwrap();
            let index = state.index(6).unwrap();
            state.requests[index].as_mut().unwrap().work_deadline =
                state.check().unwrap() + 300_000_000;
            let mut work = take(&mut f, &mut intake);
            let backing = work.reserve_authentication_backing().unwrap();
            let marker = effect(&f);
            if attempt {
                work.begin_dispatch_attempt(&backing).unwrap();
            }
            std::thread::sleep(Duration::from_millis(305));
            assert!(work.begin_dispatch_attempt(&backing).is_err());
            assert_eq!(marker.attempted(), attempt);
            f.core.close();
            drop((marker, backing, work, intake, p));
            f.finish();
        }
    }

    #[test]
    fn abandonment_dispatch_charge_survives_ack_and_active_drop_still_closes() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for active_drop in [false, true] {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, 0);
            let (p, intake, mut work) = prepared(&mut f);
            let backing = work.reserve_authentication_backing().unwrap();
            work.begin_dispatch_attempt(&backing).unwrap();
            let marker = Rc::downgrade(&effect(&f));
            if active_drop {
                drop(work);
                assert!(marker.upgrade().unwrap().attempted());
                assert!(f.core.poll_once().is_err());
                assert!(f.core.is_closed());
                // The abandoned intake still retains its charged pending work.
                assert!(marker.upgrade().unwrap().attempted());
            } else {
                work.refuse_unavailable().unwrap();
                uncertain_terminal(&mut f);
                f.ack(6);
                f.core.close();
                f.client.close();
                assert!(marker.upgrade().unwrap().attempted());
                assert!(f.pool.test_usage().0 >= work.backing_limit());
                drop(work);
            }
            f.core.close();
            drop((backing, intake, p));
            assert!(marker.upgrade().is_none());
            f.finish();
        }
    }
}
