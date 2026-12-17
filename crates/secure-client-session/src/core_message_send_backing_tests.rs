//! Actual encrypted send/drain accounting with controlled unlock; no native send.
use super::*;
use crate::CoreMessageSendPreparationBackingV1;
use std::{mem, vec::Vec};

fn reserve(p: &mut Prepared, bytes: usize) -> Result<CoreMessageSendPreparationBackingV1> {
    p.work
        .reserve_preparation_backing(p.resources.as_ref().unwrap(), &p.charge, bytes)
}
fn check(p: &Prepared, backing: &CoreMessageSendPreparationBackingV1) -> Result<()> {
    p.work
        .check_preparation_backing(p.resources(), &p.charge, backing)
}

#[test]
fn send_preparation_is_separately_charged_exact_and_keeps_original_context() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut p = prepare(&mut f, None);
    p.begin(&mut f).unwrap();
    p.drain(&mut f);
    let remaining = p.work.remaining().unwrap();
    let (event, time) = p
        .work
        .with_context(p.resources(), &p.charge, |id, now| Ok((*id, now)))
        .unwrap();
    let before = f.pool.test_usage().0;
    let backing = reserve(&mut p, 64 * 1024).unwrap();
    let charged = 64 * 1024 + mem::size_of::<CoreMessageSendPreparationBackingV1>() + 512;
    assert_eq!(f.pool.test_usage().0 - before, charged);
    assert_eq!(backing.backing_limit(), 64 * 1024);
    assert_eq!(p.charge.backing_limit(), 32 * 1024);
    check(&p, &backing).unwrap();
    p.work
        .with_context(p.resources(), &p.charge, |id, now| {
            assert_eq!(*id, event);
            assert!(now >= time);
            Ok(())
        })
        .unwrap();
    assert!(p.work.remaining().unwrap() <= remaining);
    p.work
        .begin_dispatch_attempt(p.resources.as_ref().unwrap(), &p.charge)
        .unwrap();
    check(&p, &backing).unwrap();
    p.work.refuse_unavailable().unwrap();
    refused(&mut f, 6, true);
    f.core.close();
    let held = f.pool.test_usage().0;
    drop(backing);
    assert_eq!(held - f.pool.test_usage().0, charged);
    drop((p.draft, p.resources, p.charge, p.intake, p.drafts));
    f.finish();
}

#[test]
fn send_preparation_refuses_repeat_late_zero_overflow_and_exhaustion_without_replenishment() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in 0..7 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut p = prepare(&mut f, None);
        p.begin(&mut f).unwrap();
        p.drain(&mut f);
        let mut prior = if fault == 0 || fault == 6 {
            Some(reserve(&mut p, 4096).unwrap())
        } else {
            None
        };
        if fault == 6 {
            drop(prior.take());
        }
        let mut fill = Vec::new();
        if fault == 4 {
            while let Ok(charge) = f
                .core
                .state
                .as_mut()
                .unwrap()
                .storage
                .charge_core_work_metadata(1024)
            {
                fill.push(charge);
            }
        }
        if fault == 5 {
            p.work
                .begin_dispatch_attempt(p.resources.as_ref().unwrap(), &p.charge)
                .unwrap();
        }
        let bytes = match fault {
            1 => 0,
            2 => usize::MAX,
            3 => 1_048_576,
            _ => 4096,
        };
        let before = f.pool.test_usage();
        assert!(reserve(&mut p, bytes).is_err());
        assert_eq!(f.pool.test_usage(), before);
        drop(fill);
        assert!(p.work.check_current().is_err());
        assert!(reserve(&mut p, 1).is_err());
        drop(p.work);
        refused(&mut f, 6, fault == 5);
        f.core.close();
        drop((prior, p.draft, p.resources, p.charge, p.intake, p.drafts));
        f.finish();
    }
}

#[test]
fn send_preparation_requires_completed_drain_and_exact_original_owners() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, true, 0);
    let mut b = Fixture::new(&registry, true, 1);
    let mut p = prepare(&mut a, None);
    let mut q = prepare(&mut b, None);
    let before = a.pool.test_usage();
    assert!(reserve(&mut p, 4096).is_err());
    assert_eq!(a.pool.test_usage(), before);
    p.begin(&mut a).unwrap();
    assert!(reserve(&mut p, 4096).is_err());
    p.drain(&mut a);
    q.begin(&mut b).unwrap();
    q.drain(&mut b);
    assert!(
        p.work
            .reserve_preparation_backing(q.resources(), &p.charge, 4096)
            .is_err()
    );
    assert!(
        p.work
            .reserve_preparation_backing(p.resources.as_ref().unwrap(), &q.charge, 4096)
            .is_err()
    );
    let pc = reserve(&mut p, 4096).unwrap();
    let qc = reserve(&mut q, 4096).unwrap();
    assert!(check(&p, &qc).is_err());
    assert!(check(&q, &pc).is_err());
    check(&p, &pc).unwrap();
    check(&q, &qc).unwrap();
    p.work.refuse_unavailable().unwrap();
    q.work.refuse_unavailable().unwrap();
    refused(&mut a, 6, false);
    refused(&mut b, 6, false);
    a.core.close();
    b.core.close();
    drop((
        pc,
        qc,
        p.draft,
        p.resources,
        p.charge,
        p.intake,
        p.drafts,
        q.draft,
        q.resources,
        q.charge,
        q.intake,
        q.drafts,
    ));
    a.finish();
    b.finish();
}

#[test]
fn send_preparation_charge_outlives_source_loss_until_actual_cleanup() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut p = prepare(&mut f, None);
        p.begin(&mut f).unwrap();
        p.drain(&mut f);
        let backing = reserve(&mut p, 64 * 1024).unwrap();
        match loss {
            0 => drop(p.draft.take()),
            1 => f.intent.cancel(),
            2 => f.pool.close(),
            3 => f.core.close(),
            _ => f
                .core
                .state
                .as_mut()
                .unwrap()
                .release_catalogue_reference(ReferenceKindV1::Conversation, &f.names[0])
                .unwrap(),
        }
        assert!(check(&p, &backing).is_err());
        assert!(p.work.check_current().is_err());
        f.core.close();
        drop(p);
        assert!(f.pool.test_usage().0 >= 96 * 1024);
        let before = f.pool.test_usage().0;
        drop(backing);
        assert!(before - f.pool.test_usage().0 >= 96 * 1024);
        f.finish();
    }
}

#[test]
fn send_preparation_reservation_never_renews_the_original_deadline() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut p = prepare(&mut f, Some(300_000_000));
    p.begin(&mut f).unwrap();
    p.drain(&mut f);
    let original = p.work.remaining().unwrap();
    let backing = reserve(&mut p, 4096).unwrap();
    assert!(p.work.remaining().unwrap() <= original);
    assert!(original <= Duration::from_millis(300));
    std::thread::sleep(original + Duration::from_millis(5));
    assert!(check(&p, &backing).is_err());
    assert!(reserve(&mut p, 4096).is_err());
    f.core.close();
    drop((p, backing));
    f.finish();
}
