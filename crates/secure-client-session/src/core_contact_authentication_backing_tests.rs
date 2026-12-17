//! Exact accepted requests over encrypted pipes; no native account authority.
use super::*;

fn confirmed(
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

#[test]
fn authentication_backing_reserves_exact_work_once_and_never_renews_it() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let (p, intake, work) = confirmed(&mut f);
    let remaining = work.remaining().unwrap();
    let before = f.pool.test_usage().0;
    let mut backing = work.reserve_authentication_backing().unwrap();
    assert!(
        f.pool.test_usage().0
            >= before + backing.application_backing_limit() + backing.worker_backing_limit()
    );
    backing.check_work(&work).unwrap();
    assert!(work.remaining().unwrap() <= remaining);
    let lease = backing.take_worker_lease().unwrap();
    std::thread::spawn(move || drop(lease)).join().unwrap();
    assert!(work.reserve_authentication_backing().is_err());
    assert!(backing.check_current().is_err());
    assert!(backing.take_worker_lease().is_err());
    f.core.close();
    drop((backing, work, intake, p));
    f.finish();
}

#[test]
fn authentication_backing_foreign_equal_numbered_request_is_sticky() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let (p, intake, work) = confirmed(&mut a);
    let (q, other_intake, other_work) = confirmed(&mut b);
    let backing = work.reserve_authentication_backing().unwrap();
    assert!(backing.check_work(&other_work).is_err());
    assert!(backing.check_work(&work).is_err());
    a.core.close();
    b.core.close();
    drop((backing, work, other_work, intake, other_intake, p, q));
    a.finish();
    b.finish();
}

#[test]
fn authentication_backing_original_loss_before_worker_issue_is_irreversible() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let (p, intake, mut work) = confirmed(&mut f);
        let mut backing = work.reserve_authentication_backing().unwrap();
        match loss {
            0 => work.refuse_unavailable().unwrap(),
            1 => f.pool.close(),
            2 => f.core.close(),
            3 => {
                f.core
                    .state
                    .as_mut()
                    .unwrap()
                    .release_journal_reference(ReferenceKindV1::ContactOperation, &p.operation)
                    .unwrap();
            }
            _ => unreachable!(),
        }
        assert!(backing.check_current().is_err());
        assert!(backing.take_worker_lease().is_err());
        f.core.close();
        drop((work, intake, p));
        assert!(f.pool.test_usage().0 >= backing.worker_backing_limit());
        drop(backing);
        f.finish();
    }
}

#[test]
fn authentication_backing_actual_exhaustion_burns_request_without_partial_charge() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let (p, intake, work) = confirmed(&mut f);
    let mut held = Vec::new();
    while let Ok(charge) = f
        .core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(512)
    {
        held.push(charge);
    }
    let before = f.pool.test_usage().0;
    assert!(work.reserve_authentication_backing().is_err());
    assert_eq!(f.pool.test_usage().0, before);
    drop(held);
    assert!(work.reserve_authentication_backing().is_err());
    f.core.close();
    drop((work, intake, p));
    f.finish();
}

#[test]
fn authentication_backing_original_deadline_expires_without_core_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let p = Prepared::new(&mut f, true);
    let mut intake = install(&mut f, &p);
    deliver(&mut f, &p);
    accept(&mut f, &p.name);
    let state = f.core.state.as_mut().unwrap();
    let index = state.index(6).unwrap();
    state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + 300_000_000;
    let work = take(&mut f, &mut intake);
    let mut backing = work.reserve_authentication_backing().unwrap();
    std::thread::sleep(Duration::from_millis(305));
    assert!(backing.check_current().is_err());
    assert!(backing.take_worker_lease().is_err());
    f.core.close();
    drop((backing, work, intake, p));
    f.finish();
}
