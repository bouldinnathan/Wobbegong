//! Exact source backing and independent receipt slot; native ownership is separate.
use super::refresh_tests::{consume_scan, install_scan};
use super::*;

#[test]
fn delivery_source_separate_slot_holds_charge_until_final_alias_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    let before = f.pool.test_usage().0;
    let backing = Rc::new(work.reserve_native_source(&o.prepared.work).unwrap());
    let held = f.pool.test_usage().0;
    assert!(held >= before + backing.backing_limit());
    backing.check_current().unwrap();
    assert!(work.reserve_native_source(&o.prepared.work).is_err());
    // The old scan still owns the one read slot despite separate source backing.
    assert!(o.resources.reserve_receipt_read().is_err());
    let alias = Rc::clone(&backing);
    drop(backing);
    assert_eq!(f.pool.test_usage().0, held);
    assert!(work.reserve_native_source(&o.prepared.work).is_err());
    drop(alias);
    assert_eq!(f.pool.test_usage().0, before);
    let again = work.reserve_native_source(&o.prepared.work).unwrap();
    again.check_current().unwrap();
    f.core.close();
    assert!(again.check_current().is_err());
    assert!(again.check_current().is_err());
    drop((again, work, handoff, o));
    f.finish();
}

#[test]
fn delivery_source_rejects_foreign_equal_numbered_original_send() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut other = Fixture::new(&registry, true, 1);
    let o = Outcome::new(&mut f);
    let foreign = Outcome::new(&mut other);
    publish(&mut f, &o);
    publish(&mut other, &foreign);
    let (handoff, work) = install_scan(&mut f, &o);
    let before = f.pool.test_usage().0;
    assert!(work.reserve_native_source(&foreign.prepared.work).is_err());
    assert_eq!(f.pool.test_usage().0, before);
    let backing = work.reserve_native_source(&o.prepared.work).unwrap();
    backing.check_current().unwrap();
    f.core.close();
    other.core.close();
    drop((backing, work, handoff, o, foreign));
    f.finish();
    other.finish();
}

#[test]
fn delivery_source_abandoned_work_revokes_without_refunding_alias_storage() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    let backing = work.reserve_native_source(&o.prepared.work).unwrap();
    let charged = f.pool.test_usage().0;
    drop(work);
    assert_eq!(f.pool.test_usage().0, charged);
    assert!(backing.check_current().is_err());
    assert!(backing.check_current().is_err());
    assert_eq!(f.pool.test_usage().0, charged);
    assert!(f.core.poll_once().is_err());
    drop((backing, handoff, o));
    f.finish();
}
