//! Core accounting and original request fences; no native success fixture.
use super::*;

#[test]
fn abandonment_resources_charge_once_bind_exact_backing_and_survive_core_destruction() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let mut intake = install_preparation(&mut f);
    let (page, name) = prepared_source(&mut f);
    accept_preparation(&mut f, 5, &name);
    let work = take_preparation(&mut f, &mut intake);
    let ceiling = page.reservation.remaining().unwrap();
    let before = f.pool.test_usage().0;
    let mut resources = work.reserve_native_resources().unwrap();
    assert!(f.pool.test_usage().0 >= before + resources.backing_limit());
    assert_eq!(resources.matches_journal(&page.reservation), Ok(true));
    resources.check_completed_unlock(&f.intent).unwrap();
    assert!(resources.remaining().unwrap() <= ceiling);
    assert!(
        resources
            .with_operation_reference(|r| r.opaque() == &name)
            .unwrap()
    );
    let data = resources.take_data_charge().unwrap();
    assert!(resources.take_data_charge().is_err());
    resources.check_data_charge(&data).unwrap();
    assert_eq!(
        format!("{resources:?}"),
        "CoreContactAbandonmentResourcesV1([redacted])"
    );
    assert_eq!(
        format!("{data:?}"),
        "CoreContactAbandonmentDataChargeV1([redacted])"
    );
    resources.refuse_unavailable().unwrap();
    terminal(&mut f, 5, RefusalV1::Unavailable);
    accept_preparation(&mut f, 6, &name);
    let mut second = take_preparation(&mut f, &mut intake)
        .reserve_native_resources()
        .unwrap();
    let own = second.take_data_charge().unwrap();
    assert!(second.check_data_charge(&data).is_err());
    second.check_data_charge(&own).unwrap();
    second.refuse_unavailable().unwrap();
    terminal(&mut f, 6, RefusalV1::Unavailable);
    f.core.close();
    f.client.close();
    drop((page, intake));
    assert!(f.pool.test_usage().0 >= data.backing_limit() + own.backing_limit());
    drop((data, own));
    f.finish();
}

#[test]
fn abandonment_resources_release_and_unwind_retire_authority_without_releasing_live_data() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for unwind in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let mut intake = install_preparation(&mut f);
        let (page, name) = prepared_source(&mut f);
        accept_preparation(&mut f, 5, &name);
        let mut resources = take_preparation(&mut f, &mut intake)
            .reserve_native_resources()
            .unwrap();
        let data = resources.take_data_charge().unwrap();
        if unwind {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = resources
                        .with_operation_reference(|_| panic!("controlled resource unwind"));
                }))
                .is_err()
            );
        } else {
            f.core
                .state
                .as_mut()
                .unwrap()
                .release_journal_reference(ReferenceKindV1::ContactOperation, &name)
                .unwrap();
        }
        assert!(resources.check_current().is_err());
        assert!(resources.check_data_charge(&data).is_err());
        f.core.close();
        drop((resources, page, intake));
        assert!(f.pool.test_usage().0 >= data.backing_limit());
        drop(data);
        f.finish();
    }
}

#[test]
fn abandonment_resources_exhaustion_creates_no_unaccounted_native_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let mut intake = install_preparation(&mut f);
    let (page, name) = prepared_source(&mut f);
    accept_preparation(&mut f, 5, &name);
    let work = take_preparation(&mut f, &mut intake);
    let mut charges = Vec::new();
    while let Ok(charge) = f
        .core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(4096)
    {
        charges.push(charge);
    }
    work.check_current().unwrap();
    let before = f.pool.test_usage().0;
    assert!(work.reserve_native_resources().is_err());
    assert!(f.pool.test_usage().0 <= before);
    assert!(f.core.poll_once().is_err());
    drop((charges, page, intake));
    f.finish();
}
