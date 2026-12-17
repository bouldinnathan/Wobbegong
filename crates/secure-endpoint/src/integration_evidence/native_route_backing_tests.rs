use super::*;
use crate::integration_evidence::native_carrier_admission::tests::{available, isolated};

#[test]
fn fixed_route_bounds_preserve_full_restore_and_prekey_authentication_overlap() {
    restored_roles::check_route().unwrap();
    let preparation = restored_roles::route_preparation_bound();
    let output = restored_roles::route_output_limit().unwrap();
    assert!(preparation <= restored_roles::WORKING_BYTES);
    assert!(preparation > restored_roles::WORKING_BYTES - output);
    assert!(output > 16 * super::super::MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1);
    assert_eq!(restored_roles::WORKING_BYTES, 32 * 1024 * 1024);
    assert_eq!(restored_roles::RETAINED_BYTES, 2 * 1024 * 1024);
    println!("route preparation bytes {preparation}; retained output bytes {output}");
}

#[test]
fn route_work_rejects_a_real_retained_slot_as_working_capacity() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_ROUTE_WRONG_WORK_CHILD",
        concat!(
            module_path!(),
            "::route_work_rejects_a_real_retained_slot_as_working_capacity"
        ),
        "route wrong work passed",
    ) {
        return;
    }
    let wrong = Working {
        reservation: native_role_admission::opening().unwrap().retained,
        failover: false,
    };
    assert!(wrong.check().is_err());
    assert!(wrong.retained().is_err());
    available();
    drop(wrong);
    let work = Working::begin().unwrap();
    assert!(Working::begin().is_err());
    let mut retained = Vec::new();
    for _ in 0..8 {
        retained.push(work.retained().unwrap());
    }
    assert!(work.retained().is_err());
    drop(retained.pop());
    assert!(work.retained().is_ok());
    assert!(Working::begin().is_err());
    drop(work);
    drop(retained);
    available();
    println!("route wrong work passed");
}

#[test]
fn failover_bounds_include_original_route_peak_without_increasing_limits() {
    restored_roles::check_failover().unwrap();
    assert!(
        restored_roles::failover_preparation_bound() > restored_roles::route_preparation_bound()
    );
    assert!(restored_roles::failover_preparation_bound() <= restored_roles::WORKING_BYTES);
    assert_eq!(restored_roles::WORKING_BYTES, 32 * 1024 * 1024);
    assert_eq!(restored_roles::RETAINED_BYTES, 2 * 1024 * 1024);
    println!(
        "failover preparation bytes {}; output bytes {}",
        restored_roles::failover_preparation_bound(),
        restored_roles::route_output_limit().unwrap()
    );
}
