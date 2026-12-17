use super::*;
use crate::integration_evidence::native_carrier_admission::tests::{available, isolated};

#[test]
fn fixed_prekey_bounds_preserve_full_account_proof_and_restore_overlap() {
    restored_roles::check_prekey().unwrap();
    let preparation = restored_roles::prekey_preparation_bound();
    let output = restored_roles::prekey_output_limit().unwrap();
    assert!(preparation <= restored_roles::WORKING_BYTES);
    assert!(preparation > restored_roles::WORKING_BYTES - output);
    assert!(output > 4 * wobbegong_secure_repository::MAX_LOCAL_OLM_ACCOUNT_BYTES);
    assert_eq!(restored_roles::WORKING_BYTES, 32 * 1024 * 1024);
    assert_eq!(restored_roles::RETAINED_BYTES, 2 * 1024 * 1024);
    println!("prekey preparation bytes {preparation}; retained output bytes {output}");
}

#[test]
fn prekey_work_rejects_a_real_retained_slot_as_working_capacity() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_PREKEY_WRONG_WORK_CHILD",
        concat!(
            module_path!(),
            "::prekey_work_rejects_a_real_retained_slot_as_working_capacity"
        ),
        "prekey wrong work passed",
    ) {
        return;
    }
    let wrong = Working {
        reservation: native_role_admission::opening().unwrap().retained,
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
    println!("prekey wrong work passed");
}
