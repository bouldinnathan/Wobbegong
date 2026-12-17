use super::*;
use crate::integration_evidence::native_carrier_admission::tests::{
    available, cancellation, isolated,
};

#[test]
fn actual_contact_workspace_is_required_through_publication_and_cancellation() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CONTACT_BACKING_CHILD",
        concat!(
            module_path!(),
            "::actual_contact_workspace_is_required_through_publication_and_cancellation"
        ),
        "contact backing passed",
    ) {
        return;
    }
    cancellation(Working::begin);
    cancellation(|| Working::begin()?.bind(PreparedContactOperation::History(Box::new(None))));
    cancellation(|| {
        Working::begin()?
            .bind(PreparedContactOperation::History(Box::new(None)))?
            .finish(None)
    });
    let wrong = Working {
        reservation: native_role_admission::opening().unwrap().retained,
    };
    assert!(wrong.check().is_err());
    assert!(wrong.retained().is_err());
    assert!(
        wrong
            .bind(PreparedContactOperation::History(Box::new(None)))
            .is_err()
    );
    available();
    let value = Working::begin()
        .unwrap()
        .bind(PreparedContactOperation::History(Box::new(None)))
        .unwrap()
        .finish(None)
        .unwrap();
    assert!(native_role_admission::working().is_err());
    assert!(
        matches!(value.publish().unwrap(), ContactOperationResult::History(value) if value.is_none())
    );
    available();
    println!("contact backing passed");
}

#[test]
fn contact_bounds_cover_full_history_and_original_restore_overlap() {
    use wobbegong_secure_identity_wire::device_bound::MAX_IDENTITY_HISTORY_BYTES_V2;
    restored_roles::check_contact().unwrap();
    let preparation = restored_roles::contact_preparation_bound();
    let output = restored_roles::contact_output_limit().unwrap();
    assert!(preparation > 4 * MAX_IDENTITY_HISTORY_BYTES_V2);
    assert!(output > 2 * restored_roles::contact_history_bound() + 64 * 1024);
    assert!(preparation <= restored_roles::WORKING_BYTES);
    assert_eq!(restored_roles::WORKING_BYTES, 32 * 1024 * 1024);
    assert_eq!(restored_roles::RETAINED_BYTES, 2 * 1024 * 1024);
    println!("Contact preparation bound {preparation}; output allowance {output}");
}
