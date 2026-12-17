//! Private reservation probes only; authenticated and native read tests are separate.
use super::*;
use crate::integration_evidence::native_carrier_admission::tests::{
    available, cancellation, isolated,
};
use std::sync::{Arc, Mutex};

struct Probe(Arc<Mutex<Vec<bool>>>);
impl Drop for Probe {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap()
            .push(native_role_admission::working().is_err());
    }
}

#[test]
fn public_snapshot_checks_work_before_cloning_and_retires_copy_before_work() {
    struct CopyProbe {
        events: Arc<Mutex<Vec<bool>>>,
        copied: bool,
    }
    impl Clone for CopyProbe {
        fn clone(&self) -> Self {
            assert!(native_role_admission::working().is_err());
            self.events.lock().unwrap().push(true);
            Self {
                events: self.events.clone(),
                copied: true,
            }
        }
    }
    impl Drop for CopyProbe {
        fn drop(&mut self) {
            if self.copied {
                self.events
                    .lock()
                    .unwrap()
                    .push(native_role_admission::working().is_err());
            }
        }
    }
    if isolated(
        "WOBBEGONG_PUBLIC_SNAPSHOT_COPY_CHILD",
        concat!(
            module_path!(),
            "::public_snapshot_checks_work_before_cloning_and_retires_copy_before_work"
        ),
        "public snapshot copy ownership passed",
    ) {
        return;
    }
    let events = Arc::new(Mutex::new(Vec::new()));
    let source = CopyProbe {
        events: events.clone(),
        copied: false,
    };
    let wrong = {
        let opening = native_role_admission::opening().unwrap();
        Working {
            reservation: opening.retained,
        }
    };
    assert!(wrong.copy_public(&source).is_err());
    assert!(events.lock().unwrap().is_empty());
    cancellation(|| Working::begin()?.copy_public(&source));
    assert_eq!(&*events.lock().unwrap(), &[true; 6]);
    let output = Working::begin().unwrap().copy_public(&source).unwrap();
    let published = output.publish().unwrap();
    available();
    drop(published);
    assert_eq!(
        &*events.lock().unwrap(),
        &[true, true, true, true, true, true, true, false]
    );
    assert!(
        restored_roles::public_snapshot_bound()
            < restored_roles::projection_output_limit().unwrap()
    );
    println!("public snapshot copy ownership passed");
}

#[test]
fn projection_values_retire_before_work_or_transfer_at_checked_publication() {
    if isolated(
        "WOBBEGONG_PROJECTION_RESERVATION_CHILD",
        concat!(
            module_path!(),
            "::projection_values_retire_before_work_or_transfer_at_checked_publication"
        ),
        "projection reservation ownership passed",
    ) {
        return;
    }
    let observed = Arc::new(Mutex::new(Vec::new()));
    cancellation(|| Working::begin()?.bind(Probe(observed.clone()), size_of::<Probe>()));
    assert_eq!(&*observed.lock().unwrap(), &[true, true, true]);
    let output = Working::begin()
        .unwrap()
        .bind(Probe(observed.clone()), size_of::<Probe>())
        .unwrap();
    assert!(native_role_admission::working().is_err());
    let value = output.publish().unwrap();
    available();
    drop(value);
    assert_eq!(&*observed.lock().unwrap(), &[true, true, true, false]);
    println!("projection reservation ownership passed");
}

#[test]
fn projection_refuses_wrong_reservations_and_overflow_without_pool_growth() {
    if isolated(
        "WOBBEGONG_PROJECTION_BOUNDS_CHILD",
        concat!(
            module_path!(),
            "::projection_refuses_wrong_reservations_and_overflow_without_pool_growth"
        ),
        "projection backing refusal passed",
    ) {
        return;
    }
    let wrong = {
        let opening = native_role_admission::opening().unwrap();
        Working {
            reservation: opening.retained,
        }
    };
    assert!(wrong.check().is_err() && wrong.retained().is_err());
    drop(wrong);
    available();
    let work = Working::begin().unwrap();
    let retained: Vec<_> = (0..8).map(|_| work.retained().unwrap()).collect();
    assert!(work.retained().is_err());
    drop(retained);
    assert!(work.retained().is_ok());
    drop(work);
    available();

    let limit = restored_roles::projection_output_limit().unwrap();
    assert!(limit > super::super::MAX_MESSAGE_PAGE_BYTES_V1 + 64 * 1024);
    assert_eq!(restored_roles::WORKING_BYTES, 32 * 1024 * 1024);
    assert_eq!(restored_roles::RETAINED_BYTES, 2 * 1024 * 1024);
    let observed = Arc::new(Mutex::new(Vec::new()));
    for backing in [limit, usize::MAX] {
        assert!(
            Working::begin()
                .unwrap()
                .bind(Probe(observed.clone()), backing)
                .is_err()
        );
        available();
    }
    assert_eq!(&*observed.lock().unwrap(), &[true, true]);
    let output = Working::begin()
        .unwrap()
        .bind(
            Probe(observed.clone()),
            limit - size_of::<ReadOutput<Probe>>(),
        )
        .unwrap();
    drop(output);
    available();
    assert_eq!(&*observed.lock().unwrap(), &[true, true, true]);
    println!("projection backing refusal passed; output allowance {limit}");
}
