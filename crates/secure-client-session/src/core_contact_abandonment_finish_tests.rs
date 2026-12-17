//! Disposal bookkeeping is not fresh authentication or authority for another job.
use super::*;

fn backing(outcome: &Outcome) -> &CoreContactAuthenticationBackingV1 {
    let Outcome {
        _backing: backing, ..
    } = outcome;
    backing
}

fn collect(f: &mut Fixture, outcome: &Outcome) {
    let name = outcome.name();
    outcome.stage(f, &Rc::new(Cell::new(false)));
    ready(f);
    delivered(f, &name);
    f.ack(6);
    release_outcome(f, &name, ControlDispositionV1::Applied);
    bounded(|| {
        f.core.poll_once().unwrap();
        !outcome.resources.is_core_current().unwrap()
    });
}

#[test]
fn abandonment_finish_requires_exact_collection_and_is_one_way() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let outcome = Outcome::new(&mut f, None);
    assert!(!backing(&outcome).completed_outcome_collected().unwrap());
    assert!(outcome.resources.check_finished().is_err());
    collect(&mut f, &outcome);
    assert!(backing(&outcome).completed_outcome_collected().unwrap());
    assert!(outcome.resources.check_finished().is_err());
    let charged = f.pool.test_usage().0;
    f.core
        .finish_owned_abandonment_outcome(&outcome.resources)
        .unwrap();
    outcome.resources.check_finished().unwrap();
    assert_eq!(f.pool.test_usage().0, charged);
    assert!(outcome.resources.with_outcome_reference(|_| ()).is_err());
    assert!(backing(&outcome).check_current().is_err());
    assert!(backing(&outcome).completed_outcome_collected().is_err());
    assert!(
        f.core
            .finish_owned_abandonment_outcome(&outcome.resources)
            .is_err()
    );
    assert!(f.core.is_closed());
    drop(outcome);
    f.finish();
}

#[test]
fn abandonment_finish_refuses_unrecorded_undelivered_unacknowledged_and_unreleased() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..5 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let outcome = Outcome::new(&mut f, None);
        let name = outcome.name();
        if case > 0 {
            outcome.stage(&mut f, &Rc::new(Cell::new(false)));
            ready(&mut f);
        }
        if case > 1 {
            delivered(&mut f, &name);
        }
        if case == 3 {
            f.ack(6);
        } else if case == 4 {
            release_outcome(&mut f, &name, ControlDispositionV1::Applied);
        }
        assert!(!backing(&outcome).completed_outcome_collected().unwrap());
        assert!(
            f.core
                .finish_owned_abandonment_outcome(&outcome.resources)
                .is_err()
        );
        assert!(outcome.resources.check_finished().is_err() && f.core.is_closed());
        drop(outcome);
        f.finish();
    }
}

#[test]
fn abandonment_finish_refuses_a_foreign_equal_numbered_collected_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let first = Outcome::new(&mut a, None);
    let second = Outcome::new(&mut b, None);
    collect(&mut a, &first);
    collect(&mut b, &second);
    assert!(
        b.core
            .finish_owned_abandonment_outcome(&first.resources)
            .is_err()
    );
    assert!(b.core.is_closed() && first.resources.check_finished().is_err());
    a.core
        .finish_owned_abandonment_outcome(&first.resources)
        .unwrap();
    first.resources.check_finished().unwrap();
    a.core.close();
    drop((first, second));
    a.finish();
    b.finish();
}

#[test]
fn abandonment_finish_after_collected_deadline_is_disposal_only() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let outcome = Outcome::new(&mut f, Some(5_000_000_000));
    let remaining = outcome.work.remaining().unwrap();
    collect(&mut f, &outcome);
    std::thread::sleep(remaining + Duration::from_millis(5));
    assert!(backing(&outcome).completed_outcome_collected().unwrap());
    f.core
        .finish_owned_abandonment_outcome(&outcome.resources)
        .unwrap();
    outcome.resources.check_finished().unwrap();
    assert!(outcome.work.check_current().is_err());
    assert!(outcome.resources.with_outcome_reference(|_| ()).is_err());
    assert!(backing(&outcome).check_current().is_err());
    f.core.close();
    drop(outcome);
    f.finish();
}

#[test]
fn abandonment_finish_cannot_use_core_loss_as_collection_or_finish() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for completed in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let outcome = Outcome::new(&mut f, None);
        if completed {
            collect(&mut f, &outcome);
        }
        f.core.close();
        assert_eq!(
            backing(&outcome).completed_outcome_collected().unwrap(),
            completed
        );
        assert!(
            f.core
                .finish_owned_abandonment_outcome(&outcome.resources)
                .is_err()
        );
        assert!(outcome.resources.check_finished().is_err());
        drop(outcome);
        f.finish();
    }
}
