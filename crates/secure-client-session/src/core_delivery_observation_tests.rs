//! Original-send binding controls with real encrypted publication and fixed guards.
use super::*;

#[path = "core_delivery_request_tests.rs"]
mod request_tests;

fn publish(f: &mut Fixture, o: &Outcome) {
    o.stage(
        f,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    ready(f);
    delivered(f, &o.name(), ApplicationDispositionV1::Applied);
}

#[test]
fn delivery_binding_requires_publication_and_exact_operation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    let name = o.name();
    let operation = UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap();
    let command = UntrustedCommandV1::ObserveDelivery { operation };
    assert!(o.resources.reserve_delivery_binding(&command).is_err());
    o.stage(
        &mut f,
        ApplicationDispositionV1::Applied,
        &Rc::new(Cell::new(false)),
    );
    assert!(o.resources.reserve_delivery_binding(&command).is_err());
    ready(&mut f);
    assert!(o.resources.reserve_delivery_binding(&command).is_err());
    delivered(&mut f, &name, ApplicationDispositionV1::Applied);
    let mut foreign = name;
    foreign[0] ^= 1;
    for invalid in [
        UntrustedCommandV1::ObserveDelivery {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &foreign).unwrap(),
        },
        UntrustedCommandV1::ObserveDelivery {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &name).unwrap(),
        },
        UntrustedCommandV1::Retry {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
        },
    ] {
        assert!(o.resources.reserve_delivery_binding(&invalid).is_err());
    }
    let remaining = o.prepared.work.remaining().unwrap();
    let binding = o.resources.reserve_delivery_binding(&command).unwrap();
    assert!(binding.remaining().unwrap() <= remaining);
    binding
        .with_operation(|r| {
            assert_eq!(r.kind(), ReferenceKindV1::Operation);
            assert_eq!(r.opaque(), &name);
        })
        .unwrap();
    assert!(o.resources.reserve_delivery_binding(&command).is_err());
    // The binding does not consume the separately charged native read slot.
    let read = o.resources.reserve_delivery_observation(&command).unwrap();
    assert!(read.remaining().is_ok());
    collect(&mut f, &o);
    assert!(binding.remaining().is_err());
    assert!(read.remaining().is_err());
    f.core.close();
    drop((binding, read, o));
    f.finish();
}

#[test]
fn delivery_binding_retirement_holds_charge_and_slot_until_last_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let name = o.name();
    let command = UntrustedCommandV1::ObserveDelivery {
        operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
    };
    let before = f.pool.test_usage().0;
    let binding = Rc::new(o.resources.reserve_delivery_binding(&command).unwrap());
    let charged = f.pool.test_usage().0;
    assert!(charged >= before + binding.backing_limit());
    let worker = Rc::clone(&binding);
    binding.retire();
    assert!(binding.remaining().is_err());
    drop(binding);
    assert_eq!(f.pool.test_usage().0, charged);
    assert!(o.resources.reserve_delivery_binding(&command).is_err());
    assert!(worker.remaining().is_err());
    drop(worker);
    assert_eq!(f.pool.test_usage().0, before);
    let next = o.resources.reserve_delivery_binding(&command).unwrap();
    assert!(next.remaining().is_ok());
    drop(next);
    assert_eq!(f.pool.test_usage().0, before);
    f.core.close();
    drop(o);
    f.finish();
}

#[test]
fn delivery_binding_original_loss_and_expiry_are_sticky() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut o = Outcome::with_lifetime(&mut f, (fault == 3).then_some(800_000_000));
        publish(&mut f, &o);
        let name = o.name();
        let command = UntrustedCommandV1::ObserveDelivery {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
        };
        let binding = o.resources.reserve_delivery_binding(&command).unwrap();
        match fault {
            0 => drop(o.prepared.draft.take()),
            1 => drop(o.prepared.resources.take()),
            2 => f.core.state.as_mut().unwrap().cancel_draft_handoff(),
            _ => std::thread::sleep(Duration::from_millis(850)),
        }
        assert!(binding.remaining().is_err());
        assert!(binding.with_operation(|_| ()).is_err());
        assert!(o.resources.reserve_delivery_binding(&command).is_err());
        f.core.close();
        drop((binding, o));
        f.finish();
    }
}

#[test]
fn delivery_binding_callback_loss_and_panic_cannot_publish_result() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for panic in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        publish(&mut f, &o);
        let name = o.name();
        let command = UntrustedCommandV1::ObserveDelivery {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
        };
        let binding = o.resources.reserve_delivery_binding(&command).unwrap();
        if panic {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = binding.with_operation::<()>(|_| panic!("fixed callback fault"));
                }))
                .is_err()
            );
        } else {
            assert!(binding.with_operation(|_| binding.retire()).is_err());
        }
        assert!(binding.remaining().is_err());
        assert!(binding.with_operation(|_| ()).is_err());
        f.core.close();
        drop((binding, o));
        f.finish();
    }
}
