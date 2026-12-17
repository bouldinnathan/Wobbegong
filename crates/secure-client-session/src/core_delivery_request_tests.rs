//! Real encrypted request intake; fixed endpoint guards do not prove native receipts.
use super::*;
use crate::{CoreDeliveryObservationHandoffV1, CoreDeliveryObservationWorkV1};

#[path = "core_delivery_output_tests.rs"]
mod output_tests;

fn install(f: &mut Fixture, o: &Outcome) -> CoreDeliveryObservationHandoffV1 {
    let name = o.name();
    let command = UntrustedCommandV1::ObserveDelivery {
        operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
    };
    let binding = o.resources.reserve_delivery_binding(&command).unwrap();
    f.core
        .install_delivery_observation_handoff(binding)
        .unwrap()
}
fn queue_observe(f: &mut Fixture, number: u64, name: &[u8; 16]) {
    queue(
        &mut f.core,
        &mut f.client,
        &request(
            number,
            UntrustedCommandV1::ObserveDelivery {
                operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, name).unwrap(),
            },
        ),
    );
}
fn take_observe(
    f: &mut Fixture,
    handoff: &mut CoreDeliveryObservationHandoffV1,
    number: u64,
    name: &[u8; 16],
) -> CoreDeliveryObservationWorkV1 {
    queue_observe(f, number, name);
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Accepted {
        request_number, command: CommandKindV1::ObserveDelivery,
    } if request_number == number)
    );
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = handoff.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}
fn refuse_observe(f: &mut Fixture, work: CoreDeliveryObservationWorkV1, number: u64) {
    work.refuse_unavailable().unwrap();
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Terminal {
        request_number, command: CommandKindV1::ObserveDelivery,
        completion: CompletionV1::Refused, effect: EffectDispositionV1::NotApplicable,
        refusal: Some(RefusalV1::Unavailable),
    } if request_number == number)
    );
}

#[test]
fn delivery_intake_correlates_original_command_and_refuses_without_success() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let mut handoff = install(&mut f, &o);
    let remaining = o.prepared.work.remaining().unwrap();
    let work = take_observe(&mut f, &mut handoff, 7, &o.name());
    assert_eq!(work.request_number().unwrap(), 7);
    assert!(work.remaining().unwrap() <= remaining);
    assert!(handoff.take_request().unwrap().is_none());
    work.with_command(|command| {
        let UntrustedCommandV1::ObserveDelivery { operation } = command else {
            panic!("wrong command")
        };
        assert_eq!(operation.opaque(), &o.name());
    })
    .unwrap();
    assert!(f.client.with_next_event(|_| ()).unwrap().is_none());
    let mut foreign = o.name();
    foreign[0] ^= 1;
    for (number, name, reason) in [
        (8, foreign, RefusalV1::Stale),
        (9, o.name(), RefusalV1::Busy),
    ] {
        queue_observe(&mut f, number, &name);
        assert!(
            matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Rejected {
            request_number, command: CommandKindV1::ObserveDelivery, refusal,
        } if request_number == number && refusal == reason)
        );
    }
    refuse_observe(&mut f, work, 7);
    let work = take_observe(&mut f, &mut handoff, 10, &o.name());
    refuse_observe(&mut f, work, 10);
    f.core.close();
    drop((handoff, o));
    f.finish();
}

#[test]
fn delivery_intake_rejects_binding_from_foreign_equal_numbered_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut other = Fixture::new(&registry, true, 1);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let name = o.name();
    let command = UntrustedCommandV1::ObserveDelivery {
        operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
    };
    let binding = o.resources.reserve_delivery_binding(&command).unwrap();
    assert!(
        other
            .core
            .install_delivery_observation_handoff(binding)
            .is_err()
    );
    assert!(other.core.is_closed());
    o.resources.check_current().unwrap();
    f.core.close();
    drop(o);
    f.finish();
    other.finish();
}

#[test]
fn delivery_intake_original_cancellation_and_owner_loss_revoke_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in 0..3 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        publish(&mut f, &o);
        let mut handoff = Some(install(&mut f, &o));
        let work = take_observe(&mut f, handoff.as_mut().unwrap(), 7, &o.name());
        match fault {
            0 => f.core.state.as_mut().unwrap().cancel_send_handoff(),
            1 => f.core.close(),
            _ => drop(handoff.take()),
        }
        assert!(work.remaining().is_err());
        assert!(work.with_command(|_| ()).is_err());
        f.core.close();
        drop((work, handoff, o));
        f.finish();
    }
}

#[test]
fn delivery_intake_abandoned_work_or_callback_loss_never_succeeds() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for callback in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        publish(&mut f, &o);
        let mut handoff = install(&mut f, &o);
        let work = take_observe(&mut f, &mut handoff, 7, &o.name());
        if callback {
            assert!(work.with_command(|_| f.core.close()).is_err());
        }
        drop(work);
        assert!(f.core.poll_once().is_err());
        assert!(f.core.is_closed());
        assert!(handoff.take_request().is_err());
        drop((handoff, o));
        f.finish();
    }
}
