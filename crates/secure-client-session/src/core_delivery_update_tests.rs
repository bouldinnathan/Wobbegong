//! Actual encrypted updates with controlled receipt/source restrictions.
use super::refresh_tests::{consume_scan, install_scan, scan_source};
use super::*;

#[path = "core_delivery_retirement_tests.rs"]
mod retirement_tests;

#[path = "core_delivery_source_rotation_tests.rs"]
mod source_rotation_tests;

fn refresh(f: &mut Fixture, work: &CoreDeliveryObservationWorkV1) {
    let failed = Rc::new(Cell::new(false));
    bounded(|| {
        f.core.poll_once().unwrap();
        f.client.poll_once().unwrap();
        f.core
            .try_begin_owned_delivery_refresh(work, source(&failed))
            .unwrap()
    });
}

fn update_ready(f: &mut Fixture, sequence: u64) {
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Observation(
        PeerObservationEventV1::Ready { installation_request_number: 7, sequence: actual }
    ) if actual == sequence)
    );
}

fn update_consumed(f: &mut Fixture, o: &Outcome, sequence: u64, delivery: DeliveryStateV1) {
    assert_eq!(
        f.client.consume_observation(7),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Observation(
        PeerObservationEventV1::Available { installation_request_number: 7, sequence: actual }
    ) if actual == sequence)
    );
    assert_eq!(
        f.client
            .with_observation(7, |payload| {
                let UntrustedViewV1::DeliveryObservation {
                    operation,
                    delivery: actual,
                } = payload
                else {
                    panic!("wrong view");
                };
                assert_eq!(operation.kind(), ReferenceKindV1::Operation);
                assert_eq!(operation.opaque(), &o.name());
                assert_eq!(*actual, delivery);
            })
            .unwrap(),
        Some(())
    );
    assert_ne!(
        f.client.consume_observation(7).unwrap(),
        ViewControlResultV1::Queued
    );
}

#[test]
fn delivery_update_two_sequences_keep_exact_operation_and_stop_after_last_notice() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    let original = work.remaining().unwrap();
    for (sequence, delivery) in [
        (2, DeliveryStateV1::LocalQueued),
        (3, DeliveryStateV1::RecipientAcknowledged),
    ] {
        refresh(&mut f, &work);
        f.core
            .record_owned_delivery_update(&work, delivery, scan_source(&o))
            .unwrap();
        update_ready(&mut f, sequence);
        update_consumed(&mut f, &o, sequence, delivery);
        assert!(work.remaining().unwrap() <= original);
    }
    assert_eq!(
        f.client.stop_observation(7),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            installation_request_number: 7,
            sequence: 4,
            reason: ObservationEndReasonV1::Stopped
        })
    ));
    assert!(work.remaining().is_err());
    f.core.close();
    drop((work, handoff, o));
    f.finish();
}

#[test]
fn delivery_update_refuses_without_refresh_or_over_pending_view() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for repeated in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        publish(&mut f, &o);
        let (handoff, work) = install_scan(&mut f, &o);
        consume_scan(&mut f);
        if repeated {
            refresh(&mut f, &work);
            f.core
                .record_owned_delivery_update(&work, DeliveryStateV1::LocalQueued, scan_source(&o))
                .unwrap();
            update_ready(&mut f, 2);
        }
        assert!(
            f.core
                .record_owned_delivery_update(
                    &work,
                    DeliveryStateV1::LocalQueued,
                    source(&Rc::new(Cell::new(false)))
                )
                .is_err()
        );
        assert!(f.core.is_closed());
        drop((work, handoff, o));
        f.finish();
    }
}

#[test]
fn delivery_update_source_loss_after_notice_refuses_payload() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    refresh(&mut f, &work);
    let failed = Rc::new(Cell::new(false));
    f.core
        .record_owned_delivery_update(
            &work,
            DeliveryStateV1::RecipientAcknowledged,
            source(&failed),
        )
        .unwrap();
    update_ready(&mut f, 2);
    assert!(f.client.with_observation(7, |_| ()).unwrap().is_none());
    failed.set(true);
    assert!(f.core.poll_once().is_err());
    assert!(f.core.is_closed());
    assert!(work.remaining().is_err());
    drop((work, handoff, o));
    f.finish();
}

#[test]
fn delivery_update_authenticated_acknowledgement_cannot_regress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    refresh(&mut f, &work);
    f.core
        .record_owned_delivery_update(
            &work,
            DeliveryStateV1::RecipientAcknowledged,
            scan_source(&o),
        )
        .unwrap();
    update_ready(&mut f, 2);
    update_consumed(&mut f, &o, 2, DeliveryStateV1::RecipientAcknowledged);
    refresh(&mut f, &work);
    assert!(
        f.core
            .record_owned_delivery_update(&work, DeliveryStateV1::LocalQueued, scan_source(&o))
            .is_err()
    );
    assert!(f.core.is_closed());
    drop((work, handoff, o));
    f.finish();
}
