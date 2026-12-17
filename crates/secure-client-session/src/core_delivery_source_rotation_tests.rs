//! Charged source/scan rotation over encrypted core output, not native receipt proof.
use super::*;

fn charged_refresh(f: &mut Fixture, o: &Outcome, work: &CoreDeliveryObservationWorkV1) {
    bounded(|| {
        f.core.poll_once().unwrap();
        f.client.poll_once().unwrap();
        let backing = work.reserve_native_source(&o.prepared.work).unwrap();
        let guard = channel::TlsOutputConstraintV1::new(move || {
            backing
                .check_current()
                .map_err(|_| channel::TlsChannelErrorV1)
        });
        f.core
            .try_begin_owned_delivery_refresh(work, guard)
            .unwrap()
    });
}

#[test]
fn delivery_source_rotation_releases_backing_between_two_real_updates() {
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
        assert!(o.resources.reserve_receipt_read().is_err());
        charged_refresh(&mut f, &o, &work);
        assert!(work.reserve_native_source(&o.prepared.work).is_err());
        let scan = scan_source(&o);
        assert!(o.resources.reserve_receipt_read().is_err());
        f.core
            .record_owned_delivery_update(&work, delivery, scan)
            .unwrap();
        // Replacing the gap guard must release its separate charged slot, while
        // the new scan keeps the sole receipt slot through encrypted output.
        let backing = work.reserve_native_source(&o.prepared.work).unwrap();
        backing.check_current().unwrap();
        drop(backing);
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
    assert!(work.reserve_native_source(&o.prepared.work).is_err());
    f.core.close();
    drop((work, handoff, o));
    f.finish();
}

#[test]
fn delivery_source_rotation_original_cancellation_refuses_read_gap() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    charged_refresh(&mut f, &o, &work);
    let read = o.resources.reserve_receipt_read().unwrap();
    assert!(work.reserve_native_source(&o.prepared.work).is_err());
    f.core.state.as_mut().unwrap().cancel_send_handoff();
    assert!(read.remaining().is_err());
    let guard = channel::TlsOutputConstraintV1::new(move || {
        read.remaining()
            .map(|_| ())
            .map_err(|_| channel::TlsChannelErrorV1)
    });
    assert!(
        f.core
            .record_owned_delivery_update(&work, DeliveryStateV1::LocalQueued, guard)
            .is_err()
    );
    assert!(f.core.is_closed());
    assert!(work.remaining().is_err());
    drop((work, handoff, o));
    f.finish();
}
