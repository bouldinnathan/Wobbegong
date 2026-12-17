//! Real original-send read reservation and drain with controlled native restrictions.
use super::*;

pub(super) fn scan_source(o: &Outcome) -> channel::TlsOutputConstraintV1 {
    let name = o.name();
    let command = UntrustedCommandV1::ObserveDelivery {
        operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap(),
    };
    let read = o.resources.reserve_delivery_observation(&command).unwrap();
    channel::TlsOutputConstraintV1::new(move || {
        read.remaining()
            .map(|_| ())
            .map_err(|_| channel::TlsChannelErrorV1)
    })
}

pub(super) fn install_scan(
    f: &mut Fixture,
    o: &Outcome,
) -> (
    CoreDeliveryObservationHandoffV1,
    CoreDeliveryObservationWorkV1,
) {
    let mut handoff = install(f, o);
    let work = take_observe(f, &mut handoff, 7, &o.name());
    f.core
        .record_owned_delivery_subscription(&work, DeliveryStateV1::LocalQueued, scan_source(o))
        .unwrap();
    subscription_ready(f);
    (handoff, work)
}

pub(super) fn consume_scan(f: &mut Fixture) {
    assert_eq!(f.client.consume_view(7), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::DeliveryInstalled {
            installation_request_number: 7,
            ..
        })
    ));
}

#[test]
fn delivery_refresh_releases_old_read_only_after_drain_and_preserves_source_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    assert!(o.resources.reserve_receipt_read().is_err());
    let before = work.remaining().unwrap();
    let failed = Rc::new(Cell::new(false));
    bounded(|| {
        f.core.poll_once().unwrap();
        f.client.poll_once().unwrap();
        f.core
            .try_begin_owned_delivery_refresh(&work, source(&failed))
            .unwrap()
    });
    assert!(work.remaining().unwrap() <= before);
    let read = o.resources.reserve_receipt_read().unwrap();
    assert!(read.remaining().unwrap() <= before);
    failed.set(true);
    assert!(f.core.poll_once().is_err());
    assert!(f.core.is_closed());
    assert!(work.remaining().is_err());
    assert!(read.remaining().is_err());
    drop((read, work, handoff, o));
    f.finish();
}

#[test]
fn delivery_refresh_does_not_release_scan_while_payload_is_queued() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    // Isolate queue admission from transport driving. The payload is real; this
    // synthetic consume boundary is not evidence of a client-visible install.
    bounded(|| {
        f.core.poll_once().unwrap();
        f.core
            .state
            .as_mut()
            .unwrap()
            .protocol
            .data_output_idle()
            .unwrap()
    });
    let state = f.core.state.as_mut().unwrap();
    let index = state.index(7).unwrap();
    let deadline = state.requests[index]
        .as_ref()
        .unwrap()
        .snapshot
        .as_ref()
        .unwrap()
        .deadline;
    let mut output = state
        .delivery_subscription_for_request(index, 77, 100, deadline)
        .unwrap();
    assert_eq!(
        state
            .protocol
            .queue_constrained_retained_response(
                &mut state.storage,
                &output.bytes,
                deadline,
                output.constraint.take().unwrap()
            )
            .unwrap(),
        ProtocolQueueResultV1::Queued
    );
    state.after(After::Delivery(7, 77)).unwrap();
    assert!(
        !f.core
            .try_begin_owned_delivery_refresh(&work, source(&Rc::new(Cell::new(false))))
            .unwrap()
    );
    assert!(o.resources.reserve_receipt_read().is_err());
    f.core.close();
    drop((output, work, handoff, o));
    f.finish();
}

#[test]
fn delivery_refresh_refuses_premature_and_repeated_transition() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for repeated in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        publish(&mut f, &o);
        let (handoff, work) = install_scan(&mut f, &o);
        let failed = Rc::new(Cell::new(false));
        if repeated {
            consume_scan(&mut f);
            bounded(|| {
                f.core.poll_once().unwrap();
                f.client.poll_once().unwrap();
                f.core
                    .try_begin_owned_delivery_refresh(&work, source(&failed))
                    .unwrap()
            });
        }
        assert!(
            f.core
                .try_begin_owned_delivery_refresh(&work, source(&failed))
                .is_err()
        );
        assert!(f.core.is_closed());
        drop((work, handoff, o));
        f.finish();
    }
}
