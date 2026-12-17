//! Actual queue and retained-alias controls; source authority remains controlled.
use super::*;

#[test]
fn delivery_fences_hold_source_and_metadata_until_last_alias_drops() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let mut handoff = install(&mut f, &o);
    let work = take_observe(&mut f, &mut handoff, 7, &o.name());
    let lifetime = Rc::new(());
    let weak = Rc::downgrade(&lifetime);
    let source = channel::TlsOutputConstraintV1::new(move || {
        assert_eq!(Rc::strong_count(&lifetime), 1);
        Ok(())
    });
    f.core
        .record_owned_delivery_subscription(&work, DeliveryStateV1::LocalQueued, source)
        .unwrap();
    let mut fences = Vec::new();
    for after in [
        After::Terminal(7, true),
        After::Ready(7),
        After::Delivery(7, 77),
    ] {
        let before = f.pool.test_usage().0;
        let state = f.core.state.as_mut().unwrap();
        let fence = state
            .delivery_subscription_constraint(after)
            .unwrap()
            .unwrap();
        assert!(state.delivery_subscription_constraint(after).is_err());
        assert!(f.pool.test_usage().0 > before);
        fences.push(fence);
    }
    f.core.state.as_mut().unwrap().cancel_delivery_handoff();
    assert!(weak.upgrade().is_some());
    for fence in &mut fences {
        assert!(fence.check_current().is_err());
    }
    while let Some(fence) = fences.pop() {
        let before = f.pool.test_usage().0;
        drop(fence);
        assert!(f.pool.test_usage().0 < before);
        assert_eq!(weak.upgrade().is_some(), !fences.is_empty());
    }
    assert!(work.remaining().is_err());
    f.core.close();
    drop((work, handoff, o));
    f.finish();
}

#[test]
fn delivery_fences_recheck_source_inside_queued_tls_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fail_at in [1, 2, 3] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        publish(&mut f, &o);
        let mut handoff = install(&mut f, &o);
        let work = take_observe(&mut f, &mut handoff, 7, &o.name());
        let calls = Rc::new(Cell::new(0));
        let armed = Rc::new(Cell::new(false));
        let count = Rc::clone(&calls);
        let trigger = Rc::clone(&armed);
        let source = channel::TlsOutputConstraintV1::new(move || {
            if trigger.get() {
                count.set(count.get() + 1);
                if count.get() >= fail_at {
                    return Err(channel::TlsChannelErrorV1);
                }
            }
            Ok(())
        });
        f.core
            .record_owned_delivery_subscription(&work, DeliveryStateV1::LocalQueued, source)
            .unwrap();
        let state = f.core.state.as_mut().unwrap();
        assert!(state.advance().unwrap());
        let mut output = state.data.take().unwrap();
        assert!(matches!(output.after, After::Terminal(7, true)));
        assert!(state.protocol.data_output_idle().unwrap());
        assert_eq!(
            state
                .protocol
                .queue_constrained_retained_response(
                    &mut state.storage,
                    &output.bytes,
                    output.deadline,
                    output.constraint.take().unwrap()
                )
                .unwrap(),
            ProtocolQueueResultV1::Queued
        );
        // Arm only after queue admission. The second cut is inside TLS encoding,
        // after its opening guard has passed; the third is post-write.
        // No core poll can mask these transport-owned checks.
        armed.set(true);
        bounded(|| state.protocol.poll_once().is_err());
        assert_eq!(calls.get(), fail_at);
        assert!(f.core.poll_once().is_err());
        assert!(f.core.is_closed());
        drop(output);
        drop((work, handoff, o));
        f.finish();
    }
}

#[test]
fn delivery_fences_share_two_subscription_limit_with_lifecycle() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let mut handoff = install(&mut f, &o);
    let work = take_observe(&mut f, &mut handoff, 7, &o.name());
    f.core
        .record_owned_delivery_subscription(
            &work,
            DeliveryStateV1::LocalQueued,
            source(&Rc::new(Cell::new(false))),
        )
        .unwrap();
    subscription_ready(&mut f);
    assert_eq!(f.client.consume_view(7), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::DeliveryInstalled {
            installation_request_number: 7,
            ..
        })
    ));
    queue(
        &mut f.core,
        &mut f.client,
        &request(8, UntrustedCommandV1::ObserveLifecycle),
    );
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Accepted {
            request_number: 8,
            ..
        }
    ));
    let mut sink = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        sink = f.core.take_lifecycle_observation().unwrap();
        sink.is_some()
    });
    assert_eq!(f.core.state.as_ref().unwrap().observation_count(), 2);
    queue(
        &mut f.core,
        &mut f.client,
        &request(9, UntrustedCommandV1::ObserveLifecycle),
    );
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Accepted {
            request_number: 9,
            ..
        }
    ));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 9,
            completion: CompletionV1::Refused,
            refusal: Some(RefusalV1::Limit),
            ..
        }
    ));
    assert_eq!(f.core.state.as_ref().unwrap().observation_count(), 2);
    f.core.close();
    drop((sink, work, handoff, o));
    f.finish();
}
