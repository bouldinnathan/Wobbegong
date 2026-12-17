//! Delivery expiry/stop controls and explicitly synthetic retained-buffer cuts.
use super::*;
use contract::{decode_canonical_response_v1, response::ResponseDecodeLimitsV1};

fn stage_update(f: &mut Fixture, o: &Outcome, work: &CoreDeliveryObservationWorkV1) {
    refresh(f, work);
    f.core
        .record_owned_delivery_update(work, DeliveryStateV1::LocalQueued, scan_source(o))
        .unwrap();
}

#[test]
fn delivery_retirement_unannounced_expiry_preserves_next_peer_sequence() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    stage_update(&mut f, &o, &work);
    // Keep the actual original clocks. No update notice is staged during this wait.
    std::thread::sleep(std::time::Duration::from_millis(5_100));
    assert!(
        f.core
            .state
            .as_mut()
            .unwrap()
            .advance_delivery_update()
            .unwrap()
    );
    assert!(f.client.with_next_event(|_| ()).unwrap().is_none());
    stage_update(&mut f, &o, &work);
    update_ready(&mut f, 2);
    update_consumed(&mut f, &o, 2, DeliveryStateV1::LocalQueued);
    f.core.close();
    drop((work, handoff, o));
    f.finish();
}

#[test]
fn delivery_retirement_stop_before_notice_uses_last_published_sequence() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    stage_update(&mut f, &o, &work);
    assert_eq!(
        f.client.stop_observation(7),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            installation_request_number: 7,
            sequence: 2,
            reason: ObservationEndReasonV1::Stopped
        })
    ));
    assert!(f.client.with_observation(7, |_| ()).unwrap().is_none());
    assert!(work.remaining().is_err());
    f.core.close();
    drop((work, handoff, o));
    f.finish();
}

#[test]
fn delivery_retirement_consume_stop_race_never_publishes_stopped_payload() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    stage_update(&mut f, &o, &work);
    update_ready(&mut f, 2);
    assert_eq!(
        f.client.consume_observation(7),
        Ok(ViewControlResultV1::Queued)
    );
    assert_eq!(
        f.client.stop_observation(7),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            installation_request_number: 7,
            sequence: 3,
            reason: ObservationEndReasonV1::Stopped
        })
    ));
    assert!(f.client.with_observation(7, |_| ()).unwrap().is_none());
    assert_eq!(
        f.client.consume_observation(7),
        Ok(ViewControlResultV1::NoView)
    );
    f.core.close();
    drop((work, handoff, o));
    f.finish();
}

// Isolate unpublished buffer ownership without fabricating a native receipt or
// claiming client-visible publication. Original fixture and guards stay live.
fn synthetic_notice(f: &mut Fixture) -> [u8; 16] {
    let state = f.core.state.as_mut().unwrap();
    assert!(state.advance_delivery_update().unwrap());
    let output = state.data.take().unwrap();
    let token = state
        .storage
        .with_bytes(&output.bytes, |bytes| {
            let decoded =
                decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default()).unwrap();
            let UntrustedResponseV1::ObservationUpdate { view_token, .. } = decoded.record() else {
                panic!("wrong notice");
            };
            Ok(**view_token)
        })
        .unwrap();
    state.after(output.after).unwrap();
    drop(output);
    token
}

#[test]
fn delivery_retirement_release_keeps_scan_until_checked_refresh() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    stage_update(&mut f, &o, &work);
    let token = synthetic_notice(&mut f);
    let state = f.core.state.as_mut().unwrap();
    assert!(state.release_delivery_update(&token));
    assert!(!state.release_delivery_update(&token));
    assert!(o.resources.reserve_receipt_read().is_err());
    assert!(
        f.core
            .try_begin_owned_delivery_refresh(&work, source(&Rc::new(Cell::new(false))))
            .unwrap()
    );
    let read = o.resources.reserve_receipt_read().unwrap();
    f.core.close();
    drop((read, work, handoff, o));
    f.finish();
}

#[test]
fn delivery_retirement_generation_cancels_pending_consume_and_revokes_fence() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let (handoff, work) = install_scan(&mut f, &o);
    consume_scan(&mut f);
    stage_update(&mut f, &o, &work);
    let token = synthetic_notice(&mut f);
    let state = f.core.state.as_mut().unwrap();
    let now = state.check().unwrap();
    assert!(state.consume_delivery_update(77, &token, now).unwrap());
    let mut fence = state.data.as_mut().unwrap().constraint.take().unwrap();
    fence.check_current().unwrap();
    state.invalidate_observation_views().unwrap();
    assert!(state.data.is_none());
    assert!(fence.check_current().is_err());
    let mut refusal_seen = false;
    for output in state.controls.iter().flatten() {
        refusal_seen |= state
            .storage
            .with_bytes(&output.bytes, |bytes| {
                let decoded =
                    decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default()).unwrap();
                Ok(matches!(
                    decoded.record(),
                    UntrustedResponseV1::ViewUnavailable {
                        control_number: 77,
                        refusal: RefusalV1::Stale
                    }
                ))
            })
            .unwrap();
    }
    assert!(refusal_seen);
    assert!(work.remaining().is_err());
    f.core.close();
    drop((fence, work, handoff, o));
    f.finish();
}
