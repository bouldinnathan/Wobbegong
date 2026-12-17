//! Encrypted subscription controls with a controlled source, not native receipt proof.
use super::*;
use crate::PeerObservationEventV1;
use contract::response::ObservationEndReasonV1;

#[path = "core_delivery_fence_tests.rs"]
mod fence_tests;

#[path = "core_delivery_refresh_tests.rs"]
mod refresh_tests;

#[path = "core_delivery_update_tests.rs"]
mod update_tests;

#[path = "core_delivery_source_tests.rs"]
mod source_tests;

fn source(failed: &Rc<Cell<bool>>) -> channel::TlsOutputConstraintV1 {
    let failed = Rc::clone(failed);
    channel::TlsOutputConstraintV1::new(move || {
        if failed.get() {
            Err(channel::TlsChannelErrorV1)
        } else {
            Ok(())
        }
    })
}

fn subscription_ready(f: &mut Fixture) {
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 7,
            command: CommandKindV1::ObserveDelivery,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        }
    ));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 7,
            kind: ViewKindV1::DeliverySubscription
        })
    ));
}

#[test]
fn delivery_install_publishes_exact_operation_and_stops_both_states() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for delivery in [
        DeliveryStateV1::LocalQueued,
        DeliveryStateV1::RecipientAcknowledged,
    ] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        publish(&mut f, &o);
        let mut handoff = install(&mut f, &o);
        let work = take_observe(&mut f, &mut handoff, 7, &o.name());
        let failed = Rc::new(Cell::new(false));
        f.core
            .record_owned_delivery_subscription(&work, delivery, source(&failed))
            .unwrap();
        subscription_ready(&mut f);
        assert!(f.client.with_next_event(|_| ()).unwrap().is_none());
        assert_eq!(f.client.consume_view(7), Ok(ViewControlResultV1::Queued));
        assert!(
            matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Observation(
            PeerObservationEventV1::DeliveryInstalled { installation_request_number: 7, delivery: actual }
        ) if actual == delivery)
        );
        assert_eq!(f.core.state.as_ref().unwrap().observation_count(), 1);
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
        assert!(work.remaining().is_err());
        drop(work);
        f.core.poll_once().unwrap();
        assert_eq!(f.core.state.as_ref().unwrap().observation_count(), 0);
        f.core.close();
        drop((handoff, o));
        f.finish();
    }
}

#[test]
fn delivery_install_source_loss_closes_before_or_after_ready() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for ready_first in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let o = Outcome::new(&mut f);
        publish(&mut f, &o);
        let mut handoff = install(&mut f, &o);
        let work = take_observe(&mut f, &mut handoff, 7, &o.name());
        let failed = Rc::new(Cell::new(false));
        f.core
            .record_owned_delivery_subscription(
                &work,
                DeliveryStateV1::LocalQueued,
                source(&failed),
            )
            .unwrap();
        if ready_first {
            subscription_ready(&mut f);
        }
        failed.set(true);
        assert!(f.core.poll_once().is_err());
        assert!(f.core.is_closed());
        assert!(work.remaining().is_err());
        drop((work, handoff, o));
        f.finish();
    }
}

#[test]
fn delivery_install_repeated_completion_is_rejected() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    publish(&mut f, &o);
    let mut handoff = install(&mut f, &o);
    let work = take_observe(&mut f, &mut handoff, 7, &o.name());
    let failed = Rc::new(Cell::new(false));
    f.core
        .record_owned_delivery_subscription(&work, DeliveryStateV1::LocalQueued, source(&failed))
        .unwrap();
    assert!(
        f.core
            .record_owned_delivery_subscription(
                &work,
                DeliveryStateV1::LocalQueued,
                source(&failed)
            )
            .is_err()
    );
    assert!(f.core.is_closed());
    drop((work, handoff, o));
    f.finish();
}
