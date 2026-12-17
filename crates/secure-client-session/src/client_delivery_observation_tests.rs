//! Real pipe correlation; fixed peer claims do not establish native delivery.
use super::*;
use contract::response::DeliveryStateV1;

const OPERATION: [u8; 16] = [0x53; 16];

fn prepare_delivery(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    ready_first: bool,
) -> Numbered {
    let value = Numbered {
        number,
        subscription: token(0x61, number),
        view: token(0x91, number),
    };
    let command = UntrustedRequestV1::new(
        &ATTACHMENT,
        number,
        UntrustedCommandV1::ObserveDelivery {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &OPERATION).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(
        client.queue_command(&command),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        client.poll_once().unwrap();
        peer.with_next_incoming(|r| {
            assert!(matches!(r, IncomingProtocolV1::Command(r)
            if r.request_id() == number && r.command().kind() == CommandKindV1::ObserveDelivery));
        })
        .unwrap()
        .is_some()
    });
    let reference = token(0x71, number);
    let terminal = token(0x81, number);
    send_response(
        peer,
        client,
        &accepted(number, CommandKindV1::ObserveDelivery, &reference),
    );
    assert!(matches!(
        next_event(peer, client),
        PeerRequestEventV1::Accepted { .. }
    ));
    let ready = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewReady {
            request_number: number,
            command: CommandKindV1::ObserveDelivery,
            view_token: &value.view,
            view_kind: ViewKindV1::DeliverySubscription,
            projection_generation: 1,
        },
    )
    .unwrap();
    let terminal = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::TerminalNotice {
            request_number: number,
            command: CommandKindV1::ObserveDelivery,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &reference).unwrap(),
            terminal_token: &terminal,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
            view_token: Some(&value.view),
        },
    )
    .unwrap();
    let messages = if ready_first {
        [&ready, &terminal]
    } else {
        [&terminal, &ready]
    };
    for message in messages {
        send_response(peer, client, message);
        let event = next_event(peer, client);
        assert!(matches!(
            event,
            PeerRequestEventV1::Terminal { .. }
                | PeerRequestEventV1::View(PeerViewEventV1::Ready { .. })
        ));
    }
    value
}

fn delivery_payload<'a>(
    value: &'a Numbered,
    control: u64,
    operation: &'a [u8; 16],
) -> UntrustedResponseEnvelopeV1<'a> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewDelivery {
            control_number: control,
            view_token: &value.view,
            projection_generation: 1,
            remaining_age_ms: 1_000,
            payload: UntrustedViewV1::DeliverySubscription {
                subscription_token: &value.subscription,
                operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, operation)
                    .unwrap(),
                delivery: DeliveryStateV1::LocalQueued,
            },
        },
    )
    .unwrap()
}

fn begin_install(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    value: &Numbered,
) -> u64 {
    assert_eq!(
        client.consume_view(value.number),
        Ok(ViewControlResultV1::Queued)
    );
    drain_control(peer, client, ControlKindV1::ConsumeView)
}

fn finish_delivery(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    value: &Numbered,
) {
    let control = begin_install(peer, client, value);
    send_response(peer, client, &delivery_payload(value, control, &OPERATION));
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::Observation(
        PeerObservationEventV1::DeliveryInstalled { installation_request_number, delivery: DeliveryStateV1::LocalQueued })
        if installation_request_number == value.number)
    );
}

fn delivery_notice<'a>(
    value: &'a Numbered,
    sequence: u64,
    view: &'a [u8; 16],
    kind: ViewKindV1,
) -> UntrustedResponseEnvelopeV1<'a> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ObservationUpdate {
            subscription_token: &value.subscription,
            sequence,
            view_token: view,
            view_kind: kind,
            projection_generation: 1,
        },
    )
    .unwrap()
}

fn announce_delivery(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    value: &Numbered,
    sequence: u64,
    view: &[u8; 16],
) {
    send_response(
        peer,
        client,
        &delivery_notice(value, sequence, view, ViewKindV1::DeliveryObservation),
    );
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::Observation(
        PeerObservationEventV1::Ready { installation_request_number, sequence: actual })
        if installation_request_number == value.number && actual == sequence)
    );
}

fn update_payload<'a>(
    control: u64,
    view: &'a [u8; 16],
    operation: &'a [u8; 16],
    delivery: DeliveryStateV1,
) -> UntrustedResponseEnvelopeV1<'a> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewDelivery {
            control_number: control,
            view_token: view,
            projection_generation: 1,
            remaining_age_ms: 1_000,
            payload: UntrustedViewV1::DeliveryObservation {
                operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, operation)
                    .unwrap(),
                delivery,
            },
        },
    )
    .unwrap()
}

fn consume_delivery(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    value: &Numbered,
    view: &[u8; 16],
    delivery: DeliveryStateV1,
) {
    assert_eq!(
        client.consume_observation(value.number),
        Ok(ViewControlResultV1::Queued)
    );
    let control = drain_control(peer, client, ControlKindV1::ConsumeView);
    send_response(
        peer,
        client,
        &update_payload(control, view, &OPERATION, delivery),
    );
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::Observation(
        PeerObservationEventV1::Available { installation_request_number, .. }) if installation_request_number == value.number)
    );
    assert_eq!(
        client.with_observation(value.number, |payload| {
            let UntrustedViewV1::DeliveryObservation {
                operation,
                delivery: actual,
            } = payload
            else {
                panic!("wrong observation family")
            };
            assert_eq!(operation.opaque(), &OPERATION);
            assert_eq!(*actual, delivery);
        }),
        Ok(Some(()))
    );
}

#[test]
fn delivery_install_retirement_update_and_stop_use_original_operation() {
    for ready_first in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        let value = prepare_delivery(&mut peer, &mut client, 1, ready_first);
        finish_delivery(&mut peer, &mut client, &value);
        acknowledge(&mut peer, &mut client, 1);
        assert_eq!(client.counts().unwrap().requests, 0);
        let view = token(0xa2, 1);
        announce_delivery(&mut peer, &mut client, &value, 2, &view);
        // Carrier storage remains exactly that peer claim, never recipient ACK.
        consume_delivery(
            &mut peer,
            &mut client,
            &value,
            &view,
            DeliveryStateV1::CarrierStored,
        );
        stop_numbered(&mut peer, &mut client, &value, 3);
        assert_eq!(
            client.with_observation(1, |_| panic!("ended stream published")),
            Ok(None)
        );
    }
}

#[test]
fn delivery_payload_retargeting_is_rejected_at_install_and_update() {
    for update in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        let value = prepare_delivery(&mut peer, &mut client, 1, false);
        if update {
            finish_delivery(&mut peer, &mut client, &value);
            let view = token(0xa2, 1);
            announce_delivery(&mut peer, &mut client, &value, 2, &view);
            assert_eq!(
                client.consume_observation(1),
                Ok(ViewControlResultV1::Queued)
            );
            let control = drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
            send_response(
                &mut peer,
                &mut client,
                &update_payload(
                    control,
                    &view,
                    &[0x54; 16],
                    DeliveryStateV1::RecipientAcknowledged,
                ),
            );
        } else {
            let control = begin_install(&mut peer, &mut client, &value);
            send_response(
                &mut peer,
                &mut client,
                &delivery_payload(&value, control, &[0x54; 16]),
            );
        }
        expect_closed(&mut peer, &mut client);
    }
}

#[test]
fn delivery_wrong_family_and_replayed_sequence_are_rejected_even_after_end() {
    for mode in 0..3 {
        let (_pool, mut peer, mut client) = fixture(true);
        let value = prepare_delivery(&mut peer, &mut client, 1, false);
        finish_delivery(&mut peer, &mut client, &value);
        let view = token(0xa2, 1);
        if mode == 1 {
            stop_numbered(&mut peer, &mut client, &value, 3);
        }
        if mode == 2 {
            announce_delivery(&mut peer, &mut client, &value, 2, &view);
        }
        let kind = if mode == 2 {
            ViewKindV1::DeliveryObservation
        } else {
            ViewKindV1::LifecycleObservation
        };
        send_response(
            &mut peer,
            &mut client,
            &delivery_notice(&value, 2, &view, kind),
        );
        expect_closed(&mut peer, &mut client);
    }
}

#[test]
fn delivery_early_end_cannot_activate_installation() {
    let (_pool, mut peer, mut client) = fixture(true);
    let value = prepare_delivery(&mut peer, &mut client, 1, false);
    let control = begin_install(&mut peer, &mut client, &value);
    send_response(&mut peer, &mut client, &numbered_end(&value, 2));
    bounded(|| {
        peer.poll_once().unwrap();
        assert!(
            client
                .with_next_event(|_| panic!("unknown installation published"))
                .unwrap()
                .is_none()
        );
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .early
            .iter()
            .flatten()
            .count()
            == 1
    });
    send_response(
        &mut peer,
        &mut client,
        &delivery_payload(&value, control, &OPERATION),
    );
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            installation_request_number: 1,
            sequence: 2,
            ..
        })
    ));
    assert_eq!(
        client.consume_observation(1),
        Ok(ViewControlResultV1::NoView)
    );
}

#[test]
fn stopped_delivery_settles_inflight_payload_without_publication_in_either_order() {
    for end_first in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        let value = prepare_delivery(&mut peer, &mut client, 1, false);
        finish_delivery(&mut peer, &mut client, &value);
        let view = token(0xa2, 1);
        announce_delivery(&mut peer, &mut client, &value, 2, &view);
        assert_eq!(
            client.consume_observation(1),
            Ok(ViewControlResultV1::Queued)
        );
        let control = drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
        assert_eq!(client.stop_observation(1), Ok(ViewControlResultV1::Queued));
        drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
        if end_first {
            send_response(&mut peer, &mut client, &numbered_end(&value, 3));
            assert!(matches!(
                next_event(&mut peer, &mut client),
                PeerRequestEventV1::Observation(PeerObservationEventV1::Ended { sequence: 3, .. })
            ));
        }
        send_response(
            &mut peer,
            &mut client,
            &update_payload(
                control,
                &view,
                &OPERATION,
                DeliveryStateV1::RecipientAcknowledged,
            ),
        );
        bounded(|| {
            peer.poll_once().unwrap();
            assert!(
                client
                    .with_next_event(|_| panic!("stopped delivery published"))
                    .unwrap()
                    .is_none()
            );
            !client
                .state
                .as_ref()
                .unwrap()
                .views
                .entries
                .iter()
                .flatten()
                .any(|v| v.phase.control().is_some_and(|(n, _)| n == control))
        });
        if !end_first {
            send_response(&mut peer, &mut client, &numbered_end(&value, 3));
            assert!(matches!(
                next_event(&mut peer, &mut client),
                PeerRequestEventV1::Observation(PeerObservationEventV1::Ended { sequence: 3, .. })
            ));
        }
        assert_eq!(
            client.with_observation(1, |_| panic!("stopped snapshot")),
            Ok(None)
        );
        assert_eq!(
            client.consume_observation(1),
            Ok(ViewControlResultV1::NoView)
        );
    }
}

#[test]
fn missing_delivery_target_keeps_family_and_sequence_until_real_end() {
    let (_pool, mut peer, mut client) = fixture(true);
    let value = prepare_delivery(&mut peer, &mut client, 1, false);
    finish_delivery(&mut peer, &mut client, &value);
    assert_eq!(client.stop_observation(1), Ok(ViewControlResultV1::Queued));
    let stop = drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
    send_response(&mut peer, &mut client, &stop_receipt(stop));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::StopReceipt { .. })
    ));
    let view = token(0xa2, 1);
    send_response(
        &mut peer,
        &mut client,
        &delivery_notice(&value, 8, &view, ViewKindV1::DeliveryObservation),
    );
    bounded(|| {
        peer.poll_once().unwrap();
        assert!(
            client
                .with_next_event(|_| panic!("late delivery revived"))
                .unwrap()
                .is_none()
        );
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .ended
            .iter()
            .flatten()
            .any(|v| v.observed_sequence == 8 && v.kind == ViewKindV1::DeliveryObservation)
    });
    send_response(&mut peer, &mut client, &numbered_end(&value, 8));
    expect_closed(&mut peer, &mut client);
}

#[test]
fn delivery_future_generation_preserves_original_notice_until_barrier_or_end() {
    for ending in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        let value = prepare_delivery(&mut peer, &mut client, 1, false);
        finish_delivery(&mut peer, &mut client, &value);
        let view = token(0xa2, 1);
        let update = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ObservationUpdate {
                subscription_token: &value.subscription,
                sequence: 2,
                view_token: &view,
                view_kind: ViewKindV1::DeliveryObservation,
                projection_generation: 2,
            },
        )
        .unwrap();
        send_response(&mut peer, &mut client, &update);
        bounded(|| {
            peer.poll_once().unwrap();
            assert!(
                client
                    .with_next_event(|_| panic!("future delivery escaped"))
                    .unwrap()
                    .is_none()
            );
            client.state.as_ref().unwrap().deferred_view.is_some()
        });
        let deadline = client
            .state
            .as_ref()
            .unwrap()
            .deferred_view
            .as_ref()
            .unwrap()
            .deadline;
        assert_eq!(
            client.consume_observation(1),
            Ok(ViewControlResultV1::NoView)
        );
        if ending {
            send_response(&mut peer, &mut client, &numbered_end(&value, 3));
            assert!(matches!(
                next_event(&mut peer, &mut client),
                PeerRequestEventV1::Observation(PeerObservationEventV1::Ended { sequence: 3, .. })
            ));
            bounded(|| {
                peer.poll_once().unwrap();
                assert!(
                    client
                        .with_next_event(|_| panic!("ended deferred delivery escaped"))
                        .unwrap()
                        .is_none()
                );
                client.state.as_ref().unwrap().deferred_view.is_none()
            });
        } else {
            let invalidation = UntrustedResponseEnvelopeV1::new(
                &ATTACHMENT,
                UntrustedResponseV1::Invalidation {
                    projection_generation: 2,
                    state: LifecycleStateV1::Unlocked,
                    terminal: false,
                },
            )
            .unwrap();
            send_response(&mut peer, &mut client, &invalidation);
            assert!(matches!(
                next_event(&mut peer, &mut client),
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. })
            ));
            assert!(matches!(
                next_event(&mut peer, &mut client),
                PeerRequestEventV1::Observation(PeerObservationEventV1::Ready { sequence: 2, .. })
            ));
            let pending = client
                .state
                .as_ref()
                .unwrap()
                .views
                .entries
                .iter()
                .flatten()
                .find(|v| v.observation == Some(2))
                .unwrap();
            assert_eq!(pending.notice_deadline, deadline);
            assert_eq!(pending.delivery_operation.as_deref(), Some(&OPERATION));
        }
    }
}

#[test]
fn delivery_wrong_generation_reply_and_end_during_callback_fence_output() {
    for callback_end in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        let value = prepare_delivery(&mut peer, &mut client, 1, false);
        finish_delivery(&mut peer, &mut client, &value);
        let view = token(0xa2, 1);
        announce_delivery(&mut peer, &mut client, &value, 2, &view);
        if callback_end {
            consume_delivery(
                &mut peer,
                &mut client,
                &value,
                &view,
                DeliveryStateV1::RecipientAcknowledged,
            );
            let ended = numbered_end(&value, 3);
            assert_eq!(
                client.with_observation(1, |_| {
                    assert_eq!(
                        peer.queue_response_candidate(&ended).unwrap(),
                        ProtocolQueueResultV1::Queued
                    );
                    peer.poll_once().unwrap();
                }),
                Err(RequestClientErrorV1)
            );
        } else {
            assert_eq!(
                client.consume_observation(1),
                Ok(ViewControlResultV1::Queued)
            );
            let control = drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
            let reply = UntrustedResponseEnvelopeV1::new(
                &ATTACHMENT,
                UntrustedResponseV1::ViewDelivery {
                    control_number: control,
                    view_token: &view,
                    projection_generation: 2,
                    remaining_age_ms: 1_000,
                    payload: UntrustedViewV1::DeliveryObservation {
                        operation: UntrustedReferenceV1::new(
                            ReferenceKindV1::Operation,
                            &OPERATION,
                        )
                        .unwrap(),
                        delivery: DeliveryStateV1::RecipientAcknowledged,
                    },
                },
            )
            .unwrap();
            send_response(&mut peer, &mut client, &reply);
            expect_closed(&mut peer, &mut client);
        }
    }
}

#[test]
fn delivery_updates_preserve_other_stream_and_share_installation_limit() {
    let (_pool, mut peer, mut client) = fixture(true);
    let first = prepare_delivery(&mut peer, &mut client, 1, false);
    finish_delivery(&mut peer, &mut client, &first);
    let second = prepare_delivery(&mut peer, &mut client, 2, false);
    finish_delivery(&mut peer, &mut client, &second);
    let third = prepare_numbered(&mut peer, &mut client, 3, true);
    assert_eq!(
        client.consume_view(third.number),
        Ok(ViewControlResultV1::Backpressure)
    );
    let view1 = token(0xa2, 1);
    announce_delivery(&mut peer, &mut client, &first, 2, &view1);
    consume_delivery(
        &mut peer,
        &mut client,
        &first,
        &view1,
        DeliveryStateV1::LocalQueued,
    );
    let view2 = token(0xa2, 2);
    announce_delivery(&mut peer, &mut client, &second, 2, &view2);
    consume_delivery(
        &mut peer,
        &mut client,
        &second,
        &view2,
        DeliveryStateV1::RecipientAcknowledged,
    );
    assert_eq!(client.with_observation(1, |_| ()), Ok(Some(())));
    let newer = token(0xa3, 1);
    announce_delivery(&mut peer, &mut client, &first, 3, &newer);
    assert_eq!(
        client.with_observation(1, |_| panic!("superseded payload")),
        Ok(None)
    );
    assert_eq!(client.with_observation(2, |_| ()), Ok(Some(())));
    stop_numbered(&mut peer, &mut client, &first, 4);
    finish_numbered(&mut peer, &mut client, &third);
    let lifecycle_view = token(0xa3, 3);
    send_response(
        &mut peer,
        &mut client,
        &numbered_update(&third, 2, &lifecycle_view),
    );
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ready { .. })
    ));
    assert_eq!(
        client.with_observation(2, |_| panic!("lifecycle invalidation bypassed")),
        Ok(None)
    );
}

#[test]
fn original_delivery_operation_survives_source_change_and_terminal() {
    let (_pool, mut peer, mut client) = fixture(true);
    let mut operation = [0x53; 16];
    let expected = operation;
    let request = UntrustedRequestV1::new(
        &ATTACHMENT,
        INSTALL,
        UntrustedCommandV1::ObserveDelivery {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &operation).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(
        client.queue_command(&request),
        Ok(ProtocolQueueResultV1::Queued)
    );
    operation.fill(0x54);
    bounded(|| {
        client.poll_once().unwrap();
        peer.with_next_incoming(|record| {
            let IncomingProtocolV1::Command(value) = record else {
                panic!("command expected")
            };
            let UntrustedCommandV1::ObserveDelivery { operation } = value.command() else {
                panic!("delivery command expected")
            };
            assert_eq!(operation.opaque(), &expected);
        })
        .unwrap()
        .is_some()
    });
    send_response(
        &mut peer,
        &mut client,
        &accepted(INSTALL, CommandKindV1::ObserveDelivery, &REQUEST_REF),
    );
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Accepted { .. }
    ));
    let terminal = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::TerminalNotice {
            request_number: INSTALL,
            command: CommandKindV1::ObserveDelivery,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &REQUEST_REF).unwrap(),
            terminal_token: &TERMINAL,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
            view_token: Some(&VIEW),
        },
    )
    .unwrap();
    send_response(&mut peer, &mut client, &terminal);
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Terminal { .. }
    ));
    {
        let state = client.state.as_ref().unwrap();
        assert!(
            state
                .requests
                .iter()
                .flatten()
                .all(|r| r.original.is_none())
        );
        let view = state.views.entries[state.views.index(INSTALL).unwrap()]
            .as_ref()
            .unwrap();
        assert_eq!(view.delivery_operation.as_deref(), Some(&expected));
    }
    let state = client.state.as_mut().unwrap();
    assert!(
        state
            .views
            .bind_delivery_operation(INSTALL, Some(&operation))
            .is_err()
    );
    assert!(state.views.bind_delivery_operation(INSTALL, None).is_err());
    let view = state.views.entries[state.views.index(INSTALL).unwrap()]
        .as_ref()
        .unwrap();
    assert_eq!(view.delivery_operation.as_deref(), Some(&expected));
    assert_ne!(view.delivery_operation.as_deref(), Some(&operation));
}

#[test]
fn lifecycle_view_cannot_be_rebound_as_delivery() {
    let (_pool, mut peer, mut client) = fixture(true);
    install(&mut peer, &mut client);
    let state = client.state.as_mut().unwrap();
    assert!(
        state
            .views
            .bind_delivery_operation(INSTALL, Some(&[0x53; 16]))
            .is_err()
    );
}
