//! Actual encrypted-pipe lifecycle-observation correlation tests.
//! Peer records in this module are fixed syntax fixtures, never authority.

#[path = "client_delivery_observation_tests.rs"]
mod delivery;

use super::super::tests::{ATTACHMENT, accepted, fixture, next_event, send_response};
use super::super::{
    IncomingProtocolV1, LinuxProtocolOwnerV1, RequestClientCountsV1, TerminalRetirementV1,
};
use super::*;
use contract::{
    command::{
        CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1,
        UntrustedRequestV1,
    },
    response::{
        CompletionV1, EffectDispositionV1, LifecycleStateV1, ObservationEndReasonV1,
        ProfileEntriesV1, RefusalV1, UntrustedResponseEnvelopeV1, UntrustedResponseV1,
        UntrustedViewV1, ViewKindV1,
    },
};
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
    thread,
    time::{Duration, Instant},
};

const INSTALL: u64 = 1;
const SUBSCRIPTION: [u8; 16] = [0x61; 16];
const REQUEST_REF: [u8; 16] = [0x71; 16];
const TERMINAL: [u8; 16] = [0x81; 16];
const VIEW: [u8; 16] = [0x91; 16];
const UPDATE_VIEW: [u8; 16] = [0xa1; 16];
const EMPTY_PROFILE_ROWS: [contract::response::ProfileEntryV1<'static>; 0] = [];

fn bounded(mut work: impl FnMut() -> bool) {
    let start = Instant::now();
    for _ in 0..32_768 {
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "observation fixture deadline"
        );
        if work() {
            return;
        }
        thread::yield_now();
    }
    panic!("observation fixture iteration limit");
}

fn observe_request() -> UntrustedRequestV1<'static> {
    UntrustedRequestV1::new(&ATTACHMENT, INSTALL, UntrustedCommandV1::ObserveLifecycle).unwrap()
}
fn terminal() -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::TerminalNotice {
            request_number: INSTALL,
            command: CommandKindV1::ObserveLifecycle,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &REQUEST_REF).unwrap(),
            terminal_token: &TERMINAL,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
            view_token: Some(&VIEW),
        },
    )
    .unwrap()
}
fn ready() -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewReady {
            request_number: INSTALL,
            command: CommandKindV1::ObserveLifecycle,
            view_token: &VIEW,
            view_kind: ViewKindV1::LifecycleSubscription,
            projection_generation: 1,
        },
    )
    .unwrap()
}
fn initial_delivery() -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewDelivery {
            control_number: 1,
            view_token: &VIEW,
            projection_generation: 1,
            remaining_age_ms: 1_000,
            payload: UntrustedViewV1::LifecycleSubscription {
                subscription_token: &SUBSCRIPTION,
                state: LifecycleStateV1::Locked,
            },
        },
    )
    .unwrap()
}
fn update_notice(sequence: u64) -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ObservationUpdate {
            subscription_token: &SUBSCRIPTION,
            sequence,
            view_token: &UPDATE_VIEW,
            view_kind: ViewKindV1::LifecycleObservation,
            projection_generation: 1,
        },
    )
    .unwrap()
}
fn update_delivery(control_number: u64) -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewDelivery {
            control_number,
            view_token: &UPDATE_VIEW,
            projection_generation: 1,
            remaining_age_ms: 1_000,
            payload: UntrustedViewV1::LifecycleObservation {
                state: LifecycleStateV1::Unlocked,
                terminal: false,
            },
        },
    )
    .unwrap()
}
fn end(sequence: u64, reason: ObservationEndReasonV1) -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ObservationEnded {
            subscription_token: &SUBSCRIPTION,
            sequence,
            reason,
        },
    )
    .unwrap()
}
fn stop_receipt(control_number: u64) -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ControlReceipt {
            control_number,
            control: ControlKindV1::StopObservation,
            disposition: ControlDispositionV1::NoCurrentTarget,
        },
    )
    .unwrap()
}
fn applied_ack(control_number: u64) -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ControlReceipt {
            control_number,
            control: ControlKindV1::AcknowledgeTerminal,
            disposition: ControlDispositionV1::Applied,
        },
    )
    .unwrap()
}
fn drain_control(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    expected: ControlKindV1,
) -> u64 {
    let mut number = None;
    bounded(|| {
        client.poll_once().unwrap();
        peer.with_next_incoming(|record| {
            let IncomingProtocolV1::Control(value) = record else {
                panic!("expected fixed control");
            };
            assert_eq!(value.control().kind(), expected);
            number = Some(value.control_number());
        })
        .unwrap()
        .is_some()
    });
    number.unwrap()
}
fn install(peer: &mut LinuxProtocolOwnerV1, client: &mut LinuxRequestClientV1) {
    let request = observe_request();
    assert_eq!(
        client.queue_command(&request),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        client.poll_once().unwrap();
        peer.with_next_incoming(|record| {
            assert!(matches!(record,
            IncomingProtocolV1::Command(value)
                if value.command().kind() == CommandKindV1::ObserveLifecycle));
        })
        .unwrap()
        .is_some()
    });
    send_response(
        peer,
        client,
        &accepted(INSTALL, CommandKindV1::ObserveLifecycle, &REQUEST_REF),
    );
    assert!(matches!(
        next_event(peer, client),
        PeerRequestEventV1::Accepted { .. }
    ));
    send_response(peer, client, &terminal());
    assert!(matches!(
        next_event(peer, client),
        PeerRequestEventV1::Terminal { .. }
    ));
    send_response(peer, client, &ready());
    assert!(matches!(
        next_event(peer, client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready { .. })
    ));
    assert_eq!(
        client.consume_view(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
    drain_control(peer, client, ControlKindV1::ConsumeView);
    send_response(peer, client, &initial_delivery());
    assert!(matches!(
        next_event(peer, client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Installed {
            installation_request_number: INSTALL,
            ..
        })
    ));
}
fn install_update(peer: &mut LinuxProtocolOwnerV1, client: &mut LinuxRequestClientV1) {
    install(peer, client);
    send_response(peer, client, &update_notice(2));
    assert!(matches!(
        next_event(peer, client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ready {
            installation_request_number: INSTALL,
            sequence: 2
        })
    ));
    assert_eq!(
        client.consume_observation(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
    let number = drain_control(peer, client, ControlKindV1::ConsumeView);
    send_response(peer, client, &update_delivery(number));
    assert!(matches!(
        next_event(peer, client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Available {
            installation_request_number: INSTALL,
            sequence: 2
        })
    ));
}

#[test]
fn installation_ack_survives_and_update_can_be_read_then_consumed() {
    let (_pool, mut peer, mut client) = fixture(true);
    install(&mut peer, &mut client);
    assert_eq!(
        client.acknowledge_terminal(INSTALL),
        Ok(TerminalRetirementV1::Queued)
    );
    drain_control(&mut peer, &mut client, ControlKindV1::AcknowledgeTerminal);
    send_response(&mut peer, &mut client, &applied_ack(2));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::RetirementReceipt {
            control_number: 2,
            disposition: ControlDispositionV1::Applied
        }
    ));
    send_response(&mut peer, &mut client, &update_notice(2));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ready {
            installation_request_number: INSTALL,
            sequence: 2
        })
    ));
    assert_eq!(
        client.consume_observation(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
    let number = drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
    send_response(&mut peer, &mut client, &update_delivery(number));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Available {
            installation_request_number: INSTALL,
            sequence: 2
        })
    ));
    assert_eq!(
        client
            .with_observation(INSTALL, |view| matches!(
                view,
                UntrustedViewV1::LifecycleObservation {
                    state: LifecycleStateV1::Unlocked,
                    terminal: false
                }
            ))
            .unwrap(),
        Some(true)
    );
}

fn old_consume(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
) -> (u64, (u64, u64)) {
    send_response(peer, client, &update_notice(2));
    assert!(matches!(
        next_event(peer, client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ready {
            installation_request_number: INSTALL,
            sequence: 2,
        })
    ));
    assert_eq!(
        client.consume_observation(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
    let control = drain_control(peer, client, ControlKindV1::ConsumeView);
    let deadline = client
        .state
        .as_ref()
        .unwrap()
        .views
        .entries
        .iter()
        .flatten()
        .find_map(|view| match &view.phase {
            ViewPhase::Consuming {
                number, deadline, ..
            } if view.number == INSTALL && view.observation == Some(2) => {
                Some((*number, *deadline))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(control, deadline.0);
    (control, deadline)
}

fn assert_discarding(client: &LinuxRequestClientV1, expected: (u64, u64)) {
    let actual = client
        .state
        .as_ref()
        .unwrap()
        .views
        .entries
        .iter()
        .flatten()
        .find_map(|view| match &view.phase {
            ViewPhase::Discarding { number, deadline }
                if view.number == INSTALL && view.observation == Some(2) =>
            {
                Some((*number, *deadline))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(actual, expected);
}

fn assert_empty_list(client: &mut LinuxRequestClientV1) {
    assert_eq!(
        client.with_peer_view(2, |view| matches!(
            view, UntrustedViewV1::ProfileList { entries } if entries.is_empty()
        )),
        Ok(Some(true))
    );
    assert_eq!(
        client.with_observation(INSTALL, |_| panic!("old observation was borrowed")),
        Ok(None)
    );
}

fn list_before_old_observation_settlement(late_delivery: bool) {
    let (_pool, mut peer, mut client) = fixture(true);
    install(&mut peer, &mut client);
    acknowledge(&mut peer, &mut client, INSTALL);
    let (old_control, old_deadline) = old_consume(&mut peer, &mut client);

    assert_eq!(
        client.stop_observation(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
    drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
    send_response(
        &mut peer,
        &mut client,
        &end(3, ObservationEndReasonV1::Stopped),
    );
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            installation_request_number: INSTALL,
            sequence: 3,
            reason: ObservationEndReasonV1::Stopped,
        })
    ));
    assert_eq!(
        client.counts().unwrap(),
        RequestClientCountsV1 {
            requests: 0,
            pending: 0,
            retirement_receipts: 0,
        }
    );
    assert_eq!(client.state.as_ref().unwrap().views.pending_controls(), 1);
    assert_discarding(&client, old_deadline);

    let list = prepare_numbered(&mut peer, &mut client, 2, false);
    assert_eq!(
        client.consume_view(list.number),
        Ok(ViewControlResultV1::Queued)
    );
    let list_control = drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
    send_response(&mut peer, &mut client, &list_delivery(&list, list_control));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 2,
            kind: ViewKindV1::ProfileList,
        })
    ));
    assert_empty_list(&mut client);
    assert_eq!(client.state.as_ref().unwrap().views.pending_controls(), 1);
    assert_discarding(&client, old_deadline);

    assert_eq!(
        client.with_observation(INSTALL, |_| panic!("old observation was borrowed")),
        Ok(None)
    );
    if late_delivery {
        send_response(&mut peer, &mut client, &update_delivery(old_control));
    } else {
        send_response(&mut peer, &mut client, &old_unavailable(old_control));
    }
    settle_discarded_old_control(&mut peer, &mut client);
    assert_eq!(client.state.as_ref().unwrap().views.pending_controls(), 0);
    assert_empty_list(&mut client);

    acknowledge(&mut peer, &mut client, list.number);
    assert_eq!(
        client.counts().unwrap(),
        RequestClientCountsV1 {
            requests: 0,
            pending: 0,
            retirement_receipts: 0,
        }
    );
    assert!(!client.is_closed());
}

#[test]
fn list_can_progress_before_discarded_observation_consume_settles() {
    list_before_old_observation_settlement(true);
    list_before_old_observation_settlement(false);
}

#[test]
fn stop_requires_peer_control_and_end_notice_without_applied_receipt() {
    let (_pool, mut peer, mut client) = fixture(true);
    install_update(&mut peer, &mut client);
    assert_eq!(
        client.stop_observation(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
    drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
    send_response(
        &mut peer,
        &mut client,
        &end(3, ObservationEndReasonV1::Stopped),
    );
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            installation_request_number: INSTALL,
            sequence: 3,
            ..
        })
    ));
    assert_eq!(
        client.stop_observation(INSTALL),
        Ok(ViewControlResultV1::NoView)
    );
}

#[test]
fn no_current_target_stop_keeps_tombstone_until_higher_real_end() {
    let (_pool, mut peer, mut client) = fixture(true);
    install_update(&mut peer, &mut client);
    assert_eq!(
        client.stop_observation(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
    drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
    send_response(&mut peer, &mut client, &stop_receipt(3));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::StopReceipt {
            installation_request_number: INSTALL,
            disposition: ControlDispositionV1::NoCurrentTarget
        })
    ));

    // A late update after a queued-stop tombstone is discarded, not resurrected.
    send_response(&mut peer, &mut client, &update_notice(3));
    client.poll_once().unwrap();
    assert_eq!(client.with_observation(INSTALL, |_| ()), Ok(None));

    // A later genuine end fills the tombstone exactly once.
    send_response(
        &mut peer,
        &mut client,
        &end(4, ObservationEndReasonV1::Unavailable),
    );
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            installation_request_number: INSTALL,
            sequence: 4,
            reason: ObservationEndReasonV1::Unavailable
        })
    ));
}
#[test]
fn unsolicited_end_ends_matching_subscription_and_stop_is_no_view() {
    let (_pool, mut peer, mut client) = fixture(true);
    install(&mut peer, &mut client);
    send_response(
        &mut peer,
        &mut client,
        &end(2, ObservationEndReasonV1::AuthorizationLost),
    );
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            reason: ObservationEndReasonV1::AuthorizationLost,
            ..
        })
    ));
    assert_eq!(
        client.stop_observation(INSTALL),
        Ok(ViewControlResultV1::NoView)
    );
}
#[test]
fn unknown_update_token_closes_the_client() {
    let (_pool, mut peer, mut client) = fixture(true);
    install(&mut peer, &mut client);
    let bad = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ObservationUpdate {
            subscription_token: &[0xee; 16],
            sequence: 2,
            view_token: &UPDATE_VIEW,
            view_kind: ViewKindV1::LifecycleObservation,
            projection_generation: 1,
        },
    )
    .unwrap();
    send_response(&mut peer, &mut client, &bad);
    bounded(|| {
        peer.poll_once().unwrap();
        matches!(client.with_next_event(|_| ()), Err(RequestClientErrorV1))
    });
    assert!(client.is_closed());
}
#[test]
fn end_can_overtake_initial_install_delivery() {
    let (_pool, mut peer, mut client) = fixture(true);
    let request = observe_request();
    assert_eq!(
        client.queue_command(&request),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        client.poll_once().unwrap();
        peer.with_next_incoming(|_| {}).unwrap().is_some()
    });
    send_response(
        &mut peer,
        &mut client,
        &accepted(INSTALL, CommandKindV1::ObserveLifecycle, &REQUEST_REF),
    );
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Accepted { .. }
    ));
    send_response(&mut peer, &mut client, &terminal());
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Terminal { .. }
    ));
    send_response(&mut peer, &mut client, &ready());
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready { .. })
    ));
    assert_eq!(
        client.consume_view(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
    drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
    send_response(
        &mut peer,
        &mut client,
        &end(2, ObservationEndReasonV1::Unavailable),
    );
    client.poll_once().unwrap();
    assert!(matches!(client.with_next_event(|_| ()), Ok(None)));
    send_response(&mut peer, &mut client, &initial_delivery());
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            reason: ObservationEndReasonV1::Unavailable,
            ..
        })
    ));
}
#[test]
fn second_subscription_is_bounded_by_installation_capacity() {
    let (_pool, mut peer, mut client) = fixture(true);
    let one = prepare_numbered(&mut peer, &mut client, 1, true);
    finish_numbered(&mut peer, &mut client, &one);
    let two = prepare_numbered(&mut peer, &mut client, 2, true);
    finish_numbered(&mut peer, &mut client, &two);
    let three = prepare_numbered(&mut peer, &mut client, 3, true);
    let before = client.state.as_ref().unwrap().next_control;
    assert_eq!(
        client.consume_view(three.number),
        Ok(ViewControlResultV1::Backpressure)
    );
    assert_eq!(client.state.as_ref().unwrap().next_control, before);
    assert_eq!(
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .entries
            .iter()
            .flatten()
            .count(),
        2
    );
}

// All generated bytes are fixed public test names; real peer controls and TLS
// records still pass through the same protocol/correlation/storage owners.
fn token(prefix: u8, number: u64) -> [u8; 16] {
    let mut value = [prefix; 16];
    value[..8].copy_from_slice(&number.to_le_bytes());
    value
}
struct Numbered {
    number: u64,
    subscription: [u8; 16],
    view: [u8; 16],
}
fn prepare_numbered(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    observe: bool,
) -> Numbered {
    let command = if observe {
        UntrustedCommandV1::ObserveLifecycle
    } else {
        UntrustedCommandV1::ListProfiles
    };
    let kind = command.kind();
    let request = UntrustedRequestV1::new(&ATTACHMENT, number, command).unwrap();
    assert_eq!(
        client.queue_command(&request),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        client.poll_once().unwrap();
        peer.with_next_incoming(|v| assert!(matches!(v, IncomingProtocolV1::Command(v) if v.request_id() == number && v.command().kind() == kind))).unwrap().is_some()
    });
    let reference = token(0x71, number);
    let terminal = token(0x81, number);
    let value = Numbered {
        number,
        subscription: token(0x61, number),
        view: token(0x91, number),
    };
    send_response(peer, client, &accepted(number, kind, &reference));
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::Accepted { request_number, .. } if request_number == number)
    );
    let response = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::TerminalNotice {
            request_number: number,
            command: kind,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &reference).unwrap(),
            terminal_token: &terminal,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
            view_token: Some(&value.view),
        },
    )
    .unwrap();
    send_response(peer, client, &response);
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::Terminal { request_number, .. } if request_number == number)
    );
    let response = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewReady {
            request_number: number,
            command: kind,
            view_token: &value.view,
            view_kind: ViewKindV1::for_command(kind),
            projection_generation: 1,
        },
    )
    .unwrap();
    send_response(peer, client, &response);
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::View(PeerViewEventV1::Ready { request_number, .. }) if request_number == number)
    );
    value
}
fn numbered_delivery(value: &Numbered, control: u64) -> UntrustedResponseEnvelopeV1<'_> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewDelivery {
            control_number: control,
            view_token: &value.view,
            projection_generation: 1,
            remaining_age_ms: 5000,
            payload: UntrustedViewV1::LifecycleSubscription {
                subscription_token: &value.subscription,
                state: LifecycleStateV1::Locked,
            },
        },
    )
    .unwrap()
}
fn list_delivery(value: &Numbered, control: u64) -> UntrustedResponseEnvelopeV1<'_> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewDelivery {
            control_number: control,
            view_token: &value.view,
            projection_generation: 1,
            remaining_age_ms: 5_000,
            payload: UntrustedViewV1::ProfileList {
                entries: ProfileEntriesV1::new(&EMPTY_PROFILE_ROWS).unwrap(),
            },
        },
    )
    .unwrap()
}
fn old_unavailable(control: u64) -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewUnavailable {
            control_number: control,
            refusal: RefusalV1::Stale,
        },
    )
    .unwrap()
}
fn settle_discarded_old_control(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
) {
    bounded(|| {
        peer.poll_once().unwrap();
        assert!(
            client
                .with_next_event(|_| panic!("discarded control published an event"))
                .unwrap()
                .is_none()
        );
        client.state.as_ref().unwrap().views.pending_controls() == 0
    });
}
fn finish_numbered(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    value: &Numbered,
) {
    assert_eq!(
        client.consume_view(value.number),
        Ok(ViewControlResultV1::Queued)
    );
    let control = drain_control(peer, client, ControlKindV1::ConsumeView);
    send_response(peer, client, &numbered_delivery(value, control));
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::Observation(PeerObservationEventV1::Installed { installation_request_number, state: LifecycleStateV1::Locked }) if installation_request_number == value.number)
    );
}
fn acknowledge(peer: &mut LinuxProtocolOwnerV1, client: &mut LinuxRequestClientV1, number: u64) {
    assert_eq!(
        client.acknowledge_terminal(number),
        Ok(TerminalRetirementV1::Queued)
    );
    let control = drain_control(peer, client, ControlKindV1::AcknowledgeTerminal);
    send_response(peer, client, &applied_ack(control));
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::RetirementReceipt { control_number, disposition: ControlDispositionV1::Applied } if control_number == control)
    );
}
fn numbered_end(value: &Numbered, sequence: u64) -> UntrustedResponseEnvelopeV1<'_> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ObservationEnded {
            subscription_token: &value.subscription,
            sequence,
            reason: ObservationEndReasonV1::Stopped,
        },
    )
    .unwrap()
}
fn numbered_update<'a>(
    value: &'a Numbered,
    sequence: u64,
    view: &'a [u8; 16],
) -> UntrustedResponseEnvelopeV1<'a> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ObservationUpdate {
            subscription_token: &value.subscription,
            sequence,
            view_token: view,
            view_kind: ViewKindV1::LifecycleObservation,
            projection_generation: 1,
        },
    )
    .unwrap()
}
fn stop_numbered(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    value: &Numbered,
    sequence: u64,
) {
    assert_eq!(
        client.stop_observation(value.number),
        Ok(ViewControlResultV1::Queued)
    );
    drain_control(peer, client, ControlKindV1::StopObservation);
    send_response(peer, client, &numbered_end(value, sequence));
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::Observation(PeerObservationEventV1::Ended { installation_request_number, sequence: actual, reason: ObservationEndReasonV1::Stopped }) if installation_request_number == value.number && actual == sequence)
    );
}
fn expect_closed(peer: &mut LinuxProtocolOwnerV1, client: &mut LinuxRequestClientV1) {
    bounded(|| {
        peer.poll_once().unwrap();
        match client.with_next_event(|_| panic!("malformed observation reached callback")) {
            Err(RequestClientErrorV1) => true,
            Ok(None) => false,
            Ok(Some(())) => unreachable!(),
        }
    });
    assert!(client.is_closed());
}

#[test]
fn actual_install_delivery_barrier_allows_five_rapid_completed_observations() {
    let (_pool, mut peer, mut client) = fixture(true);
    for number in 1..=5 {
        let value = prepare_numbered(&mut peer, &mut client, number, true);
        finish_numbered(&mut peer, &mut client, &value);
        acknowledge(&mut peer, &mut client, number);
        stop_numbered(&mut peer, &mut client, &value, 2);
        assert_eq!(client.counts().unwrap().requests, 0);
        assert_eq!(client.counts().unwrap().retirement_receipts, 0);
        // Private accounting witness only: no timer was advanced to reclaim it.
        assert_eq!(
            client
                .state
                .as_ref()
                .unwrap()
                .views
                .observations
                .ended
                .iter()
                .flatten()
                .count(),
            1
        );
    }
}

#[test]
fn late_old_data_is_discarded_before_barrier_and_refused_after_it() {
    let (_pool, mut peer, mut client) = fixture(true);
    let old = prepare_numbered(&mut peer, &mut client, 1, true);
    finish_numbered(&mut peer, &mut client, &old);
    acknowledge(&mut peer, &mut client, old.number);
    stop_numbered(&mut peer, &mut client, &old, 3);
    let old_view = token(0xa2, 1);
    send_response(&mut peer, &mut client, &numbered_update(&old, 2, &old_view));
    bounded(|| {
        peer.poll_once().unwrap();
        assert!(
            client
                .with_next_event(|_| panic!("ended update became event"))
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
            .any(|v| v.observed_sequence == 2)
    });
    let fresh = prepare_numbered(&mut peer, &mut client, 2, true);
    finish_numbered(&mut peer, &mut client, &fresh);
    assert!(
        !client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .ended
            .iter()
            .flatten()
            .any(|v| *v.token == old.subscription)
    );
    send_response(&mut peer, &mut client, &numbered_update(&old, 2, &old_view));
    expect_closed(&mut peer, &mut client);
}

#[test]
fn installation_cannot_reuse_ended_token_even_when_barrier_would_trim_it() {
    let (_pool, mut peer, mut client) = fixture(true);
    let old = prepare_numbered(&mut peer, &mut client, 1, true);
    finish_numbered(&mut peer, &mut client, &old);
    acknowledge(&mut peer, &mut client, old.number);
    stop_numbered(&mut peer, &mut client, &old, 2);
    let mut fresh = prepare_numbered(&mut peer, &mut client, 2, true);
    fresh.subscription = old.subscription;
    assert_eq!(
        client.consume_view(fresh.number),
        Ok(ViewControlResultV1::Queued)
    );
    let control = drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
    send_response(&mut peer, &mut client, &numbered_delivery(&fresh, control));
    expect_closed(&mut peer, &mut client);
}

#[test]
fn early_end_after_consume_start_is_not_trimmed_by_that_delivery() {
    let (_pool, mut peer, mut client) = fixture(true);
    let value = prepare_numbered(&mut peer, &mut client, 1, true);
    assert_eq!(
        client.consume_view(value.number),
        Ok(ViewControlResultV1::Queued)
    );
    let control = drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
    send_response(&mut peer, &mut client, &numbered_end(&value, 3));
    bounded(|| {
        peer.poll_once().unwrap();
        assert!(
            client
                .with_next_event(|_| panic!("unknown install token became event"))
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
    let deadline = client
        .state
        .as_ref()
        .unwrap()
        .views
        .observations
        .early
        .iter()
        .flatten()
        .next()
        .unwrap()
        .deadline;
    send_response(&mut peer, &mut client, &numbered_delivery(&value, control));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended { sequence: 3, .. })
    ));
    let retired = client
        .state
        .as_ref()
        .unwrap()
        .views
        .observations
        .ended
        .iter()
        .flatten()
        .next()
        .unwrap();
    assert_eq!(&*retired.token, &value.subscription);
    assert!(retired.deadline <= deadline);
    assert!(retired.end_epoch > 0);
    assert_eq!(
        client.consume_observation(value.number),
        Ok(ViewControlResultV1::NoView)
    );
}

#[test]
fn observation_callback_fences_end_before_and_after_and_unwind() {
    for mode in 0..3 {
        let (_pool, mut peer, mut client) = fixture(true);
        install_update(&mut peer, &mut client);
        let called = Cell::new(false);
        if mode == 0 {
            send_response(
                &mut peer,
                &mut client,
                &end(3, ObservationEndReasonV1::Unavailable),
            );
            for _ in 0..8 {
                peer.poll_once().unwrap();
            }
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            client.with_observation(INSTALL, |_| {
                called.set(true);
                assert_ne!(mode, 2, "fixed callback fixture panic");
                assert_eq!(
                    peer.queue_response_candidate(&end(3, ObservationEndReasonV1::Unavailable)),
                    Ok(ProtocolQueueResultV1::Queued)
                );
                peer.poll_once().unwrap();
            })
        }));
        if mode == 0 {
            assert_eq!(result.unwrap(), Ok(None));
            assert!(!called.get());
            assert!(!client.is_closed());
        } else {
            assert!(called.get());
            if mode == 1 {
                assert_eq!(result.unwrap(), Err(RequestClientErrorV1));
            } else {
                assert!(result.is_err());
            }
            assert!(client.is_closed());
        }
    }
}

#[test]
fn stop_acknowledgements_and_view_consumption_share_three_control_slots() {
    let (_pool, mut peer, mut client) = fixture(true);
    let one = prepare_numbered(&mut peer, &mut client, 1, true);
    finish_numbered(&mut peer, &mut client, &one);
    let two = prepare_numbered(&mut peer, &mut client, 2, true);
    finish_numbered(&mut peer, &mut client, &two);
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::Queued)
    );
    assert_eq!(
        client.acknowledge_terminal(2),
        Ok(TerminalRetirementV1::Queued)
    );
    assert_eq!(client.stop_observation(1), Ok(ViewControlResultV1::Queued));
    let before = client.state.as_ref().unwrap().next_control;
    assert_eq!(
        client.stop_observation(2),
        Ok(ViewControlResultV1::Backpressure)
    );
    let deadline = client
        .state
        .as_ref()
        .unwrap()
        .views
        .observations
        .entries
        .iter()
        .flatten()
        .find(|v| v.installation == 2)
        .unwrap()
        .stop_deadline;
    assert_eq!(
        client.stop_observation(2),
        Ok(ViewControlResultV1::Backpressure)
    );
    assert_eq!(client.state.as_ref().unwrap().next_control, before);
    let ack_one = drain_control(&mut peer, &mut client, ControlKindV1::AcknowledgeTerminal);
    let ack_two = drain_control(&mut peer, &mut client, ControlKindV1::AcknowledgeTerminal);
    drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
    send_response(&mut peer, &mut client, &applied_ack(ack_one));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::RetirementReceipt { .. }
    ));
    assert_eq!(client.stop_observation(2), Ok(ViewControlResultV1::Queued));
    let stop_two = drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
    assert_eq!(Some(stop_two), before);
    assert_eq!(
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .entries
            .iter()
            .flatten()
            .find(|v| v.installation == 2)
            .unwrap()
            .stop_deadline,
        deadline
    );
    send_response(&mut peer, &mut client, &applied_ack(ack_two));
    next_event(&mut peer, &mut client);
    for value in [&one, &two] {
        send_response(&mut peer, &mut client, &numbered_end(value, 2));
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::Observation(PeerObservationEventV1::Ended { .. })
        ));
    }
}

#[test]
fn observation_update_occupies_one_of_eight_shared_view_slots() {
    let (_pool, mut peer, mut client) = fixture(true);
    install(&mut peer, &mut client);
    // Seven ordinary slots include the installation itself; the independent
    // update is the eighth. No ninth view is silently allocated.
    for number in 2..=7 {
        prepare_numbered(&mut peer, &mut client, number, false);
    }
    send_response(&mut peer, &mut client, &update_notice(2));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ready { .. })
    ));
    assert_eq!(
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .entries
            .iter()
            .flatten()
            .count(),
        8
    );
    let request =
        UntrustedRequestV1::new(&ATTACHMENT, 8, UntrustedCommandV1::ListProfiles).unwrap();
    assert_eq!(
        client.queue_command(&request),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        client.poll_once().unwrap();
        peer.with_next_incoming(|_| {}).unwrap().is_some()
    });
    let reference = token(0x71, 8);
    send_response(
        &mut peer,
        &mut client,
        &accepted(8, CommandKindV1::ListProfiles, &reference),
    );
    next_event(&mut peer, &mut client);
    let view = token(0x91, 8);
    let record = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewReady {
            request_number: 8,
            command: CommandKindV1::ListProfiles,
            view_token: &view,
            view_kind: ViewKindV1::ProfileList,
            projection_generation: 1,
        },
    )
    .unwrap();
    send_response(&mut peer, &mut client, &record);
    expect_closed(&mut peer, &mut client);
}

#[test]
fn invalidation_and_local_discard_clear_payload_without_stopping_subscription() {
    for local in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        install_update(&mut peer, &mut client);
        if local {
            client.discard_peer_views().unwrap();
        } else {
            let invalidation = UntrustedResponseEnvelopeV1::new(
                &ATTACHMENT,
                UntrustedResponseV1::Invalidation {
                    projection_generation: 2,
                    state: LifecycleStateV1::Locked,
                    terminal: false,
                },
            )
            .unwrap();
            send_response(&mut peer, &mut client, &invalidation);
            assert!(matches!(
                next_event(&mut peer, &mut client),
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. })
            ));
        }
        assert_eq!(
            client.with_observation(INSTALL, |_| panic!("cleared payload reused")),
            Ok(None)
        );
        let next_token = token(0xc1, 3);
        let update = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ObservationUpdate {
                subscription_token: &SUBSCRIPTION,
                sequence: 3,
                view_token: &next_token,
                view_kind: ViewKindV1::LifecycleObservation,
                projection_generation: if local { 1 } else { 2 },
            },
        )
        .unwrap();
        send_response(&mut peer, &mut client, &update);
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::Observation(PeerObservationEventV1::Ready { sequence: 3, .. })
        ));
        assert_eq!(
            client.consume_observation(INSTALL),
            Ok(ViewControlResultV1::Queued)
        );
    }
}

#[test]
fn observation_view_expiry_erases_payload_but_keeps_acknowledged_subscription() {
    let (_pool, mut peer, mut client) = fixture(true);
    install(&mut peer, &mut client);
    acknowledge(&mut peer, &mut client, INSTALL);
    send_response(&mut peer, &mut client, &update_notice(2));
    next_event(&mut peer, &mut client);
    assert_eq!(
        client.consume_observation(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
    let control = drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
    let delivery = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewDelivery {
            control_number: control,
            view_token: &UPDATE_VIEW,
            projection_generation: 1,
            remaining_age_ms: 10,
            payload: UntrustedViewV1::LifecycleObservation {
                state: LifecycleStateV1::Locked,
                terminal: false,
            },
        },
    )
    .unwrap();
    send_response(&mut peer, &mut client, &delivery);
    next_event(&mut peer, &mut client);
    thread::sleep(Duration::from_millis(15));
    assert_eq!(
        client.with_observation(INSTALL, |_| panic!("expired view reused")),
        Ok(None)
    );
    assert_eq!(client.counts().unwrap().requests, 0);
    assert_eq!(
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .entries
            .iter()
            .flatten()
            .count(),
        1
    );
    assert_eq!(
        client.stop_observation(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
}

#[test]
fn expired_early_end_and_stop_attempts_close_before_callbacks() {
    for stop in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        if stop {
            install(&mut peer, &mut client);
            assert_eq!(
                client.stop_observation(INSTALL),
                Ok(ViewControlResultV1::Queued)
            );
            // Clearly labelled private exact-expiry cut, never peer permission.
            client
                .state
                .as_mut()
                .unwrap()
                .views
                .observations
                .entries
                .iter_mut()
                .flatten()
                .next()
                .unwrap()
                .stop_deadline = Some(0);
        } else {
            let value = prepare_numbered(&mut peer, &mut client, 1, true);
            assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
            drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
            send_response(&mut peer, &mut client, &numbered_end(&value, 3));
            bounded(|| {
                peer.poll_once().unwrap();
                assert!(
                    client
                        .with_next_event(|_| panic!("early end escaped"))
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
            client
                .state
                .as_mut()
                .unwrap()
                .views
                .observations
                .early
                .iter_mut()
                .flatten()
                .next()
                .unwrap()
                .deadline = 0;
        }
        assert_eq!(
            client.with_next_event(|_| panic!("expired owner callback")),
            Err(RequestClientErrorV1)
        );
        assert!(client.is_closed());
    }
}

#[test]
fn missing_target_reservation_survives_data_barrier_until_one_real_end() {
    let (_pool, mut peer, mut client) = fixture(true);
    let old = prepare_numbered(&mut peer, &mut client, 1, true);
    finish_numbered(&mut peer, &mut client, &old);
    acknowledge(&mut peer, &mut client, 1);
    assert_eq!(client.stop_observation(1), Ok(ViewControlResultV1::Queued));
    let stop = drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
    send_response(&mut peer, &mut client, &stop_receipt(stop));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::StopReceipt { .. })
    ));
    let deadline = client
        .state
        .as_ref()
        .unwrap()
        .views
        .observations
        .ended
        .iter()
        .flatten()
        .next()
        .unwrap()
        .deadline;

    let fresh = prepare_numbered(&mut peer, &mut client, 2, true);
    finish_numbered(&mut peer, &mut client, &fresh);
    acknowledge(&mut peer, &mut client, 2);
    let waiting = prepare_numbered(&mut peer, &mut client, 3, true);
    assert_eq!(
        client.consume_view(3),
        Ok(ViewControlResultV1::Backpressure)
    );
    assert_eq!(
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .ended
            .iter()
            .flatten()
            .next()
            .unwrap()
            .deadline,
        deadline
    );

    let view = token(0xd1, 1);
    send_response(&mut peer, &mut client, &numbered_update(&old, 8, &view));
    bounded(|| {
        peer.poll_once().unwrap();
        assert!(
            client
                .with_next_event(|_| panic!("missing-target data resurrected"))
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
            .any(|v| v.observed_sequence == 8 && v.sequence.is_none())
    });
    send_response(&mut peer, &mut client, &numbered_end(&old, 9));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            installation_request_number: 1,
            sequence: 9,
            ..
        })
    ));
    finish_numbered(&mut peer, &mut client, &waiting);
    assert_eq!(
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .entries
            .iter()
            .flatten()
            .count(),
        2
    );
}

#[test]
fn missing_target_real_end_must_exceed_every_observed_late_update() {
    for end_sequence in [2, 8] {
        let (_pool, mut peer, mut client) = fixture(true);
        install(&mut peer, &mut client);
        assert_eq!(
            client.stop_observation(INSTALL),
            Ok(ViewControlResultV1::Queued)
        );
        let stop = drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
        send_response(&mut peer, &mut client, &stop_receipt(stop));
        next_event(&mut peer, &mut client);
        send_response(&mut peer, &mut client, &update_notice(8));
        bounded(|| {
            peer.poll_once().unwrap();
            assert!(
                client
                    .with_next_event(|_| panic!("late update escaped"))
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
                .any(|v| v.observed_sequence == 8)
        });
        send_response(
            &mut peer,
            &mut client,
            &end(end_sequence, ObservationEndReasonV1::Unavailable),
        );
        expect_closed(&mut peer, &mut client);
    }
}

#[test]
fn optional_stop_receipt_survives_data_barrier_and_still_charges_control_slot() {
    let (_pool, mut peer, mut client) = fixture(true);
    let old = prepare_numbered(&mut peer, &mut client, 1, true);
    finish_numbered(&mut peer, &mut client, &old);
    acknowledge(&mut peer, &mut client, 1);
    assert_eq!(client.stop_observation(1), Ok(ViewControlResultV1::Queued));
    let stop = drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
    let unavailable = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ObservationEnded {
            subscription_token: &old.subscription,
            sequence: 2,
            reason: ObservationEndReasonV1::Unavailable,
        },
    )
    .unwrap();
    send_response(&mut peer, &mut client, &unavailable);
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended { .. })
    ));
    let deadline = client
        .state
        .as_ref()
        .unwrap()
        .views
        .observations
        .stop_receipts
        .iter()
        .flatten()
        .next()
        .unwrap()
        .deadline;
    let fresh = prepare_numbered(&mut peer, &mut client, 2, true);
    finish_numbered(&mut peer, &mut client, &fresh);
    assert!(
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .ended
            .iter()
            .all(Option::is_none)
    );
    assert_eq!(
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .stop_receipts
            .iter()
            .flatten()
            .next()
            .unwrap()
            .deadline,
        deadline
    );
    assert_eq!(
        client.acknowledge_terminal(2),
        Ok(TerminalRetirementV1::Queued)
    );
    assert_eq!(client.stop_observation(2), Ok(ViewControlResultV1::Queued));
    drain_control(&mut peer, &mut client, ControlKindV1::AcknowledgeTerminal);
    drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
    let pending = prepare_numbered(&mut peer, &mut client, 3, true);
    assert_eq!(
        client.consume_view(pending.number),
        Ok(ViewControlResultV1::Backpressure)
    );
    send_response(&mut peer, &mut client, &stop_receipt(stop));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Observation(PeerObservationEventV1::StopReceipt {
            installation_request_number: 1,
            ..
        })
    ));
    assert_eq!(
        client.consume_view(pending.number),
        Ok(ViewControlResultV1::Queued)
    );
}

#[test]
fn matching_stopped_end_rejects_an_additional_stop_receipt() {
    let (_pool, mut peer, mut client) = fixture(true);
    install(&mut peer, &mut client);
    assert_eq!(
        client.stop_observation(INSTALL),
        Ok(ViewControlResultV1::Queued)
    );
    let stop = drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
    send_response(
        &mut peer,
        &mut client,
        &end(2, ObservationEndReasonV1::Stopped),
    );
    next_event(&mut peer, &mut client);
    assert_eq!(
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .pending_controls(),
        0
    );
    send_response(&mut peer, &mut client, &stop_receipt(stop));
    expect_closed(&mut peer, &mut client);
}

#[test]
fn acknowledged_unconsumed_install_cannot_activate_from_a_late_delivery() {
    let (_pool, mut peer, mut client) = fixture(true);
    let value = prepare_numbered(&mut peer, &mut client, 1, true);
    acknowledge(&mut peer, &mut client, 1);
    assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::NoView));
    assert_eq!(
        client.consume_observation(1),
        Ok(ViewControlResultV1::NoView)
    );
    assert!(
        client
            .state
            .as_ref()
            .unwrap()
            .views
            .observations
            .entries
            .iter()
            .all(Option::is_none)
    );
    send_response(&mut peer, &mut client, &numbered_delivery(&value, 1));
    expect_closed(&mut peer, &mut client);
}

#[test]
fn future_generation_update_waits_for_invalidation_or_matching_end() {
    for ending in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        install(&mut peer, &mut client);
        let update = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ObservationUpdate {
                subscription_token: &SUBSCRIPTION,
                sequence: 2,
                view_token: &UPDATE_VIEW,
                view_kind: ViewKindV1::LifecycleObservation,
                projection_generation: 2,
            },
        )
        .unwrap();
        send_response(&mut peer, &mut client, &update);
        bounded(|| {
            peer.poll_once().unwrap();
            assert!(
                client
                    .with_next_event(|_| panic!("future update escaped"))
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
            client.consume_observation(INSTALL),
            Ok(ViewControlResultV1::NoView)
        );
        if ending {
            send_response(
                &mut peer,
                &mut client,
                &end(3, ObservationEndReasonV1::Unavailable),
            );
            assert!(matches!(
                next_event(&mut peer, &mut client),
                PeerRequestEventV1::Observation(PeerObservationEventV1::Ended { .. })
            ));
            bounded(|| {
                peer.poll_once().unwrap();
                assert!(
                    client
                        .with_next_event(|_| panic!("ended deferred update escaped"))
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
                    state: LifecycleStateV1::Locked,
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
            assert_eq!(
                client
                    .state
                    .as_ref()
                    .unwrap()
                    .views
                    .entries
                    .iter()
                    .flatten()
                    .find(|v| v.observation == Some(2))
                    .unwrap()
                    .notice_deadline,
                deadline
            );
            assert_eq!(
                client.consume_observation(INSTALL),
                Ok(ViewControlResultV1::Queued)
            );
        }
    }
}

#[test]
fn wire_and_private_early_end_guard_reject_installations_initial_sequence() {
    let (_pool, mut peer, mut client) = fixture(true);
    let value = prepare_numbered(&mut peer, &mut client, 1, true);
    assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
    drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
    // Canonical syntax already excludes sequence one; do not weaken the peer
    // encoder or pretend this malformed record traversed the encrypted pipe.
    assert!(
        UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ObservationEnded {
                subscription_token: &value.subscription,
                sequence: 1,
                reason: ObservationEndReasonV1::Stopped,
            }
        )
        .is_err()
    );
    // The same internal defense is tested against a real pending consume,
    // before any quarantine state or peer event can be created.
    assert_eq!(
        client.run(|state| {
            let now = state
                .protocol
                .current_time()
                .map_err(|_| RequestClientErrorV1)?;
            state
                .views
                .apply_end(&value.subscription, 1, ObservationEndReasonV1::Stopped, now)
        }),
        Err(RequestClientErrorV1)
    );
    assert!(client.is_closed());
}

fn observation_for_deadline(stop_deadline: Option<u64>) -> Observation {
    Observation {
        installation: 1,
        delivery_operation: None,
        token: Zeroizing::new([1; 16]),
        sequence: 2,
        stop_deadline,
        stop: None,
    }
}

#[test]
fn retained_deadline_empty_and_noncontributing_states_are_none() {
    let mut observations = Observations::new();
    assert_eq!(observations.retained_deadline(), None);
    observations.entries[0] = Some(observation_for_deadline(None));
    observations.ended[0] = Some(Tombstone {
        installation: 1,
        kind: ViewKindV1::LifecycleObservation,
        token: Zeroizing::new([2; 16]),
        sequence: Some(3),
        observed_sequence: 3,
        deadline: 1,
        end_epoch: 1,
    });
    assert_eq!(observations.retained_deadline(), None);
}

#[test]
fn retained_deadline_uses_each_live_source_and_minimum() {
    let mut observations = Observations::new();
    observations.entries[0] = Some(observation_for_deadline(Some(u64::MAX)));
    observations.early[0] = Some(EarlyEnd {
        token: Zeroizing::new([3; 16]),
        sequence: 4,
        reason: ObservationEndReasonV1::Stopped,
        deadline: 42,
        end_epoch: 2,
    });
    observations.stop_receipts[0] = Some(StopReceipt {
        installation: 1,
        number: 5,
        deadline: 0,
    });
    assert_eq!(observations.retained_deadline(), Some(0));
    observations.stop_receipts[0].as_mut().unwrap().deadline = 99;
    assert_eq!(observations.retained_deadline(), Some(42));
    observations.early[0].as_mut().unwrap().deadline = u64::MAX;
    assert_eq!(observations.retained_deadline(), Some(99));
}

#[test]
fn retained_deadline_exact_age_boundary_is_checked_without_adjustment() {
    let mut observations = Observations::new();
    observations.entries[0] = Some(observation_for_deadline(Some(77)));
    assert_eq!(observations.retained_deadline(), Some(77));
    assert!(observations.check_ages(77).is_err());
    assert!(observations.check_ages(76).is_ok());
}

#[test]
fn stopped_pending_delivery_retires_consume_in_either_control_order() {
    for end_first in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        install_update(&mut peer, &mut client);
        assert_eq!(client.with_observation(INSTALL, |_| true), Ok(Some(true)));

        let next_view = token(0xe1, 3);
        let update = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ObservationUpdate {
                subscription_token: &SUBSCRIPTION,
                sequence: 3,
                view_token: &next_view,
                view_kind: ViewKindV1::LifecycleObservation,
                projection_generation: 1,
            },
        )
        .unwrap();
        send_response(&mut peer, &mut client, &update);
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::Observation(PeerObservationEventV1::Ready {
                installation_request_number: INSTALL,
                sequence: 3,
            })
        ));
        assert_eq!(
            client.consume_observation(INSTALL),
            Ok(ViewControlResultV1::Queued)
        );
        let consume = drain_control(&mut peer, &mut client, ControlKindV1::ConsumeView);
        assert_eq!(
            client.stop_observation(INSTALL),
            Ok(ViewControlResultV1::Queued)
        );
        drain_control(&mut peer, &mut client, ControlKindV1::StopObservation);
        assert_eq!(client.state.as_ref().unwrap().views.pending_controls(), 2);
        assert_eq!(
            client.with_observation(INSTALL, |_| panic!("stopped payload remained")),
            Ok(None)
        );

        let unavailable = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ViewUnavailable {
                control_number: consume,
                refusal: RefusalV1::Stale,
            },
        )
        .unwrap();
        for send_end in [end_first, !end_first] {
            if send_end {
                send_response(
                    &mut peer,
                    &mut client,
                    &end(4, ObservationEndReasonV1::Stopped),
                );
                assert!(matches!(
                    next_event(&mut peer, &mut client),
                    PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
                        installation_request_number: INSTALL,
                        sequence: 4,
                        reason: ObservationEndReasonV1::Stopped,
                    })
                ));
            } else {
                let remaining = usize::from(!end_first);
                send_response(&mut peer, &mut client, &unavailable);
                bounded(|| {
                    peer.poll_once().unwrap();
                    assert!(
                        client
                            .with_next_event(|_| panic!("stopped consume produced another event"))
                            .unwrap()
                            .is_none()
                    );
                    // Private accounting observes that the actual encrypted
                    // response was applied; it does not fabricate a receipt.
                    client.state.as_ref().unwrap().views.pending_controls() == remaining
                });
            }
            assert_eq!(
                client.with_observation(INSTALL, |_| panic!("retired payload resurrected")),
                Ok(None)
            );
        }
        assert_eq!(client.state.as_ref().unwrap().views.pending_controls(), 0);
        assert_eq!(
            client.consume_observation(INSTALL),
            Ok(ViewControlResultV1::NoView)
        );
        assert_eq!(
            client.stop_observation(INSTALL),
            Ok(ViewControlResultV1::NoView)
        );

        // A correctly retired observation does not poison independent request
        // correlation or prevent both terminal ACK receipts from completing.
        prepare_numbered(&mut peer, &mut client, 2, false);
        acknowledge(&mut peer, &mut client, INSTALL);
        acknowledge(&mut peer, &mut client, 2);
        assert_eq!(client.counts().unwrap().requests, 0);
        assert_eq!(client.counts().unwrap().retirement_receipts, 0);
        assert!(!client.is_closed());
    }
}
