//! Actual encrypted-pipe fixtures for the ordinary peer-view client owner.
//! Peer records in this module are synthetic syntax, never native authority.

use super::super::tests::{ATTACHMENT, accepted, fixture, next_event, send_request, send_response};
use super::*;
use crate::{IncomingProtocolV1, LinuxProtocolOwnerV1, TerminalRetirementV1};
use contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    response::{CompletionV1, EffectDispositionV1, ProfileEntriesV1, UntrustedResponseEnvelopeV1},
};
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
    thread,
    time::{Duration, Instant},
};

const GENERATION: u64 = 7;

fn announce_without_ready(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    has_view: bool,
) {
    send_request(peer, client, number);
    send_response(
        peer,
        client,
        &accepted(number, CommandKindV1::ListProfiles, &reference(number)),
    );
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::Accepted { request_number, .. } if request_number == number)
    );
    let request_ref = reference(number);
    let terminal = terminal_token(number);
    let view = view_token(number);
    let response = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::TerminalNotice {
            request_number: number,
            command: CommandKindV1::ListProfiles,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &request_ref).unwrap(),
            terminal_token: &terminal,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
            view_token: has_view.then_some(&view),
        },
    )
    .unwrap();
    send_response(peer, client, &response);
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::Terminal { request_number, .. } if request_number == number)
    );
}

fn observe_future_hold(peer: &mut LinuxProtocolOwnerV1, client: &mut LinuxRequestClientV1) {
    let began = Instant::now();
    for _ in 0..32_768 {
        assert!(began.elapsed() < Duration::from_secs(4));
        peer.poll_once().unwrap();
        assert!(
            client
                .with_next_event(|_| panic!("future notice became an event"))
                .unwrap()
                .is_none()
        );
        if client.state.as_ref().unwrap().deferred_view.is_some() {
            return;
        }
        thread::yield_now();
    }
    panic!("future notice was not observed");
}

#[test]
fn future_ready_waits_for_invalidation_then_becomes_ready_or_stale() {
    for superseded in [false, true] {
        let (pool, mut peer, mut client) = fixture(true);
        prepare(&mut peer, &mut client, 1, false);
        announce_without_ready(&mut peer, &mut client, 2, true);
        let i = client.state.as_ref().unwrap().views.index(2).unwrap();
        let original = client.state.as_ref().unwrap().views.entries[i]
            .as_ref()
            .unwrap()
            .notice_deadline;
        send_response(
            &mut peer,
            &mut client,
            &ready(2, &view_token(2), GENERATION + 1),
        );
        observe_future_hold(&mut peer, &mut client);
        assert_eq!(
            client
                .state
                .as_ref()
                .unwrap()
                .deferred_view
                .as_ref()
                .unwrap()
                .deadline,
            original
        );
        assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::NoView));
        assert!(
            client
                .with_peer_view(2, |_| panic!("future view borrowed"))
                .unwrap()
                .is_none()
        );
        let generation = GENERATION + if superseded { 2 } else { 1 };
        send_invalidation(&mut peer, &mut client, generation);
        assert!(
            matches!(next_event(&mut peer, &mut client), PeerRequestEventV1::View(PeerViewEventV1::Invalidated { generation: observed, .. }) if observed == generation)
        );
        let event = next_event(&mut peer, &mut client);
        if superseded {
            assert!(matches!(
                event,
                PeerRequestEventV1::View(PeerViewEventV1::Unavailable {
                    request_number: 2,
                    refusal: RefusalV1::Stale
                })
            ));
            assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::NoView));
        } else {
            assert!(matches!(
                event,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number: 2,
                    ..
                })
            ));
            assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::Queued));
            let number = next_view_control(
                &mut peer,
                &mut client,
                ControlKindV1::ConsumeView,
                &view_token(2),
            );
            send_delivery(&mut peer, &mut client, number, &view_token(2), generation);
            assert!(matches!(
                next_event(&mut peer, &mut client),
                PeerRequestEventV1::View(PeerViewEventV1::Available {
                    request_number: 2,
                    ..
                })
            ));
        }
        client.close();
        peer.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }
}

#[test]
fn future_ready_cannot_add_a_view_to_a_viewless_terminal() {
    let (pool, mut peer, mut client) = fixture(true);
    prepare(&mut peer, &mut client, 1, false);
    announce_without_ready(&mut peer, &mut client, 2, false);
    send_response(
        &mut peer,
        &mut client,
        &ready(2, &view_token(2), GENERATION + 1),
    );
    let began = Instant::now();
    loop {
        assert!(began.elapsed() < Duration::from_secs(4));
        peer.poll_once().unwrap();
        if client
            .with_next_event(|_| panic!("contradictory ready became event"))
            .is_err()
        {
            break;
        }
    }
    assert!(client.is_closed());
    assert_eq!(pool.test_usage(), (0, 0));
}

#[test]
fn invalidation_between_terminal_and_ready_uses_eventual_generation() {
    for current in [false, true] {
        let (pool, mut peer, mut client) = fixture(true);
        prepare(&mut peer, &mut client, 1, false);
        announce_without_ready(&mut peer, &mut client, 2, true);
        let i = client.state.as_ref().unwrap().views.index(2).unwrap();
        let deadline = client.state.as_ref().unwrap().views.entries[i]
            .as_ref()
            .unwrap()
            .notice_deadline;
        send_invalidation(&mut peer, &mut client, GENERATION + 1);
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. })
        ));
        assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::NoView));
        assert_eq!(
            client.state.as_ref().unwrap().views.entries[i]
                .as_ref()
                .unwrap()
                .notice_deadline,
            deadline
        );
        send_response(
            &mut peer,
            &mut client,
            &ready(2, &view_token(2), GENERATION + u64::from(current)),
        );
        let event = next_event(&mut peer, &mut client);
        if current {
            assert!(matches!(
                event,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number: 2,
                    ..
                })
            ));
        } else {
            assert!(matches!(
                event,
                PeerRequestEventV1::View(PeerViewEventV1::Unavailable {
                    request_number: 2,
                    refusal: RefusalV1::Stale
                })
            ));
        }
        client.close();
        peer.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }
}

#[test]
fn future_ready_expiry_does_not_renew_notice_or_allow_a_callback() {
    let (pool, mut peer, mut client) = fixture(true);
    prepare(&mut peer, &mut client, 1, false);
    announce_without_ready(&mut peer, &mut client, 2, true);
    send_response(
        &mut peer,
        &mut client,
        &ready(2, &view_token(2), GENERATION + 1),
    );
    observe_future_hold(&mut peer, &mut client);
    // Private deadline fault only; no system clock mutation or scheduling claim.
    client
        .state
        .as_mut()
        .unwrap()
        .deferred_view
        .as_mut()
        .unwrap()
        .deadline = 0;
    assert!(
        client
            .with_next_event(|_| panic!("expired future event"))
            .is_err()
    );
    assert!(client.is_closed());
    assert_eq!(pool.test_usage(), (0, 0));
}

#[test]
fn resource_and_view_controls_share_three_receipt_slots() {
    let (pool, mut peer, mut client) = fixture(true);
    prepare(&mut peer, &mut client, 1, false);
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &[0x39; 16]).unwrap();
    for _ in 0..2 {
        assert_eq!(
            client.release_resource(&reference),
            Ok(ProtocolQueueResultV1::Queued)
        );
    }
    assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
    assert_eq!(client.state.as_ref().unwrap().next_control, Some(4));
    assert_eq!(
        client.release_resource(&reference),
        Ok(ProtocolQueueResultV1::Backpressure)
    );
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::Backpressure)
    );
    assert_eq!(client.state.as_ref().unwrap().next_control, Some(4));
    client.close();
    peer.close();
    assert_eq!(pool.test_usage(), (0, 0));
}

fn reference(number: u64) -> [u8; 16] {
    [u8::try_from(number).unwrap(); 16]
}

fn terminal_token(number: u64) -> [u8; 16] {
    [0x80 + u8::try_from(number).unwrap(); 16]
}

fn view_token(number: u64) -> [u8; 16] {
    [0x40 + u8::try_from(number).unwrap(); 16]
}

fn terminal_with_view<'a>(
    number: u64,
    request: &'a [u8; 16],
    terminal: &'a [u8; 16],
    view: &'a [u8; 16],
) -> UntrustedResponseEnvelopeV1<'a> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::TerminalNotice {
            request_number: number,
            command: CommandKindV1::ListProfiles,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, request).unwrap(),
            terminal_token: terminal,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
            view_token: Some(view),
        },
    )
    .unwrap()
}

fn ready(number: u64, token: &[u8; 16], generation: u64) -> UntrustedResponseEnvelopeV1<'_> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewReady {
            request_number: number,
            command: CommandKindV1::ListProfiles,
            view_token: token,
            view_kind: ViewKindV1::ProfileList,
            projection_generation: generation,
        },
    )
    .unwrap()
}

fn send_delivery(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    control_number: u64,
    token: &[u8; 16],
    generation: u64,
) {
    let entries = [];
    let payload = UntrustedViewV1::ProfileList {
        entries: ProfileEntriesV1::new(&entries).unwrap(),
    };
    let response = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewDelivery {
            control_number,
            view_token: token,
            projection_generation: generation,
            remaining_age_ms: 1_000,
            payload,
        },
    )
    .unwrap();
    send_response(peer, client, &response);
}

fn send_invalidation(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    generation: u64,
) {
    let response = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::Invalidation {
            projection_generation: generation,
            state: LifecycleStateV1::Locked,
            terminal: false,
        },
    )
    .unwrap();
    send_response(peer, client, &response);
}

fn prepare(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    ready_first: bool,
) {
    send_request(peer, client, number);
    let request_ref = reference(number);
    send_response(
        peer,
        client,
        &accepted(number, CommandKindV1::ListProfiles, &request_ref),
    );
    assert!(matches!(
        next_event(peer, client),
        PeerRequestEventV1::Accepted { request_number, .. } if request_number == number
    ));

    let terminal = terminal_token(number);
    let view = view_token(number);
    if ready_first {
        send_response(peer, client, &ready(number, &view, GENERATION));
        assert!(matches!(
            next_event(peer, client),
            PeerRequestEventV1::View(PeerViewEventV1::Ready { request_number, kind: ViewKindV1::ProfileList })
                if request_number == number
        ));
    }
    send_response(
        peer,
        client,
        &terminal_with_view(number, &request_ref, &terminal, &view),
    );
    assert!(matches!(
        next_event(peer, client),
        PeerRequestEventV1::Terminal { request_number, .. } if request_number == number
    ));
    if !ready_first {
        send_response(peer, client, &ready(number, &view, GENERATION));
        assert!(matches!(
            next_event(peer, client),
            PeerRequestEventV1::View(PeerViewEventV1::Ready { request_number, kind: ViewKindV1::ProfileList })
                if request_number == number
        ));
    }
}

fn next_view_control(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    expected: ControlKindV1,
    token: &[u8; 16],
) -> u64 {
    let began = Instant::now();
    let mut number = None;
    for _ in 0..32_768 {
        assert!(
            began.elapsed() < Duration::from_secs(4),
            "fixture control deadline"
        );
        client.poll_once().unwrap();
        if peer
            .with_next_incoming(|record| {
                let IncomingProtocolV1::Control(control) = record else {
                    panic!("unexpected fixture family");
                };
                assert_eq!(control.control().kind(), expected);
                match control.control() {
                    UntrustedControlV1::ConsumeView { view_token }
                    | UntrustedControlV1::ReleaseView { view_token } => {
                        assert!(view_token.as_slice().eq(token), "view token mismatch");
                    }
                    _ => panic!("unexpected view control"),
                }
                number = Some(control.control_number());
            })
            .unwrap()
            .is_some()
        {
            return number.unwrap();
        }
        peer.poll_once().unwrap();
        thread::yield_now();
    }
    panic!("fixture control iteration limit");
}

fn expect_closed(peer: &mut LinuxProtocolOwnerV1, client: &mut LinuxRequestClientV1) {
    let invoked = Cell::new(false);
    let began = Instant::now();
    for _ in 0..32_768 {
        assert!(
            began.elapsed() < Duration::from_secs(4),
            "fixture refusal deadline"
        );
        peer.poll_once().unwrap();
        match client.with_next_event(|_| invoked.set(true)) {
            Err(RequestClientErrorV1) => break,
            Ok(None) => thread::yield_now(),
            Ok(Some(())) => panic!("invalid peer event escaped"),
        }
    }
    assert!(!invoked.get());
    assert!(client.is_closed());
    assert!(peer.poll_once().is_err());
}

#[test]
fn consume_delivery_release_and_terminal_ack_use_exact_controls() {
    for ready_first in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        prepare(&mut peer, &mut client, 1, ready_first);
        assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
        let consume = next_view_control(
            &mut peer,
            &mut client,
            ControlKindV1::ConsumeView,
            &view_token(1),
        );
        assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::NoView));
        assert_eq!(
            client.acknowledge_terminal(1),
            Ok(TerminalRetirementV1::Backpressure)
        );

        send_delivery(&mut peer, &mut client, consume, &view_token(1), GENERATION);
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 1,
                kind: ViewKindV1::ProfileList
            })
        ));
        assert_eq!(
            client.with_peer_view(1, |payload| matches!(payload, UntrustedViewV1::ProfileList { entries } if entries.is_empty())),
            Ok(Some(true))
        );

        assert_eq!(client.release_view(1), Ok(ViewControlResultV1::Queued));
        let release = next_view_control(
            &mut peer,
            &mut client,
            ControlKindV1::ReleaseView,
            &view_token(1),
        );
        let response = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ControlReceipt {
                control_number: release,
                control: ControlKindV1::ReleaseView,
                disposition: ControlDispositionV1::Applied,
            },
        )
        .unwrap();
        send_response(&mut peer, &mut client, &response);
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::View(PeerViewEventV1::Released {
                request_number: 1,
                disposition: ControlDispositionV1::Applied
            })
        ));
        assert_eq!(client.with_peer_view(1, |_| ()), Ok(None));
        assert_eq!(
            client.acknowledge_terminal(1),
            Ok(TerminalRetirementV1::Queued)
        );
    }
}

#[test]
fn terminal_ack_waits_for_ready_but_can_retire_an_unconsumed_view() {
    let (_pool, mut peer, mut client) = fixture(true);
    send_request(&mut peer, &mut client, 1);
    let request_ref = reference(1);
    send_response(
        &mut peer,
        &mut client,
        &accepted(1, CommandKindV1::ListProfiles, &request_ref),
    );
    next_event(&mut peer, &mut client);
    send_response(
        &mut peer,
        &mut client,
        &terminal_with_view(1, &request_ref, &terminal_token(1), &view_token(1)),
    );
    next_event(&mut peer, &mut client);
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::Backpressure)
    );
    send_response(
        &mut peer,
        &mut client,
        &ready(1, &view_token(1), GENERATION),
    );
    next_event(&mut peer, &mut client);
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::Queued)
    );
    assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::NoView));
}

#[test]
fn invalidation_clears_snapshot_and_correlates_late_delivery() {
    let (_pool, mut peer, mut client) = fixture(true);
    prepare(&mut peer, &mut client, 1, false);
    assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
    let consume = next_view_control(
        &mut peer,
        &mut client,
        ControlKindV1::ConsumeView,
        &view_token(1),
    );
    send_invalidation(&mut peer, &mut client, GENERATION + 1);
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Invalidated { generation, state: LifecycleStateV1::Locked, terminal: false })
            if generation == GENERATION + 1
    ));
    assert_eq!(client.with_peer_view(1, |_| ()), Ok(None));
    send_delivery(&mut peer, &mut client, consume, &view_token(1), GENERATION);
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Unavailable {
            request_number: 1,
            refusal: RefusalV1::Stale
        })
    ));
}

#[test]
fn local_discard_withholds_late_delivery_and_preserves_request() {
    let (_pool, mut peer, mut client) = fixture(true);
    prepare(&mut peer, &mut client, 1, false);
    assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
    let consume = next_view_control(
        &mut peer,
        &mut client,
        ControlKindV1::ConsumeView,
        &view_token(1),
    );
    client.discard_peer_views().unwrap();
    assert_eq!(client.with_peer_view(1, |_| ()), Ok(None));
    send_delivery(&mut peer, &mut client, consume, &view_token(1), GENERATION);
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Unavailable {
            request_number: 1,
            refusal: RefusalV1::Stale
        })
    ));
    assert_eq!(client.counts().unwrap().requests, 1);
}

#[test]
fn queued_invalidation_is_fenced_before_and_after_plaintext_callback() {
    for before_callback in [true, false] {
        let (_pool, mut peer, mut client) = fixture(true);
        prepare(&mut peer, &mut client, 1, false);
        assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
        let consume = next_view_control(
            &mut peer,
            &mut client,
            ControlKindV1::ConsumeView,
            &view_token(1),
        );
        send_delivery(&mut peer, &mut client, consume, &view_token(1), GENERATION);
        next_event(&mut peer, &mut client);
        let invoked = Cell::new(false);
        let invalidation = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::Invalidation {
                projection_generation: GENERATION + 1,
                state: LifecycleStateV1::Locked,
                terminal: false,
            },
        )
        .unwrap();
        if before_callback {
            assert_eq!(
                peer.queue_response_candidate(&invalidation),
                Ok(ProtocolQueueResultV1::Queued)
            );
            for _ in 0..8 {
                peer.poll_once().unwrap();
            }
        }
        let result = client.with_peer_view(1, |_| {
            invoked.set(true);
            if !before_callback {
                assert_eq!(
                    peer.queue_response_candidate(&invalidation),
                    Ok(ProtocolQueueResultV1::Queued)
                );
                peer.poll_once().unwrap();
            }
        });
        if before_callback {
            assert_eq!(result, Ok(None));
            assert!(!invoked.get());
            assert!(!client.is_closed());
            assert!(matches!(
                next_event(&mut peer, &mut client),
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                    generation,
                    state: LifecycleStateV1::Locked,
                    terminal: false
                }) if generation == GENERATION + 1
            ));
        } else {
            assert_eq!(result, Err(RequestClientErrorV1));
            assert!(invoked.get());
            assert!(client.is_closed());
        }
    }
}

#[test]
fn view_callback_panic_or_storage_loss_closes_without_returning_payload() {
    for panic_callback in [false, true] {
        let (mut pool, mut peer, mut client) = fixture(true);
        prepare(&mut peer, &mut client, 1, false);
        assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
        let consume = next_view_control(
            &mut peer,
            &mut client,
            ControlKindV1::ConsumeView,
            &view_token(1),
        );
        send_delivery(&mut peer, &mut client, consume, &view_token(1), GENERATION);
        next_event(&mut peer, &mut client);
        let unwind = catch_unwind(AssertUnwindSafe(|| {
            let _ = client.with_peer_view(1, |_| {
                assert!(!panic_callback, "fixed view callback fixture");
                pool.close();
            });
        }));
        assert_eq!(unwind.is_err(), panic_callback);
        assert!(client.is_closed());
        assert!(peer.poll_once().is_err());
    }
}

#[test]
fn repeated_foreign_and_mismatched_view_records_close() {
    for case in 0..4 {
        let (_pool, mut peer, mut client) = fixture(true);
        prepare(&mut peer, &mut client, 1, false);
        match case {
            0 => send_response(
                &mut peer,
                &mut client,
                &ready(1, &view_token(1), GENERATION),
            ),
            1 => {
                assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
                let _ = next_view_control(
                    &mut peer,
                    &mut client,
                    ControlKindV1::ConsumeView,
                    &view_token(1),
                );
                let response = UntrustedResponseEnvelopeV1::new(
                    &ATTACHMENT,
                    UntrustedResponseV1::ViewUnavailable {
                        control_number: 2,
                        refusal: RefusalV1::Stale,
                    },
                )
                .unwrap();
                send_response(&mut peer, &mut client, &response);
            }
            2 => {
                assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
                let control = next_view_control(
                    &mut peer,
                    &mut client,
                    ControlKindV1::ConsumeView,
                    &view_token(1),
                );
                send_delivery(&mut peer, &mut client, control, &view_token(2), GENERATION);
            }
            _ => send_invalidation(&mut peer, &mut client, GENERATION),
        }
        expect_closed(&mut peer, &mut client);
    }
}

#[test]
fn exactly_eight_unretired_view_entries_are_bounded() {
    let (_pool, mut peer, mut client) = fixture(true);
    for number in 1..=8 {
        prepare(&mut peer, &mut client, number, number % 2 == 0);
    }
    send_request(&mut peer, &mut client, 9);
    let request_ref = reference(9);
    send_response(
        &mut peer,
        &mut client,
        &accepted(9, CommandKindV1::ListProfiles, &request_ref),
    );
    next_event(&mut peer, &mut client);
    send_response(
        &mut peer,
        &mut client,
        &terminal_with_view(9, &request_ref, &terminal_token(9), &view_token(9)),
    );
    expect_closed(&mut peer, &mut client);
}

fn prepare_message_page(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    conversation: &[u8; 16],
) {
    use contract::command::{UntrustedCommandV1, UntrustedRequestV1};
    let request_ref = reference(1);
    let terminal = terminal_token(1);
    let view = view_token(1);
    let command = UntrustedRequestV1::new(
        &ATTACHMENT,
        1,
        UntrustedCommandV1::ReadPage {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, conversation)
                .unwrap(),
            count: 1,
            cursor: None,
        },
    )
    .unwrap();
    assert_eq!(
        client.queue_command(&command).unwrap(),
        ProtocolQueueResultV1::Queued
    );
    let mut seen = false;
    for _ in 0..1024 {
        client.poll_once().unwrap();
        if peer.with_next_incoming(|record| {
            assert!(matches!(record, IncomingProtocolV1::Command(ref r) if r.command().kind() == CommandKindV1::ReadPage));
        }).unwrap().is_some() { seen = true; break; }
        thread::yield_now();
    }
    assert!(seen);
    send_response(
        peer,
        client,
        &accepted(1, CommandKindV1::ReadPage, &request_ref),
    );
    next_event(peer, client);
    let notice = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::TerminalNotice {
            request_number: 1,
            command: CommandKindV1::ReadPage,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &request_ref).unwrap(),
            terminal_token: &terminal,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
            view_token: Some(&view),
        },
    )
    .unwrap();
    send_response(peer, client, &notice);
    next_event(peer, client);
    let notice = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewReady {
            request_number: 1,
            command: CommandKindV1::ReadPage,
            view_token: &view,
            view_kind: ViewKindV1::MessagePage,
            projection_generation: GENERATION,
        },
    )
    .unwrap();
    send_response(peer, client, &notice);
    next_event(peer, client);
}

#[test]
fn literal_message_snapshot_is_independently_retained_and_cleared() {
    use contract::response::{AuthorV1, MessageItemV1, MessageItemsV1};
    use std::string::String;
    const LITERAL: &str = "🦈 meme <script>literal()</script>\nRTL:\u{202e}text";
    let (pool, mut peer, mut client) = fixture(true);
    let conversation = [0x29; 16];
    let view = view_token(1);
    prepare_message_page(&mut peer, &mut client, &conversation);
    let baseline = pool.test_usage().0;
    assert_eq!(client.consume_view(1).unwrap(), ViewControlResultV1::Queued);
    let control = next_view_control(&mut peer, &mut client, ControlKindV1::ConsumeView, &view);
    let mut source = String::from(LITERAL);
    {
        let items = [MessageItemV1 {
            ordinal: 1,
            author: AuthorV1::Peer,
            body: &source,
            owned_event: None,
        }];
        let response = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ViewDelivery {
                control_number: control,
                view_token: &view,
                projection_generation: GENERATION,
                remaining_age_ms: 5000,
                payload: UntrustedViewV1::MessagePage {
                    conversation: UntrustedReferenceV1::new(
                        ReferenceKindV1::Conversation,
                        &conversation,
                    )
                    .unwrap(),
                    items: MessageItemsV1::new(&items).unwrap(),
                    cursor: None,
                },
            },
        )
        .unwrap();
        send_response(&mut peer, &mut client, &response);
    }
    source.clear();
    source.push_str("changed fixture source");
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            kind: ViewKindV1::MessagePage,
            ..
        })
    ));
    assert!(pool.test_usage().0 > baseline);
    assert_eq!(
        client
            .with_peer_view(1, |payload| {
                let UntrustedViewV1::MessagePage {
                    conversation: actual,
                    items,
                    cursor,
                } = payload
                else {
                    panic!("wrong fixture kind");
                };
                assert!(actual.opaque().eq(&conversation));
                assert!(cursor.is_none());
                assert_eq!(items.len(), 1);
                let item = items.get(0).unwrap();
                item.body.as_bytes() == LITERAL.as_bytes()
                    && item.author == AuthorV1::Peer
                    && item.owned_event.is_none()
            })
            .unwrap(),
        Some(true)
    );
    client.discard_peer_views().unwrap();
    assert_eq!(pool.test_usage().0, baseline);
    assert!(
        client
            .with_peer_view(1, |_| panic!("discarded snapshot callback"))
            .unwrap()
            .is_none()
    );
}
