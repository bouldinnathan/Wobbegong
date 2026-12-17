//! Public-API client correlation over actual encrypted private pipes.
//! Public fixture credentials and peer statements grant no native authority.

use super::*;
use crate::StoragePoolV1;
use channel::{LinuxPipeDescriptorsV1, TlsPeerMaterialV1};
#[cfg(not(feature = "linux-client-view-evidence"))]
use contract::response::{UntrustedViewV1, ViewKindV1};
use contract::{command::UntrustedCommandV1, response::UntrustedResponseEnvelopeV1};
use rustix::{
    fd::OwnedFd,
    pipe::{PipeFlags, pipe_with},
};
use std::{
    cell::Cell,
    format,
    panic::{AssertUnwindSafe, catch_unwind},
    string::String,
    thread,
    time::{Duration, Instant},
};

#[allow(dead_code)]
#[allow(
    clippy::duplicate_mod,
    reason = "Independent cfg(test) suites reuse the same fixed public certificate data."
)]
#[path = "../../secure-client-channel/src/tls_fixtures.rs"]
mod fixtures;
use fixtures::{CA_DER, CORE_DER, GUI_DER, public_test_pkcs8};

pub(super) const ATTACHMENT: [u8; 16] = [0xa1; 16];
const FOREIGN: [u8; 16] = [0xfe; 16];

fn bounded(mut work: impl FnMut() -> bool) {
    let began = Instant::now();
    for _ in 0..32_768 {
        assert!(
            began.elapsed() < Duration::from_secs(4),
            "fixture pump deadline"
        );
        if work() {
            return;
        }
        thread::yield_now();
    }
    panic!("fixture pump iteration limit");
}

fn same(actual: &[u8], expected: &[u8]) {
    assert!(actual.eq(expected), "fixed fixture bytes changed");
}

fn pipe() -> (OwnedFd, OwnedFd) {
    pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap()
}

fn material(core: bool) -> TlsPeerMaterialV1 {
    let (own, seed, peer) = if core {
        (CORE_DER, 34, GUI_DER)
    } else {
        (GUI_DER, 51, CORE_DER)
    };
    TlsPeerMaterialV1::new(own, &public_test_pkcs8(seed), CA_DER, peer).unwrap()
}

fn protocols() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1) {
    let (ci, go) = pipe();
    let (gi, co) = pipe();
    let (di, gdo) = pipe();
    let (gdi, d_o) = pipe();
    (
        LinuxProtocolOwnerV1::core(
            material(true),
            ATTACHMENT,
            LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap(),
        )
        .unwrap(),
        LinuxProtocolOwnerV1::gui(
            material(false),
            ATTACHMENT,
            LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
        )
        .unwrap(),
    )
}

pub(super) fn fixture(ready: bool) -> (StoragePoolV1, LinuxProtocolOwnerV1, LinuxRequestClientV1) {
    let mut pool = StoragePoolV1::test_isolated();
    let (mut peer, mut gui) = protocols();
    if ready {
        bounded(|| {
            peer.poll_once().unwrap();
            gui.poll_once().unwrap();
            peer.is_ready().unwrap() && gui.is_ready().unwrap()
        });
    }
    let client = LinuxRequestClientV1::new(gui, pool.attach().unwrap()).unwrap();
    (pool, peer, client)
}

#[test]
fn operation_guard_keeps_state_and_protocol_in_place() {
    let (_pool, mut peer, mut client) = fixture(true);
    let state_before = std::ptr::from_ref(client.state.as_ref().unwrap());
    let protocol_before = std::ptr::from_ref(&client.state.as_ref().unwrap().protocol);
    let called = Cell::new(0);
    for _ in 0..2 {
        assert_eq!(
            client.run(|state| {
                called.set(called.get() + 1);
                // Addresses are compared only, never printed or dereferenced.
                assert!(state_before.eq(&std::ptr::from_ref(state)));
                assert!(protocol_before.eq(&std::ptr::from_ref(&state.protocol)));
                Ok(17)
            }),
            Ok(17)
        );
        assert!(state_before.eq(&std::ptr::from_ref(client.state.as_ref().unwrap())));
        assert!(protocol_before.eq(&std::ptr::from_ref(
            &client.state.as_ref().unwrap().protocol
        )));
        assert_eq!(client.counts().unwrap().requests, 0);
        assert_eq!(peer.is_ready(), Ok(true));
    }
    assert_eq!(called.get(), 2);
    assert!(state_before.eq(&std::ptr::from_ref(client.state.as_ref().unwrap())));
    assert!(protocol_before.eq(&std::ptr::from_ref(
        &client.state.as_ref().unwrap().protocol
    )));
}

fn charged_operation_fixture() -> (StoragePoolV1, LinuxProtocolOwnerV1, LinuxRequestClientV1) {
    let (pool, mut peer, mut client) = fixture(true);
    let baseline = pool.test_usage();
    assert!(baseline.0 > 0);
    assert_eq!(baseline.1, 1);
    send_request(&mut peer, &mut client, 1);
    assert!(pool.test_usage().0 > baseline.0);
    assert_eq!(pool.test_usage().1, 1);
    (pool, peer, client)
}

fn assert_operation_closed(
    pool: &StoragePoolV1,
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
) {
    assert!(client.is_closed());
    // This fixture's protocol-only peer owns no attachment storage. The closed
    // client must release both its fixed metadata and the actual queued request.
    assert_eq!(pool.test_usage(), (0, 0));
    assert_eq!(client.counts(), Err(RequestClientErrorV1));
    assert_eq!(client.poll_once(), Err(RequestClientErrorV1));
    assert_eq!(client.wait_once(), Err(RequestClientErrorV1));
    assert_eq!(client.queue_command(&request(2)), Err(RequestClientErrorV1));
    assert_eq!(client.acknowledge_terminal(1), Err(RequestClientErrorV1));
    assert!(matches!(
        client.terminal_claim(1),
        Err(RequestClientErrorV1)
    ));
    let called = Cell::new(false);
    assert_eq!(
        client.with_original_request(1, |_| called.set(true)),
        Err(RequestClientErrorV1)
    );
    assert_eq!(
        client.with_next_event(|_| called.set(true)),
        Err(RequestClientErrorV1)
    );
    assert!(!called.get());
    assert!(client.is_closed());
    assert_eq!(pool.test_usage(), (0, 0));
    // Observe actual pipe closure, not merely the request wrapper's local flag.
    assert_eq!(peer.poll_once(), Err(crate::ProtocolErrorV1));
    assert!(peer.is_closed());
}

struct OperationReturn<'a>(&'a Cell<usize>);

impl Drop for OperationReturn<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

#[test]
fn operation_guard_precheck_failure_skips_callback_and_releases_charges() {
    for storage_loss in [false, true] {
        let (pool, mut peer, mut client) = charged_operation_fixture();
        let state = client.state.as_mut().unwrap();
        if storage_loss {
            state.storage.close();
        } else {
            state.protocol.close();
        }
        assert!(!client.is_closed());
        let called = Cell::new(false);
        assert_eq!(
            client.run(|_| {
                called.set(true);
                Ok(())
            }),
            Err(RequestClientErrorV1)
        );
        assert!(!called.get());
        assert_operation_closed(&pool, &mut peer, &mut client);
    }
}

#[test]
fn operation_guard_callback_error_closes_protocol_and_releases_charges() {
    let (pool, mut peer, mut client) = charged_operation_fixture();
    let called = Cell::new(false);
    assert_eq!(
        client.run::<()>(|_| {
            called.set(true);
            Err(RequestClientErrorV1)
        }),
        Err(RequestClientErrorV1)
    );
    assert!(called.get());
    assert_operation_closed(&pool, &mut peer, &mut client);
}

#[test]
fn operation_guard_callback_panic_closes_before_unwind_returns() {
    let (pool, mut peer, mut client) = charged_operation_fixture();
    let called = Cell::new(false);
    let unwind = catch_unwind(AssertUnwindSafe(|| {
        client.run::<()>(|_| {
            called.set(true);
            panic!("fixed request operation fixture");
        })
    }));
    assert!(unwind.is_err());
    assert!(called.get());
    assert_operation_closed(&pool, &mut peer, &mut client);
}

#[test]
fn operation_guard_postcheck_failure_drops_success_value_and_owned_state() {
    for storage_loss in [false, true] {
        let (pool, mut peer, mut client) = charged_operation_fixture();
        let called = Cell::new(false);
        let dropped = Cell::new(0);
        let result = client.run(|state| {
            called.set(true);
            if storage_loss {
                state.storage.close();
            } else {
                state.protocol.close();
            }
            Ok(OperationReturn(&dropped))
        });
        assert!(matches!(result, Err(RequestClientErrorV1)));
        assert!(called.get());
        assert_eq!(dropped.get(), 1);
        assert_operation_closed(&pool, &mut peer, &mut client);
        assert_eq!(dropped.get(), 1);
    }
}

#[test]
fn operation_guard_success_retains_charges_and_returns_value_to_caller() {
    let (pool, mut peer, mut client) = charged_operation_fixture();
    let charged = pool.test_usage();
    let dropped = Cell::new(0);
    let value = client.run(|_| Ok(OperationReturn(&dropped))).unwrap();
    assert_eq!(dropped.get(), 0);
    assert_eq!(pool.test_usage(), charged);
    assert!(!client.is_closed());
    assert_eq!(client.counts().unwrap().pending, 1);
    assert_eq!(peer.is_ready(), Ok(true));
    drop(value);
    assert_eq!(dropped.get(), 1);
    assert_eq!(pool.test_usage(), charged);
    client.close();
    assert_operation_closed(&pool, &mut peer, &mut client);
    assert_eq!(dropped.get(), 1);
}

#[test]
fn operation_guard_postcheck_return_drop_panic_still_closes_owner() {
    struct PanickingReturn<'a>(&'a Cell<usize>);
    impl Drop for PanickingReturn<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
            panic!("fixed rejected result destructor fixture");
        }
    }
    let (pool, mut peer, mut client) = charged_operation_fixture();
    let dropped = Cell::new(0);
    let unwind = catch_unwind(AssertUnwindSafe(|| {
        let _ = client.run(|state| {
            state.protocol.close();
            Ok(PanickingReturn(&dropped))
        });
    }));
    assert!(unwind.is_err());
    assert_eq!(dropped.get(), 1);
    assert_operation_closed(&pool, &mut peer, &mut client);
    assert_eq!(dropped.get(), 1);
}

#[test]
#[ignore = "fixed synthetic checked-call cost observation, not native or performance acceptance"]
fn checked_empty_request_cost_observation() {
    let setup = Instant::now();
    let (pool, mut peer, mut client) = fixture(true);
    let setup_us = setup.elapsed().as_micros();
    let before = pool.test_usage();
    let steady = Instant::now();
    for _ in 0..64 {
        assert!(steady.elapsed() < Duration::from_secs(4));
        assert_eq!(
            client.counts().unwrap(),
            RequestClientCountsV1 {
                requests: 0,
                pending: 0,
                retirement_receipts: 0,
            }
        );
    }
    let steady_us = steady.elapsed().as_micros();
    assert!(steady_us < 4_000_000);
    assert_eq!(pool.test_usage(), before);
    assert_eq!(peer.is_ready(), Ok(true));
    client.close();
    assert_operation_closed(&pool, &mut peer, &mut client);
    // Fixed aggregate categories only. No identifiers, payloads or addresses.
    std::println!("request_cost_observation calls=64 setup_us={setup_us} steady_us={steady_us}");
}

pub(super) fn request(number: u64) -> UntrustedRequestV1<'static> {
    UntrustedRequestV1::new(&ATTACHMENT, number, UntrustedCommandV1::ListProfiles).unwrap()
}

fn reference(number: u64) -> [u8; 16] {
    [u8::try_from(number).unwrap(); 16]
}
fn terminal_token(number: u64) -> [u8; 16] {
    [128 + u8::try_from(number).unwrap(); 16]
}

pub(super) fn accepted(
    number: u64,
    command: CommandKindV1,
    opaque: &[u8; 16],
) -> UntrustedResponseEnvelopeV1<'_> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::RequestAccepted {
            request_number: number,
            command,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, opaque).unwrap(),
        },
    )
    .unwrap()
}

fn terminal<'a>(
    number: u64,
    command: CommandKindV1,
    opaque: &'a [u8; 16],
    token: &'a [u8; 16],
) -> UntrustedResponseEnvelopeV1<'a> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::TerminalNotice {
            request_number: number,
            command,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, opaque).unwrap(),
            terminal_token: token,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
            view_token: None,
        },
    )
    .unwrap()
}

fn rejected(number: u64) -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::RequestRejected {
            request_number: number,
            command: CommandKindV1::ListProfiles,
            refusal: RefusalV1::Busy,
        },
    )
    .unwrap()
}

fn receipt(number: u64, disposition: ControlDispositionV1) -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ControlReceipt {
            control_number: number,
            control: ControlKindV1::AcknowledgeTerminal,
            disposition,
        },
    )
    .unwrap()
}

pub(super) fn send_response(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    value: &UntrustedResponseEnvelopeV1<'_>,
) {
    bounded(|| match peer.queue_response_candidate(value).unwrap() {
        ProtocolQueueResultV1::Queued => true,
        ProtocolQueueResultV1::Backpressure => {
            peer.poll_once().unwrap();
            client.poll_once().unwrap();
            false
        }
        ProtocolQueueResultV1::NotReady => panic!("fixture suite not ready"),
    });
}

pub(super) fn next_event(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
) -> PeerRequestEventV1 {
    let mut seen = None;
    bounded(|| {
        peer.poll_once().unwrap();
        if let Some(event) = client.with_next_event(|event| event).unwrap() {
            seen = Some(event);
            true
        } else {
            false
        }
    });
    seen.unwrap()
}

fn core_command(peer: &mut LinuxProtocolOwnerV1, client: &mut LinuxRequestClientV1, number: u64) {
    bounded(|| {
        client.poll_once().unwrap();
        peer.with_next_incoming(|record| {
            let IncomingProtocolV1::Command(value) = record else {
                panic!("unexpected fixture family");
            };
            assert_eq!(value.request_id(), number);
        })
        .unwrap()
        .is_some()
    });
}

pub(super) fn send_request(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
) {
    bounded(|| match client.queue_command(&request(number)).unwrap() {
        ProtocolQueueResultV1::Queued => true,
        ProtocolQueueResultV1::Backpressure => {
            peer.poll_once().unwrap();
            client.poll_once().unwrap();
            false
        }
        ProtocolQueueResultV1::NotReady => panic!("fixture suite not ready"),
    });
    core_command(peer, client, number);
}

pub(super) fn settle(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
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
    send_response(
        peer,
        client,
        &terminal(
            number,
            CommandKindV1::ListProfiles,
            &reference(number),
            &terminal_token(number),
        ),
    );
    assert!(
        matches!(next_event(peer, client), PeerRequestEventV1::Terminal { request_number, .. } if request_number == number)
    );
}

fn core_ack(
    peer: &mut LinuxProtocolOwnerV1,
    client: &mut LinuxRequestClientV1,
    control_number: u64,
    request_number: u64,
) {
    bounded(|| {
        client.poll_once().unwrap();
        peer.with_next_incoming(|record| {
            let IncomingProtocolV1::Control(value) = record else {
                panic!("unexpected fixture family");
            };
            assert_eq!(value.control_number(), control_number);
            let UntrustedControlV1::AcknowledgeTerminal {
                request,
                terminal_token: token,
            } = value.control()
            else {
                panic!("wrong retirement control");
            };
            assert_eq!(request.kind(), ReferenceKindV1::Request);
            same(request.opaque(), &reference(request_number));
            same(token.as_slice(), &terminal_token(request_number));
        })
        .unwrap()
        .is_some()
    });
}

fn expect_refusal(peer: &mut LinuxProtocolOwnerV1, client: &mut LinuxRequestClientV1) {
    let invoked = Cell::new(false);
    bounded(|| {
        peer.poll_once().unwrap();
        match client.with_next_event(|_| invoked.set(true)) {
            Err(RequestClientErrorV1) => true,
            Ok(None) => false,
            Ok(Some(())) => panic!("invalid peer event escaped"),
        }
    });
    assert!(!invoked.get());
    assert!(client.is_closed());
    assert!(peer.poll_once().is_err());
}

#[test]
fn real_send_accept_terminal_and_exact_ack_receipt_roundtrip() {
    let (_pool, mut peer, mut client) = fixture(true);
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::NoTerminal)
    );
    settle(&mut peer, &mut client, 1);
    assert_eq!(
        client.counts().unwrap(),
        RequestClientCountsV1 {
            requests: 1,
            pending: 0,
            retirement_receipts: 0
        }
    );
    assert_eq!(client.with_original_request(1, |_| ()), Ok(None));
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::Queued)
    );
    core_ack(&mut peer, &mut client, 1, 1);
    assert_eq!(
        client.counts().unwrap(),
        RequestClientCountsV1 {
            requests: 0,
            pending: 0,
            retirement_receipts: 1
        }
    );
    send_response(
        &mut peer,
        &mut client,
        &receipt(1, ControlDispositionV1::Applied),
    );
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::RetirementReceipt {
            control_number: 1,
            disposition: ControlDispositionV1::Applied
        }
    ));
    assert_eq!(
        client.counts().unwrap(),
        RequestClientCountsV1 {
            requests: 0,
            pending: 0,
            retirement_receipts: 0
        }
    );
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::NoTerminal)
    );
}

#[test]
fn not_ready_preserves_first_request_and_no_retained_entry() {
    let (_pool, mut peer, mut client) = fixture(false);
    assert_eq!(
        client.queue_command(&request(1)),
        Ok(ProtocolQueueResultV1::NotReady)
    );
    assert_eq!(client.counts().unwrap().requests, 0);
    bounded(|| {
        peer.poll_once().unwrap();
        client.poll_once().unwrap();
        match client.queue_command(&request(1)).unwrap() {
            ProtocolQueueResultV1::Queued => true,
            ProtocolQueueResultV1::NotReady => false,
            ProtocolQueueResultV1::Backpressure => panic!("empty fixture backpressure"),
        }
    });
    core_command(&mut peer, &mut client, 1);
    assert_eq!(client.counts().unwrap().pending, 1);
}

#[test]
fn rejection_only_from_sent_releases_original_and_preserves_number_high_water() {
    let (_pool, mut peer, mut client) = fixture(true);
    send_request(&mut peer, &mut client, 1);
    send_response(&mut peer, &mut client, &rejected(1));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 1,
            refusal: RefusalV1::Busy,
            ..
        }
    ));
    assert_eq!(client.counts().unwrap().requests, 0);
    assert_eq!(client.with_original_request(1, |_| ()), Ok(None));
    send_request(&mut peer, &mut client, 2);
    assert_eq!(client.queue_command(&request(1)), Err(RequestClientErrorV1));
    assert!(client.is_closed());
}

#[test]
fn accepted_original_is_immutable_after_source_mutation() {
    let (_pool, mut peer, mut client) = fixture(true);
    let mut body = String::from("Public synthetic Café e\u{301}\0");
    let expected = body.as_bytes().to_vec();
    {
        let request = UntrustedRequestV1::new(
            &ATTACHMENT,
            1,
            UntrustedCommandV1::PrepareDraft {
                conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &FOREIGN)
                    .unwrap(),
                body: &body,
            },
        )
        .unwrap();
        assert_eq!(
            client.queue_command(&request),
            Ok(ProtocolQueueResultV1::Queued)
        );
    }
    body.clear();
    body.push_str("changed public source");
    core_command(&mut peer, &mut client, 1);
    send_response(
        &mut peer,
        &mut client,
        &accepted(1, CommandKindV1::PrepareDraft, &reference(1)),
    );
    next_event(&mut peer, &mut client);
    for _ in 0..2 {
        assert_eq!(
            client.with_original_request(1, |value| {
                let UntrustedCommandV1::PrepareDraft { body, conversation } = value.command()
                else {
                    panic!("original family changed");
                };
                same(body.as_bytes(), &expected);
                same(conversation.opaque(), &FOREIGN);
            }),
            Ok(Some(()))
        );
    }
}

#[test]
fn terminal_before_acceptance_and_duplicate_acceptance_are_terminal_refusals() {
    for duplicate in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        send_request(&mut peer, &mut client, 1);
        if duplicate {
            send_response(
                &mut peer,
                &mut client,
                &accepted(1, CommandKindV1::ListProfiles, &reference(1)),
            );
            next_event(&mut peer, &mut client);
            send_response(
                &mut peer,
                &mut client,
                &accepted(1, CommandKindV1::ListProfiles, &reference(1)),
            );
        } else {
            send_response(
                &mut peer,
                &mut client,
                &terminal(
                    1,
                    CommandKindV1::ListProfiles,
                    &reference(1),
                    &terminal_token(1),
                ),
            );
        }
        expect_refusal(&mut peer, &mut client);
    }
}

#[test]
fn rejected_after_acceptance_and_duplicate_terminal_are_refused() {
    for duplicate_terminal in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        if duplicate_terminal {
            settle(&mut peer, &mut client, 1);
            send_response(
                &mut peer,
                &mut client,
                &terminal(
                    1,
                    CommandKindV1::ListProfiles,
                    &reference(1),
                    &terminal_token(1),
                ),
            );
        } else {
            send_request(&mut peer, &mut client, 1);
            send_response(
                &mut peer,
                &mut client,
                &accepted(1, CommandKindV1::ListProfiles, &reference(1)),
            );
            next_event(&mut peer, &mut client);
            send_response(&mut peer, &mut client, &rejected(1));
        }
        expect_refusal(&mut peer, &mut client);
    }
}

#[test]
fn reply_command_number_and_accepted_reference_mismatches_are_not_events() {
    for case in 0..4 {
        let (_pool, mut peer, mut client) = fixture(true);
        send_request(&mut peer, &mut client, 1);
        match case {
            0 => send_response(
                &mut peer,
                &mut client,
                &accepted(1, CommandKindV1::Unlock, &reference(1)),
            ),
            1 => send_response(
                &mut peer,
                &mut client,
                &accepted(2, CommandKindV1::ListProfiles, &reference(1)),
            ),
            _ => {
                send_response(
                    &mut peer,
                    &mut client,
                    &accepted(1, CommandKindV1::ListProfiles, &reference(1)),
                );
                next_event(&mut peer, &mut client);
                let command = if case == 2 {
                    CommandKindV1::Unlock
                } else {
                    CommandKindV1::ListProfiles
                };
                let opaque = if case == 3 { FOREIGN } else { reference(1) };
                send_response(
                    &mut peer,
                    &mut client,
                    &terminal(1, command, &opaque, &terminal_token(1)),
                );
            }
        }
        expect_refusal(&mut peer, &mut client);
    }
}

#[test]
fn unknown_and_replayed_retirement_receipts_are_refused() {
    for replay in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        if replay {
            settle(&mut peer, &mut client, 1);
            assert_eq!(
                client.acknowledge_terminal(1),
                Ok(TerminalRetirementV1::Queued)
            );
            core_ack(&mut peer, &mut client, 1, 1);
            send_response(
                &mut peer,
                &mut client,
                &receipt(1, ControlDispositionV1::Applied),
            );
            next_event(&mut peer, &mut client);
        }
        send_response(
            &mut peer,
            &mut client,
            &receipt(1, ControlDispositionV1::Applied),
        );
        expect_refusal(&mut peer, &mut client);
    }
}

#[test]
fn peer_pool_explicit_loss_and_event_panic_close_the_client() {
    for case in 0..4 {
        let (mut pool, mut peer, mut client) = fixture(true);
        send_request(&mut peer, &mut client, 1);
        match case {
            0 => peer.close(),
            1 => pool.close(),
            2 => client.close(),
            _ => {
                send_response(
                    &mut peer,
                    &mut client,
                    &accepted(1, CommandKindV1::ListProfiles, &reference(1)),
                );
                let invoked = Cell::new(false);
                let unwind = catch_unwind(AssertUnwindSafe(|| {
                    bounded(|| {
                        peer.poll_once().unwrap();
                        client
                            .with_next_event(|_| {
                                invoked.set(true);
                                panic!("fixed client event fixture");
                            })
                            .unwrap();
                        false
                    });
                }));
                assert!(unwind.is_err());
                assert!(invoked.get());
            }
        }
        assert_eq!(client.counts(), Err(RequestClientErrorV1));
        assert!(client.is_closed());
        assert_eq!(
            client.with_original_request(1, |_| ()),
            Err(RequestClientErrorV1)
        );
    }
}

#[test]
fn eight_pending_requests_backpressure_without_advancing_the_ninth_number() {
    let (_pool, mut peer, mut client) = fixture(true);
    for number in 1..=8 {
        send_request(&mut peer, &mut client, number);
    }
    for _ in 0..2 {
        assert_eq!(
            client.queue_command(&request(9)),
            Ok(ProtocolQueueResultV1::Backpressure)
        );
        assert_eq!(
            client.counts().unwrap(),
            RequestClientCountsV1 {
                requests: 8,
                pending: 8,
                retirement_receipts: 0,
            }
        );
    }
    send_response(&mut peer, &mut client, &rejected(1));
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 1,
            ..
        }
    ));
    send_request(&mut peer, &mut client, 9);
    assert_eq!(client.counts().unwrap().pending, 8);
    assert_eq!(
        client.with_original_request(9, |value| value.request_id()),
        Ok(Some(9))
    );
}

#[test]
fn sixty_four_retained_terminals_require_retirement_before_request_sixty_five() {
    let (_pool, mut peer, mut client) = fixture(true);
    for number in 1..=64 {
        settle(&mut peer, &mut client, number);
    }
    assert_eq!(
        client.counts().unwrap(),
        RequestClientCountsV1 {
            requests: 64,
            pending: 0,
            retirement_receipts: 0,
        }
    );
    for _ in 0..2 {
        assert_eq!(
            client.queue_command(&request(65)),
            Ok(ProtocolQueueResultV1::Backpressure)
        );
    }
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::Queued)
    );
    core_ack(&mut peer, &mut client, 1, 1);
    send_response(
        &mut peer,
        &mut client,
        &receipt(1, ControlDispositionV1::Applied),
    );
    next_event(&mut peer, &mut client);
    send_request(&mut peer, &mut client, 65);
    assert_eq!(
        client.counts().unwrap(),
        RequestClientCountsV1 {
            requests: 64,
            pending: 1,
            retirement_receipts: 0,
        }
    );
    assert_eq!(client.terminal_claim(1), Ok(None));
    assert!(client.terminal_claim(64).unwrap().is_some());
}

#[test]
fn three_outstanding_receipts_preserve_fourth_terminal_and_next_control_number() {
    let (_pool, mut peer, mut client) = fixture(true);
    for number in 1..=4 {
        settle(&mut peer, &mut client, number);
    }
    for number in 1..=3 {
        assert_eq!(
            client.acknowledge_terminal(number),
            Ok(TerminalRetirementV1::Queued)
        );
        core_ack(&mut peer, &mut client, number, number);
    }
    let fourth = client.terminal_claim(4).unwrap();
    for _ in 0..2 {
        assert_eq!(
            client.acknowledge_terminal(4),
            Ok(TerminalRetirementV1::Backpressure)
        );
        assert_eq!(client.terminal_claim(4).unwrap(), fourth);
        assert_eq!(
            client.counts().unwrap(),
            RequestClientCountsV1 {
                requests: 1,
                pending: 0,
                retirement_receipts: 3,
            }
        );
    }
    // A correlated negative receipt retires only its own local receipt slot.
    send_response(
        &mut peer,
        &mut client,
        &receipt(2, ControlDispositionV1::NoCurrentTarget),
    );
    assert_eq!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::RetirementReceipt {
            control_number: 2,
            disposition: ControlDispositionV1::NoCurrentTarget,
        }
    );
    assert_eq!(
        client.acknowledge_terminal(4),
        Ok(TerminalRetirementV1::Queued)
    );
    core_ack(&mut peer, &mut client, 4, 4);
    assert_eq!(client.terminal_claim(4), Ok(None));
    assert_eq!(client.counts().unwrap().retirement_receipts, 3);
}

#[test]
fn retained_terminal_metadata_is_exact_immutable_peer_claim_not_native_evidence() {
    let (_pool, mut peer, mut client) = fixture(true);
    send_request(&mut peer, &mut client, 1);
    assert_eq!(client.terminal_claim(1), Ok(None));
    send_response(
        &mut peer,
        &mut client,
        &accepted(1, CommandKindV1::ListProfiles, &reference(1)),
    );
    next_event(&mut peer, &mut client);
    assert_eq!(client.terminal_claim(1), Ok(None));
    let opaque = reference(1);
    let token = terminal_token(1);
    let notice = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::TerminalNotice {
            request_number: 1,
            command: CommandKindV1::ListProfiles,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &opaque).unwrap(),
            terminal_token: &token,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::NotApplicable,
            refusal: Some(RefusalV1::Busy),
            view_token: None,
        },
    )
    .unwrap();
    send_response(&mut peer, &mut client, &notice);
    let expected = PeerRequestEventV1::Terminal {
        request_number: 1,
        command: CommandKindV1::ListProfiles,
        completion: CompletionV1::Refused,
        effect: EffectDispositionV1::NotApplicable,
        refusal: Some(RefusalV1::Busy),
    };
    assert_eq!(next_event(&mut peer, &mut client), expected);
    for _ in 0..2 {
        assert_eq!(client.terminal_claim(1), Ok(Some(expected)));
        assert_eq!(client.with_original_request(1, |_| ()), Ok(None));
        assert_eq!(client.terminal_claim(2), Ok(None));
    }
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::Queued)
    );
    core_ack(&mut peer, &mut client, 1, 1);
    assert_eq!(client.terminal_claim(1), Ok(None));
}

#[test]
fn live_request_references_and_terminal_tokens_cannot_be_reused() {
    for reuse_terminal in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        if reuse_terminal {
            settle(&mut peer, &mut client, 1);
        } else {
            send_request(&mut peer, &mut client, 1);
            send_response(
                &mut peer,
                &mut client,
                &accepted(1, CommandKindV1::ListProfiles, &reference(1)),
            );
            next_event(&mut peer, &mut client);
        }
        send_request(&mut peer, &mut client, 2);
        if reuse_terminal {
            send_response(
                &mut peer,
                &mut client,
                &accepted(2, CommandKindV1::ListProfiles, &reference(2)),
            );
            next_event(&mut peer, &mut client);
            send_response(
                &mut peer,
                &mut client,
                &terminal(
                    2,
                    CommandKindV1::ListProfiles,
                    &reference(2),
                    &terminal_token(1),
                ),
            );
        } else {
            send_response(
                &mut peer,
                &mut client,
                &accepted(2, CommandKindV1::ListProfiles, &reference(1)),
            );
        }
        expect_refusal(&mut peer, &mut client);
    }
}

#[test]
#[cfg(not(feature = "linux-client-view-evidence"))]
fn terminal_with_view_and_actual_view_payloads_are_unsupported_not_events() {
    for case in 0..3 {
        let (_pool, mut peer, mut client) = fixture(true);
        send_request(&mut peer, &mut client, 1);
        let opaque = reference(1);
        let token = terminal_token(1);
        send_response(
            &mut peer,
            &mut client,
            &accepted(1, CommandKindV1::ListProfiles, &opaque),
        );
        next_event(&mut peer, &mut client);
        let record = match case {
            0 => UntrustedResponseV1::TerminalNotice {
                request_number: 1,
                command: CommandKindV1::ListProfiles,
                request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &opaque).unwrap(),
                terminal_token: &token,
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::NotApplicable,
                refusal: None,
                view_token: Some(&FOREIGN),
            },
            1 => UntrustedResponseV1::ViewReady {
                request_number: 1,
                command: CommandKindV1::ListProfiles,
                view_token: &FOREIGN,
                view_kind: ViewKindV1::ProfileList,
                projection_generation: 1,
            },
            _ => UntrustedResponseV1::ViewDelivery {
                control_number: 1,
                view_token: &FOREIGN,
                projection_generation: 1,
                remaining_age_ms: 5000,
                payload: UntrustedViewV1::DraftPreview {
                    draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &opaque).unwrap(),
                    conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &token)
                        .unwrap(),
                    body: "public fixture payload never delivered",
                },
            },
        };
        let response = UntrustedResponseEnvelopeV1::new(&ATTACHMENT, record).unwrap();
        send_response(&mut peer, &mut client, &response);
        expect_refusal(&mut peer, &mut client);
    }
}

#[test]
fn receipt_with_wrong_control_kind_cannot_retire_a_pending_acknowledgement() {
    let (_pool, mut peer, mut client) = fixture(true);
    settle(&mut peer, &mut client, 1);
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::Queued)
    );
    core_ack(&mut peer, &mut client, 1, 1);
    let response = UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ControlReceipt {
            control_number: 1,
            control: ControlKindV1::ReleaseView,
            disposition: ControlDispositionV1::Applied,
        },
    )
    .unwrap();
    send_response(&mut peer, &mut client, &response);
    expect_refusal(&mut peer, &mut client);
}

#[test]
fn locally_supplied_request_gaps_or_wrong_attachment_close_instead_of_resequencing() {
    for foreign in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        let candidate = UntrustedRequestV1::new(
            if foreign { &FOREIGN } else { &ATTACHMENT },
            if foreign { 1 } else { 2 },
            UntrustedCommandV1::ListProfiles,
        )
        .unwrap();
        assert_eq!(client.queue_command(&candidate), Err(RequestClientErrorV1));
        assert!(client.is_closed());
        assert!(peer.poll_once().is_err());
    }
}

#[test]
fn original_callback_panic_and_peer_close_inside_event_callback_fence_owner() {
    for original_panic in [false, true] {
        let (_pool, mut peer, mut client) = fixture(true);
        send_request(&mut peer, &mut client, 1);
        let invoked = Cell::new(false);
        if original_panic {
            let unwind = catch_unwind(AssertUnwindSafe(|| {
                let _ = client.with_original_request(1, |_| {
                    invoked.set(true);
                    panic!("fixed original callback fixture");
                });
            }));
            assert!(unwind.is_err());
        } else {
            send_response(
                &mut peer,
                &mut client,
                &accepted(1, CommandKindV1::ListProfiles, &reference(1)),
            );
            bounded(|| {
                peer.poll_once().unwrap();
                match client.with_next_event(|_| {
                    invoked.set(true);
                    peer.close();
                }) {
                    Err(RequestClientErrorV1) => true,
                    Ok(None) => false,
                    Ok(Some(())) => panic!("post-callback peer loss escaped"),
                }
            });
        }
        assert!(invoked.get());
        assert!(client.is_closed());
        assert_eq!(client.counts(), Err(RequestClientErrorV1));
    }
}

#[test]
fn owner_and_event_diagnostics_are_fixed_and_owner_is_not_duplicable_or_sendable() {
    macro_rules! not_implemented {
        ($ty:ty, $bound:path) => {
            const _: fn() = || {
                trait AmbiguousIfImplemented<A> {
                    fn probe() {}
                }
                impl<T> AmbiguousIfImplemented<()> for T {}
                impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
                let _ = <$ty as AmbiguousIfImplemented<_>>::probe;
            };
        };
    }
    not_implemented!(LinuxRequestClientV1, Clone);
    not_implemented!(LinuxRequestClientV1, Copy);
    not_implemented!(LinuxRequestClientV1, Send);
    not_implemented!(LinuxRequestClientV1, Sync);
    let (_pool, _peer, client) = fixture(true);
    assert_eq!(format!("{client:?}"), "LinuxRequestClientV1([redacted])");
    assert_eq!(format!("{RequestClientErrorV1:?}"), "RequestClientErrorV1");
    assert_eq!(
        format!("{RequestClientErrorV1}"),
        "secure-client request owner unavailable"
    );
    let event = PeerRequestEventV1::Accepted {
        request_number: u64::MAX,
        command: CommandKindV1::ListProfiles,
    };
    assert_eq!(format!("{event:?}"), "PeerRequestEventV1([redacted])");
}

#[test]
fn constructor_refuses_wrong_role_prior_sequence_and_nonpristine_or_closed_storage() {
    for case in 0..5 {
        let mut pool = StoragePoolV1::test_isolated();
        let mut storage = pool.attach().unwrap();
        let (mut peer, mut gui) = protocols();
        bounded(|| {
            peer.poll_once().unwrap();
            gui.poll_once().unwrap();
            peer.is_ready().unwrap() && gui.is_ready().unwrap()
        });
        let mut held = None;
        match case {
            0 => core::mem::swap(&mut peer, &mut gui),
            1 => assert_eq!(
                gui.queue_command_candidate(&request(1)),
                Ok(ProtocolQueueResultV1::Queued)
            ),
            2 => {
                let value = UntrustedControlRequestV1::new(
                    &ATTACHMENT,
                    1,
                    UntrustedControlV1::ReleaseView {
                        view_token: &FOREIGN,
                    },
                )
                .unwrap();
                assert_eq!(
                    gui.queue_control_candidate(&value),
                    Ok(ProtocolQueueResultV1::Queued)
                );
            }
            3 => {
                held = Some(
                    storage
                        .copy_from(BufferClassV1::Data, b"public fixture occupancy")
                        .unwrap(),
                );
            }
            _ => storage.close(),
        }
        assert!(matches!(
            LinuxRequestClientV1::new(gui, storage),
            Err(RequestClientErrorV1)
        ));
        assert!(peer.poll_once().is_err());
        drop(held);
        // Refusing one attachment does not invalidate a separate pool slot.
        let fresh = pool.attach().unwrap();
        assert!(!fresh.is_closed());
    }
}

// These are private bookkeeping cuts over a real owned protocol/storage fixture,
// not queued requests, peer receipts or permission to extend any deadline.
fn deadline_request(number: u64, deadline: u64, phase: Phase) -> Request {
    Request {
        number,
        command: CommandKindV1::ListProfiles,
        original: None,
        #[cfg(feature = "linux-client-view-evidence")]
        delivery_operation: None,
        deadline,
        phase,
    }
}

fn deadline_receipt(number: u64, deadline: u64) -> Receipt {
    Receipt {
        number,
        deadline,
        request: Zeroizing::new(reference(number)),
        token: Zeroizing::new(terminal_token(number)),
    }
}

fn assert_retained_age(state: &State, expected: Option<u64>) {
    for _ in 0..2 {
        assert_eq!(state.retained_deadline(), expected);
        for now in [0, 1, u64::MAX] {
            assert_eq!(
                state.check_ages(now).is_err(),
                expected.is_some_and(|deadline| now >= deadline)
            );
        }
        if let Some(deadline) = expected {
            if let Some(before) = deadline.checked_sub(1) {
                assert!(state.check_ages(before).is_ok());
            }
            assert!(state.check_ages(deadline).is_err());
        }
        // Observing a later time must neither cache nor renew the stored minimum.
        assert_eq!(state.retained_deadline(), expected);
    }
}

#[test]
fn retained_deadline_empty_tables_have_no_synthetic_clock_deadline() {
    let (pool, _peer, client) = fixture(false);
    let usage = pool.test_usage();
    let state = client.state.as_ref().unwrap();
    assert_retained_age(state, None);
    assert_eq!(state.next_request, Some(1));
    assert_eq!(state.next_control, Some(1));
    assert_eq!(pool.test_usage(), usage);
}

#[test]
fn retained_deadline_includes_every_pending_slot_but_not_terminal_age() {
    let (_pool, _peer, mut client) = fixture(false);
    let state = client.state.as_mut().unwrap();
    for index in 0..REQUESTS {
        for deadline in [0, 1, u64::MAX] {
            state.requests[index] = Some(deadline_request(1, deadline, Phase::Sent));
            assert_retained_age(state, Some(deadline));
            state.requests[index].as_mut().unwrap().phase =
                Phase::Accepted(Zeroizing::new(reference(1)));
            assert_retained_age(state, Some(deadline));
            state.requests[index].as_mut().unwrap().phase = Phase::Terminal {
                request: Zeroizing::new(reference(1)),
                token: Zeroizing::new(terminal_token(1)),
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::NotApplicable,
                refusal: None,
            };
            assert_retained_age(state, None);
            assert_eq!(state.requests[index].as_ref().unwrap().deadline, deadline);
            state.requests[index] = None;
        }
    }
}

#[test]
fn retained_deadline_includes_each_terminal_receipt_slot_and_boundary() {
    let (_pool, _peer, mut client) = fixture(false);
    let state = client.state.as_mut().unwrap();
    for index in 0..RECEIPTS {
        for deadline in [0, 1, u64::MAX] {
            state.receipts[index] = Some(deadline_receipt(1, deadline));
            assert_retained_age(state, Some(deadline));
            assert_eq!(state.receipts[index].as_ref().unwrap().deadline, deadline);
            state.receipts[index] = None;
            assert_retained_age(state, None);
        }
    }
}

#[test]
fn retained_deadline_recomputes_exact_minimum_after_table_changes() {
    let (_pool, _peer, mut client) = fixture(false);
    let state = client.state.as_mut().unwrap();
    // Each contributing source becomes the minimum; ties and maximum values
    // remain ordinary absolute timestamps, not sentinel values or added ages.
    for deadlines in [
        [10, 20, 30],
        [30, 10, 20],
        [20, 30, 10],
        [10, 10, 10],
        [u64::MAX, u64::MAX, u64::MAX],
        [u64::MAX, 0, u64::MAX],
    ] {
        state.requests[0] = Some(deadline_request(1, deadlines[0], Phase::Sent));
        state.requests[REQUESTS - 1] = Some(deadline_request(
            2,
            deadlines[1],
            Phase::Accepted(Zeroizing::new(reference(2))),
        ));
        state.receipts[RECEIPTS - 1] = Some(deadline_receipt(3, deadlines[2]));
        assert_retained_age(state, deadlines.into_iter().min());
        assert_eq!(state.requests[0].as_ref().unwrap().deadline, deadlines[0]);
        assert_eq!(
            state.requests[REQUESTS - 1].as_ref().unwrap().deadline,
            deadlines[1]
        );
        assert_eq!(
            state.receipts[RECEIPTS - 1].as_ref().unwrap().deadline,
            deadlines[2]
        );
        state.requests[0] = None;
        assert_retained_age(state, Some(deadlines[1].min(deadlines[2])));
        state.receipts[RECEIPTS - 1] = None;
        assert_retained_age(state, Some(deadlines[1]));
        state.requests[REQUESTS - 1] = None;
        assert_retained_age(state, None);
    }
}

#[cfg(feature = "linux-client-view-evidence")]
#[test]
fn retained_deadline_includes_each_resource_receipt_and_combined_minimum() {
    let (_pool, _peer, mut client) = fixture(false);
    let state = client.state.as_mut().unwrap();
    for index in 0..RECEIPTS {
        for deadline in [0, 1, u64::MAX] {
            state.resource_receipts[index] = Some(resources::ResourceReceipt {
                number: 1,
                deadline,
                kind: ReferenceKindV1::Profile,
            });
            assert_retained_age(state, Some(deadline));
            assert_eq!(
                state.resource_receipts[index].as_ref().unwrap().deadline,
                deadline
            );
            state.resource_receipts[index] = None;
            assert_retained_age(state, None);
        }
    }
    state.requests[0] = Some(deadline_request(1, 30, Phase::Sent));
    state.receipts[0] = Some(deadline_receipt(2, 20));
    state.resource_receipts[0] = Some(resources::ResourceReceipt {
        number: 3,
        deadline: 10,
        kind: ReferenceKindV1::Profile,
    });
    assert_retained_age(state, Some(10));
    state.resource_receipts[0].as_mut().unwrap().deadline = 40;
    assert_retained_age(state, Some(20));
    state.receipts[0] = None;
    assert_retained_age(state, Some(30));
    state.requests[0] = None;
    assert_retained_age(state, Some(40));
    state.resource_receipts[0] = None;
    assert_retained_age(state, None);
}

#[cfg(feature = "linux-client-view-evidence")]
#[test]
fn retained_deadline_includes_charged_deferred_view_original_notice_age() {
    use contract::response::ViewKindV1;

    let (pool, mut peer, mut client) = fixture(true);
    send_request(&mut peer, &mut client, 1);
    send_response(
        &mut peer,
        &mut client,
        &accepted(1, CommandKindV1::ListProfiles, &reference(1)),
    );
    assert!(matches!(
        next_event(&mut peer, &mut client),
        PeerRequestEventV1::Accepted {
            request_number: 1,
            ..
        }
    ));
    // A private generation cut creates the existing future-ready quarantine.
    // The deferred bytes still arrive over actual TLS and remain storage charged.
    client.state.as_mut().unwrap().views.generation = Some(1);
    let usage_before = pool.test_usage().0;
    send_response(
        &mut peer,
        &mut client,
        &UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ViewReady {
                request_number: 1,
                command: CommandKindV1::ListProfiles,
                view_token: &FOREIGN,
                view_kind: ViewKindV1::ProfileList,
                projection_generation: 2,
            },
        )
        .unwrap(),
    );
    bounded(|| {
        peer.poll_once().unwrap();
        assert!(
            client
                .with_next_event(|_| panic!("future notice published"))
                .unwrap()
                .is_none()
        );
        client.state.as_ref().unwrap().deferred_view.is_some()
    });
    assert!(pool.test_usage().0 > usage_before);
    let state = client.state.as_mut().unwrap();
    let original = state.deferred_view.as_ref().unwrap().deadline;
    let view_index = state.views.index(1).unwrap();
    assert_eq!(
        original,
        state.views.entries[view_index]
            .as_ref()
            .unwrap()
            .notice_deadline
    );
    let request_index = state.find(1, CommandKindV1::ListProfiles).unwrap();
    let work_deadline = state.requests[request_index].as_ref().unwrap().deadline;
    assert!(original < work_deadline);
    assert_retained_age(state, Some(original));
    assert_eq!(state.deferred_view.as_ref().unwrap().deadline, original);
    // Boundary cuts never call a public operation with an invented live age.
    state.deferred_view.as_mut().unwrap().deadline = 0;
    assert_retained_age(state, Some(0));
    state.deferred_view.as_mut().unwrap().deadline = u64::MAX;
    assert_retained_age(state, Some(work_deadline));
    state.requests[request_index] = None;
    assert_retained_age(state, Some(u64::MAX));
    state.deferred_view = None;
    assert_retained_age(state, None);
    client.close();
    assert_eq!(pool.test_usage(), (0, 0));
}
