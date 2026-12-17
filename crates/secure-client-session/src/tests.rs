//! Actual private-pipe protocol fixtures using deliberately public TLS keys.
//! No fixture proves broker, human, native effect or resource authorization.

#[cfg(feature = "linux-renderer-startup-evidence")]
#[path = "renderer_startup_tests.rs"]
mod renderer_startup;

use super::*;
use contract::{
    command::{CommandKindV1, UntrustedCommandV1},
    response::{LifecycleStateV1, RefusalV1, UntrustedControlV1, UntrustedResponseV1},
};
use rustix::{
    fd::OwnedFd,
    pipe::{PipeFlags, pipe_with},
};
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
    thread,
    time::{Duration, Instant},
    vec,
};

#[allow(dead_code)]
#[path = "../../secure-client-channel/src/tls_fixtures.rs"]
mod fixtures;
use fixtures::{CA_DER, CORE_DER, GUI_DER, public_test_pkcs8};

const ATTACHMENT: [u8; 16] = [0x91; 16];
const OTHER: [u8; 16] = [0x92; 16];
const TOKEN: [u8; 16] = [0x93; 16];
const ITERATIONS: usize = 32_768;

fn bounded(mut work: impl FnMut() -> bool) {
    let began = Instant::now();
    for _ in 0..ITERATIONS {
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

fn pipe() -> (OwnedFd, OwnedFd) {
    pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap()
}

fn pipes() -> (LinuxPipeDescriptorsV1, LinuxPipeDescriptorsV1) {
    let (ci, go) = pipe();
    let (gi, co) = pipe();
    let (di, gdo) = pipe();
    let (gdi, d_o) = pipe();
    (
        LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap(),
        LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
    )
}

fn material(core: bool) -> TlsPeerMaterialV1 {
    let (own, seed, peer) = if core {
        (CORE_DER, 34, GUI_DER)
    } else {
        (GUI_DER, 51, CORE_DER)
    };
    TlsPeerMaterialV1::new(own, &public_test_pkcs8(seed), CA_DER, peer).unwrap()
}

fn owners() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1) {
    let (core, gui) = pipes();
    (
        LinuxProtocolOwnerV1::core(material(true), ATTACHMENT, core).unwrap(),
        LinuxProtocolOwnerV1::gui(material(false), ATTACHMENT, gui).unwrap(),
    )
}

fn paired() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1) {
    let (mut core, mut gui) = owners();
    bounded(|| {
        core.poll_once().unwrap();
        gui.poll_once().unwrap();
        core.is_ready().unwrap() && gui.is_ready().unwrap()
    });
    (core, gui)
}

fn command(scope: &[u8; 16], number: u64) -> UntrustedRequestV1<'_> {
    UntrustedRequestV1::new(scope, number, UntrustedCommandV1::ListProfiles).unwrap()
}

fn control(scope: &[u8; 16], number: u64) -> UntrustedControlRequestV1<'_> {
    UntrustedControlRequestV1::new(
        scope,
        number,
        UntrustedControlV1::ReleaseView { view_token: &TOKEN },
    )
    .unwrap()
}

fn response(scope: &[u8; 16]) -> UntrustedResponseEnvelopeV1<'_> {
    UntrustedResponseEnvelopeV1::new(
        scope,
        UntrustedResponseV1::RequestRejected {
            request_number: 1,
            command: CommandKindV1::ListProfiles,
            refusal: RefusalV1::Unavailable,
        },
    )
    .unwrap()
}

fn invalidation() -> UntrustedResponseEnvelopeV1<'static> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::Invalidation {
            projection_generation: 1,
            state: LifecycleStateV1::Locked,
            terminal: false,
        },
    )
    .unwrap()
}

fn command_bytes(scope: &[u8; 16], number: u64) -> Vec<u8> {
    let value = command(scope, number);
    let mut bytes = vec![0; encoded_command_len_v1(&value).unwrap()];
    encode_command_into_v1(&value, &mut bytes).unwrap();
    bytes
}

fn control_bytes(scope: &[u8; 16], number: u64) -> Vec<u8> {
    let value = control(scope, number);
    let mut bytes = vec![0; encoded_control_len_v1(&value).unwrap()];
    encode_control_into_v1(&value, &mut bytes).unwrap();
    bytes
}

fn response_bytes(scope: &[u8; 16]) -> Vec<u8> {
    let value = response(scope);
    let mut bytes = vec![0; encoded_response_len_v1(&value).unwrap()];
    encode_response_into_v1(&value, &mut bytes).unwrap();
    bytes
}

fn hello(scope: &[u8; 16], role: ProtocolRoleV1, lane: TlsLaneV1) -> Vec<u8> {
    let value = UntrustedProtocolHelloV1::new(scope, role, protocol_lane(lane)).unwrap();
    let mut bytes = vec![0; 128];
    let used = encode_protocol_hello_into_v1(&value, &mut bytes).unwrap();
    bytes.truncate(used);
    bytes
}

// Explicit adversarial peer: only the receiver runs the composition layer.
// Real TLS pairing is completed normally; no authentication flag is fabricated.
fn raw_unpaired(core_receiver: bool) -> (LinuxProtocolOwnerV1, LinuxPipeOwnerV1) {
    let (core, gui) = pipes();
    if core_receiver {
        (
            LinuxProtocolOwnerV1::core(material(true), ATTACHMENT, core).unwrap(),
            LinuxPipeOwnerV1::gui(material(false), ATTACHMENT, gui).unwrap(),
        )
    } else {
        (
            LinuxProtocolOwnerV1::gui(material(false), ATTACHMENT, gui).unwrap(),
            LinuxPipeOwnerV1::core(material(true), ATTACHMENT, core).unwrap(),
        )
    }
}

fn tls_only_pair(owner: &mut LinuxProtocolOwnerV1, peer: &mut LinuxPipeOwnerV1) {
    bounded(|| {
        let transport = &mut owner.state.as_mut().unwrap().transport;
        transport.poll_once().unwrap();
        peer.poll_once().unwrap();
        transport.is_paired().unwrap() && peer.is_paired().unwrap()
    });
    assert!(!owner.is_ready().unwrap());
}

fn raw_pair(core_receiver: bool) -> (LinuxProtocolOwnerV1, LinuxPipeOwnerV1) {
    let (mut owner, mut peer) = raw_unpaired(core_receiver);
    tls_only_pair(&mut owner, &mut peer);
    (owner, peer)
}

fn raw_queue(peer: &mut LinuxPipeOwnerV1, lane: TlsLaneV1, bytes: &[u8]) {
    let result = match lane {
        TlsLaneV1::Control => peer.queue_control(bytes),
        TlsLaneV1::Data => peer.queue_data(bytes),
    };
    assert_eq!(result, Ok(TlsQueueResultV1::Queued));
}

fn raw_ready(core_receiver: bool) -> (LinuxProtocolOwnerV1, LinuxPipeOwnerV1) {
    let (mut owner, mut peer) = raw_pair(core_receiver);
    let role = if core_receiver {
        ProtocolRoleV1::Gui
    } else {
        ProtocolRoleV1::Core
    };
    for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
        raw_queue(&mut peer, lane, &hello(&ATTACHMENT, role, lane));
    }
    bounded(|| {
        peer.poll_once().unwrap();
        owner.poll_once().unwrap();
        peer.take_application(TlsLaneV1::Control).unwrap();
        peer.take_application(TlsLaneV1::Data).unwrap();
        owner.is_ready().unwrap()
    });
    (owner, peer)
}

fn refused_without_callback(owner: &mut LinuxProtocolOwnerV1, peer: &mut LinuxPipeOwnerV1) {
    let callbacks = Cell::new(0);
    bounded(|| {
        peer.poll_once().unwrap();
        match owner.with_next_incoming(|_| callbacks.set(callbacks.get() + 1)) {
            Err(ProtocolErrorV1) => true,
            Ok(None) => false,
            Ok(Some(())) => panic!("unadmitted callback"),
        }
    });
    assert_eq!(callbacks.get(), 0);
    assert!(owner.is_closed());
}

#[test]
fn actual_two_lane_suite_then_command_control_and_response() {
    let (mut core, mut gui) = paired();
    assert_eq!(
        gui.queue_command_candidate(&command(&ATTACHMENT, 1)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    assert_eq!(
        gui.queue_control_candidate(&control(&ATTACHMENT, 1)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    let mut seen = [false; 2];
    bounded(|| {
        gui.poll_once().unwrap();
        if let Some(index) = core
            .with_next_incoming(|record| match record {
                IncomingProtocolV1::Command(value) => {
                    assert_eq!(value.request_id(), 1);
                    0
                }
                IncomingProtocolV1::Control(value) => {
                    assert_eq!(value.control_number(), 1);
                    1
                }
                IncomingProtocolV1::Response(_) => panic!("wrong typed family"),
            })
            .unwrap()
        {
            assert!(!seen[index]);
            seen[index] = true;
        }
        seen.iter().all(|value| *value)
    });
    assert_eq!(
        core.queue_response_candidate(&response(&ATTACHMENT)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        core.poll_once().unwrap();
        gui.with_next_incoming(|record| assert!(matches!(record, IncomingProtocolV1::Response(_))))
            .unwrap()
            .is_some()
    });
}

#[test]
fn not_ready_does_not_consume_command_or_control_numbers() {
    let (mut core, mut gui) = owners();
    assert_eq!(
        gui.queue_command_candidate(&command(&ATTACHMENT, 1)),
        Ok(ProtocolQueueResultV1::NotReady)
    );
    assert_eq!(
        gui.queue_control_candidate(&control(&ATTACHMENT, 1)),
        Ok(ProtocolQueueResultV1::NotReady)
    );
    assert_eq!(
        core.queue_response_candidate(&response(&ATTACHMENT)),
        Ok(ProtocolQueueResultV1::NotReady)
    );
    assert_eq!(gui.state.as_ref().unwrap().commands.next, Some(1));
    assert_eq!(gui.state.as_ref().unwrap().controls.next, Some(1));
    assert!(!gui.is_closed());
}

#[test]
fn data_and_control_backpressure_preserve_exact_next_numbers() {
    let (mut core, mut gui) = paired();
    assert_eq!(
        gui.queue_command_candidate(&command(&ATTACHMENT, 1)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    assert_eq!(
        gui.queue_command_candidate(&command(&ATTACHMENT, 2)),
        Ok(ProtocolQueueResultV1::Backpressure)
    );
    for number in 1..=3 {
        assert_eq!(
            gui.queue_control_candidate(&control(&ATTACHMENT, number)),
            Ok(ProtocolQueueResultV1::Queued)
        );
    }
    assert_eq!(
        gui.queue_control_candidate(&control(&ATTACHMENT, 4)),
        Ok(ProtocolQueueResultV1::Backpressure)
    );
    assert_eq!(gui.state.as_ref().unwrap().commands.next, Some(2));
    assert_eq!(gui.state.as_ref().unwrap().controls.next, Some(4));
    let mut consumed = 0;
    bounded(|| {
        gui.poll_once().unwrap();
        if core.with_next_incoming(|_| ()).unwrap().is_some() {
            consumed += 1;
        }
        let transport = &mut gui.state.as_mut().unwrap().transport;
        consumed == 4
            && transport.is_output_idle(TlsLaneV1::Control).unwrap()
            && transport.is_output_idle(TlsLaneV1::Data).unwrap()
    });
    // Retrying the same refused numbers is admitted after genuine draining;
    // neither Backpressure result consumed a number or fabricated a receive.
    assert_eq!(
        gui.queue_command_candidate(&command(&ATTACHMENT, 2)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    assert_eq!(
        gui.queue_control_candidate(&control(&ATTACHMENT, 4)),
        Ok(ProtocolQueueResultV1::Queued)
    );
}

#[test]
fn public_wrong_role_scope_and_sequence_are_terminal() {
    for case in 0..7 {
        let (mut core, mut gui) = paired();
        let (result, closed) = match case {
            0 => (
                core.queue_command_candidate(&command(&ATTACHMENT, 1)),
                core.is_closed(),
            ),
            1 => (
                core.queue_control_candidate(&control(&ATTACHMENT, 1)),
                core.is_closed(),
            ),
            2 => (
                gui.queue_response_candidate(&response(&ATTACHMENT)),
                gui.is_closed(),
            ),
            3 => (
                gui.queue_command_candidate(&command(&OTHER, 1)),
                gui.is_closed(),
            ),
            4 => (
                gui.queue_control_candidate(&control(&OTHER, 1)),
                gui.is_closed(),
            ),
            5 => (
                core.queue_response_candidate(&response(&OTHER)),
                core.is_closed(),
            ),
            _ => (
                gui.queue_command_candidate(&command(&ATTACHMENT, 2)),
                gui.is_closed(),
            ),
        };
        assert_eq!(result, Err(ProtocolErrorV1));
        assert!(closed);
    }
}

#[test]
fn malformed_hello_suite_domain_and_context_never_reach_callback() {
    for case in 0..6 {
        let (mut owner, mut peer) = raw_pair(true);
        let mut bytes = match case {
            0 => hello(&OTHER, ProtocolRoleV1::Gui, TlsLaneV1::Control),
            1 => hello(&ATTACHMENT, ProtocolRoleV1::Core, TlsLaneV1::Control),
            2 => hello(&ATTACHMENT, ProtocolRoleV1::Gui, TlsLaneV1::Data),
            _ => hello(&ATTACHMENT, ProtocolRoleV1::Gui, TlsLaneV1::Control),
        };
        if case == 3 {
            *bytes.last_mut().unwrap() = 2;
        }
        if case == 4 {
            bytes[4] ^= 1;
        }
        if case == 5 {
            bytes.push(0);
        }
        raw_queue(&mut peer, TlsLaneV1::Control, &bytes);
        refused_without_callback(&mut owner, &mut peer);
    }
}

#[test]
fn post_ready_hello_is_not_a_second_negotiation() {
    for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
        let (mut owner, mut peer) = raw_ready(true);
        raw_queue(
            &mut peer,
            lane,
            &hello(&ATTACHMENT, ProtocolRoleV1::Gui, lane),
        );
        refused_without_callback(&mut owner, &mut peer);
    }
}

#[test]
fn wrong_application_family_lane_or_scope_is_not_released() {
    for case in 0..7 {
        let (mut owner, mut peer) = raw_ready(case < 4);
        let (lane, bytes) = match case {
            0 => (TlsLaneV1::Control, command_bytes(&ATTACHMENT, 1)),
            1 => (TlsLaneV1::Data, control_bytes(&ATTACHMENT, 1)),
            2 => (TlsLaneV1::Data, response_bytes(&ATTACHMENT)),
            3 => (TlsLaneV1::Data, command_bytes(&OTHER, 1)),
            4 => (TlsLaneV1::Data, command_bytes(&ATTACHMENT, 1)),
            5 => (TlsLaneV1::Control, response_bytes(&ATTACHMENT)),
            _ => (TlsLaneV1::Data, response_bytes(&OTHER)),
        };
        raw_queue(&mut peer, lane, &bytes);
        refused_without_callback(&mut owner, &mut peer);
    }
}

#[test]
fn callback_panic_drops_whole_owner_before_unwind_returns() {
    for case in 0..3 {
        let (mut owner, mut peer) = raw_ready(case != 2);
        let (lane, bytes) = match case {
            0 => (TlsLaneV1::Data, command_bytes(&ATTACHMENT, 1)),
            1 => (TlsLaneV1::Control, control_bytes(&ATTACHMENT, 1)),
            _ => (TlsLaneV1::Data, response_bytes(&ATTACHMENT)),
        };
        raw_queue(&mut peer, lane, &bytes);
        let called = Cell::new(false);
        let result = catch_unwind(AssertUnwindSafe(|| {
            bounded(|| {
                peer.poll_once().unwrap();
                owner
                    .with_next_incoming(|_| {
                        called.set(true);
                        panic!("fixed callback fixture");
                    })
                    .unwrap();
                false
            });
        }));
        assert!(result.is_err());
        assert!(called.get());
        assert!(owner.is_closed());
        assert_eq!(owner.is_ready(), Err(ProtocolErrorV1));
        assert!(peer.poll_once().is_err());
        assert!(peer.is_closed());
    }
}

fn assert_operation_closed(owner: &mut LinuxProtocolOwnerV1, peer: &mut LinuxProtocolOwnerV1) {
    assert!(owner.is_closed());
    assert_eq!(owner.is_ready(), Err(ProtocolErrorV1));
    assert_eq!(owner.poll_once(), Err(ProtocolErrorV1));
    assert_eq!(owner.wait_once(), Err(ProtocolErrorV1));
    let called = Cell::new(false);
    assert_eq!(
        owner.with_next_incoming(|_| called.set(true)),
        Err(ProtocolErrorV1)
    );
    assert!(!called.get());
    assert!(owner.is_closed());
    // The actual paired owner must observe transport retirement as well; a
    // wrapper flag alone is not the complete failure-path witness.
    assert_eq!(peer.poll_once(), Err(ProtocolErrorV1));
    assert!(peer.is_closed());
}

#[cfg(feature = "linux-request-client-evidence")]
mod retained_deadline_progress {
    use super::*;

    struct Returned<'a>(&'a Cell<bool>);
    impl Drop for Returned<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    #[test]
    fn successful_guard_keeps_state_and_returns_a_fresh_postcheck_time() {
        for use_deadline in [false, true] {
            let (mut core, mut gui) = paired();
            let before = core.current_time().unwrap();
            let deadline = use_deadline.then_some(before.checked_add(1_000_000_000).unwrap());
            let address = std::ptr::from_ref(core.state.as_ref().unwrap());
            let called = Cell::new(false);
            let (value, after) = core
                .run_before_retained_deadline(deadline, |state| {
                    called.set(true);
                    assert!(std::ptr::eq(address, std::ptr::from_ref(state)));
                    assert!(state.ready);
                    Ok(17)
                })
                .unwrap();
            assert!(called.get() && value == 17 && after >= before);
            assert!(deadline.is_none_or(|limit| after < limit));
            assert!(std::ptr::eq(
                address,
                std::ptr::from_ref(core.state.as_ref().unwrap())
            ));
            assert!(core.is_ready().unwrap() && gui.is_ready().unwrap());
            let later = core.progress_before_retained_deadline(deadline).unwrap();
            assert!(later >= after && deadline.is_none_or(|limit| later < limit));
        }
    }

    #[test]
    fn expired_retained_deadline_skips_work_and_closes_both_ends() {
        for core_receiver in [false, true] {
            let (mut core, mut gui) = paired();
            let (owner, peer) = if core_receiver {
                (&mut core, &mut gui)
            } else {
                (&mut gui, &mut core)
            };
            let called = Cell::new(false);
            assert_eq!(
                owner.run_before_retained_deadline(Some(0), |_| {
                    called.set(true);
                    Ok(())
                }),
                Err(ProtocolErrorV1)
            );
            assert!(!called.get());
            assert_operation_closed(owner, peer);
        }
    }

    #[test]
    fn actual_progress_entry_cannot_ignore_the_retained_deadline() {
        let (mut core, mut gui) = paired();
        assert_eq!(
            gui.queue_command_candidate(&command(&ATTACHMENT, 1)),
            Ok(ProtocolQueueResultV1::Queued)
        );
        assert_eq!(
            gui.progress_before_retained_deadline(Some(0)),
            Err(ProtocolErrorV1)
        );
        assert_operation_closed(&mut gui, &mut core);
    }

    #[test]
    fn missing_optional_age_does_not_bypass_transport_precheck() {
        let (mut core, mut gui) = paired();
        gui.state.as_mut().unwrap().transport.close();
        let called = Cell::new(false);
        assert_eq!(
            gui.run_before_retained_deadline(None, |_| {
                called.set(true);
                Ok(())
            }),
            Err(ProtocolErrorV1)
        );
        assert!(!called.get());
        assert_operation_closed(&mut gui, &mut core);
    }

    #[test]
    fn work_error_or_unwind_closes_before_return() {
        for unwind in [false, true] {
            let (mut core, mut gui) = paired();
            let called = Cell::new(false);
            let result = catch_unwind(AssertUnwindSafe(|| {
                gui.run_before_retained_deadline::<()>(None, |_| {
                    called.set(true);
                    assert!(!unwind, "fixed retained-deadline guard unwind");
                    Err(ProtocolErrorV1)
                })
            }));
            assert!(called.get());
            if unwind {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), Err(ProtocolErrorV1));
            }
            assert_operation_closed(&mut gui, &mut core);
        }
    }

    #[test]
    fn transport_postcheck_refuses_success_and_drops_unpublished_value() {
        let (mut core, mut gui) = paired();
        let dropped = Cell::new(false);
        let result = gui.run_before_retained_deadline(None, |state| {
            state.transport.close();
            Ok(Returned(&dropped))
        });
        assert!(result.is_err() && dropped.get());
        assert_operation_closed(&mut gui, &mut core);
    }

    #[test]
    fn late_success_cannot_survive_the_original_retained_deadline() {
        let (mut core, mut gui) = paired();
        let deadline = gui
            .current_time()
            .unwrap()
            .checked_add(100_000_000)
            .unwrap();
        let called = Cell::new(false);
        let dropped = Cell::new(false);
        let began = Instant::now();
        let result = gui.run_before_retained_deadline(Some(deadline), |_| {
            called.set(true);
            thread::sleep(Duration::from_millis(150));
            Ok(Returned(&dropped))
        });
        assert!(began.elapsed() < Duration::from_secs(1));
        assert!(called.get() && dropped.get() && result.is_err());
        assert_operation_closed(&mut gui, &mut core);
    }

    #[test]
    fn progress_preserves_original_suite_completion_rules() {
        let (mut core, mut gui) = owners();
        core.progress_before_retained_deadline(None).unwrap();
        assert!(!core.is_ready().unwrap());
        bounded(|| {
            core.progress_before_retained_deadline(None).unwrap();
            gui.progress_before_retained_deadline(None).unwrap();
            core.is_ready().unwrap() && gui.is_ready().unwrap()
        });
    }
}

#[test]
fn operation_guard_success_keeps_inline_transport_in_place() {
    for core_receiver in [false, true] {
        let (mut core, mut gui) = paired();
        let (owner, peer) = if core_receiver {
            (&mut core, &mut gui)
        } else {
            (&mut gui, &mut core)
        };
        // Compare addresses only: never print or dereference a retained pointer.
        let before = std::ptr::from_ref(&owner.state.as_ref().unwrap().transport);
        let called = Cell::new(0);
        for _ in 0..2 {
            assert_eq!(
                owner.run(|state| {
                    called.set(called.get() + 1);
                    assert!(std::ptr::eq(before, std::ptr::from_ref(&state.transport)));
                    Ok(17)
                }),
                Ok(17)
            );
            assert!(std::ptr::eq(
                before,
                std::ptr::from_ref(&owner.state.as_ref().unwrap().transport)
            ));
            assert_eq!(owner.is_ready(), Ok(true));
            assert_eq!(peer.is_ready(), Ok(true));
        }
        assert_eq!(called.get(), 2);
        assert!(std::ptr::eq(
            before,
            std::ptr::from_ref(&owner.state.as_ref().unwrap().transport)
        ));
    }
}

#[test]
fn operation_guard_precheck_failure_skips_callback_and_closes_wrapper() {
    for core_receiver in [false, true] {
        let (mut core, mut gui) = paired();
        let (owner, peer) = if core_receiver {
            (&mut core, &mut gui)
        } else {
            (&mut gui, &mut core)
        };
        // An actual owned transport is closed; readiness is not fabricated.
        owner.state.as_mut().unwrap().transport.close();
        assert!(!owner.is_closed());
        let called = Cell::new(false);
        assert_eq!(
            owner.run(|_| {
                called.set(true);
                Ok(())
            }),
            Err(ProtocolErrorV1)
        );
        assert!(!called.get());
        assert_operation_closed(owner, peer);
    }
}

#[test]
fn operation_guard_callback_error_closes_wrapper_and_transport() {
    for core_receiver in [false, true] {
        let (mut core, mut gui) = paired();
        let (owner, peer) = if core_receiver {
            (&mut core, &mut gui)
        } else {
            (&mut gui, &mut core)
        };
        let called = Cell::new(false);
        assert_eq!(
            owner.run::<()>(|_| {
                called.set(true);
                Err(ProtocolErrorV1)
            }),
            Err(ProtocolErrorV1)
        );
        assert!(called.get());
        assert_operation_closed(owner, peer);
    }
}

#[test]
fn operation_guard_callback_panic_closes_before_unwind_returns() {
    for core_receiver in [false, true] {
        let (mut core, mut gui) = paired();
        let (owner, peer) = if core_receiver {
            (&mut core, &mut gui)
        } else {
            (&mut gui, &mut core)
        };
        let called = Cell::new(false);
        let result = catch_unwind(AssertUnwindSafe(|| {
            owner.run::<()>(|_| {
                called.set(true);
                panic!("fixed operation guard fixture");
            })
        }));
        assert!(result.is_err());
        assert!(called.get());
        assert_operation_closed(owner, peer);
    }
}

#[test]
fn operation_guard_postcheck_refuses_success_after_transport_close() {
    for core_receiver in [false, true] {
        let (mut core, mut gui) = paired();
        let (owner, peer) = if core_receiver {
            (&mut core, &mut gui)
        } else {
            (&mut gui, &mut core)
        };
        let returned_success = Cell::new(false);
        assert_eq!(
            owner.run(|state| {
                state.transport.close();
                returned_success.set(true);
                Ok(())
            }),
            Err(ProtocolErrorV1)
        );
        assert!(returned_success.get());
        assert_operation_closed(owner, peer);
    }
}

#[test]
fn actual_suite_timer_wakes_composite_wait_before_one_second_fallback() {
    // The original timer starts inside construction. Starting this measurement
    // afterward incorrectly subtracts setup/scheduling time under parallel load.
    let constructed = Instant::now();
    let (mut owner, mut peer) = raw_unpaired(true);
    thread::sleep(Duration::from_secs(1));
    tls_only_pair(&mut owner, &mut peer);
    assert!(constructed.elapsed() < Duration::from_secs(2));
    thread::sleep(
        Duration::from_millis(4_800)
            .checked_sub(constructed.elapsed())
            .unwrap(),
    );
    assert!(constructed.elapsed() < Duration::from_millis(4_950));
    assert!(peer.is_paired().unwrap());
    assert!(owner.state.as_mut().unwrap().transport.is_paired().unwrap());
    let waiting = Instant::now();
    for _ in 0..32 {
        let result = owner.wait_once();
        assert!(waiting.elapsed() < Duration::from_millis(900));
        if result.is_err() {
            assert!(constructed.elapsed() >= Duration::from_millis(4_950));
            assert!(owner.is_closed());
            return;
        }
    }
    panic!("suite timer did not fence the bounded wait");
}

#[test]
fn buffered_control_is_delivered_before_buffered_data() {
    for core_receiver in [false, true] {
        let (mut core, mut gui) = paired();
        if core_receiver {
            gui.queue_command_candidate(&command(&ATTACHMENT, 1))
                .unwrap();
            gui.queue_control_candidate(&control(&ATTACHMENT, 1))
                .unwrap();
        } else {
            core.queue_response_candidate(&response(&ATTACHMENT))
                .unwrap();
            core.queue_response_candidate(&invalidation()).unwrap();
        }
        let (sender, receiver) = if core_receiver {
            (&mut gui, &mut core)
        } else {
            (&mut core, &mut gui)
        };
        // Fully write both lanes before the receiver's next poll; this does not
        // claim total order for records that have not arrived on both lanes.
        bounded(|| {
            sender.poll_once().unwrap();
            let transport = &mut sender.state.as_mut().unwrap().transport;
            transport.is_output_idle(TlsLaneV1::Control).unwrap()
                && transport.is_output_idle(TlsLaneV1::Data).unwrap()
        });
        receiver.poll_once().unwrap();
        let first = receiver
            .with_next_incoming(|record| match record {
                IncomingProtocolV1::Control(_) => true,
                IncomingProtocolV1::Response(value) => {
                    value.record().lane() == ProtocolLaneV1::Control
                }
                IncomingProtocolV1::Command(_) => false,
            })
            .unwrap();
        assert_eq!(first, Some(true));
        let second = receiver
            .with_next_incoming(|record| match record {
                IncomingProtocolV1::Command(_) => true,
                IncomingProtocolV1::Response(value) => {
                    value.record().lane() == ProtocolLaneV1::Data
                }
                IncomingProtocolV1::Control(_) => false,
            })
            .unwrap();
        assert_eq!(second, Some(true));
    }
}

#[test]
fn delayed_second_hello_withholds_an_actual_buffered_control() {
    let (mut owner, mut peer) = raw_pair(true);
    raw_queue(
        &mut peer,
        TlsLaneV1::Control,
        &hello(&ATTACHMENT, ProtocolRoleV1::Gui, TlsLaneV1::Control),
    );
    bounded(|| {
        peer.poll_once().unwrap();
        owner.poll_once().unwrap();
        peer.take_application(TlsLaneV1::Control).unwrap();
        peer.take_application(TlsLaneV1::Data).unwrap();
        owner.state.as_ref().unwrap().control_hello.received
            && peer.is_output_idle(TlsLaneV1::Control).unwrap()
    });
    raw_queue(
        &mut peer,
        TlsLaneV1::Control,
        &control_bytes(&ATTACHMENT, 1),
    );
    bounded(|| {
        peer.poll_once().unwrap();
        peer.is_output_idle(TlsLaneV1::Control).unwrap()
    });
    let callbacks = Cell::new(0);
    for _ in 0..8 {
        assert_eq!(
            owner.with_next_incoming(|_| callbacks.set(callbacks.get() + 1)),
            Ok(None)
        );
        assert!(!owner.is_ready().unwrap());
        assert_eq!(owner.state.as_ref().unwrap().controls.next, Some(1));
    }
    assert_eq!(callbacks.get(), 0);
    raw_queue(
        &mut peer,
        TlsLaneV1::Data,
        &hello(&ATTACHMENT, ProtocolRoleV1::Gui, TlsLaneV1::Data),
    );
    bounded(|| {
        peer.poll_once().unwrap();
        owner
            .with_next_incoming(|record| {
                assert!(matches!(record, IncomingProtocolV1::Control(_)));
                callbacks.set(callbacks.get() + 1);
            })
            .unwrap()
            .is_some()
    });
    assert_eq!(callbacks.get(), 1);
    assert!(owner.is_ready().unwrap());
    assert_eq!(owner.state.as_ref().unwrap().controls.next, Some(2));
}

#[test]
fn suite_deadline_is_original_not_five_new_seconds_after_tls() {
    let constructed = Instant::now();
    let (mut owner, mut peer) = raw_unpaired(true);
    // Actual local elapsed time only: no clock, namespace or signal mutation.
    thread::sleep(Duration::from_secs(1));
    tls_only_pair(&mut owner, &mut peer);
    let tls_elapsed = constructed.elapsed();
    assert!(
        tls_elapsed < Duration::from_secs(2),
        "TLS fixture too slow for timing discrimination"
    );
    let expiry = Duration::from_millis(5_100);
    thread::sleep(expiry.checked_sub(constructed.elapsed()).unwrap());
    assert!(
        constructed.elapsed() < Duration::from_millis(5_800),
        "elapsed fixture overshot counterexample window"
    );
    // Both TLS engines have completed and retired their handshake epochs. No
    // application/hello was queued, so a lower-layer input/output age cannot
    // accidentally supply the refusal attributed to the composite deadline.
    assert!(peer.is_paired().unwrap());
    assert!(owner.state.as_mut().unwrap().transport.is_paired().unwrap());
    assert_eq!(owner.poll_once(), Err(ProtocolErrorV1));
    assert!(owner.is_closed());
}

#[test]
fn outgoing_duplicate_and_control_gap_close_without_readmission() {
    for controls in [false, true] {
        for duplicate in [false, true] {
            let (_core, mut gui) = paired();
            if duplicate {
                let first = if controls {
                    gui.queue_control_candidate(&control(&ATTACHMENT, 1))
                } else {
                    gui.queue_command_candidate(&command(&ATTACHMENT, 1))
                };
                assert_eq!(first, Ok(ProtocolQueueResultV1::Queued));
            }
            let number = if duplicate { 1 } else { 2 };
            let result = if controls {
                gui.queue_control_candidate(&control(&ATTACHMENT, number))
            } else {
                gui.queue_command_candidate(&command(&ATTACHMENT, number))
            };
            assert_eq!(result, Err(ProtocolErrorV1));
            assert!(gui.is_closed());
        }
    }
}

#[test]
fn incoming_exact_sequence_rejects_gaps_and_duplicate_in_both_families() {
    for controls in [false, true] {
        for duplicate in [false, true] {
            let (mut owner, mut peer) = raw_ready(true);
            let lane = if controls {
                TlsLaneV1::Control
            } else {
                TlsLaneV1::Data
            };
            if duplicate {
                let bytes = if controls {
                    control_bytes(&ATTACHMENT, 1)
                } else {
                    command_bytes(&ATTACHMENT, 1)
                };
                raw_queue(&mut peer, lane, &bytes);
                bounded(|| {
                    peer.poll_once().unwrap();
                    owner.with_next_incoming(|_| ()).unwrap().is_some()
                });
                // Real receive consumed exactly one candidate, not a privately
                // fabricated high-water mark.
                let state = owner.state.as_ref().unwrap();
                assert_eq!(
                    if controls {
                        state.controls.next
                    } else {
                        state.commands.next
                    },
                    Some(2)
                );
                bounded(|| {
                    peer.poll_once().unwrap();
                    peer.is_output_idle(lane).unwrap()
                });
            }
            let number = if duplicate { 1 } else { 2 };
            let bytes = if controls {
                control_bytes(&ATTACHMENT, number)
            } else {
                command_bytes(&ATTACHMENT, number)
            };
            raw_queue(&mut peer, lane, &bytes);
            refused_without_callback(&mut owner, &mut peer);
        }
    }
}

#[test]
fn synthetic_last_sequence_accepts_max_once_and_never_wraps_outgoing() {
    for controls in [false, true] {
        let (_core, mut gui) = paired();
        // Private counter fixture avoids pretending to execute 2^64 requests.
        let state = gui.state.as_mut().unwrap();
        if controls {
            state.controls.next = Some(u64::MAX);
        } else {
            state.commands.next = Some(u64::MAX);
        }
        let result = if controls {
            gui.queue_control_candidate(&control(&ATTACHMENT, u64::MAX))
        } else {
            gui.queue_command_candidate(&command(&ATTACHMENT, u64::MAX))
        };
        assert_eq!(result, Ok(ProtocolQueueResultV1::Queued));
        let state = gui.state.as_ref().unwrap();
        assert_eq!(
            if controls {
                state.controls.next
            } else {
                state.commands.next
            },
            None
        );
        let result = if controls {
            gui.queue_control_candidate(&control(&ATTACHMENT, 1))
        } else {
            gui.queue_command_candidate(&command(&ATTACHMENT, 1))
        };
        assert_eq!(result, Err(ProtocolErrorV1));
        assert!(gui.is_closed());
    }
}

#[test]
fn synthetic_last_incoming_sequence_accepts_max_then_refuses_restart_at_one() {
    for controls in [false, true] {
        let (mut owner, mut peer) = raw_ready(true);
        // Private state only; the maximum-number record itself crosses real TLS.
        let state = owner.state.as_mut().unwrap();
        if controls {
            state.controls.next = Some(u64::MAX);
        } else {
            state.commands.next = Some(u64::MAX);
        }
        let lane = if controls {
            TlsLaneV1::Control
        } else {
            TlsLaneV1::Data
        };
        let bytes = if controls {
            control_bytes(&ATTACHMENT, u64::MAX)
        } else {
            command_bytes(&ATTACHMENT, u64::MAX)
        };
        raw_queue(&mut peer, lane, &bytes);
        bounded(|| {
            peer.poll_once().unwrap();
            owner
                .with_next_incoming(|record| match record {
                    IncomingProtocolV1::Command(value) => assert_eq!(value.request_id(), u64::MAX),
                    IncomingProtocolV1::Control(value) => {
                        assert_eq!(value.control_number(), u64::MAX);
                    }
                    IncomingProtocolV1::Response(_) => panic!("wrong typed family"),
                })
                .unwrap()
                .is_some()
        });
        let state = owner.state.as_ref().unwrap();
        assert_eq!(
            if controls {
                state.controls.next
            } else {
                state.commands.next
            },
            None
        );
        bounded(|| {
            peer.poll_once().unwrap();
            peer.is_output_idle(lane).unwrap()
        });
        let bytes = if controls {
            control_bytes(&ATTACHMENT, 1)
        } else {
            command_bytes(&ATTACHMENT, 1)
        };
        raw_queue(&mut peer, lane, &bytes);
        refused_without_callback(&mut owner, &mut peer);
    }
}

#[test]
fn second_reserved_invalidation_closes_instead_of_faking_coalescing() {
    let (mut core, _gui) = paired();
    assert_eq!(
        core.queue_response_candidate(&invalidation()),
        Ok(ProtocolQueueResultV1::Queued)
    );
    assert_eq!(
        core.queue_response_candidate(&invalidation()),
        Err(ProtocolErrorV1)
    );
    assert!(core.is_closed());
}

#[test]
fn malformed_authenticated_application_bytes_never_escape() {
    for core_receiver in [false, true] {
        for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
            let (mut owner, mut peer) = raw_ready(core_receiver);
            raw_queue(&mut peer, lane, &[0xa0]);
            refused_without_callback(&mut owner, &mut peer);
        }
    }
}

#[test]
fn close_drop_and_peer_loss_leave_no_usable_composition_owner() {
    for explicit_close in [false, true] {
        let (mut core, gui) = paired();
        if explicit_close {
            core.close();
        } else {
            drop(gui);
        }
        assert_eq!(core.is_ready(), Err(ProtocolErrorV1));
        assert!(core.is_closed());
        assert_eq!(core.poll_once(), Err(ProtocolErrorV1));
        assert_eq!(core.with_next_incoming(|_| ()), Err(ProtocolErrorV1));
    }
}

#[test]
fn fixed_diagnostics_and_nonclone_thread_bound_ownership() {
    macro_rules! not_impl {
        ($ty:ty, $bound:path) => {{
            trait AmbiguousIfImplemented<A> {
                fn probe() {}
            }
            impl<T> AmbiguousIfImplemented<()> for T {}
            impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
            let _ = <$ty as AmbiguousIfImplemented<_>>::probe;
        }};
    }
    not_impl!(LinuxProtocolOwnerV1, Clone);
    not_impl!(LinuxProtocolOwnerV1, Copy);
    not_impl!(LinuxProtocolOwnerV1, Send);
    not_impl!(LinuxProtocolOwnerV1, Sync);
    not_impl!(IncomingProtocolV1<'static>, Clone);
    not_impl!(IncomingProtocolV1<'static>, Copy);
    let (core, _gui) = owners();
    assert_eq!(std::format!("{core:?}"), "LinuxProtocolOwnerV1([redacted])");
    assert_eq!(
        std::format!("{:?}", IncomingProtocolV1::Command(command(&ATTACHMENT, 1))),
        "IncomingProtocolV1([redacted])"
    );
    assert_eq!(std::format!("{ProtocolErrorV1:?}"), "ProtocolErrorV1");
    assert_eq!(
        std::format!("{ProtocolErrorV1}"),
        "secure-client protocol unavailable"
    );
    const { assert!(!crate::SECURE_CLIENT_SESSION_RUNTIME_ENABLED) };
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
mod retained_output {
    //! Complete canonical protocol records, not native-authorized GUI delivery.
    use super::*;
    use crate::{
        AttachmentStorageV1, BufferClassV1, RetainedBytesV1, StorageErrorV1, StoragePoolV1,
    };
    use channel::TlsOutputConstraintV1;
    use contract::{
        command::{ReferenceKindV1, UntrustedReferenceV1},
        response::{AuthorV1, MessageItemV1, MessageItemsV1, UntrustedViewV1},
    };
    use std::boxed::Box;

    struct Pair {
        core: Box<LinuxProtocolOwnerV1>,
        gui: Box<LinuxProtocolOwnerV1>,
        witness: OwnedFd,
    }

    impl Pair {
        fn new(ready: bool) -> Self {
            let (ci, go) = pipe();
            let (gi, co) = pipe();
            let (di, gdo) = pipe();
            let (gdi, d_o) = pipe();
            assert_eq!(rustix::pipe::fcntl_setpipe_size(&d_o, 4096), Ok(4096));
            let witness = rustix::io::fcntl_dupfd_cloexec(&gdi, 3).unwrap();
            let mut value = Self {
                core: Box::new(
                    LinuxProtocolOwnerV1::core(
                        material(true),
                        ATTACHMENT,
                        LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap(),
                    )
                    .unwrap(),
                ),
                gui: Box::new(
                    LinuxProtocolOwnerV1::gui(
                        material(false),
                        ATTACHMENT,
                        LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
                    )
                    .unwrap(),
                ),
                witness,
            };
            if ready {
                bounded(|| {
                    value.core.poll_once().unwrap();
                    value.gui.poll_once().unwrap();
                    value.core.is_ready().unwrap()
                        && value.gui.is_ready().unwrap()
                        && value
                            .core
                            .state
                            .as_mut()
                            .unwrap()
                            .transport
                            .is_output_idle(TlsLaneV1::Data)
                            .unwrap()
                });
            }
            value
        }

        fn read(&self) -> Result<usize, rustix::io::Errno> {
            rustix::io::read(&self.witness, &mut [0; 4096])
        }

        fn drive(&mut self, sealed: bool) -> Result<bool, ProtocolErrorV1> {
            if sealed {
                self.core.poll_output_retirement()
            } else {
                self.core.poll_once()
            }
        }

        fn deadline(&mut self) -> u64 {
            self.core.current_time().unwrap() + 1_000_000_000
        }
    }

    struct DropWitness(Rc<Cell<usize>>);
    impl Drop for DropWitness {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    fn guard(
        allowed: Rc<Cell<bool>>,
        calls: Rc<Cell<usize>>,
        drops: Rc<Cell<usize>>,
    ) -> TlsOutputConstraintV1 {
        let witness = DropWitness(drops);
        TlsOutputConstraintV1::new(move || {
            core::hint::black_box(&witness);
            calls.set(calls.get() + 1);
            allowed.get().then_some(()).ok_or(TlsChannelErrorV1)
        })
    }

    fn capture(
        storage: &mut AttachmentStorageV1,
        value: &UntrustedResponseEnvelopeV1<'_>,
        class: BufferClassV1,
    ) -> RetainedBytesV1 {
        let length = encoded_response_len_v1(value).unwrap();
        storage
            .capture(class, length, |output| {
                assert_eq!(encode_response_into_v1(value, output).unwrap(), length);
                Ok(())
            })
            .unwrap()
    }

    fn payload(
        storage: &mut AttachmentStorageV1,
        attachment: &[u8; 16],
        large: bool,
    ) -> RetainedBytesV1 {
        let body = "x".repeat(1024);
        let items: Vec<_> = (1..=if large { 16 } else { 1 })
            .map(|ordinal| MessageItemV1 {
                ordinal,
                author: AuthorV1::Peer,
                body: &body,
                owned_event: None,
            })
            .collect();
        let value = UntrustedResponseEnvelopeV1::new(
            attachment,
            UntrustedResponseV1::ViewDelivery {
                control_number: 1,
                view_token: &TOKEN,
                projection_generation: 1,
                remaining_age_ms: 1000,
                payload: UntrustedViewV1::MessagePage {
                    conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &OTHER)
                        .unwrap(),
                    items: MessageItemsV1::new(&items).unwrap(),
                    cursor: None,
                },
            },
        )
        .unwrap();
        capture(storage, &value, BufferClassV1::Data)
    }

    #[test]
    fn complete_response_copy_is_separately_charged_and_delivered_exactly_once() {
        let mut pool = StoragePoolV1::test_isolated();
        let mut storage = pool.attach().unwrap();
        // The bounded slot table is lazy and remains charged while storage lives.
        // Establish that owned capacity before measuring response-copy disposal.
        let first = storage.copy_from(BufferClassV1::Data, &[]).unwrap();
        let second = storage.copy_from(BufferClassV1::Data, &[]).unwrap();
        drop((first, second));
        let baseline = pool.test_usage();
        let encoded = payload(&mut storage, &ATTACHMENT, true);
        let length = storage
            .with_bytes(&encoded, |bytes| Ok(bytes.len()))
            .unwrap();
        let original = pool.test_usage();
        let mut pair = Pair::new(true);
        let deadline = pair.deadline();
        let drops = Rc::new(Cell::new(0));
        let calls = Rc::new(Cell::new(0));
        assert_eq!(
            pair.core.queue_constrained_retained_response(
                &mut storage,
                &encoded,
                deadline,
                guard(Rc::new(Cell::new(true)), calls.clone(), drops.clone()),
            ),
            Ok(ProtocolQueueResultV1::Queued)
        );
        assert!(pool.test_usage().0 >= original.0 + length);
        drop(encoded);
        assert!(pool.test_usage().0 >= baseline.0 + length);
        assert_eq!(drops.get(), 0);
        let mut received = 0;
        bounded(|| {
            pair.core.poll_once().unwrap();
            pair.gui
                .with_next_incoming(|record| {
                    let IncomingProtocolV1::Response(value) = record else {
                        panic!("expected complete response candidate")
                    };
                    assert_eq!(value.attachment(), &ATTACHMENT);
                    let UntrustedResponseV1::ViewDelivery {
                        control_number: 1,
                        view_token,
                        projection_generation: 1,
                        payload: UntrustedViewV1::MessagePage { items, .. },
                        ..
                    } = value.record()
                    else {
                        panic!("unexpected response shape")
                    };
                    assert_eq!(*view_token, &TOKEN);
                    assert_eq!(items.len(), 16);
                    for index in 0..16 {
                        let item = items.get(index).unwrap();
                        assert_eq!(usize::from(item.ordinal), index + 1);
                        assert_eq!(item.body, "x".repeat(1024));
                    }
                    received += 1;
                })
                .unwrap();
            received == 1
                && pair
                    .core
                    .state
                    .as_mut()
                    .unwrap()
                    .transport
                    .is_output_idle(TlsLaneV1::Data)
                    .unwrap()
        });
        assert_eq!(received, 1);
        assert!(calls.get() > 1);
        assert_eq!(drops.get(), 1);
        assert_eq!(pool.test_usage(), baseline);
        assert!(pair.gui.with_next_incoming(|_| ()).unwrap().is_none());
    }

    #[test]
    fn revoked_response_or_storage_stops_queued_partial_and_sealed_writes() {
        for sealed in [false, true] {
            for partial in [false, true] {
                for loss in 0..3 {
                    let mut pool = StoragePoolV1::test_isolated();
                    let mut storage = pool.attach().unwrap();
                    let encoded = payload(&mut storage, &ATTACHMENT, true);
                    let length = storage
                        .with_bytes(&encoded, |bytes| Ok(bytes.len()))
                        .unwrap();
                    let mut pair = Pair::new(true);
                    let allowed = Rc::new(Cell::new(true));
                    let drops = Rc::new(Cell::new(0));
                    let deadline = pair.deadline();
                    pair.core
                        .queue_constrained_retained_response(
                            &mut storage,
                            &encoded,
                            deadline,
                            guard(allowed.clone(), Rc::new(Cell::new(0)), drops.clone()),
                        )
                        .unwrap();
                    drop(encoded);
                    if sealed {
                        pair.core.begin_output_retirement().unwrap();
                    }
                    if partial {
                        pair.drive(sealed).unwrap();
                        pair.drive(sealed).unwrap();
                        assert_eq!(pair.read(), Ok(4096));
                    }
                    assert_eq!(pair.read(), Err(rustix::io::Errno::AGAIN));
                    match loss {
                        0 => allowed.set(false),
                        1 => storage.close(),
                        _ => pool.close(),
                    }
                    assert!(pool.test_usage().0 >= length);
                    assert_eq!(pair.drive(sealed), Err(ProtocolErrorV1));
                    assert!(pair.core.is_closed());
                    assert_eq!(pair.read(), Ok(0));
                    assert_eq!(drops.get(), 1);
                    assert!(
                        pair.core
                            .queue_response_candidate(&response(&ATTACHMENT))
                            .is_err()
                    );
                    storage.close();
                    // Owner metadata remains charged until the actual value drops.
                    drop(storage);
                    assert_eq!(pool.test_usage().0, 0);
                }
            }
        }
    }

    #[test]
    fn queued_copy_never_keeps_the_actual_storage_owner_alive() {
        let mut pool = StoragePoolV1::test_isolated();
        let mut storage = pool.attach().unwrap();
        let encoded = payload(&mut storage, &ATTACHMENT, false);
        let length = storage
            .with_bytes(&encoded, |bytes| Ok(bytes.len()))
            .unwrap();
        let mut pair = Pair::new(true);
        let deadline = pair.deadline();
        let drops = Rc::new(Cell::new(0));
        let calls = Rc::new(Cell::new(0));
        assert_eq!(
            pair.core.queue_constrained_retained_response(
                &mut storage,
                &encoded,
                deadline,
                guard(Rc::new(Cell::new(true)), calls.clone(), drops.clone()),
            ),
            Ok(ProtocolQueueResultV1::Queued)
        );
        assert_eq!(calls.get(), 1);
        drop(encoded);
        drop(storage);
        assert!(pool.test_usage().0 >= length);
        assert_eq!(drops.get(), 0);
        assert_eq!(pair.core.poll_once(), Err(ProtocolErrorV1));
        assert!(pair.core.is_closed());
        assert_eq!(pair.read(), Ok(0));
        assert_eq!(calls.get(), 1, "storage loss precedes the original guard");
        assert_eq!(drops.get(), 1);
        assert_eq!(pool.test_usage().0, 0);
    }

    #[test]
    fn response_deadline_is_preserved_through_each_guard_callback_boundary() {
        for sealed in [false, true] {
            for expiry_check in 1..=4 {
                let mut pool = StoragePoolV1::test_isolated();
                let mut storage = pool.attach().unwrap();
                let encoded = payload(&mut storage, &ATTACHMENT, false);
                let mut pair = Pair::new(true);
                let deadline = pair.core.current_time().unwrap() + 150_000_000;
                let calls = Rc::new(Cell::new(0));
                let observed = calls.clone();
                let mut clock = ProtocolClock::new().unwrap();
                clock.completed().unwrap();
                let result = pair.core.queue_constrained_retained_response(
                    &mut storage,
                    &encoded,
                    deadline,
                    TlsOutputConstraintV1::new(move || {
                        observed.set(observed.get() + 1);
                        if observed.get() == expiry_check {
                            while clock.current_time().unwrap() < deadline {
                                thread::yield_now();
                            }
                        }
                        Ok(())
                    }),
                );
                if expiry_check == 1 {
                    assert_eq!(result, Err(ProtocolErrorV1));
                } else {
                    assert_eq!(result, Ok(ProtocolQueueResultV1::Queued));
                    if sealed {
                        pair.core.begin_output_retirement().unwrap();
                    }
                    assert_eq!(pair.drive(sealed), Err(ProtocolErrorV1));
                }
                assert_eq!(calls.get(), expiry_check);
                assert!(pair.core.is_closed());
                if expiry_check == 4 {
                    assert!(
                        pair.read().unwrap() > 0,
                        "post-write refusal is not rollback"
                    );
                }
                assert_eq!(pair.read(), Ok(0));
            }
        }
    }

    #[test]
    fn small_response_delivers_with_less_than_maximum_response_capacity_free() {
        let mut pool = StoragePoolV1::test_isolated();
        let mut storage = pool.attach().unwrap();
        let encoded = payload(&mut storage, &ATTACHMENT, false);
        let mut fillers = Vec::new();
        while let Ok(charge) = storage.charge_core_work_metadata(4096) {
            fillers.push(charge);
        }
        // Leave 4--8 KiB, enough for this response but not the old 64-KiB charge.
        drop(fillers.pop().unwrap());
        assert!(matches!(
            storage.charge_core_work_metadata(65_536),
            Err(StorageErrorV1::Capacity)
        ));
        let before = pool.test_usage();
        let mut pair = Pair::new(true);
        let deadline = pair.deadline();
        let drops = Rc::new(Cell::new(0));
        assert_eq!(
            pair.core.queue_constrained_retained_response(
                &mut storage,
                &encoded,
                deadline,
                guard(
                    Rc::new(Cell::new(true)),
                    Rc::new(Cell::new(0)),
                    drops.clone()
                ),
            ),
            Ok(ProtocolQueueResultV1::Queued)
        );
        assert!(pool.test_usage().0 > before.0);
        assert!(pool.test_usage().0 < before.0 + 4096);
        drop(encoded);
        let mut received = 0;
        bounded(|| {
            pair.core.poll_once().unwrap();
            pair.gui
                .with_next_incoming(|record| {
                    assert!(matches!(record, IncomingProtocolV1::Response(_)));
                    received += 1;
                })
                .unwrap();
            received == 1 && drops.get() == 1
        });
        assert_eq!(received, 1);
        assert!(pair.gui.with_next_incoming(|_| ()).unwrap().is_none());
        drop(fillers);
        drop(storage);
        assert_eq!(pool.test_usage().0, 0);
    }

    #[test]
    fn response_validation_and_capacity_failure_never_invoke_the_guard() {
        for bad in 0..10 {
            let mut pool = StoragePoolV1::test_isolated();
            let mut storage = pool.attach().unwrap();
            let mut foreign = pool.attach().unwrap();
            let mut pair = Pair::new(true);
            let encoded = match bad {
                0 => payload(&mut storage, &OTHER, false),
                2 => storage.copy_from(BufferClassV1::Data, &[0]).unwrap(),
                5 => capture(&mut storage, &response(&ATTACHMENT), BufferClassV1::Control),
                6 => capture(&mut storage, &invalidation(), BufferClassV1::Data),
                _ => payload(&mut storage, &ATTACHMENT, false),
            };
            let mut fillers = Vec::new();
            match bad {
                4 => storage.close(),
                7 => storage.release(&encoded).unwrap(),
                8 => pair.core.begin_output_retirement().unwrap(),
                9 => loop {
                    match storage.charge_core_work_metadata(1024) {
                        Ok(value) => fillers.push(value),
                        Err(StorageErrorV1::Capacity) => break,
                        _ => panic!("unexpected storage failure"),
                    }
                },
                _ => (),
            }
            let calls = Rc::new(Cell::new(0));
            let drops = Rc::new(Cell::new(0));
            let restriction = guard(Rc::new(Cell::new(true)), calls.clone(), drops.clone());
            let deadline = pair.deadline();
            let owner = if bad == 1 {
                &mut pair.gui
            } else {
                &mut pair.core
            };
            let source = if bad == 3 { &mut foreign } else { &mut storage };
            assert_eq!(
                owner.queue_constrained_retained_response(source, &encoded, deadline, restriction),
                Err(ProtocolErrorV1),
                "bad candidate {bad} was admitted"
            );
            assert!(owner.is_closed());
            assert_eq!(calls.get(), 0);
            assert_eq!(drops.get(), 1);
        }
    }

    #[test]
    fn response_backpressure_and_not_ready_release_only_the_new_copy_charge() {
        for ready in [false, true] {
            let mut pool = StoragePoolV1::test_isolated();
            let mut storage = pool.attach().unwrap();
            let encoded = payload(&mut storage, &ATTACHMENT, false);
            let before = pool.test_usage();
            let mut pair = Pair::new(ready);
            if ready {
                pair.core
                    .queue_response_candidate(&response(&ATTACHMENT))
                    .unwrap();
            }
            let calls = Rc::new(Cell::new(0));
            let drops = Rc::new(Cell::new(0));
            let deadline = pair.deadline();
            assert_eq!(
                pair.core.queue_constrained_retained_response(
                    &mut storage,
                    &encoded,
                    deadline,
                    guard(Rc::new(Cell::new(true)), calls.clone(), drops.clone()),
                ),
                Ok(if ready {
                    ProtocolQueueResultV1::Backpressure
                } else {
                    ProtocolQueueResultV1::NotReady
                })
            );
            assert_eq!(calls.get(), 0);
            assert_eq!(drops.get(), 1);
            assert_eq!(pool.test_usage(), before);
            assert!(!pair.core.is_closed());
            storage.with_bytes(&encoded, |_| Ok(())).unwrap();
        }
    }

    #[test]
    fn storage_revocation_and_unwind_inside_the_guard_cannot_admit_a_response() {
        for unwind in [false, true] {
            let mut pool = StoragePoolV1::test_isolated();
            let mut storage = pool.attach().unwrap();
            let encoded = payload(&mut storage, &ATTACHMENT, false);
            let mut pair = Pair::new(true);
            let deadline = pair.deadline();
            let result = catch_unwind(AssertUnwindSafe(|| {
                pair.core.queue_constrained_retained_response(
                    &mut storage,
                    &encoded,
                    deadline,
                    TlsOutputConstraintV1::new(move || {
                        assert!(!unwind, "synthetic retained-response unwind");
                        pool.close();
                        Ok(())
                    }),
                )
            }));
            if unwind {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), Err(ProtocolErrorV1));
            }
            assert!(pair.core.is_closed());
            assert!(storage.is_closed());
            assert_eq!(pair.read(), Ok(0));
        }
    }

    #[test]
    fn original_unguarded_retained_deadlines_survive_protocol_queueing() {
        for kind in 0..4 {
            let (mut core, mut gui) = paired();
            let deadline = core.current_time().unwrap() + 100_000_000;
            let owner = match kind {
                0 | 1 => {
                    let value = if kind == 0 {
                        response(&ATTACHMENT)
                    } else {
                        invalidation()
                    };
                    let bytes = encode(encoded_response_len_v1(&value).unwrap(), |out| {
                        encode_response_into_v1(&value, out).map_err(|_| ProtocolErrorV1)
                    })
                    .unwrap();
                    assert_eq!(
                        core.queue_retained_response(&bytes, deadline),
                        Ok(ProtocolQueueResultV1::Queued)
                    );
                    &mut core
                }
                2 => {
                    let value = control(&ATTACHMENT, 1);
                    let bytes = encode(encoded_control_len_v1(&value).unwrap(), |out| {
                        encode_control_into_v1(&value, out).map_err(|_| ProtocolErrorV1)
                    })
                    .unwrap();
                    assert_eq!(
                        gui.queue_retained_control(&bytes, deadline),
                        Ok(ProtocolQueueResultV1::Queued)
                    );
                    &mut gui
                }
                _ => {
                    let value = command(&ATTACHMENT, 1);
                    let bytes = encode(encoded_command_len_v1(&value).unwrap(), |out| {
                        encode_command_into_v1(&value, out).map_err(|_| ProtocolErrorV1)
                    })
                    .unwrap();
                    assert_eq!(
                        gui.queue_retained_command(&bytes, deadline),
                        Ok(ProtocolQueueResultV1::Queued)
                    );
                    &mut gui
                }
            };
            let mut clock = ProtocolClock::new().unwrap();
            clock.completed().unwrap();
            while clock.current_time().unwrap() < deadline {
                thread::yield_now();
            }
            assert_eq!(owner.poll_once(), Err(ProtocolErrorV1));
            assert!(owner.is_closed());
        }
    }
}

#[cfg(feature = "linux-request-client-evidence")]
mod clock_query_checks {
    use super::*;

    #[test]
    fn paired_queries_keep_monotonic_samples_and_live_owners() {
        let (mut core, mut gui) = paired();
        let mut previous = [0, 0];
        for _ in 0..16 {
            for (index, owner) in [&mut core, &mut gui].into_iter().enumerate() {
                let now = owner.current_time().unwrap();
                assert!(now > 0 && now >= previous[index]);
                previous[index] = now;
                assert!(!owner.is_closed());
            }
        }
        assert!(core.is_ready().unwrap() && gui.is_ready().unwrap());
    }

    #[test]
    fn queries_preserve_authenticated_command_control_and_response_exchange() {
        let (mut core, mut gui) = paired();
        core.current_time().unwrap();
        gui.current_time().unwrap();
        assert_eq!(
            gui.queue_command_candidate(&command(&ATTACHMENT, 1)),
            Ok(ProtocolQueueResultV1::Queued)
        );
        assert_eq!(
            gui.queue_control_candidate(&control(&ATTACHMENT, 1)),
            Ok(ProtocolQueueResultV1::Queued)
        );
        let mut seen = [false; 2];
        bounded(|| {
            gui.current_time().unwrap();
            gui.poll_once().unwrap();
            core.current_time().unwrap();
            if let Some(index) = core
                .with_next_incoming(|record| match record {
                    IncomingProtocolV1::Command(value) => {
                        assert_eq!(value.request_id(), 1);
                        0
                    }
                    IncomingProtocolV1::Control(value) => {
                        assert_eq!(value.control_number(), 1);
                        1
                    }
                    IncomingProtocolV1::Response(_) => panic!("wrong typed family"),
                })
                .unwrap()
            {
                assert!(!seen[index]);
                seen[index] = true;
            }
            seen.iter().all(|value| *value)
        });
        core.current_time().unwrap();
        assert_eq!(
            core.queue_response_candidate(&response(&ATTACHMENT)),
            Ok(ProtocolQueueResultV1::Queued)
        );
        bounded(|| {
            core.poll_once().unwrap();
            gui.current_time().unwrap();
            gui.with_next_incoming(|record| {
                assert!(matches!(record, IncomingProtocolV1::Response(_)));
            })
            .unwrap()
            .is_some()
        });
    }

    #[test]
    fn closed_transport_query_closes_both_actual_owners() {
        for core_side in [false, true] {
            let (core, gui) = paired();
            let (mut owner, mut peer) = if core_side { (core, gui) } else { (gui, core) };
            owner.state.as_mut().unwrap().transport.close();
            assert_eq!(owner.current_time(), Err(ProtocolErrorV1));
            assert_operation_closed(&mut owner, &mut peer);
            assert_eq!(owner.current_time(), Err(ProtocolErrorV1));
        }
    }

    #[test]
    fn actual_peer_exit_is_observed_by_the_time_query() {
        for core_side in [false, true] {
            let (core, gui) = paired();
            let (mut owner, peer) = if core_side { (core, gui) } else { (gui, core) };
            drop(peer);
            assert_eq!(owner.current_time(), Err(ProtocolErrorV1));
            assert!(owner.is_closed());
            assert_eq!(owner.current_time(), Err(ProtocolErrorV1));
            assert_eq!(owner.poll_once(), Err(ProtocolErrorV1));
        }
    }

    #[test]
    fn expired_original_clock_query_cannot_revive_the_owner() {
        for core_side in [false, true] {
            let (core, gui) = paired();
            let (mut owner, mut peer) = if core_side { (core, gui) } else { (gui, core) };
            owner
                .state
                .as_mut()
                .unwrap()
                .clock
                .expire_original_deadline_for_test();
            assert_eq!(owner.current_time(), Err(ProtocolErrorV1));
            assert_operation_closed(&mut owner, &mut peer);
            assert_eq!(owner.current_time(), Err(ProtocolErrorV1));
        }
    }

    #[test]
    fn already_closed_owner_refuses_every_time_query() {
        for core_side in [false, true] {
            let (core, gui) = paired();
            let (mut owner, mut peer) = if core_side { (core, gui) } else { (gui, core) };
            owner.close();
            assert_eq!(owner.current_time(), Err(ProtocolErrorV1));
            assert_operation_closed(&mut owner, &mut peer);
            assert_eq!(owner.current_time(), Err(ProtocolErrorV1));
        }
    }
}
