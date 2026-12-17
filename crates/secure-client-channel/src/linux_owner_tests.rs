//! Bounded private owner fixtures; no broker, native authority or signal changes.

use super::*;
use crate::tls::fixtures::{CA_DER, CORE_DER, GUI_DER, public_test_pkcs8};
use rustix::{
    fs::fcntl_setfl,
    io::{fcntl_dupfd_cloexec, fcntl_setfd},
    pipe::{PipeFlags, pipe_with},
};
use std::{format, time::Duration, vec};

const ATTACHMENT: [u8; 16] = [0x83; 16];

fn same(actual: &[u8], expected: &[u8]) {
    assert!(actual.eq(expected), "opaque fixture bytes changed");
}

fn raw_endpoints() -> ([OwnedFd; 4], [OwnedFd; 4]) {
    let flags = PipeFlags::NONBLOCK | PipeFlags::CLOEXEC;
    let (control_input, control_peer_output) = pipe_with(flags).unwrap();
    let (control_peer_input, control_output) = pipe_with(flags).unwrap();
    let (data_input, data_peer_output) = pipe_with(flags).unwrap();
    let (data_peer_input, data_output) = pipe_with(flags).unwrap();
    (
        [control_input, control_output, data_input, data_output],
        [
            control_peer_output,
            control_peer_input,
            data_peer_output,
            data_peer_input,
        ],
    )
}

fn adopt(ends: [OwnedFd; 4]) -> Result<LinuxPipeDescriptorsV1, TlsChannelErrorV1> {
    let [control_input, control_output, data_input, data_output] = ends;
    LinuxPipeDescriptorsV1::new(control_input, control_output, data_input, data_output)
}

fn endpoints() -> (LinuxPipeDescriptorsV1, [OwnedFd; 4]) {
    let (ends, peers) = raw_endpoints();
    (adopt(ends).unwrap(), peers)
}

fn assert_peer_ends_closed(peers: &[OwnedFd; 4]) {
    // Observe retained opposite pipe ends, never a stale numeric fd after Drop.
    // No write is attempted after reader loss, so this does not generate SIGPIPE.
    let mut descriptors = [
        PollFd::new(&peers[0], PollFlags::OUT),
        PollFd::new(&peers[1], PollFlags::IN),
        PollFd::new(&peers[2], PollFlags::OUT),
        PollFd::new(&peers[3], PollFlags::IN),
    ];
    poll(
        &mut descriptors,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .unwrap();
    for (index, descriptor) in descriptors.iter().enumerate() {
        let expected = if index % 2 == 0 {
            PollFlags::ERR
        } else {
            PollFlags::HUP
        };
        assert!(
            descriptor.revents().contains(expected),
            "owned pipe end remained open"
        );
    }
}

fn material(core_role: bool) -> TlsPeerMaterialV1 {
    let (certificate, seed, peer) = if core_role {
        (CORE_DER, 34, GUI_DER)
    } else {
        (GUI_DER, 51, CORE_DER)
    };
    TlsPeerMaterialV1::new(certificate, &public_test_pkcs8(seed), CA_DER, peer).unwrap()
}

fn unpaired_owner() -> (LinuxPipeOwnerV1, [OwnedFd; 4]) {
    let (pipes, peers) = endpoints();
    (
        LinuxPipeOwnerV1::gui(material(false), ATTACHMENT, pipes).unwrap(),
        peers,
    )
}

fn paired_owners() -> (LinuxPipeOwnerV1, LinuxPipeOwnerV1) {
    let (gui_ends, [core_output, core_input, core_data_output, core_data_input]) = raw_endpoints();
    let core_ends = [core_input, core_output, core_data_input, core_data_output];
    let mut gui =
        LinuxPipeOwnerV1::gui(material(false), ATTACHMENT, adopt(gui_ends).unwrap()).unwrap();
    let mut core =
        LinuxPipeOwnerV1::core(material(true), ATTACHMENT, adopt(core_ends).unwrap()).unwrap();
    let started = std::time::Instant::now();
    for _ in 0..8192 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "bounded public-fixture pairing timed out"
        );
        let progressed = gui.poll_once().unwrap() | core.poll_once().unwrap();
        if gui.is_paired().unwrap() && core.is_paired().unwrap() {
            return (gui, core);
        }
        if !progressed {
            std::thread::yield_now();
        }
    }
    panic!("bounded public-fixture pairing did not finish");
}

// This opt-in observation is not a native GUI test or a performance threshold.
// It uses public fixture keys and idle, paired owners. Inclusive layers overlap;
// their totals must not be added together as exclusive CPU attribution.
#[test]
#[ignore = "bounded public-fixture timing observation; run explicitly"]
fn checked_pipe_layer_cost_observation() {
    const LAYER_COUNT: usize = 8;
    const LAYER_ITERS: usize = 64;

    let setup = std::time::Instant::now();
    let (mut gui, mut core) = paired_owners();
    for owner in [&mut gui, &mut core] {
        for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
            assert!(owner.is_output_idle(lane).unwrap());
            assert!(!held(owner, lane));
        }
    }
    let setup_us = setup.elapsed().as_micros();
    let started = std::time::Instant::now();
    let mut totals = [Duration::ZERO; LAYER_COUNT];
    let mut maxima = [Duration::ZERO; LAYER_COUNT];
    // Interleave the fixed layers to avoid assigning each layer a disjoint
    // scheduling window. No sleeps, input generation or deadline resets.
    for _ in 0..LAYER_ITERS {
        for layer in 0..LAYER_COUNT {
            assert!(started.elapsed() < Duration::from_secs(4));
            let before = std::time::Instant::now();
            match layer {
                0 => {
                    gui.state.as_mut().unwrap().clock.read().unwrap();
                }
                1 => {
                    let state = gui.state.as_ref().unwrap();
                    state.control.ends.validate().unwrap();
                    state.data.ends.validate().unwrap();
                }
                2 => {
                    gui.state.as_mut().unwrap().check_now().unwrap();
                }
                3 => {
                    let tls = &mut gui.state.as_mut().unwrap().tls;
                    for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
                        let progress = tls.owner_progress(lane).unwrap();
                        assert_eq!(progress.output_bytes, 0);
                        assert!(!progress.retained_input && !progress.held_application);
                    }
                }
                4 => gui.state.as_mut().unwrap().poll_readiness(false).unwrap(),
                5 => assert!(gui.is_paired().unwrap()),
                6 => {
                    // A progress Boolean is not an acceptance witness. Verify
                    // readiness and empty lanes independently after measurement.
                    gui.poll_once().unwrap();
                }
                7 => ensure_sigpipe_ignored().unwrap(),
                _ => unreachable!(),
            }
            let elapsed = before.elapsed();
            totals[layer] += elapsed;
            maxima[layer] = maxima[layer].max(elapsed);
            assert!(started.elapsed() < Duration::from_secs(4));
        }
    }
    let steady_us = started.elapsed().as_micros();
    assert!(gui.is_paired().unwrap() && core.is_paired().unwrap());
    for owner in [&mut gui, &mut core] {
        for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
            assert!(owner.is_output_idle(lane).unwrap());
            assert!(!held(owner, lane));
        }
    }
    // Retain only the opposite pipe ends to witness retirement by resource,
    // rather than inspecting numeric descriptors after they can be reused.
    let state = core.state.as_ref().unwrap();
    let peers = [
        fcntl_dupfd_cloexec(&state.control.ends.output, 3).unwrap(),
        fcntl_dupfd_cloexec(&state.control.ends.input, 3).unwrap(),
        fcntl_dupfd_cloexec(&state.data.ends.output, 3).unwrap(),
        fcntl_dupfd_cloexec(&state.data.ends.input, 3).unwrap(),
    ];
    gui.close();
    assert_guard_closed(&mut gui);
    assert_peer_ends_closed(&peers);
    drop(peers);
    core.close();
    assert_guard_closed(&mut core);
    std::println!("pipe_layer_cost calls=64 setup_us={setup_us} steady_us={steady_us} closed=true");
    for (layer, (total, maximum)) in totals.iter().zip(maxima).enumerate() {
        std::println!(
            "pipe_layer_cost layer={layer} total_us={} max_us={}",
            total.as_micros(),
            maximum.as_micros()
        );
    }
}

fn held(owner: &mut LinuxPipeOwnerV1, lane: TlsLaneV1) -> bool {
    owner
        .state
        .as_mut()
        .unwrap()
        .tls
        .owner_progress(lane)
        .unwrap()
        .held_application
}

fn deliver_control(gui: &mut LinuxPipeOwnerV1, core: &mut LinuxPipeOwnerV1) {
    core.queue_control(&[0x57; 32]).unwrap();
    let started = std::time::Instant::now();
    for _ in 0..8192 {
        assert!(started.elapsed() < Duration::from_secs(5));
        core.poll_once().unwrap();
        gui.poll_once().unwrap();
        if held(gui, TlsLaneV1::Control) {
            return;
        }
        std::thread::yield_now();
    }
    panic!("bounded scoped-receive fixture did not deliver");
}

fn assert_guard_closed(owner: &mut LinuxPipeOwnerV1) {
    assert!(owner.is_closed());
    assert!(owner.state.is_none());
    assert!(owner.poll_once().is_err());
    assert!(owner.is_paired().is_err());
    assert!(owner.queue_data(&[0x68]).is_err());
    assert!(owner.check_output_retirement().is_err());
    assert!(owner.poll_output_retirement().is_err());
    let mut called = false;
    assert!(
        owner
            .with_application(TlsLaneV1::Control, |_, _| {
                called = true;
                Ok(())
            })
            .is_err()
    );
    assert!(!called);
}

fn inline_buffer_addresses(state: &OwnerState) -> [*const u8; 4] {
    [
        state.control.input.bytes.as_ptr(),
        state.control.output.bytes.as_ptr(),
        state.data.input.bytes.as_ptr(),
        state.data.output.bytes.as_ptr(),
    ]
}

#[test]
fn operation_guard_precheck_failure_never_enters_callback() {
    let (mut owner, peers) = unpaired_owner();
    owner.state.as_mut().unwrap().clock.fail_next = true;
    let mut called = false;
    let result = owner.run(|_| {
        called = true;
        Ok(())
    });
    assert_eq!(result, Err(TlsChannelErrorV1));
    assert!(!called);
    assert_guard_closed(&mut owner);
    assert_peer_ends_closed(&peers);
}

#[test]
fn operation_guard_callback_error_and_unwind_close_every_owned_end() {
    for unwind in [false, true] {
        let (mut owner, peers) = unpaired_owner();
        let mut called = false;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner.run(|_| -> Result<(), TlsChannelErrorV1> {
                called = true;
                assert!(!unwind, "synthetic operation callback unwind");
                Err(TlsChannelErrorV1)
            })
        }));
        assert!(called);
        if unwind {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap(), Err(TlsChannelErrorV1));
        }
        assert_guard_closed(&mut owner);
        assert_peer_ends_closed(&peers);
    }
}

#[test]
fn operation_guard_successful_callback_cannot_escape_postcheck_clock_failure() {
    let (mut owner, peers) = unpaired_owner();
    let mut called = false;
    let result = owner.run(|state| {
        called = true;
        // Existing private one-shot read failure; no process or OS clock change.
        state.clock.fail_next = true;
        Ok(0x69_u8)
    });
    assert!(called);
    assert_eq!(result, Err(TlsChannelErrorV1));
    assert_guard_closed(&mut owner);
    assert_peer_ends_closed(&peers);
}

#[test]
fn operation_guard_success_keeps_inline_buffers_in_place_and_original_deadline() {
    let (mut owner, peers) = unpaired_owner();
    let before = inline_buffer_addresses(owner.state.as_ref().unwrap());
    let deadline = owner.state.as_ref().unwrap().handshake_deadline;
    assert!(deadline.is_some());
    assert_eq!(
        owner.run(|state| {
            // Equality only: never dereference or print local raw pointers.
            assert!(inline_buffer_addresses(state).eq(&before));
            assert_eq!(state.handshake_deadline, deadline);
            Ok(0x6a_u8)
        }),
        Ok(0x6a)
    );
    assert!(inline_buffer_addresses(owner.state.as_ref().unwrap()).eq(&before));
    assert_eq!(owner.state.as_ref().unwrap().handshake_deadline, deadline);
    assert_eq!(owner.is_paired(), Ok(false));
    assert!(!owner.is_closed());
    owner.close();
    assert_peer_ends_closed(&peers);
}

#[test]
fn queued_body_capacity_matches_payload_at_small_and_maximum_sizes() {
    for size in [1, 17, 1024, 65_536] {
        let (_gui, mut core) = paired_owners();
        let bytes = vec![0x39; size];
        assert_eq!(core.queue_data(&bytes), Ok(TlsQueueResultV1::Queued));
        let queued = core.state.as_ref().unwrap().data.queue.back().unwrap();
        assert_eq!(queued.body.capacity(), size);
        same(&queued.body, &bytes);
    }
}

#[test]
fn readiness_only_wait_preserves_queued_data_deadline_and_wakeup_bytes() {
    use std::os::fd::AsFd;
    let (mut gui, mut core) = paired_owners();
    for _ in 0..64 {
        if !(gui.poll_once().unwrap() | core.poll_once().unwrap()) {
            break;
        }
    }
    assert!(gui.is_output_idle(TlsLaneV1::Data).unwrap());
    assert!(core.is_output_idle(TlsLaneV1::Data).unwrap());
    let (wake, signal) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    assert_eq!(write(&signal, &[0x61]), Ok(1));
    assert_eq!(core.queue_data(&[0x57; 32]), Ok(TlsQueueResultV1::Queued));
    let deadline = core
        .state
        .as_ref()
        .unwrap()
        .data
        .queue
        .front()
        .unwrap()
        .deadline;
    core.wait_for_activity_with_wakeup(wake.as_fd()).unwrap();
    let data = &core.state.as_ref().unwrap().data;
    assert_eq!(data.queue.len(), 1);
    assert_eq!(data.queue.front().unwrap().deadline, deadline);
    same(&data.queue.front().unwrap().body, &[0x57; 32]);
    assert!(!core.is_output_idle(TlsLaneV1::Data).unwrap());
    assert_eq!(
        read(&gui.state.as_ref().unwrap().data.ends.input, &mut [0; 1]),
        Err(Errno::AGAIN)
    );
    let mut byte = [0];
    assert_eq!(read(&wake, &mut byte), Ok(1));
    same(&byte, &[0x61]);
    for _ in 0..8192 {
        core.poll_once().unwrap();
        gui.poll_once().unwrap();
        if held(&mut gui, TlsLaneV1::Data) {
            let record = gui.take_application(TlsLaneV1::Data).unwrap().unwrap();
            same(record.as_bytes(), &[0x57; 32]);
            return;
        }
        std::thread::yield_now();
    }
    panic!("explicit progress did not deliver retained fixture data");
}

#[test]
fn active_callback_fence_rejects_malformed_trailing_frame_before_callback() {
    for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
        let (mut gui, mut core) = paired_owners();
        // A valid first frame and malformed zero-length next frame in one
        // genuine TLS record. The first application is held before the call.
        core.state
            .as_mut()
            .unwrap()
            .tls
            .test_fixture_raw_plaintext(lane, &[0, 0, 0, 2, 0x61, 0x62, 0, 0, 0, 0]);
        let began = std::time::Instant::now();
        for _ in 0..8192 {
            assert!(began.elapsed() < Duration::from_secs(5));
            core.poll_once().unwrap();
            gui.poll_once().unwrap();
            if gui
                .state
                .as_ref()
                .unwrap()
                .tls
                .owner_readiness(lane)
                .unwrap()
                .held_application
            {
                break;
            }
            std::thread::yield_now();
        }
        assert!(
            gui.state
                .as_ref()
                .unwrap()
                .tls
                .owner_readiness(lane)
                .unwrap()
                .held_application
        );
        let mut called = false;
        assert!(
            gui.with_application(lane, |_, _| {
                called = true;
                Ok(())
            })
            .is_err()
        );
        assert!(!called);
        assert!(gui.is_closed());
    }
}

#[test]
fn readiness_only_wait_refuses_lost_wakeup_and_original_expiry() {
    use std::os::fd::AsFd;
    for expired in [false, true] {
        let (mut _gui, mut core) = paired_owners();
        let (wake, signal) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
        if expired {
            assert_eq!(core.queue_data(&[0x57; 32]), Ok(TlsQueueResultV1::Queued));
            core.state
                .as_mut()
                .unwrap()
                .data
                .queue
                .front_mut()
                .unwrap()
                .deadline = 0;
        } else {
            drop(signal);
        }
        assert_eq!(
            core.wait_for_activity_with_wakeup(wake.as_fd()),
            Err(TlsChannelErrorV1)
        );
        assert!(core.is_closed());
    }
}

#[test]
fn scoped_receive_checks_borrowed_input_once_and_empty_never_calls_back() {
    let (mut gui, mut core) = paired_owners();
    assert_eq!(
        gui.with_application(TlsLaneV1::Control, |_, _| -> Result<(), _> {
            panic!("empty record invoked callback")
        }),
        Ok(None)
    );
    deliver_control(&mut gui, &mut core);
    let original = gui.state.as_ref().unwrap().control.incoming_deadline;
    let mut callbacks = 0;
    let result = gui.with_application(TlsLaneV1::Control, |bytes, fence| {
        callbacks += 1;
        same(bytes, &[0x57; 32]);
        assert_eq!(Some(fence.deadline), original);
        assert_eq!(format!("{fence:#?}"), "ApplicationReadFenceV1([redacted])");
        fence.check_current()?;
        fence.check_current()?;
        Ok(bytes.len())
    });
    assert_eq!(result, Ok(Some(32)));
    assert_eq!(callbacks, 1);
    assert_eq!(gui.state.as_ref().unwrap().control.incoming_deadline, None);
    assert_eq!(
        gui.with_application(TlsLaneV1::Control, |_, _| -> Result<(), _> {
            panic!("consumed record invoked callback twice")
        }),
        Ok(None)
    );
    assert!(!gui.is_closed());
}

#[test]
fn scoped_receive_callback_error_or_caught_unwind_fences_both_lanes() {
    for unwind in [false, true] {
        let (mut gui, mut core) = paired_owners();
        deliver_control(&mut gui, &mut core);
        if unwind {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = gui.with_application(TlsLaneV1::Control, |_, _| -> Result<(), _> {
                    panic!("synthetic scoped callback fault")
                });
            }));
            assert!(result.is_err());
        } else {
            let result =
                gui.with_application(TlsLaneV1::Control, |_, _| Err::<(), _>(TlsChannelErrorV1));
            assert!(result.is_err());
        }
        assert!(gui.is_closed());
        assert!(core.poll_once().is_err());
        assert!(core.is_closed());
    }
}

#[test]
fn ignored_read_fence_failure_is_sticky_and_cannot_return_success() {
    let (mut gui, mut core) = paired_owners();
    deliver_control(&mut gui, &mut core);
    let result = gui.with_application(TlsLaneV1::Control, |_, fence| {
        // Private clock/deadline fault injection, not a clock or OS mutation.
        let original = fence.deadline;
        fence.deadline = 0;
        assert!(fence.check_current().is_err());
        fence.deadline = original;
        assert!(fence.check_current().is_err());
        Ok(())
    });
    assert!(result.is_err());
    assert!(gui.is_closed());
    assert!(core.poll_once().is_err());
}

#[test]
fn scoped_second_tls_record_keeps_original_receive_age() {
    let (mut gui, mut core) = paired_owners();
    core.queue_control(&[0x57; 32]).unwrap();
    core.queue_control(&[0x68; 32]).unwrap();
    for _ in 0..3 {
        core.poll_once().unwrap();
    }
    gui.poll_once().unwrap();
    let original = gui.state.as_ref().unwrap().control.incoming_deadline;
    assert!(original.is_some());
    for expected in [0x57, 0x68] {
        assert_eq!(
            gui.with_application(TlsLaneV1::Control, |bytes, fence| {
                same(bytes, &[expected; 32]);
                assert_eq!(Some(fence.deadline), original);
                fence.check_current()
            }),
            Ok(Some(()))
        );
    }
    assert_eq!(gui.state.as_ref().unwrap().control.incoming_deadline, None);
}

#[test]
fn output_idle_is_local_queue_retirement_not_peer_receipt() {
    let (mut gui, mut core) = paired_owners();
    assert_eq!(core.is_output_idle(TlsLaneV1::Control), Ok(true));
    core.queue_control(&[0x57; 32]).unwrap();
    assert_eq!(core.is_output_idle(TlsLaneV1::Control), Ok(false));
    assert_eq!(core.is_output_idle(TlsLaneV1::Data), Ok(true));
    for _ in 0..3 {
        core.poll_once().unwrap();
    }
    assert_eq!(core.is_output_idle(TlsLaneV1::Control), Ok(true));
    // The GUI has not read its kernel pipe. Idle cannot be delivery evidence.
    assert!(!held(&mut gui, TlsLaneV1::Control));
    gui.poll_once().unwrap();
    assert!(held(&mut gui, TlsLaneV1::Control));
}

mod output_constraints {
    //! Additional local restrictions on real TLS writes, not native authorization.
    use super::*;
    use core::cell::Cell;

    struct DropWitness(Rc<Cell<usize>>);

    impl Drop for DropWitness {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    fn paired() -> (LinuxPipeOwnerV1, LinuxPipeOwnerV1) {
        let (mut gui, mut core) = paired_owners();
        for _ in 0..64 {
            gui.poll_once().unwrap();
            core.poll_once().unwrap();
            if [TlsLaneV1::Control, TlsLaneV1::Data]
                .into_iter()
                .all(|lane| gui.is_output_idle(lane).unwrap() && core.is_output_idle(lane).unwrap())
            {
                return (gui, core);
            }
        }
        panic!("constrained-output fixture did not settle");
    }

    fn drive(owner: &mut LinuxPipeOwnerV1, sealed: bool) -> Result<bool, TlsChannelErrorV1> {
        if sealed {
            owner.poll_output_retirement()
        } else {
            owner.poll_once()
        }
    }

    fn peer_read(gui: &LinuxPipeOwnerV1) -> Result<usize, Errno> {
        read(
            &gui.state.as_ref().unwrap().data.ends.input,
            &mut [0; CHUNK],
        )
    }

    fn restriction(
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

    #[test]
    fn direct_constraint_failure_and_unwind_cannot_be_retried() {
        for unwind in [false, true] {
            let calls = Rc::new(Cell::new(0));
            let observed = calls.clone();
            let mut guard = TlsOutputConstraintV1::new(move || {
                observed.set(observed.get() + 1);
                assert!(!unwind, "synthetic direct constraint unwind");
                Err(TlsChannelErrorV1)
            });
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| guard.check_current()));
            if unwind {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), Err(TlsChannelErrorV1));
            }
            assert_eq!(guard.check_current(), Err(TlsChannelErrorV1));
            assert_eq!(calls.get(), 1);
        }
    }

    #[test]
    fn supplied_deadlines_only_shorten_each_actual_queue_and_timer() {
        for kind in 0..4 {
            for long in [false, true] {
                let (_gui, mut core) = paired();
                let now = core.state.as_mut().unwrap().clock.read().unwrap();
                let supplied = if long { u64::MAX } else { now + SECOND_NS };
                let result = match kind {
                    0 => core.queue_control_before(&[0xd1; 32], supplied),
                    1 => core.queue_reserved_control_before(&[0xd1; 32], supplied),
                    2 => core.queue_data_before(&[0xd1; 32], supplied),
                    _ => core.queue_constrained_data_before(
                        &[0xd1; 32],
                        TlsOutputConstraintV1::new(|| Ok(())),
                        supplied,
                    ),
                };
                assert_eq!(result, Ok(TlsQueueResultV1::Queued));
                let state = core.state.as_mut().unwrap();
                let after = state.clock.read().unwrap();
                let actual = if kind < 2 {
                    state.control.queue[0].deadline
                } else {
                    state.data.queue[0].deadline
                };
                if long {
                    assert!(actual <= new_deadline(after).unwrap());
                    assert!(actual >= new_deadline(now).unwrap());
                } else {
                    assert_eq!(actual, supplied);
                }
                assert_eq!(state.deadline(), Some(actual));
            }
        }
    }

    #[test]
    fn expired_supplied_deadline_refuses_even_when_the_queue_is_full() {
        for kind in 0..4 {
            let (_gui, mut core) = paired();
            if kind < 2 {
                for _ in 0..3 {
                    core.queue_control(&[0xe1; 32]).unwrap();
                }
                if kind == 1 {
                    core.queue_reserved_control(&[0xe1; 32]).unwrap();
                }
            } else {
                core.queue_data(&[0xe1; 32]).unwrap();
            }
            let called = Rc::new(Cell::new(false));
            let observed = called.clone();
            let result = match kind {
                0 => core.queue_control_before(&[0xe2; 32], 0),
                1 => core.queue_reserved_control_before(&[0xe2; 32], 0),
                2 => core.queue_data_before(&[0xe2; 32], 0),
                _ => core.queue_constrained_data_before(
                    &[0xe2; 32],
                    TlsOutputConstraintV1::new(move || {
                        observed.set(true);
                        Ok(())
                    }),
                    0,
                ),
            };
            assert_eq!(result, Err(TlsChannelErrorV1));
            assert!(!called.get());
            assert_guard_closed(&mut core);
        }
    }

    #[test]
    fn supplied_deadline_survives_partial_and_sealed_output() {
        for sealed in [false, true] {
            for partial in [false, true] {
                let (gui, mut core) = paired();
                assert_eq!(
                    rustix::pipe::fcntl_setpipe_size(
                        &core.state.as_ref().unwrap().data.ends.output,
                        4096,
                    ),
                    Ok(4096)
                );
                let expiry = core.state.as_mut().unwrap().clock.read().unwrap() + SECOND_NS / 4;
                core.queue_constrained_data_before(
                    &vec![0xf1; 65_536],
                    TlsOutputConstraintV1::new(|| Ok(())),
                    expiry,
                )
                .unwrap();
                if sealed {
                    core.begin_output_retirement().unwrap();
                }
                if partial {
                    drive(&mut core, sealed).unwrap();
                    drive(&mut core, sealed).unwrap();
                    assert_eq!(peer_read(&gui), Ok(4096));
                }
                assert_eq!(peer_read(&gui), Err(Errno::AGAIN));
                let mut clock = OwnerClock::new().unwrap();
                while clock.read().unwrap() < expiry {
                    std::thread::yield_now();
                }
                assert_eq!(drive(&mut core, sealed), Err(TlsChannelErrorV1));
                assert_guard_closed(&mut core);
                assert_eq!(peer_read(&gui), Ok(0));
            }
        }
    }

    #[test]
    fn constrained_queue_refusal_and_unwind_close_before_any_write() {
        for unwind in [false, true] {
            let (mut gui, mut core) = paired();
            let drops = Rc::new(Cell::new(0));
            let witness = DropWitness(drops.clone());
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                core.queue_constrained_data(
                    &[0x31; 32],
                    TlsOutputConstraintV1::new(move || {
                        core::hint::black_box(&witness);
                        assert!(!unwind, "synthetic constraint unwind");
                        Err(TlsChannelErrorV1)
                    }),
                )
            }));
            if unwind {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), Err(TlsChannelErrorV1));
            }
            assert_eq!(drops.get(), 1);
            assert_guard_closed(&mut core);
            assert_eq!(peer_read(&gui), Ok(0));
            gui.close();
        }
    }

    #[test]
    fn output_rechecks_at_tls_admission_before_write_and_after_final_write() {
        // 1 is queue admission, 2 precedes TLS admission, 3 the physical write,
        // and 4 follows it. Both ordinary and sealed paths use the same checks.
        for sealed in [false, true] {
            for refusal in 2..=4 {
                for unwind in [false, true] {
                    let (mut gui, mut core) = paired();
                    let calls = Rc::new(Cell::new(0));
                    let captured = calls.clone();
                    let drops = Rc::new(Cell::new(0));
                    let witness = DropWitness(drops.clone());
                    core.queue_constrained_data(
                        &[0x42; 32],
                        TlsOutputConstraintV1::new(move || {
                            core::hint::black_box(&witness);
                            captured.set(captured.get() + 1);
                            if captured.get() == refusal {
                                assert!(!unwind, "synthetic write constraint unwind");
                                return Err(TlsChannelErrorV1);
                            }
                            Ok(())
                        }),
                    )
                    .unwrap();
                    if sealed {
                        core.begin_output_retirement().unwrap();
                    }
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        drive(&mut core, sealed)
                    }));
                    if unwind {
                        assert!(result.is_err());
                    } else {
                        assert_eq!(result.unwrap(), Err(TlsChannelErrorV1));
                    }
                    assert_eq!(calls.get(), refusal);
                    assert_eq!(drops.get(), 1);
                    assert_guard_closed(&mut core);
                    // Post-write refusal must not claim that ciphertext was
                    // retracted. Before-write refusals leave the actual pipe empty.
                    if refusal == 4 {
                        assert!(peer_read(&gui).unwrap() > 0);
                    }
                    assert_eq!(peer_read(&gui), Ok(0));
                    gui.close();
                }
            }
        }
    }

    #[test]
    fn constrained_partial_write_revocation_never_writes_a_next_chunk() {
        for sealed in [false, true] {
            let (mut gui, mut core) = paired();
            assert_eq!(
                rustix::pipe::fcntl_setpipe_size(
                    &core.state.as_ref().unwrap().data.ends.output,
                    4096
                ),
                Ok(4096)
            );
            let allowed = Rc::new(Cell::new(true));
            let calls = Rc::new(Cell::new(0));
            let drops = Rc::new(Cell::new(0));
            core.queue_constrained_data(
                &vec![0x53; 65_536],
                restriction(allowed.clone(), calls.clone(), drops.clone()),
            )
            .unwrap();
            if sealed {
                core.begin_output_retirement().unwrap();
            }
            drive(&mut core, sealed).unwrap();
            drive(&mut core, sealed).unwrap();
            let selected = &core.state.as_ref().unwrap().data;
            assert!(selected.front_started && !selected.output.empty());
            let original = selected.queue[0].deadline;
            let wire = selected.wire_deadline;
            let pending = selected.output.remaining().to_vec();
            let before = calls.get();
            drive(&mut core, sealed).unwrap();
            let selected = &core.state.as_ref().unwrap().data;
            same(selected.output.remaining(), &pending);
            assert_eq!(selected.queue[0].deadline, original);
            assert_eq!(selected.wire_deadline, wire);
            assert!(calls.get() > before);
            assert_eq!(drops.get(), 0);
            // Empty the actual 4096-byte pipe, then revoke with space available.
            // A subsequent write would now succeed if the constraint were lost.
            assert_eq!(peer_read(&gui), Ok(CHUNK));
            assert_eq!(peer_read(&gui), Err(Errno::AGAIN));
            allowed.set(false);
            assert_eq!(drive(&mut core, sealed), Err(TlsChannelErrorV1));
            assert_eq!(drops.get(), 1);
            assert_guard_closed(&mut core);
            assert_eq!(peer_read(&gui), Ok(0));
            gui.close();
        }
    }

    #[test]
    fn constrained_backpressure_consumes_only_new_guard_without_call_or_renewal() {
        let (mut gui, mut core) = paired();
        let allowed = Rc::new(Cell::new(true));
        let calls = Rc::new(Cell::new(0));
        let drops = Rc::new(Cell::new(0));
        core.queue_constrained_data(
            &[0x64; 32],
            restriction(allowed, calls.clone(), drops.clone()),
        )
        .unwrap();
        let original = core.state.as_ref().unwrap().data.queue[0].deadline;
        let refused_drops = Rc::new(Cell::new(0));
        let witness = DropWitness(refused_drops.clone());
        assert_eq!(
            core.queue_constrained_data(
                &[0x75; 32],
                TlsOutputConstraintV1::new(move || {
                    core::hint::black_box(&witness);
                    panic!("a full queue must not invoke the incoming restriction")
                }),
            ),
            Ok(TlsQueueResultV1::Backpressure)
        );
        assert_eq!(refused_drops.get(), 1);
        assert_eq!(drops.get(), 0);
        assert_eq!(calls.get(), 1);
        assert_eq!(
            core.state.as_ref().unwrap().data.queue[0].deadline,
            original
        );
        core.close();
        assert_eq!(drops.get(), 1);
        assert_eq!(peer_read(&gui), Ok(0));
        gui.close();
    }

    #[test]
    fn constrained_success_delivers_exact_maximum_once_and_releases_guard() {
        for sealed in [false, true] {
            let (mut gui, mut core) = paired();
            rustix::pipe::fcntl_setpipe_size(&core.state.as_ref().unwrap().data.ends.output, 4096)
                .unwrap();
            let data = vec![0x86; 65_536];
            let calls = Rc::new(Cell::new(0));
            let drops = Rc::new(Cell::new(0));
            core.queue_constrained_data(
                &data,
                restriction(Rc::new(Cell::new(true)), calls.clone(), drops.clone()),
            )
            .unwrap();
            let original = core.state.as_ref().unwrap().data.queue[0].deadline;
            if sealed {
                core.begin_output_retirement().unwrap();
            }
            let started = std::time::Instant::now();
            let mut received = false;
            for _ in 0..512 {
                assert!(started.elapsed() < Duration::from_secs(4));
                drive(&mut core, sealed).unwrap();
                if let Some(record) = core.state.as_ref().unwrap().data.queue.front() {
                    assert_eq!(record.deadline, original);
                    assert_eq!(drops.get(), 0);
                }
                gui.poll_once().unwrap();
                if let Some(record) = gui.take_application(TlsLaneV1::Data).unwrap() {
                    assert!(!received, "constrained output was duplicated");
                    same(record.as_bytes(), &data);
                    received = true;
                }
                if received && drops.get() == 1 {
                    break;
                }
            }
            assert!(received);
            assert_eq!(drops.get(), 1);
            assert!(
                calls.get() > 16,
                "partial writes did not retain their checks"
            );
            let after = calls.get();
            for _ in 0..3 {
                drive(&mut core, sealed).unwrap();
                gui.poll_once().unwrap();
                assert!(gui.take_application(TlsLaneV1::Data).unwrap().is_none());
            }
            assert_eq!(calls.get(), after);
            core.close();
            gui.close();
        }
    }

    #[test]
    fn constraint_cannot_bypass_transport_flags_changed_inside_prewrite_check() {
        for sealed in [false, true] {
            let (mut gui, mut core) = paired();
            let alias =
                fcntl_dupfd_cloexec(&core.state.as_ref().unwrap().data.ends.output, 3).unwrap();
            let mut calls = 0;
            core.queue_constrained_data(
                &[0x97; 32],
                TlsOutputConstraintV1::new(move || {
                    calls += 1;
                    if calls == 3 {
                        let flags = fcntl_getfl(&alias).unwrap();
                        fcntl_setfl(&alias, flags & !OFlags::NONBLOCK).unwrap();
                    }
                    Ok(())
                }),
            )
            .unwrap();
            if sealed {
                core.begin_output_retirement().unwrap();
            }
            assert_eq!(drive(&mut core, sealed), Err(TlsChannelErrorV1));
            assert_guard_closed(&mut core);
            assert_eq!(peer_read(&gui), Ok(0));
            gui.close();
        }
    }

    #[test]
    fn constraint_cannot_renew_queue_expiry_during_output_callbacks() {
        for sealed in [false, true] {
            for expiry_check in 2..=4 {
                let (mut gui, mut core) = paired();
                let calls = Rc::new(Cell::new(0));
                let checked = calls.clone();
                let until = Rc::new(Cell::new(0_u64));
                let captured = until.clone();
                let mut clock = OwnerClock::new().unwrap();
                core.queue_constrained_data(
                    &[0xa8; 32],
                    TlsOutputConstraintV1::new(move || {
                        checked.set(checked.get() + 1);
                        if checked.get() == expiry_check {
                            while clock.read().unwrap() < captured.get() {
                                std::thread::yield_now();
                            }
                        }
                        Ok(())
                    }),
                )
                .unwrap();
                if sealed {
                    core.begin_output_retirement().unwrap();
                }
                let state = core.state.as_mut().unwrap();
                // Shorten only this private fixture's real BOOTTIME fence. Never
                // alter system time or reset a production owner to synthetic time.
                let expiry = state.clock.read().unwrap() + SECOND_NS / 4;
                state.data.queue[0].deadline = expiry;
                until.set(expiry);
                assert_eq!(drive(&mut core, sealed), Err(TlsChannelErrorV1));
                assert_eq!(calls.get(), expiry_check);
                assert_guard_closed(&mut core);
                if expiry_check == 4 {
                    assert!(peer_read(&gui).unwrap() > 0);
                }
                assert_eq!(peer_read(&gui), Ok(0));
                gui.close();
            }
        }
    }

    #[test]
    fn queued_weak_constraint_does_not_keep_its_scope_alive() {
        let (mut gui, mut core) = paired();
        let scope = Rc::new(());
        let weak = Rc::downgrade(&scope);
        core.queue_constrained_data(
            &[0xda; 32],
            TlsOutputConstraintV1::new(move || weak.upgrade().map(|_| ()).ok_or(TlsChannelErrorV1)),
        )
        .unwrap();
        assert_eq!(Rc::strong_count(&scope), 1);
        drop(scope);
        assert_eq!(core.poll_once(), Err(TlsChannelErrorV1));
        assert_guard_closed(&mut core);
        assert_eq!(peer_read(&gui), Ok(0));
        gui.close();
    }

    #[test]
    fn invalid_or_closed_owner_never_calls_incoming_constraint() {
        for mode in 0..3 {
            let (mut owner, peers) = unpaired_owner();
            if mode == 1 {
                owner.close();
            }
            let drops = Rc::new(Cell::new(0));
            let witness = DropWitness(drops.clone());
            let body = if mode == 2 { &[][..] } else { &[0xb9][..] };
            assert!(
                owner
                    .queue_constrained_data(
                        body,
                        TlsOutputConstraintV1::new(move || {
                            core::hint::black_box(&witness);
                            panic!("invalid transport must refuse before calling constraint")
                        }),
                    )
                    .is_err()
            );
            assert_eq!(drops.get(), 1);
            assert_guard_closed(&mut owner);
            assert_peer_ends_closed(&peers);
        }
    }

    #[test]
    fn constraint_debug_never_discloses_captured_state() {
        let private = [0xca; 32];
        let constraint = TlsOutputConstraintV1::new(move || {
            core::hint::black_box(&private);
            Ok(())
        });
        assert_eq!(
            format!("{constraint:?}"),
            "TlsOutputConstraintV1([redacted])"
        );
    }
}

mod output_retirement {
    //! Actual owned pipes and synthetic opaque records, not detach/receipt authority.
    use super::*;
    use rustix::fd::AsFd;

    fn paired() -> (LinuxPipeOwnerV1, LinuxPipeOwnerV1) {
        let (mut gui, mut core) = paired_owners();
        for _ in 0..64 {
            gui.poll_once().unwrap();
            core.poll_once().unwrap();
            if [TlsLaneV1::Control, TlsLaneV1::Data]
                .into_iter()
                .all(|lane| gui.is_output_idle(lane).unwrap() && core.is_output_idle(lane).unwrap())
            {
                return (gui, core);
            }
        }
        panic!("paired fixture output did not settle");
    }

    fn queue(owner: &mut LinuxPipeOwnerV1, lane: TlsLaneV1, bytes: &[u8]) {
        assert_eq!(
            match lane {
                TlsLaneV1::Control => owner.queue_control(bytes),
                TlsLaneV1::Data => owner.queue_data(bytes),
            },
            Ok(TlsQueueResultV1::Queued)
        );
    }

    #[test]
    fn operation_guard_retired_precheck_failure_never_enters_callback() {
        let (mut gui, mut core) = paired();
        core.begin_output_retirement().unwrap();
        core.state.as_mut().unwrap().clock.fail_next = true;
        let mut called = false;
        let result = core.run_output_retirement(|_| {
            called = true;
            Ok(())
        });
        assert_eq!(result, Err(TlsChannelErrorV1));
        assert!(!called);
        assert_guard_closed(&mut core);
        assert!(gui.poll_once().is_err());
        assert!(gui.is_closed());
    }

    #[test]
    fn operation_guard_retired_callback_error_and_unwind_close_owner() {
        for unwind in [false, true] {
            let (mut gui, mut core) = paired();
            core.begin_output_retirement().unwrap();
            let mut called = false;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                core.run_output_retirement(|_| -> Result<(), TlsChannelErrorV1> {
                    called = true;
                    assert!(!unwind, "synthetic retired operation callback unwind");
                    Err(TlsChannelErrorV1)
                })
            }));
            assert!(called);
            if unwind {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), Err(TlsChannelErrorV1));
            }
            assert_guard_closed(&mut core);
            assert!(gui.poll_once().is_err());
            assert!(gui.is_closed());
        }
    }

    #[test]
    fn operation_guard_retired_successful_callback_cannot_escape_postcheck_clock_failure() {
        let (mut gui, mut core) = paired();
        core.begin_output_retirement().unwrap();
        let mut called = false;
        let result = core.run_output_retirement(|state| {
            called = true;
            state.clock.fail_next = true;
            Ok(0x6b_u8)
        });
        assert!(called);
        assert_eq!(result, Err(TlsChannelErrorV1));
        assert_guard_closed(&mut core);
        assert!(gui.poll_once().is_err());
        assert!(gui.is_closed());
    }

    #[test]
    fn operation_guard_retired_postcheck_refuses_each_changed_descriptor() {
        for index in 0..4 {
            let (mut gui, mut core) = paired();
            core.begin_output_retirement().unwrap();
            let mut called = false;
            let result = core.run_output_retirement(|state| {
                called = true;
                let fd = match index {
                    0 => &state.control.ends.input,
                    1 => &state.control.ends.output,
                    2 => &state.data.ends.input,
                    _ => &state.data.ends.output,
                };
                // Alter only this fixture's owned open file description.
                // No I/O is attempted after removing its required nonblocking flag.
                let flags = fcntl_getfl(fd).unwrap();
                fcntl_setfl(fd, flags & !OFlags::NONBLOCK).unwrap();
                Ok(17_u8)
            });
            assert!(called);
            assert_eq!(result, Err(TlsChannelErrorV1));
            assert_guard_closed(&mut core);
            assert!(gui.poll_once().is_err());
            assert!(gui.is_closed());
        }
    }

    #[test]
    fn operation_guard_retired_success_keeps_inline_buffers_in_place_and_original_deadline() {
        let (mut gui, mut core) = paired();
        core.begin_output_retirement().unwrap();
        let before = inline_buffer_addresses(core.state.as_ref().unwrap());
        let deadline = core.state.as_ref().unwrap().output_retirement_deadline;
        assert!(deadline.is_some());
        assert_eq!(
            core.run_output_retirement(|state| {
                assert!(inline_buffer_addresses(state).eq(&before));
                assert_eq!(state.output_retirement_deadline, deadline);
                assert!(state.ready());
                Ok(0x6c_u8)
            }),
            Ok(0x6c)
        );
        assert!(inline_buffer_addresses(core.state.as_ref().unwrap()).eq(&before));
        assert_eq!(
            core.state.as_ref().unwrap().output_retirement_deadline,
            deadline
        );
        assert!(core.state.as_ref().unwrap().ready());
        assert_eq!(core.check_output_retirement(), Ok(()));
        assert!(!core.is_closed());
        core.close();
        assert!(gui.poll_once().is_err());
        assert!(gui.is_closed());
    }

    #[test]
    fn fully_written_record_remains_locally_drained_after_peer_closes() {
        for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
            let (mut gui, mut core) = paired();
            let body = [0x4b; 64]; // Opaque stand-in, not a semantic receipt.
            queue(&mut core, lane, &body);
            core.begin_output_retirement().unwrap();
            let began = std::time::Instant::now();
            let mut delivered = false;
            for _ in 0..8192 {
                assert!(began.elapsed() < Duration::from_secs(4));
                core.poll_output_retirement().unwrap();
                gui.poll_once().unwrap();
                if let Some(record) = gui.take_application(lane).unwrap() {
                    same(record.as_bytes(), &body);
                    delivered = true;
                    break;
                }
                std::thread::yield_now();
            }
            assert!(delivered, "peer never decrypted the complete final record");
            gui.close();
            // Peer closure supplies no success authority: exact plaintext was
            // checked above, while this predicate describes local output only.
            for _ in 0..3 {
                assert_eq!(core.check_output_retirement(), Ok(()));
                assert_eq!(core.poll_output_retirement(), Ok(true));
                assert!(!core.is_closed());
            }
            core.close();
        }
    }

    #[test]
    fn pending_output_reader_loss_refuses_instead_of_reporting_drained() {
        for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
            let (mut gui, mut core) = paired();
            queue(&mut core, lane, &[0x5c; 64]);
            core.begin_output_retirement().unwrap();
            assert!(!core.state.as_mut().unwrap().lane(lane).queue.is_empty());
            gui.close();
            assert!(core.poll_output_retirement().is_err());
            assert!(core.is_closed());
            assert!(core.check_output_retirement().is_err());
            assert!(core.poll_output_retirement().is_err());
        }
    }

    #[test]
    fn retirement_never_reads_new_input_or_ingests_malformed_ciphertext() {
        let (mut gui, mut core) = paired();
        core.begin_output_retirement().unwrap();
        let control = [0x17, 0x03, 0x03, 0x00, 0x01, 0xfe];
        let data = [0x17, 0x03, 0x03, 0x00, 0x01, 0xfd];
        // Private fixture writes deliberately invalid ciphertext into actual
        // owned peer pipes AFTER sealing. Retirement must never read it.
        assert_eq!(
            write(&gui.state.as_ref().unwrap().control.ends.output, &control),
            Ok(control.len())
        );
        assert_eq!(
            write(&gui.state.as_ref().unwrap().data.ends.output, &data),
            Ok(data.len())
        );
        for _ in 0..3 {
            assert_eq!(core.check_output_retirement(), Ok(()));
            assert_eq!(core.poll_output_retirement(), Ok(true));
        }
        let state = core.state.as_ref().unwrap();
        for (lane, expected) in [(&state.control, control), (&state.data, data)] {
            assert!(lane.input.empty());
            assert!(!lane.outer_record.pending());
            assert_eq!(lane.incoming_deadline, None);
            let mut bytes = [0; 6];
            assert_eq!(read(&lane.ends.input, &mut bytes), Ok(bytes.len()));
            same(&bytes, &expected);
            assert_eq!(read(&lane.ends.input, &mut bytes), Err(Errno::AGAIN));
        }
        core.close();
        gui.close();
    }

    #[test]
    fn already_buffered_malformed_inner_frame_is_not_processed_during_retirement() {
        for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
            for retiring in [false, true] {
                let (mut gui, mut core) = paired();
                core.state
                    .as_mut()
                    .unwrap()
                    .tls
                    .test_fixture_raw_plaintext(lane, &[0, 0, 0, 2, 0x71, 0x72, 0, 0, 0, 0]);
                for _ in 0..64 {
                    core.poll_once().unwrap();
                    gui.poll_once().unwrap();
                    if held(&mut gui, lane) {
                        break;
                    }
                }
                assert!(held(&mut gui, lane));
                gui.queue_control(&[0x83; 32]).unwrap();
                if retiring {
                    gui.begin_output_retirement().unwrap();
                }
                // Private fault seam: remove the held valid first record without
                // an owner's post-read fence, exposing the already-buffered
                // malformed next prefix. No public raw-input API is introduced.
                let first = gui
                    .state
                    .as_mut()
                    .unwrap()
                    .tls
                    .take_application(lane)
                    .unwrap()
                    .unwrap();
                same(first.as_bytes(), &[0x71, 0x72]);
                drop(first);
                if retiring {
                    for _ in 0..3 {
                        assert_eq!(gui.check_output_retirement(), Ok(()));
                        assert_eq!(gui.poll_output_retirement(), Ok(true));
                    }
                    // The same malformed buffered prefix still fails when this
                    // private control deliberately invokes the ordinary parser.
                    assert!(
                        gui.state
                            .as_mut()
                            .unwrap()
                            .tls
                            .owner_progress(lane)
                            .is_err()
                    );
                    gui.close();
                } else {
                    assert!(gui.poll_once().is_err());
                    assert!(gui.is_closed());
                }
                core.close();
            }
        }
    }

    #[test]
    fn before_pair_or_already_lost_begin_and_unsealed_checks_refuse() {
        for operation in 0..3 {
            let (mut owner, peers) = unpaired_owner();
            let refused = match operation {
                0 => owner.begin_output_retirement().is_err(),
                1 => owner.check_output_retirement().is_err(),
                2 => owner.poll_output_retirement().is_err(),
                _ => unreachable!(),
            };
            assert!(refused && owner.is_closed());
            assert_peer_ends_closed(&peers);
        }
        let (mut gui, mut core) = paired();
        gui.close();
        assert!(core.begin_output_retirement().is_err());
        assert!(core.is_closed());
        for poll in [false, true] {
            let (mut gui, mut core) = paired();
            assert!(if poll {
                core.poll_output_retirement().is_err()
            } else {
                core.check_output_retirement().is_err()
            });
            assert!(core.is_closed());
            gui.close();
        }
    }

    #[test]
    fn every_ordinary_api_and_second_begin_close_a_sealed_owner() {
        for operation in 0..13 {
            let (mut gui, mut core) = paired();
            core.begin_output_retirement().unwrap();
            let (wake, signal) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
            assert_eq!(write(&signal, &[1]), Ok(1));
            let mut called = false;
            let refused = match operation {
                0 => core.begin_output_retirement().is_err(),
                1 => core.poll_once().is_err(),
                2 => core.wait_once().is_err(),
                3 => core.wait_once_with_wakeup(wake.as_fd()).is_err(),
                4 => core.wait_for_activity_with_wakeup(wake.as_fd()).is_err(),
                5 => core.is_paired().is_err(),
                6 => core.is_output_idle(TlsLaneV1::Control).is_err(),
                7 => core.queue_control(&[1]).is_err(),
                8 => core.queue_reserved_control(&[1]).is_err(),
                9 => core.queue_data(&[1]).is_err(),
                10 => core.take_application(TlsLaneV1::Control).is_err(),
                11 => core.take_application(TlsLaneV1::Data).is_err(),
                12 => core
                    .with_application(TlsLaneV1::Control, |_, _| {
                        called = true;
                        Ok(())
                    })
                    .is_err(),
                _ => unreachable!(),
            };
            assert!(refused, "ordinary API resumed sealed ownership");
            assert!(!called && core.is_closed());
            assert!(core.check_output_retirement().is_err());
            assert!(core.poll_output_retirement().is_err());
            gui.close();
        }
    }

    #[test]
    fn check_only_preserves_queued_output_without_writing_or_starting_it() {
        let (mut gui, mut core) = paired();
        core.queue_control(&[0x68; 32]).unwrap();
        core.queue_data(&[0x79; 32]).unwrap();
        let original = (
            core.state.as_ref().unwrap().control.queue[0].deadline,
            core.state.as_ref().unwrap().data.queue[0].deadline,
        );
        core.begin_output_retirement().unwrap();
        for _ in 0..3 {
            core.check_output_retirement().unwrap();
            let state = core.state.as_ref().unwrap();
            for lane in [&state.control, &state.data] {
                assert_eq!(lane.queue.len(), 1);
                assert!(!lane.front_started && lane.output.empty());
            }
            assert_eq!(state.control.queue[0].deadline, original.0);
            assert_eq!(state.data.queue[0].deadline, original.1);
            gui.poll_once().unwrap();
            assert!(gui.take_application(TlsLaneV1::Control).unwrap().is_none());
            assert!(gui.take_application(TlsLaneV1::Data).unwrap().is_none());
        }
        core.close();
        gui.close();
    }

    #[test]
    fn blocked_data_retains_exact_output_then_drains_after_input_writers_close() {
        let (mut gui, mut core) = paired();
        // Only this newly owned fixture pipe is resized, before any application
        // output. No ambient descriptor or process signal policy is changed.
        assert_eq!(
            rustix::pipe::fcntl_setpipe_size(&core.state.as_ref().unwrap().data.ends.output, 4096),
            Ok(4096)
        );
        let control = [0x8a; 32];
        let data = vec![0x9b; 65_536];
        core.queue_control(&control).unwrap();
        core.queue_data(&data).unwrap();
        let original = core.state.as_ref().unwrap().data.queue[0].deadline;
        core.begin_output_retirement().unwrap();
        assert_eq!(core.poll_output_retirement(), Ok(false));
        assert_eq!(core.poll_output_retirement(), Ok(false));
        let selected = &core.state.as_ref().unwrap().data;
        assert!(!selected.output.empty());
        assert_eq!(
            write(&selected.ends.output, selected.output.remaining()),
            Err(Errno::AGAIN),
            "test did not reach actual pipe backpressure"
        );
        let retained = selected.output.remaining().to_vec();
        let wire = selected.wire_deadline;
        for _ in 0..3 {
            core.check_output_retirement().unwrap();
            assert_eq!(core.poll_output_retirement(), Ok(false));
            let selected = &core.state.as_ref().unwrap().data;
            same(selected.output.remaining(), &retained);
            assert_eq!(selected.queue[0].deadline, original);
            assert_eq!(selected.wire_deadline, wire);
        }

        // Private fixture decomposition closes ONLY the peer's sending ends.
        // Real authenticated TLS and both receiving ends remain owned for exact
        // recovery; there is no public protocol/descriptor extraction API.
        let OwnerState {
            mut tls,
            control: control_lane,
            data: data_lane,
            ..
        } = gui.state.take().unwrap();
        drop(control_lane.ends.output);
        drop(data_lane.ends.output);
        let inputs = [control_lane.ends.input, data_lane.ends.input];
        let began = std::time::Instant::now();
        let mut seen = [false; 2];
        let mut pending = [PendingBytes::default(), PendingBytes::default()];
        let mut drained = false;
        for _ in 0..8192 {
            assert!(began.elapsed() < Duration::from_secs(4));
            drained = core.poll_output_retirement().unwrap();
            for (index, lane) in [TlsLaneV1::Control, TlsLaneV1::Data]
                .into_iter()
                .enumerate()
            {
                let input = &mut pending[index];
                if input.empty() {
                    match read(&inputs[index], &mut *input.bytes) {
                        Ok(0) => panic!("retiring owner closed before local completion"),
                        Ok(count) => input.used = count,
                        Err(Errno::AGAIN | Errno::INTR) => (),
                        Err(error) => panic!("private peer read failed: {error}"),
                    }
                }
                if !input.empty() {
                    let used = tls.ingest_tls(lane, input.remaining()).unwrap();
                    input.advance(used).unwrap();
                }
                if let Some(record) = tls.take_application(lane).unwrap() {
                    assert!(!seen[index], "retirement duplicated a record");
                    same(record.as_bytes(), if index == 0 { &control } else { &data });
                    seen[index] = true;
                }
            }
            if drained && seen == [true; 2] {
                break;
            }
            std::thread::yield_now();
        }
        assert!(drained && seen == [true; 2]);
        drop(inputs);
        assert_eq!(core.poll_output_retirement(), Ok(true));
        core.close();
    }

    #[test]
    fn partially_written_data_reader_loss_is_not_promoted_to_full_drain() {
        let (mut gui, mut core) = paired();
        rustix::pipe::fcntl_setpipe_size(&core.state.as_ref().unwrap().data.ends.output, 4096)
            .unwrap();
        core.queue_data(&vec![0xac; 65_536]).unwrap();
        core.begin_output_retirement().unwrap();
        assert_eq!(core.poll_output_retirement(), Ok(false));
        let state = core.state.as_mut().unwrap();
        assert!(state.data.front_started);
        assert!(
            state
                .tls
                .owner_progress(TlsLaneV1::Data)
                .unwrap()
                .output_bytes
                > 0
        );
        gui.close();
        assert!(core.poll_output_retirement().is_err());
        assert!(core.is_closed());
    }

    #[test]
    fn queued_wire_and_retained_input_deadlines_survive_sealing_and_expire_closed() {
        for fault in 0..3 {
            let (mut gui, mut core) = paired();
            deliver_control(&mut gui, &mut core);
            // Move an actual inbound record from GUI to core as well.
            gui.take_application(TlsLaneV1::Control).unwrap().unwrap();
            gui.queue_control(&[0xbd; 32]).unwrap();
            for _ in 0..64 {
                gui.poll_once().unwrap();
                core.poll_once().unwrap();
                if held(&mut core, TlsLaneV1::Control) {
                    break;
                }
            }
            assert!(held(&mut core, TlsLaneV1::Control));
            core.queue_data(&vec![0xce; 65_536]).unwrap();
            core.poll_once().unwrap();
            let before = {
                let state = core.state.as_ref().unwrap();
                (
                    state.data.queue[0].deadline,
                    state.data.wire_deadline,
                    state.control.incoming_deadline,
                )
            };
            assert!(before.1.is_some() && before.2.is_some());
            core.begin_output_retirement().unwrap();
            let state = core.state.as_mut().unwrap();
            assert_eq!(state.data.queue[0].deadline, before.0);
            assert_eq!(state.data.wire_deadline, before.1);
            assert_eq!(state.control.incoming_deadline, before.2);
            // Private exact-expiry fault, not a clock/admission public API.
            let now = state.clock.read().unwrap();
            match fault {
                0 => state.data.queue[0].deadline = now,
                1 => state.data.wire_deadline = Some(now),
                2 => state.control.incoming_deadline = Some(now),
                _ => unreachable!(),
            }
            assert!(core.check_output_retirement().is_err());
            assert!(core.is_closed());
            gui.close();
        }
    }

    #[test]
    fn post_write_retained_queue_and_wire_fences_outlive_removed_fields() {
        for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
            for wire in [false, true] {
                let (mut gui, mut core) = paired();
                queue(&mut core, lane, &[0xda; 32]);
                core.begin_output_retirement().unwrap();
                let cap = core
                    .state
                    .as_ref()
                    .unwrap()
                    .output_retirement_deadline
                    .unwrap();
                let result = core.run_output_retirement(|state| {
                    // Private in-function cut: model the earlier queue/wire
                    // deadline reaching expiry while the final write finishes.
                    // This does not claim a scheduler pause or an actual late write.
                    let expired = state.clock.read().unwrap();
                    assert!(expired < cap);
                    if wire {
                        state.lane(lane).wire_deadline = Some(expired);
                    } else {
                        state.lane(lane).queue[0].deadline = expired;
                    }
                    let retained = state.deadline().unwrap();
                    assert_eq!(retained, expired);
                    // Model exactly the fields cleared by full-write retirement.
                    let selected = state.lane(lane);
                    selected.queue.pop_front().unwrap();
                    selected.front_started = false;
                    selected.wire_deadline = None;
                    assert!(selected.output.empty());
                    assert_eq!(state.deadline(), Some(cap));
                    assert!(state.check_now().unwrap() < cap);
                    state.check_retired_output_deadline(retained)
                });
                assert!(result.is_err());
                assert!(core.is_closed());
                gui.close();
            }
        }
    }

    #[test]
    fn post_write_future_retained_fence_succeeds_without_renewing_the_cap() {
        let (mut gui, mut core) = paired();
        core.begin_output_retirement().unwrap();
        let cap = core
            .state
            .as_ref()
            .unwrap()
            .output_retirement_deadline
            .unwrap();
        assert_eq!(
            core.run_output_retirement(|state| {
                let future = state.clock.read().unwrap().checked_add(SECOND_NS).unwrap();
                assert!(future < cap);
                state.check_retired_output_deadline(future)
            }),
            Ok(())
        );
        assert_eq!(
            core.state.as_ref().unwrap().output_retirement_deadline,
            Some(cap)
        );
        assert!(!core.is_closed());
        core.close();
        gui.close();
    }

    #[test]
    fn post_write_future_fence_does_not_hide_an_expired_current_deadline() {
        for wire in [false, true] {
            let (mut gui, mut core) = paired();
            core.queue_control(&[0xeb; 32]).unwrap();
            core.begin_output_retirement().unwrap();
            let result = core.run_output_retirement(|state| {
                let future = state.output_retirement_deadline.unwrap();
                let expired = state.clock.read().unwrap();
                assert!(expired < future);
                if wire {
                    state.control.wire_deadline = Some(expired);
                } else {
                    state.control.queue[0].deadline = expired;
                }
                // Unlike the removal cut, this earlier deadline remains in the
                // owner. A future retained fence cannot bypass normal validation.
                state.check_retired_output_deadline(future)
            });
            assert!(result.is_err());
            assert!(core.is_closed());
            gui.close();
        }
    }

    #[test]
    fn retirement_has_an_actual_fixed_five_second_cap_even_after_drain() {
        let (mut gui, mut core) = paired();
        let before = core.state.as_mut().unwrap().clock.read().unwrap();
        core.begin_output_retirement().unwrap();
        let after = core.state.as_mut().unwrap().clock.read().unwrap();
        let deadline = core
            .state
            .as_ref()
            .unwrap()
            .output_retirement_deadline
            .unwrap();
        assert_eq!(DEADLINE_NS, 5_000_000_000);
        assert!(deadline >= before.checked_add(DEADLINE_NS).unwrap());
        assert!(deadline <= after.checked_add(DEADLINE_NS).unwrap());
        gui.close();
        for _ in 0..3 {
            assert_eq!(core.check_output_retirement(), Ok(()));
            assert_eq!(core.poll_output_retirement(), Ok(true));
            assert_eq!(
                core.state.as_ref().unwrap().output_retirement_deadline,
                Some(deadline)
            );
        }
        let now = core.state.as_mut().unwrap().clock.read().unwrap();
        let remaining = deadline.checked_sub(now).unwrap();
        assert!(remaining <= DEADLINE_NS);
        std::thread::sleep(Duration::from_nanos(remaining + 1_000_000));
        assert!(core.check_output_retirement().is_err());
        assert!(core.is_closed());
    }
}

#[test]
fn retained_deadline_never_renews_and_exact_expiry_refuses_unchanged() {
    let mut deadline = None;
    maintain_deadline(&mut deadline, true, 17).unwrap();
    let original = Some(17 + DEADLINE_NS);
    assert_eq!(deadline, original);
    for now in [17, 18, 17 + DEADLINE_NS - 1] {
        maintain_deadline(&mut deadline, true, now).unwrap();
        assert_eq!(deadline, original);
    }
    for now in [17 + DEADLINE_NS, 18 + DEADLINE_NS] {
        assert!(maintain_deadline(&mut deadline, true, now).is_err());
        assert_eq!(deadline, original);
    }
}

#[test]
fn empty_retention_retires_deadline_and_overflow_does_not_install_one() {
    let mut deadline = Some(100);
    maintain_deadline(&mut deadline, false, 99).unwrap();
    assert_eq!(deadline, None);
    maintain_deadline(&mut deadline, true, 101).unwrap();
    assert_eq!(deadline, Some(101 + DEADLINE_NS));
    assert_eq!(new_deadline(u64::MAX - DEADLINE_NS), Ok(u64::MAX));
    for now in [u64::MAX - DEADLINE_NS + 1, u64::MAX] {
        let mut empty = None;
        assert!(maintain_deadline(&mut empty, true, now).is_err());
        assert_eq!(empty, None);
        assert!(new_deadline(now).is_err());
    }
}

#[test]
fn nanosecond_conversion_preserves_boundaries_and_refuses_malformed_values() {
    for value in [0, 1, SECOND_NS - 1, SECOND_NS, u64::MAX] {
        let converted = ns_timespec(value).unwrap();
        assert_eq!(clock::timespec_ns(converted), Ok(value));
    }
    for value in [
        Timespec {
            tv_sec: -1,
            tv_nsec: 0,
        },
        Timespec {
            tv_sec: 0,
            tv_nsec: -1,
        },
        Timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000_000,
        },
        Timespec {
            tv_sec: i64::MAX,
            tv_nsec: 0,
        },
        Timespec {
            tv_sec: i64::try_from(u64::MAX / SECOND_NS).unwrap(),
            tv_nsec: i64::try_from(u64::MAX % SECOND_NS + 1).unwrap(),
        },
    ] {
        assert!(clock::timespec_ns(value).is_err());
    }
}

#[test]
fn pending_bytes_advance_zeroizes_only_consumed_prefix_and_resets_when_empty() {
    let mut pending = PendingBytes::default();
    assert!(pending.empty());
    pending.bytes.fill(0xa5);
    pending.used = CHUNK;
    pending.advance(0).unwrap();
    assert_eq!(pending.remaining().len(), CHUNK);
    pending.advance(3).unwrap();
    same(&pending.bytes[..3], &[0; 3]);
    assert!(pending.remaining().iter().all(|byte| *byte == 0xa5));
    assert_eq!(pending.remaining().len(), CHUNK - 3);
    pending.advance(CHUNK - 3).unwrap();
    assert!(pending.empty() && pending.remaining().is_empty());
    assert_eq!((pending.used, pending.offset), (0, 0));
    assert!(pending.bytes.iter().all(|byte| *byte == 0));
    pending.bytes[..2].copy_from_slice(&[7, 8]);
    pending.used = 2;
    pending.advance(2).unwrap();
    assert!(pending.bytes.iter().all(|byte| *byte == 0));
}

#[test]
fn pending_bytes_overadvance_is_atomic() {
    let mut pending = PendingBytes::default();
    pending.bytes[..4].copy_from_slice(&[1, 2, 3, 4]);
    pending.used = 4;
    pending.advance(1).unwrap();
    for count in [4, usize::MAX] {
        assert!(pending.advance(count).is_err());
        assert_eq!((pending.used, pending.offset), (4, 1));
        same(&pending.bytes[..4], &[0, 2, 3, 4]);
    }
}

#[test]
fn outer_record_all_prefix_and_body_splits_remain_pending_until_complete() {
    let record = [0x17, 3, 3, 0, 6, 1, 2, 3, 4, 5, 6];
    for split in 0..=record.len() {
        let mut observer = OuterRecord::default();
        observer.observe(&record[..split]);
        assert_eq!(observer.pending(), split != 0 && split != record.len());
        observer.observe(&[]);
        assert_eq!(observer.pending(), split != 0 && split != record.len());
        observer.observe(&record[split..]);
        assert!(!observer.pending());
        assert_eq!((observer.header_used, observer.remaining), (0, 0));
        same(&observer.header, &[0; 5]);
    }
}

#[test]
fn outer_record_coalescing_preserves_next_partial_header_and_body() {
    let first = [0x17, 3, 3, 0, 2, 8, 9];
    let second = [0x17, 3, 3, 0, 3, 5, 6, 7];
    let combined = [first.as_slice(), second.as_slice()].concat();
    for split in 1..combined.len() {
        let mut observer = OuterRecord::default();
        observer.observe(&combined[..split]);
        assert_eq!(observer.pending(), split != first.len());
        observer.observe(&combined[split..]);
        assert!(!observer.pending());
    }
    for chunk in 1..=combined.len() {
        let mut observer = OuterRecord::default();
        for fragment in combined.chunks(chunk) {
            observer.observe(fragment);
        }
        assert!(!observer.pending());
    }
}

#[test]
fn outer_record_maximum_counter_and_zero_length_are_nonallocating_observations() {
    let mut observer = OuterRecord::default();
    observer.observe(&[0x17, 3, 3, 0xff, 0xff]);
    assert_eq!(observer.remaining, 65_535);
    let body = [0; 4096];
    for _ in 0..15 {
        observer.observe(&body);
    }
    assert_eq!(observer.remaining, 4095);
    assert!(observer.pending());
    observer.observe(&body[..4094]);
    assert_eq!(observer.remaining, 1);
    observer.observe(&body[..1]);
    assert!(!observer.pending());
    // This helper deliberately does not decide whether such TLS is valid.
    observer.observe(&[0, 0, 0, 0, 0, 0x17, 3]);
    assert!(observer.pending());
    assert_eq!(observer.header_used, 2);
}

#[test]
fn sigign_parser_checks_exact_field_and_bit_without_changing_signal_policy() {
    for status in [
        b"SigIgn:\t0000000000001000\n".as_slice(),
        b"Name:\tfixture\nSigIgn:\tFFFFFFFFFFFFFFFF\nState:\tS\n".as_slice(),
        b"SigIgn:\t0000000000001000".as_slice(),
    ] {
        assert!(sigpipe_ignored(status).is_ok());
    }
    for status in [
        b"".as_slice(),
        b"SigIgn:\t0000000000000000\n".as_slice(),
        b"SigIgn:\t0000000000000800\n".as_slice(),
        b"SigIgn:\t0000000000002000\n".as_slice(),
        b" SigIgn:\t0000000000001000\n".as_slice(),
        b"SigIgn: 0000000000001000\n".as_slice(),
        b"SigIgn:\t000000000000100\n".as_slice(),
        b"SigIgn:\t00000000000001000\n".as_slice(),
        b"SigIgn:\t0000000000001000\r\n".as_slice(),
        b"SigIgn:\t000000000000100g\n".as_slice(),
        b"SigIgn:\t000000000000100\xff\n".as_slice(),
        b"SigIgn:\t0000000000001000\nSigIgn:\t0000000000001000\n".as_slice(),
        b"SigIgn:\t0000000000001000\nSigIgn: 0000000000001000\n".as_slice(),
        b"SigIgn: 0000000000001000\nSigIgn:\t0000000000001000\n".as_slice(),
        b"SigIgn:\t0000000000001000\nSigIgn:\t 0000000000001000\n".as_slice(),
        b"SigIgn:\t 0000000000001000\nSigIgn:\t0000000000001000\n".as_slice(),
    ] {
        assert!(
            sigpipe_ignored(status).is_err(),
            "signal parser accepted malformed fixture"
        );
    }
}

#[test]
fn four_distinct_pipe_endpoints_are_adopted_and_owned_until_drop() {
    let (descriptors, peers) = endpoints();
    descriptors.control.validate().unwrap();
    descriptors.data.validate().unwrap();
    assert_eq!(
        format!("{descriptors:?}"),
        "LinuxPipeDescriptorsV1([redacted])"
    );
    drop(descriptors);
    assert_peer_ends_closed(&peers);
}

#[test]
fn descriptor_access_direction_mismatch_refuses_and_consumes_every_endpoint() {
    for (first, second) in [(0, 1), (2, 3), (0, 3)] {
        let (mut ends, peers) = raw_endpoints();
        ends.swap(first, second);
        assert!(adopt(ends).is_err());
        assert_peer_ends_closed(&peers);
    }
}

#[test]
fn descriptor_nonfifo_shape_refuses_even_with_valid_flags_and_access() {
    for index in 0..4 {
        let (mut ends, peers) = raw_endpoints();
        let access = if index % 2 == 0 {
            OFlags::RDONLY
        } else {
            OFlags::WRONLY
        };
        let not_pipe = open(
            c"/dev/null",
            access | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        ends[index] = not_pipe;
        assert!(adopt(ends).is_err());
        assert_peer_ends_closed(&peers);
    }
}

#[test]
fn descriptor_missing_nonblock_or_cloexec_refuses_without_repairing_flags() {
    for index in 0..4 {
        for missing_nonblock in [false, true] {
            let (ends, peers) = raw_endpoints();
            let observer = fcntl_dupfd_cloexec(&ends[index], 3).unwrap();
            if missing_nonblock {
                let flags = fcntl_getfl(&ends[index]).unwrap();
                fcntl_setfl(&ends[index], flags & !OFlags::NONBLOCK).unwrap();
            } else {
                fcntl_setfd(&ends[index], FdFlags::empty()).unwrap();
            }
            assert!(adopt(ends).is_err());
            if missing_nonblock {
                assert!(!fcntl_getfl(&observer).unwrap().contains(OFlags::NONBLOCK));
            }
            drop(observer);
            assert_peer_ends_closed(&peers);
        }
    }
}

#[test]
fn same_pipe_identity_is_rejected_for_aliases_and_opposite_ends() {
    for alias_write in [false, true] {
        let (mut ends, peers) = raw_endpoints();
        let (source, target) = if alias_write { (1, 3) } else { (0, 2) };
        ends[target] = fcntl_dupfd_cloexec(&ends[source], 3).unwrap();
        assert!(adopt(ends).is_err());
        assert_peer_ends_closed(&peers);
    }
    let (mut ends, peers) = raw_endpoints();
    // Read and write ends are different fds/access modes but the same pipe.
    ends[1] = fcntl_dupfd_cloexec(&peers[0], 3).unwrap();
    assert!(adopt(ends).is_err());
    assert_peer_ends_closed(&peers);
}

#[test]
fn ordinary_reservation_and_data_limits_are_independent_and_copy_once() {
    for reserve_first in [false, true] {
        let (mut gui, _core) = paired_owners();
        if reserve_first {
            assert_eq!(
                gui.queue_reserved_control(&[0x91; 1024]),
                Ok(TlsQueueResultV1::Queued)
            );
        }
        let mut body = vec![0xa2; 1024];
        for _ in 0..3 {
            assert_eq!(gui.queue_control(&body), Ok(TlsQueueResultV1::Queued));
        }
        body.fill(0xb3);
        let before: Vec<_> = gui.state.as_ref().unwrap().control.deadlines().collect();
        for _ in 0..3 {
            assert_eq!(gui.queue_control(&body), Ok(TlsQueueResultV1::Backpressure));
        }
        let after: Vec<_> = gui.state.as_ref().unwrap().control.deadlines().collect();
        assert!(before.eq(&after), "queued deadline was renewed");
        if !reserve_first {
            assert_eq!(
                gui.queue_reserved_control(&[0x91; 1024]),
                Ok(TlsQueueResultV1::Queued)
            );
        }
        assert_eq!(
            gui.queue_data(&vec![0xc4; 65_536]),
            Ok(TlsQueueResultV1::Queued)
        );
        assert_eq!(gui.queue_data(&[0xd5]), Ok(TlsQueueResultV1::Backpressure));
        let state = gui.state.as_ref().unwrap();
        assert_eq!(state.control.queue.len(), 4);
        assert_eq!(state.data.queue.len(), 1);
        assert_eq!(
            state
                .control
                .queue
                .iter()
                .filter(|entry| entry.reserved)
                .count(),
            1
        );
        for entry in &state.control.queue {
            let expected = if entry.reserved { 0x91 } else { 0xa2 };
            assert!(entry.body.iter().all(|byte| *byte == expected));
        }
        assert!(gui.is_paired().unwrap());
    }
}

#[test]
fn a_second_reserved_control_fences_both_lanes_and_the_peer_observes_loss() {
    let (mut gui, mut core) = paired_owners();
    gui.queue_data(&[0x31; 32]).unwrap();
    gui.queue_reserved_control(&[0x42; 32]).unwrap();
    assert!(gui.queue_reserved_control(&[0x42; 32]).is_err());
    assert!(gui.is_closed());
    assert!(gui.state.is_none());
    assert!(core.poll_once().is_err());
    assert!(core.is_closed());
}

#[test]
fn retiring_the_first_control_does_not_renew_the_second_queued_deadline() {
    let (mut gui, _core) = paired_owners();
    gui.queue_control(&[0x13; 32]).unwrap();
    gui.queue_control(&[0x24; 32]).unwrap();
    let original = gui.state.as_ref().unwrap().control.queue[1].deadline;
    gui.poll_once().unwrap();
    let selected = &gui.state.as_ref().unwrap().control;
    assert_eq!(selected.queue.len(), 2);
    assert!(selected.front_started);
    assert!(selected.output.empty());
    assert!(
        selected.queue[1].deadline.eq(&original),
        "queued age changed"
    );
    same(&selected.queue[1].body, &[0x24; 32]);
    // Ordinary input/output turns preserve next-turn bookkeeping; only sealed
    // retirement removes its exact front at the same-turn full-write boundary.
    gui.poll_once().unwrap();
    let selected = &gui.state.as_ref().unwrap().control;
    assert_eq!(selected.queue.len(), 1);
    assert_eq!(selected.queue[0].deadline, original);
    same(&selected.queue[0].body, &[0x24; 32]);
    gui.poll_once().unwrap();
    assert!(gui.state.as_ref().unwrap().control.queue.is_empty());
    // Retirement is bounded pipe-write progress, not peer receipt or application.
}

#[test]
fn undrained_data_and_refused_enqueue_preserve_original_queue_and_wire_ages() {
    let (mut gui, _core) = paired_owners();
    gui.queue_data(&vec![0x35; 65_536]).unwrap();
    gui.poll_once().unwrap();
    let original_queue = gui.state.as_ref().unwrap().data.queue[0].deadline;
    let original_wire = gui.state.as_ref().unwrap().data.wire_deadline;
    assert!(original_wire.is_some());
    // Eight turns cannot drain a 64-KiB record through the 4096-byte staging
    // buffer. This checks retained output, not a claim about kernel pipe size.
    for _ in 0..8 {
        gui.poll_once().unwrap();
        assert_eq!(gui.queue_data(&[0x46]), Ok(TlsQueueResultV1::Backpressure));
        let lane = &gui.state.as_ref().unwrap().data;
        assert_eq!(lane.queue.len(), 1);
        assert!(
            lane.queue[0].deadline.eq(&original_queue),
            "queued age changed"
        );
        assert!(lane.wire_deadline.eq(&original_wire), "wire age changed");
    }
}

#[test]
fn tls_hidden_second_record_keeps_receive_epoch_across_first_take_and_expires_closed() {
    for expire_second in [false, true] {
        let (mut gui, mut core) = paired_owners();
        core.queue_control(&[0x57; 32]).unwrap();
        core.queue_control(&[0x68; 32]).unwrap();
        // Write both complete encrypted records before the GUI's next read.
        for _ in 0..3 {
            core.poll_once().unwrap();
        }
        assert!(core.state.as_ref().unwrap().control.queue.is_empty());
        gui.poll_once().unwrap();
        assert!(held(&mut gui, TlsLaneV1::Control));
        let state = gui.state.as_ref().unwrap();
        assert!(state.control.input.empty());
        assert!(!state.control.outer_record.pending());
        let original = state.control.incoming_deadline;
        assert!(original.is_some());
        let first = gui.take_application(TlsLaneV1::Control).unwrap().unwrap();
        same(first.as_bytes(), &[0x57; 32]);
        drop(first);
        // No pipe drive occurred after the first read: the second complete
        // record was retained inside TLS, not received with a fresh epoch.
        assert!(held(&mut gui, TlsLaneV1::Control));
        assert!(
            gui.state
                .as_ref()
                .unwrap()
                .control
                .incoming_deadline
                .eq(&original),
            "taking the first record renewed retained input"
        );
        if expire_second {
            let state = gui.state.as_mut().unwrap();
            // Private exact-expiry cut, not actual elapsed-time/suspend evidence.
            state.control.incoming_deadline = Some(state.clock.read().unwrap());
            assert!(gui.take_application(TlsLaneV1::Control).is_err());
            assert!(gui.is_closed());
            assert!(core.poll_once().is_err());
            assert!(core.is_closed());
        } else {
            let second = gui.take_application(TlsLaneV1::Control).unwrap().unwrap();
            same(second.as_bytes(), &[0x68; 32]);
            assert!(
                gui.state
                    .as_ref()
                    .unwrap()
                    .control
                    .incoming_deadline
                    .is_none()
            );
            assert!(gui.is_paired().unwrap());
        }
    }
}

#[test]
fn a_later_queued_record_expiry_cannot_hide_behind_an_unexpired_front() {
    let (mut gui, mut core) = paired_owners();
    gui.queue_control(&[0x79]).unwrap();
    gui.queue_control(&[0x8a]).unwrap();
    let state = gui.state.as_mut().unwrap();
    let expired = state.clock.read().unwrap();
    assert!(state.control.queue[0].deadline > expired);
    // Adversarial private ordering, not an attainable public clock regression.
    state.control.queue[1].deadline = expired;
    assert!(state.deadline().eq(&Some(expired)));
    assert!(gui.poll_once().is_err());
    assert!(gui.is_closed());
    assert!(core.poll_once().is_err());
    assert!(core.is_closed());
}

#[test]
fn clock_read_failure_closes_every_owned_pipe_without_releasing_a_result() {
    for operation in 0..4 {
        let (mut gui, peers) = unpaired_owner();
        gui.state.as_mut().unwrap().clock.fail_next = true;
        let refused = match operation {
            0 => gui.poll_once().is_err(),
            1 => gui.is_paired().is_err(),
            2 => gui.take_application(TlsLaneV1::Control).is_err(),
            _ => gui.queue_data(&[0x9b]).is_err(),
        };
        assert!(refused);
        assert!(gui.is_closed());
        assert!(gui.state.is_none());
        assert_peer_ends_closed(&peers);
    }
}

#[test]
fn descriptor_flag_change_after_adoption_closes_all_ends_before_work() {
    let (mut gui, peers) = unpaired_owner();
    let fd = &gui.state.as_ref().unwrap().control.ends.input;
    let flags = fcntl_getfl(fd).unwrap();
    fcntl_setfl(fd, flags & !OFlags::NONBLOCK).unwrap();
    assert!(gui.is_paired().is_err());
    assert!(gui.is_closed());
    assert_peer_ends_closed(&peers);
}

#[test]
fn owner_queue_shape_and_pre_pair_refusals_close_without_implicit_pairing() {
    for (lane, reserved, length) in [
        (TlsLaneV1::Control, false, 0),
        (TlsLaneV1::Control, false, 1025),
        (TlsLaneV1::Control, true, 0),
        (TlsLaneV1::Control, true, 1025),
        (TlsLaneV1::Data, false, 0),
        (TlsLaneV1::Data, false, 65_537),
    ] {
        let (mut gui, mut core) = paired_owners();
        let body = vec![0xbd; length];
        let result = match (lane, reserved) {
            (TlsLaneV1::Control, false) => gui.queue_control(&body),
            (TlsLaneV1::Control, true) => gui.queue_reserved_control(&body),
            (TlsLaneV1::Data, _) => gui.queue_data(&body),
        };
        assert!(result.is_err());
        assert!(gui.is_closed());
        assert!(core.poll_once().is_err());
        assert!(core.is_closed());
    }
    let (mut gui, peers) = unpaired_owner();
    assert!(!gui.is_paired().unwrap());
    assert!(gui.queue_control(&[0xce]).is_err());
    assert!(gui.is_closed());
    assert_peer_ends_closed(&peers);
}

#[test]
fn owner_is_thread_bound_nonclone_and_all_diagnostics_are_fixed() {
    macro_rules! assert_absent {
        ($ty:ty, $bound:path) => {{
            trait AmbiguousIfImplemented<A> {
                fn probe() {}
            }
            impl<T> AmbiguousIfImplemented<()> for T {}
            impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
            let _ = <$ty as AmbiguousIfImplemented<_>>::probe;
        }};
    }
    assert_absent!(LinuxPipeOwnerV1, Send);
    assert_absent!(LinuxPipeOwnerV1, Sync);
    assert_absent!(LinuxPipeOwnerV1, Clone);
    assert_absent!(LinuxPipeOwnerV1, Copy);
    assert_absent!(LinuxPipeDescriptorsV1, Clone);
    assert_absent!(LinuxPipeDescriptorsV1, Copy);
    assert_absent!(ApplicationReadFenceV1<'static>, Send);
    assert_absent!(ApplicationReadFenceV1<'static>, Sync);
    assert_absent!(ApplicationReadFenceV1<'static>, Clone);
    assert_absent!(ApplicationReadFenceV1<'static>, Copy);
    let (pipes, peers) = endpoints();
    assert_eq!(format!("{pipes:#?}"), "LinuxPipeDescriptorsV1([redacted])");
    let mut gui = LinuxPipeOwnerV1::gui(material(false), ATTACHMENT, pipes).unwrap();
    assert_eq!(format!("{gui:#?}"), "LinuxPipeOwnerV1([redacted])");
    gui.close();
    gui.close();
    assert_eq!(format!("{gui:?}"), "LinuxPipeOwnerV1([redacted])");
    assert!(gui.is_paired().is_err());
    assert!(gui.poll_once().is_err());
    assert!(gui.wait_once().is_err());
    assert!(gui.queue_control(&[0xac]).is_err());
    assert!(gui.queue_reserved_control(&[0xac]).is_err());
    assert!(gui.queue_data(&[0xac]).is_err());
    assert!(gui.take_application(TlsLaneV1::Data).is_err());
    assert_peer_ends_closed(&peers);
    assert_eq!(format!("{TlsChannelErrorV1:?}"), "TlsChannelErrorV1");
    assert_eq!(
        format!("{TlsChannelErrorV1}"),
        "secure client channel unavailable"
    );
    assert!(std::error::Error::source(&TlsChannelErrorV1).is_none());
}

#[cfg(feature = "linux-display-pipe-owner-v2-evidence")]
mod display_v2 {
    use super::*;
    use rustix::fd::AsFd;
    use std::time::Instant;

    const GRANT: [u8; 32] = [0x42; 32];
    const TRANSCRIPT: [u8; 32] = [0x71; 32];

    fn gui(pipes: LinuxPipeDescriptorsV1) -> LinuxDisplayPipeOwnerV2 {
        LinuxDisplayPipeOwnerV2::gui(material(false), ATTACHMENT, GRANT, TRANSCRIPT, pipes).unwrap()
    }

    fn pair_with_context(
        attachment: [u8; 16],
        grant: [u8; 32],
        transcript: [u8; 32],
        swap_lanes: bool,
    ) -> (LinuxDisplayPipeOwnerV2, LinuxDisplayPipeOwnerV2) {
        let (gui_ends, [co, ci, dout, din]) = raw_endpoints();
        let core_ends = if swap_lanes {
            [din, dout, ci, co]
        } else {
            [ci, co, din, dout]
        };
        let gui = gui(adopt(gui_ends).unwrap());
        let core = LinuxDisplayPipeOwnerV2::core(
            material(true),
            attachment,
            grant,
            transcript,
            adopt(core_ends).unwrap(),
        )
        .unwrap();
        (gui, core)
    }

    fn until(
        gui: &mut LinuxDisplayPipeOwnerV2,
        core: &mut LinuxDisplayPipeOwnerV2,
        mut done: impl FnMut(&mut LinuxDisplayPipeOwnerV2, &mut LinuxDisplayPipeOwnerV2) -> bool,
    ) {
        let start = Instant::now();
        for _ in 0..8192 {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "bounded v2 fixture expired"
            );
            gui.poll_once().unwrap();
            core.poll_once().unwrap();
            if done(gui, core) {
                return;
            }
            std::thread::yield_now();
        }
        panic!("bounded v2 fixture did not finish");
    }

    fn paired() -> (LinuxDisplayPipeOwnerV2, LinuxDisplayPipeOwnerV2) {
        let (mut gui, mut core) = pair_with_context(ATTACHMENT, GRANT, TRANSCRIPT, false);
        until(&mut gui, &mut core, |g, c| {
            g.is_paired().unwrap() && c.is_paired().unwrap()
        });
        (gui, core)
    }

    fn control_held(gui: &mut LinuxDisplayPipeOwnerV2, core: &mut LinuxDisplayPipeOwnerV2) {
        assert_eq!(
            core.queue_control(&[0x68; 118]),
            Ok(TlsQueueResultV1::Queued)
        );
        until(gui, core, |g, _| held(&mut g.inner, TlsLaneV1::Control));
    }

    fn refuses_pair(gui: &mut LinuxPipeOwnerV1, core: &mut LinuxPipeOwnerV1) {
        let start = Instant::now();
        for _ in 0..8192 {
            assert!(start.elapsed() < Duration::from_secs(5));
            if gui.poll_once().is_err() || core.poll_once().is_err() {
                assert!(gui.poll_once().is_err());
                assert!(core.poll_once().is_err());
                assert!(gui.is_closed() && core.is_closed());
                return;
            }
            assert!(!(gui.is_paired().unwrap() && core.is_paired().unwrap()));
            std::thread::yield_now();
        }
        panic!("incompatible v2 peer did not refuse");
    }

    #[test]
    fn real_bidirectional_maximum_records_and_local_output_retirement() {
        let (mut gui, mut core) = paired();
        let data: Vec<u8> = (0..65_536)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        assert_eq!(
            gui.queue_control(&[0x31; 1024]),
            Ok(TlsQueueResultV1::Queued)
        );
        assert_eq!(
            core.queue_reserved_control(&[0x41; 118]),
            Ok(TlsQueueResultV1::Queued)
        );
        assert_eq!(gui.queue_data(&data), Ok(TlsQueueResultV1::Queued));
        assert_eq!(core.queue_data(&data), Ok(TlsQueueResultV1::Queued));
        let mut received = [false; 4];
        until(&mut gui, &mut core, |g, c| {
            for (base, owner, expected) in [(0, g, &[0x41; 118][..]), (2, c, &[0x31; 1024][..])] {
                for (offset, lane) in [(0, TlsLaneV1::Control), (1, TlsLaneV1::Data)] {
                    if let Some(record) = owner.take_application(lane).unwrap() {
                        assert!(!received[base + offset], "unexpected duplicate record");
                        same(
                            record.as_bytes(),
                            if offset == 0 { expected } else { &data },
                        );
                        received[base + offset] = true;
                    }
                }
            }
            received.iter().all(|value| *value)
        });
        until(&mut gui, &mut core, |g, c| {
            [TlsLaneV1::Control, TlsLaneV1::Data]
                .into_iter()
                .all(|lane| g.is_output_idle(lane).unwrap() && c.is_output_idle(lane).unwrap())
        });
        assert!(!gui.is_closed() && !core.is_closed());
    }

    #[test]
    fn mismatched_attachment_grant_transcript_and_swapped_lanes_close() {
        for fault in 0..4 {
            let mut attachment = ATTACHMENT;
            let mut grant = GRANT;
            let mut transcript = TRANSCRIPT;
            match fault {
                0 => attachment[15] ^= 1,
                1 => grant[31] ^= 1,
                2 => transcript[31] ^= 1,
                _ => {}
            }
            let (mut gui, mut core) = pair_with_context(attachment, grant, transcript, fault == 3);
            refuses_pair(&mut gui.inner, &mut core.inner);
        }
    }

    #[test]
    fn mixed_v1_v2_both_role_directions_refuse_on_actual_pipes() {
        for v2_core in [false, true] {
            let (gui_ends, [co, ci, dout, din]) = raw_endpoints();
            let gp = adopt(gui_ends).unwrap();
            let cp = adopt([ci, co, din, dout]).unwrap();
            let (mut g, mut c) = if v2_core {
                (
                    LinuxPipeOwnerV1::gui(material(false), ATTACHMENT, gp).unwrap(),
                    LinuxDisplayPipeOwnerV2::core(
                        material(true),
                        ATTACHMENT,
                        GRANT,
                        TRANSCRIPT,
                        cp,
                    )
                    .unwrap()
                    .inner,
                )
            } else {
                (
                    gui(gp).inner,
                    LinuxPipeOwnerV1::core(material(true), ATTACHMENT, cp).unwrap(),
                )
            };
            refuses_pair(&mut g, &mut c);
        }
    }

    #[test]
    fn invalid_context_and_explicit_drop_close_all_consumed_ends() {
        for core_role in [false, true] {
            for zero_attachment in [false, true] {
                let (pipes, peers) = endpoints();
                let attachment = if zero_attachment { [0; 16] } else { ATTACHMENT };
                let grant = if zero_attachment { GRANT } else { [0; 32] };
                let result = if core_role {
                    LinuxDisplayPipeOwnerV2::core(
                        material(true),
                        attachment,
                        grant,
                        TRANSCRIPT,
                        pipes,
                    )
                } else {
                    LinuxDisplayPipeOwnerV2::gui(
                        material(false),
                        attachment,
                        grant,
                        TRANSCRIPT,
                        pipes,
                    )
                };
                assert!(result.is_err());
                assert_peer_ends_closed(&peers);
            }
        }
        let (pipes, peers) = endpoints();
        drop(gui(pipes));
        assert_peer_ends_closed(&peers);
    }

    #[test]
    fn shared_factory_captures_budget_before_tls_and_owns_error_unwind_cleanup() {
        let (pipes, peers) = endpoints();
        let mut factory_entered = None;
        let owner = LinuxPipeOwnerV1::new_with_tls(pipes, || {
            // Separate observational clock only; no clock/deadline injection.
            factory_entered = Some(OwnerClock::new()?.read()?);
            crate::DisplayTlsPairV2::gui(material(false), ATTACHMENT, GRANT, TRANSCRIPT)
                .map(crate::DisplayTlsPairV2::into_pipe_engine)
        })
        .unwrap();
        let deadline = owner.state.as_ref().unwrap().handshake_deadline.unwrap();
        assert!(deadline <= new_deadline(factory_entered.unwrap()).unwrap());
        drop(owner);
        assert_peer_ends_closed(&peers);
        for unwind in [false, true] {
            let (pipes, peers) = endpoints();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                LinuxPipeOwnerV1::new_with_tls(pipes, || {
                    assert!(!unwind, "synthetic TLS construction fault");
                    Err(TlsChannelErrorV1)
                })
            }));
            if unwind {
                assert!(result.is_err());
            } else {
                assert!(result.unwrap().is_err());
            }
            assert_peer_ends_closed(&peers);
        }
    }

    #[test]
    fn progress_never_renews_real_five_second_pairing_timer() {
        let (pipes, peers) = endpoints();
        let mut gui = gui(pipes);
        let original = gui
            .inner
            .state
            .as_ref()
            .unwrap()
            .handshake_deadline
            .unwrap();
        // Genuine incomplete TLS record header: progress without a completed
        // handshake. Peer endpoints stay live throughout the absolute wait.
        for byte in [0x16, 3, 3] {
            assert_eq!(write(&peers[0], &[byte]), Ok(1));
            gui.poll_once().unwrap();
            assert_eq!(
                gui.inner.state.as_ref().unwrap().handshake_deadline,
                Some(original)
            );
        }
        let start = Instant::now();
        for _ in 0..12 {
            if gui.wait_once().is_err() {
                assert!(gui.is_closed());
                assert_peer_ends_closed(&peers);
                return;
            }
            assert!(start.elapsed() < Duration::from_secs(10));
            assert_eq!(
                gui.inner.state.as_ref().unwrap().handshake_deadline,
                Some(original)
            );
        }
        panic!("absolute v2 pairing timer did not expire");
    }

    #[test]
    fn clock_descriptor_and_deadline_faults_close_before_work() {
        for fault in 0..3 {
            let (pipes, peers) = endpoints();
            let mut gui = gui(pipes);
            let state = gui.inner.state.as_mut().unwrap();
            match fault {
                0 => state.clock.fail_next = true,
                1 => fcntl_setfd(&state.data.ends.output, FdFlags::empty()).unwrap(),
                _ => state.handshake_deadline = Some(0),
            }
            assert!(gui.is_paired().is_err());
            assert!(gui.is_closed());
            assert_peer_ends_closed(&peers);
        }
    }

    #[test]
    fn every_peer_endpoint_loss_closes_remaining_owned_ends() {
        for lost in 0..4 {
            let (pipes, peers) = endpoints();
            let mut gui = gui(pipes);
            let mut peers = peers.map(Some);
            drop(peers[lost].take());
            assert!(gui.poll_once().is_err());
            assert!(gui.is_closed());
            for (index, peer) in peers.iter().enumerate() {
                if let Some(peer) = peer {
                    let mut fds = [PollFd::new(peer, PollFlags::IN | PollFlags::OUT)];
                    poll(
                        &mut fds,
                        Some(&Timespec {
                            tv_sec: 0,
                            tv_nsec: 0,
                        }),
                    )
                    .unwrap();
                    assert!(fds[0].revents().contains(if index % 2 == 0 {
                        PollFlags::ERR
                    } else {
                        PollFlags::HUP
                    }));
                }
            }
        }
    }

    #[test]
    fn independent_capacities_preserve_ages_and_second_reserve_is_terminal() {
        let (mut gui, mut core) = paired();
        for _ in 0..3 {
            assert_eq!(gui.queue_control(&[0x61]), Ok(TlsQueueResultV1::Queued));
        }
        assert_eq!(gui.queue_data(&[0x71]), Ok(TlsQueueResultV1::Queued));
        let before: Vec<_> = gui
            .inner
            .state
            .as_ref()
            .unwrap()
            .control
            .deadlines()
            .collect();
        let data_deadline = gui.inner.state.as_ref().unwrap().data.queue[0].deadline;
        for _ in 0..4 {
            assert_eq!(
                gui.queue_control(&[0x62]),
                Ok(TlsQueueResultV1::Backpressure)
            );
            assert_eq!(gui.queue_data(&[0x72]), Ok(TlsQueueResultV1::Backpressure));
        }
        let after: Vec<_> = gui
            .inner
            .state
            .as_ref()
            .unwrap()
            .control
            .deadlines()
            .collect();
        assert!(before.eq(&after));
        assert_eq!(
            gui.inner.state.as_ref().unwrap().data.queue[0].deadline,
            data_deadline
        );
        assert_eq!(
            gui.queue_reserved_control(&[0x81]),
            Ok(TlsQueueResultV1::Queued)
        );
        assert!(gui.queue_reserved_control(&[0x82]).is_err());
        assert!(gui.is_closed());
        assert!(core.poll_once().is_err());
    }

    #[test]
    fn held_data_does_not_block_control_and_expired_input_cannot_escape() {
        let (mut gui, mut core) = paired();
        core.queue_data(&[0x55; 64]).unwrap();
        until(&mut gui, &mut core, |g, _| {
            held(&mut g.inner, TlsLaneV1::Data)
        });
        let original = gui.inner.state.as_ref().unwrap().data.incoming_deadline;
        control_held(&mut gui, &mut core);
        let record = gui.take_application(TlsLaneV1::Control).unwrap().unwrap();
        same(record.as_bytes(), &[0x68; 118]);
        assert_eq!(
            gui.inner.state.as_ref().unwrap().data.incoming_deadline,
            original
        );
        gui.inner.state.as_mut().unwrap().data.incoming_deadline = Some(0);
        let mut called = false;
        assert!(
            gui.with_application(TlsLaneV1::Data, |_, _| {
                called = true;
                Ok(())
            })
            .is_err()
        );
        assert!(!called && gui.is_closed());
        assert!(core.poll_once().is_err());
    }

    #[test]
    fn callback_error_unwind_and_ignored_fence_failure_are_terminal() {
        for fault in 0..3 {
            let (mut gui, mut core) = paired();
            control_held(&mut gui, &mut core);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                gui.with_application(TlsLaneV1::Control, |body, fence| {
                    same(body, &[0x68; 118]);
                    fence.check_current()?;
                    match fault {
                        0 => Err(TlsChannelErrorV1),
                        1 => panic!("synthetic v2 callback fault"),
                        _ => {
                            let original = fence.deadline;
                            fence.deadline = 0;
                            assert!(fence.check_current().is_err());
                            fence.deadline = original;
                            Ok(())
                        }
                    }
                })
            }));
            if fault == 1 {
                assert!(outcome.is_err());
            } else {
                assert!(outcome.unwrap().is_err());
            }
            assert!(gui.is_closed());
            assert!(core.poll_once().is_err());
        }
    }

    #[test]
    fn successful_callback_preserves_age_and_opaque_records_may_repeat() {
        let (mut gui, mut core) = paired();
        for _ in 0..2 {
            control_held(&mut gui, &mut core);
            let original = gui.inner.state.as_ref().unwrap().control.incoming_deadline;
            let mut calls = 0;
            assert_eq!(
                gui.with_application(TlsLaneV1::Control, |body, fence| {
                    calls += 1;
                    assert_eq!(Some(fence.deadline), original);
                    fence.check_current()?;
                    Ok(body.len())
                }),
                Ok(Some(118))
            );
            assert_eq!(calls, 1);
            assert_eq!(
                gui.with_application(TlsLaneV1::Control, |_, _| -> Result<(), _> {
                    panic!("consumed record returned twice")
                }),
                Ok(None)
            );
        }
        assert!(gui.is_paired().unwrap());
    }

    #[test]
    fn readiness_only_wakeup_does_not_consume_or_authorize_outer_timer() {
        let (mut gui, mut core) = paired();
        until(&mut gui, &mut core, |g, c| {
            g.is_output_idle(TlsLaneV1::Data).unwrap() && c.is_output_idle(TlsLaneV1::Data).unwrap()
        });
        let wakeup = timerfd_create(
            TimerfdClockId::Boottime,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        )
        .unwrap();
        timerfd_settime(
            &wakeup,
            TimerfdTimerFlags::empty(),
            &Itimerspec {
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: Timespec {
                    tv_sec: 0,
                    tv_nsec: 1,
                },
            },
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(2));
        core.queue_data(&[0x66; 64]).unwrap();
        let original = core.inner.state.as_ref().unwrap().data.queue[0].deadline;
        core.wait_for_activity_with_wakeup(wakeup.as_fd()).unwrap();
        let lane = &core.inner.state.as_ref().unwrap().data;
        assert_eq!(lane.queue.len(), 1);
        assert_eq!(lane.queue[0].deadline, original);
        assert!(!lane.front_started && lane.output.empty());
        same(&lane.queue[0].body, &[0x66; 64]);
        assert_eq!(
            read(
                &gui.inner.state.as_ref().unwrap().data.ends.input,
                &mut [0; 1]
            ),
            Err(Errno::AGAIN)
        );
        let mut count = [0_u8; 8];
        assert_eq!(read(&wakeup, &mut count), Ok(8));
        assert!(u64::from_ne_bytes(count) >= 1);
        // Outer expiry remains the enclosing owner's responsibility, not a
        // hidden success or closure decision made by this transport-only API.
        assert!(core.is_paired().unwrap());
        core.close();
        assert!(gui.poll_once().is_err());
    }

    #[test]
    fn later_queued_expiry_and_lost_wakeup_cannot_be_ignored() {
        for expire in [false, true] {
            let (mut gui, mut core) = paired();
            core.queue_control(&[0x61]).unwrap();
            core.queue_control(&[0x62]).unwrap();
            let (wakeup, signal) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
            if expire {
                core.inner.state.as_mut().unwrap().control.queue[1].deadline = 0;
            } else {
                drop(signal);
            }
            assert!(core.wait_for_activity_with_wakeup(wakeup.as_fd()).is_err());
            assert!(core.is_closed());
            assert!(gui.poll_once().is_err());
        }
    }

    #[test]
    fn public_type_is_thread_bound_and_closed_operations_never_revive_it() {
        macro_rules! absent {
            ($bound:path) => {{
                trait Ambiguous<A> {
                    fn probe() {}
                }
                impl<T> Ambiguous<()> for T {}
                impl<T: $bound> Ambiguous<u8> for T {}
                let _ = <LinuxDisplayPipeOwnerV2 as Ambiguous<_>>::probe;
            }};
        }
        absent!(Send);
        absent!(Sync);
        absent!(Clone);
        absent!(Copy);
        let (pipes, peers) = endpoints();
        let mut gui = gui(pipes);
        assert_eq!(format!("{gui:#?}"), "LinuxDisplayPipeOwnerV2([redacted])");
        gui.close();
        gui.close();
        assert!(gui.is_closed());
        assert_eq!(format!("{gui:?}"), "LinuxDisplayPipeOwnerV2([redacted])");
        assert!(gui.is_paired().is_err());
        assert!(gui.is_output_idle(TlsLaneV1::Data).is_err());
        assert!(gui.poll_once().is_err());
        assert!(gui.wait_once().is_err());
        assert!(gui.wait_once_with_wakeup(peers[1].as_fd()).is_err());
        assert!(gui.wait_for_activity_with_wakeup(peers[1].as_fd()).is_err());
        assert!(gui.queue_control(&[1]).is_err());
        assert!(gui.queue_reserved_control(&[1]).is_err());
        assert!(gui.queue_data(&[1]).is_err());
        assert!(gui.take_application(TlsLaneV1::Data).is_err());
        assert!(
            gui.with_application(TlsLaneV1::Data, |_, _| Ok(()))
                .is_err()
        );
        assert_peer_ends_closed(&peers);
    }
}
