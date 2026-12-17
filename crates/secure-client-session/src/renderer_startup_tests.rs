//! Actual private pipes/TLS; public fixture keys, no GTK/native/human authority.
use super::*;
use crate::linux::renderer_startup::RendererStartup;
use contract::renderer_startup::{
    RendererStartupKindV1 as Kind, UntrustedRendererProtocolHelloV1, UntrustedRendererStartupV1,
    decode_canonical_renderer_protocol_hello_v1, encode_renderer_protocol_hello_into_v1,
    encode_renderer_startup_into_v1,
};

fn renderer_owners() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1) {
    let (core, gui) = pipes();
    (
        LinuxProtocolOwnerV1::core_with_renderer_startup(material(true), ATTACHMENT, core).unwrap(),
        LinuxProtocolOwnerV1::gui_with_renderer_startup(material(false), ATTACHMENT, gui).unwrap(),
    )
}

fn transport_ready(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxProtocolOwnerV1) {
    bounded(|| {
        core.poll_once().unwrap();
        gui.poll_once().unwrap();
        core.is_renderer_transport_ready().unwrap() && gui.is_renderer_transport_ready().unwrap()
    });
    assert!(!core.is_ready().unwrap());
    assert!(!gui.is_ready().unwrap());
}

fn report_received(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxProtocolOwnerV1) {
    assert_eq!(
        gui.report_renderer_setup(),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        gui.poll_once().unwrap();
        core.poll_once().unwrap();
        core.renderer_setup_received().unwrap()
    });
    assert!(!core.is_ready().unwrap());
    assert!(!gui.is_ready().unwrap());
}

fn accepted(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxProtocolOwnerV1) {
    assert_eq!(
        core.accept_renderer_setup(),
        Ok(ProtocolQueueResultV1::Queued)
    );
    assert!(!core.renderer_setup_accepted().unwrap());
    assert!(!gui.renderer_setup_accepted().unwrap());
    bounded(|| {
        core.poll_once().unwrap();
        gui.poll_once().unwrap();
        core.renderer_setup_accepted().unwrap() && gui.renderer_setup_accepted().unwrap()
    });
    assert!(core.is_ready().unwrap());
    assert!(gui.is_ready().unwrap());
}

fn startup_bytes(scope: &[u8; 16], kind: Kind) -> Vec<u8> {
    let value = UntrustedRendererStartupV1::new(scope, kind).unwrap();
    let mut bytes = vec![0; 128];
    let used = encode_renderer_startup_into_v1(&value, &mut bytes).unwrap();
    bytes.truncate(used);
    bytes
}

fn renderer_hello(scope: &[u8; 16], role: ProtocolRoleV1, lane: TlsLaneV1) -> Vec<u8> {
    let value = UntrustedRendererProtocolHelloV1::new(scope, role, protocol_lane(lane)).unwrap();
    let mut bytes = vec![0; 128];
    let used = encode_renderer_protocol_hello_into_v1(&value, &mut bytes).unwrap();
    bytes.truncate(used);
    bytes
}

fn renderer_raw_pair(core_receiver: bool) -> (LinuxProtocolOwnerV1, LinuxPipeOwnerV1) {
    let (core, gui) = pipes();
    let (mut owner, mut peer) = if core_receiver {
        (
            LinuxProtocolOwnerV1::core_with_renderer_startup(material(true), ATTACHMENT, core)
                .unwrap(),
            LinuxPipeOwnerV1::gui(material(false), ATTACHMENT, gui).unwrap(),
        )
    } else {
        (
            LinuxProtocolOwnerV1::gui_with_renderer_startup(material(false), ATTACHMENT, gui)
                .unwrap(),
            LinuxPipeOwnerV1::core(material(true), ATTACHMENT, core).unwrap(),
        )
    };
    tls_only_pair(&mut owner, &mut peer);
    (owner, peer)
}

fn renderer_raw_ready(core_receiver: bool) -> (LinuxProtocolOwnerV1, LinuxPipeOwnerV1) {
    let (mut owner, mut peer) = renderer_raw_pair(core_receiver);
    finish_renderer_hello(&mut owner, &mut peer, core_receiver);
    (owner, peer)
}

fn finish_renderer_hello(
    owner: &mut LinuxProtocolOwnerV1,
    peer: &mut LinuxPipeOwnerV1,
    core_receiver: bool,
) {
    let role = if core_receiver {
        ProtocolRoleV1::Gui
    } else {
        ProtocolRoleV1::Core
    };
    for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
        raw_queue(peer, lane, &renderer_hello(&ATTACHMENT, role, lane));
    }
    let mut seen = [false; 2];
    bounded(|| {
        peer.poll_once().unwrap();
        owner.poll_once().unwrap();
        for (index, lane) in [TlsLaneV1::Control, TlsLaneV1::Data]
            .into_iter()
            .enumerate()
        {
            if let Some(bytes) = peer.take_application(lane).unwrap() {
                let hello =
                    decode_canonical_renderer_protocol_hello_v1(bytes.as_bytes(), 1024).unwrap();
                assert_eq!(hello.attachment(), &ATTACHMENT);
                assert_eq!(
                    hello.role(),
                    if core_receiver {
                        ProtocolRoleV1::Core
                    } else {
                        ProtocolRoleV1::Gui
                    }
                );
                assert_eq!(hello.lane(), protocol_lane(lane));
                assert!(!seen[index]);
                seen[index] = true;
            }
        }
        owner.is_renderer_transport_ready().unwrap() && seen.iter().all(|seen| *seen)
    });
}

// Exact owned synthetic pipe only. The retained write alias is a test injector,
// not inherited by a child or exported to the runtime. No descriptor-number scan.
fn held_output_pair(core_receiver: bool) -> (LinuxProtocolOwnerV1, LinuxPipeOwnerV1, OwnedFd) {
    let (ci, go) = pipe();
    let (gi, co) = pipe();
    let (di, gdo) = pipe();
    let (gdi, d_o) = pipe();
    let held = if core_receiver {
        co.try_clone().unwrap()
    } else {
        go.try_clone().unwrap()
    };
    let core = LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap();
    let gui = LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap();
    let (mut owner, mut peer) = if core_receiver {
        (
            LinuxProtocolOwnerV1::core_with_renderer_startup(material(true), ATTACHMENT, core)
                .unwrap(),
            LinuxPipeOwnerV1::gui(material(false), ATTACHMENT, gui).unwrap(),
        )
    } else {
        (
            LinuxProtocolOwnerV1::gui_with_renderer_startup(material(false), ATTACHMENT, gui)
                .unwrap(),
            LinuxPipeOwnerV1::core(material(true), ATTACHMENT, core).unwrap(),
        )
    };
    tls_only_pair(&mut owner, &mut peer);
    finish_renderer_hello(&mut owner, &mut peer, core_receiver);
    (owner, peer, held)
}

fn fill_owned_pipe(output: &OwnedFd) {
    let capacity = rustix::pipe::fcntl_getpipe_size(output).unwrap();
    assert!((4096..=1024 * 1024).contains(&capacity));
    let mut written = 0;
    for _ in 0..=capacity / 4096 {
        match rustix::io::write(output, &[0; 4096]) {
            Ok(size) => {
                assert!(size > 0);
                written += size;
                assert!(written <= capacity);
            }
            Err(rustix::io::Errno::AGAIN) => {
                assert_eq!(written, capacity);
                return;
            }
            Err(error) => panic!(
                "owned fixture pipe write failed (errno {})",
                error.raw_os_error()
            ),
        }
    }
    panic!("fixture pipe did not fill within capacity");
}

#[test]
fn premature_acceptance_cannot_retire_clock_with_gui_report_unwritten() {
    let (mut gui, mut core, output) = held_output_pair(false);
    raw_queue(
        &mut core,
        TlsLaneV1::Control,
        &startup_bytes(&ATTACHMENT, Kind::Accepted),
    );
    bounded(|| {
        core.poll_once().unwrap();
        core.is_output_idle(TlsLaneV1::Control).unwrap()
    });
    fill_owned_pipe(&output);
    assert_eq!(
        gui.report_renderer_setup(),
        Ok(ProtocolQueueResultV1::Queued)
    );
    // The raw peer is deliberately not polled after filler injection. GUI input
    // is genuine authenticated TLS; only its opposite-direction output is held.
    bounded(|| {
        if gui.poll_once().is_err() {
            true
        } else {
            assert!(!gui.is_ready().unwrap(), "unwritten report accepted");
            false
        }
    });
    assert!(gui.is_closed());
}

#[test]
fn held_core_acceptance_write_keeps_original_deadline_and_never_enables_application() {
    let constructed = Instant::now();
    let (mut core, mut gui, output) = held_output_pair(true);
    thread::sleep(Duration::from_secs(1));
    raw_queue(
        &mut gui,
        TlsLaneV1::Control,
        &startup_bytes(&ATTACHMENT, Kind::Report),
    );
    bounded(|| {
        gui.poll_once().unwrap();
        core.poll_once().unwrap();
        core.renderer_setup_received().unwrap()
    });
    fill_owned_pipe(&output);
    assert_eq!(
        core.accept_renderer_setup(),
        Ok(ProtocolQueueResultV1::Queued)
    );
    for _ in 0..8 {
        core.poll_once().unwrap();
        assert!(!core.is_ready().unwrap());
    }
    assert!(
        !core
            .state
            .as_mut()
            .unwrap()
            .transport
            .is_output_idle(TlsLaneV1::Control)
            .unwrap()
    );
    assert!(constructed.elapsed() < Duration::from_secs(2));
    thread::sleep(
        Duration::from_millis(5_200)
            .checked_sub(constructed.elapsed())
            .unwrap(),
    );
    assert!(constructed.elapsed() < Duration::from_millis(5_800));
    assert!(core.state.as_mut().unwrap().transport.is_paired().unwrap());
    assert_eq!(core.poll_once(), Err(ProtocolErrorV1));
    assert!(core.is_closed());
}

#[test]
fn application_output_can_follow_written_acceptance_before_gui_next_polls() {
    let (mut core, mut gui) = renderer_owners();
    transport_ready(&mut core, &mut gui);
    report_received(&mut core, &mut gui);
    assert_eq!(
        core.accept_renderer_setup(),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        core.poll_once().unwrap();
        core.is_ready().unwrap()
    });
    assert!(!gui.is_ready().unwrap());
    assert_eq!(
        core.queue_response_candidate(&response(&ATTACHMENT)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        core.poll_once().unwrap();
        core.state
            .as_mut()
            .unwrap()
            .transport
            .is_output_idle(TlsLaneV1::Data)
            .unwrap()
    });
    bounded(|| {
        gui.with_next_incoming(|value| assert!(matches!(value, IncomingProtocolV1::Response(_))))
            .unwrap()
            .is_some()
    });
    assert!(gui.is_ready().unwrap());
}

#[test]
fn exchange_blocks_application_then_preserves_command_control_and_response_v1() {
    let (mut core, mut gui) = renderer_owners();
    assert_eq!(
        gui.report_renderer_setup(),
        Ok(ProtocolQueueResultV1::NotReady)
    );
    assert_eq!(
        core.accept_renderer_setup(),
        Ok(ProtocolQueueResultV1::NotReady)
    );
    transport_ready(&mut core, &mut gui);
    for after_report in [false, true] {
        if after_report {
            report_received(&mut core, &mut gui);
        }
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
        assert!(
            core.with_next_incoming(|_| panic!("startup is not application input"))
                .unwrap()
                .is_none()
        );
        assert!(
            gui.with_next_incoming(|_| panic!("startup is not application input"))
                .unwrap()
                .is_none()
        );
        assert_eq!(gui.state.as_ref().unwrap().commands.next, Some(1));
        assert_eq!(gui.state.as_ref().unwrap().controls.next, Some(1));
    }
    accepted(&mut core, &mut gui);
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
            .with_next_incoming(|value| match value {
                IncomingProtocolV1::Command(value) => {
                    assert_eq!(value.request_id(), 1);
                    0
                }
                IncomingProtocolV1::Control(value) => {
                    assert_eq!(value.control_number(), 1);
                    1
                }
                IncomingProtocolV1::Response(_) => panic!("wrong family"),
            })
            .unwrap()
        {
            assert!(!seen[index]);
            seen[index] = true;
        }
        seen.iter().all(|seen| *seen)
    });
    assert_eq!(
        core.queue_response_candidate(&response(&ATTACHMENT)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        core.poll_once().unwrap();
        gui.with_next_incoming(|value| assert!(matches!(value, IncomingProtocolV1::Response(_))))
            .unwrap()
            .is_some()
    });
}

#[test]
fn legacy_and_renderer_suite_never_fall_back_on_either_lane() {
    for core_receiver in [false, true] {
        for renderer_receiver in [false, true] {
            for wrong_lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
                let (mut owner, mut peer) = if renderer_receiver {
                    renderer_raw_pair(core_receiver)
                } else {
                    raw_pair(core_receiver)
                };
                let role = if core_receiver {
                    ProtocolRoleV1::Gui
                } else {
                    ProtocolRoleV1::Core
                };
                for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
                    let new_suite = renderer_receiver != (lane == wrong_lane);
                    let bytes = if new_suite {
                        renderer_hello(&ATTACHMENT, role, lane)
                    } else {
                        hello(&ATTACHMENT, role, lane)
                    };
                    raw_queue(&mut peer, lane, &bytes);
                }
                refused_without_callback(&mut owner, &mut peer);
            }
        }
    }
}

#[test]
fn actual_hello_requires_attachment_role_and_lane_on_both_lanes() {
    for core_receiver in [false, true] {
        for bad_lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
            for field in 0..3 {
                let (mut owner, mut peer) = renderer_raw_pair(core_receiver);
                let role = if core_receiver {
                    ProtocolRoleV1::Gui
                } else {
                    ProtocolRoleV1::Core
                };
                for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
                    let bad = lane == bad_lane;
                    let scope = if bad && field == 0 {
                        &OTHER
                    } else {
                        &ATTACHMENT
                    };
                    let wrong_role = if core_receiver {
                        ProtocolRoleV1::Core
                    } else {
                        ProtocolRoleV1::Gui
                    };
                    let declared_role = if bad && field == 1 { wrong_role } else { role };
                    let declared_lane = if bad && field == 2 {
                        if lane == TlsLaneV1::Control {
                            TlsLaneV1::Data
                        } else {
                            TlsLaneV1::Control
                        }
                    } else {
                        lane
                    };
                    raw_queue(
                        &mut peer,
                        lane,
                        &renderer_hello(scope, declared_role, declared_lane),
                    );
                }
                refused_without_callback(&mut owner, &mut peer);
            }
        }
    }
}

#[test]
fn actual_startup_refuses_stale_wrong_direction_wrong_lane_and_noncanonical_records() {
    for core_receiver in [false, true] {
        for bad in 0..5 {
            let (mut owner, mut peer) = renderer_raw_ready(core_receiver);
            if !core_receiver {
                assert_eq!(
                    owner.report_renderer_setup(),
                    Ok(ProtocolQueueResultV1::Queued)
                );
            }
            let scope = if bad == 0 { &OTHER } else { &ATTACHMENT };
            let normal = if core_receiver {
                Kind::Report
            } else {
                Kind::Accepted
            };
            let kind = if bad == 1 {
                if core_receiver {
                    Kind::Accepted
                } else {
                    Kind::Report
                }
            } else {
                normal
            };
            let lane = if bad == 2 {
                TlsLaneV1::Data
            } else {
                TlsLaneV1::Control
            };
            let mut bytes = startup_bytes(scope, kind);
            if bad == 3 {
                bytes.push(0);
            }
            if bad == 4 {
                bytes.pop();
            }
            raw_queue(&mut peer, lane, &bytes);
            refused_without_callback(&mut owner, &mut peer);
        }
    }
}

#[test]
fn unsolicited_acceptance_and_duplicate_pending_report_close() {
    let (mut gui, mut raw_core) = renderer_raw_ready(false);
    raw_queue(
        &mut raw_core,
        TlsLaneV1::Control,
        &startup_bytes(&ATTACHMENT, Kind::Accepted),
    );
    refused_without_callback(&mut gui, &mut raw_core);
    let (mut core, mut raw_gui) = renderer_raw_ready(true);
    raw_queue(
        &mut raw_gui,
        TlsLaneV1::Control,
        &startup_bytes(&ATTACHMENT, Kind::Report),
    );
    bounded(|| {
        raw_gui.poll_once().unwrap();
        core.poll_once().unwrap();
        core.renderer_setup_received().unwrap()
    });
    raw_queue(
        &mut raw_gui,
        TlsLaneV1::Control,
        &startup_bytes(&ATTACHMENT, Kind::Report),
    );
    refused_without_callback(&mut core, &mut raw_gui);
}

#[test]
fn early_application_records_never_reach_callbacks() {
    for core_receiver in [false, true] {
        for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
            let (mut owner, mut peer) = renderer_raw_ready(core_receiver);
            let bytes = if core_receiver {
                if lane == TlsLaneV1::Control {
                    control_bytes(&ATTACHMENT, 1)
                } else {
                    command_bytes(&ATTACHMENT, 1)
                }
            } else {
                response_bytes(&ATTACHMENT)
            };
            raw_queue(&mut peer, lane, &bytes);
            refused_without_callback(&mut owner, &mut peer);
        }
    }
}

#[test]
fn duplicate_local_calls_wrong_roles_and_legacy_calls_close() {
    let (mut core, _gui) = renderer_owners();
    assert_eq!(core.report_renderer_setup(), Err(ProtocolErrorV1));
    assert!(core.is_closed());
    let (_core, mut gui) = renderer_owners();
    assert_eq!(gui.accept_renderer_setup(), Err(ProtocolErrorV1));
    assert!(gui.is_closed());
    let (_core, mut gui) = renderer_owners();
    assert_eq!(gui.renderer_setup_received(), Err(ProtocolErrorV1));
    assert!(gui.is_closed());
    let (mut core, mut gui) = renderer_owners();
    transport_ready(&mut core, &mut gui);
    report_received(&mut core, &mut gui);
    assert_eq!(gui.report_renderer_setup(), Err(ProtocolErrorV1));
    assert!(gui.is_closed());
    let (mut core, mut gui) = renderer_owners();
    transport_ready(&mut core, &mut gui);
    report_received(&mut core, &mut gui);
    assert_eq!(
        core.accept_renderer_setup(),
        Ok(ProtocolQueueResultV1::Queued)
    );
    assert_eq!(core.accept_renderer_setup(), Err(ProtocolErrorV1));
    assert!(core.is_closed());
    for action in 0..5 {
        let (mut core, mut gui) = paired();
        let owner = if action == 1 { &mut gui } else { &mut core };
        let failed = match action {
            0 => owner.is_renderer_transport_ready().is_err(),
            1 => owner.report_renderer_setup().is_err(),
            2 => owner.accept_renderer_setup().is_err(),
            3 => owner.renderer_setup_received().is_err(),
            _ => owner.renderer_setup_accepted().is_err(),
        };
        assert!(failed);
        assert!(owner.is_closed());
    }
}

#[test]
fn replay_after_acceptance_is_not_an_application_record() {
    for core_receiver in [false, true] {
        let (mut core, mut gui) = renderer_owners();
        transport_ready(&mut core, &mut gui);
        report_received(&mut core, &mut gui);
        accepted(&mut core, &mut gui);
        let (owner, peer, kind) = if core_receiver {
            (&mut core, &mut gui, Kind::Report)
        } else {
            (&mut gui, &mut core, Kind::Accepted)
        };
        // The adversarial test peer queues real TLS bytes, not a fabricated state flag.
        let transport = &mut peer.state.as_mut().unwrap().transport;
        raw_queue(
            transport,
            TlsLaneV1::Control,
            &startup_bytes(&ATTACHMENT, kind),
        );
        refused_without_callback(owner, transport);
    }
}

#[test]
fn setup_uses_ordinary_control_backpressure_and_leaves_counters_untouched() {
    for core_sender in [false, true] {
        let (mut core, mut gui) = renderer_owners();
        transport_ready(&mut core, &mut gui);
        if core_sender {
            report_received(&mut core, &mut gui);
        }
        let owner = if core_sender { &mut core } else { &mut gui };
        let kind = if core_sender {
            Kind::Accepted
        } else {
            Kind::Report
        };
        let before = owner.state.as_ref().unwrap().renderer;
        let transport = &mut owner.state.as_mut().unwrap().transport;
        for _ in 0..3 {
            raw_queue(
                transport,
                TlsLaneV1::Control,
                &startup_bytes(&ATTACHMENT, kind),
            );
        }
        let result = if core_sender {
            owner.accept_renderer_setup()
        } else {
            owner.report_renderer_setup()
        };
        assert_eq!(result, Ok(ProtocolQueueResultV1::Backpressure));
        let state = owner.state.as_ref().unwrap();
        assert!(state.renderer == before);
        assert_eq!(state.commands.next, Some(1));
        assert_eq!(state.controls.next, Some(1));
    }
}

#[test]
#[cfg(feature = "linux-core-profile-evidence")]
fn pending_startup_cannot_begin_output_retirement() {
    let (mut core, mut gui) = renderer_owners();
    transport_ready(&mut core, &mut gui);
    assert_eq!(core.begin_output_retirement(), Err(ProtocolErrorV1));
    assert!(core.is_closed());
}

#[test]
fn original_deadline_spans_hello_and_report_and_is_retired_only_by_acceptance() {
    let constructed = Instant::now();
    let (mut pending_core, mut pending_gui) = renderer_owners();
    let (mut reported_core, mut reported_gui) = renderer_owners();
    let (mut accepted_core, mut accepted_gui) = renderer_owners();
    // Delayed hello/setup makes a renewed five-second deadline distinguishable.
    thread::sleep(Duration::from_secs(1));
    transport_ready(&mut pending_core, &mut pending_gui);
    transport_ready(&mut reported_core, &mut reported_gui);
    report_received(&mut reported_core, &mut reported_gui);
    transport_ready(&mut accepted_core, &mut accepted_gui);
    report_received(&mut accepted_core, &mut accepted_gui);
    accepted(&mut accepted_core, &mut accepted_gui);
    assert!(constructed.elapsed() < Duration::from_secs(2));
    thread::sleep(
        Duration::from_millis(5_200)
            .checked_sub(constructed.elapsed())
            .unwrap(),
    );
    assert!(constructed.elapsed() < Duration::from_millis(5_800));
    // Every TLS handshake and all queued hello/report writes have already drained.
    // Lower-layer idle transport is still paired; only the original protocol clock expires.
    for owner in [
        &mut pending_core,
        &mut pending_gui,
        &mut reported_core,
        &mut reported_gui,
    ] {
        assert!(owner.state.as_mut().unwrap().transport.is_paired().unwrap());
    }
    for owner in [
        &mut pending_core,
        &mut pending_gui,
        &mut reported_core,
        &mut reported_gui,
    ] {
        assert_eq!(owner.poll_once(), Err(ProtocolErrorV1));
        assert!(owner.is_closed());
    }
    assert!(accepted_core.is_ready().unwrap());
    assert!(accepted_gui.is_ready().unwrap());
    assert_eq!(
        accepted_gui.queue_command_candidate(&command(&ATTACHMENT, 1)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        accepted_gui.poll_once().unwrap();
        accepted_core
            .with_next_incoming(|value| assert!(matches!(value, IncomingProtocolV1::Command(_))))
            .unwrap()
            .is_some()
    });
}

#[test]
fn pending_peer_loss_closes_without_accepting_a_cached_report() {
    let (mut core, mut gui) = renderer_owners();
    transport_ready(&mut core, &mut gui);
    report_received(&mut core, &mut gui);
    assert!(core.state.as_ref().unwrap().renderer == Some(RendererStartup::ReportReceived));
    drop(gui);
    assert_eq!(core.accept_renderer_setup(), Err(ProtocolErrorV1));
    assert!(core.is_closed());
}
