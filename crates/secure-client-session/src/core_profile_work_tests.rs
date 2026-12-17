//! Encrypted-pipe tests for explicit profile-selection/detach bookkeeping handoff.
//! Manual registry selection below is synthetic core bookkeeping, not native proof.

use super::*;
use crate::CoreProfileDetachWorkV1;
use contract::response::{CleanupStateV1, UntrustedControlRequestV1};
use rustix::{
    fd::OwnedFd,
    io::{fcntl_dupfd_cloexec, ioctl_fionread, write},
    pipe::{PipeFlags, pipe_with},
};

#[allow(dead_code)]
#[allow(
    clippy::duplicate_mod,
    reason = "Independent cfg(test) suite reuses fixed public certificate data."
)]
#[path = "../../secure-client-channel/src/tls_fixtures.rs"]
mod expiry_tls_fixtures;

// Test-only retained pipe aliases observe unread bytes, never a stale fd number.
struct ExpiryPipes {
    input: [OwnedFd; 2],
    inject: [OwnedFd; 2],
    output: [OwnedFd; 2],
}

fn expiry_protocols() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1, ExpiryPipes) {
    use channel::{LinuxPipeDescriptorsV1, TlsPeerMaterialV1};
    use expiry_tls_fixtures::{CA_DER, CORE_DER, GUI_DER, public_test_pkcs8};
    let pipe = || pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    let (ci, go) = pipe();
    let (gi, co) = pipe();
    let (di, gdo) = pipe();
    let (gdi, d_o) = pipe();
    let duplicate = |fd: &OwnedFd| fcntl_dupfd_cloexec(fd, 3).unwrap();
    let observer = ExpiryPipes {
        input: [duplicate(&ci), duplicate(&di)],
        inject: [duplicate(&go), duplicate(&gdo)],
        output: [duplicate(&gi), duplicate(&gdi)],
    };
    let mut core_protocol = LinuxProtocolOwnerV1::core(
        TlsPeerMaterialV1::new(CORE_DER, &public_test_pkcs8(34), CA_DER, GUI_DER).unwrap(),
        ATTACHMENT,
        LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap(),
    )
    .unwrap();
    let mut client_protocol = LinuxProtocolOwnerV1::gui(
        TlsPeerMaterialV1::new(GUI_DER, &public_test_pkcs8(51), CA_DER, CORE_DER).unwrap(),
        ATTACHMENT,
        LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
    )
    .unwrap();
    bounded(|| {
        core_protocol.poll_once().unwrap();
        client_protocol.poll_once().unwrap();
        core_protocol.is_ready().unwrap() && client_protocol.is_ready().unwrap()
    });
    (core_protocol, client_protocol, observer)
}

fn expiry_fixture(
    registry: &NativeProfileRegistryV1,
) -> (
    StoragePoolV1,
    LinuxCoreSessionV1,
    LinuxRequestClientV1,
    ExpiryPipes,
) {
    let (core_protocol, client_protocol, observer) = expiry_protocols();
    let mut pool = StoragePoolV1::test_isolated();
    let core = LinuxCoreSessionV1::with_profile_handoff(
        core_protocol,
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    )
    .unwrap();
    let client = LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
    (pool, core, client, observer)
}

fn handoff_fixture(
    registry: &NativeProfileRegistryV1,
) -> (StoragePoolV1, LinuxCoreSessionV1, LinuxRequestClientV1) {
    let mut pool = StoragePoolV1::test_isolated();
    let (core_protocol, client_protocol) = ready_protocols();
    let core = LinuxCoreSessionV1::with_profile_handoff(
        core_protocol,
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    )
    .unwrap();
    let client = LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
    (pool, core, client)
}

fn accepted_selection(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    token: &[u8; 16],
) -> CoreProfileSelectionWorkV1 {
    accepted_selection_with_limit(core, client, number, token, None)
}

fn accepted_selection_with_limit(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    token: &[u8; 16],
    shortened_allowance: Option<u64>,
) -> CoreProfileSelectionWorkV1 {
    let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, token).unwrap();
    queue(
        core,
        client,
        &request(number, UntrustedCommandV1::SelectProfile { profile }),
    );
    assert!(core.take_profile_selection().unwrap().is_none());
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));

    // Publish Accepted without permitting the next core work poll.
    bounded(|| {
        core.poll_once().unwrap();
        core.state
            .as_ref()
            .unwrap()
            .requests
            .iter()
            .flatten()
            .any(|request| request.number == number && request.phase == Phase::Capture)
    });
    if let Some(allowance) = shortened_allowance {
        // Private fixture shortening BEFORE handoff, never a runtime clock API.
        let state = core.state.as_mut().unwrap();
        let now = state.check().unwrap();
        let index = state.index(number).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline = now.checked_add(allowance).unwrap();
    }
    let deadline = core.state.as_ref().unwrap().requests
        [core.state.as_ref().unwrap().index(number).unwrap()]
    .as_ref()
    .unwrap()
    .work_deadline;
    assert!(core.take_profile_selection().unwrap().is_none());
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));
    bounded(|| {
        core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        matches!(
            client.with_next_event(|event| event).unwrap(),
            Some(PeerRequestEventV1::Accepted {
                request_number,
                command: CommandKindV1::SelectProfile,
                ..
            }) if request_number == number
        )
    });
    core.poll_once().unwrap();
    assert_eq!(core.has_pending_profile_handoff(), Ok(true));
    assert_eq!(core.has_pending_profile_handoff(), Ok(true));
    assert_eq!(
        core.state.as_ref().unwrap().requests[core.state.as_ref().unwrap().index(number).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline,
        deadline,
        "selection handoff renewed its original request deadline"
    );
    // The wrong-kind getter must leave the as-yet untaken selection intact.
    assert!(core.take_profile_detach().unwrap().is_none());
    assert_eq!(core.has_pending_profile_handoff(), Ok(true));
    let work = core.take_profile_selection().unwrap().unwrap();
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));
    work.check_current().unwrap();
    assert_eq!(work.lock_requested(), Ok(false));
    work
}

fn selection_terminal(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    expected: core::result::Result<(), RefusalV1>,
) {
    let mut terminal = false;
    let mut ready = expected.is_err();
    bounded(|| {
        core.poll_once().unwrap();
        let Some(event) = client.with_next_event(|event| event).unwrap() else {
            return false;
        };
        match event {
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {}
            PeerRequestEventV1::Terminal {
                request_number,
                command: CommandKindV1::SelectProfile,
                completion,
                effect: EffectDispositionV1::NotApplicable,
                refusal,
            } if request_number == number => {
                match expected {
                    Ok(()) => {
                        assert_eq!(completion, CompletionV1::Succeeded);
                        assert_eq!(refusal, None);
                    }
                    Err(value) => {
                        assert_eq!(completion, CompletionV1::Refused);
                        assert_eq!(refusal, Some(value));
                    }
                }
                terminal = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number,
                kind: ViewKindV1::Lifecycle,
            }) if request_number == number => ready = true,
            _ => panic!("unexpected profile-selection event"),
        }
        terminal && ready
    });
}

fn accepted_detach(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    shortened_allowance: Option<u64>,
) -> CoreProfileDetachWorkV1 {
    queue(core, client, &request(number, UntrustedCommandV1::Detach));
    assert!(core.take_profile_detach().unwrap().is_none());
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));
    bounded(|| {
        core.poll_once().unwrap();
        let state = core.state.as_ref().unwrap();
        state
            .requests
            .iter()
            .flatten()
            .any(|request| request.number == number && request.phase == Phase::Capture)
    });
    assert!(core.state.as_ref().unwrap().profile_detaching);
    assert!(core.state.as_ref().unwrap().profile_work.is_none());
    assert!(!core.state.as_ref().unwrap().profile_detach_acked);
    assert!(!core.state.as_ref().unwrap().profile_output_retiring);
    if let Some(allowance) = shortened_allowance {
        // Shorten only this private fixture's original request deadline, before
        // handoff. This is not a public clock or cleanup-authority constructor.
        let state = core.state.as_mut().unwrap();
        let now = state.check().unwrap();
        let index = state.index(number).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline = now.checked_add(allowance).unwrap();
    }
    let deadline = {
        let state = core.state.as_ref().unwrap();
        state.requests[state.index(number).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline
    };
    assert!(core.take_profile_detach().unwrap().is_none());
    assert!(core.take_profile_selection().unwrap().is_none());
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));
    // Drive TLS only: receiving Accepted must not itself execute native work.
    bounded(|| {
        core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = client.with_next_event(|event| event).unwrap() else {
            return false;
        };
        assert!(matches!(
            event,
            PeerRequestEventV1::Accepted {
                request_number,
                command: CommandKindV1::Detach,
            } if request_number == number
        ));
        true
    });
    core.poll_once().unwrap();
    assert!(core.take_profile_selection().unwrap().is_none());
    assert_eq!(core.has_pending_profile_handoff(), Ok(true));
    assert_eq!(core.has_pending_profile_handoff(), Ok(true));
    // Witness the real ordered invalidation before taking the bookkeeping work.
    bounded(|| {
        core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = client.with_next_event(|event| event).unwrap() else {
            return false;
        };
        assert!(matches!(
            event,
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                generation,
                state: LifecycleStateV1::Unavailable,
                terminal: false,
            }) if generation > 0
        ));
        true
    });
    let state = core.state.as_ref().unwrap();
    assert_eq!(
        state.requests[state.index(number).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline,
        deadline
    );
    let work = core.take_profile_detach().unwrap().unwrap();
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));
    work.check_current().unwrap();
    assert!(core.take_profile_detach().unwrap().is_none());
    assert!(core.take_profile_selection().unwrap().is_none());
    assert!(!core.state.as_ref().unwrap().profile_detach_acked);
    assert!(!core.state.as_ref().unwrap().profile_output_retiring);
    work
}

#[test]
fn pending_profile_handoff_hint_is_idle_without_pipe_io() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client, observer) = expiry_fixture(&registry);
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));
    for fd in observer.input.iter().chain(&observer.output) {
        assert_eq!(ioctl_fionread(fd).unwrap(), 0);
    }
    // Deliberately invalid synthetic input makes any accidental protocol read
    // observable. The scheduling hint must neither read nor issue a response.
    for fd in &observer.inject {
        assert_eq!(write(fd, &[0xa5; 7]).unwrap(), 7);
    }
    for _ in 0..3 {
        assert_eq!(core.has_pending_profile_handoff(), Ok(false));
        assert!(!core.is_closed());
        assert_eq!(core.state.as_ref().unwrap().count(), 0);
        for fd in &observer.input {
            assert_eq!(ioctl_fionread(fd).unwrap(), 7);
        }
        for fd in &observer.output {
            assert_eq!(ioctl_fionread(fd).unwrap(), 0);
        }
    }
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn pending_profile_handoff_hint_refuses_registry_loss_and_closed_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for close_registry in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = handoff_fixture(&registry);
        assert_eq!(core.has_pending_profile_handoff(), Ok(false));
        if close_registry {
            drop(registry);
        } else {
            core.close();
        }
        assert!(core.has_pending_profile_handoff().is_err());
        assert!(core.is_closed());
        assert!(core.has_pending_profile_handoff().is_err());
        assert!(core.take_profile_selection().is_err());
        assert!(core.take_profile_detach().is_err());
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn pending_profile_handoff_hint_keeps_taken_ticket_original_deadline() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    let mut work = accepted_detach(&mut core, &mut client, 1, Some(1_000_000_000));
    let owner = work.take_attachment().unwrap().unwrap();
    let original = {
        let state = core.state.as_ref().unwrap();
        state.requests[state.index(1).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline
    };
    let began = std::time::Instant::now();
    loop {
        match core.has_pending_profile_handoff() {
            Ok(false) => {
                let state = core.state.as_ref().unwrap();
                assert_eq!(
                    state.requests[state.index(1).unwrap()]
                        .as_ref()
                        .unwrap()
                        .work_deadline,
                    original
                );
            }
            Ok(true) => panic!("hint resurrected an already taken handoff"),
            Err(_) => break,
        }
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "hint renewed work time"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(core.is_closed());
    assert!(work.check_current().is_err());
    assert!(work.complete_detached(owner).is_err());
    close_and_check(&pool, &mut core, &mut client);
}

fn detached_terminal(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
) {
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Terminal {
            request_number,
            command: CommandKindV1::Detach,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        } if request_number == number
    ));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number,
            kind: ViewKindV1::Detached,
        }) if request_number == number
    ));
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number,
            kind: ViewKindV1::Detached,
        }) if request_number == number
    ));
    assert_eq!(
        client.with_peer_view(number, |view| matches!(
            view,
            UntrustedViewV1::Detached {
                cleanup: CleanupStateV1::Unacknowledged
            }
        )),
        Ok(Some(true))
    );
    assert!(
        core.state
            .as_ref()
            .unwrap()
            .profile_epilogue_deadline
            .is_some()
    );
    assert!(core.state.as_ref().unwrap().profile_work.is_none());
    assert!(!core.state.as_ref().unwrap().profile_detach_acked);
    assert!(!core.state.as_ref().unwrap().profile_output_retiring);
}

fn refused_command(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    command: UntrustedCommandV1<'_>,
    expected: RefusalV1,
) {
    let kind = command.kind();
    queue(core, client, &request(number, command));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Rejected { request_number, command, refusal }
            if request_number == number && command == kind && refusal == expected
    ));
}

// A raw GUI peer permits valid stale controls that the request client correctly
// refuses to construct. All detach tokens below come from actual encrypted
// responses; the synthetic unselected registry still proves bookkeeping only.
fn raw_detach_completion(
    core: &mut LinuxCoreSessionV1,
    gui: &mut LinuxProtocolOwnerV1,
) -> ([u8; 16], [u8; 16], [u8; 16]) {
    assert_eq!(
        gui.queue_command_candidate(&request(1, UntrustedCommandV1::Detach)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    let mut accepted = false;
    let mut invalidated = false;
    let mut work = None;
    bounded(|| {
        core.poll_once().unwrap();
        gui.with_next_incoming(|input| match input {
            IncomingProtocolV1::Response(response) => match response.record() {
                UntrustedResponseV1::RequestAccepted {
                    request_number: 1,
                    command: CommandKindV1::Detach,
                    ..
                } => accepted = true,
                UntrustedResponseV1::Invalidation {
                    state: LifecycleStateV1::Unavailable,
                    terminal: false,
                    ..
                } => invalidated = true,
                _ => panic!("unexpected raw detach admission response"),
            },
            _ => panic!("unexpected raw detach admission input"),
        })
        .unwrap();
        if work.is_none() {
            work = core.take_profile_detach().unwrap();
        }
        accepted && invalidated && work.is_some()
    });
    let mut work = work.unwrap();
    let owner = work.take_attachment().unwrap().unwrap();
    work.complete_detached(owner).unwrap();
    let mut tokens = None;
    let mut ready = false;
    bounded(|| {
        core.poll_once().unwrap();
        gui.with_next_incoming(|input| match input {
            IncomingProtocolV1::Response(response) => match response.record() {
                UntrustedResponseV1::TerminalNotice {
                    request_number: 1,
                    command: CommandKindV1::Detach,
                    request,
                    terminal_token,
                    completion: CompletionV1::Succeeded,
                    effect: EffectDispositionV1::NotApplicable,
                    refusal: None,
                    view_token: Some(view),
                } => tokens = Some((*request.opaque(), **terminal_token, **view)),
                UntrustedResponseV1::ViewReady {
                    request_number: 1,
                    command: CommandKindV1::Detach,
                    view_kind: ViewKindV1::Detached,
                    ..
                } => ready = true,
                _ => panic!("unexpected raw detach completion response"),
            },
            _ => panic!("unexpected raw detach completion input"),
        })
        .unwrap();
        tokens.is_some() && ready
    });
    tokens.unwrap()
}

fn retired_raw_fixture(
    registry: &NativeProfileRegistryV1,
) -> (
    StoragePoolV1,
    LinuxCoreSessionV1,
    LinuxProtocolOwnerV1,
    ExpiryPipes,
) {
    let (core_protocol, mut gui, observer) = expiry_protocols();
    let mut pool = StoragePoolV1::test_isolated();
    let mut core = LinuxCoreSessionV1::with_profile_handoff(
        core_protocol,
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    )
    .unwrap();
    let (reference, terminal, view) = raw_detach_completion(&mut core, &mut gui);
    assert!(!core.state.as_ref().unwrap().profile_detach_acked);
    assert!(!core.state.as_ref().unwrap().profile_output_retiring);
    assert_eq!(
        gui.queue_control_candidate(
            &UntrustedControlRequestV1::new(
                &ATTACHMENT,
                1,
                UntrustedControlV1::ConsumeView { view_token: &view },
            )
            .unwrap(),
        ),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        core.poll_once().unwrap();
        gui.with_next_incoming(|input| {
            assert!(matches!(
                input,
                IncomingProtocolV1::Response(response)
                    if matches!(response.record(), UntrustedResponseV1::ViewDelivery {
                        control_number: 1,
                        payload: UntrustedViewV1::Detached {
                            cleanup: CleanupStateV1::Unacknowledged,
                        },
                        ..
                    })
            ));
        })
        .unwrap()
        .is_some()
    });
    let epilogue = core.state.as_ref().unwrap().profile_epilogue_deadline;
    assert_eq!(
        gui.queue_control_candidate(
            &UntrustedControlRequestV1::new(
                &ATTACHMENT,
                2,
                UntrustedControlV1::AcknowledgeTerminal {
                    request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &reference)
                        .unwrap(),
                    terminal_token: &terminal,
                },
            )
            .unwrap(),
        ),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        core.poll_once().unwrap();
        gui.with_next_incoming(|input| {
            assert!(matches!(
                input,
                IncomingProtocolV1::Response(response)
                    if matches!(response.record(), UntrustedResponseV1::ControlReceipt {
                        control_number: 2,
                        control: ControlKindV1::AcknowledgeTerminal,
                        disposition: ControlDispositionV1::Applied,
                    })
            ));
        })
        .unwrap()
        .is_some()
    });
    let state = core.state.as_ref().unwrap();
    assert!(state.profile_detach_acked && state.profile_output_retiring);
    assert!(state.profile_work.is_none());
    assert_eq!(state.count(), 0);
    assert!(state.controls.iter().all(Option::is_none));
    assert!(state.data.is_none() && state.invalidation.is_none());
    assert_eq!(state.profile_epilogue_deadline, epilogue);
    state.profiles.as_ref().unwrap().check_unselected().unwrap();
    for fd in observer.input.iter().chain(&observer.output) {
        assert_eq!(ioctl_fionread(fd).unwrap(), 0);
    }
    (pool, core, gui, observer)
}

// Stop at the actual core turn which first seals transport intake. The exact
// terminal ACK has arrived over TLS, but its queued receipt has not been written.
fn sealed_before_output_fixture(
    registry: &NativeProfileRegistryV1,
) -> (
    StoragePoolV1,
    LinuxCoreSessionV1,
    LinuxRequestClientV1,
    ExpiryPipes,
) {
    let (pool, mut core, mut client, observer) = expiry_fixture(registry);
    let mut work = accepted_detach(&mut core, &mut client, 1, None);
    let owner = work.take_attachment().unwrap().unwrap();
    work.complete_detached(owner).unwrap();
    detached_terminal(&mut core, &mut client, 1);
    assert_eq!(core.profile_retirement_state(), Ok(None));
    assert_eq!(
        client.acknowledge_terminal(1),
        Ok(crate::TerminalRetirementV1::Queued)
    );
    bounded(|| {
        client.poll_once().unwrap();
        core.poll_once().unwrap();
        core.state.as_ref().unwrap().profile_output_retiring
    });
    assert_eq!(core.profile_retirement_state(), Ok(Some(false)));
    for fd in observer.input.iter().chain(&observer.output) {
        assert_eq!(ioctl_fionread(fd).unwrap(), 0);
    }
    (pool, core, client, observer)
}

#[test]
fn retirement_state_distinguishes_ordinary_and_completed_but_unacked_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (pool, mut core, mut client) = ordinary_fixture();
    assert_eq!(core.profile_retirement_state(), Ok(None));
    close_and_check(&pool, &mut core, &mut client);

    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    assert!(core.take_profile_selection().unwrap().is_none());
    assert!(core.take_profile_detach().unwrap().is_none());
    assert_eq!(core.profile_retirement_state(), Ok(None));

    let mut work = accepted_detach(&mut core, &mut client, 1, None);
    assert_eq!(core.profile_retirement_state(), Ok(None));
    let owner = work.take_attachment().unwrap().unwrap();
    work.complete_detached(owner).unwrap();
    // Completed native bookkeeping is still not terminal ACK or transport drain.
    assert_eq!(core.profile_retirement_state(), Ok(None));
    detached_terminal(&mut core, &mut client, 1);
    assert!(core.take_profile_selection().unwrap().is_none());
    assert!(core.take_profile_detach().unwrap().is_none());
    assert_eq!(core.profile_retirement_state(), Ok(None));
    assert!(!core.state.as_ref().unwrap().profile_detach_acked);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn retirement_state_requires_actual_output_poll_and_does_not_read_or_write() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client, observer) = sealed_before_output_fixture(&registry);
    let epilogue = core.state.as_ref().unwrap().profile_epilogue_deadline;
    let charged = pool.test_usage();
    // Test-owned aliases put invalid bytes in both encrypted input pipes. Neither
    // the getter nor the sealed output poll may consume or parse these bytes.
    for fd in &observer.inject {
        assert_eq!(write(fd, &[0xa5; 7]).unwrap(), 7);
    }
    for _ in 0..8 {
        assert_eq!(core.profile_retirement_state(), Ok(Some(false)));
        assert_eq!(
            core.state.as_ref().unwrap().profile_epilogue_deadline,
            epilogue
        );
        assert_eq!(pool.test_usage(), charged);
        for fd in &observer.input {
            assert_eq!(ioctl_fionread(fd).unwrap(), 7);
        }
        for fd in &observer.output {
            assert_eq!(ioctl_fionread(fd).unwrap(), 0);
        }
    }

    bounded(|| {
        core.poll_once().unwrap();
        core.profile_retirement_state().unwrap() == Some(true)
    });
    let written = observer
        .output
        .each_ref()
        .map(|fd| ioctl_fionread(fd).unwrap());
    assert!(
        written[0] > 0,
        "actual final control receipt was not written"
    );
    assert_eq!(written[1], 0);
    // True is only a local full-write observation: the GUI has not read the
    // receipt. Repeated observations cannot drain pipes or replenish the clock.
    for _ in 0..8 {
        assert_eq!(core.profile_retirement_state(), Ok(Some(true)));
        assert_eq!(
            core.state.as_ref().unwrap().profile_epilogue_deadline,
            epilogue
        );
        for fd in &observer.input {
            assert_eq!(ioctl_fionread(fd).unwrap(), 7);
        }
        for (fd, count) in observer.output.iter().zip(written) {
            assert_eq!(ioctl_fionread(fd).unwrap(), count);
        }
    }
    bounded(|| {
        let Some(event) = client.with_next_event(|event| event).unwrap() else {
            return false;
        };
        assert!(matches!(
            event,
            PeerRequestEventV1::RetirementReceipt {
                control_number: 2,
                disposition: ControlDispositionV1::Applied,
            }
        ));
        true
    });
    for fd in &observer.output {
        assert_eq!(ioctl_fionread(fd).unwrap(), 0);
    }
    client.close();
    assert_eq!(core.profile_retirement_state(), Ok(Some(true)));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn retirement_state_refuses_expiry_or_registry_loss_before_any_observer_io() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for drained in [false, true] {
        for expired in [false, true] {
            let (_files, registry) = registry(&[0]);
            let (pool, mut core, mut client, observer) = sealed_before_output_fixture(&registry);
            if drained {
                bounded(|| {
                    core.poll_once().unwrap();
                    core.profile_retirement_state().unwrap() == Some(true)
                });
            }
            assert_eq!(core.profile_retirement_state(), Ok(Some(drained)));
            for fd in &observer.inject {
                assert_eq!(write(fd, &[0xa5; 7]).unwrap(), 7);
            }
            let written = observer
                .output
                .each_ref()
                .map(|fd| ioctl_fionread(fd).unwrap());
            if expired {
                // Private exact-expiry cut; the unchanged real five-second
                // epilogue is exercised separately in this module.
                let now = core
                    .state
                    .as_mut()
                    .unwrap()
                    .protocol
                    .current_time()
                    .unwrap();
                core.state.as_mut().unwrap().profile_epilogue_deadline = Some(now);
            } else {
                drop(registry);
            }
            assert!(core.profile_retirement_state().is_err());
            assert!(core.is_closed());
            assert!(core.profile_retirement_state().is_err());
            for fd in &observer.input {
                assert_eq!(ioctl_fionread(fd).unwrap(), 7);
            }
            for (fd, count) in observer.output.iter().zip(written) {
                assert_eq!(ioctl_fionread(fd).unwrap(), count);
            }
            close_and_check(&pool, &mut core, &mut client);
        }
    }
}

#[test]
fn retirement_state_rechecks_sealed_core_invariants_instead_of_only_the_flag() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in [
        "intent",
        "ack",
        "epilogue",
        "registry",
        "control",
        "data",
        "invalidation",
    ] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client, observer) = sealed_before_output_fixture(&registry);
        let state = core.state.as_mut().unwrap();
        let now = state.check().unwrap();
        // Deliberately inconsistent private core cuts: these are not states
        // reachable through a GUI setter, nor substitutes for actual admission.
        match cut {
            "intent" => state.profile_detaching = false,
            "ack" => state.profile_detach_acked = false,
            "epilogue" => state.profile_epilogue_deadline = None,
            "registry" => state.profiles = None,
            "control" => state
                .receipt(
                    3,
                    ControlKindV1::StopObservation,
                    ControlDispositionV1::NoCurrentTarget,
                    now,
                )
                .unwrap(),
            "data" => {
                state.data = Some(
                    state
                        .encode(
                            UntrustedResponseV1::RequestRejected {
                                request_number: 2,
                                command: CommandKindV1::ListProfiles,
                                refusal: RefusalV1::Unavailable,
                            },
                            BufferClassV1::Data,
                            now.checked_add(CONTROL_NS).unwrap(),
                            After::None,
                        )
                        .unwrap(),
                );
            }
            "invalidation" => {
                state.invalidation = Some(
                    state
                        .encode(
                            UntrustedResponseV1::Invalidation {
                                projection_generation: state.generation,
                                state: LifecycleStateV1::Unavailable,
                                terminal: false,
                            },
                            BufferClassV1::Invalidation,
                            now.checked_add(CONTROL_NS).unwrap(),
                            After::None,
                        )
                        .unwrap(),
                );
            }
            _ => unreachable!(),
        }
        assert!(
            core.profile_retirement_state().is_err(),
            "accepted inconsistent {cut}"
        );
        assert!(core.is_closed());
        for fd in observer.input.iter().chain(&observer.output) {
            assert_eq!(ioctl_fionread(fd).unwrap(), 0);
        }
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn detach_wrong_or_unpublished_ack_and_receipt_exhaustion_never_seal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in [
        "unpublished",
        "wrong-reference",
        "wrong-terminal",
        "receipt-full",
    ] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = handoff_fixture(&registry);
        let mut pending = Some(accepted_detach(&mut core, &mut client, 1, None));
        let mut owner = Some(
            pending
                .as_mut()
                .unwrap()
                .take_attachment()
                .unwrap()
                .unwrap(),
        );
        if fault != "unpublished" {
            pending
                .take()
                .unwrap()
                .complete_detached(owner.take().unwrap())
                .unwrap();
            detached_terminal(&mut core, &mut client, 1);
        }
        // This direct private ACK fault cut exercises token matching and receipt
        // reservation; it is not evidence that a GUI sent this control.
        let state = core.state.as_mut().unwrap();
        let record = state.requests[state.index(1).unwrap()].as_ref().unwrap();
        let mut reference = *record.reference;
        let mut terminal = *record.terminal;
        if fault == "wrong-reference" {
            reference[0] ^= 1;
        }
        if fault == "wrong-terminal" {
            terminal[0] ^= 1;
        }
        let now = state.check().unwrap();
        if fault == "receipt-full" {
            for number in 1..=3 {
                state
                    .receipt(
                        number,
                        ControlKindV1::StopObservation,
                        ControlDispositionV1::NoCurrentTarget,
                        now,
                    )
                    .unwrap();
            }
            assert!(state.ack(4, &reference, &terminal, now).is_err());
        } else {
            state.ack(3, &reference, &terminal, now).unwrap();
            let receipt = state.controls.iter().flatten().last().unwrap();
            state
                .storage
                .with_bytes(&receipt.bytes, |bytes| {
                    let response = contract::decode_canonical_response_v1(
                        bytes,
                        contract::response::ResponseDecodeLimitsV1::default(),
                    )
                    .unwrap();
                    assert!(matches!(
                        response.record(),
                        UntrustedResponseV1::ControlReceipt {
                            control: ControlKindV1::AcknowledgeTerminal,
                            disposition: ControlDispositionV1::NoCurrentTarget,
                            ..
                        }
                    ));
                    Ok(())
                })
                .unwrap();
        }
        assert_eq!(state.count(), 1);
        assert!(!state.profile_detach_acked);
        assert!(!state.profile_output_retiring);
        core.close();
        drop(pending);
        drop(owner);
        client.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }
}

#[test]
fn detach_output_retirement_waits_for_every_core_output_class() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for output in ["control", "data", "invalidation"] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = handoff_fixture(&registry);
        let mut work = accepted_detach(&mut core, &mut client, 1, None);
        let owner = work.take_attachment().unwrap().unwrap();
        work.complete_detached(owner).unwrap();
        detached_terminal(&mut core, &mut client, 1);
        let state = core.state.as_mut().unwrap();
        let record = state.requests[state.index(1).unwrap()].as_ref().unwrap();
        let reference = *record.reference;
        let terminal = *record.terminal;
        let now = state.check().unwrap();
        let epilogue = state.profile_epilogue_deadline;
        // Private ACK/output checkpoints isolate each core-owned queue. Actual
        // encrypted ACK/receipt delivery is exercised by retired_raw_fixture.
        state.ack(2, &reference, &terminal, now).unwrap();
        assert!(state.profile_detach_acked);
        assert_eq!(state.count(), 0);
        assert!(state.controls.iter().any(Option::is_some));
        state.try_retire_profile_output().unwrap();
        assert!(
            !state.profile_output_retiring,
            "retired before queuing ACK receipt"
        );
        assert!(state.flush_outputs().unwrap());
        assert!(state.controls.iter().all(Option::is_none));
        let deadline = now.checked_add(CONTROL_NS).unwrap();
        match output {
            "control" => state
                .receipt(
                    3,
                    ControlKindV1::StopObservation,
                    ControlDispositionV1::NoCurrentTarget,
                    now,
                )
                .unwrap(),
            "data" => {
                state.data = Some(
                    state
                        .encode(
                            UntrustedResponseV1::RequestRejected {
                                request_number: 2,
                                command: CommandKindV1::ListProfiles,
                                refusal: RefusalV1::Unavailable,
                            },
                            BufferClassV1::Data,
                            deadline,
                            After::None,
                        )
                        .unwrap(),
                );
            }
            "invalidation" => {
                state.invalidation = Some(
                    state
                        .encode(
                            UntrustedResponseV1::Invalidation {
                                projection_generation: state.generation,
                                state: LifecycleStateV1::Unavailable,
                                terminal: false,
                            },
                            BufferClassV1::Invalidation,
                            deadline,
                            After::None,
                        )
                        .unwrap(),
                );
            }
            _ => unreachable!(),
        }
        state.try_retire_profile_output().unwrap();
        assert!(
            !state.profile_output_retiring,
            "retired with pending {output}"
        );
        bounded(|| {
            state.protocol.poll_once().unwrap();
            state.flush_outputs().unwrap();
            state.controls.iter().all(Option::is_none)
                && state.data.is_none()
                && state.invalidation.is_none()
        });
        state.try_retire_profile_output().unwrap();
        assert!(state.profile_output_retiring);
        assert_eq!(state.profile_epilogue_deadline, epilogue);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn sealed_detach_never_reads_later_commands_or_any_ordinary_control() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..9 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut gui, observer) = retired_raw_fixture(&registry);
        let token = [0x61; 16];
        let queued = if case < 4 {
            let command = match case {
                0 => UntrustedCommandV1::ExportDiagnostics,
                1 => UntrustedCommandV1::ListProfiles,
                2 => UntrustedCommandV1::SelectProfile {
                    profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &token).unwrap(),
                },
                3 => UntrustedCommandV1::Detach,
                _ => unreachable!(),
            };
            gui.queue_command_candidate(&request(2, command)).unwrap()
        } else {
            let control = match case {
                4 => UntrustedControlV1::ConsumeView { view_token: &token },
                5 => UntrustedControlV1::ReleaseView { view_token: &token },
                6 => UntrustedControlV1::AcknowledgeTerminal {
                    request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &token).unwrap(),
                    terminal_token: &token,
                },
                7 => UntrustedControlV1::StopObservation {
                    subscription_token: &token,
                },
                8 => UntrustedControlV1::ReleaseResource {
                    resource: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &token).unwrap(),
                },
                _ => unreachable!(),
            };
            gui.queue_control_candidate(
                &UntrustedControlRequestV1::new(&ATTACHMENT, 3, control).unwrap(),
            )
            .unwrap()
        };
        assert_eq!(queued, ProtocolQueueResultV1::Queued);
        bounded(|| {
            gui.poll_once().unwrap();
            observer
                .input
                .iter()
                .any(|fd| ioctl_fionread(fd).unwrap() > 0)
        });
        let unread = observer
            .input
            .each_ref()
            .map(|fd| ioctl_fionread(fd).unwrap());
        assert!(unread.iter().any(|count| *count > 0));
        let epilogue = core.state.as_ref().unwrap().profile_epilogue_deadline;
        for _ in 0..4 {
            core.poll_once().unwrap();
            core.wait_once().unwrap();
            assert!(core.take_profile_selection().unwrap().is_none());
            assert!(core.take_profile_detach().unwrap().is_none());
        }
        let state = core.state.as_ref().unwrap();
        assert!(state.profile_detach_acked && state.profile_output_retiring);
        assert_eq!(state.count(), 0);
        assert!(state.controls.iter().all(Option::is_none));
        assert!(state.data.is_none() && state.invalidation.is_none());
        assert_eq!(state.profile_epilogue_deadline, epilogue);
        for (fd, count) in observer.input.iter().zip(unread) {
            assert_eq!(
                ioctl_fionread(fd).unwrap(),
                count,
                "sealed core read later input"
            );
        }
        for fd in &observer.output {
            assert_eq!(
                ioctl_fionread(fd).unwrap(),
                0,
                "sealed core produced a later response"
            );
        }
        core.close();
        gui.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }
}

#[test]
fn sealed_detach_keeps_original_epilogue_and_registry_loss_fences_after_peer_close() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for expired in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = handoff_fixture(&registry);
        let mut work = accepted_detach(&mut core, &mut client, 1, None);
        let owner = work.take_attachment().unwrap().unwrap();
        work.complete_detached(owner).unwrap();
        detached_terminal(&mut core, &mut client, 1);
        acknowledge(&mut core, &mut client, 1);
        let epilogue = core.state.as_ref().unwrap().profile_epilogue_deadline;
        assert!(core.state.as_ref().unwrap().profile_output_retiring);
        client.close();
        core.poll_once().unwrap();
        core.wait_once().unwrap();
        assert_eq!(
            core.state.as_ref().unwrap().profile_epilogue_deadline,
            epilogue
        );
        if expired {
            // Private expiry cut complements the actual five-second test below;
            // it neither changes BOOTTIME nor renews a production allowance.
            core.state.as_mut().unwrap().profile_epilogue_deadline = Some(0);
        } else {
            drop(registry);
        }
        assert!(core.wait_once().is_err());
        assert!(core.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }
}

#[test]
fn profile_work_is_taken_only_after_accepted_and_requires_published_target() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);

    let mut unpublished = None;
    core.state
        .as_ref()
        .unwrap()
        .profiles
        .as_ref()
        .unwrap()
        .with_view(|view| {
            let UntrustedViewV1::ProfileList { entries } = view else {
                return Err(CoreSessionErrorV1);
            };
            unpublished = Some(*entries.get(0).ok_or(CoreSessionErrorV1)?.profile.opaque());
            Ok(())
        })
        .unwrap();
    for (number, token) in [(1, unpublished.unwrap()), (2, [0xa5; 16])] {
        let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &token).unwrap();
        queue(
            &mut core,
            &mut client,
            &request(number, UntrustedCommandV1::SelectProfile { profile }),
        );
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Rejected {
                request_number,
                command: CommandKindV1::SelectProfile,
                refusal: RefusalV1::Stale,
            } if request_number == number
        ));
        assert!(core.take_profile_selection().unwrap().is_none());
    }

    ready_list(&mut core, &mut client, 3);
    let names = consume_list(&mut core, &mut client, 3);
    acknowledge(&mut core, &mut client, 3);
    let mut work = accepted_selection(&mut core, &mut client, 4, &names[0].1);
    assert_eq!(work.slot(), ProfileSlotV1::One);
    let owner = work.take_attachment().unwrap().unwrap();
    assert!(work.take_attachment().is_err());
    work.return_busy(owner).unwrap();
    selection_terminal(&mut core, &mut client, 4, Err(RefusalV1::Busy));
    acknowledge(&mut core, &mut client, 4);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn profile_work_transfers_one_owner_then_projects_locked_and_switches_without_duplication() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    ready_list(&mut core, &mut client, 1);
    let first = consume_list(&mut core, &mut client, 1);
    acknowledge(&mut core, &mut client, 1);

    let mut work = accepted_selection(&mut core, &mut client, 2, &first[0].1);
    assert_eq!(work.slot(), ProfileSlotV1::One);
    let mut retained = work.take_attachment().unwrap().unwrap();
    retained.select(ProfileSlotV1::One).unwrap();
    work.complete_selected().unwrap();
    selection_terminal(&mut core, &mut client, 2, Ok(()));
    assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 2,
            kind: ViewKindV1::Lifecycle,
        })
    ));
    assert_eq!(
        client.with_peer_view(2, |view| matches!(
            view,
            UntrustedViewV1::Lifecycle {
                state: LifecycleStateV1::Locked
            }
        )),
        Ok(Some(true))
    );
    acknowledge(&mut core, &mut client, 2);

    // Beginning selection retired every old profile name, so relist first.
    ready_list(&mut core, &mut client, 3);
    let second = consume_list(&mut core, &mut client, 3);
    acknowledge(&mut core, &mut client, 3);
    assert!(second[0].1 != first[0].1, "retired profile name was reused");
    let mut switch = accepted_selection(&mut core, &mut client, 4, &second[1].1);
    assert_eq!(switch.slot(), ProfileSlotV1::Two);
    assert!(switch.take_attachment().unwrap().is_none());
    retained.select(ProfileSlotV1::Two).unwrap();
    switch.complete_selected().unwrap();
    selection_terminal(&mut core, &mut client, 4, Ok(()));
    assert_eq!(client.release_view(4), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Released {
            request_number: 4,
            ..
        })
    ));
    acknowledge(&mut core, &mut client, 4);

    core.close();
    client.close();
    retained.deselect().unwrap();
    retained.close();
    assert_eq!(pool.test_usage(), (0, 0));
}

#[test]
fn completed_selection_refuses_unobserved_same_slot_reselection_before_pipe_io() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for collected in [false, true] {
        for operation in ["hint", "selection-getter", "detach-getter", "poll", "wait"] {
            let (_files, registry) = registry(&[0]);
            let (pool, mut core, mut client, observer) = expiry_fixture(&registry);
            ready_list(&mut core, &mut client, 1);
            let profiles = consume_list(&mut core, &mut client, 1);
            acknowledge(&mut core, &mut client, 1);
            let mut work = accepted_selection(&mut core, &mut client, 2, &profiles[0].1);
            let mut owner = work.take_attachment().unwrap().unwrap();
            owner.select(ProfileSlotV1::One).unwrap();
            work.complete_selected().unwrap();
            if collected {
                assert!(core.run(State::collect_profile_selection).unwrap());
                assert!(core.state.as_ref().unwrap().profile_work.is_none());
            }
            // The caller still holds the one actual selected attachment. Neither
            // handoff collection nor any getter may adopt its newer incarnation.
            owner.deselect().unwrap();
            owner.select(ProfileSlotV1::One).unwrap();
            for fd in &observer.input {
                assert_eq!(ioctl_fionread(fd).unwrap(), 0);
            }
            let output_before = observer
                .output
                .each_ref()
                .map(|fd| ioctl_fionread(fd).unwrap());
            for fd in &observer.inject {
                assert_eq!(write(fd, &[0xa5; 7]).unwrap(), 7);
            }
            let refused = match operation {
                "hint" => core.has_pending_profile_handoff().is_err(),
                "selection-getter" => core.take_profile_selection().is_err(),
                "detach-getter" => core.take_profile_detach().is_err(),
                "poll" => core.poll_once().is_err(),
                "wait" => core.wait_once().is_err(),
                _ => unreachable!(),
            };
            assert!(refused, "stale selection survived completion or collection");
            assert!(core.is_closed());
            for fd in &observer.input {
                assert_eq!(ioctl_fionread(fd).unwrap(), 7, "stale input was read");
            }
            assert_eq!(
                observer
                    .output
                    .each_ref()
                    .map(|fd| ioctl_fionread(fd).unwrap()),
                output_before,
                "stale output was written"
            );
            close_and_check(&pool, &mut core, &mut client);
        }
    }
}

#[test]
fn completed_selection_allows_same_slot_noop_before_and_after_collection() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    ready_list(&mut core, &mut client, 1);
    let profiles = consume_list(&mut core, &mut client, 1);
    acknowledge(&mut core, &mut client, 1);
    let mut work = accepted_selection(&mut core, &mut client, 2, &profiles[0].1);
    let mut owner = work.take_attachment().unwrap().unwrap();
    owner.select(ProfileSlotV1::One).unwrap();
    work.complete_selected().unwrap();
    owner.select(ProfileSlotV1::One).unwrap();
    assert!(core.run(State::collect_profile_selection).unwrap());
    owner.select(ProfileSlotV1::One).unwrap();
    selection_terminal(&mut core, &mut client, 2, Ok(()));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn wrong_returned_owner_and_abandoned_ticket_close_without_owner_duplication() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in ["wrong-owner", "abandoned"] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = handoff_fixture(&registry);
        let mut competitor = registry.attach().unwrap();
        ready_list(&mut core, &mut client, 1);
        let names = consume_list(&mut core, &mut client, 1);
        acknowledge(&mut core, &mut client, 1);
        let mut work = accepted_selection(&mut core, &mut client, 2, &names[0].1);
        if fault == "wrong-owner" {
            let mut original = work.take_attachment().unwrap().unwrap();
            assert!(work.return_busy(competitor).is_err());
            assert!(core.poll_once().is_err());
            core.close();
            client.close();
            assert!(original.select(ProfileSlotV1::One).is_ok());
            original.deselect().unwrap();
            original.close();
        } else {
            drop(work);
            assert!(core.poll_once().is_err());
            assert!(competitor.select(ProfileSlotV1::One).is_ok());
            competitor.deselect().unwrap();
            core.close();
            client.close();
        }
        assert_eq!(pool.test_usage(), (0, 0));
    }
}

#[test]
fn starting_selection_invalidates_stale_views_before_owner_transfer() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    ready_list(&mut core, &mut client, 1);
    let names = consume_list(&mut core, &mut client, 1);
    acknowledge(&mut core, &mut client, 1);
    ready_list(&mut core, &mut client, 2);

    let mut work = accepted_selection(&mut core, &mut client, 3, &names[0].1);
    let owner = work.take_attachment().unwrap().unwrap();
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. })
    ));
    assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::NoView));
    work.return_busy(owner).unwrap();
    selection_terminal(&mut core, &mut client, 3, Err(RefusalV1::Busy));
    acknowledge(&mut core, &mut client, 2);
    acknowledge(&mut core, &mut client, 3);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn dropping_registry_fences_pending_profile_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    ready_list(&mut core, &mut client, 1);
    let names = consume_list(&mut core, &mut client, 1);
    acknowledge(&mut core, &mut client, 1);
    let work = accepted_selection(&mut core, &mut client, 2, &names[0].1);
    drop(registry);
    assert!(work.check_current().is_err());
    assert!(core.poll_once().is_err());
    drop(work);
    core.close();
    client.close();
    assert_eq!(pool.test_usage(), (0, 0));
}

#[test]
fn pending_work_expires_independently_without_another_core_poll() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    ready_list(&mut core, &mut client, 1);
    let names = consume_list(&mut core, &mut client, 1);
    acknowledge(&mut core, &mut client, 1);
    let mut work =
        accepted_selection_with_limit(&mut core, &mut client, 2, &names[0].1, Some(1_000_000_000));
    let owner = work.take_attachment().unwrap().unwrap();
    // Deliberately drive only the ticket, not the core. Repeated checks cannot
    // renew the admitted absolute BOOTTIME deadline.
    let began = std::time::Instant::now();
    while work.check_current().is_ok() {
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "work deadline was renewed"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(work.return_busy(owner).is_err());
    assert!(core.poll_once().is_err());
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn completion_without_selected_owner_and_work_after_core_close_refuse() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in ["unselected", "core-close"] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = handoff_fixture(&registry);
        ready_list(&mut core, &mut client, 1);
        let names = consume_list(&mut core, &mut client, 1);
        acknowledge(&mut core, &mut client, 1);
        let mut work = accepted_selection(&mut core, &mut client, 2, &names[0].1);
        let owner = work.take_attachment().unwrap().unwrap();
        if fault == "core-close" {
            core.close();
        }
        assert!(work.complete_selected().is_err());
        assert!(core.poll_once().is_err());
        drop(owner);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn detach_returns_same_unselected_owner_and_delivers_only_unacknowledged_cleanup() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for initially_selected in [false, true] {
        let (_files, registry) = registry(&[0, 1]);
        let (pool, mut core, mut client) = handoff_fixture(&registry);
        ready_list(&mut core, &mut client, 1);
        let first = consume_list(&mut core, &mut client, 1);
        acknowledge(&mut core, &mut client, 1);
        let mut retained = None;
        let (number, names) = if initially_selected {
            let mut selection = accepted_selection(&mut core, &mut client, 2, &first[0].1);
            let mut owner = selection.take_attachment().unwrap().unwrap();
            // This manual registry operation exercises bookkeeping, not native
            // selected-source startup, key custody, or cleanup evidence.
            owner.select(ProfileSlotV1::One).unwrap();
            selection.complete_selected().unwrap();
            selection_terminal(&mut core, &mut client, 2, Ok(()));
            assert_eq!(client.release_view(2), Ok(ViewControlResultV1::Queued));
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::View(PeerViewEventV1::Released {
                    request_number: 2,
                    disposition: ControlDispositionV1::Applied,
                })
            ));
            acknowledge(&mut core, &mut client, 2);
            ready_list(&mut core, &mut client, 3);
            let names = consume_list(&mut core, &mut client, 3);
            acknowledge(&mut core, &mut client, 3);
            retained = Some(owner);
            (4, names)
        } else {
            (2, first)
        };
        let mut work = accepted_detach(&mut core, &mut client, number, None);
        let transferred = work.take_attachment().unwrap();
        assert_eq!(transferred.is_none(), initially_selected);
        assert!(work.take_attachment().is_err());
        let mut owner = transferred.or(retained).unwrap();
        let watch = owner.observe_lifetime().unwrap();
        if initially_selected {
            owner.deselect().unwrap(); // No native cleanup is claimed.
        }
        work.complete_detached(owner).unwrap();
        detached_terminal(&mut core, &mut client, number);
        assert!(watch.observe().unwrap().selection().is_none());
        let reference = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &names[0].1).unwrap();
        refused_command(
            &mut core,
            &mut client,
            number + 1,
            UntrustedCommandV1::SelectProfile { profile: reference },
            RefusalV1::Unavailable,
        );
        acknowledge(&mut core, &mut client, number);
        assert_eq!(client.counts().unwrap().requests, 0);
        assert_eq!(client.counts().unwrap().retirement_receipts, 0);
        assert!(core.state.as_ref().unwrap().profile_detach_acked);
        assert!(core.state.as_ref().unwrap().profile_output_retiring);
        assert!(core.take_profile_selection().unwrap().is_none());
        assert!(core.take_profile_detach().unwrap().is_none());
        close_and_check(&pool, &mut core, &mut client);
        assert!(watch.observe().is_err());
    }
}

#[test]
fn detach_terminal_mode_rejects_every_later_command_before_and_after_completion() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    ready_list(&mut core, &mut client, 1);
    let names = consume_list(&mut core, &mut client, 1);
    acknowledge(&mut core, &mut client, 1);
    let mut work = accepted_detach(&mut core, &mut client, 2, None);
    let owner = work.take_attachment().unwrap().unwrap();
    let mut number = 3;
    for command in [
        UntrustedCommandV1::Detach,
        UntrustedCommandV1::ExportDiagnostics,
        UntrustedCommandV1::ListProfiles,
        UntrustedCommandV1::SelectProfile {
            profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &names[0].1).unwrap(),
        },
    ] {
        refused_command(
            &mut core,
            &mut client,
            number,
            command,
            RefusalV1::Unavailable,
        );
        number += 1;
    }
    work.check_current().unwrap();
    work.complete_detached(owner).unwrap();
    detached_terminal(&mut core, &mut client, 2);
    for command in [
        UntrustedCommandV1::Detach,
        UntrustedCommandV1::ExportDiagnostics,
        UntrustedCommandV1::ListProfiles,
        UntrustedCommandV1::SelectProfile {
            profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &names[0].1).unwrap(),
        },
    ] {
        refused_command(
            &mut core,
            &mut client,
            number,
            command,
            RefusalV1::Unavailable,
        );
        number += 1;
    }
    acknowledge(&mut core, &mut client, 2);
    assert!(core.state.as_ref().unwrap().profile_detach_acked);
    assert!(core.state.as_ref().unwrap().profile_output_retiring);
    assert_eq!(client.counts().unwrap().requests, 0);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn detach_refuses_wrong_or_still_selected_returned_owners() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for wrong_owner in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = handoff_fixture(&registry);
        let mut competitor = registry.attach().unwrap();
        let mut work = accepted_detach(&mut core, &mut client, 1, None);
        let mut original = work.take_attachment().unwrap().unwrap();
        if wrong_owner {
            assert!(work.complete_detached(competitor).is_err());
            assert!(core.poll_once().is_err());
            // Refusing a foreign owner did not consume the retained original.
            original.select(ProfileSlotV1::One).unwrap();
            original.deselect().unwrap();
            original.close();
        } else {
            original.select(ProfileSlotV1::One).unwrap();
            assert!(work.complete_detached(original).is_err());
            assert!(core.poll_once().is_err());
            competitor.select(ProfileSlotV1::One).unwrap();
            competitor.deselect().unwrap();
            competitor.close();
        }
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn abandoned_detach_and_detach_after_core_or_registry_loss_cannot_complete() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in ["abandoned", "core-close", "registry-close"] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = handoff_fixture(&registry);
        let mut work = accepted_detach(&mut core, &mut client, 1, None);
        let owner = work.take_attachment().unwrap().unwrap();
        if fault == "abandoned" {
            drop(work);
            assert!(core.poll_once().is_err());
            drop(owner);
        } else {
            if fault == "core-close" {
                core.close();
            } else {
                drop(registry);
            }
            assert!(work.check_current().is_err());
            assert!(work.complete_detached(owner).is_err());
            assert!(core.poll_once().is_err());
        }
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn detach_work_keeps_original_deadline_without_core_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    let mut work = accepted_detach(&mut core, &mut client, 1, Some(1_000_000_000));
    let owner = work.take_attachment().unwrap().unwrap();
    let began = std::time::Instant::now();
    while work.check_current().is_ok() {
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "detach deadline was renewed"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(work.check_current().is_err());
    assert!(work.complete_detached(owner).is_err());
    assert!(core.poll_once().is_err());
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn pending_selection_refuses_detach_busy_without_latching_terminal_mode() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    ready_list(&mut core, &mut client, 1);
    let names = consume_list(&mut core, &mut client, 1);
    acknowledge(&mut core, &mut client, 1);
    let mut selection = accepted_selection(&mut core, &mut client, 2, &names[0].1);
    // A wrong-kind getter must not consume or abandon selection's shared work.
    assert!(core.take_profile_detach().unwrap().is_none());
    let owner = selection.take_attachment().unwrap().unwrap();
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
            state: LifecycleStateV1::Unavailable,
            terminal: false,
            ..
        })
    ));
    refused_command(
        &mut core,
        &mut client,
        3,
        UntrustedCommandV1::Detach,
        RefusalV1::Busy,
    );
    assert!(!core.state.as_ref().unwrap().profile_detaching);
    assert!(!core.state.as_ref().unwrap().profile_detach_acked);
    assert!(!core.state.as_ref().unwrap().profile_output_retiring);
    assert!(core.take_profile_detach().unwrap().is_none());
    selection.check_current().unwrap();
    selection.return_busy(owner).unwrap();
    selection_terminal(&mut core, &mut client, 2, Err(RefusalV1::Busy));
    acknowledge(&mut core, &mut client, 2);
    ready_list(&mut core, &mut client, 4);
    consume_list(&mut core, &mut client, 4);
    acknowledge(&mut core, &mut client, 4);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn detach_is_unavailable_without_the_optional_handoff_constructor() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for list_only in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = if list_only {
            fixture(&registry)
        } else {
            ordinary_fixture()
        };
        refused_command(
            &mut core,
            &mut client,
            1,
            UntrustedCommandV1::Detach,
            RefusalV1::Unavailable,
        );
        assert!(core.take_profile_detach().unwrap().is_none());
        assert!(core.take_profile_selection().unwrap().is_none());
        assert!(!core.state.as_ref().unwrap().profile_detach_acked);
        assert!(!core.state.as_ref().unwrap().profile_output_retiring);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn detach_retires_existing_views_and_names_before_returning_the_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    ready_list(&mut core, &mut client, 1);
    let names = consume_list(&mut core, &mut client, 1);
    acknowledge(&mut core, &mut client, 1);
    ready_list(&mut core, &mut client, 2);

    let mut work = accepted_detach(&mut core, &mut client, 3, None);
    assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::NoView));
    {
        let profiles = core.state.as_ref().unwrap().profiles.as_ref().unwrap();
        assert_eq!(profiles.reference_count(), 0);
        for (_, name) in &names {
            assert_eq!(profiles.resolve(name).unwrap(), None);
        }
    }
    let owner = work.take_attachment().unwrap().unwrap();
    work.complete_detached(owner).unwrap();
    detached_terminal(&mut core, &mut client, 3);
    acknowledge(&mut core, &mut client, 3);
    let epilogue = core.state.as_ref().unwrap().profile_epilogue_deadline;
    assert!(core.state.as_ref().unwrap().profile_detach_acked);
    assert!(!core.state.as_ref().unwrap().profile_output_retiring);
    assert_eq!(core.state.as_ref().unwrap().count(), 1);
    refused_command(
        &mut core,
        &mut client,
        4,
        UntrustedCommandV1::ListProfiles,
        RefusalV1::Unavailable,
    );
    assert!(!core.state.as_ref().unwrap().profile_output_retiring);
    acknowledge(&mut core, &mut client, 2);
    assert!(core.state.as_ref().unwrap().profile_output_retiring);
    assert_eq!(core.state.as_ref().unwrap().count(), 0);
    assert_eq!(
        core.state.as_ref().unwrap().profile_epilogue_deadline,
        epilogue
    );
    {
        let profiles = core.state.as_ref().unwrap().profiles.as_ref().unwrap();
        assert_eq!(profiles.reference_count(), 0);
        for (_, name) in &names {
            assert_eq!(profiles.resolve(name).unwrap(), None);
        }
    }
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn detach_epilogue_starts_at_completion_not_collection_and_survives_ack_until_expiry() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = handoff_fixture(&registry);
    let mut work = accepted_detach(&mut core, &mut client, 1, None);
    let owner = work.take_attachment().unwrap().unwrap();
    let state = core.state.as_mut().unwrap();
    let index = state.index(1).unwrap();
    let original_work_deadline = state.requests[index].as_ref().unwrap().work_deadline;
    assert_eq!(state.profile_epilogue_deadline, None);
    let before_completion = state.protocol.current_time().unwrap();
    work.complete_detached(owner).unwrap();
    let after_completion = state.protocol.current_time().unwrap();
    assert_eq!(state.profile_epilogue_deadline, None);

    // Delay actual core collection, not the checked ticket completion. Clock
    // reads do not collect the outcome or advance the core state machine.
    thread::sleep(Duration::from_millis(30));
    let before_collection = state.protocol.current_time().unwrap();
    assert!(before_collection > after_completion);
    core.poll_once().unwrap();
    let state = core.state.as_ref().unwrap();
    let epilogue = state.profile_epilogue_deadline.unwrap();
    assert_eq!(CONTROL_NS, 5_000_000_000);
    assert!(epilogue >= before_completion.checked_add(CONTROL_NS).unwrap());
    assert!(epilogue <= after_completion.checked_add(CONTROL_NS).unwrap());
    assert!(epilogue < before_collection.checked_add(CONTROL_NS).unwrap());
    assert_eq!(
        state.requests[index].as_ref().unwrap().work_deadline,
        original_work_deadline,
        "collecting detach renewed its original request allowance"
    );

    detached_terminal(&mut core, &mut client, 1);
    assert_eq!(
        core.state.as_ref().unwrap().profile_epilogue_deadline,
        Some(epilogue)
    );
    for (number, command) in [
        (2, UntrustedCommandV1::ListProfiles),
        (3, UntrustedCommandV1::ExportDiagnostics),
        (4, UntrustedCommandV1::Detach),
    ] {
        refused_command(
            &mut core,
            &mut client,
            number,
            command,
            RefusalV1::Unavailable,
        );
        assert_eq!(
            core.state.as_ref().unwrap().profile_epilogue_deadline,
            Some(epilogue)
        );
    }
    acknowledge(&mut core, &mut client, 1);
    assert_eq!(client.counts().unwrap().requests, 0);
    assert_eq!(client.counts().unwrap().retirement_receipts, 0);
    assert!(core.state.as_ref().unwrap().profile_output_retiring);
    assert_eq!(
        core.state.as_ref().unwrap().profile_epilogue_deadline,
        Some(epilogue)
    );
    let state = core.state.as_mut().unwrap();
    assert_eq!(state.profiles.as_ref().unwrap().reference_count(), 0);
    let now = state.protocol.current_time().unwrap();
    let remaining = epilogue.checked_sub(now).unwrap();
    assert!(remaining <= CONTROL_NS);
    // One actual elapsed BOOTTIME expiry under the unchanged five-second
    // allowance; no clock injection, runtime polling, or native cleanup claim.
    thread::sleep(Duration::from_nanos(remaining + 1_000_000));
    assert!(core.poll_once().is_err());
    assert!(core.is_closed());
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn completed_detach_expires_before_collection_or_any_resumed_pipe_io() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for operation in ["selection-getter", "detach-getter", "poll", "wait"] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client, observer) = expiry_fixture(&registry);
        let mut observation_clock = crate::clock::ProtocolClock::new().unwrap();
        observation_clock.completed().unwrap();
        let mut work = accepted_detach(&mut core, &mut client, 1, None);
        let owner = work.take_attachment().unwrap().unwrap();
        work.complete_detached(owner).unwrap();
        let state = core.state.as_mut().unwrap();
        assert_eq!(state.profile_epilogue_deadline, None);
        let original = state.requests[state.index(1).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline;
        // Use an independent checked clock. protocol.current_time() also runs
        // transport checks, so it must not observe the buffered input below.
        let latest_expiry = observation_clock
            .current_time()
            .unwrap()
            .checked_add(CONTROL_NS)
            .unwrap();
        assert!(latest_expiry < original);
        for fd in observer.input.iter().chain(&observer.output) {
            assert_eq!(ioctl_fionread(fd).unwrap(), 0);
        }
        // Both encrypted input pipes retain deliberately invalid synthetic bytes.
        // A protocol read/error is not a valid substitute for the earlier fence.
        for fd in &observer.inject {
            assert_eq!(write(fd, &[0xa5; 7]).unwrap(), 7);
        }
        thread::sleep(Duration::from_nanos(CONTROL_NS + 1_000_000));
        let now = observation_clock.current_time().unwrap();
        assert!(now >= latest_expiry && now < original);
        assert_eq!(state.profile_epilogue_deadline, None);
        let refused = match operation {
            "selection-getter" => core.take_profile_selection().is_err(),
            "detach-getter" => core.take_profile_detach().is_err(),
            "poll" => core.poll_once().is_err(),
            "wait" => core.wait_once().is_err(),
            _ => unreachable!(),
        };
        assert!(refused, "expired uncollected detach remained usable");
        assert!(core.is_closed());
        for fd in &observer.input {
            assert_eq!(
                ioctl_fionread(fd).unwrap(),
                7,
                "resumed core read expired input"
            );
        }
        for fd in &observer.output {
            assert_eq!(
                ioctl_fionread(fd).unwrap(),
                0,
                "resumed core wrote expired output"
            );
        }
        close_and_check(&pool, &mut core, &mut client);
    }
}
