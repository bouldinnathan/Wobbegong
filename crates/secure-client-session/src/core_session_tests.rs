//! Actual encrypted-pipe tests for bounded core/client bookkeeping.
//! Synthetic peer records and diagnostics are not native authorization.

use super::*;
use crate::{
    LinuxRequestClientV1, PeerRequestEventV1, PeerViewEventV1, StoragePoolV1, TerminalRetirementV1,
    ViewControlResultV1,
};
use channel::{LinuxPipeDescriptorsV1, TlsPeerMaterialV1};
use contract::{
    command::{UntrustedCommandV1, UntrustedRequestV1},
    response::{ControlDispositionV1, RefusalV1},
};
use rustix::{
    fd::OwnedFd,
    pipe::{PipeFlags, pipe_with},
};
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
    thread,
    time::{Duration, Instant},
    vec::Vec,
};

#[allow(dead_code)]
#[allow(
    clippy::duplicate_mod,
    reason = "Independent cfg(test) suites reuse fixed public certificate data."
)]
#[path = "../../secure-client-channel/src/tls_fixtures.rs"]
mod fixtures;
use fixtures::{CA_DER, CORE_DER, GUI_DER, public_test_pkcs8};

pub(super) const ATTACHMENT: [u8; 16] = [0xd1; 16];

pub(super) fn bounded(mut work: impl FnMut() -> bool) {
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

pub(super) fn protocols() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1) {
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

pub(super) fn prime_storage_slots(storage: &mut AttachmentStorageV1, count: usize) {
    // Slot-table capacity stays charged after payload retirement. Establish the
    // required empty capacity before measuring per-request lifecycle accounting.
    let handles: Vec<_> = (0..count)
        .map(|_| storage.copy_from(BufferClassV1::Data, &[]).unwrap())
        .collect();
    drop(handles);
}

pub(super) fn fixture() -> (StoragePoolV1, LinuxCoreSessionV1, LinuxRequestClientV1) {
    fixture_with_data_slots(0)
}

fn fixture_with_data_slots(
    count: usize,
) -> (StoragePoolV1, LinuxCoreSessionV1, LinuxRequestClientV1) {
    let mut pool = StoragePoolV1::test_isolated();
    let (mut core_protocol, mut client_protocol) = protocols();
    bounded(|| {
        core_protocol.poll_once().unwrap();
        client_protocol.poll_once().unwrap();
        core_protocol.is_ready().unwrap() && client_protocol.is_ready().unwrap()
    });
    let mut core_storage = pool.attach().unwrap();
    let mut client_storage = pool.attach().unwrap();
    prime_storage_slots(&mut core_storage, count);
    prime_storage_slots(&mut client_storage, count);
    let core = LinuxCoreSessionV1::new(core_protocol, core_storage).unwrap();
    let client = LinuxRequestClientV1::new(client_protocol, client_storage).unwrap();
    (pool, core, client)
}

pub(super) fn ready_protocols() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1) {
    let (mut core, mut gui) = protocols();
    bounded(|| {
        core.poll_once().unwrap();
        gui.poll_once().unwrap();
        core.is_ready().unwrap() && gui.is_ready().unwrap()
    });
    (core, gui)
}

pub(super) fn request(
    number: u64,
    command: UntrustedCommandV1<'static>,
) -> UntrustedRequestV1<'static> {
    UntrustedRequestV1::new(&ATTACHMENT, number, command).unwrap()
}

pub(super) fn queue(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    value: &UntrustedRequestV1<'_>,
) {
    bounded(|| match client.queue_command(value).unwrap() {
        ProtocolQueueResultV1::Queued => true,
        ProtocolQueueResultV1::Backpressure | ProtocolQueueResultV1::NotReady => {
            core.poll_once().unwrap();
            client.poll_once().unwrap();
            false
        }
    });
}

pub(super) fn next_event(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
) -> PeerRequestEventV1 {
    let mut event = None;
    bounded(|| {
        core.poll_once().unwrap();
        match client.with_next_event(|value| value).unwrap() {
            Some(value) => {
                event = Some(value);
                true
            }
            None => false,
        }
    });
    event.unwrap()
}

fn ready_export(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1, number: u64) {
    queue(
        core,
        client,
        &request(number, UntrustedCommandV1::ExportDiagnostics),
    );
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Accepted { request_number, command: CommandKindV1::ExportDiagnostics }
            if request_number == number
    ));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Terminal {
            request_number,
            command: CommandKindV1::ExportDiagnostics,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        } if request_number == number
    ));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number,
            kind: ViewKindV1::RedactedDiagnostics,
        }) if request_number == number
    ));
}

pub(super) fn acknowledge(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    request_number: u64,
) {
    assert_eq!(
        client.acknowledge_terminal(request_number),
        Ok(TerminalRetirementV1::Queued)
    );
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::RetirementReceipt {
            disposition: ControlDispositionV1::Applied,
            ..
        }
    ));
}

pub(super) fn close_and_check(
    pool: &StoragePoolV1,
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
) {
    core.close();
    client.close();
    assert_eq!(pool.test_usage(), (0, 0));
}

#[test]
fn diagnostics_consume_delivers_exact_attachment_counts_then_acknowledges() {
    let (pool, mut core, mut client) = fixture();
    ready_export(&mut core, &mut client, 1);
    assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 1,
            kind: ViewKindV1::RedactedDiagnostics,
        })
    ));
    assert_eq!(
        client.with_peer_view(1, |payload| matches!(
            payload,
            UntrustedViewV1::RedactedDiagnostics {
                profiles: 0,
                pending: 1,
                retained_requests: 1,
                views: 1,
                subscriptions: 0,
                resource_references: 1,
                lifecycle: LifecycleStateV1::Unavailable,
            }
        )),
        Ok(Some(true))
    );
    acknowledge(&mut core, &mut client, 1);
    assert_eq!(core.state.as_ref().unwrap().count(), 0);
    assert_eq!(client.counts().unwrap().requests, 0);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn diagnostics_release_without_consuming_then_acknowledges() {
    let (pool, mut core, mut client) = fixture();
    ready_export(&mut core, &mut client, 1);
    assert_eq!(client.release_view(1), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Released {
            request_number: 1,
            disposition: ControlDispositionV1::Applied,
        })
    ));
    assert_eq!(client.with_peer_view(1, |_| ()), Ok(None));
    acknowledge(&mut core, &mut client, 1);
    assert_eq!(core.state.as_ref().unwrap().count(), 0);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn repeated_completed_cycles_retire_storage_and_never_reuse_issued_names() {
    let (pool, mut core, mut client) = fixture_with_data_slots(2);
    let baseline = pool.test_usage();
    let mut names = Zeroizing::new(Vec::new());
    for number in 1..=4 {
        ready_export(&mut core, &mut client, number);
        let request = core
            .state
            .as_ref()
            .unwrap()
            .requests
            .iter()
            .flatten()
            .find(|value| value.number == number)
            .unwrap();
        let current = [*request.reference, *request.terminal, *request.view];
        assert!(
            current
                .iter()
                .all(|value| names.iter().all(|old| old != value)),
            "issued fixture names were reused across kinds"
        );
        names.extend_from_slice(&current);
        assert_eq!(client.release_view(number), Ok(ViewControlResultV1::Queued));
        next_event(&mut core, &mut client);
        acknowledge(&mut core, &mut client, number);
        assert_eq!(core.state.as_ref().unwrap().count(), 0);
        assert_eq!(pool.test_usage(), baseline);
    }
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn unsupported_commands_are_rejected_without_acceptance_or_core_records() {
    let commands = [UntrustedCommandV1::ListProfiles, UntrustedCommandV1::Unlock];
    for command in commands {
        let (pool, mut core, mut client) = fixture();
        let number = 1;
        queue(&mut core, &mut client, &request(number, command));
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Rejected {
                request_number,
                refusal: RefusalV1::Unavailable,
                ..
            } if request_number == number
        ));
        assert_eq!(core.state.as_ref().unwrap().count(), 0);
        assert_eq!(client.counts().unwrap().requests, 0);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn eight_finished_unacknowledged_views_hold_the_cap_until_terminal_ack() {
    let (pool, mut core, mut client) = fixture();
    for number in 1..=8 {
        ready_export(&mut core, &mut client, number);
        if number % 2 == 0 {
            assert_eq!(client.release_view(number), Ok(ViewControlResultV1::Queued));
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::View(PeerViewEventV1::Released {
                    request_number,
                    disposition: ControlDispositionV1::Applied,
                }) if request_number == number
            ));
        } else {
            assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::View(PeerViewEventV1::Available {
                    request_number,
                    kind: ViewKindV1::RedactedDiagnostics,
                }) if request_number == number
            ));
        }
    }
    assert_eq!(core.state.as_ref().unwrap().views(), 8);

    queue(
        &mut core,
        &mut client,
        &request(9, UntrustedCommandV1::ExportDiagnostics),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 9,
            command: CommandKindV1::ExportDiagnostics,
            refusal: RefusalV1::Limit,
        }
    ));
    acknowledge(&mut core, &mut client, 1);
    ready_export(&mut core, &mut client, 10);
    assert_eq!(core.state.as_ref().unwrap().views(), 8);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn wrong_role_and_used_core_protocol_are_consumed_and_refused() {
    {
        let mut pool = StoragePoolV1::test_isolated();
        let (mut core, gui) = ready_protocols();
        assert!(LinuxCoreSessionV1::new(gui, pool.attach().unwrap()).is_err());
        core.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }
    {
        let mut pool = StoragePoolV1::test_isolated();
        let (mut core, mut gui) = ready_protocols();
        assert_eq!(
            gui.queue_command_candidate(&request(1, UntrustedCommandV1::ListProfiles)),
            Ok(ProtocolQueueResultV1::Queued)
        );
        bounded(|| {
            gui.poll_once().unwrap();
            core.with_next_incoming(|incoming| {
                assert!(matches!(incoming, IncomingProtocolV1::Command(_)));
            })
            .unwrap()
            .is_some()
        });
        assert!(LinuxCoreSessionV1::new(core, pool.attach().unwrap()).is_err());
        gui.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }
    {
        let mut pool = StoragePoolV1::test_isolated();
        let (mut core, mut gui) = ready_protocols();
        let response = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::RequestRejected {
                request_number: 1,
                command: CommandKindV1::ListProfiles,
                refusal: RefusalV1::Unavailable,
            },
        )
        .unwrap();
        assert_eq!(
            core.queue_response_candidate(&response),
            Ok(ProtocolQueueResultV1::Queued)
        );
        assert!(LinuxCoreSessionV1::new(core, pool.attach().unwrap()).is_err());
        gui.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }
    {
        let mut pool = StoragePoolV1::test_isolated();
        let (mut core, mut gui) = ready_protocols();
        let control = contract::response::UntrustedControlRequestV1::new(
            &ATTACHMENT,
            1,
            UntrustedControlV1::ReleaseView {
                view_token: &[0xd3; 16],
            },
        )
        .unwrap();
        assert_eq!(
            gui.queue_control_candidate(&control),
            Ok(ProtocolQueueResultV1::Queued)
        );
        bounded(|| {
            gui.poll_once().unwrap();
            core.with_next_incoming(|incoming| {
                assert!(matches!(incoming, IncomingProtocolV1::Control(_)));
            })
            .unwrap()
            .is_some()
        });
        assert!(LinuxCoreSessionV1::new(core, pool.attach().unwrap()).is_err());
        gui.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }
    {
        let mut pool = StoragePoolV1::test_isolated();
        let (core, mut gui) = ready_protocols();
        let mut storage = pool.attach().unwrap();
        let dirty = storage
            .copy_from(BufferClassV1::Data, b"public fixture")
            .unwrap();
        assert!(LinuxCoreSessionV1::new(core, storage).is_err());
        drop(dirty);
        gui.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }
}

#[test]
fn closing_either_composed_owner_releases_all_charged_records() {
    let (pool, mut core, mut client) = fixture();
    ready_export(&mut core, &mut client, 1);
    assert!(pool.test_usage().0 > 0);
    core.close();
    client.close();
    assert_eq!(pool.test_usage(), (0, 0));
}

fn assert_operation_closed(
    pool: &StoragePoolV1,
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    populated_bytes: usize,
) {
    // Observe the guard's cleanup before any further call can close either owner.
    assert!(core.is_closed());
    assert!(core.state.is_none());
    assert!(!client.is_closed());
    let (remaining_bytes, attachments) = pool.test_usage();
    assert_eq!(attachments, 1);
    assert!(remaining_bytes > 0 && remaining_bytes < populated_bytes);

    let called = Cell::new(false);
    assert!(
        core.run(|_| {
            called.set(true);
            Ok(())
        })
        .is_err()
    );
    assert!(!called.get());
    assert!(core.poll_once().is_err());
    assert!(core.wait_once().is_err());

    // Actual pipe closure must refuse immediately, not after a fixture timeout.
    assert!(client.poll_once().is_err());
    assert!(client.is_closed());
    assert_eq!(pool.test_usage(), (0, 0));
}

struct OperationReturned(Rc<Cell<usize>>);

impl Drop for OperationReturned {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

fn assert_operation_postcheck_refuses(invalidate: impl FnOnce(&mut State)) {
    let (pool, mut core, mut client) = fixture();
    ready_export(&mut core, &mut client, 1);
    let (populated_bytes, attachments) = pool.test_usage();
    assert_eq!(attachments, 2);
    let calls = Cell::new(0);
    let drops = Rc::new(Cell::new(0));
    let result = core.run(|state| {
        calls.set(calls.get() + 1);
        assert_eq!(state.count(), 1);
        invalidate(state);
        Ok(OperationReturned(Rc::clone(&drops)))
    });
    assert!(result.is_err());
    assert_eq!(calls.get(), 1);
    // The callback succeeded, but no result may escape a failed postcheck.
    assert_eq!(drops.get(), 1);
    assert_operation_closed(&pool, &mut core, &mut client, populated_bytes);
}

#[test]
fn operation_guard_success_keeps_state_and_protocol_in_place() {
    let (pool, mut core, mut client) = fixture();
    ready_export(&mut core, &mut client, 1);
    let state = core.state.as_ref().unwrap();
    let state_address = core::ptr::from_ref(state);
    let protocol_address = core::ptr::from_ref(&state.protocol);
    let record = state.requests.iter().flatten().next().unwrap();
    let work_deadline = record.work_deadline;
    let view_deadline = record.snapshot.as_ref().unwrap().deadline;
    let usage = pool.test_usage();
    let calls = Cell::new(0);
    assert_eq!(
        core.run(|state| {
            calls.set(calls.get() + 1);
            assert!(core::ptr::from_ref(state).eq(&state_address));
            assert!(core::ptr::from_ref(&state.protocol).eq(&protocol_address));
            assert_eq!(state.count(), 1);
            Ok(17)
        }),
        Ok(17)
    );
    assert_eq!(calls.get(), 1);
    let state = core.state.as_ref().unwrap();
    assert!(core::ptr::from_ref(state).eq(&state_address));
    assert!(core::ptr::from_ref(&state.protocol).eq(&protocol_address));
    let record = state.requests.iter().flatten().next().unwrap();
    assert_eq!(record.work_deadline, work_deadline);
    assert_eq!(record.snapshot.as_ref().unwrap().deadline, view_deadline);
    assert_eq!(pool.test_usage(), usage);
    assert!(!core.is_closed());
    acknowledge(&mut core, &mut client, 1);
    assert_eq!(core.state.as_ref().unwrap().count(), 0);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn operation_guard_precheck_failure_never_enters_callback() {
    let (pool, mut core, mut client) = fixture();
    ready_export(&mut core, &mut client, 1);
    let populated_bytes = pool.test_usage().0;
    core.state.as_mut().unwrap().clock.close();
    let called = Cell::new(false);
    assert!(
        core.run(|_| {
            called.set(true);
            Ok(())
        })
        .is_err()
    );
    assert!(!called.get());
    assert_operation_closed(&pool, &mut core, &mut client, populated_bytes);
}

#[test]
fn operation_guard_callback_error_closes_core_and_actual_peer() {
    let (pool, mut core, mut client) = fixture();
    ready_export(&mut core, &mut client, 1);
    let populated_bytes = pool.test_usage().0;
    let called = Cell::new(false);
    assert!(
        core.run::<()>(|_| {
            called.set(true);
            Err(CoreSessionErrorV1)
        })
        .is_err()
    );
    assert!(called.get());
    assert_operation_closed(&pool, &mut core, &mut client, populated_bytes);
}

#[test]
fn operation_guard_callback_unwind_closes_core_and_actual_peer() {
    let (pool, mut core, mut client) = fixture();
    ready_export(&mut core, &mut client, 1);
    let populated_bytes = pool.test_usage().0;
    let called = Cell::new(false);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _ = core.run::<()>(|_| {
            called.set(true);
            panic!("fixed core operation callback fault");
        });
    }));
    assert!(result.is_err());
    assert!(called.get());
    assert_operation_closed(&pool, &mut core, &mut client, populated_bytes);
}

#[test]
fn operation_guard_storage_postcheck_failure_drops_successful_result() {
    assert_operation_postcheck_refuses(|state| state.storage.close());
}

#[test]
fn operation_guard_transport_postcheck_failure_drops_successful_result() {
    assert_operation_postcheck_refuses(|state| state.protocol.close());
}

#[test]
fn operation_guard_clock_postcheck_failure_drops_successful_result() {
    assert_operation_postcheck_refuses(|state| state.clock.close());
}
