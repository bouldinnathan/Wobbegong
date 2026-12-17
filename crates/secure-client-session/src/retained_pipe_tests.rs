//! Real encrypted protocol-to-storage evidence with public synthetic credentials.
//! Isolated private ledgers avoid contention with the public singleton test.
//! Retaining syntax is not native authorization or wire reference issuance.

use super::*;
use crate::{IncomingProtocolV1, LinuxProtocolOwnerV1, ProtocolErrorV1, ProtocolQueueResultV1};
use channel::{LinuxPipeDescriptorsV1, TlsPeerMaterialV1};
use contract::{
    command::{
        CommandDecodeLimitsV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1,
        UntrustedRequestV1,
    },
    decode_canonical_command_v1, decode_canonical_control_v1, encode_command_into_v1,
    encode_control_into_v1, encoded_command_len_v1, encoded_control_len_v1,
    response::{UntrustedControlRequestV1, UntrustedControlV1},
};
use rustix::{
    fd::OwnedFd,
    pipe::{PipeFlags, pipe_with},
};
use std::{
    thread,
    time::{Duration, Instant},
    vec,
};

#[allow(dead_code)]
#[allow(
    clippy::duplicate_mod,
    reason = "Independent cfg(test) modules reuse the same fixed public certificate data."
)]
#[path = "../../secure-client-channel/src/tls_fixtures.rs"]
mod fixtures;
use fixtures::{CA_DER, CORE_DER, GUI_DER, public_test_pkcs8};

const ATTACHMENT: [u8; 16] = [0xc1; 16];
const CONVERSATION: [u8; 16] = [0xc2; 16];
const VIEW: [u8; 16] = [0xc3; 16];
const BODY: &str = "Public synthetic draft: Café e\u{301} \0";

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

fn paired() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1) {
    let (ci, go) = pipe();
    let (gi, co) = pipe();
    let (di, gdo) = pipe();
    let (gdi, d_o) = pipe();
    let core_pipes = LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap();
    let gui_pipes = LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap();
    let mut core = LinuxProtocolOwnerV1::core(material(true), ATTACHMENT, core_pipes).unwrap();
    let mut gui = LinuxProtocolOwnerV1::gui(material(false), ATTACHMENT, gui_pipes).unwrap();
    bounded(|| {
        core.poll_once().unwrap();
        gui.poll_once().unwrap();
        core.is_ready().unwrap() && gui.is_ready().unwrap()
    });
    (core, gui)
}

fn request(number: u64) -> UntrustedRequestV1<'static> {
    UntrustedRequestV1::new(
        &ATTACHMENT,
        number,
        UntrustedCommandV1::PrepareDraft {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &CONVERSATION)
                .unwrap(),
            body: BODY,
        },
    )
    .unwrap()
}

fn expected_command(number: u64) -> Vec<u8> {
    let value = request(number);
    let mut bytes = vec![0; encoded_command_len_v1(&value).unwrap()];
    encode_command_into_v1(&value, &mut bytes).unwrap();
    bytes
}

fn capture_command(
    storage: &mut AttachmentStorageV1,
    incoming: IncomingProtocolV1<'_>,
) -> Result<RetainedBytesV1, StorageErrorV1> {
    let IncomingProtocolV1::Command(command) = incoming else {
        panic!("unexpected typed fixture family");
    };
    let required = encoded_command_len_v1(&command).unwrap();
    // The callback receives only borrowed typed syntax. Canonical re-encoding
    // copies it directly into a reserved zeroed block, without an uncharged
    // intermediate receive buffer. The handle escapes only through this Result.
    storage.capture(BufferClassV1::Data, required, |output| {
        let used = encode_command_into_v1(&command, output).unwrap();
        assert_eq!(used, required);
        Ok(())
    })
}

fn receive_command(
    core: &mut LinuxProtocolOwnerV1,
    gui: &mut LinuxProtocolOwnerV1,
    storage: &mut AttachmentStorageV1,
    number: u64,
) -> RetainedBytesV1 {
    assert_eq!(
        gui.queue_command_candidate(&request(number)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    let mut received = None;
    bounded(|| {
        gui.poll_once().unwrap();
        if let Some(value) = core
            .with_next_incoming(|incoming| capture_command(storage, incoming))
            .unwrap()
        {
            received = Some(value.unwrap());
            true
        } else {
            false
        }
    });
    received.unwrap()
}

fn same(actual: &[u8], expected: &[u8]) {
    assert!(actual.eq(expected), "canonical fixture bytes changed");
}

fn assert_command(bytes: &[u8], expected: &[u8], number: u64) {
    same(bytes, expected);
    let value = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default()).unwrap();
    same(value.attachment(), &ATTACHMENT);
    assert_eq!(value.request_id(), number);
    let UntrustedCommandV1::PrepareDraft { conversation, body } = value.command() else {
        panic!("unexpected stored command family");
    };
    assert_eq!(conversation.kind(), ReferenceKindV1::Conversation);
    same(conversation.opaque(), &CONVERSATION);
    same(body.as_bytes(), BODY.as_bytes());
    // The re-decoder borrows the actual owned immutable block, not a second
    // silently allocated copy. Addresses are compared but never diagnosed.
    let start = bytes.as_ptr() as usize;
    let end = start + bytes.len();
    let body_start = body.as_ptr() as usize;
    assert!(
        body_start >= start && body_start + body.len() <= end,
        "decoded body not borrowed"
    );
}

fn ready_records(storage: &AttachmentStorageV1) -> usize {
    storage
        .state
        .records
        .borrow()
        .iter()
        .filter(|slot| matches!(slot, Slot::Ready(_)))
        .count()
}

fn handle_capacity(storage: &AttachmentStorageV1, handle: &RetainedBytesV1) -> usize {
    let records = storage.state.records.borrow();
    let Slot::Ready(record) = &records[handle.index] else {
        panic!("fixture record missing");
    };
    assert_eq!(record.generation, handle.generation);
    record.body.capacity()
}

#[test]
fn canonical_encrypted_command_is_retained_only_after_protocol_callback_returns() {
    let mut pool = StoragePoolV1::construct(false);
    let mut storage = pool.attach().unwrap();
    let baseline = pool.global.bytes.get();
    let local_baseline = storage.state.local.data.get();
    let (mut core, mut gui) = paired();
    let expected = expected_command(1);
    assert_eq!(ready_records(&storage), 0);
    let handle = receive_command(&mut core, &mut gui, &mut storage, 1);
    let capacity = handle_capacity(&storage, &handle);
    let table = storage.test_table_capacity_bytes();
    let baseline = baseline + table;
    let local_baseline = local_baseline + table;
    assert!(capacity >= expected.len());
    assert_eq!(
        pool.global.bytes.get(),
        baseline + capacity + mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(
        storage.state.local.data.get(),
        local_baseline + capacity + mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(ready_records(&storage), 1);
    storage
        .with_bytes(&handle, |bytes| {
            assert_command(bytes, &expected, 1);
            Ok(())
        })
        .unwrap();
    // Transport teardown does not itself authorize or erase a separately owned
    // accepted storage block; its explicit storage owner remains responsible.
    core.close();
    gui.close();
    storage
        .consume(&handle, |bytes| {
            assert_command(bytes, &expected, 1);
            Ok(())
        })
        .unwrap();
    assert_eq!(ready_records(&storage), 0);
    // Consume erases the payload, but the still-live private handle retains
    // its own metadata charge until its separate Drop.
    assert_eq!(
        pool.global.bytes.get(),
        baseline + mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(
        storage.state.local.data.get(),
        local_baseline + mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(
        storage.with_bytes(&handle, |_| Ok(())),
        Err(StorageErrorV1::InvalidHandle)
    );
    drop(handle);
    assert_eq!(pool.global.bytes.get(), baseline);
    assert_eq!(storage.state.local.data.get(), local_baseline);
    drop(storage);
    assert_eq!(pool.global.bytes.get(), 0);
}

#[test]
fn post_callback_peer_loss_drops_the_unpublished_returned_handle_and_charge() {
    let mut pool = StoragePoolV1::construct(false);
    let mut storage = pool.attach().unwrap();
    let baseline = pool.global.bytes.get();
    let local_baseline = storage.state.local.data.get();
    let (mut core, mut gui) = paired();
    assert_eq!(
        gui.queue_command_candidate(&request(1)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    let created = Cell::new(false);
    let observed_charge = Cell::new(0);
    let observed_payload_capacity = Cell::new(0);
    bounded(|| {
        gui.poll_once().unwrap();
        let result = core.with_next_incoming(|incoming| {
            let handle = capture_command(&mut storage, incoming)?;
            assert_eq!(ready_records(&storage), 1);
            observed_charge.set(pool.global.bytes.get());
            observed_payload_capacity.set(handle_capacity(&storage, &handle));
            created.set(true);
            gui.close();
            // Deliberately no out-of-band handle assignment: only this return
            // value exists when the outer protocol postcheck rejects.
            Ok::<RetainedBytesV1, StorageErrorV1>(handle)
        });
        match result {
            Err(ProtocolErrorV1) => true,
            Ok(None) => false,
            Ok(Some(_)) => panic!("peer-loss callback result escaped"),
        }
    });
    assert!(created.get(), "fixture never reached capture");
    let table = storage.test_table_capacity_bytes();
    let baseline = baseline + table;
    let local_baseline = local_baseline + table;
    assert_eq!(
        observed_charge.get(),
        baseline + observed_payload_capacity.get() + mem::size_of::<RetainedBytesV1>()
    );
    assert!(core.is_closed() && gui.is_closed());
    assert_eq!(ready_records(&storage), 0);
    assert_eq!(storage.state.local.data.get(), local_baseline);
    assert_eq!(pool.global.bytes.get(), baseline);
    // Unpublished-result rollback leaves this independent storage owner usable.
    let fresh = storage.copy_from(BufferClassV1::Data, &[0x31; 8]).unwrap();
    drop(fresh);
    assert_eq!(pool.global.bytes.get(), baseline);
    drop(storage);
    assert_eq!(pool.global.bytes.get(), 0);
}

#[test]
fn two_copies_charge_distinct_attachments_and_foreign_handles_cannot_retire_them() {
    let mut pool = StoragePoolV1::construct(false);
    let mut first = pool.attach().unwrap();
    let mut second = pool.attach().unwrap();
    let baseline = pool.global.bytes.get();
    let first_baseline = first.state.local.data.get();
    let second_baseline = second.state.local.data.get();
    let (mut core, mut gui) = paired();
    let expected = expected_command(1);
    let original = receive_command(&mut core, &mut gui, &mut first, 1);
    let copy = first
        .with_bytes(&original, |bytes| {
            second.copy_from(BufferClassV1::Data, bytes)
        })
        .unwrap();
    let original_capacity = handle_capacity(&first, &original);
    let copy_capacity = handle_capacity(&second, &copy);
    let first_table = first.test_table_capacity_bytes();
    let second_table = second.test_table_capacity_bytes();
    let baseline = baseline + first_table + second_table;
    let first_baseline = first_baseline + first_table;
    let second_baseline = second_baseline + second_table;
    assert_eq!(
        pool.global.bytes.get(),
        baseline + original_capacity + copy_capacity + 2 * mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(
        first.state.local.data.get(),
        first_baseline + original_capacity + mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(
        second.state.local.data.get(),
        second_baseline + copy_capacity + mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(
        first.with_bytes(&copy, |_| Ok(())),
        Err(StorageErrorV1::InvalidHandle)
    );
    assert_eq!(first.release(&copy), Err(StorageErrorV1::InvalidHandle));
    assert_eq!(
        second.consume(&original, |_| Ok(())),
        Err(StorageErrorV1::InvalidHandle)
    );
    assert_eq!(ready_records(&first), 1);
    assert_eq!(ready_records(&second), 1);
    first
        .with_bytes(&original, |bytes| {
            assert_command(bytes, &expected, 1);
            Ok(())
        })
        .unwrap();
    second
        .with_bytes(&copy, |bytes| {
            assert_command(bytes, &expected, 1);
            Ok(())
        })
        .unwrap();
    drop(original);
    assert_eq!(
        pool.global.bytes.get(),
        baseline + copy_capacity + mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(first.state.local.data.get(), first_baseline);
    assert_eq!(ready_records(&first), 0);
    second
        .with_bytes(&copy, |bytes| {
            assert_command(bytes, &expected, 1);
            Ok(())
        })
        .unwrap();
    second.release(&copy).unwrap();
    assert_eq!(
        pool.global.bytes.get(),
        baseline + mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(
        second.state.local.data.get(),
        second_baseline + mem::size_of::<RetainedBytesV1>()
    );
    drop(copy);
    assert_eq!(pool.global.bytes.get(), baseline);
    assert_eq!(second.state.local.data.get(), second_baseline);
    drop(first);
    drop(second);
    assert_eq!(pool.global.bytes.get(), 0);
}

#[test]
fn exhausted_data_storage_preserves_control_reserve_for_an_actual_control() {
    let mut pool = StoragePoolV1::construct(false);
    let mut storage = pool.attach().unwrap();
    // Allocate the retained data table before filling exactly the payload budget.
    drop(storage.copy_from(BufferClassV1::Data, &[0]).unwrap());
    let baseline = pool.global.bytes.get();
    let remaining = DATA_BYTES - storage.state.local.data.get() - mem::size_of::<RetainedBytesV1>();
    let filler = storage
        .capture(BufferClassV1::Data, remaining, |bytes| {
            bytes.fill(0x44);
            Ok(())
        })
        .unwrap();
    let full = pool.global.bytes.get();
    assert_eq!(storage.state.local.data.get(), DATA_BYTES);
    let (mut core, mut gui) = paired();
    assert_eq!(
        gui.queue_command_candidate(&request(1)),
        Ok(ProtocolQueueResultV1::Queued)
    );
    bounded(|| {
        gui.poll_once().unwrap();
        match core
            .with_next_incoming(|incoming| capture_command(&mut storage, incoming))
            .unwrap()
        {
            None => false,
            Some(Err(StorageErrorV1::Capacity)) => true,
            Some(_) => panic!("full data storage admitted command bytes"),
        }
    });
    assert_eq!(pool.global.bytes.get(), full);
    assert_eq!(ready_records(&storage), 1);
    assert!(core.is_ready().unwrap());
    let control = UntrustedControlRequestV1::new(
        &ATTACHMENT,
        1,
        UntrustedControlV1::ReleaseView { view_token: &VIEW },
    )
    .unwrap();
    assert_eq!(
        gui.queue_control_candidate(&control),
        Ok(ProtocolQueueResultV1::Queued)
    );
    let mut retained = None;
    bounded(|| {
        gui.poll_once().unwrap();
        let result = core
            .with_next_incoming(|incoming| {
                let IncomingProtocolV1::Control(value) = incoming else {
                    panic!("unexpected typed fixture family");
                };
                let length = encoded_control_len_v1(&value).unwrap();
                storage.capture(BufferClassV1::Control, length, |bytes| {
                    assert_eq!(encode_control_into_v1(&value, bytes).unwrap(), length);
                    Ok(())
                })
            })
            .unwrap();
        if let Some(value) = result {
            retained = Some(value.unwrap());
            true
        } else {
            false
        }
    });
    let retained = retained.unwrap();
    assert_eq!(storage.state.local.data.get(), DATA_BYTES);
    let control_capacity = handle_capacity(&storage, &retained);
    assert!(control_capacity <= CONTROL_BLOCK_BYTES);
    assert_eq!(
        storage.state.local.control.get(),
        control_capacity + HANDLE_BYTES
    );
    assert_eq!(
        pool.global.bytes.get(),
        full + control_capacity + HANDLE_BYTES
    );
    storage
        .with_bytes(&retained, |bytes| {
            let value = decode_canonical_control_v1(bytes, 1024).unwrap();
            assert_eq!(value.control_number(), 1);
            let UntrustedControlV1::ReleaseView { view_token } = value.control() else {
                panic!("stored control changed");
            };
            same(*view_token, &VIEW);
            Ok(())
        })
        .unwrap();
    drop(retained);
    assert_eq!(pool.global.bytes.get(), full);
    assert_eq!(storage.state.local.control.get(), 0);
    drop(filler);
    assert_eq!(pool.global.bytes.get(), baseline);
    drop(storage);
    assert_eq!(pool.global.bytes.get(), 0);
}

#[test]
fn dropping_storage_owner_revokes_a_real_received_handle_without_retaining_owner() {
    let mut pool = StoragePoolV1::construct(false);
    let mut first = pool.attach().unwrap();
    let owner_metadata = first.state.metadata.amount;
    let retired_charge = owner_metadata + mem::size_of::<RetainedBytesV1>();
    let (mut core, mut gui) = paired();
    let handle = receive_command(&mut core, &mut gui, &mut first, 1);
    let weak = Weak::clone(&handle.owner);
    drop(first);
    assert_eq!(weak.strong_count(), 0);
    assert_eq!(pool.global.bytes.get(), retired_charge);
    assert_eq!(pool.global.attachments.get(), 0);
    // End this test-only weak observation before retiring the real handle;
    // fixture-created Weak copies are not an additional public retention API.
    drop(weak);
    let mut replacement = pool.attach().unwrap();
    // This baseline deliberately includes the old stale handle's charge.
    let baseline = pool.global.bytes.get();
    let replacement_baseline = replacement.state.local.data.get();
    assert_eq!(baseline, replacement_baseline + retired_charge);
    let current = replacement
        .copy_from(BufferClassV1::Data, &[0x55; 8])
        .unwrap();
    let current_capacity = handle_capacity(&replacement, &current);
    let table = replacement.test_table_capacity_bytes();
    let baseline = baseline + table;
    let replacement_baseline = replacement_baseline + table;
    assert_eq!(
        pool.global.bytes.get(),
        baseline + current_capacity + mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(
        replacement.with_bytes(&handle, |_| Ok(())),
        Err(StorageErrorV1::InvalidHandle)
    );
    drop(handle);
    assert_eq!(
        pool.global.bytes.get(),
        baseline + current_capacity - owner_metadata
    );
    assert_eq!(
        replacement.state.local.data.get(),
        replacement_baseline + current_capacity + mem::size_of::<RetainedBytesV1>()
    );
    assert_eq!(ready_records(&replacement), 1);
    replacement
        .with_bytes(&current, |bytes| {
            same(bytes, &[0x55; 8]);
            Ok(())
        })
        .unwrap();
    drop(current);
    assert_eq!(pool.global.bytes.get(), baseline - retired_charge);
    assert_eq!(replacement.state.local.data.get(), replacement_baseline);
    drop(replacement);
    assert_eq!(pool.global.bytes.get(), 0);
}
