//! Private accounting fixtures: no authorization, native state or OS mutations.
use super::*;
use std::{
    cell::Cell,
    format,
    panic::{AssertUnwindSafe, catch_unwind},
};

fn pool() -> StoragePoolV1 {
    StoragePoolV1::construct(false)
}

#[cfg(all(
    feature = "linux-process-tests",
    feature = "linux-core-unlock-intent-evidence"
))]
#[test]
fn data_capacity_diagnostic_mask_identifies_all_checked_limits_and_overflow() {
    let local_limit = DATA_BYTES;
    let global_limit = GLOBAL_BYTES;
    let class_limit = ATTACHMENTS * DATA_BYTES;
    assert_eq!(data_capacity_refusal_mask(1, 0, 0, 0), 0);
    assert_eq!(data_capacity_refusal_mask(1, local_limit - 1, 0, 0), 0);
    assert_eq!(data_capacity_refusal_mask(1, local_limit, 0, 0), 8);
    assert_eq!(data_capacity_refusal_mask(1, 0, global_limit - 1, 0), 0);
    assert_eq!(data_capacity_refusal_mask(1, 0, global_limit, 0), 16);
    assert_eq!(data_capacity_refusal_mask(1, 0, 0, class_limit - 1), 0);
    assert_eq!(data_capacity_refusal_mask(1, 0, 0, class_limit), 32);
    assert_eq!(data_capacity_refusal_mask(2, usize::MAX - 1, 0, 0), 1);
    assert_eq!(data_capacity_refusal_mask(2, 0, usize::MAX - 1, 0), 2);
    assert_eq!(data_capacity_refusal_mask(2, 0, 0, usize::MAX - 1), 4);
    assert_eq!(
        data_capacity_refusal_mask(2, local_limit, global_limit, class_limit),
        56
    );
}

#[cfg(all(
    feature = "linux-process-tests",
    feature = "linux-core-unlock-intent-evidence"
))]
#[test]
fn send_capacity_snapshot_reports_only_fixed_pool_totals_without_charging() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let original = owner
        .copy_from(BufferClassV1::Data, b"bounded diagnostic fixture")
        .unwrap();
    let mut charges = Vec::new();
    while let Ok(charge) = owner.charge_core_work_metadata(1024) {
        charges.push(charge);
    }
    let before = owner.state.local.data.get();
    let snapshot = original.core_work_capacity_diagnostic(1024).unwrap();
    assert_eq!(snapshot[0], 1024);
    assert_eq!(snapshot[1], before);
    assert_eq!(snapshot[2], DATA_BYTES);
    assert_eq!(snapshot[3], pool.global.bytes.get());
    assert_eq!(snapshot[4], GLOBAL_BYTES);
    assert_eq!(snapshot[5], pool.global.classes.data.get());
    assert_eq!(snapshot[6], ATTACHMENTS * DATA_BYTES);
    assert_eq!(snapshot[7], 8);
    assert_eq!(owner.state.local.data.get(), before);
    drop((charges, original, owner));
}

fn live(owner: &AttachmentStorageV1) -> usize {
    owner
        .state
        .records
        .borrow()
        .iter()
        .filter(|slot| !matches!(slot, Slot::Empty))
        .count()
}
fn same(actual: &[u8], expected: &[u8]) {
    assert!(actual == expected, "fixed fixture bytes changed");
}

fn prime_slot_tables(owner: &mut AttachmentStorageV1) {
    let mut handles = Vec::new();
    for _ in 0..2 {
        handles.push(owner.copy_from(BufferClassV1::Data, &[]).unwrap());
    }
    drop(handles);
}

#[test]
fn attachment_slot_table_allocates_and_charges_only_used_class_capacity() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let baseline = owner.state.local.data.get();
    assert_eq!(owner.state.records.borrow().capacity_bytes(), 0);
    assert_eq!(owner.state.table_charge.borrow().amount, 0);

    let handle = owner.copy_from(BufferClassV1::Data, &[0x31; 8]).unwrap();
    let capacity = owner.state.records.borrow().data.capacity();
    let table_bytes = capacity * mem::size_of::<Slot>();
    assert!(capacity > 0 && capacity < DATA_SLOTS);
    assert_eq!(owner.state.table_charge.borrow().amount, table_bytes);
    assert_eq!(
        owner.state.local.data.get(),
        baseline + table_bytes + DATA_HANDLE_BYTES + 8
    );
    drop(handle);
    assert_eq!(owner.state.local.data.get(), baseline + table_bytes);

    let control = owner.copy_from(BufferClassV1::Control, &[]).unwrap();
    let table = owner.state.records.borrow();
    assert_eq!(table.data.capacity(), capacity);
    assert_eq!(table.control.len(), CONTROL_SLOTS);
    assert_eq!(
        owner.state.table_charge.borrow().amount,
        table.capacity_bytes()
    );
    drop(table);
    drop(control);
}

#[test]
fn actual_capacity_is_charged_before_writer_and_copies_are_independent() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    prime_slot_tables(&mut owner);
    let metadata = owner.state.local.data.get();
    let global = Rc::clone(&pool.global);
    let source = [0xa5; 4096];
    let first = owner
        .capture(BufferClassV1::Data, source.len(), |bytes| {
            assert!(bytes.iter().all(|byte| *byte == 0));
            assert!(global.bytes.get() >= metadata + source.len());
            bytes.copy_from_slice(&source);
            Ok(())
        })
        .unwrap();
    let first_charge = owner.state.local.data.get() - metadata;
    assert!(first_charge >= source.len());
    let second = owner.copy_from(BufferClassV1::Data, &source).unwrap();
    assert_eq!(owner.state.local.data.get(), metadata + 2 * first_charge);
    assert_eq!(global.bytes.get(), owner.state.local.data.get());
    owner
        .with_bytes(&first, |bytes| {
            same(bytes, &source);
            Ok(())
        })
        .unwrap();
    drop(first);
    assert_eq!(owner.state.local.data.get(), metadata + first_charge);
    owner
        .with_bytes(&second, |bytes| {
            same(bytes, &source);
            Ok(())
        })
        .unwrap();
    drop(second);
    assert_eq!(owner.state.local.data.get(), metadata);
    assert_eq!(live(&owner), 0);
    drop(owner);
    assert_eq!(global.bytes.get(), 0);
    assert_eq!(global.attachments.get(), 0);
}

#[test]
fn exact_data_ceiling_cannot_borrow_any_control_capacity() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    prime_slot_tables(&mut owner);
    let available = DATA_BYTES - owner.state.local.data.get() - DATA_HANDLE_BYTES;
    let data = owner
        .capture(BufferClassV1::Data, available, |_| Ok(()))
        .unwrap();
    assert_eq!(owner.state.local.data.get(), DATA_BYTES);
    let called = Cell::new(false);
    assert!(matches!(
        owner.capture(BufferClassV1::Data, 1, |_| {
            called.set(true);
            Ok(())
        }),
        Err(StorageErrorV1::Capacity)
    ));
    assert!(!called.get());
    let mut controls = Vec::new();
    for _ in 0..CONTROL_SLOTS {
        controls.push(
            owner
                .capture(BufferClassV1::Control, CONTROL_BLOCK_BYTES, |_| Ok(()))
                .unwrap(),
        );
    }
    assert!(matches!(
        owner.copy_from(BufferClassV1::Control, &[1]),
        Err(StorageErrorV1::Capacity)
    ));
    let reserve = owner
        .capture(BufferClassV1::Invalidation, CONTROL_BLOCK_BYTES, |_| Ok(()))
        .unwrap();
    assert_eq!(
        owner.state.local.control.get(),
        CONTROL_BYTES - INVALIDATION_BYTES
    );
    assert_eq!(owner.state.local.invalidation.get(), INVALIDATION_BYTES);
    assert_eq!(pool.global.bytes.get(), ATTACHMENT_BYTES);
    assert!(matches!(
        owner.copy_from(BufferClassV1::Invalidation, &[1]),
        Err(StorageErrorV1::Capacity)
    ));
    assert!(!owner.is_closed());
    owner.release(&data).unwrap();
    assert_eq!(
        owner.state.local.control.get(),
        CONTROL_BYTES - INVALIDATION_BYTES
    );
    drop(controls);
    assert_eq!(owner.state.local.control.get(), 0);
    assert_eq!(owner.state.local.invalidation.get(), INVALIDATION_BYTES);
    drop(reserve);
    assert_eq!(owner.state.local.invalidation.get(), 0);
}

#[test]
fn four_fully_charged_attachments_reach_exact_global_cap_and_release() {
    let mut pool = pool();
    let mut owners = Vec::new();
    let mut handles = Vec::new();
    for _ in 0..ATTACHMENTS {
        let mut owner = pool.attach().unwrap();
        prime_slot_tables(&mut owner);
        let available = DATA_BYTES - owner.state.local.data.get() - DATA_HANDLE_BYTES;
        handles.push(
            owner
                .capture(BufferClassV1::Data, available, |_| Ok(()))
                .unwrap(),
        );
        for _ in 0..CONTROL_SLOTS {
            handles.push(
                owner
                    .capture(BufferClassV1::Control, CONTROL_BLOCK_BYTES, |_| Ok(()))
                    .unwrap(),
            );
        }
        handles.push(
            owner
                .capture(BufferClassV1::Invalidation, CONTROL_BLOCK_BYTES, |_| Ok(()))
                .unwrap(),
        );
        owners.push(owner);
    }
    assert_eq!(pool.global.bytes.get(), GLOBAL_BYTES);
    assert!(matches!(pool.attach(), Err(StorageErrorV1::Capacity)));
    owners[0].close();
    assert!(pool.global.bytes.get() < GLOBAL_BYTES);
    // Closed-but-retained owner metadata still occupies its actual allocation.
    assert!(matches!(pool.attach(), Err(StorageErrorV1::Capacity)));
    drop(owners.remove(0));
    let replacement = pool.attach().unwrap();
    assert_eq!(pool.global.attachments.get(), ATTACHMENTS);
    drop(replacement);
    drop(handles);
    drop(owners);
    assert_eq!(pool.global.bytes.get(), 0);
    assert_eq!(pool.global.attachments.get(), 0);
}

#[test]
fn full_data_slot_table_preserves_control_and_empty_blocks_are_bounded() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let metadata = owner.state.local.data.get();
    let mut handles = Vec::new();
    for _ in 0..DATA_SLOTS {
        handles.push(owner.copy_from(BufferClassV1::Data, &[]).unwrap());
    }
    assert_eq!(
        owner.state.local.data.get(),
        metadata + owner.state.table_charge.borrow().amount + DATA_SLOTS * DATA_HANDLE_BYTES
    );
    assert!(matches!(
        owner.copy_from(BufferClassV1::Data, &[]),
        Err(StorageErrorV1::Capacity)
    ));
    let ordinary = owner.copy_from(BufferClassV1::Control, &[1]).unwrap();
    let reserved = owner.copy_from(BufferClassV1::Invalidation, &[2]).unwrap();
    assert_eq!(live(&owner), DATA_SLOTS + 2);
    owner.release(&handles[0]).unwrap();
    let newer = owner.copy_from(BufferClassV1::Data, &[3]).unwrap();
    drop(handles);
    owner
        .with_bytes(&newer, |bytes| {
            same(bytes, &[3]);
            Ok(())
        })
        .unwrap();
    drop((ordinary, reserved, newer));
    assert_eq!(live(&owner), 0);
}

#[test]
fn writer_refusal_rolls_back_bytes_slot_and_unpublished_buffer_only() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let older = owner.copy_from(BufferClassV1::Data, &[0x19; 64]).unwrap();
    let bytes = pool.global.bytes.get();
    assert!(matches!(
        owner.capture(BufferClassV1::Data, 8192, |output| {
            output.fill(0xa5);
            Err(StorageErrorV1::InvalidHandle)
        }),
        Err(StorageErrorV1::InvalidHandle)
    ));
    assert_eq!(pool.global.bytes.get(), bytes);
    assert_eq!(live(&owner), 1);
    owner
        .with_bytes(&older, |output| {
            same(output, &[0x19; 64]);
            Ok(())
        })
        .unwrap();
    assert!(!owner.is_closed());
}

#[test]
fn oversized_or_full_reservation_never_calls_writer_and_releases_reserved_slot() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let original = pool.global.bytes.get();
    for (class, length) in [
        (BufferClassV1::Data, usize::MAX),
        (BufferClassV1::Data, DATA_BYTES),
        (BufferClassV1::Control, CONTROL_BLOCK_BYTES + 1),
        (BufferClassV1::Invalidation, CONTROL_BLOCK_BYTES + 1),
    ] {
        assert!(matches!(
            owner.capture(class, length, |_| {
                panic!("refused reservation called writer")
            }),
            Err(StorageErrorV1::Capacity)
        ));
        if class == BufferClassV1::Data && length == DATA_BYTES {
            assert_eq!(
                pool.global.bytes.get(),
                original + owner.state.table_charge.borrow().amount
            );
        } else {
            assert!(pool.global.bytes.get() >= original);
        }
        assert_eq!(live(&owner), 0);
    }
    assert!(!owner.is_closed());
}

#[test]
fn foreign_stale_and_reused_slot_handles_cannot_read_or_retire_other_data() {
    let mut pool = pool();
    let mut first = pool.attach().unwrap();
    let mut second = pool.attach().unwrap();
    let old = first.copy_from(BufferClassV1::Data, &[0x11]).unwrap();
    assert_eq!(
        second.with_bytes(&old, |_| Ok(())),
        Err(StorageErrorV1::InvalidHandle)
    );
    assert_eq!(second.release(&old), Err(StorageErrorV1::InvalidHandle));
    assert_eq!(
        second.consume(&old, |_| Ok(())),
        Err(StorageErrorV1::InvalidHandle)
    );
    first.release(&old).unwrap();
    let newer = first.copy_from(BufferClassV1::Data, &[0x22]).unwrap();
    assert_eq!(old.index, newer.index);
    assert_ne!(old.generation, newer.generation);
    assert_eq!(
        first.with_bytes(&old, |_| Ok(())),
        Err(StorageErrorV1::InvalidHandle)
    );
    assert_eq!(first.release(&old), Err(StorageErrorV1::InvalidHandle));
    drop(old);
    first
        .with_bytes(&newer, |bytes| {
            same(bytes, &[0x22]);
            Ok(())
        })
        .unwrap();
    let replacement = second.copy_from(BufferClassV1::Data, &[0x33]).unwrap();
    drop(first);
    second
        .with_bytes(&replacement, |bytes| {
            same(bytes, &[0x33]);
            Ok(())
        })
        .unwrap();
    assert!(!second.is_closed());
    assert!(newer.owner.upgrade().is_none());
}

#[test]
fn consume_removes_before_callback_but_holds_charge_and_never_retries() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let handle = owner.copy_from(BufferClassV1::Data, &[0x65; 256]).unwrap();
    let state = Rc::clone(&owner.state);
    let original = pool.global.bytes.get();
    assert_eq!(
        owner.consume(&handle, |bytes| {
            same(bytes, &[0x65; 256]);
            assert!(matches!(state.records.borrow()[handle.index], Slot::Empty));
            assert_eq!(state.global.bytes.get(), original);
            Err::<(), _>(StorageErrorV1::Capacity)
        }),
        Err(StorageErrorV1::Capacity)
    );
    assert_eq!(live(&owner), 0);
    assert_eq!(pool.global.bytes.get(), original - 256);
    assert_eq!(
        owner.consume(&handle, |_| Ok(())),
        Err(StorageErrorV1::InvalidHandle)
    );
}

#[test]
fn writer_reader_and_consumer_panics_clear_only_their_attachment() {
    for case in 0..3 {
        let mut pool = pool();
        let mut owner = pool.attach().unwrap();
        let mut other = pool.attach().unwrap();
        let metadata = owner.state.local.data.get();
        let handle = owner.copy_from(BufferClassV1::Data, &[0x46; 128]).unwrap();
        let other_handle = other.copy_from(BufferClassV1::Data, &[0x79]).unwrap();
        let result = catch_unwind(AssertUnwindSafe(|| match case {
            0 => {
                let _ = owner.capture(BufferClassV1::Data, 512, |bytes| {
                    bytes.fill(0xe5);
                    panic!("fixed writer fault")
                });
            }
            1 => {
                let _ = owner.with_bytes(&handle, |_| -> Result<(), StorageErrorV1> {
                    panic!("fixed reader fault")
                });
            }
            _ => {
                let _ = owner.consume(&handle, |_| -> Result<(), StorageErrorV1> {
                    panic!("fixed consumer fault")
                });
            }
        }));
        assert!(result.is_err());
        assert!(owner.is_closed());
        assert_eq!(live(&owner), 0);
        assert_eq!(
            owner.state.local.data.get(),
            metadata + owner.state.table_charge.borrow().amount + DATA_HANDLE_BYTES
        );
        other
            .with_bytes(&other_handle, |bytes| {
                same(bytes, &[0x79]);
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn pool_close_during_each_callback_withholds_result_and_clears_all_buffers() {
    for case in 0..3 {
        let mut pool = pool();
        let mut owner = pool.attach().unwrap();
        let mut other = pool.attach().unwrap();
        let first = owner.copy_from(BufferClassV1::Data, &[0x17; 128]).unwrap();
        let second = other.copy_from(BufferClassV1::Data, &[0x28; 128]).unwrap();
        match case {
            0 => assert!(matches!(
                owner.capture(BufferClassV1::Data, 64, |_| {
                    pool.close();
                    Ok(())
                }),
                Err(StorageErrorV1::Unavailable)
            )),
            1 => assert_eq!(
                owner.with_bytes(&first, |_| {
                    pool.close();
                    Ok(())
                }),
                Err(StorageErrorV1::Unavailable)
            ),
            _ => assert_eq!(
                owner.consume(&first, |_| {
                    pool.close();
                    Ok(())
                }),
                Err(StorageErrorV1::Unavailable)
            ),
        }
        assert!(owner.is_closed() && other.is_closed());
        assert_eq!((live(&owner), live(&other)), (0, 0));
        assert_eq!(
            other.with_bytes(&second, |_| Ok(())),
            Err(StorageErrorV1::Unavailable)
        );
    }
}

#[test]
fn reentrant_handle_drop_during_read_is_fail_closed_not_a_silent_leak() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let first = owner.copy_from(BufferClassV1::Data, &[1]).unwrap();
    let second = owner.copy_from(BufferClassV1::Data, &[2]).unwrap();
    assert_eq!(
        owner.with_bytes(&first, |_| {
            drop(second);
            Ok(())
        }),
        Err(StorageErrorV1::Unavailable)
    );
    assert!(owner.is_closed());
    assert_eq!(live(&owner), 0);
}

#[test]
fn original_handles_do_not_keep_owner_alive_or_revive_a_new_attachment() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let owner_metadata = owner.state.metadata.amount;
    let stale = owner.copy_from(BufferClassV1::Data, &[1]).unwrap();
    drop(owner);
    assert!(stale.owner.upgrade().is_none());
    assert_eq!(pool.global.bytes.get(), owner_metadata + DATA_HANDLE_BYTES);
    let mut replacement = pool.attach().unwrap();
    let fresh = replacement.copy_from(BufferClassV1::Data, &[2]).unwrap();
    assert_eq!(
        replacement.with_bytes(&stale, |_| Ok(())),
        Err(StorageErrorV1::InvalidHandle)
    );
    drop(stale);
    replacement
        .with_bytes(&fresh, |bytes| {
            same(bytes, &[2]);
            Ok(())
        })
        .unwrap();
    drop(pool);
    assert!(replacement.is_closed());
    assert_eq!(live(&replacement), 0);
}

#[test]
fn private_generation_exhaustion_never_reuses_slot_identity() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    owner.state.next.set(Some(u64::MAX)); // Private counter fixture only.
    let last = owner.copy_from(BufferClassV1::Data, &[1]).unwrap();
    assert_eq!(last.generation, u64::MAX);
    owner.release(&last).unwrap();
    assert!(matches!(
        owner.copy_from(BufferClassV1::Data, &[2]),
        Err(StorageErrorV1::Unavailable)
    ));
    assert!(owner.is_closed());
    assert_eq!(live(&owner), 0);
}

#[test]
fn private_process_mismatch_fences_without_changing_os_state() {
    let mut pool = StoragePoolV1::construct(false);
    let mut first = pool.attach().unwrap();
    let mut second = pool.attach().unwrap();
    let first_handle = first.copy_from(BufferClassV1::Data, &[1; 256]).unwrap();
    let second_handle = second.copy_from(BufferClassV1::Data, &[2; 256]).unwrap();
    pool.global.process.set(0);
    assert_eq!(
        first.with_bytes(&first_handle, |_| Ok(())),
        Err(StorageErrorV1::Unavailable)
    );
    // Inspect the sibling directly, without calling its own check/close method.
    assert!(!second.state.active.get());
    assert_eq!((live(&first), live(&second)), (0, 0));
    assert_eq!(
        second.with_bytes(&second_handle, |_| Ok(())),
        Err(StorageErrorV1::Unavailable)
    );
    assert!(!pool.global.active.get());
}

#[test]
fn refusing_reader_after_pool_close_or_drop_still_clears_borrowed_and_sibling_data() {
    for drop_pool in [false, true] {
        let mut pool = Some(pool());
        let mut first = pool.as_mut().unwrap().attach().unwrap();
        let mut second = pool.as_mut().unwrap().attach().unwrap();
        let baseline = pool.as_ref().unwrap().global.bytes.get();
        let global = Rc::clone(&pool.as_ref().unwrap().global);
        let handle = first.copy_from(BufferClassV1::Data, &[1; 256]).unwrap();
        let other = second.copy_from(BufferClassV1::Data, &[2; 256]).unwrap();
        assert_eq!(
            first.with_bytes(&handle, |_| {
                if drop_pool {
                    drop(pool.take());
                } else {
                    pool.as_mut().unwrap().close();
                }
                Err::<(), _>(StorageErrorV1::Capacity)
            }),
            Err(StorageErrorV1::Capacity)
        );
        assert_eq!((live(&first), live(&second)), (0, 0));
        assert!(!first.state.active.get() && !second.state.active.get());
        assert_eq!(
            global.bytes.get(),
            baseline
                + first.state.table_charge.borrow().amount
                + second.state.table_charge.borrow().amount
                + 2 * DATA_HANDLE_BYTES
        );
        drop((handle, other));
        assert_eq!(
            global.bytes.get(),
            baseline
                + first.state.table_charge.borrow().amount
                + second.state.table_charge.borrow().amount
        );
    }
}

#[test]
fn retired_control_handles_cannot_steal_invalidation_capacity() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let mut retired = Vec::new();
    for _ in 0..(CONTROL_BYTES - INVALIDATION_BYTES) / HANDLE_BYTES {
        let handle = owner.copy_from(BufferClassV1::Control, &[]).unwrap();
        owner.release(&handle).unwrap();
        retired.push(handle);
    }
    assert_eq!(live(&owner), 0);
    assert!(matches!(
        owner.copy_from(BufferClassV1::Control, &[]),
        Err(StorageErrorV1::Capacity)
    ));
    let reserve = owner
        .capture(BufferClassV1::Invalidation, CONTROL_BLOCK_BYTES, |_| Ok(()))
        .unwrap();
    assert_eq!(owner.state.local.invalidation.get(), INVALIDATION_BYTES);
    drop(reserve);
    drop(retired);
    let mut retired_invalidation = Vec::new();
    for _ in 0..INVALIDATION_BYTES / HANDLE_BYTES {
        let handle = owner.copy_from(BufferClassV1::Invalidation, &[]).unwrap();
        owner.release(&handle).unwrap();
        retired_invalidation.push(handle);
    }
    assert!(matches!(
        owner.copy_from(BufferClassV1::Invalidation, &[]),
        Err(StorageErrorV1::Capacity)
    ));
    let ordinary = owner
        .capture(BufferClassV1::Control, CONTROL_BLOCK_BYTES, |_| Ok(()))
        .unwrap();
    assert_eq!(
        owner.state.local.control.get(),
        CONTROL_BLOCK_BYTES + HANDLE_BYTES
    );
    drop((ordinary, retired_invalidation));
    assert_eq!(
        owner.state.local.control.get() + owner.state.local.invalidation.get(),
        0
    );
}

#[test]
fn retired_handle_churn_cannot_evade_local_or_global_limits() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let mut retired_owner_metadata = owner.state.metadata.amount;
    let mut retired = Vec::new();
    loop {
        match owner.copy_from(BufferClassV1::Data, &[]) {
            Ok(handle) => {
                owner.release(&handle).unwrap();
                retired.push(handle);
            }
            Err(StorageErrorV1::Capacity) => break,
            Err(error) => panic!("unexpected retained-storage refusal: {error:?}"),
        }
    }
    assert!(matches!(
        owner.copy_from(BufferClassV1::Data, &[]),
        Err(StorageErrorV1::Capacity)
    ));
    assert_eq!(live(&owner), 0);
    drop(owner);
    assert_eq!(
        pool.global.bytes.get(),
        retired_owner_metadata + retired.len() * DATA_HANDLE_BYTES
    );
    // Repeated owner retirement cannot forget the outstanding weak-handle cost.
    let mut refused = false;
    for _ in 0..GLOBAL_BYTES / DATA_HANDLE_BYTES {
        let mut owner = match pool.attach() {
            Ok(owner) => owner,
            Err(StorageErrorV1::Capacity) => {
                refused = true;
                break;
            }
            Err(StorageErrorV1::Unavailable | StorageErrorV1::InvalidHandle) => {
                panic!("unexpected fixed fixture refusal");
            }
        };
        match owner.copy_from(BufferClassV1::Data, &[]) {
            Ok(handle) => {
                retired_owner_metadata += owner.state.metadata.amount;
                retired.push(handle);
            }
            Err(StorageErrorV1::Capacity) => {
                refused = true;
                break;
            }
            Err(StorageErrorV1::Unavailable | StorageErrorV1::InvalidHandle) => {
                panic!("unexpected fixed fixture refusal");
            }
        }
        drop(owner);
        assert_eq!(
            pool.global.bytes.get(),
            retired_owner_metadata + retired.len() * DATA_HANDLE_BYTES
        );
        assert!(pool.global.bytes.get() <= GLOBAL_BYTES);
    }
    assert!(refused);
    assert_eq!(pool.global.attachments.get(), 0);
    drop(retired);
    assert_eq!(pool.global.bytes.get(), 0);
    assert!(pool.attach().is_ok());
}

#[test]
fn retired_mixed_handles_keep_one_shared_owner_charge_until_the_last_release() {
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let metadata = owner.state.metadata.amount;
    let data = owner.copy_from(BufferClassV1::Data, &[1]).unwrap();
    let control = owner.copy_from(BufferClassV1::Control, &[2]).unwrap();
    let invalidation = owner.copy_from(BufferClassV1::Invalidation, &[3]).unwrap();
    for handle in [&data, &control, &invalidation] {
        owner.release(handle).unwrap();
    }
    drop(owner);
    assert!(data.owner.upgrade().is_none());
    assert_eq!(pool.global.attachments.get(), 0);
    assert_eq!(
        pool.global.bytes.get(),
        metadata + DATA_HANDLE_BYTES + 2 * HANDLE_BYTES
    );
    assert_eq!(pool.global.classes.data.get(), metadata + DATA_HANDLE_BYTES);
    assert_eq!(pool.global.classes.control.get(), HANDLE_BYTES);
    assert_eq!(pool.global.classes.invalidation.get(), HANDLE_BYTES);
    drop(data);
    assert_eq!(pool.global.bytes.get(), metadata + 2 * HANDLE_BYTES);
    drop(control);
    assert_eq!(pool.global.bytes.get(), metadata + HANDLE_BYTES);
    drop(invalidation);
    assert_eq!(pool.global.bytes.get(), 0);
    assert_eq!(pool.global.classes.data.get(), 0);
    assert_eq!(pool.global.classes.control.get(), 0);
    assert_eq!(pool.global.classes.invalidation.get(), 0);
}

#[test]
fn borrowed_registry_keeps_dead_owner_allocation_charged_until_entry_replacement() {
    let mut pool = pool();
    let owner = pool.attach().unwrap();
    let metadata = owner.state.metadata.amount;
    let global = Rc::clone(&pool.global);
    let entries = global.owners.borrow();
    drop(owner);
    assert_eq!(global.attachments.get(), 0);
    assert_eq!(global.bytes.get(), metadata);
    assert!(entries.iter().all(|entry| entry.owner.strong_count() == 0));
    drop(entries);
    let replacement = pool.attach().unwrap();
    assert_eq!(global.bytes.get(), replacement.state.metadata.amount);
    drop(replacement);
    assert_eq!(global.bytes.get(), 0);
}

#[test]
fn dead_registry_allocation_lease_cannot_form_a_global_reference_cycle() {
    let mut pool = pool();
    let owner = pool.attach().unwrap();
    let global = Rc::clone(&pool.global);
    let weak_global = Rc::downgrade(&global);
    let entries = global.owners.borrow();
    drop(owner);
    assert!(global.bytes.get() > 0);
    drop(entries);
    drop(global);
    drop(pool);
    assert!(weak_global.upgrade().is_none());
}

#[test]
fn global_retired_data_cannot_starve_a_live_attachments_control_reserve() {
    let mut pool = pool();
    let mut live_owner = pool.attach().unwrap();
    let mut retired = Vec::new();
    let mut refused = false;
    for _ in 0..GLOBAL_BYTES / DATA_HANDLE_BYTES {
        let mut owner = match pool.attach() {
            Ok(owner) => owner,
            Err(StorageErrorV1::Capacity) => {
                refused = true;
                break;
            }
            Err(StorageErrorV1::Unavailable | StorageErrorV1::InvalidHandle) => {
                panic!("unexpected fixed fixture refusal");
            }
        };
        match owner.copy_from(BufferClassV1::Data, &[]) {
            Ok(handle) => retired.push(handle),
            Err(StorageErrorV1::Capacity) => {
                refused = true;
                break;
            }
            Err(StorageErrorV1::Unavailable | StorageErrorV1::InvalidHandle) => {
                panic!("unexpected fixed fixture refusal");
            }
        }
    }
    assert!(refused);
    // Charge all remaining data capacity on the still-live owner as well.
    let mut fillers = Vec::new();
    loop {
        match live_owner.copy_from(BufferClassV1::Data, &[]) {
            Ok(handle) => {
                live_owner.release(&handle).unwrap();
                fillers.push(handle);
            }
            Err(StorageErrorV1::Capacity) => break,
            Err(StorageErrorV1::Unavailable | StorageErrorV1::InvalidHandle) => {
                panic!("unexpected fixed fixture refusal");
            }
        }
    }
    assert!(pool.global.classes.data.get() <= ATTACHMENTS * DATA_BYTES);
    let mut controls = Vec::new();
    for _ in 0..CONTROL_SLOTS {
        controls.push(
            live_owner
                .capture(BufferClassV1::Control, CONTROL_BLOCK_BYTES, |_| Ok(()))
                .unwrap(),
        );
    }
    let invalidation = live_owner
        .capture(BufferClassV1::Invalidation, CONTROL_BLOCK_BYTES, |_| Ok(()))
        .unwrap();
    assert_eq!(
        pool.global.classes.control.get(),
        CONTROL_BYTES - INVALIDATION_BYTES
    );
    assert_eq!(pool.global.classes.invalidation.get(), INVALIDATION_BYTES);
    assert!(pool.global.bytes.get() <= GLOBAL_BYTES);
    drop((controls, invalidation, fillers, retired, live_owner));
    assert_eq!(pool.global.bytes.get(), 0);
    assert_eq!(
        pool.global.classes.data.get()
            + pool.global.classes.control.get()
            + pool.global.classes.invalidation.get(),
        0
    );
}

#[test]
fn actual_public_singleton_stays_reserved_until_closed_owner_metadata_drops() {
    // Only this test uses the public singleton. Other fixtures use isolated
    // ledgers to avoid weakening the real global limit for parallel tests.
    let mut pool = StoragePoolV1::new().unwrap();
    assert!(matches!(
        StoragePoolV1::new(),
        Err(StorageErrorV1::Unavailable)
    ));
    let mut owner = pool.attach().unwrap();
    let stale = owner.copy_from(BufferClassV1::Data, &[1]).unwrap();
    drop(pool);
    assert!(matches!(
        StoragePoolV1::new(),
        Err(StorageErrorV1::Unavailable)
    ));
    drop(owner);
    assert!(matches!(
        StoragePoolV1::new(),
        Err(StorageErrorV1::Unavailable)
    ));
    drop(stale);
    let _replacement = StoragePoolV1::new().unwrap();
}

#[test]
fn storage_diagnostics_are_fixed_and_owners_and_handles_cannot_clone_or_cross_threads() {
    macro_rules! absent {
        ($ty:ty, $bound:path) => {{
            trait Probe<A> {
                fn check() {}
            }
            impl<T> Probe<()> for T {}
            impl<T: $bound> Probe<u8> for T {}
            let _ = <$ty as Probe<_>>::check;
        }};
    }
    absent!(StoragePoolV1, Send);
    absent!(StoragePoolV1, Sync);
    absent!(StoragePoolV1, Clone);
    absent!(AttachmentStorageV1, Send);
    absent!(AttachmentStorageV1, Sync);
    absent!(AttachmentStorageV1, Clone);
    absent!(RetainedBytesV1, Send);
    absent!(RetainedBytesV1, Sync);
    absent!(RetainedBytesV1, Clone);
    absent!(RetainedBytesV1, Copy);
    let mut pool = pool();
    let mut owner = pool.attach().unwrap();
    let handle = owner.copy_from(BufferClassV1::Data, &[0x63; 64]).unwrap();
    assert_eq!(format!("{pool:#?}"), "StoragePoolV1([redacted])");
    assert_eq!(format!("{owner:#?}"), "AttachmentStorageV1([redacted])");
    assert_eq!(format!("{handle:#?}"), "RetainedBytesV1([redacted])");
    assert_eq!(
        format!("{}", StorageErrorV1::InvalidHandle),
        "secure-client retained storage unavailable"
    );
    assert!(core::error::Error::source(&StorageErrorV1::Unavailable).is_none());
}
