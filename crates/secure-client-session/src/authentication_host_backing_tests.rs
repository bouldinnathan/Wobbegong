//! Actual original-budget reservations; no child/native/account permission.
use super::*;
use crate::StoragePoolV1;
use std::vec::Vec;

#[test]
fn authentication_host_backing_is_once_only_and_stays_charged_through_closed_storage() {
    let mut pool = StoragePoolV1::test_isolated();
    let mut storage = pool.attach().unwrap();
    let before = pool.test_usage().0;
    let backing = storage.reserve_authentication_host_backing().unwrap();
    assert_eq!(backing.backing_limit(), HOST_BACKING);
    assert_eq!(pool.test_usage().0, before + HOST_CHARGE);
    backing.check_storage(&storage).unwrap();
    assert!(storage.reserve_authentication_host_backing().is_err());
    assert!(storage.is_closed());
    assert!(backing.check_current().is_err());
    assert_eq!(pool.test_usage().0, before + HOST_CHARGE);
    drop(storage);
    assert_eq!(pool.test_usage().0, before + HOST_CHARGE);
    pool.close();
    assert_eq!(pool.test_usage().0, before + HOST_CHARGE);
    drop(backing);
    assert_eq!(pool.test_usage(), (0, 0));
}

#[test]
fn authentication_host_backing_allows_exact_core_metadata_transfer_without_releasing_charge() {
    let mut pool = StoragePoolV1::test_isolated();
    let mut storage = pool.attach().unwrap();
    let before = pool.test_usage().0;
    let backing = storage.reserve_authentication_host_backing().unwrap();
    let core = storage.reserve_client_metadata(1024).unwrap();
    backing.check_storage(&storage).unwrap();
    assert_eq!(pool.test_usage().0, before + HOST_CHARGE + 1024);
    drop(backing);
    assert_eq!(pool.test_usage().0, before + 1024);
    assert!(storage.reserve_client_metadata(1024).is_err());
    drop(storage);
    assert_eq!(pool.test_usage().0, before + 1024);
    drop(core);
    assert_eq!(pool.test_usage(), (0, 0));
}

#[test]
fn authentication_host_backing_cannot_rebind_to_foreign_equal_budget_or_recover_after_failure() {
    let mut pool = StoragePoolV1::test_isolated();
    let mut a = pool.attach().unwrap();
    let b = pool.attach().unwrap();
    let backing = a.reserve_authentication_host_backing().unwrap();
    assert!(backing.check_storage(&b).is_err());
    assert!(backing.check_storage(&a).is_err());
    assert!(backing.check_current().is_err());
    let charged = pool.test_usage().0;
    drop(backing);
    assert_eq!(pool.test_usage().0, charged - HOST_CHARGE);
    // Dropping the spent charge never reinstalls the original opportunity.
    assert!(a.reserve_authentication_host_backing().is_err());
}

#[test]
fn authentication_host_backing_refuses_used_storage_and_outstanding_control_reservations() {
    for class in [
        BufferClassV1::Data,
        BufferClassV1::Control,
        BufferClassV1::Invalidation,
    ] {
        for release in [false, true] {
            let mut pool = StoragePoolV1::test_isolated();
            let mut storage = pool.attach().unwrap();
            let handle = storage.capture(class, 1, |_| Ok(())).unwrap();
            if release {
                storage.release(&handle).unwrap();
                drop(handle);
            }
            assert!(storage.reserve_authentication_host_backing().is_err());
            assert!(storage.is_closed());
        }
    }
}

#[test]
fn authentication_host_backing_failed_actual_global_charge_cannot_retry_after_capacity_returns() {
    let mut pool = StoragePoolV1::test_isolated();
    let mut held = Vec::new();
    // Actual metadata charges outlive four distinct dropped storage owners.
    for _ in 0..4 {
        let mut storage = pool.attach().unwrap();
        // Retired owners now retain their real shared metadata charge too.
        // Leave room for the intended requesting owner; the remaining global
        // capacity must still refuse the original 256-KiB host reservation.
        let bytes = super::super::DATA_BYTES - storage.state.metadata.amount - 4096;
        held.push(storage.charge_core_work_metadata(bytes).unwrap());
        drop(storage);
    }
    let mut storage = pool.attach().unwrap();
    assert!(super::super::GLOBAL_BYTES - pool.test_usage().0 < HOST_CHARGE);
    assert!(matches!(
        storage.reserve_authentication_host_backing(),
        Err(StorageErrorV1::Capacity)
    ));
    drop(held);
    assert!(storage.reserve_authentication_host_backing().is_err());
    assert!(storage.is_closed());
}

#[test]
fn authentication_host_backing_owner_drop_and_process_loss_never_release_held_accounting_early() {
    for process in [false, true] {
        let mut pool = StoragePoolV1::test_isolated();
        let mut storage = pool.attach().unwrap();
        let owner_metadata = storage.state.metadata.amount;
        let backing = storage.reserve_authentication_host_backing().unwrap();
        if process {
            pool.global.process.set(std::process::id().wrapping_add(1));
            assert!(backing.check_current().is_err());
            pool.global.process.set(std::process::id());
            assert!(backing.check_current().is_err());
        }
        drop(storage);
        assert!(backing.check_current().is_err());
        assert_eq!(pool.test_usage().0, owner_metadata + HOST_CHARGE);
        drop(backing);
        assert_eq!(pool.test_usage(), (0, 0));
    }
}
