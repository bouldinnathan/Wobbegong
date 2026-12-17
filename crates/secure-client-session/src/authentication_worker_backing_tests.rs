//! Real thread lifetime and accounting; no account/debit/result authority.
use super::super::{BufferClassV1, StoragePoolV1};
use super::*;
use std::{
    sync::{Barrier, mpsc},
    thread,
};

const BYTES: usize = 4096;
fn assert_send<T: Send>() {}

#[test]
fn authentication_worker_lease_is_send_once_only_and_releases_after_actual_drop() {
    assert_send::<CoreAuthenticationWorkerLeaseV1>();
    let mut pool = StoragePoolV1::test_isolated();
    let mut storage = pool.attach().unwrap();
    let before = pool.test_usage().0;
    let mut charge = WorkerCharge::new(storage.charge_core_work_metadata(BYTES).unwrap());
    let lease = charge.take_lease().unwrap();
    assert!(charge.take_lease().is_err());
    assert_eq!(pool.test_usage().0, before + BYTES);
    drop(lease);
    assert_eq!(pool.test_usage().0, before + BYTES);
    drop(charge);
    assert_eq!(pool.test_usage().0, before);
    assert!(!storage.is_closed());
}

#[test]
fn authentication_worker_abandonment_closes_siblings_and_keeps_closed_pool_reservation() {
    let mut pool = StoragePoolV1::test_isolated();
    let mut storage = pool.attach().unwrap();
    let mut sibling = pool.attach().unwrap();
    let mut charge = WorkerCharge::new(storage.charge_core_work_metadata(BYTES).unwrap());
    let lease = charge.take_lease().unwrap();
    let before = pool.test_usage().0;
    let weak = Arc::downgrade(&pool.global.reservation);
    let (send, receive) = mpsc::sync_channel::<()>(0);
    let worker = thread::spawn(move || {
        let _lease = lease;
        receive.recv().unwrap();
    });
    drop(charge);
    assert!(storage.is_closed() && sibling.is_closed());
    assert!(sibling.capture(BufferClassV1::Data, 1, |_| Ok(())).is_err());
    assert!(pool.attach().is_err());
    assert_eq!(pool.test_usage().0, before);
    drop((storage, sibling));
    assert_eq!(pool.test_usage().0, BYTES);
    drop(pool);
    assert!(weak.upgrade().is_some());
    send.send(()).unwrap();
    worker.join().unwrap();
    assert!(weak.upgrade().is_none());
}

#[test]
fn authentication_worker_normal_completion_preserves_pool_and_exact_charge() {
    let mut pool = StoragePoolV1::test_isolated();
    let mut storage = pool.attach().unwrap();
    let before = pool.test_usage().0;
    let mut charge = WorkerCharge::new(storage.charge_core_work_metadata(BYTES).unwrap());
    let lease = charge.take_lease().unwrap();
    thread::spawn(move || drop(lease)).join().unwrap();
    drop(charge);
    assert_eq!(pool.test_usage().0, before);
    assert!(!storage.is_closed());
    assert!(pool.attach().is_ok());
}

#[test]
fn authentication_worker_unwind_destroys_task_data_before_releasing_lease() {
    struct Data(Arc<AtomicBool>);
    impl Drop for Data {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    struct Task {
        _data: Data,
        _lease: CoreAuthenticationWorkerLeaseV1,
    }
    let mut pool = StoragePoolV1::test_isolated();
    let mut storage = pool.attach().unwrap();
    let before = pool.test_usage().0;
    let mut charge = WorkerCharge::new(storage.charge_core_work_metadata(BYTES).unwrap());
    let dropped = Arc::new(AtomicBool::new(false));
    let task = Task {
        _data: Data(Arc::clone(&dropped)),
        _lease: charge.take_lease().unwrap(),
    };
    let worker = thread::spawn(move || {
        let _task = task;
        panic!("owned worker lifetime fixture");
    });
    assert!(worker.join().is_err());
    assert!(dropped.load(Ordering::Acquire));
    assert!(!charge.lifetime.live.load(Ordering::Acquire));
    drop(charge);
    assert_eq!(pool.test_usage().0, before);
    assert!(!storage.is_closed());
}

#[test]
fn authentication_worker_release_race_never_refunds_an_active_orphan_pool() {
    for _ in 0..32 {
        let mut pool = StoragePoolV1::test_isolated();
        let mut storage = pool.attach().unwrap();
        let before = pool.test_usage().0;
        let mut charge = WorkerCharge::new(storage.charge_core_work_metadata(BYTES).unwrap());
        let lease = charge.take_lease().unwrap();
        let gate = Arc::new(Barrier::new(2));
        let other = Arc::clone(&gate);
        let worker = thread::spawn(move || {
            other.wait();
            drop(lease);
        });
        gate.wait();
        drop(charge);
        worker.join().unwrap();
        if storage.is_closed() {
            assert_eq!(pool.test_usage().0, before + BYTES);
            assert!(pool.attach().is_err());
        } else {
            assert_eq!(pool.test_usage().0, before);
            assert!(pool.attach().is_ok());
        }
    }
}

#[test]
#[ignore = "explicit serial public-pool test; excludes concurrent singleton fixtures"]
fn authentication_worker_public_pool_cannot_restart_before_actual_worker_destruction() {
    let mut pool = StoragePoolV1::new().unwrap();
    let mut storage = pool.attach().unwrap();
    let mut charge = WorkerCharge::new(storage.charge_core_work_metadata(BYTES).unwrap());
    let lease = charge.take_lease().unwrap();
    let (send, receive) = mpsc::sync_channel::<()>(0);
    let worker = thread::spawn(move || {
        let _lease = lease;
        receive.recv().unwrap();
    });
    drop(charge);
    assert!(storage.is_closed());
    drop((storage, pool));
    assert!(StoragePoolV1::new().is_err());
    send.send(()).unwrap();
    worker.join().unwrap();
    assert!(StoragePoolV1::new().is_ok());
}
