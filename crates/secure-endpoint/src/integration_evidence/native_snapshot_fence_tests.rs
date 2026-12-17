//! Actual owner-loop ordering with memory-only commands, not native custody proof.
use super::super::{
    Command,
    tests::{begin_pending, enqueue, seeded},
};
use super::*;
use std::{
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};
use tokio::task::LocalSet;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn snapshot_fence_invalidates_before_potential_write_completes() {
    let local = LocalSet::new();
    let (owner, _source) = seeded(&local, Duration::from_secs(60));
    local.run_until(owner.user_activity()).await.unwrap();
    let fence = Fence::capture(&owner).unwrap();
    let (pending, _dropped) = local.run_until(begin_pending(&owner)).await;
    assert!(fence.check().is_err());
    local.run_until(owner.lock()).await.unwrap();
    assert!(pending.await.unwrap().is_err());
    local.run_until(owner.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn snapshot_fence_preserves_reads_activity_and_never_started_work() {
    let local = LocalSet::new();
    let (owner, _source) = seeded(&local, Duration::from_secs(60));
    local.run_until(owner.user_activity()).await.unwrap();
    let fence = Fence::capture(&owner).unwrap();
    local
        .run_until(owner.request(Command::SnapshotTouch(Arc::new(AtomicUsize::new(0)))))
        .await
        .unwrap();
    local.run_until(owner.user_activity()).await.unwrap();
    fence.check().unwrap();
    let cancelled = enqueue(&owner, Command::Touch(Arc::new(AtomicUsize::new(0))));
    drop(cancelled);
    local
        .run_until(async {
            for _ in 0..8 {
                if owner.requests.capacity() == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(owner.requests.capacity(), 1);
        })
        .await;
    local.run_until(owner.user_activity()).await.unwrap();
    fence.check().unwrap();
    local
        .run_until(owner.request(Command::Touch(Arc::new(AtomicUsize::new(0)))))
        .await
        .unwrap();
    assert!(fence.check().is_err());
    let current = Fence::capture(&owner).unwrap();
    current.check().unwrap();
    local.run_until(owner.shutdown()).await;
    assert!(current.check().is_err());
}

#[test]
fn snapshot_fence_overflow_and_owner_loss_cannot_revive_or_keep_owner_alive() {
    let owner = Owner::new();
    let weak = owner.weak();
    let fence = Fence {
        owner: weak.clone(),
        generation: 0,
    };
    fence.check().unwrap();
    owner.0.set(Some(u64::MAX));
    let latest = Fence {
        owner: weak.clone(),
        generation: u64::MAX,
    };
    assert!(owner.invalidate().is_err());
    assert!(latest.check().is_err());
    assert!(owner.invalidate().is_err());
    drop(owner);
    assert!(weak.upgrade().is_none());
    assert!(fence.check().is_err());
}

#[cfg(feature = "native-linux-authentication-host-evidence")]
#[test]
fn snapshot_mutation_enters_once_and_retires_old_siblings() {
    let owner = Owner::new();
    let fence = Fence {
        owner: owner.weak(),
        generation: 0,
    };
    let mutation = fence.arm_mutation().unwrap();
    let sibling = fence.arm_mutation().unwrap();
    mutation.matches_original(&fence).unwrap();
    owner.enter(&mutation).unwrap();
    mutation.check_entered().unwrap();
    assert!(fence.check().is_err());
    assert!(sibling.check().is_err());
    assert!(owner.enter(&mutation).is_err());
    assert_eq!(owner.0.get(), Some(1));
    assert!(mutation.check().is_err());
}

#[cfg(feature = "native-linux-authentication-host-evidence")]
#[test]
fn snapshot_mutation_foreign_stale_and_unentered_refusals_are_sticky() {
    let owner = Owner::new();
    let foreign = Owner::new();
    let fence = Fence {
        owner: owner.weak(),
        generation: 0,
    };
    let mutation = fence.arm_mutation().unwrap();
    assert!(foreign.enter(&mutation).is_err());
    assert!(owner.enter(&mutation).is_err());
    assert_eq!(owner.0.get(), Some(0));
    assert_eq!(foreign.0.get(), Some(0));
    let wrong = fence.arm_mutation().unwrap();
    assert!(
        wrong
            .matches_original(&Fence {
                owner: foreign.weak(),
                generation: 0
            })
            .is_err()
    );
    assert!(owner.enter(&wrong).is_err());
    let early = fence.arm_mutation().unwrap();
    assert!(early.check_entered().is_err());
    assert!(owner.enter(&early).is_err());
    let stale = fence.arm_mutation().unwrap();
    owner.invalidate().unwrap();
    assert!(stale.check().is_err());
    owner.0.set(Some(0)); // Impossible runtime restoration cannot revive failure.
    assert!(owner.enter(&stale).is_err());
    let entered = fence.arm_mutation().unwrap();
    owner.enter(&entered).unwrap();
    owner.invalidate().unwrap();
    assert!(entered.check_entered().is_err());
    owner.0.set(Some(1));
    assert!(entered.check().is_err());
}

#[cfg(feature = "native-linux-authentication-host-evidence")]
#[test]
fn snapshot_mutation_overflow_and_owner_drop_never_create_a_lease() {
    let owner = Owner::new();
    let weak = owner.weak();
    owner.0.set(Some(u64::MAX));
    let fence = Fence {
        owner: weak.clone(),
        generation: u64::MAX,
    };
    let mutation = fence.arm_mutation().unwrap();
    assert!(owner.enter(&mutation).is_err());
    assert_eq!(owner.0.get(), None);
    assert!(mutation.check().is_err());
    drop(owner);
    assert!(weak.upgrade().is_none());
    let owner = Owner::new();
    let weak = owner.weak();
    let mutation = Fence {
        owner: weak.clone(),
        generation: 0,
    }
    .arm_mutation()
    .unwrap();
    owner.enter(&mutation).unwrap();
    drop(owner);
    assert!(weak.upgrade().is_none());
    assert!(mutation.check_entered().is_err());
}
