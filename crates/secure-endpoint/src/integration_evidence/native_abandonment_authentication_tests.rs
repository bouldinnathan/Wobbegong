//! Actual host lifetime/closed-admission cases, never a debit/account/consent grant.
use super::*;

#[derive(Clone, Copy)]
enum Cut {
    WeakOwner,
    OrphanRequest,
    PassiveCheck,
}

fn fresh_host(cut: Cut) {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let desktop = TrustedDesktopWaylandV1::new("/synthetic-unopened-display").unwrap();
    let mut pool = StoragePoolV1::new().unwrap();
    let mut child = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
        LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(
            artifact("wobbegong-client-unlock-context-peer-fixture"),
            &desktop,
        )
        .unwrap(),
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    );
    let mut owner = HostOwner::default();
    start(&mut owner, &mut child, &desktop).unwrap();
    drive(|| owner.check(&mut child).unwrap());
    let link = owner.link();
    assert_eq!(link.0.strong_count(), 1);
    assert!(!owner.has_request());
    match cut {
        Cut::WeakOwner => {
            let other = link.clone();
            assert_eq!(other.0.strong_count(), 1);
            owner.begin_cleanup();
            drive(|| owner.poll_cleanup());
            drop(owner);
            assert!(link.0.upgrade().is_none());
            assert!(other.0.upgrade().is_none());
        }
        Cut::OrphanRequest => {
            // Deliberately bypass only private test state to create a protocol
            // request with NO original work, native account or persisted debit.
            // Generic supervision must refuse it, never consume a crossing result.
            owner
                .0
                .as_ref()
                .unwrap()
                .borrow_mut()
                .host
                .begin_request(
                    [7; 32],
                    "wbg_false_account",
                    Instant::now() + Duration::from_secs(3),
                )
                .unwrap();
            assert!(owner.check(&mut child).is_err());
            assert!(owner.check(&mut child).is_err());
            assert!(owner.failed());
            owner.begin_cleanup();
            drive(|| owner.poll_cleanup());
            drop(owner);
            assert!(link.0.upgrade().is_none());
        }
        Cut::PassiveCheck => {
            owner
                .0
                .as_ref()
                .unwrap()
                .borrow_mut()
                .host
                .check_liveness()
                .unwrap();
            assert!(owner.check(&mut child).unwrap());
            owner.begin_cleanup();
            assert!(
                owner
                    .0
                    .as_ref()
                    .unwrap()
                    .borrow_mut()
                    .host
                    .check_liveness()
                    .is_err()
            );
            drive(|| owner.poll_cleanup());
            drop(owner);
            assert!(link.0.upgrade().is_none());
        }
    }
    assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
}

#[test]
#[ignore = "requires exact own-build host and false-account/chat fixtures"]
fn fresh_abandonment_host_weak_selection_link_cannot_prolong_actual_owner() {
    fresh_host(Cut::WeakOwner);
}
#[test]
#[ignore = "requires exact own-build host and false-account/chat fixtures"]
fn fresh_abandonment_host_unowned_request_never_enters_generic_supervision() {
    fresh_host(Cut::OrphanRequest);
}
#[test]
#[ignore = "requires exact own-build host and false-account/chat fixtures"]
fn fresh_abandonment_host_passive_liveness_does_not_restore_stopped_owner() {
    fresh_host(Cut::PassiveCheck);
}
