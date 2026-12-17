#![cfg(feature = "candidate-restart-evidence")]

use wobbegong_client_core_api::{
    CLIENT_CORE_API_VERSION, ClientCoreApi, LockStateView, SecondDeviceApprovalView,
    SyntheticUnlockApproval,
    candidate_restart::{RestartError, SNAPSHOT_BYTES, restore},
};

#[test]
fn roundtrip_preserves_fixture_state_but_discards_live_authority() {
    let mut core = ClientCoreApi::new().unwrap();
    let negotiation = core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let profile = core.create_synthetic_profile(negotiation).unwrap().handle;
    core.simulate_second_device_approval(profile).unwrap();
    core.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    let session = core.open_session(negotiation, profile).unwrap();
    let room = core.rooms(session).unwrap().rooms[0].handle;
    core.mark_room_read(session, room).unwrap();
    let snapshot = core
        .synthetic_restart_snapshot(negotiation, profile)
        .unwrap();
    let mut restored = restore(snapshot.as_bytes()).unwrap();
    assert!(!restored.migrated);
    assert_eq!(restored.profile.lock_state, LockStateView::Locked);
    assert_eq!(
        restored.profile.second_device_approval,
        SecondDeviceApprovalView::Approved
    );
    assert!(restored.core.profile_view(profile).is_err());
    assert!(restored.core.rooms(session).is_err());
    assert!(
        restored
            .core
            .open_session(negotiation, restored.profile.handle)
            .is_err()
    );
    let fresh = restored.core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let session = restored
        .core
        .open_session(fresh, restored.profile.handle)
        .unwrap();
    assert!(restored.core.rooms(session).is_err());
    restored
        .core
        .unlock_profile(
            restored.profile.handle,
            SyntheticUnlockApproval::ApprovedSecondDevice,
        )
        .unwrap();
    assert_eq!(restored.core.unread_state(session).unwrap().total_unread, 2);
    assert!(restored.core.mark_room_read(session, room).is_err());
    assert_eq!(
        restored
            .core
            .synthetic_restart_snapshot(fresh, restored.profile.handle)
            .unwrap(),
        snapshot
    );
    assert_eq!(
        core.profile_view(profile).unwrap().lock_state,
        LockStateView::Unlocked
    );
}

#[test]
fn migration_is_explicit_and_canonical_and_never_approves_pending_profile() {
    for approved in [0, 1] {
        let mut legacy = b"WBG-SYN\0\x01\x00".to_vec();
        legacy[9] = approved;
        let mut restored = restore(&legacy).unwrap();
        assert!(restored.migrated);
        assert_eq!(restored.profile.lock_state, LockStateView::Locked);
        assert_eq!(
            restored.profile.second_device_approval,
            if approved == 0 {
                SecondDeviceApprovalView::Pending
            } else {
                SecondDeviceApprovalView::Approved
            }
        );
        if approved == 0 {
            assert!(
                restored
                    .core
                    .unlock_profile(
                        restored.profile.handle,
                        SyntheticUnlockApproval::ApprovedSecondDevice
                    )
                    .is_err()
            );
        }
        let fresh = restored.core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
        let snapshot = restored
            .core
            .synthetic_restart_snapshot(fresh, restored.profile.handle)
            .unwrap();
        assert_eq!(snapshot.as_bytes().len(), SNAPSHOT_BYTES);
        let again = restore(snapshot.as_bytes()).unwrap();
        assert!(!again.migrated);
        assert_eq!(
            again.profile.second_device_approval,
            restored.profile.second_device_approval
        );
    }
}

#[test]
fn malformed_truncated_extended_unknown_and_impossible_state_refuse() {
    let restored = restore(b"WBG-SYN\0\x01\x00").unwrap();
    let fresh = restored.core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let valid = restored
        .core
        .synthetic_restart_snapshot(fresh, restored.profile.handle)
        .unwrap();
    for length in 0..SNAPSHOT_BYTES {
        assert!(restore(&valid.as_bytes()[..length]).is_err());
    }
    let mut extended = valid.as_bytes().to_vec();
    extended.push(0);
    assert!(matches!(restore(&extended), Err(RestartError::Malformed)));
    for position in 0..8 {
        let mut changed = *valid.as_bytes();
        changed[position] ^= 1;
        assert!(matches!(restore(&changed), Err(RestartError::Malformed)));
    }
    for version in [0, 3, 255] {
        let mut changed = *valid.as_bytes();
        changed[8] = version;
        assert!(matches!(
            restore(&changed),
            Err(RestartError::UnsupportedVersion)
        ));
    }
    for value in [2, 255] {
        let mut changed = *valid.as_bytes();
        changed[9] = value;
        assert!(matches!(restore(&changed), Err(RestartError::Malformed)));
    }
    for offset in [10, 14, 18] {
        let mut changed = *valid.as_bytes();
        changed[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(restore(&changed), Err(RestartError::Malformed)));
    }
}

#[test]
fn capture_rejects_foreign_negotiation_and_retired_profile() {
    let mut core = ClientCoreApi::new().unwrap();
    let own = core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let profile = core.create_synthetic_profile(own).unwrap().handle;
    let other = ClientCoreApi::new().unwrap();
    let foreign = other.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    assert!(core.synthetic_restart_snapshot(foreign, profile).is_err());
    core.retire_profile(profile).unwrap();
    assert!(core.synthetic_restart_snapshot(own, profile).is_err());
}
