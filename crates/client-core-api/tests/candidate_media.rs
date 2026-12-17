#![cfg(feature = "candidate-media-evidence")]
use wobbegong_client_core_api::candidate_media::{
    SyntheticAudioDeviceV1 as Device, SyntheticCallControlV1 as Control,
    SyntheticCallErrorV1 as Failure,
};
use wobbegong_client_core_api::*;

fn fixture() -> (ClientCoreApi, NegotiatedApi, ProfileHandle, SessionHandle) {
    let mut core = ClientCoreApi::new().unwrap();
    let negotiated = core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let profile = core.create_synthetic_profile(negotiated).unwrap().handle;
    let session = core.open_session(negotiated, profile).unwrap();
    core.simulate_second_device_approval(profile).unwrap();
    core.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    (core, negotiated, profile, session)
}

#[test]
fn closed_controls_are_core_owned_and_default_to_no_capture() {
    let (mut core, _, _, session) = fixture();
    let call = core.begin_synthetic_call(session).unwrap();
    let initial = core.synthetic_call_view(call).unwrap();
    assert!(initial.muted);
    assert!(!initial.preview);
    assert!(!initial.deafened);
    assert_eq!(initial.audio_device, Device::BuiltIn);
    assert_eq!(core.begin_synthetic_call(session), Err(Failure::Busy));
    for control in [
        Control::Mute(false),
        Control::Deafen(true),
        Control::Preview(true),
        Control::AudioDevice(Device::Headset),
    ] {
        let view = core.control_synthetic_call(call, control).unwrap();
        assert_eq!(core.synthetic_call_view(call).unwrap(), view);
        assert_eq!(core.control_synthetic_call(call, control).unwrap(), view);
    }
    let view = core.synthetic_call_view(call).unwrap();
    assert!(!view.muted && view.deafened && view.preview);
    assert_eq!(view.audio_device, Device::Headset);
    assert_eq!(initial.audio_device, Device::BuiltIn);
    assert!(!initial.preview); // Previously returned owned views cannot mutate.
}

#[test]
fn hangup_releases_capacity_without_reusing_call_identity() {
    let (mut core, _, _, session) = fixture();
    let old = core.begin_synthetic_call(session).unwrap();
    core.end_synthetic_call(old).unwrap();
    let new = core.begin_synthetic_call(session).unwrap();
    assert_ne!(old, new);
    assert_eq!(core.synthetic_call_view(old), Err(Failure::StaleCall));
    assert_eq!(core.end_synthetic_call(old), Err(Failure::StaleCall));
    assert_eq!(
        core.control_synthetic_call(old, Control::Preview(true)),
        Err(Failure::StaleCall)
    );
    assert!(!core.synthetic_call_view(new).unwrap().preview);
}

#[test]
fn lock_retires_every_profile_call_and_unlock_cannot_revive_them() {
    let (mut core, negotiated, profile, first) = fixture();
    let second = core.open_session(negotiated, profile).unwrap();
    let calls = [
        core.begin_synthetic_call(first).unwrap(),
        core.begin_synthetic_call(second).unwrap(),
    ];
    core.lock_profile(profile).unwrap();
    for call in calls {
        assert!(
            matches!(core.synthetic_call_view(call), Err(Failure::Core(e)) if e.code()==ErrorCode::ProfileLocked)
        );
        assert!(
            core.control_synthetic_call(call, Control::Mute(false))
                .is_err()
        );
    }
    assert!(core.begin_synthetic_call(first).is_err());
    core.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    for call in calls {
        assert_eq!(core.synthetic_call_view(call), Err(Failure::StaleCall));
    }
    let new = core.begin_synthetic_call(first).unwrap();
    assert_ne!(new, calls[0]);
}

#[test]
fn close_slot_reuse_and_foreign_core_cannot_retarget_a_call() {
    let (mut core, negotiated, profile, session) = fixture();
    let old = core.begin_synthetic_call(session).unwrap();
    let (mut foreign, _, _, foreign_session) = fixture();
    let foreign_call = foreign.begin_synthetic_call(foreign_session).unwrap();
    assert!(
        foreign
            .control_synthetic_call(old, Control::Preview(true))
            .is_err()
    );
    assert!(core.end_synthetic_call(foreign_call).is_err());
    assert!(!foreign.synthetic_call_view(foreign_call).unwrap().preview);
    core.close_session(session).unwrap();
    let replacement = core.open_session(negotiated, profile).unwrap();
    let new = core.begin_synthetic_call(replacement).unwrap();
    assert_ne!(old, new);
    assert!(
        matches!(core.synthetic_call_view(old), Err(Failure::Core(e)) if e.code()==ErrorCode::StaleHandle)
    );
    assert!(!core.synthetic_call_view(new).unwrap().preview);
}

#[test]
fn calls_are_bounded_by_existing_sessions_and_other_profiles_survive_lock() {
    let (mut core, negotiated, profile, first) = fixture();
    let other = core.create_synthetic_profile(negotiated).unwrap().handle;
    core.simulate_second_device_approval(other).unwrap();
    core.unlock_profile(other, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    let mut sessions = vec![first];
    for _ in 1..MAX_SESSIONS {
        sessions.push(core.open_session(negotiated, other).unwrap());
    }
    let calls: Vec<_> = sessions
        .iter()
        .map(|s| core.begin_synthetic_call(*s).unwrap())
        .collect();
    assert!(core.open_session(negotiated, other).is_err());
    for s in sessions {
        assert_eq!(core.begin_synthetic_call(s), Err(Failure::Busy));
    }
    core.lock_profile(profile).unwrap();
    assert!(core.synthetic_call_view(calls[0]).is_err());
    for call in &calls[1..] {
        assert!(core.synthetic_call_view(*call).is_ok());
    }
}
