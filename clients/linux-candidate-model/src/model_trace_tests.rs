use super::*;

fn unlocked_model() -> Model {
    let mut model = Model::new().unwrap();
    model.dispatch(Action::Create).unwrap();
    model.dispatch(Action::Approve).unwrap();
    model.dispatch(Action::Unlock).unwrap();
    model
}

#[test]
fn status_is_available_before_profile_and_does_not_create_one() {
    let mut model = Model::new().unwrap();
    let before = model.clock;
    model.dispatch(Action::InspectStatus).unwrap();
    let view = model.view();
    assert!(!view.profile_exists);
    assert!(!view.unlocked);
    assert_eq!(model.clock, before);
    assert_eq!(
        view.service,
        "Experimental Linux spike: true\nLocal only: true\nNetwork I/O available: false\nPlatform supported: false\nStable projection: false"
    );
}

#[test]
fn status_after_profile_is_core_backed_and_read_only() {
    let mut model = unlocked_model();
    let before_clock = model.clock;
    model.dispatch(Action::InspectStatus).unwrap();
    let view = model.view();
    assert!(view.profile_exists);
    assert_eq!(
        view.service,
        "Experimental Linux spike: true\nLocal only: true\nNetwork I/O available: false\nPlatform supported: false\nStable projection: false"
    );
    assert_eq!(model.clock, before_clock);
    assert!(model.room.is_none());
    assert!(!model.view().selected);
}

#[test]
fn overview_is_fixed_read_only_and_does_not_select_a_room() {
    let model = unlocked_model();
    let before_clock = model.clock;
    let before_request = model.request;
    let _ = model.view();
    let view = model.view();
    assert!(view.overview.contains("Synthetic local status row"));
    assert!(view.overview.contains("Synthetic attachment metadata row"));
    assert!(
        view.overview
            .contains("Synthetic retry-path announcement row")
    );
    assert!(view.overview.contains("Storage contribution"));
    assert!(view.overview.contains("Bandwidth contribution"));
    assert!(view.overview.contains("Compute contribution"));
    assert!(model.room.is_none());
    assert_eq!(model.request, before_request);
    assert_eq!(model.clock, before_clock);
    assert!(!view.selected);
}

#[test]
fn selected_room_projection_is_exact_and_clears_on_lock() {
    let mut model = unlocked_model();
    assert_eq!(model.view().selected_room, "");
    model.dispatch(Action::SelectRoom(0)).unwrap();
    assert_eq!(
        model.view().selected_room,
        "Selected room: Synthetic general (5)"
    );
    model.dispatch(Action::Lock).unwrap();
    assert_eq!(model.view().selected_room, "");
    assert_eq!(model.view().overview, "");
}

#[test]
fn attachment_inspection_reports_missing_request_without_inventing_metadata() {
    let mut model = unlocked_model();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    assert_eq!(
        model.dispatch(Action::InspectAttachment),
        Err(ErrorCode::InvalidHandle)
    );
    assert_eq!(model.view().status, "Refused: AttachmentRequestRequired");
    assert!(!model.view().has_request);
    assert_eq!(model.view().request, "");
    assert!(!model.view().detail.contains("metadata.bin"));
}

#[test]
fn invalid_handles_are_not_relabelled_as_status_or_service_failures() {
    let mut model = unlocked_model();
    let session = model.session.unwrap();
    model.core.close_session(session).unwrap();
    assert_eq!(
        model.dispatch(Action::InspectStatus),
        Err(ErrorCode::StaleHandle)
    );
    assert_eq!(model.view().status, "Refused: StaleHandle");
    let _ = model.view();
    assert_eq!(model.view().service, "");
    assert_eq!(model.view().overview, "");
    assert!(!model.view().selected);
}

#[test]
fn stale_or_foreign_request_handles_do_not_publish_attachment_metadata() {
    let mut model = unlocked_model();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    model.dispatch(Action::AttachmentTarget(0)).unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    let valid = model.request.unwrap();
    model.core.close_session(model.session.unwrap()).unwrap();
    assert_eq!(
        model.dispatch(Action::InspectAttachment),
        Err(ErrorCode::StaleHandle)
    );
    assert_eq!(model.view().status, "Refused: StaleHandle");
    assert!(!model.view().has_request);
    assert!(!model.view().request.contains("metadata.bin"));

    let mut model = selected_model_for_trace();
    let profile = model
        .core
        .create_synthetic_profile(model.negotiated)
        .unwrap()
        .handle;
    model.core.simulate_second_device_approval(profile).unwrap();
    model
        .core
        .unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    let session = model.core.open_session(model.negotiated, profile).unwrap();
    let foreign = model
        .core
        .start_request(
            session,
            RequestSpec::successful(AsyncOperation::Attachment(
                SyntheticAttachmentKind::DocumentMetadata,
            )),
            1,
            101,
        )
        .unwrap();
    model.request = Some(RequestSnapshot {
        id: foreign.id,
        ..valid
    });
    assert_eq!(
        model.dispatch(Action::InspectAttachment),
        Err(ErrorCode::CrossScopeHandle)
    );
    assert!(!model.view().request.contains("document-metadata.bin"));
    assert_eq!(model.view().status, "Refused: CrossScopeHandle");
}

#[test]
fn missing_room_display_does_not_change_core_error_or_accept_a_draft() {
    let mut model = unlocked_model();
    for action in [Action::Preview, Action::InspectAttachment] {
        assert_eq!(model.dispatch(action), Err(ErrorCode::InvalidHandle));
        assert_eq!(model.view().status, "Refused: RoomSelectionRequired");
        assert_eq!(model.view().detail, "");
        assert_eq!(model.view().request, "");
        assert_eq!(model.clock, 0);
    }
    model.dispatch(Action::Lock).unwrap();
    assert_eq!(
        model.dispatch(Action::Preview),
        Err(ErrorCode::ProfileLocked)
    );
    assert_eq!(model.view().status, "Refused: ProfileLocked");
}

fn selected_model_for_trace() -> Model {
    let mut model = Model::new().unwrap();
    model.dispatch(Action::Create).unwrap();
    model.dispatch(Action::Approve).unwrap();
    model.dispatch(Action::Unlock).unwrap();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    model
}

#[test]
fn moratorium_actions_publish_only_the_fixed_both_detail() {
    let mut model = unlocked_model();
    for resource in [
        ContributionResource::Storage,
        ContributionResource::Bandwidth,
        ContributionResource::Compute,
    ] {
        assert_eq!(
            model.dispatch(Action::Contribution(resource)),
            Err(ErrorCode::MoratoriumActive)
        );
        assert_eq!(model.view().detail, "Moratorium: both");
    }
}

#[test]
fn close_and_revision_exhaustion_clear_all_new_projections() {
    let mut model = unlocked_model();
    model.dispatch(Action::InspectStatus).unwrap();
    let _ = model.view();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    model.dispatch(Action::Close).unwrap();
    let closed = model.view();
    assert!(closed.closed);
    assert_eq!(closed.service, "");
    assert_eq!(closed.overview, "");
    assert_eq!(closed.selected_room, "");

    let mut model = unlocked_model();
    model.revision = u64::MAX;
    assert_eq!(
        model.dispatch(Action::InspectStatus),
        Err(ErrorCode::GenerationExhausted)
    );
    assert_eq!(model.view().service, "");
    assert_eq!(model.view().overview, "");
}

#[test]
fn incompatible_adapter_refuses_without_creating_a_profile() {
    let mut model = Model::new().unwrap();
    assert_eq!(
        model.dispatch(Action::CheckIncompatibleAdapter),
        Err(ErrorCode::VersionMismatch)
    );
    assert_eq!(model.view().status, "Refused: VersionMismatch");
    assert!(!model.view().profile_exists);
    assert!(!model.view().unlocked);
    assert_eq!(model.clock, 0);
    model.dispatch(Action::Create).unwrap();
    assert!(model.view().profile_exists);
}

#[test]
fn incompatible_adapter_preserves_live_request_and_lock_behavior() {
    let mut model = unlocked_model();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    let request = model.request;
    let room = model.room;
    let session = model.session;
    let clock = model.clock;
    let epoch = model.timeline_epoch;
    assert_eq!(
        model.dispatch(Action::CheckIncompatibleAdapter),
        Err(ErrorCode::VersionMismatch)
    );
    assert_eq!(model.request, request);
    assert_eq!(model.room, room);
    assert_eq!(model.session, session);
    assert_eq!(model.clock, clock);
    assert_eq!(model.timeline_epoch, epoch);
    assert!(model.view().pending);
    model.dispatch(Action::Cancel).unwrap();
    model.dispatch(Action::Lock).unwrap();
    assert!(!model.view().unlocked);
    assert!(!model.view().has_request);
    model.dispatch(Action::Close).unwrap();
    assert_eq!(
        model.dispatch(Action::CheckIncompatibleAdapter),
        Err(ErrorCode::StaleHandle)
    );
}

#[test]
fn synthetic_call_view_rechecks_core_and_survives_navigation_only() {
    use core_api::candidate_media::SyntheticCallControlV1 as Control;
    let mut model = unlocked_model();
    model.dispatch(Action::BeginCall).unwrap();
    model
        .dispatch(Action::CallControl(Control::Preview(true)))
        .unwrap();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    assert!(model.view().call.unwrap().preview);
    let original = model.call;
    assert_eq!(
        model.dispatch(Action::BeginCall),
        Err(ErrorCode::LimitExceeded)
    );
    assert_eq!(model.call, original);
    model.core.lock_profile(model.profile.unwrap()).unwrap();
    assert!(model.view().call.is_none());
    assert_eq!(
        model.dispatch(Action::CallControl(Control::Mute(false))),
        Err(ErrorCode::ProfileLocked)
    );
    model.dispatch(Action::Unlock).unwrap();
    assert!(model.view().call.is_none());
    assert_eq!(model.dispatch(Action::EndCall), Err(ErrorCode::StaleHandle));
    model.dispatch(Action::BeginCall).unwrap();
    assert!(!model.view().call.unwrap().preview);
    model.dispatch(Action::Close).unwrap();
    assert!(model.view().call.is_none());
    assert_eq!(
        model.dispatch(Action::BeginCall),
        Err(ErrorCode::StaleHandle)
    );
}

#[test]
fn normal_lock_and_hangup_clear_synthetic_call_handles() {
    let mut model = unlocked_model();
    model.dispatch(Action::BeginCall).unwrap();
    model.dispatch(Action::EndCall).unwrap();
    assert!(model.call.is_none() && model.view().call.is_none());
    model.dispatch(Action::BeginCall).unwrap();
    model.dispatch(Action::Lock).unwrap();
    assert!(model.call.is_none() && model.view().call.is_none());
    assert_eq!(
        model.dispatch(Action::BeginCall),
        Err(ErrorCode::ProfileLocked)
    );
    model.dispatch(Action::Unlock).unwrap();
    assert!(model.view().call.is_none());
}
