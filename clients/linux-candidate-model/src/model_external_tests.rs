use super::*;

fn unlocked_model() -> Model {
    let mut model = Model::new().unwrap();
    model.dispatch(Action::Create).unwrap();
    model.dispatch(Action::Approve).unwrap();
    model.dispatch(Action::Unlock).unwrap();
    model
}

fn selected_model() -> Model {
    let mut model = unlocked_model();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    model
}

#[test]
fn deep_link_indices_accept_only_the_two_fixed_routes() {
    for (index, expected) in [
        (2, ErrorCode::DeepLinkRejected),
        (3, ErrorCode::DeepLinkRejected),
        (4, ErrorCode::DeepLinkRejected),
        (5, ErrorCode::DeepLinkRejected),
        (6, ErrorCode::EmbeddedNul),
        (7, ErrorCode::InvalidUtf8),
        (8, ErrorCode::LimitExceeded),
    ] {
        let mut model = selected_model();
        model.dispatch(Action::Search(1)).unwrap();
        let prior_detail = model.view().detail;
        let epoch = model.view().timeline_epoch;
        assert_eq!(model.dispatch(Action::DeepLink(index)), Err(expected));
        assert!(model.view().selected);
        assert!(!model.view().external_pending);
        assert_eq!(model.view().detail, prior_detail);
        assert_eq!(model.view().timeline_epoch, epoch);
        assert!(model.row(epoch, 0).is_some());
        assert_eq!(model.view().status, format!("Refused: {expected:?}"));
    }
    let mut model = selected_model();
    assert_eq!(
        model.dispatch(Action::DeepLink(u32::MAX)),
        Err(ErrorCode::UnsupportedSyntheticValue)
    );

    let mut model = selected_model();
    model.dispatch(Action::DeepLink(0)).unwrap();
    assert!(model.view().external_pending);
    assert!(!model.view().external_authorized);
    assert!(!model.view().inbox);

    let mut model = selected_model();
    model.dispatch(Action::DeepLink(1)).unwrap();
    assert!(model.view().external_pending);
    assert!(!model.view().inbox);
}

#[test]
fn pending_external_action_is_inert_until_explicit_authorization() {
    let mut model = selected_model();
    let epoch = model.view().timeline_epoch;
    model.dispatch(Action::DeepLink(0)).unwrap();
    assert_eq!(model.view().timeline_epoch, epoch);
    assert!(model.view().selected);
    assert_eq!(
        model.dispatch(Action::ExecuteExternal),
        Err(ErrorCode::AuthorizationRequired)
    );
    assert!(model.view().external_pending);
    model.dispatch(Action::AuthorizeExternal).unwrap();
    assert!(model.view().external_authorized);
}

#[test]
fn authorization_and_execution_consume_room_route() {
    let mut model = selected_model();
    model.dispatch(Action::SelectRoom(2)).unwrap();
    let epoch = model.view().timeline_epoch;
    model.dispatch(Action::DeepLink(0)).unwrap();
    let consumed = model.external_action.unwrap();
    model.dispatch(Action::AuthorizeExternal).unwrap();
    model.dispatch(Action::ExecuteExternal).unwrap();
    let view = model.view();
    assert!(!view.external_pending);
    assert!(!view.external_authorized);
    assert!(!view.inbox);
    assert!(view.selected);
    assert_eq!(
        model.room,
        Some(model.core.rooms(model.session().unwrap()).unwrap().rooms[0].handle)
    );
    assert!(model.row(epoch, 0).is_none());
    assert!(model.row(view.timeline_epoch, 0).is_some());
    assert_eq!(
        model.dispatch(Action::ExecuteExternal),
        Err(ErrorCode::InvalidHandle)
    );
    assert_eq!(
        model
            .core
            .execute_external_action(model.session().unwrap(), consumed)
            .unwrap_err()
            .code(),
        ErrorCode::StaleHandle
    );
}

#[test]
fn authorization_and_execution_consume_inbox_route_without_fabricated_rows() {
    let mut model = selected_model();
    model.dispatch(Action::Template(1)).unwrap();
    model
        .dispatch(Action::AddAttachment(
            SyntheticAttachmentKind::ImageMetadata,
        ))
        .unwrap();
    model.dispatch(Action::Search(1)).unwrap();
    model.dispatch(Action::DeepLink(1)).unwrap();
    model.dispatch(Action::AuthorizeExternal).unwrap();
    model.dispatch(Action::ExecuteExternal).unwrap();
    let view = model.view();
    assert!(view.inbox);
    assert!(!view.external_pending);
    assert!(!view.selected);
    assert_eq!(view.rows, 0);
    assert_eq!(view.detail, "");
    assert_eq!(view.request, "");
    assert_eq!(model.attachments, []);
    assert_eq!(model.template, ComposerTemplate::StatusCheck);
    assert!(model.row(view.timeline_epoch, 0).is_none());
    model.dispatch(Action::SelectRoom(1)).unwrap();
    assert!(!model.view().inbox);
}

#[test]
fn one_pending_action_cannot_be_overwritten_and_busy_request_wins() {
    let mut model = selected_model();
    model.dispatch(Action::DeepLink(0)).unwrap();
    let pending = model.external_action;
    assert_eq!(
        model.dispatch(Action::Notification),
        Err(ErrorCode::ActiveSession)
    );
    model.dispatch(Action::AuthorizeExternal).unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    let request = model.request;
    let room = model.room;
    let epoch = model.view().timeline_epoch;
    assert_eq!(
        model.dispatch(Action::ExecuteExternal),
        Err(ErrorCode::ActiveSession)
    );
    assert!(model.view().external_pending);
    assert!(model.view().external_authorized);
    assert_eq!(model.external_action, pending);
    assert_eq!(model.request, request);
    assert_eq!(model.room, room);
    assert_eq!(model.view().timeline_epoch, epoch);
    model.dispatch(Action::Cancel).unwrap();
    model.dispatch(Action::ExecuteExternal).unwrap();
    assert!(model.request.is_none());

    let mut model = selected_model();
    model.dispatch(Action::Notification).unwrap();
    assert_eq!(
        model.dispatch(Action::DeepLink(0)),
        Err(ErrorCode::ActiveSession)
    );
}

#[test]
fn lock_invalidates_but_does_not_auto_authorize_pending_action() {
    let mut model = selected_model();
    model.dispatch(Action::DeepLink(1)).unwrap();
    model.dispatch(Action::AuthorizeExternal).unwrap();
    let pending = model.external_action;
    let epoch = model.view().timeline_epoch;
    model.dispatch(Action::Lock).unwrap();
    let locked = model.view();
    assert!(locked.external_pending);
    assert!(!locked.external_authorized);
    assert_eq!(
        locked.external,
        "Pending simulated action; unlock and authorize before opening."
    );
    assert_eq!(model.external_action, pending);
    assert!(model.row(epoch, 0).is_none());
    assert_eq!(
        model
            .core
            .pending_action_view(model.profile().unwrap(), pending.unwrap())
            .unwrap()
            .authorization,
        ExternalActionAuthorizationView::ReauthorizationRequired
    );
    assert_eq!(
        model.dispatch(Action::AuthorizeExternal),
        Err(ErrorCode::ProfileLocked)
    );
    assert_eq!(
        model.dispatch(Action::ExecuteExternal),
        Err(ErrorCode::ProfileLocked)
    );
    model.dispatch(Action::Unlock).unwrap();
    assert!(!model.view().selected);
    assert!(!model.view().inbox);
    assert!(!model.view().external_authorized);
    assert_eq!(
        model.dispatch(Action::ExecuteExternal),
        Err(ErrorCode::ReauthorizationRequired)
    );
    assert!(model.view().external.contains("ReauthorizationRequired"));
    model.dispatch(Action::AuthorizeExternal).unwrap();
    model.dispatch(Action::ExecuteExternal).unwrap();
    assert!(model.view().inbox);
}

#[test]
fn external_action_slots_are_reusable_after_execution() {
    let mut model = selected_model();
    let mut consumed = Vec::new();
    for _ in 0..(core_api::MAX_PENDING_ACTIONS + 4) {
        model.dispatch(Action::Notification).unwrap();
        consumed.push(model.external_action.unwrap());
        model.dispatch(Action::AuthorizeExternal).unwrap();
        model.dispatch(Action::ExecuteExternal).unwrap();
    }
    assert!(model.view().inbox);
    for action in consumed {
        assert_eq!(
            model
                .core
                .pending_action_view(model.profile().unwrap(), action)
                .unwrap_err()
                .code(),
            ErrorCode::StaleHandle
        );
    }
}

#[test]
fn close_and_revision_exhaustion_clear_external_state() {
    let mut model = selected_model();
    model.dispatch(Action::Notification).unwrap();
    model.dispatch(Action::Close).unwrap();
    let closed = model.view();
    assert!(closed.closed);
    assert!(!closed.external_pending);
    assert!(!closed.inbox);
    assert_eq!(closed.external, "");
    assert!(model.external_action.is_none());
    for action in [
        Action::Notification,
        Action::DeepLink(0),
        Action::AuthorizeExternal,
        Action::ExecuteExternal,
    ] {
        assert_eq!(model.dispatch(action), Err(ErrorCode::StaleHandle));
    }

    let mut model = selected_model();
    model.dispatch(Action::Notification).unwrap();
    model.revision = u64::MAX;
    assert_eq!(
        model.dispatch(Action::ExecuteExternal),
        Err(ErrorCode::GenerationExhausted)
    );
    assert!(model.closed);
    assert!(!model.view().external_pending);
    assert!(model.external_action.is_none());
    assert_eq!(model.view().external, "");
}

#[test]
fn locked_receipt_is_generic_inert_and_does_not_unlock() {
    for receive in [
        Action::Notification,
        Action::DeepLink(0),
        Action::DeepLink(1),
    ] {
        let mut model = Model::new().unwrap();
        assert_eq!(model.dispatch(receive), Err(ErrorCode::InvalidHandle));
        model.dispatch(Action::Create).unwrap();
        model.dispatch(receive).unwrap();
        let view = model.view();
        assert!(view.external_pending);
        assert!(!view.unlocked);
        assert!(!view.selected);
        assert!(!view.inbox);
        assert_eq!(view.rows, 0);
        assert_eq!(
            view.external,
            "Pending simulated action; unlock and authorize before opening."
        );
        assert_eq!(
            model.dispatch(Action::AuthorizeExternal),
            Err(ErrorCode::ProfileLocked)
        );
        assert_eq!(
            model.dispatch(Action::ExecuteExternal),
            Err(ErrorCode::ProfileLocked)
        );
        model.dispatch(Action::Approve).unwrap();
        model.dispatch(Action::Unlock).unwrap();
        assert_eq!(
            model.dispatch(Action::ExecuteExternal),
            Err(ErrorCode::AuthorizationRequired)
        );
        assert!(!model.view().selected);
        assert!(!model.view().inbox);
    }
}

#[test]
fn core_rejects_substituted_foreign_profile_action() {
    let mut model = unlocked_model();
    let other = model
        .core
        .create_synthetic_profile(model.negotiated)
        .unwrap()
        .handle;
    let foreign = model
        .core
        .ingest_notification_action(other, NotificationAction::OpenSyntheticInbox)
        .unwrap();
    // Fault injection proves widget sensitivity is not the authorization boundary.
    model.external_action = Some(foreign.handle);
    assert!(!model.view().external_pending);
    assert_eq!(
        model.dispatch(Action::AuthorizeExternal),
        Err(ErrorCode::CrossScopeHandle)
    );
    assert_eq!(
        model.dispatch(Action::ExecuteExternal),
        Err(ErrorCode::CrossScopeHandle)
    );
    assert!(!model.view().selected);
    assert!(!model.view().inbox);
}

#[test]
fn leaving_an_inbox_and_locking_clears_the_surface() {
    let mut model = unlocked_model();
    model.dispatch(Action::Notification).unwrap();
    model.dispatch(Action::AuthorizeExternal).unwrap();
    model.dispatch(Action::ExecuteExternal).unwrap();
    assert!(model.view().inbox);
    model.dispatch(Action::Lock).unwrap();
    model.dispatch(Action::Unlock).unwrap();
    assert!(!model.view().inbox);
    assert!(!model.view().selected);
}

#[test]
fn diagnostics_never_publish_external_route_state() {
    let mut model = selected_model();
    model.dispatch(Action::Notification).unwrap();
    model.dispatch(Action::Diagnostics).unwrap();
    let detail = model.view().detail;
    assert!(!detail.contains("inbox"));
    assert!(!detail.contains("external"));
    assert!(model.view().external_pending);
}
