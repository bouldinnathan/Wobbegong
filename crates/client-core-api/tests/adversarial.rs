// Keep fail-closed compile-time policy assertions under Rust 1.91 Clippy.
#![allow(clippy::assertions_on_constants)]

use wobbegong_client_core_api::*;

const _: () = assert!(CRYPTO_ECONOMIC_MORATORIUM_ACTIVE);
const _: () = assert!(WORKLOAD_SAFETY_MORATORIUM_ACTIVE);

fn unlocked_fixture(_label: u64) -> (ClientCoreApi, NegotiatedApi, ProfileHandle, SessionHandle) {
    let mut api = ClientCoreApi::new().expect("process instance ID is available");
    let negotiated = api
        .negotiate(CLIENT_CORE_API_VERSION)
        .expect("exact fixture version negotiates");
    let profile = api
        .create_synthetic_profile(negotiated)
        .expect("profile slot is available")
        .handle;
    let session = api
        .open_session(negotiated, profile)
        .expect("session slot is available");
    api.simulate_second_device_approval(profile)
        .expect("profile handle is live");
    api.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .expect("approved fixture unlocks");
    (api, negotiated, profile, session)
}

fn first_room(api: &ClientCoreApi, session: SessionHandle) -> RoomHandle {
    api.rooms(session).expect("fixture is unlocked").rooms[0].handle
}

fn advance_to_terminal(
    api: &mut ClientCoreApi,
    session: SessionHandle,
    request: RequestId,
    start_ms: u64,
) -> RequestSnapshot {
    let mut snapshot = api
        .request_snapshot(session, request)
        .expect("request is visible");
    for offset in 1..=4 {
        snapshot = api
            .advance_request(session, request, start_ms + offset)
            .expect("pending request advances exactly four times");
    }
    snapshot
}

#[test]
fn exact_version_negotiation_fails_closed() {
    let api = ClientCoreApi::new().expect("process instance ID is available");
    for version in [
        ApiVersion::new(0, 0),
        ApiVersion::new(1, 1),
        ApiVersion::new(2, 0),
    ] {
        let error = api
            .negotiate(version)
            .expect_err("version must match exactly");
        assert_eq!(error.code(), ErrorCode::VersionMismatch);
        assert_eq!(
            error.detail(),
            ErrorDetail::Version {
                expected: CLIENT_CORE_API_VERSION,
                received: version,
            }
        );
    }

    let mut other = ClientCoreApi::new().expect("a distinct process instance ID is available");
    let foreign = other
        .negotiate(CLIENT_CORE_API_VERSION)
        .expect("other instance negotiates itself");
    let mut api = api;
    assert_eq!(
        api.create_synthetic_profile(foreign)
            .expect_err("negotiation capabilities are instance-bound")
            .code(),
        ErrorCode::InvalidNegotiation
    );
    let local = api.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let local_profile = api.create_synthetic_profile(local).unwrap().handle;
    let foreign_profile = other.create_synthetic_profile(foreign).unwrap().handle;
    assert_ne!(local_profile, foreign_profile);
    assert_eq!(
        api.profile_view(foreign_profile)
            .expect_err("foreign profile handles cannot alias local slots")
            .code(),
        ErrorCode::InvalidHandle
    );
}

#[test]
fn first_run_is_locked_until_fixed_second_device_approval() {
    let mut api = ClientCoreApi::new().expect("process instance ID is available");
    let negotiated = api.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let profile_view = api.create_synthetic_profile(negotiated).unwrap();
    assert_eq!(profile_view.lock_state, LockStateView::Locked);
    assert_eq!(
        profile_view.second_device_approval,
        SecondDeviceApprovalView::Pending
    );
    let session = api.open_session(negotiated, profile_view.handle).unwrap();
    assert_eq!(
        api.rooms(session)
            .expect_err("locked content is confined")
            .code(),
        ErrorCode::ProfileLocked
    );
    assert_eq!(
        api.unlock_profile(
            profile_view.handle,
            SyntheticUnlockApproval::ApprovedSecondDevice
        )
        .expect_err("approval is mandatory")
        .code(),
        ErrorCode::ApprovalRequired
    );
    api.simulate_second_device_approval(profile_view.handle)
        .unwrap();
    let unlocked = api
        .unlock_profile(
            profile_view.handle,
            SyntheticUnlockApproval::ApprovedSecondDevice,
        )
        .unwrap();
    assert_eq!(unlocked.lock_state, LockStateView::Unlocked);
    assert_eq!(api.rooms(session).unwrap().rooms.len(), 3);
}

#[test]
fn stale_session_handle_and_aba_reuse_fail_closed() {
    let (mut api, negotiated, profile, old_session) = unlocked_fixture(4);
    api.close_session(old_session).unwrap();
    assert_eq!(
        api.local_service_status(old_session)
            .expect_err("closed session is stale")
            .code(),
        ErrorCode::StaleHandle
    );
    let replacement = api.open_session(negotiated, profile).unwrap();
    assert_ne!(old_session, replacement);
    assert_eq!(
        api.rooms(old_session)
            .expect_err("slot reuse cannot revive the old generation")
            .code(),
        ErrorCode::StaleHandle
    );
    assert_eq!(format!("{replacement:?}"), "SessionHandle(<opaque>)");
}

#[test]
fn stale_profile_handle_and_aba_reuse_fail_closed() {
    let mut api = ClientCoreApi::new().expect("process instance ID is available");
    let negotiated = api.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let old_profile = api.create_synthetic_profile(negotiated).unwrap().handle;
    api.retire_profile(old_profile).unwrap();
    let replacement = api.create_synthetic_profile(negotiated).unwrap().handle;
    assert_ne!(old_profile, replacement);
    assert_eq!(
        api.profile_view(old_profile)
            .expect_err("retired profile generation is stale")
            .code(),
        ErrorCode::StaleHandle
    );
    assert_eq!(format!("{replacement:?}"), "ProfileHandle(<opaque>)");
}

#[test]
fn strict_text_and_collection_bounds_reject_before_retention() {
    let (mut api, _, profile, session) = unlocked_fixture(6);
    let room = first_room(&api, session);
    let oversized_query = vec![b'a'; MAX_SEARCH_QUERY_BYTES + 1];
    assert_eq!(
        api.search(session, room, &oversized_query, 1)
            .expect_err("query is bounded before decoding")
            .code(),
        ErrorCode::LimitExceeded
    );
    assert_eq!(
        api.search(session, room, &[0xff], 1)
            .expect_err("UTF-8 is strict")
            .code(),
        ErrorCode::InvalidUtf8
    );
    assert_eq!(
        api.search(session, room, b"sta\0tus", 1)
            .expect_err("embedded NUL is rejected")
            .code(),
        ErrorCode::EmbeddedNul
    );
    assert_eq!(
        api.search(session, room, b"not-a-fixture-term", 1)
            .expect_err("search is a closed synthetic vocabulary")
            .code(),
        ErrorCode::UnsupportedSyntheticValue
    );
    assert_eq!(
        api.timeline(session, room, 0, MAX_TIMELINE_PAGE_ITEMS + 1)
            .expect_err("timeline pages are bounded")
            .code(),
        ErrorCode::LimitExceeded
    );
    assert_eq!(
        ComposerDraft::new(
            ComposerTemplate::StatusCheck,
            vec![SyntheticAttachmentKind::ImageMetadata; MAX_COMPOSER_ATTACHMENTS + 1]
        )
        .expect_err("attachment count is bounded")
        .code(),
        ErrorCode::LimitExceeded
    );
    let oversized_link = vec![b'x'; MAX_DEEP_LINK_BYTES + 1];
    assert_eq!(
        api.ingest_deep_link(profile, &oversized_link)
            .expect_err("deep links are bounded before decoding")
            .code(),
        ErrorCode::LimitExceeded
    );
}

#[test]
fn room_timeline_search_unread_and_composer_views_are_synthetic_and_bounded() {
    let (mut api, _, _, session) = unlocked_fixture(7);
    let room_list = api.rooms(session).unwrap();
    assert_eq!(room_list.community_title, "Synthetic local community");
    assert_eq!(room_list.rooms.len(), 3);
    let room = room_list.rooms[0].handle;
    let page = api
        .timeline(session, room, 0, MAX_TIMELINE_PAGE_ITEMS)
        .unwrap();
    assert_eq!(page.items.len(), usize::from(MAX_TIMELINE_PAGE_ITEMS));
    assert_eq!(page.total_items, SYNTHETIC_TIMELINE_ITEMS);
    assert_eq!(page.next_start, Some(u32::from(MAX_TIMELINE_PAGE_ITEMS)));
    assert!(
        page.items
            .iter()
            .all(|item| item.accessible_label.starts_with("Synthetic "))
    );
    let search = api.search(session, room, b"attachment", 5).unwrap();
    assert_eq!(search.items.len(), 5);
    assert!(
        search
            .items
            .iter()
            .all(|item| item.kind == TimelineItemKind::Attachment)
    );
    assert_eq!(api.unread_state(session).unwrap().total_unread, 7);
    assert_eq!(api.mark_room_read(session, room).unwrap().total_unread, 2);
    let draft = ComposerDraft::new(
        ComposerTemplate::AccessibilityCheck,
        vec![
            SyntheticAttachmentKind::ImageMetadata,
            SyntheticAttachmentKind::DocumentMetadata,
        ],
    )
    .unwrap();
    let composer = api.composer_preview(session, room, &draft).unwrap();
    assert_eq!(composer.attachments.len(), 2);
    assert!(
        composer
            .attachments
            .iter()
            .all(|attachment| attachment.state == AttachmentStateView::Queued)
    );
}

#[test]
fn lock_confines_every_authorized_surface_and_invalidates_requests() {
    let (mut api, _, profile, session) = unlocked_fixture(8);
    let room = first_room(&api, session);
    let request = api
        .start_request(
            session,
            RequestSpec::successful(AsyncOperation::Search),
            10,
            100,
        )
        .unwrap()
        .id;
    api.lock_profile(profile).unwrap();
    assert_eq!(
        api.profile_view(profile).unwrap().lock_state,
        LockStateView::Locked
    );
    assert_eq!(
        api.rooms(session).unwrap_err().code(),
        ErrorCode::ProfileLocked
    );
    assert_eq!(
        api.timeline(session, room, 0, 1).unwrap_err().code(),
        ErrorCode::ProfileLocked
    );
    assert_eq!(
        api.search(session, room, b"status", 1).unwrap_err().code(),
        ErrorCode::ProfileLocked
    );
    assert_eq!(
        api.unread_state(session).unwrap_err().code(),
        ErrorCode::ProfileLocked
    );
    assert_eq!(
        api.contribution_settings(session).unwrap_err().code(),
        ErrorCode::ProfileLocked
    );
    assert_eq!(
        api.export_diagnostics(session, MAX_DIAGNOSTICS_EXPORT_BYTES)
            .unwrap_err()
            .code(),
        ErrorCode::ProfileLocked
    );
    assert!(
        !api.local_service_status(session)
            .unwrap()
            .network_io_available
    );
    api.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    assert_eq!(
        api.request_snapshot(session, request)
            .expect_err("lock erases prior request records")
            .code(),
        ErrorCode::InvalidHandle
    );
}

#[test]
fn lock_restores_request_capacity_without_reusing_identifiers() {
    let (mut api, _, profile, session) = unlocked_fixture(20);
    let mut old_requests = Vec::new();
    for offset in 0..MAX_REQUESTS_PER_SESSION {
        let now = u64::try_from(offset).unwrap();
        old_requests.push(
            api.start_request(
                session,
                RequestSpec::successful(AsyncOperation::Search),
                now,
                now + 100,
            )
            .unwrap()
            .id,
        );
    }
    assert_eq!(
        api.start_request(
            session,
            RequestSpec::successful(AsyncOperation::Search),
            100,
            200,
        )
        .expect_err("request table is full before lock")
        .code(),
        ErrorCode::LimitExceeded
    );

    api.lock_profile(profile).unwrap();
    api.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    let fresh = api
        .start_request(
            session,
            RequestSpec::successful(AsyncOperation::Search),
            200,
            300,
        )
        .unwrap()
        .id;
    assert!(!old_requests.contains(&fresh));
    for old in old_requests {
        assert_eq!(
            api.request_snapshot(session, old)
                .expect_err("pre-lock request records were erased")
                .code(),
            ErrorCode::InvalidHandle
        );
    }
}

#[test]
fn request_has_exactly_one_success_terminal_result() {
    let (mut api, _, _, session) = unlocked_fixture(9);
    let started = api
        .start_request(
            session,
            RequestSpec::successful(AsyncOperation::Timeline),
            100,
            1_000,
        )
        .unwrap();
    assert_eq!(
        started.status,
        RequestStatusView::Pending {
            progress: ProgressBasisPoints::new(0).unwrap()
        }
    );
    let terminal = advance_to_terminal(&mut api, session, started.id, 100);
    assert_eq!(
        terminal.status,
        RequestStatusView::Completed {
            output: RequestOutputView::TimelineReady
        }
    );
    assert_eq!(api.request_snapshot(session, started.id).unwrap(), terminal);
    assert_eq!(
        api.advance_request(session, started.id, 105)
            .expect_err("second terminal transition is rejected")
            .code(),
        ErrorCode::DuplicateTerminalResult
    );
}

#[test]
fn cancellation_is_terminal_and_attachment_view_is_safe() {
    let (mut api, _, _, session) = unlocked_fixture(10);
    let started = api
        .start_request(
            session,
            RequestSpec::successful(AsyncOperation::Attachment(
                SyntheticAttachmentKind::ImageMetadata,
            )),
            0,
            100,
        )
        .unwrap();
    let progressed = api.advance_request(session, started.id, 1).unwrap();
    assert_eq!(
        progressed.status,
        RequestStatusView::Pending {
            progress: ProgressBasisPoints::new(2_500).unwrap()
        }
    );
    let cancelled = api.cancel_request(session, started.id, 2).unwrap();
    assert_eq!(
        cancelled.status,
        RequestStatusView::Cancelled {
            reason: CancellationReason::User
        }
    );
    let attachment = api
        .attachment_request_view(session, started.id, SyntheticAttachmentKind::ImageMetadata)
        .unwrap();
    assert_eq!(
        attachment.state,
        AttachmentStateView::Cancelled {
            reason: CancellationReason::User
        }
    );
    assert_eq!(
        api.cancel_request(session, started.id, 3)
            .expect_err("terminal cancellation cannot be duplicated")
            .code(),
        ErrorCode::DuplicateTerminalResult
    );
}

#[test]
fn expired_and_oversized_deadlines_fail_deterministically() {
    let (mut api, _, _, session) = unlocked_fixture(11);
    assert_eq!(
        api.start_request(
            session,
            RequestSpec::successful(AsyncOperation::Search),
            50,
            50
        )
        .expect_err("deadline must be in the future")
        .code(),
        ErrorCode::DeadlineExpired
    );
    assert_eq!(
        api.start_request(
            session,
            RequestSpec::successful(AsyncOperation::Search),
            0,
            MAX_REQUEST_DEADLINE_WINDOW_MS + 1
        )
        .expect_err("deadline window is bounded")
        .code(),
        ErrorCode::LimitExceeded
    );
    let request = api
        .start_request(
            session,
            RequestSpec::successful(AsyncOperation::Search),
            10,
            20,
        )
        .unwrap();
    let expired = api.advance_request(session, request.id, 20).unwrap();
    assert_eq!(
        expired.status,
        RequestStatusView::Failed {
            code: AsyncFailureCode::DeadlineExpired,
            retryable: true
        }
    );
}

#[test]
fn time_regression_does_not_advance_request_state() {
    let (mut api, _, _, session) = unlocked_fixture(12);
    let request = api
        .start_request(
            session,
            RequestSpec::successful(AsyncOperation::Diagnostics),
            100,
            200,
        )
        .unwrap();
    assert_eq!(
        api.advance_request(session, request.id, 99)
            .expect_err("synthetic monotonic time cannot regress")
            .code(),
        ErrorCode::TimeRegression
    );
    assert_eq!(api.request_snapshot(session, request.id).unwrap(), request);
}

#[test]
fn retryable_error_creates_fresh_request_and_retains_old_terminal() {
    let (mut api, _, _, session) = unlocked_fixture(13);
    let original = api
        .start_request(
            session,
            RequestSpec::retryable_failure(AsyncOperation::Attachment(
                SyntheticAttachmentKind::DocumentMetadata,
            )),
            0,
            100,
        )
        .unwrap();
    let failed = advance_to_terminal(&mut api, session, original.id, 0);
    assert_eq!(
        failed.status,
        RequestStatusView::Failed {
            code: AsyncFailureCode::SyntheticTransient,
            retryable: true
        }
    );
    let failed_view = api
        .attachment_request_view(
            session,
            original.id,
            SyntheticAttachmentKind::DocumentMetadata,
        )
        .unwrap();
    assert!(matches!(
        failed_view.state,
        AttachmentStateView::Failed {
            code: AsyncFailureCode::SyntheticTransient,
            retryable: true
        }
    ));
    let retry = api.retry_request(session, original.id, 10, 100).unwrap();
    assert_ne!(retry.id, original.id);
    assert_eq!(
        api.retry_request(session, original.id, 11, 100)
            .expect_err("one terminal failure grants only one retry")
            .code(),
        ErrorCode::RequestNotRetryable
    );
    let completed = advance_to_terminal(&mut api, session, retry.id, 10);
    assert_eq!(
        completed.status,
        RequestStatusView::Completed {
            output: RequestOutputView::AttachmentMetadataReady
        }
    );
    let consumed = api.request_snapshot(session, original.id).unwrap();
    assert_eq!(consumed.id, failed.id);
    assert_eq!(consumed.operation, failed.operation);
    assert_eq!(consumed.deadline_ms, failed.deadline_ms);
    assert_eq!(
        consumed.status,
        RequestStatusView::Failed {
            code: AsyncFailureCode::SyntheticTransient,
            retryable: false,
        }
    );
}

#[test]
fn deep_links_and_notifications_require_fresh_unlock_authorization() {
    let (mut api, _, profile, session) = unlocked_fixture(14);
    for rejected in [
        b"https://example.invalid/room".as_slice(),
        b"wobbegong-spike://room/synthetic-general?join=true".as_slice(),
        b"wobbegong-spike://room/unknown".as_slice(),
    ] {
        assert_eq!(
            api.ingest_deep_link(profile, rejected)
                .expect_err("only exact local fixture routes are accepted")
                .code(),
            ErrorCode::DeepLinkRejected
        );
    }
    assert_eq!(
        api.ingest_deep_link(profile, &[0xff])
            .expect_err("invalid UTF-8 is rejected before routing")
            .code(),
        ErrorCode::InvalidUtf8
    );

    let pending = api
        .ingest_deep_link(profile, b"wobbegong-spike://room/synthetic-general")
        .unwrap();
    assert_eq!(
        api.execute_external_action(session, pending.handle)
            .expect_err("parsing alone does not authorize")
            .code(),
        ErrorCode::AuthorizationRequired
    );
    api.authorize_external_action(session, pending.handle)
        .unwrap();
    api.lock_profile(profile).unwrap();
    api.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    assert_eq!(
        api.execute_external_action(session, pending.handle)
            .expect_err("lock transition invalidates prior authorization")
            .code(),
        ErrorCode::ReauthorizationRequired
    );
    api.authorize_external_action(session, pending.handle)
        .unwrap();
    assert!(matches!(
        api.execute_external_action(session, pending.handle)
            .unwrap(),
        AuthorizedRouteView::Room(_)
    ));
    assert_eq!(
        api.pending_action_view(profile, pending.handle)
            .expect_err("consumed action handle is stale")
            .code(),
        ErrorCode::StaleHandle
    );

    let notification = api
        .ingest_notification_action(profile, NotificationAction::OpenSyntheticInbox)
        .unwrap();
    assert_eq!(
        api.execute_external_action(session, notification.handle)
            .unwrap_err()
            .code(),
        ErrorCode::AuthorizationRequired
    );
    api.authorize_external_action(session, notification.handle)
        .unwrap();
    assert_eq!(
        api.execute_external_action(session, notification.handle)
            .unwrap(),
        AuthorizedRouteView::Inbox
    );
}

#[test]
fn cross_profile_and_cross_session_handles_are_rejected() {
    let (mut api, negotiated, first_profile, first_session) = unlocked_fixture(15);
    let second_profile = api.create_synthetic_profile(negotiated).unwrap().handle;
    api.simulate_second_device_approval(second_profile).unwrap();
    api.unlock_profile(
        second_profile,
        SyntheticUnlockApproval::ApprovedSecondDevice,
    )
    .unwrap();
    let second_session = api.open_session(negotiated, second_profile).unwrap();
    let first_room = first_room(&api, first_session);
    assert_eq!(
        api.timeline(second_session, first_room, 0, 1)
            .expect_err("room is profile-bound")
            .code(),
        ErrorCode::CrossScopeHandle
    );
    let action = api
        .ingest_notification_action(first_profile, NotificationAction::OpenSyntheticInbox)
        .unwrap();
    assert_eq!(
        api.authorize_external_action(second_session, action.handle)
            .expect_err("action is profile-bound")
            .code(),
        ErrorCode::CrossScopeHandle
    );
    let request = api
        .start_request(
            first_session,
            RequestSpec::successful(AsyncOperation::Search),
            0,
            100,
        )
        .unwrap();
    assert_eq!(
        api.request_snapshot(second_session, request.id)
            .expect_err("request is session-bound")
            .code(),
        ErrorCode::CrossScopeHandle
    );
}

#[test]
fn both_moratoria_are_literal_and_cannot_be_activated() {
    let (api, _, _, session) = unlocked_fixture(16);
    let settings = api.contribution_settings(session).unwrap();
    assert_eq!(settings.len(), 3);
    assert!(settings.iter().all(|setting| !setting.enabled));
    for resource in [
        ContributionResource::Storage,
        ContributionResource::Bandwidth,
        ContributionResource::Compute,
    ] {
        let error = api
            .request_contribution_activation(session, resource)
            .expect_err("no fixture state can activate contribution");
        assert_eq!(error.code(), ErrorCode::MoratoriumActive);
        assert_eq!(
            error.detail(),
            ErrorDetail::Moratorium {
                kind: MoratoriumKind::Both
            }
        );
    }
}

#[test]
fn diagnostics_are_bounded_utf8_and_exclude_input_and_handles() {
    let (mut api, negotiated, profile, session) = unlocked_fixture(17);
    let rejected_input = b"wobbegong-spike://room/secret-looking-input";
    assert!(api.ingest_deep_link(profile, rejected_input).is_err());
    let other_profile = api.create_synthetic_profile(negotiated).unwrap().handle;
    api.simulate_second_device_approval(other_profile).unwrap();
    api.unlock_profile(other_profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    let other_session = api.open_session(negotiated, other_profile).unwrap();
    api.ingest_notification_action(other_profile, NotificationAction::OpenSyntheticInbox)
        .unwrap();
    api.start_request(
        other_session,
        RequestSpec::successful(AsyncOperation::Diagnostics),
        0,
        100,
    )
    .unwrap();
    assert_eq!(
        api.export_diagnostics(session, 0).unwrap_err().code(),
        ErrorCode::LimitExceeded
    );
    assert_eq!(
        api.export_diagnostics(session, MAX_DIAGNOSTICS_EXPORT_BYTES + 1)
            .unwrap_err()
            .code(),
        ErrorCode::LimitExceeded
    );
    let export = api
        .export_diagnostics(session, MAX_DIAGNOSTICS_EXPORT_BYTES)
        .unwrap();
    assert_eq!(export.format_version(), CLIENT_CORE_API_VERSION);
    assert!(export.as_bytes().len() <= MAX_DIAGNOSTICS_EXPORT_BYTES);
    let text = std::str::from_utf8(export.as_bytes()).expect("diagnostics are strict UTF-8");
    assert!(text.contains("network=absent"));
    assert!(text.contains("scope=authorized-profile"));
    assert!(text.contains("active_profiles=1"));
    assert!(text.contains("active_sessions=1"));
    assert!(text.contains("pending_actions=0"));
    assert!(text.contains("pending_requests=0"));
    assert!(text.contains("crypto_economic_moratorium=active"));
    assert!(text.contains("workload_safety_moratorium=active"));
    assert!(!text.contains("secret-looking-input"));
    assert!(!text.contains("Synthetic general"));
    assert!(!text.contains("ProfileHandle"));
    assert!(!text.contains("SessionHandle"));
}

#[test]
fn all_object_tables_enforce_fixed_capacity() {
    let mut api = ClientCoreApi::new().expect("process instance ID is available");
    let negotiated = api.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let mut profiles = Vec::new();
    for _ in 0..MAX_PROFILES {
        profiles.push(api.create_synthetic_profile(negotiated).unwrap().handle);
    }
    assert_eq!(
        api.create_synthetic_profile(negotiated)
            .expect_err("profile table is bounded")
            .code(),
        ErrorCode::LimitExceeded
    );
    let profile = profiles[0];
    api.simulate_second_device_approval(profile).unwrap();
    api.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    let mut sessions = Vec::new();
    for _ in 0..MAX_SESSIONS {
        sessions.push(api.open_session(negotiated, profile).unwrap());
    }
    assert_eq!(
        api.open_session(negotiated, profile)
            .expect_err("session table is bounded")
            .code(),
        ErrorCode::LimitExceeded
    );
    for _ in 0..MAX_PENDING_ACTIONS {
        api.ingest_notification_action(profile, NotificationAction::OpenSyntheticInbox)
            .unwrap();
    }
    assert_eq!(
        api.ingest_notification_action(profile, NotificationAction::OpenSyntheticInbox)
            .expect_err("pending action table is bounded")
            .code(),
        ErrorCode::LimitExceeded
    );
    let session = sessions[0];
    for _ in 0..MAX_REQUESTS_PER_SESSION {
        api.start_request(
            session,
            RequestSpec::successful(AsyncOperation::Search),
            0,
            100,
        )
        .unwrap();
    }
    assert_eq!(
        api.start_request(
            session,
            RequestSpec::successful(AsyncOperation::Search),
            0,
            100
        )
        .expect_err("request/replay table is bounded")
        .code(),
        ErrorCode::LimitExceeded
    );
}

#[test]
fn local_service_status_makes_non_product_scope_literal() {
    let (api, _, _, session) = unlocked_fixture(19);
    let status = api.local_service_status(session).unwrap();
    assert_eq!(
        status,
        LocalServiceStatusView {
            experimental_linux_spike: true,
            local_only: true,
            network_io_available: false,
            stable_projection: false,
            platform_supported: false,
        }
    );
}
