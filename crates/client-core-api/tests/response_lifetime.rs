#![cfg(feature = "response-lifetime-evidence")]

use wobbegong_client_core_api::response_lifetime::{
    MAX_PENDING_REQUEST_VIEWS_V1, MAX_REQUEST_VIEW_LIFETIME_MS_V1, RequestViewErrorV1,
    RequestViewLeaseV1, RequestViewOwnerV1,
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

fn start(core: &mut ClientCoreApi, session: SessionHandle, deadline: u64) -> RequestSnapshot {
    core.start_request(
        session,
        RequestSpec::successful(AsyncOperation::Timeline),
        0,
        deadline,
    )
    .unwrap()
}

fn terminal(
    core: &mut ClientCoreApi,
    session: SessionHandle,
    request: RequestId,
) -> RequestSnapshot {
    for now in 1..4 {
        core.advance_request(session, request, now).unwrap();
    }
    core.advance_request(session, request, 4).unwrap()
}

fn capture_eight(
    owner: &mut RequestViewOwnerV1,
    core: &ClientCoreApi,
    request: RequestId,
    now: u64,
) -> Vec<RequestViewLeaseV1> {
    let leases = (0..8)
        .map(|_| owner.capture(core, request, now).unwrap())
        .collect();
    assert_eq!(
        owner.capture(core, request, now).unwrap_err(),
        RequestViewErrorV1::Capacity
    );
    leases
}

fn core_error(error: RequestViewErrorV1, expected: ErrorCode) {
    let RequestViewErrorV1::Core(error) = error else {
        panic!("expected the fixed core refusal category");
    };
    assert_eq!(error.code(), expected);
}

#[test]
fn pending_views_are_exact_read_only_snapshots() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 10_000);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let first = owner.capture(&core, request.id, 10).unwrap();
    let second = owner.capture(&core, request.id, 10).unwrap();
    assert_eq!(owner.consume(&core, first, 11).unwrap(), request);
    assert_eq!(owner.consume(&core, second, 12).unwrap(), request);
    assert_eq!(core.request_snapshot(session, request.id).unwrap(), request);
    assert!(matches!(request.status, RequestStatusView::Pending { .. }));
}

#[test]
fn multiple_terminal_captures_do_not_repeat_terminal_transitions() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 100);
    let completed = terminal(&mut core, session, request.id);
    assert_eq!(
        completed.status,
        RequestStatusView::Completed {
            output: RequestOutputView::TimelineReady
        }
    );
    let mut owner = core.request_view_owner_v1(session).unwrap();
    for lease in capture_eight(&mut owner, &core, request.id, 10) {
        assert_eq!(owner.consume(&core, lease, 11).unwrap(), completed);
    }
    assert_eq!(
        core.advance_request(session, request.id, 12)
            .unwrap_err()
            .code(),
        ErrorCode::DuplicateTerminalResult
    );
    assert_eq!(
        core.cancel_request(session, request.id, 12)
            .unwrap_err()
            .code(),
        ErrorCode::DuplicateTerminalResult
    );
    assert_eq!(
        core.request_snapshot(session, request.id).unwrap(),
        completed
    );
    capture_eight(&mut owner, &core, request.id, 12);
}

#[test]
fn held_views_cannot_survive_lock_then_unlock() {
    let (mut core, _, profile, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let while_locked = owner.capture(&core, request.id, 1).unwrap();
    let after_unlock = owner.capture(&core, request.id, 1).unwrap();
    core.lock_profile(profile).unwrap();
    core_error(
        owner.consume(&core, while_locked, 2).unwrap_err(),
        ErrorCode::ProfileLocked,
    );
    assert_eq!(
        core.profile_view(profile).unwrap().lock_state,
        LockStateView::Locked
    );
    core.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    core_error(
        owner.consume(&core, after_unlock, 3).unwrap_err(),
        ErrorCode::InvalidHandle,
    );
    let fresh = start(&mut core, session, 100);
    assert_ne!(fresh.id, request.id);
    let lease = owner.capture(&core, fresh.id, 3).unwrap();
    assert_eq!(owner.consume(&core, lease, 4).unwrap(), fresh);
}

#[test]
fn closed_and_reused_session_cannot_revive_old_owner_or_request() {
    let (mut core, negotiated, profile, old_session) = fixture();
    let request = start(&mut core, old_session, 100);
    let mut old_owner = core.request_view_owner_v1(old_session).unwrap();
    let closed = old_owner.capture(&core, request.id, 1).unwrap();
    let reused = old_owner.capture(&core, request.id, 1).unwrap();
    core.close_session(old_session).unwrap();
    core_error(
        old_owner.consume(&core, closed, 2).unwrap_err(),
        ErrorCode::StaleHandle,
    );
    core_error(
        core.request_view_owner_v1(old_session).unwrap_err(),
        ErrorCode::StaleHandle,
    );
    let session = core.open_session(negotiated, profile).unwrap();
    assert_ne!(session, old_session);
    let fresh = start(&mut core, session, 100);
    core_error(
        old_owner.consume(&core, reused, 3).unwrap_err(),
        ErrorCode::StaleHandle,
    );
    core_error(
        old_owner.capture(&core, fresh.id, 3).unwrap_err(),
        ErrorCode::StaleHandle,
    );
    let mut owner = core.request_view_owner_v1(session).unwrap();
    core_error(
        owner.capture(&core, request.id, 3).unwrap_err(),
        ErrorCode::CrossScopeHandle,
    );
    let lease = owner.capture(&core, fresh.id, 3).unwrap();
    assert_eq!(owner.consume(&core, lease, 4).unwrap(), fresh);
}

#[test]
fn recreated_core_and_first_owner_cannot_alias_previous_incarnation() {
    let (mut old_core, _, _, old_session) = fixture();
    let old_request = start(&mut old_core, old_session, 100);
    let mut old_owner = old_core.request_view_owner_v1(old_session).unwrap();
    let foreign_core = old_owner.capture(&old_core, old_request.id, 1).unwrap();
    let foreign_owner = old_owner.capture(&old_core, old_request.id, 1).unwrap();
    drop(old_core);

    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 100);
    assert_ne!(request.id, old_request.id);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let current = owner.capture(&core, request.id, 1).unwrap();
    assert_eq!(
        old_owner.consume(&core, foreign_core, 2).unwrap_err(),
        RequestViewErrorV1::ForeignOwner
    );
    assert_eq!(
        old_owner.capture(&core, request.id, 2).unwrap_err(),
        RequestViewErrorV1::ForeignOwner
    );
    assert_eq!(
        owner.consume(&core, foreign_owner, 2).unwrap_err(),
        RequestViewErrorV1::ForeignOwner
    );
    assert_eq!(owner.consume(&core, current, 2).unwrap(), request);
    core_error(
        owner.capture(&core, old_request.id, 2).unwrap_err(),
        ErrorCode::InvalidHandle,
    );
    old_owner.invalidate().unwrap();
}

#[test]
fn replacement_owner_rejects_old_lease_without_removing_its_own_entry() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut previous = core.request_view_owner_v1(session).unwrap();
    let old = previous.capture(&core, request.id, 1).unwrap();
    drop(previous);
    let mut replacement = core.request_view_owner_v1(session).unwrap();
    let current = replacement.capture(&core, request.id, 1).unwrap();
    assert_eq!(
        replacement.consume(&core, old, 2).unwrap_err(),
        RequestViewErrorV1::ForeignOwner
    );
    assert_eq!(replacement.consume(&core, current, 2).unwrap(), request);
}

#[test]
fn capture_checks_session_profile_and_core_scope() {
    let (mut core, negotiated, profile, session) = fixture();
    let request = start(&mut core, session, 100);
    let other_session = core.open_session(negotiated, profile).unwrap();
    let other_request = start(&mut core, other_session, 100);
    let other_profile = core.create_synthetic_profile(negotiated).unwrap().handle;
    core.simulate_second_device_approval(other_profile).unwrap();
    core.unlock_profile(other_profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    let other_profile_session = core.open_session(negotiated, other_profile).unwrap();
    let other_profile_request = start(&mut core, other_profile_session, 100);
    let (mut foreign_core, _, _, foreign_session) = fixture();
    let foreign_request = start(&mut foreign_core, foreign_session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    for foreign in [other_request.id, other_profile_request.id] {
        core_error(
            owner.capture(&core, foreign, 1).unwrap_err(),
            ErrorCode::CrossScopeHandle,
        );
    }
    core_error(
        owner.capture(&core, foreign_request.id, 1).unwrap_err(),
        ErrorCode::InvalidHandle,
    );
    assert_eq!(
        owner
            .capture(&foreign_core, foreign_request.id, 1)
            .unwrap_err(),
        RequestViewErrorV1::ForeignOwner
    );
    core_error(
        core.request_view_owner_v1(foreign_session).unwrap_err(),
        ErrorCode::InvalidHandle,
    );
    capture_eight(&mut owner, &core, request.id, 1);
}

#[test]
fn changed_progress_is_rejected_and_failure_reclaims_exactly_one_slot() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let mut leases = capture_eight(&mut owner, &core, request.id, 1);
    let changed = core.advance_request(session, request.id, 2).unwrap();
    assert_ne!(changed, request);
    assert_eq!(
        owner.consume(&core, leases.pop().unwrap(), 2).unwrap_err(),
        RequestViewErrorV1::StateChanged
    );
    let fresh = owner.capture(&core, request.id, 2).unwrap();
    assert_eq!(
        owner.capture(&core, request.id, 2).unwrap_err(),
        RequestViewErrorV1::Capacity
    );
    assert_eq!(owner.consume(&core, fresh, 3).unwrap(), changed);
    assert_eq!(core.request_snapshot(session, request.id).unwrap(), changed);
}

#[test]
fn cancellation_rejects_pending_view_but_terminal_read_is_idempotent() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let pending = owner.capture(&core, request.id, 1).unwrap();
    let cancelled = core.cancel_request(session, request.id, 2).unwrap();
    assert_eq!(
        cancelled.status,
        RequestStatusView::Cancelled {
            reason: CancellationReason::User
        }
    );
    assert_eq!(
        owner.consume(&core, pending, 2).unwrap_err(),
        RequestViewErrorV1::StateChanged
    );
    let first = owner.capture(&core, request.id, 3).unwrap();
    let second = owner.capture(&core, request.id, 3).unwrap();
    assert_eq!(owner.consume(&core, first, 4).unwrap(), cancelled);
    assert_eq!(owner.consume(&core, second, 4).unwrap(), cancelled);
    assert_eq!(
        core.advance_request(session, request.id, 5)
            .unwrap_err()
            .code(),
        ErrorCode::DuplicateTerminalResult
    );
}

#[test]
fn retry_changes_old_failure_without_aliasing_or_advancing_new_request() {
    let (mut core, _, _, session) = fixture();
    let request = core
        .start_request(
            session,
            RequestSpec::retryable_failure(AsyncOperation::Search),
            0,
            100,
        )
        .unwrap();
    let failed = terminal(&mut core, session, request.id);
    assert_eq!(
        failed.status,
        RequestStatusView::Failed {
            code: AsyncFailureCode::SyntheticTransient,
            retryable: true
        }
    );
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let old = owner.capture(&core, request.id, 5).unwrap();
    let retry = core.retry_request(session, request.id, 6, 100).unwrap();
    assert_ne!(retry.id, request.id);
    assert_eq!(
        owner.consume(&core, old, 6).unwrap_err(),
        RequestViewErrorV1::StateChanged
    );
    let current_old = core.request_snapshot(session, request.id).unwrap();
    assert_eq!(
        current_old.status,
        RequestStatusView::Failed {
            code: AsyncFailureCode::SyntheticTransient,
            retryable: false
        }
    );
    let old_read = owner.capture(&core, request.id, 6).unwrap();
    let new_read = owner.capture(&core, retry.id, 6).unwrap();
    assert_eq!(owner.consume(&core, old_read, 7).unwrap(), current_old);
    assert_eq!(owner.consume(&core, new_read, 7).unwrap(), retry);
    assert_eq!(core.request_snapshot(session, retry.id).unwrap(), retry);
    assert_eq!(
        core.retry_request(session, request.id, 8, 100)
            .unwrap_err()
            .code(),
        ErrorCode::RequestNotRetryable
    );
}

#[test]
fn capacity_is_eight_per_owner_and_release_reclaims_one_slot() {
    assert_eq!(MAX_PENDING_REQUEST_VIEWS_V1, 8);
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut first = core.request_view_owner_v1(session).unwrap();
    let mut second = core.request_view_owner_v1(session).unwrap();
    let mut leases = capture_eight(&mut first, &core, request.id, 1);
    let other_leases = capture_eight(&mut second, &core, request.id, 1);
    first.release(leases.pop().unwrap()).unwrap();
    let replacement = first.capture(&core, request.id, 1).unwrap();
    assert_eq!(
        first.capture(&core, request.id, 1).unwrap_err(),
        RequestViewErrorV1::Capacity
    );
    assert_eq!(
        second.capture(&core, request.id, 1).unwrap_err(),
        RequestViewErrorV1::Capacity
    );
    assert_eq!(first.consume(&core, replacement, 2).unwrap(), request);
    for lease in other_leases {
        assert_eq!(second.consume(&core, lease, 2).unwrap(), request);
    }
}

#[test]
fn dropped_lease_does_not_free_slot_but_invalidation_reclaims_all() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let mut old = capture_eight(&mut owner, &core, request.id, 1);
    {
        let _discarded_lease = old.pop().unwrap();
    }
    assert_eq!(
        owner.capture(&core, request.id, 1).unwrap_err(),
        RequestViewErrorV1::Capacity
    );
    owner.invalidate().unwrap();
    let current = capture_eight(&mut owner, &core, request.id, 1);
    for lease in old {
        assert_eq!(
            owner.consume(&core, lease, 2).unwrap_err(),
            RequestViewErrorV1::StaleLease
        );
    }
    assert_eq!(
        owner.capture(&core, request.id, 2).unwrap_err(),
        RequestViewErrorV1::Capacity
    );
    for lease in current {
        assert_eq!(owner.consume(&core, lease, 2).unwrap(), request);
    }
}

#[test]
fn foreign_and_stale_release_cannot_remove_current_entries() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let mut other = core.request_view_owner_v1(session).unwrap();
    let foreign = other.capture(&core, request.id, 1).unwrap();
    let stale = owner.capture(&core, request.id, 1).unwrap();
    owner.invalidate().unwrap();
    let current = capture_eight(&mut owner, &core, request.id, 1);
    assert_eq!(
        owner.release(foreign).unwrap_err(),
        RequestViewErrorV1::ForeignOwner
    );
    assert_eq!(
        owner.release(stale).unwrap_err(),
        RequestViewErrorV1::StaleLease
    );
    assert_eq!(
        owner.capture(&core, request.id, 2).unwrap_err(),
        RequestViewErrorV1::Capacity
    );
    for lease in current {
        assert_eq!(owner.consume(&core, lease, 2).unwrap(), request);
    }
}

#[test]
fn expired_consumption_reclaims_one_slot_without_touching_core() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 10_000);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let mut leases = capture_eight(&mut owner, &core, request.id, 0);
    assert_eq!(
        owner
            .consume(&core, leases.pop().unwrap(), 5_000)
            .unwrap_err(),
        RequestViewErrorV1::Expired
    );
    let fresh = owner.capture(&core, request.id, 5_000).unwrap();
    assert_eq!(
        owner.capture(&core, request.id, 5_000).unwrap_err(),
        RequestViewErrorV1::Capacity
    );
    assert_eq!(owner.consume(&core, fresh, 5_001).unwrap(), request);
    assert_eq!(core.request_snapshot(session, request.id).unwrap(), request);
}

#[test]
fn matching_core_refusal_consumes_slot_even_while_profile_is_locked() {
    let (mut core, _, profile, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let mut leases = capture_eight(&mut owner, &core, request.id, 1);
    core.lock_profile(profile).unwrap();
    core_error(
        owner.consume(&core, leases.pop().unwrap(), 2).unwrap_err(),
        ErrorCode::ProfileLocked,
    );
    core.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        .unwrap();
    let fresh = start(&mut core, session, 100);
    let current = owner.capture(&core, fresh.id, 3).unwrap();
    assert_eq!(
        owner.capture(&core, fresh.id, 3).unwrap_err(),
        RequestViewErrorV1::Capacity
    );
    assert_eq!(owner.consume(&core, current, 4).unwrap(), fresh);
}

#[test]
fn pending_lifetime_is_capped_by_exact_request_deadline() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let before = owner.capture(&core, request.id, 10).unwrap();
    let at = owner.capture(&core, request.id, 10).unwrap();
    assert_eq!(owner.consume(&core, before, 99).unwrap(), request);
    assert_eq!(
        owner.consume(&core, at, 100).unwrap_err(),
        RequestViewErrorV1::Expired
    );
    assert_eq!(
        owner.capture(&core, request.id, 100).unwrap_err(),
        RequestViewErrorV1::Expired
    );
    assert_eq!(core.request_snapshot(session, request.id).unwrap(), request);
}

#[test]
fn long_pending_request_still_has_exact_five_second_capture_lifetime() {
    assert_eq!(MAX_REQUEST_VIEW_LIFETIME_MS_V1, 5_000);
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 10_000);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let before = owner.capture(&core, request.id, 10).unwrap();
    let at = owner.capture(&core, request.id, 10).unwrap();
    assert_eq!(owner.consume(&core, before, 5_009).unwrap(), request);
    assert_eq!(
        owner.consume(&core, at, 5_010).unwrap_err(),
        RequestViewErrorV1::Expired
    );
    let fresh = owner.capture(&core, request.id, 5_010).unwrap();
    assert_eq!(owner.consume(&core, fresh, 5_011).unwrap(), request);
}

#[test]
fn deadline_failure_can_be_read_after_deadline_with_fresh_terminal_ttl() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 100);
    let failed = core.advance_request(session, request.id, 100).unwrap();
    assert_eq!(
        failed.status,
        RequestStatusView::Failed {
            code: AsyncFailureCode::DeadlineExpired,
            retryable: true
        }
    );
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let before = owner.capture(&core, request.id, 200).unwrap();
    let at = owner.capture(&core, request.id, 200).unwrap();
    assert_eq!(owner.consume(&core, before, 5_199).unwrap(), failed);
    assert_eq!(
        owner.consume(&core, at, 5_200).unwrap_err(),
        RequestViewErrorV1::Expired
    );
    let fresh = owner.capture(&core, request.id, 5_200).unwrap();
    assert_eq!(owner.consume(&core, fresh, 5_201).unwrap(), failed);
    assert_eq!(core.request_snapshot(session, request.id).unwrap(), failed);
    assert_eq!(
        core.advance_request(session, request.id, 5_202)
            .unwrap_err()
            .code(),
        ErrorCode::DuplicateTerminalResult
    );
}

#[test]
fn capture_rejects_regression_behind_core_without_retaining_a_view() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 1_000);
    let current = core.advance_request(session, request.id, 100).unwrap();
    let mut owner = core.request_view_owner_v1(session).unwrap();
    for _ in 0..9 {
        assert_eq!(
            owner.capture(&core, request.id, 99).unwrap_err(),
            RequestViewErrorV1::TimeRegression
        );
    }
    for lease in capture_eight(&mut owner, &core, request.id, 100) {
        assert_eq!(owner.consume(&core, lease, 100).unwrap(), current);
    }
}

#[test]
fn consumption_cannot_predate_capture_and_reclaims_failed_slot() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 1_000);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let mut leases = capture_eight(&mut owner, &core, request.id, 100);
    assert_eq!(
        owner.consume(&core, leases.pop().unwrap(), 99).unwrap_err(),
        RequestViewErrorV1::TimeRegression
    );
    let replacement = owner.capture(&core, request.id, 100).unwrap();
    assert_eq!(
        owner.capture(&core, request.id, 100).unwrap_err(),
        RequestViewErrorV1::Capacity
    );
    assert_eq!(owner.consume(&core, replacement, 100).unwrap(), request);
}

#[test]
fn consumption_rechecks_newer_core_observation_before_acceptance() {
    let (mut core, _, _, session) = fixture();
    let request = start(&mut core, session, 1_000);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let stale = owner.capture(&core, request.id, 10).unwrap();
    let current = core.advance_request(session, request.id, 100).unwrap();
    assert_eq!(
        owner.consume(&core, stale, 99).unwrap_err(),
        RequestViewErrorV1::TimeRegression
    );
    let fresh = owner.capture(&core, request.id, 100).unwrap();
    assert_eq!(owner.consume(&core, fresh, 100).unwrap(), current);
}

#[test]
fn repeated_unlocked_notifications_require_explicit_same_state_invalidation() {
    let (mut core, _, profile, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    for now in 1..=3 {
        assert_eq!(
            core.profile_view(profile).unwrap().lock_state,
            LockStateView::Unlocked
        );
        let prior = owner.capture(&core, request.id, now).unwrap();
        owner.invalidate().unwrap();
        assert_eq!(
            owner.consume(&core, prior, now).unwrap_err(),
            RequestViewErrorV1::StaleLease
        );
        let fresh = owner.capture(&core, request.id, now).unwrap();
        assert_eq!(owner.consume(&core, fresh, now).unwrap(), request);
    }
    assert_eq!(core.request_snapshot(session, request.id).unwrap(), request);
}

#[test]
fn disconnect_close_is_permanent_and_does_not_close_core_session() {
    let (mut core, _, profile, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let consume = owner.capture(&core, request.id, 1).unwrap();
    let release = owner.capture(&core, request.id, 1).unwrap();
    owner.close();
    owner.close();
    assert_eq!(
        owner.capture(&core, request.id, 2).unwrap_err(),
        RequestViewErrorV1::Closed
    );
    assert_eq!(
        owner.consume(&core, consume, 2).unwrap_err(),
        RequestViewErrorV1::Closed
    );
    assert_eq!(
        owner.release(release).unwrap_err(),
        RequestViewErrorV1::Closed
    );
    assert_eq!(owner.invalidate().unwrap_err(), RequestViewErrorV1::Closed);
    assert_eq!(
        core.profile_view(profile).unwrap().lock_state,
        LockStateView::Unlocked
    );
    assert_eq!(core.request_snapshot(session, request.id).unwrap(), request);
    let mut replacement = core.request_view_owner_v1(session).unwrap();
    for lease in capture_eight(&mut replacement, &core, request.id, 2) {
        assert_eq!(replacement.consume(&core, lease, 2).unwrap(), request);
    }
}

#[test]
fn owner_drop_does_not_cancel_advance_or_lock_core_request() {
    let (mut core, _, profile, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let held = capture_eight(&mut owner, &core, request.id, 1);
    drop(owner);
    assert_eq!(core.request_snapshot(session, request.id).unwrap(), request);
    assert_eq!(
        core.profile_view(profile).unwrap().lock_state,
        LockStateView::Unlocked
    );
    let next = core.advance_request(session, request.id, 2).unwrap();
    assert_ne!(next, request);
    let mut replacement = core.request_view_owner_v1(session).unwrap();
    for old in held {
        assert_eq!(
            replacement.release(old).unwrap_err(),
            RequestViewErrorV1::ForeignOwner
        );
    }
    for lease in capture_eight(&mut replacement, &core, request.id, 2) {
        assert_eq!(replacement.consume(&core, lease, 2).unwrap(), next);
    }
}

#[test]
fn owner_creation_invalidation_and_drop_never_implicitly_unlock() {
    let (mut core, _, profile, session) = fixture();
    let request = start(&mut core, session, 100);
    core.lock_profile(profile).unwrap();
    let mut owner = core.request_view_owner_v1(session).unwrap();
    core_error(
        owner.capture(&core, request.id, 1).unwrap_err(),
        ErrorCode::ProfileLocked,
    );
    owner.invalidate().unwrap();
    owner.close();
    drop(owner);
    assert_eq!(
        core.profile_view(profile).unwrap().lock_state,
        LockStateView::Locked
    );
    assert_eq!(
        core.rooms(session).unwrap_err().code(),
        ErrorCode::ProfileLocked
    );
}

#[test]
fn owners_and_leases_are_nonclone_and_diagnostics_are_redacted() {
    trait AmbiguousIfClone<A> {
        fn probe() {}
    }
    impl<T> AmbiguousIfClone<()> for T {}
    impl<T: Clone> AmbiguousIfClone<u8> for T {}
    let _ = <RequestViewOwnerV1 as AmbiguousIfClone<_>>::probe;
    let _ = <RequestViewLeaseV1 as AmbiguousIfClone<_>>::probe;

    let (mut core, _, profile, session) = fixture();
    let request = start(&mut core, session, 100);
    let mut owner = core.request_view_owner_v1(session).unwrap();
    let lease = owner.capture(&core, request.id, 1).unwrap();
    assert_eq!(format!("{owner:?}"), "RequestViewOwnerV1([redacted])");
    assert_eq!(format!("{lease:?}"), "RequestViewLeaseV1([redacted])");
    assert_eq!(format!("{owner:#?}"), "RequestViewOwnerV1([redacted])");
    assert_eq!(format!("{lease:#?}"), "RequestViewLeaseV1([redacted])");
    core.lock_profile(profile).unwrap();
    let refusal = owner.consume(&core, lease, 2).unwrap_err();
    assert_eq!(refusal.to_string(), "request view: core rejected");
    assert!(std::error::Error::source(&refusal).is_none());
    for (error, expected) in [
        (RequestViewErrorV1::Closed, "request view: closed"),
        (RequestViewErrorV1::Capacity, "request view: capacity"),
        (
            RequestViewErrorV1::ForeignOwner,
            "request view: foreign owner",
        ),
        (RequestViewErrorV1::StaleLease, "request view: stale lease"),
        (RequestViewErrorV1::StateChanged, "request view: changed"),
        (RequestViewErrorV1::Expired, "request view: expired"),
        (
            RequestViewErrorV1::TimeRegression,
            "request view: time regression",
        ),
        (RequestViewErrorV1::Exhausted, "request view: exhausted"),
    ] {
        assert_eq!(error.to_string(), expected);
        assert!(std::error::Error::source(&error).is_none());
    }
}
