//! Candidate target/observation regressions; private faults are not public APIs.
use super::*;

fn selected_model() -> Model {
    let mut model = Model::new().unwrap();
    for action in [
        Action::Create,
        Action::Approve,
        Action::Unlock,
        Action::SelectRoom(0),
    ] {
        model.dispatch(action).unwrap();
    }
    model
}

fn inspect_unchanged(model: &mut Model) {
    let snapshot = model.request.unwrap();
    let clock = model.clock;
    let detail = model.view().detail;
    for _ in 0..3 {
        model.dispatch(Action::InspectAttachment).unwrap();
        assert_eq!(model.request.unwrap(), snapshot);
        assert_eq!(model.clock, clock);
        assert_eq!(model.view().detail, detail);
        assert!(model.view().has_request);
    }
}

#[test]
fn target_is_independent_of_composer_order_clear_and_template() {
    let mut model = selected_model();
    assert_eq!(model.view().attachment_target, Some(0));
    model.dispatch(Action::AttachmentTarget(1)).unwrap();
    for action in [
        Action::AddAttachment(SyntheticAttachmentKind::DocumentMetadata),
        Action::AddAttachment(SyntheticAttachmentKind::ImageMetadata),
        Action::Template(2),
        Action::Preview,
        Action::ClearAttachments,
    ] {
        model.dispatch(action).unwrap();
        assert_eq!(model.view().attachment_target, Some(1));
    }
    model.dispatch(Action::StartAttachment(false)).unwrap();
    assert_eq!(
        model.request.unwrap().operation,
        AsyncOperation::Attachment(SyntheticAttachmentKind::DocumentMetadata)
    );
    assert!(
        model
            .view()
            .request
            .contains("synthetic-document-metadata.bin — Document, 65536 bytes, Queued")
    );
    assert!(!model.view().request.contains("synthetic-image"));
}

#[test]
fn rejected_targets_do_not_change_request_clock_or_composer() {
    let mut model = selected_model();
    model.dispatch(Action::AttachmentTarget(1)).unwrap();
    for index in [2, 99, u32::MAX] {
        assert_eq!(
            model.dispatch(Action::AttachmentTarget(index)),
            Err(ErrorCode::UnsupportedSyntheticValue)
        );
        assert_eq!(model.view().attachment_target, Some(1));
    }
    model
        .dispatch(Action::AddAttachment(
            SyntheticAttachmentKind::ImageMetadata,
        ))
        .unwrap();
    model.dispatch(Action::Preview).unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    let snapshot = model.request;
    let clock = model.clock;
    let detail = model.view().detail;
    let attachments = model.attachments.clone();
    for index in [0, 1, u32::MAX] {
        assert_eq!(
            model.dispatch(Action::AttachmentTarget(index)),
            Err(ErrorCode::ActiveSession)
        );
        assert_eq!(model.request, snapshot);
        assert_eq!(model.clock, clock);
        assert_eq!(model.attachments, attachments);
        assert_eq!(model.view().detail, detail);
        assert_eq!(model.view().attachment_target, Some(1));
    }
}

#[test]
fn refresh_does_not_tick_or_replace_queued_progress_and_cancelled_requests() {
    let mut model = selected_model();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    inspect_unchanged(&mut model);
    model.dispatch(Action::Advance).unwrap();
    assert!(model.view().request.contains("InProgress"));
    inspect_unchanged(&mut model);
    model.dispatch(Action::Cancel).unwrap();
    model.dispatch(Action::AttachmentTarget(1)).unwrap();
    inspect_unchanged(&mut model);
    assert!(
        model
            .view()
            .request
            .contains("synthetic-image-metadata.bin")
    );
    assert!(model.view().request.contains("Cancelled { reason: User }"));
}

#[test]
fn refresh_observes_core_not_a_stale_cached_snapshot() {
    let mut model = selected_model();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    let original = model.request.unwrap();
    let clock = model.clock;
    let observed = model
        .core
        .advance_request(model.session.unwrap(), original.id, clock)
        .unwrap();
    assert_ne!(original.status, observed.status);
    // Out-of-band core progress is a private fault/control, not a public UI path.
    assert_eq!(model.request.unwrap(), original);
    assert!(model.view().request.contains("InProgress"));
    model.dispatch(Action::InspectAttachment).unwrap();
    assert_eq!(model.request.unwrap(), observed);
    assert_eq!(observed.id, original.id);
    assert_eq!(observed.deadline_ms, original.deadline_ms);
    assert_eq!(model.clock, clock);
}

#[test]
fn retry_keeps_original_kind_when_next_target_changes() {
    let mut model = selected_model();
    model.dispatch(Action::AttachmentTarget(1)).unwrap();
    model.dispatch(Action::StartAttachment(true)).unwrap();
    for _ in 0..4 {
        model.dispatch(Action::Advance).unwrap();
    }
    let failed = model.request.unwrap();
    assert!(model.view().retryable);
    model.dispatch(Action::AttachmentTarget(0)).unwrap();
    inspect_unchanged(&mut model);
    model.dispatch(Action::Retry).unwrap();
    let retry = model.request.unwrap();
    assert_ne!(retry.id, failed.id);
    assert_eq!(retry.operation, failed.operation);
    assert_eq!(model.view().attachment_target, Some(0));
    inspect_unchanged(&mut model);
    for _ in 0..4 {
        model.dispatch(Action::Advance).unwrap();
    }
    inspect_unchanged(&mut model);
    assert!(model.view().request.ends_with("65536 bytes, Ready"));
    let consumed = model
        .core
        .request_snapshot(model.session.unwrap(), failed.id)
        .unwrap();
    assert_eq!(consumed.id, failed.id);
    assert_eq!(consumed.deadline_ms, failed.deadline_ms);
    assert_eq!(consumed.operation, failed.operation);
    assert_eq!(
        consumed.status,
        RequestStatusView::Failed {
            code: core_api::AsyncFailureCode::SyntheticTransient,
            retryable: false,
        }
    );
    assert_eq!(
        model
            .core
            .retry_request(
                model.session.unwrap(),
                failed.id,
                model.clock,
                model.clock + 100
            )
            .map_err(core_api::ApiError::code),
        Err(ErrorCode::RequestNotRetryable)
    );
}

#[test]
fn missing_locked_and_closed_states_cannot_select_or_refresh() {
    let mut model = Model::new().unwrap();
    for action in [Action::AttachmentTarget(1), Action::InspectAttachment] {
        assert_eq!(model.dispatch(action), Err(ErrorCode::InvalidHandle));
    }
    model.dispatch(Action::Create).unwrap();
    for action in [Action::AttachmentTarget(1), Action::InspectAttachment] {
        assert_eq!(model.dispatch(action), Err(ErrorCode::ProfileLocked));
    }
    model.dispatch(Action::Approve).unwrap();
    model.dispatch(Action::Unlock).unwrap();
    assert_eq!(
        model.dispatch(Action::InspectAttachment),
        Err(ErrorCode::InvalidHandle)
    );
    assert_eq!(model.view().attachment_target, None);
    model.dispatch(Action::SelectRoom(0)).unwrap();
    assert_eq!(
        model.dispatch(Action::InspectAttachment),
        Err(ErrorCode::InvalidHandle)
    );
    model.dispatch(Action::Close).unwrap();
    for action in [Action::AttachmentTarget(1), Action::InspectAttachment] {
        assert_eq!(model.dispatch(action), Err(ErrorCode::StaleHandle));
    }
    assert_eq!(model.view().attachment_target, None);
    assert!(!model.view().has_request);
}

#[test]
fn navigation_lock_and_exhaustion_retire_target_and_request() {
    let mut model = selected_model();
    model.dispatch(Action::AttachmentTarget(1)).unwrap();
    model.dispatch(Action::SelectRoom(1)).unwrap();
    assert_eq!(model.view().attachment_target, Some(0));
    model.dispatch(Action::AttachmentTarget(1)).unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    model.dispatch(Action::Lock).unwrap();
    assert_eq!(model.view().attachment_target, None);
    assert!(!model.view().has_request);
    model.dispatch(Action::Unlock).unwrap();
    assert_eq!(model.view().attachment_target, None);
    model.dispatch(Action::SelectRoom(0)).unwrap();
    assert_eq!(model.view().attachment_target, Some(0));
    model.dispatch(Action::AttachmentTarget(1)).unwrap();
    model.revision = u64::MAX;
    assert_eq!(
        model.dispatch(Action::InspectAttachment),
        Err(ErrorCode::GenerationExhausted)
    );
    assert!(model.view().closed);
    assert_eq!(model.view().attachment_target, None);
    assert_eq!(model.view().request, "");
}

#[test]
fn mismatched_and_foreign_request_metadata_is_hidden() {
    let mut model = selected_model();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    let original = model.request.unwrap();
    for operation in [
        AsyncOperation::Attachment(SyntheticAttachmentKind::DocumentMetadata),
        AsyncOperation::Timeline,
    ] {
        model.request = Some(RequestSnapshot {
            operation,
            ..original
        });
        assert_eq!(
            model.dispatch(Action::InspectAttachment),
            Err(ErrorCode::RequestKindMismatch)
        );
        assert!(!model.view().has_request);
        assert_eq!(model.view().request, "");
    }
    let mut other = selected_model();
    other.dispatch(Action::StartAttachment(false)).unwrap();
    model.request = other.request;
    assert_eq!(
        model.dispatch(Action::InspectAttachment),
        Err(ErrorCode::InvalidHandle)
    );
    assert!(!model.view().has_request);
    assert_eq!(model.view().request, "");
}

#[test]
fn stale_request_cannot_reappear_after_lock_and_fresh_selection() {
    let mut model = selected_model();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    let stale = model.request;
    for action in [Action::Lock, Action::Unlock, Action::SelectRoom(0)] {
        model.dispatch(action).unwrap();
    }
    model.request = stale; // Private fault: normal navigation never restores this.
    assert_eq!(
        model.dispatch(Action::InspectAttachment),
        Err(ErrorCode::InvalidHandle)
    );
    assert!(!model.view().has_request);
    assert_eq!(model.view().request, "");
}

#[test]
fn stale_session_hides_content_even_if_profile_remains_unlocked() {
    let mut model = selected_model();
    model.dispatch(Action::AttachmentTarget(1)).unwrap();
    model
        .dispatch(Action::AddAttachment(
            SyntheticAttachmentKind::DocumentMetadata,
        ))
        .unwrap();
    model.dispatch(Action::Preview).unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    model.core.close_session(model.session.unwrap()).unwrap();
    let view = model.view();
    assert!(view.unlocked); // Profile state is not a live session capability.
    assert!(!view.selected && !view.has_request);
    assert_eq!(view.rows, 0);
    assert_eq!(view.attachment_target, None);
    assert!(view.request.is_empty() && view.detail.is_empty());
    assert_eq!(
        model.dispatch(Action::InspectAttachment),
        Err(ErrorCode::StaleHandle)
    );
}
