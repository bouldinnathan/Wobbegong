use super::*;

#[test]
fn picker_owner_refuses_late_result_after_unobserved_transfer_round_trip() {
    use crate::file_picker_owner::{Error, Owner};
    let mut model = selected_model();
    let now = std::time::Instant::now();
    let mut owner = Owner::new().unwrap();
    let ticket = owner
        .begin(model.file_picker_context().unwrap(), now)
        .unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    model.dispatch(Action::Cancel).unwrap();
    assert_eq!(
        owner.check(ticket, model.file_picker_context(), now),
        Err(Error::ContextLost)
    );
    assert!(matches!(
        owner.begin(model.file_picker_context().unwrap(), now),
        Err(Error::Busy)
    ));
    owner.terminal(ticket).unwrap();
    let ticket = owner
        .begin(model.file_picker_context().unwrap(), now)
        .unwrap();
    assert_eq!(
        owner.check(ticket, model.file_picker_context(), now),
        Ok(())
    );
}

#[test]
fn picker_context_requires_current_core_session_and_exact_room() {
    let mut model = Model::new().unwrap();
    assert!(model.file_picker_context().is_none());
    model.dispatch(Action::Create).unwrap();
    model.dispatch(Action::Approve).unwrap();
    assert!(model.file_picker_context().is_none());
    model.dispatch(Action::Unlock).unwrap();
    assert!(model.file_picker_context().is_none());
    model.dispatch(Action::SelectRoom(0)).unwrap();
    let original = model.file_picker_context().unwrap();
    assert!(model.file_picker_context() == Some(original));
    // The adapter's cached profile/session/room remain populated. Core loss
    // must still refuse, independently of a shell action or refreshed widgets.
    model.core.close_session(model.session.unwrap()).unwrap();
    assert!(model.file_picker_context().is_none());
}

#[test]
fn picker_context_does_not_revive_after_navigation_lock_or_core_replacement() {
    let mut model = selected_model();
    let original = model.file_picker_context().unwrap();
    model.dispatch(Action::SelectRoom(1)).unwrap();
    assert!(model.file_picker_context().is_some_and(|c| c != original));
    model.dispatch(Action::SelectRoom(0)).unwrap();
    assert!(model.file_picker_context().is_some_and(|c| c != original));
    model.dispatch(Action::Lock).unwrap();
    assert!(model.file_picker_context().is_none());
    model.dispatch(Action::Unlock).unwrap();
    assert!(model.file_picker_context().is_none());
    model.dispatch(Action::SelectRoom(0)).unwrap();
    assert!(model.file_picker_context().is_some_and(|c| c != original));
    // Foreign core instance cannot validate cached handles from the old core.
    model.core = ClientCoreApi::new().unwrap();
    assert!(model.file_picker_context().is_none());
}

#[test]
fn picker_context_is_unavailable_during_transfer_and_after_close() {
    let mut model = selected_model();
    let original = model.file_picker_context().unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    assert!(model.file_picker_context().is_none());
    model.dispatch(Action::Cancel).unwrap();
    assert!(model.file_picker_context().is_some_and(|c| c != original));
    model.dispatch(Action::Close).unwrap();
    assert!(model.file_picker_context().is_none());
}

fn unlocked_model() -> Model {
    let mut model = Model::new().expect("synthetic model");
    model.dispatch(Action::Create).unwrap();
    assert_eq!(
        model.dispatch(Action::Unlock),
        Err(ErrorCode::ApprovalRequired)
    );
    model.dispatch(Action::Approve).unwrap();
    model.dispatch(Action::Unlock).unwrap();
    model
}

fn selected_model() -> Model {
    let mut model = unlocked_model();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    model
}

fn advance_to_terminal(model: &mut Model) {
    for _ in 0..4 {
        model.dispatch(Action::Advance).unwrap();
    }
}

#[test]
fn approval_lock_and_reunlock_are_fail_closed() {
    let mut model = Model::new().unwrap();
    assert_eq!(
        model.dispatch(Action::Unlock),
        Err(ErrorCode::InvalidHandle)
    );
    model.dispatch(Action::Create).unwrap();
    assert!(!model.view().unlocked);
    assert_eq!(
        model.dispatch(Action::Unlock),
        Err(ErrorCode::ApprovalRequired)
    );
    model.dispatch(Action::Approve).unwrap();
    model.dispatch(Action::Unlock).unwrap();
    assert!(model.view().unlocked);
    model.dispatch(Action::SelectRoom(1)).unwrap();
    let epoch = model.view().timeline_epoch;
    assert!(model.row(epoch, 0).is_some());
    model.dispatch(Action::Lock).unwrap();
    let locked = model.view();
    assert!(!locked.unlocked);
    assert!(!locked.selected);
    assert_eq!(locked.rows, 0);
    assert!(model.row(epoch, 0).is_none());
    model.dispatch(Action::Unlock).unwrap();
    assert!(!model.view().selected);
    assert_eq!(
        model.dispatch(Action::MarkRead),
        Err(ErrorCode::InvalidHandle)
    );
}

#[test]
fn room_navigation_replaces_selection_and_unread_projection() {
    let mut model = unlocked_model();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    let first = model.view();
    assert!(first.selected);
    assert_eq!(first.rows, SYNTHETIC_TIMELINE_ITEMS);
    assert_eq!(
        first.rooms,
        vec![
            "Synthetic general (5)",
            "Synthetic accessibility (2)",
            "Synthetic diagnostics (0)"
        ]
    );
    model.dispatch(Action::MarkRead).unwrap();
    assert_eq!(
        model.view().rooms,
        vec![
            "Synthetic general (0)",
            "Synthetic accessibility (2)",
            "Synthetic diagnostics (0)"
        ]
    );
    let old_epoch = model.view().timeline_epoch;
    model.dispatch(Action::SelectRoom(2)).unwrap();
    assert_ne!(model.view().timeline_epoch, old_epoch);
    assert!(model.row(old_epoch, 0).is_none());
    assert!(model.row(model.view().timeline_epoch, 0).is_some());
    assert_eq!(
        model.dispatch(Action::SelectRoom(99)),
        Err(ErrorCode::UnsupportedSyntheticValue)
    );
}

#[test]
fn timeline_boundaries_and_stale_epochs_are_bounded() {
    let model = selected_model();
    let epoch = model.view().timeline_epoch;
    assert!(model.row(epoch, 0).is_some());
    assert!(model.row(epoch, SYNTHETIC_TIMELINE_ITEMS - 1).is_some());
    assert!(model.row(epoch, SYNTHETIC_TIMELINE_ITEMS).is_none());
    assert!(model.row(epoch.wrapping_add(1), 0).is_none());
}

#[test]
fn search_is_closed_to_three_queries_and_twenty_results() {
    let mut model = selected_model();
    model.dispatch(Action::Search(1)).unwrap();
    let detail = model.view().detail;
    let lines: Vec<_> = detail.lines().collect();
    assert_eq!(lines.len(), 20);
    for (index, line) in lines.iter().enumerate() {
        assert_eq!(line.split_once(':').unwrap().0, (1 + index * 3).to_string());
        assert!(line.ends_with("Synthetic attachment metadata row"));
    }
    assert_eq!(
        model.dispatch(Action::Search(3)),
        Err(ErrorCode::UnsupportedSyntheticValue)
    );
    assert_eq!(
        model.dispatch(Action::Search(u32::MAX)),
        Err(ErrorCode::UnsupportedSyntheticValue)
    );
}

#[test]
fn composer_rejects_invalid_template_and_more_than_four_attachments() {
    let mut model = selected_model();
    assert_eq!(
        model.dispatch(Action::Template(9)),
        Err(ErrorCode::UnsupportedSyntheticValue)
    );
    for _ in 0..core_api::MAX_COMPOSER_ATTACHMENTS {
        model
            .dispatch(Action::AddAttachment(
                SyntheticAttachmentKind::ImageMetadata,
            ))
            .unwrap();
    }
    assert_eq!(
        model.dispatch(Action::AddAttachment(
            SyntheticAttachmentKind::DocumentMetadata
        )),
        Err(ErrorCode::LimitExceeded)
    );
    model.dispatch(Action::ClearAttachments).unwrap();
    model.dispatch(Action::Template(2)).unwrap();
    model.dispatch(Action::Preview).unwrap();
    assert!(model.view().detail.contains("Preview only"));
}

#[test]
fn request_progress_cancel_failure_retry_and_duplicate_actions() {
    let mut model = selected_model();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    assert!(model.view().pending);
    assert_eq!(
        model.dispatch(Action::StartAttachment(false)),
        Err(ErrorCode::ActiveSession)
    );
    advance_to_terminal(&mut model);
    assert!(!model.view().pending);
    assert_eq!(
        model.dispatch(Action::Advance),
        Err(ErrorCode::DuplicateTerminalResult)
    );

    model.dispatch(Action::StartAttachment(true)).unwrap();
    advance_to_terminal(&mut model);
    assert!(model.view().retryable);
    model.dispatch(Action::Retry).unwrap();
    advance_to_terminal(&mut model);
    assert!(!model.view().retryable);
    assert_eq!(
        model.dispatch(Action::Retry),
        Err(ErrorCode::RequestNotRetryable)
    );
}

#[test]
fn pending_request_blocks_navigation_but_lock_clears_the_slot() {
    let mut model = selected_model();
    model.dispatch(Action::Template(1)).unwrap();
    model
        .dispatch(Action::AddAttachment(
            SyntheticAttachmentKind::DocumentMetadata,
        ))
        .unwrap();
    model.dispatch(Action::Preview).unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    let before = model.view();
    assert_eq!(
        model.dispatch(Action::SelectRoom(1)),
        Err(ErrorCode::ActiveSession)
    );
    assert!(model.view().pending);
    assert_eq!(model.view().timeline_epoch, before.timeline_epoch);
    model.dispatch(Action::Lock).unwrap();
    let locked = model.view();
    assert!(!locked.pending);
    assert_eq!(locked.detail, "");
    assert_eq!(model.attachments, []);
    assert_eq!(model.template, ComposerTemplate::StatusCheck);
    model.dispatch(Action::Unlock).unwrap();
    model.dispatch(Action::SelectRoom(1)).unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    assert!(model.view().pending);
}

#[test]
fn request_capacity_refuses_the_65th_record() {
    let mut model = selected_model();
    for _ in 0..core_api::MAX_REQUESTS_PER_SESSION {
        model.dispatch(Action::StartAttachment(false)).unwrap();
        model.dispatch(Action::Cancel).unwrap();
    }
    assert_eq!(
        model.dispatch(Action::StartAttachment(false)),
        Err(ErrorCode::LimitExceeded)
    );
    model.dispatch(Action::Lock).unwrap();
    model.dispatch(Action::Unlock).unwrap();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    assert!(model.view().pending);
}

#[test]
fn cancellation_is_terminal_and_cannot_be_repeated() {
    let mut model = selected_model();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    model.dispatch(Action::Advance).unwrap();
    model.dispatch(Action::Cancel).unwrap();
    assert!(!model.view().pending);
    assert_eq!(
        model.dispatch(Action::Cancel),
        Err(ErrorCode::DuplicateTerminalResult)
    );
}

#[test]
fn all_contribution_resources_are_moratorium_denied() {
    let mut model = selected_model();
    for resource in [
        ContributionResource::Storage,
        ContributionResource::Bandwidth,
        ContributionResource::Compute,
    ] {
        assert_eq!(
            model.dispatch(Action::Contribution(resource)),
            Err(ErrorCode::MoratoriumActive)
        );
    }
}

#[test]
fn diagnostics_are_bounded_and_do_not_publish_content_labels() {
    let mut model = selected_model();
    model.dispatch(Action::Diagnostics).unwrap();
    let detail = model.view().detail;
    assert!(!detail.contains("synthetic-general"));
    assert!(!detail.contains("attachment"));
    assert!(!detail.contains("room"));
    assert_eq!(model.dispatch(Action::Lock), Ok(()));
    assert_eq!(
        model.dispatch(Action::Diagnostics),
        Err(ErrorCode::ProfileLocked)
    );
}

#[test]
fn close_is_sticky_and_does_not_resurrect_state() {
    let mut model = selected_model();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    model.dispatch(Action::Close).unwrap();
    let view = model.view();
    assert!(view.closed);
    assert!(!view.unlocked);
    assert!(!view.selected);
    assert_eq!(view.rows, 0);
    assert_eq!(model.dispatch(Action::Unlock), Err(ErrorCode::StaleHandle));
    assert_eq!(
        model.dispatch(Action::SelectRoom(0)),
        Err(ErrorCode::StaleHandle)
    );
    assert_eq!(model.dispatch(Action::Close), Err(ErrorCode::StaleHandle));
}

#[test]
fn revision_and_synthetic_clock_overflow_close_or_refuse() {
    let mut model = selected_model();
    model.dispatch(Action::Search(1)).unwrap();
    let epoch = model.view().timeline_epoch;
    model.revision = u64::MAX;
    assert_eq!(
        model.dispatch(Action::Create),
        Err(ErrorCode::GenerationExhausted)
    );
    assert!(model.closed);
    assert_eq!(model.view().detail, "");
    assert!(model.row(epoch, 0).is_none());

    let mut model = selected_model();
    model.clock = u64::MAX - 99;
    assert_eq!(
        model.dispatch(Action::StartAttachment(false)),
        Err(ErrorCode::GenerationExhausted)
    );
    assert!(!model.closed);
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the frozen v3 composer/request subsequence in literal order.
fn v3_composer_attachment_sequence_preserves_metadata_and_progress() {
    // Literal composer/request expectations from frozen fixture.v3.json,
    // operations 6–25. This is not full stdio or displayed-trace replay.
    let mut model = selected_model();
    model.dispatch(Action::Template(1)).unwrap();
    model
        .dispatch(Action::AddAttachment(
            SyntheticAttachmentKind::ImageMetadata,
        ))
        .unwrap();
    model
        .dispatch(Action::AddAttachment(
            SyntheticAttachmentKind::DocumentMetadata,
        ))
        .unwrap();
    model.dispatch(Action::Preview).unwrap();
    let detail = model.view().detail;
    assert!(
        detail
            .starts_with("Preview only: AccessibilityCheck\n2 metadata attachments. Nothing sent.")
    );
    assert_eq!(
        detail.lines().skip(2).collect::<Vec<_>>(),
        [
            "synthetic-image-metadata.bin — Image, 32768 bytes, Queued",
            "synthetic-document-metadata.bin — Document, 65536 bytes, Queued",
            "Preview room: Synthetic general",
        ]
    );
    model.dispatch(Action::AttachmentTarget(0)).unwrap();
    model.dispatch(Action::StartAttachment(false)).unwrap();
    model.dispatch(Action::Advance).unwrap();
    let pending = model.request.unwrap();
    assert_eq!(
        pending.operation,
        AsyncOperation::Attachment(SyntheticAttachmentKind::ImageMetadata)
    );
    assert_eq!(
        pending.status,
        RequestStatusView::Pending {
            progress: core_api::ProgressBasisPoints::new(2500).unwrap()
        }
    );
    let clock = model.clock;
    model.dispatch(Action::InspectAttachment).unwrap();
    assert_eq!(model.request.unwrap(), pending);
    assert_eq!(model.clock, clock);
    model.dispatch(Action::Cancel).unwrap();
    assert_eq!(
        model.request.unwrap().status,
        RequestStatusView::Cancelled {
            reason: core_api::CancellationReason::User
        }
    );
    let cancelled = model.request.unwrap();
    let clock = model.clock;
    model.dispatch(Action::InspectAttachment).unwrap();
    assert_eq!(model.request.unwrap(), cancelled);
    assert_eq!(model.clock, clock);
    model.dispatch(Action::ClearAttachments).unwrap();
    model.dispatch(Action::Template(2)).unwrap();
    model
        .dispatch(Action::AddAttachment(
            SyntheticAttachmentKind::DocumentMetadata,
        ))
        .unwrap();
    model.dispatch(Action::Preview).unwrap();
    assert!(
        model
            .view()
            .detail
            .starts_with("Preview only: RetryPathCheck\n1 metadata attachments. Nothing sent.")
    );
    model.dispatch(Action::AttachmentTarget(1)).unwrap();
    model.dispatch(Action::StartAttachment(true)).unwrap();
    for pass in 0..2 {
        for progress in [2500, 5000, 7500] {
            model.dispatch(Action::Advance).unwrap();
            let request = model.request.unwrap();
            assert_eq!(
                request.operation,
                AsyncOperation::Attachment(SyntheticAttachmentKind::DocumentMetadata)
            );
            assert_eq!(
                request.status,
                RequestStatusView::Pending {
                    progress: core_api::ProgressBasisPoints::new(progress).unwrap()
                }
            );
        }
        model.dispatch(Action::Advance).unwrap();
        if pass == 0 {
            assert_eq!(
                model.request.unwrap().status,
                RequestStatusView::Failed {
                    code: core_api::AsyncFailureCode::SyntheticTransient,
                    retryable: true,
                }
            );
            let failed = model.request.unwrap();
            let clock = model.clock;
            model.dispatch(Action::InspectAttachment).unwrap();
            assert_eq!(model.request.unwrap(), failed);
            assert_eq!(model.clock, clock);
            model.dispatch(Action::Retry).unwrap();
            assert_eq!(
                model.request.unwrap().status,
                RequestStatusView::Pending {
                    progress: core_api::ProgressBasisPoints::new(0).unwrap()
                }
            );
            let queued = model.request.unwrap();
            let clock = model.clock;
            model.dispatch(Action::InspectAttachment).unwrap();
            assert_eq!(model.request.unwrap(), queued);
            assert_eq!(model.clock, clock);
        } else {
            assert_eq!(
                model.request.unwrap().status,
                RequestStatusView::Completed {
                    output: core_api::RequestOutputView::AttachmentMetadataReady,
                }
            );
            let ready = model.request.unwrap();
            let clock = model.clock;
            model.dispatch(Action::InspectAttachment).unwrap();
            assert_eq!(model.request.unwrap(), ready);
            assert_eq!(model.clock, clock);
        }
    }
}
