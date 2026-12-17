//! Candidate-local adapter for the existing synthetic core; no real data or I/O.
use core_api::candidate_media::{
    SyntheticCallControlV1, SyntheticCallErrorV1, SyntheticCallHandleV1, SyntheticCallViewV1,
};
use core_api::{
    AsyncOperation, AttachmentView, AuthorizedRouteView, CLIENT_CORE_API_VERSION, ClientCoreApi,
    ComposerDraft, ComposerTemplate, ContributionResource, ErrorCode,
    ExternalActionAuthorizationView, LockStateView, MAX_DIAGNOSTICS_EXPORT_BYTES, NegotiatedApi,
    NotificationAction, PendingActionHandle, ProfileHandle, RequestSnapshot, RequestSpec,
    RequestStatusView, RoomHandle, SYNTHETIC_TIMELINE_ITEMS, SessionHandle,
    SyntheticAttachmentKind, SyntheticUnlockApproval,
};

#[derive(Clone, Copy, Debug)]
pub enum Action {
    InspectStatus,
    CheckIncompatibleAdapter,
    BeginCall,
    CallControl(SyntheticCallControlV1),
    EndCall,
    Create,
    Approve,
    Unlock,
    Lock,
    SelectRoom(u32),
    MarkRead,
    Search(u32),
    Template(u32),
    AddAttachment(SyntheticAttachmentKind),
    ClearAttachments,
    Preview,
    AttachmentTarget(u32),
    StartAttachment(bool),
    InspectAttachment,
    Advance,
    Cancel,
    Retry,
    DeepLink(u32),
    Notification,
    AuthorizeExternal,
    ExecuteExternal,
    Diagnostics,
    Contribution(ContributionResource),
    Close,
}

#[derive(Clone, Copy)]
pub enum ExternalInput<'a> {
    Link(&'a [u8]),
    Notification,
}

// Booleans are independent widget sensitivities, not an authorization capability.
#[allow(clippy::struct_excessive_bools)]
pub struct View {
    pub call: Option<SyntheticCallViewV1>,
    pub revision: u64,
    pub timeline_epoch: u64,
    pub rows: u32,
    pub profile_exists: bool,
    pub unlocked: bool,
    pub selected: bool,
    pub pending: bool,
    pub retryable: bool,
    pub has_request: bool,
    pub attachment_target: Option<u32>,
    pub external_pending: bool,
    pub external_authorized: bool,
    pub inbox: bool,
    pub closed: bool,
    pub profile: String,
    pub community: String,
    pub service: String,
    pub overview: String,
    pub selected_room: String,
    pub rooms: Vec<String>,
    pub status: String,
    pub detail: String,
    pub request: String,
    pub external: String,
}

pub struct Model {
    call: Option<SyntheticCallHandleV1>,
    core: ClientCoreApi,
    negotiated: NegotiatedApi,
    profile: Option<ProfileHandle>,
    session: Option<SessionHandle>,
    room: Option<RoomHandle>,
    request: Option<RequestSnapshot>,
    external_action: Option<PendingActionHandle>,
    inbox: bool,
    template: ComposerTemplate,
    attachments: Vec<SyntheticAttachmentKind>,
    attachment_target: SyntheticAttachmentKind,
    revision: u64,
    timeline_epoch: u64,
    clock: u64,
    status: String,
    detail: String,
    closed: bool,
}

// Correlation for the native picker, not file-read/send authority.
// Keep fields private: callers must obtain a freshly core-validated context.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PickerContext {
    session: SessionHandle,
    room: RoomHandle,
    epoch: u64,
    request: Option<core_api::RequestId>,
}

// Correlates a pending diagnostics save with its original unlocked owner.
// It grants no filesystem access. Navigation/lock changes retire the context.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticsContext {
    session: SessionHandle,
    epoch: u64,
}

impl Model {
    #[must_use]
    pub fn diagnostics_context(&self) -> Option<DiagnosticsContext> {
        if self.closed {
            return None;
        }
        let session = self.session().ok()?;
        self.core.rooms(session).ok()?;
        Some(DiagnosticsContext {
            session,
            epoch: self.timeline_epoch,
        })
    }

    /// Fresh bounded core export for the original context, never displayed text.
    /// The native adapter must also check its original deadline/cancellation and
    /// retain ownership until file publication or terminal cleanup completes.
    ///
    /// # Errors
    /// Returns `InvalidHandle` if the original context has retired, or the
    /// core export refusal code if fresh validation or bounded export fails.
    pub fn diagnostics_export(
        &self,
        context: DiagnosticsContext,
    ) -> Result<core_api::DiagnosticsExport, ErrorCode> {
        if self.diagnostics_context() != Some(context) {
            return Err(ErrorCode::InvalidHandle);
        }
        let export = self
            .core
            .export_diagnostics(context.session, MAX_DIAGNOSTICS_EXPORT_BYTES)
            .map_err(core_api::ApiError::code)?;
        if self.diagnostics_context() != Some(context) {
            return Err(ErrorCode::InvalidHandle);
        }
        Ok(export)
    }

    #[must_use]
    pub fn file_picker_context(&self) -> Option<PickerContext> {
        if self.closed {
            return None;
        }
        let (session, room) = self.selected().ok()?;
        // Validate both exact handles in the core, not widget sensitivity or a
        // cached unlocked flag. No native file metadata is sent to this API.
        self.core.timeline(session, room, 0, 1).ok()?;
        let request = if self.request.is_some() {
            let (snapshot, _) = self.attachment_projection().ok()?;
            if matches!(snapshot.status, RequestStatusView::Pending { .. }) {
                return None;
            }
            Some(snapshot.id)
        } else {
            None
        };
        Some(PickerContext {
            session,
            room,
            epoch: self.timeline_epoch,
            request,
        })
    }
    /// Constructs an empty synthetic model and negotiates the fixture API.
    ///
    /// # Errors
    /// Propagates core construction or version-negotiation refusal codes.
    pub fn new() -> Result<Self, ErrorCode> {
        let core = ClientCoreApi::new().map_err(core_api::ApiError::code)?;
        let negotiated = core
            .negotiate(CLIENT_CORE_API_VERSION)
            .map_err(core_api::ApiError::code)?;
        Ok(Self {
            call: None,
            core,
            negotiated,
            profile: None,
            session: None,
            room: None,
            request: None,
            external_action: None,
            inbox: false,
            template: ComposerTemplate::StatusCheck,
            attachments: Vec::new(),
            attachment_target: SyntheticAttachmentKind::ImageMetadata,
            revision: 0,
            timeline_epoch: 0,
            clock: 0,
            status: "Create a synthetic profile to begin.".into(),
            detail: String::new(),
            closed: false,
        })
    }

    fn session(&self) -> Result<SessionHandle, ErrorCode> {
        self.session.ok_or(ErrorCode::InvalidHandle)
    }

    /// Installs a validated synthetic snapshot in a locked model.
    ///
    /// # Errors
    /// Propagates core negotiation, profile validation or session-opening refusal.
    pub fn from_restored(
        restored: core_api::candidate_restart::Restored,
    ) -> Result<Self, ErrorCode> {
        let mut model = Self::new()?;
        model.core = restored.core;
        model.negotiated = model
            .core
            .negotiate(CLIENT_CORE_API_VERSION)
            .map_err(core_api::ApiError::code)?;
        let profile = restored.profile.handle;
        // Restore never installs an unlocked view or a persisted capability.
        model
            .core
            .profile_view(profile)
            .map_err(core_api::ApiError::code)?;
        model.session = Some(
            model
                .core
                .open_session(model.negotiated, profile)
                .map_err(core_api::ApiError::code)?,
        );
        model.profile = Some(profile);
        model.status = "Synthetic profile restored locked. Unlock explicitly to continue.".into();
        Ok(model)
    }

    /// Obtains bounded synthetic persistence data without unlocked capabilities.
    ///
    /// # Errors
    /// Returns the core restart error when snapshot validation refuses.
    pub fn restart_snapshot(
        &self,
    ) -> Result<
        Option<core_api::candidate_restart::Snapshot>,
        core_api::candidate_restart::RestartError,
    > {
        self.profile
            .map(|profile| {
                self.core
                    .synthetic_restart_snapshot(self.negotiated, profile)
            })
            .transpose()
    }
    fn profile(&self) -> Result<ProfileHandle, ErrorCode> {
        self.profile.ok_or(ErrorCode::InvalidHandle)
    }
    fn selected(&self) -> Result<(SessionHandle, RoomHandle), ErrorCode> {
        let session = self.session()?;
        // Core lock checking comes before the shell's selection check.
        self.core.rooms(session).map_err(core_api::ApiError::code)?;
        Ok((session, self.room.ok_or(ErrorCode::InvalidHandle)?))
    }

    fn clear_content(&mut self) {
        self.room = None;
        self.inbox = false;
        self.request = None;
        self.attachments.clear();
        self.attachment_target = SyntheticAttachmentKind::ImageMetadata;
        self.template = ComposerTemplate::StatusCheck;
        self.detail.clear();
    }

    /// Applies a fixed action through core validation and publishes its result.
    ///
    /// # Errors
    /// Returns the core or adapter refusal code for invalid state, arguments,
    /// retired handles, exhausted bounds or unsupported synthetic operations.
    pub fn dispatch(&mut self, action: Action) -> Result<(), ErrorCode> {
        self.begin_dispatch()?;
        let result = self.apply(action);
        if let Err(code) = result {
            self.status = self.refusal_text(action, code);
        }
        result
    }

    /// Receives bounded external input as inert pending state.
    ///
    /// # Errors
    /// Returns refusal for malformed input, unavailable profile/session, retired
    /// state or exhausted bounds; receipt never authorizes execution.
    pub fn receive_external(&mut self, input: ExternalInput<'_>) -> Result<(), ErrorCode> {
        self.begin_dispatch()?;
        let result = self.ingest_external(input);
        self.status = match result {
            Ok(()) => {
                "Native action received; unlock and explicitly authorize before navigation.".into()
            }
            Err(code) => format!("Refused: {code:?}"),
        };
        result
    }

    fn ingest_external(&mut self, input: ExternalInput<'_>) -> Result<(), ErrorCode> {
        let profile = self.profile()?;
        if self.external_action.is_some() {
            return Err(ErrorCode::ActiveSession);
        }
        let pending = match input {
            ExternalInput::Link(bytes) => self.core.ingest_deep_link(profile, bytes),
            ExternalInput::Notification => self
                .core
                .ingest_notification_action(profile, NotificationAction::OpenSyntheticInbox),
        }
        .map_err(core_api::ApiError::code)?;
        self.external_action = Some(pending.handle);
        Ok(())
    }

    fn begin_dispatch(&mut self) -> Result<(), ErrorCode> {
        if self.closed {
            return Err(ErrorCode::StaleHandle);
        }
        // A failed increment closes the shell instead of recycling a render epoch.
        let Some(revision) = self.revision.checked_add(1) else {
            self.closed = true;
            self.clear_content();
            self.external_action = None;
            return Err(ErrorCode::GenerationExhausted);
        };
        self.revision = revision;
        Ok(())
    }

    fn refusal_text(&self, action: Action, code: ErrorCode) -> String {
        // Candidate-local explanations, not new core error codes or permission.
        // Never relabel stale/foreign handles as a missing UI selection.
        if code == ErrorCode::InvalidHandle
            && matches!(action, Action::Preview | Action::InspectAttachment)
            && let Some(rooms) = self.session.and_then(|s| self.core.rooms(s).ok())
        {
            if self.room.is_none() {
                return "Refused: RoomSelectionRequired".into();
            }
            if matches!(action, Action::InspectAttachment)
                && self.request.is_none()
                && rooms.rooms.iter().any(|r| Some(r.handle) == self.room)
            {
                return "Refused: AttachmentRequestRequired".into();
            }
        }
        format!("Refused: {code:?}")
    }

    #[allow(clippy::too_many_lines)] // Closed, bounded synthetic actions; never external commands.
    fn apply(&mut self, action: Action) -> Result<(), ErrorCode> {
        match action {
            Action::InspectStatus => {
                self.service_status()?;
                self.status = "Local synthetic status refreshed; no state advanced.".into();
            }
            Action::CheckIncompatibleAdapter => {
                // Fixed synthetic mismatch; no replacement of the live negotiation.
                self.core
                    .negotiate(core_api::ApiVersion::new(0, 0))
                    .map_err(core_api::ApiError::code)?;
                self.status = "Unexpected compatible adapter result.".into();
            }
            Action::BeginCall => {
                self.call = Some(
                    self.core
                        .begin_synthetic_call(self.session()?)
                        .map_err(Self::call_error)?,
                );
                self.status = "Synthetic call started; no devices opened.".into();
            }
            Action::CallControl(control) => {
                self.core
                    .control_synthetic_call(self.call.ok_or(ErrorCode::InvalidHandle)?, control)
                    .map_err(Self::call_error)?;
                self.status = "Synthetic call control updated.".into();
            }
            Action::EndCall => {
                self.core
                    .end_synthetic_call(self.call.ok_or(ErrorCode::InvalidHandle)?)
                    .map_err(Self::call_error)?;
                self.call = None;
                self.status = "Synthetic call ended.".into();
            }
            Action::Create => {
                if self.profile.is_some() {
                    return Err(ErrorCode::ActiveSession);
                }
                let profile = self
                    .core
                    .create_synthetic_profile(self.negotiated)
                    .map_err(core_api::ApiError::code)?;
                self.profile = Some(profile.handle);
                self.session = Some(
                    self.core
                        .open_session(self.negotiated, profile.handle)
                        .map_err(core_api::ApiError::code)?,
                );
                self.status = "Synthetic profile created and locked.".into();
            }
            Action::Approve => {
                self.core
                    .simulate_second_device_approval(self.profile()?)
                    .map_err(core_api::ApiError::code)?;
                self.status = "Simulated second-device approval; no identity was verified.".into();
            }
            Action::Unlock => {
                self.core
                    .unlock_profile(
                        self.profile()?,
                        SyntheticUnlockApproval::ApprovedSecondDevice,
                    )
                    .map_err(core_api::ApiError::code)?;
                self.status = "Synthetic profile unlocked. Select a room.".into();
            }
            Action::Lock => {
                self.core
                    .lock_profile(self.profile()?)
                    .map_err(core_api::ApiError::code)?;
                self.clear_content();
                self.timeline_epoch = self.revision;
                self.call = None;
                self.status = "Locked; synthetic content cleared.".into();
            }
            Action::SelectRoom(index) => {
                let rooms = self
                    .core
                    .rooms(self.session()?)
                    .map_err(core_api::ApiError::code)?;
                let room = rooms
                    .rooms
                    .get(usize::try_from(index).map_err(|_| ErrorCode::LimitExceeded)?)
                    .ok_or(ErrorCode::UnsupportedSyntheticValue)?
                    .handle;
                // Navigation cannot orphan active work or move its result into another room.
                if self
                    .request
                    .is_some_and(|r| matches!(r.status, RequestStatusView::Pending { .. }))
                {
                    return Err(ErrorCode::ActiveSession);
                }
                self.clear_content();
                self.room = Some(room);
                self.timeline_epoch = self.revision;
                self.status = "Room selected; timeline rows are synthetic.".into();
            }
            Action::MarkRead => {
                let (session, room) = self.selected()?;
                self.core
                    .mark_room_read(session, room)
                    .map_err(core_api::ApiError::code)?;
                self.status = "Selected room marked read.".into();
            }
            Action::Search(index) => {
                let (session, room) = self.selected()?;
                let query: &[u8] = match index {
                    0 => b"status",
                    1 => b"attachment",
                    2 => b"retry",
                    _ => return Err(ErrorCode::UnsupportedSyntheticValue),
                };
                let results = self
                    .core
                    .search(session, room, query, 20)
                    .map_err(core_api::ApiError::code)?;
                self.detail = results
                    .items
                    .iter()
                    .map(|row| format!("{}: {}", row.ordinal, row.accessible_label))
                    .collect::<Vec<_>>()
                    .join("\n");
                self.status = "First 20 synthetic matches; additional results omitted.".into();
            }
            Action::Template(index) => {
                self.selected()?;
                self.template = match index {
                    0 => ComposerTemplate::StatusCheck,
                    1 => ComposerTemplate::AccessibilityCheck,
                    2 => ComposerTemplate::RetryPathCheck,
                    _ => return Err(ErrorCode::UnsupportedSyntheticValue),
                };
                self.status = "Fixed composer template selected.".into();
            }
            Action::AddAttachment(kind) => {
                self.selected()?;
                if self.attachments.len() >= core_api::MAX_COMPOSER_ATTACHMENTS {
                    return Err(ErrorCode::LimitExceeded);
                }
                self.attachments.push(kind);
                self.status = format!(
                    "{} metadata attachments; no file opened.",
                    self.attachments.len()
                );
            }
            Action::ClearAttachments => {
                self.selected()?;
                self.attachments.clear();
                self.detail.clear();
                self.status = "Composer attachment metadata cleared.".into();
            }
            Action::Preview => {
                let (session, room) = self.selected()?;
                let draft = ComposerDraft::new(self.template, self.attachments.clone())
                    .map_err(core_api::ApiError::code)?;
                let preview = self
                    .core
                    .composer_preview(session, room, &draft)
                    .map_err(core_api::ApiError::code)?;
                // Validate the returned destination before publishing any draft.
                let rooms = self.core.rooms(session).map_err(core_api::ApiError::code)?;
                let destination = rooms
                    .rooms
                    .iter()
                    .find(|r| r.handle == preview.room)
                    .ok_or(ErrorCode::InvalidHandle)?;
                self.detail = format!(
                    "Preview only: {:?}\n{} metadata attachments. Nothing sent.",
                    preview.template,
                    preview.attachments.len()
                );
                for attachment in preview.attachments {
                    use std::fmt::Write;
                    // The core returns only fixed fixture metadata here.
                    let _ = write!(
                        self.detail,
                        "\n{} — {:?}, {} bytes, {:?}",
                        attachment.display_name,
                        attachment.media_type,
                        attachment.declared_size_bytes,
                        attachment.state
                    );
                }
                // Show the returned preview's destination, not just the shell's
                // current navigation label. Never print its opaque handle.
                self.detail.push_str("\nPreview room: ");
                self.detail.push_str(&destination.title);
                self.status = "Local synthetic preview ready.".into();
            }
            Action::AttachmentTarget(index) => {
                self.selected()?;
                if self
                    .request
                    .is_some_and(|r| matches!(r.status, RequestStatusView::Pending { .. }))
                {
                    return Err(ErrorCode::ActiveSession);
                }
                self.attachment_target = match index {
                    0 => SyntheticAttachmentKind::ImageMetadata,
                    1 => SyntheticAttachmentKind::DocumentMetadata,
                    _ => return Err(ErrorCode::UnsupportedSyntheticValue),
                };
                self.status = "Fixed request target selected; composer metadata unchanged.".into();
            }
            Action::StartAttachment(fail) => {
                let (session, _) = self.selected()?;
                if self
                    .request
                    .is_some_and(|r| matches!(r.status, RequestStatusView::Pending { .. }))
                {
                    return Err(ErrorCode::ActiveSession);
                }
                let operation = AsyncOperation::Attachment(self.attachment_target);
                let spec = if fail {
                    RequestSpec::retryable_failure(operation)
                } else {
                    RequestSpec::successful(operation)
                };
                let now = self.tick()?;
                self.request = Some(
                    self.core
                        .start_request(session, spec, now, now + 100)
                        .map_err(core_api::ApiError::code)?,
                );
                self.status = "Metadata request queued; Advance moves the synthetic clock.".into();
            }
            Action::InspectAttachment => {
                // Observation is not progress: keep the original request identity,
                // operation and deadline, and do not tick the synthetic clock.
                let (snapshot, _) = self.attachment_projection()?;
                self.request = Some(snapshot);
                self.status = "Synthetic request refreshed; clock unchanged.".into();
            }
            Action::Advance | Action::Cancel | Action::Retry => {
                let (session, _) = self.selected()?;
                let request = self.request.ok_or(ErrorCode::InvalidHandle)?;
                let now = self.tick()?;
                self.request = Some(
                    match action {
                        Action::Advance => self.core.advance_request(session, request.id, now),
                        Action::Cancel => self.core.cancel_request(session, request.id, now),
                        _ => self.core.retry_request(session, request.id, now, now + 100),
                    }
                    .map_err(core_api::ApiError::code)?,
                );
                self.status = "Synthetic request state updated; no transfer occurred.".into();
            }
            Action::Diagnostics => {
                // Preserve the existing core error classification for locked or
                // absent sessions before constructing the private handoff.
                self.core
                    .rooms(self.session()?)
                    .map_err(core_api::ApiError::code)?;
                let context = self.diagnostics_context().ok_or(ErrorCode::InvalidHandle)?;
                let export = self.diagnostics_export(context)?;
                self.detail = String::from_utf8(export.as_bytes().to_vec())
                    .map_err(|_| ErrorCode::InvalidUtf8)?;
                self.status = "Redacted fixture diagnostics displayed; no file written.".into();
            }
            Action::DeepLink(index) => {
                let profile = self.profile()?;
                // Keep one owned pending action until execution or close. Receipt
                // cannot overwrite its handle or authorize it as a side effect.
                if self.external_action.is_some() {
                    return Err(ErrorCode::ActiveSession);
                }
                let input: &[u8] = match index {
                    0 => b"wobbegong-spike://room/synthetic-general",
                    1 => b"wobbegong-spike://inbox",
                    2 => b"https://example.invalid/",
                    3 => b"wobbegong-spike://inbox?fixture=1",
                    4 => b"wobbegong-spike://inbox#fixture",
                    5 => b"wobbegong-spike://unsupported",
                    6 => b"wobbegong-spike://inbox\0",
                    7 => &[0xff],
                    8 => &[b'x'; core_api::MAX_DEEP_LINK_BYTES + 1],
                    _ => return Err(ErrorCode::UnsupportedSyntheticValue),
                };
                let pending = self
                    .core
                    .ingest_deep_link(profile, input)
                    .map_err(core_api::ApiError::code)?;
                self.external_action = Some(pending.handle);
                self.status = "Simulated link received; no navigation or authorization.".into();
            }
            Action::Notification => {
                let profile = self.profile()?;
                if self.external_action.is_some() {
                    return Err(ErrorCode::ActiveSession);
                }
                let pending = self
                    .core
                    .ingest_notification_action(profile, NotificationAction::OpenSyntheticInbox)
                    .map_err(core_api::ApiError::code)?;
                self.external_action = Some(pending.handle);
                self.status =
                    "Simulated notification received; no navigation or authorization.".into();
            }
            Action::AuthorizeExternal => {
                self.core
                    .authorize_external_action(
                        self.session()?,
                        self.external_action.ok_or(ErrorCode::InvalidHandle)?,
                    )
                    .map_err(core_api::ApiError::code)?;
                self.status =
                    "Synthetic action authorized for this unlock; not yet executed.".into();
            }
            Action::ExecuteExternal => {
                // Check navigation readiness before consuming the one-use action.
                // A pending transfer must remain attached to its original room.
                if self
                    .request
                    .is_some_and(|r| matches!(r.status, RequestStatusView::Pending { .. }))
                {
                    return Err(ErrorCode::ActiveSession);
                }
                let route = self
                    .core
                    .execute_external_action(
                        self.session()?,
                        self.external_action.ok_or(ErrorCode::InvalidHandle)?,
                    )
                    .map_err(core_api::ApiError::code)?;
                self.external_action = None;
                self.clear_content();
                self.timeline_epoch = self.revision;
                match route {
                    AuthorizedRouteView::Room(room) => {
                        self.room = Some(room);
                        self.status = "Authorized synthetic room opened; action consumed.".into();
                    }
                    AuthorizedRouteView::Inbox => {
                        self.inbox = true;
                        self.status =
                            "Synthetic inbox opened; action consumed. No messages loaded.".into();
                    }
                }
            }
            Action::Contribution(resource) => {
                if let Err(error) = self
                    .core
                    .request_contribution_activation(self.session()?, resource)
                {
                    if matches!(
                        error.detail(),
                        core_api::ErrorDetail::Moratorium {
                            kind: core_api::MoratoriumKind::Both
                        }
                    ) {
                        self.detail = "Moratorium: both".into();
                    }
                    return Err(error.code());
                }
                return Err(ErrorCode::MoratoriumActive);
            }
            Action::Close => {
                self.call = None;
                // Locally owned synthetic core only; this is not secure-client Detach.
                self.clear_content();
                self.external_action = None;
                self.timeline_epoch = self.revision;
                self.closed = true;
                if let Some(session) = self.session.take() {
                    self.core
                        .close_session(session)
                        .map_err(core_api::ApiError::code)?;
                }
                self.status = "Closed.".into();
            }
        }
        Ok(())
    }

    fn call_error(error: SyntheticCallErrorV1) -> ErrorCode {
        match error {
            SyntheticCallErrorV1::Core(error) => error.code(),
            SyntheticCallErrorV1::Busy => ErrorCode::LimitExceeded,
            SyntheticCallErrorV1::StaleCall => ErrorCode::StaleHandle,
            SyntheticCallErrorV1::Exhausted => ErrorCode::GenerationExhausted,
        }
    }

    fn tick(&mut self) -> Result<u64, ErrorCode> {
        self.clock = self
            .clock
            .checked_add(1)
            .filter(|v| *v <= u64::MAX - 100)
            .ok_or(ErrorCode::GenerationExhausted)?;
        Ok(self.clock)
    }

    fn attachment_projection(&self) -> Result<(RequestSnapshot, AttachmentView), ErrorCode> {
        let (session, _) = self.selected()?;
        let request = self.request.ok_or(ErrorCode::InvalidHandle)?;
        let AsyncOperation::Attachment(kind) = request.operation else {
            return Err(ErrorCode::RequestKindMismatch);
        };
        let snapshot = self
            .core
            .request_snapshot(session, request.id)
            .map_err(core_api::ApiError::code)?;
        // Bind metadata to the original request, never the selector for next work.
        let attachment = self
            .core
            .attachment_request_view(session, request.id, kind)
            .map_err(core_api::ApiError::code)?;
        Ok((snapshot, attachment))
    }

    fn service_status(&self) -> Result<core_api::LocalServiceStatusView, ErrorCode> {
        if self.closed {
            return Err(ErrorCode::StaleHandle);
        }
        if let Some(session) = self.session {
            return self
                .core
                .local_service_status(session)
                .map_err(core_api::ApiError::code);
        }
        if self.profile.is_some() {
            return Err(ErrorCode::InvalidHandle);
        }
        // Pre-profile fixture status, as in the frozen common contract. This
        // creates no profile/session and makes no platform-support claim.
        Ok(core_api::LocalServiceStatusView {
            experimental_linux_spike: true,
            local_only: true,
            network_io_available: false,
            platform_supported: false,
            stable_projection: false,
        })
    }

    fn service_text(&self) -> String {
        self.service_status().map_or_else(|_| String::new(), |s| format!(
            "Experimental Linux spike: {}\nLocal only: {}\nNetwork I/O available: {}\nPlatform supported: {}\nStable projection: {}",
            s.experimental_linux_spike, s.local_only, s.network_io_available,
            s.platform_supported, s.stable_projection,
        ))
    }

    fn overview_text(&self, rooms: Option<&core_api::RoomListView>) -> Option<String> {
        use std::fmt::Write;
        let session = self.session?;
        let room = rooms?.rooms.first()?.handle;
        let page = self.core.timeline(session, room, 0, 3).ok()?;
        let contributions = self.core.contribution_settings(session).ok()?;
        let mut text = format!(
            "Session overview (read-only):\nTimeline total: {}",
            page.total_items
        );
        for row in page.items {
            let _ = write!(
                text,
                "\n{}: {:?} — {}",
                row.ordinal, row.kind, row.accessible_label
            );
        }
        for setting in contributions {
            let _ = write!(
                text,
                "\n{:?} enabled: {} — {}",
                setting.resource, setting.enabled, setting.explanation
            );
        }
        Some(text)
    }

    #[must_use]
    pub fn row(&self, epoch: u64, position: u32) -> Option<String> {
        if self.closed || self.timeline_epoch != epoch {
            return None;
        }
        let (session, room) = self.selected().ok()?;
        let page = self.core.timeline(session, room, position, 1).ok()?;
        page.items
            .first()
            .map(|row| format!("{}: {}", row.ordinal, row.accessible_label))
    }

    fn attachment_text((request, attachment): (RequestSnapshot, AttachmentView)) -> String {
        format!(
            "{:?}: {:?}\n{} — {:?}, {} bytes, {:?}",
            request.operation,
            request.status,
            attachment.display_name,
            attachment.media_type,
            attachment.declared_size_bytes,
            attachment.state
        )
    }

    fn selected_room_text(&self, rooms: Option<&core_api::RoomListView>) -> String {
        rooms
            .and_then(|r| r.rooms.iter().find(|r| Some(r.handle) == self.room))
            .map_or_else(String::new, |r| {
                format!("Selected room: {} ({})", r.title, r.unread_count)
            })
    }

    fn profile_text(profile: Option<core_api::ProfileView>) -> String {
        profile.map_or_else(
            || "No synthetic profile.".into(),
            |p| {
                format!(
                    "{:?} / approval: {:?}\n{}",
                    p.lock_state, p.second_device_approval, p.recovery_warning
                )
            },
        )
    }

    #[must_use]
    pub fn portal_call(&self) -> Option<SyntheticCallHandleV1> {
        self.call_view()?;
        self.call
    }

    fn call_view(&self) -> Option<SyntheticCallViewV1> {
        if self.closed {
            None
        } else {
            self.call
                .and_then(|call| self.core.synthetic_call_view(call).ok())
        }
    }

    pub fn view(&self) -> View {
        let profile = self.profile.and_then(|p| self.core.profile_view(p).ok());
        let unlocked = !self.closed
            && profile
                .as_ref()
                .is_some_and(|p| p.lock_state == LockStateView::Unlocked);
        let rooms = if unlocked {
            self.session.and_then(|s| self.core.rooms(s).ok())
        } else {
            None
        };
        let session_ready = rooms.is_some();
        let selected = rooms
            .as_ref()
            .is_some_and(|view| view.rooms.iter().any(|room| Some(room.handle) == self.room));
        let projected_request = if selected {
            self.attachment_projection().ok()
        } else {
            None
        };
        let request = projected_request.as_ref().map(|(snapshot, _)| *snapshot);
        // Re-read core authorization every time; no shell approval flag survives
        // a lock epoch. Locked output omits the pending action's route kind.
        let external = if self.closed {
            None
        } else {
            self.profile
                .zip(self.external_action)
                .and_then(|(profile, action)| self.core.pending_action_view(profile, action).ok())
        };
        View {
            call: self.call_view(),
            revision: self.revision,
            timeline_epoch: self.timeline_epoch,
            rows: if selected {
                SYNTHETIC_TIMELINE_ITEMS
            } else {
                0
            },
            profile_exists: profile.is_some(),
            unlocked,
            selected,
            attachment_target: if selected {
                Some(match self.attachment_target {
                    SyntheticAttachmentKind::ImageMetadata => 0,
                    SyntheticAttachmentKind::DocumentMetadata => 1,
                })
            } else {
                None
            },
            has_request: request.is_some(),
            closed: self.closed,
            pending: request.is_some_and(|r| matches!(r.status, RequestStatusView::Pending { .. })),
            retryable: request.is_some_and(|r| {
                matches!(
                    r.status,
                    RequestStatusView::Failed {
                        retryable: true,
                        ..
                    }
                )
            }),
            external_pending: external.is_some(),
            external_authorized: unlocked
                && external.is_some_and(|action| {
                    action.authorization == ExternalActionAuthorizationView::Authorized
                }),
            inbox: unlocked && self.inbox,
            profile: Self::profile_text(profile),
            community: rooms
                .as_ref()
                .map_or_else(String::new, |r| r.community_title.clone()),
            service: self.service_text(),
            overview: self.overview_text(rooms.as_ref()).unwrap_or_default(),
            selected_room: self.selected_room_text(rooms.as_ref()),
            rooms: rooms.map_or_else(Vec::new, |r| {
                r.rooms
                    .into_iter()
                    .map(|room| format!("{} ({})", room.title, room.unread_count))
                    .collect()
            }),
            status: self.status.clone(),
            detail: if session_ready {
                self.detail.clone()
            } else {
                String::new()
            },
            request: projected_request.map_or_else(String::new, Self::attachment_text),
            external: external.map_or_else(String::new, |action| {
                if unlocked {
                    format!(
                        "Simulated action: {:?} / {:?}",
                        action.kind, action.authorization
                    )
                } else {
                    "Pending simulated action; unlock and authorize before opening.".into()
                }
            }),
        }
    }
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "model_external_tests.rs"]
mod external_tests;

#[cfg(test)]
#[path = "model_attachment_tests.rs"]
mod attachment_tests;

#[cfg(test)]
#[path = "model_trace_tests.rs"]
mod trace_tests;

#[cfg(test)]
#[path = "model_diagnostics_tests.rs"]
mod diagnostics_tests;

#[cfg(test)]
#[path = "model_native_tests.rs"]
mod native_tests;
