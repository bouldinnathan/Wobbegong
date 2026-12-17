use std::collections::BTreeMap;

#[cfg(feature = "response-lifetime-evidence")]
mod response_v4;

use serde::Serialize;
use wobbegong_client_core_api::{
    ApiError, ApiVersion, AsyncFailureCode, AsyncOperation, AttachmentMediaType,
    AttachmentStateView, AttachmentView, CLIENT_CORE_API_VERSION, CancellationReason,
    ClientCoreApi, ComposerDraft, ComposerTemplate, ContributionResource, ErrorCode, ErrorDetail,
    LocalServiceStatusView, LockStateView, MAX_COMPOSER_ATTACHMENTS, MAX_SEARCH_RESULTS,
    MAX_TIMELINE_PAGE_ITEMS, MoratoriumKind, NegotiatedApi, ProfileHandle, ProfileView, RequestId,
    RequestSpec, RequestStatusView, RoomHandle, RoomListView, SYNTHETIC_TIMELINE_ITEMS,
    SecondDeviceApprovalView, SessionHandle, SyntheticAttachmentKind, SyntheticUnlockApproval,
    TimelineItemKind, TimelineItemView, UnreadStateView,
};

use crate::strict_json::{StrictValue, exact_keys, protocol_violation, take};
use crate::{
    HostError, HostErrorCode, MAX_FRAME_BYTES, MAX_INTEGER, PROTOCOL_ID, PROTOCOL_MAJOR,
    PROTOCOL_MINOR, PROTOCOL_V2_ID, PROTOCOL_V2_MAJOR, PROTOCOL_V2_MINOR, PROTOCOL_V3_ID,
    PROTOCOL_V3_MAJOR, PROTOCOL_V3_MINOR,
};

const RECOVERY_WARNING: &str = "Synthetic fixture only: no recovery secret exists or is accepted.";
const COMMUNITY_TITLE: &str = "Synthetic local community";
const ROOM_TITLES: [&str; 3] = [
    "Synthetic general",
    "Synthetic accessibility",
    "Synthetic diagnostics",
];
const ROOM_UNREAD_COUNTS: [u32; 3] = [5, 2, 0];
const TIMELINE_KINDS: [TimelineItemKind; 3] = [
    TimelineItemKind::Status,
    TimelineItemKind::Attachment,
    TimelineItemKind::RetryNotice,
];
const TIMELINE_KIND_NAMES: [&str; 3] = ["status", "attachment", "retry_notice"];
const TIMELINE_LABELS: [&str; 3] = [
    "Synthetic local status row",
    "Synthetic attachment metadata row",
    "Synthetic retry-path announcement row",
];
const CONTRIBUTION_RESOURCES: [ContributionResource; 3] = [
    ContributionResource::Storage,
    ContributionResource::Bandwidth,
    ContributionResource::Compute,
];
const CONTRIBUTION_RESOURCE_NAMES: [&str; 3] = ["storage", "bandwidth", "compute"];
const CONTRIBUTION_EXPLANATIONS: [&str; 3] = [
    "Storage contribution is explanatory only; no offer is created.",
    "Bandwidth contribution is explanatory only; no relay is opened.",
    "Compute contribution is explanatory only; no work is accepted.",
];
const TIMELINE_TOTAL: u32 = 10_000;
const ATTACHMENT_DEADLINE_WINDOW_MS: u64 = 100;

const ROOM_SELECTORS: [&str; 3] = [
    "synthetic-general",
    "synthetic-accessibility",
    "synthetic-diagnostics",
];

const _: () = assert!(TIMELINE_TOTAL == SYNTHETIC_TIMELINE_ITEMS);

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Protocol {
    V1,
    V2,
    V3,
    #[cfg(feature = "response-lifetime-evidence")]
    V4,
}

impl Protocol {
    const fn identifier(self) -> &'static str {
        match self {
            Self::V1 => PROTOCOL_ID,
            Self::V2 => PROTOCOL_V2_ID,
            Self::V3 => PROTOCOL_V3_ID,
            #[cfg(feature = "response-lifetime-evidence")]
            Self::V4 => crate::PROTOCOL_V4_ID,
        }
    }

    const fn major(self) -> u16 {
        match self {
            Self::V1 => PROTOCOL_MAJOR,
            Self::V2 => PROTOCOL_V2_MAJOR,
            Self::V3 => PROTOCOL_V3_MAJOR,
            #[cfg(feature = "response-lifetime-evidence")]
            Self::V4 => 4,
        }
    }

    const fn minor(self) -> u16 {
        match self {
            Self::V1 => PROTOCOL_MINOR,
            Self::V2 => PROTOCOL_V2_MINOR,
            Self::V3 => PROTOCOL_V3_MINOR,
            #[cfg(feature = "response-lifetime-evidence")]
            Self::V4 => 0,
        }
    }

    const fn is_v4(self) -> bool {
        self.major() == 4
    }
}

#[derive(Clone, Copy)]
enum RoomSelector {
    General,
    Accessibility,
    Diagnostics,
}

impl RoomSelector {
    const fn index(self) -> usize {
        match self {
            Self::General => 0,
            Self::Accessibility => 1,
            Self::Diagnostics => 2,
        }
    }

    const fn name(self) -> &'static str {
        ROOM_SELECTORS[self.index()]
    }
}

#[derive(Clone, Copy)]
enum SearchTerm {
    Status,
    Attachment,
    Retry,
}

impl SearchTerm {
    const fn name(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Attachment => "attachment",
            Self::Retry => "retry",
        }
    }

    const fn first_ordinal(self) -> u32 {
        match self {
            Self::Status => 0,
            Self::Attachment => 1,
            Self::Retry => 2,
        }
    }
}

#[derive(Clone, Copy)]
struct SelectedRoom {
    handle: RoomHandle,
    selector: RoomSelector,
}

#[derive(Clone, Copy)]
struct ActiveAttachment {
    request: RequestId,
    kind: SyntheticAttachmentKind,
    next_now_ms: u64,
}

#[derive(Clone, Copy)]
enum AttachmentCompletion {
    Succeed,
    RetryableFailure,
}

enum Operation {
    GetStatus,
    CreateProfile,
    ApproveSecondDevice,
    UnlockProfile,
    LockProfile,
    VerifyContributionDisabled(ContributionResource),
    SelectRoom(RoomSelector),
    TimelinePage {
        start: u32,
        count: u16,
    },
    SearchRoom {
        term: SearchTerm,
        maximum_results: u16,
    },
    MarkRoomRead,
    ComposerPreview {
        template: ComposerTemplate,
        attachments: Vec<SyntheticAttachmentKind>,
    },
    StartAttachment {
        kind: SyntheticAttachmentKind,
        completion: AttachmentCompletion,
    },
    GetAttachment,
    AdvanceAttachment,
    CancelAttachment,
    RetryAttachment,
    #[cfg(feature = "response-lifetime-evidence")]
    ResponseView(response_v4::ViewOperation),
}

struct Request {
    id: u64,
    operation: Operation,
    version_matches: bool,
}

#[derive(Serialize)]
struct Version {
    major: u16,
    minor: u16,
}

#[derive(Serialize)]
struct SuccessResponse<T> {
    ok: bool,
    protocol: &'static str,
    request_id: u64,
    result: T,
    version: Version,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: ResponseError,
    ok: bool,
    protocol: &'static str,
    request_id: u64,
    version: Version,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ResponseError {
    Plain {
        code: &'static str,
    },
    Moratorium {
        code: &'static str,
        moratorium: &'static str,
    },
}

#[derive(Serialize)]
struct StatusResult {
    status: StatusProjection,
}

#[derive(Clone, Copy, Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct StatusProjection {
    experimental_linux_spike: bool,
    local_only: bool,
    network_io_available: bool,
    platform_supported: bool,
    stable_projection: bool,
}

#[derive(Clone, Copy, Serialize)]
struct ProfileProjection {
    approval: &'static str,
    lock_state: &'static str,
    recovery_warning: &'static str,
}

#[derive(Serialize)]
struct LockedSnapshot {
    profile: ProfileProjection,
    status: StatusProjection,
}

#[derive(Serialize)]
struct UnlockedSnapshot {
    community_title: &'static str,
    contributions: Vec<ContributionProjection>,
    profile: ProfileProjection,
    rooms: Vec<RoomProjection>,
    status: StatusProjection,
    timeline: Vec<TimelineProjection>,
    timeline_total: u32,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Snapshot {
    Locked(LockedSnapshot),
    Unlocked(UnlockedSnapshot),
}

#[derive(Serialize)]
struct RoomProjection {
    title: &'static str,
    unread_count: u32,
}

#[derive(Serialize)]
struct TimelineProjection {
    accessible_label: &'static str,
    kind: &'static str,
    ordinal: u32,
}

#[derive(Serialize)]
struct ContributionProjection {
    enabled: bool,
    explanation: &'static str,
    resource: &'static str,
}

#[derive(Serialize)]
struct SelectedRoomResult {
    selected_room: SelectedRoomProjection,
}

#[derive(Serialize)]
struct SelectedRoomProjection {
    selector: &'static str,
    title: &'static str,
    unread_count: u32,
}

#[derive(Serialize)]
struct TimelinePageResult {
    page: TimelinePageProjection,
}

#[derive(Serialize)]
struct TimelinePageProjection {
    has_more: bool,
    items: Vec<TimelineProjection>,
    next_start: u32,
    total_items: u32,
}

#[derive(Serialize)]
struct SearchRoomResult {
    search: SearchProjection,
}

#[derive(Serialize)]
struct SearchProjection {
    items: Vec<TimelineProjection>,
    truncated: bool,
}

#[derive(Serialize)]
struct MarkRoomReadResult {
    unread: UnreadProjection,
}

#[derive(Serialize)]
struct UnreadProjection {
    rooms: Vec<UnreadRoomProjection>,
    total_unread: u32,
}

#[derive(Serialize)]
struct UnreadRoomProjection {
    selector: &'static str,
    unread_count: u32,
}

#[derive(Serialize)]
struct ComposerResult {
    composer: ComposerProjection,
}

#[derive(Serialize)]
struct ComposerProjection {
    attachments: Vec<AttachmentProjection>,
    room: &'static str,
    template: &'static str,
}

#[derive(Serialize)]
struct AttachmentResult {
    attachment: AttachmentProjection,
}

#[derive(Serialize)]
struct AttachmentProjection {
    declared_size_bytes: u64,
    display_name: &'static str,
    kind: &'static str,
    media_type: &'static str,
    state: AttachmentStateProjection,
}

#[derive(Serialize)]
#[serde(tag = "status")]
enum AttachmentStateProjection {
    #[serde(rename = "queued")]
    Queued,
    #[serde(rename = "in-progress")]
    InProgress { progress_basis_points: u16 },
    #[serde(rename = "ready")]
    Ready,
    #[serde(rename = "cancelled")]
    Cancelled { reason: &'static str },
    #[serde(rename = "failed")]
    Failed { code: &'static str, retryable: bool },
}

enum SelectedAccess {
    Ready(SessionHandle, SelectedRoom),
    Modeled(Vec<u8>),
}

/// Stateful, sequential implementation of one selected experimental stdio contract.
///
/// The core and every opaque capability remain private to this object. The
/// type has no transport, listener, filesystem, network, secret, or arbitrary
/// workload interface.
pub struct StdioHost {
    core: ClientCoreApi,
    negotiated: NegotiatedApi,
    protocol: Protocol,
    profile: Option<ProfileHandle>,
    session: Option<SessionHandle>,
    selected_room: Option<SelectedRoom>,
    active_attachment: Option<ActiveAttachment>,
    unread_counts: [u32; 3],
    next_request_id: Option<u64>,
    #[cfg(feature = "response-lifetime-evidence")]
    responses: response_v4::ResponseViews,
}

impl StdioHost {
    /// Initializes the version-1 projection and exactly negotiates the local synthetic core.
    ///
    /// # Errors
    ///
    /// Returns a fixed terminal initialization error if construction or exact
    /// API `1.0` negotiation fails.
    pub fn new() -> Result<Self, HostError> {
        Self::new_for_protocol(Protocol::V1)
    }

    /// Initializes the opt-in version-2 room-browsing projection.
    ///
    /// Version 2 retains the complete version-1 operation set and adds only
    /// closed synthetic room selection, paging, search, and mark-read
    /// operations. It is experimental and Linux-only; it is not a stable
    /// protocol or platform-support claim.
    ///
    /// # Errors
    ///
    /// Returns a fixed terminal initialization error if construction or exact
    /// core API `1.0` negotiation fails.
    pub fn new_v2() -> Result<Self, HostError> {
        Self::new_for_protocol(Protocol::V2)
    }

    /// Initializes the opt-in version-3 composer and attachment projection.
    ///
    /// Version 3 retains the complete version-1 and version-2 operation sets
    /// and adds only closed synthetic composer and metadata-only attachment
    /// lifecycle operations.
    ///
    /// # Errors
    ///
    /// Returns a fixed terminal initialization error if construction or exact
    /// core API `1.0` negotiation fails.
    pub fn new_v3() -> Result<Self, HostError> {
        Self::new_for_protocol(Protocol::V3)
    }

    /// Creates the feature-only v4 synthetic delayed-response projection.
    ///
    /// # Errors
    /// Returns fixed initialization or core-version negotiation failures.
    #[cfg(feature = "response-lifetime-evidence")]
    pub fn new_v4() -> Result<Self, HostError> {
        Self::new_for_protocol(Protocol::V4)
    }

    pub(crate) fn new_for_protocol(protocol: Protocol) -> Result<Self, HostError> {
        let core = ClientCoreApi::new()
            .map_err(|_| HostError::new(HostErrorCode::CoreInitializationFailed))?;
        let negotiated = core
            .negotiate(ApiVersion::new(
                CLIENT_CORE_API_VERSION.major(),
                CLIENT_CORE_API_VERSION.minor(),
            ))
            .map_err(|_| HostError::new(HostErrorCode::CoreInitializationFailed))?;
        Ok(Self {
            core,
            negotiated,
            protocol,
            profile: None,
            session: None,
            selected_room: None,
            active_attachment: None,
            unread_counts: ROOM_UNREAD_COUNTS,
            next_request_id: Some(1),
            #[cfg(feature = "response-lifetime-evidence")]
            responses: response_v4::ResponseViews::new(),
        })
    }

    /// Parses, validates, and dispatches one complete JSON payload for this host's mode.
    ///
    /// Valid modeled state errors produce a bounded error response. Invalid
    /// input, core drift, and an impossible contribution success are terminal.
    ///
    /// # Errors
    ///
    /// Returns a fixed terminal JSON, protocol, output-bound, core-invariant,
    /// or mandatory-moratorium error.
    pub fn handle_payload(&mut self, payload: &[u8]) -> Result<Vec<u8>, HostError> {
        #[cfg(feature = "response-lifetime-evidence")]
        if self.protocol.is_v4() && self.responses.is_closed() {
            return Err(protocol_violation());
        }
        let result = self.dispatch_payload(payload);
        #[cfg(feature = "response-lifetime-evidence")]
        if self.protocol.is_v4() {
            return self.finish_v4_response(result);
        }
        result
    }

    fn dispatch_payload(&mut self, payload: &[u8]) -> Result<Vec<u8>, HostError> {
        let request = self.parse_request(payload)?;
        if !request.version_matches {
            return serialize_error(
                self.protocol,
                request.id,
                ResponseError::plain("VersionMismatch"),
            );
        }
        #[cfg(feature = "response-lifetime-evidence")]
        if self.protocol.is_v4() && response_v4::invalidates(&request.operation) {
            self.responses.invalidate()?;
        }
        match request.operation {
            Operation::GetStatus => self.get_status(request.id),
            Operation::CreateProfile => self.create_profile(request.id),
            Operation::ApproveSecondDevice => self.approve_second_device(request.id),
            Operation::UnlockProfile => self.unlock_profile(request.id),
            Operation::LockProfile => self.lock_profile(request.id),
            Operation::VerifyContributionDisabled(resource) => {
                self.verify_contribution_disabled(request.id, resource)
            }
            Operation::SelectRoom(selector) => self.select_room(request.id, selector),
            Operation::TimelinePage { start, count } => {
                self.timeline_page(request.id, start, count)
            }
            Operation::SearchRoom {
                term,
                maximum_results,
            } => self.search_room(request.id, term, maximum_results),
            Operation::MarkRoomRead => self.mark_room_read(request.id),
            Operation::ComposerPreview {
                template,
                attachments,
            } => self.composer_preview(request.id, template, attachments),
            Operation::StartAttachment { kind, completion } => {
                self.start_attachment(request.id, kind, completion)
            }
            Operation::GetAttachment => self.get_attachment(request.id),
            Operation::AdvanceAttachment => self.advance_attachment(request.id),
            Operation::CancelAttachment => self.cancel_attachment(request.id),
            Operation::RetryAttachment => self.retry_attachment(request.id),
            #[cfg(feature = "response-lifetime-evidence")]
            Operation::ResponseView(operation) => self.response_view(request.id, operation),
        }
    }

    fn parse_request(&mut self, payload: &[u8]) -> Result<Request, HostError> {
        let mut object = crate::strict_json::parse_object(payload)?;
        exact_keys(
            &object,
            &[
                "arguments",
                "operation",
                "protocol",
                "request_id",
                "version",
            ],
        )?;
        let protocol = take(&mut object, "protocol")?.into_string()?;
        if protocol != self.protocol.identifier() {
            return Err(protocol_violation());
        }
        let request_id = take(&mut object, "request_id")?.into_integer()?;
        let expected = self.next_request_id.ok_or_else(protocol_violation)?;
        if request_id != expected || request_id > MAX_INTEGER {
            return Err(protocol_violation());
        }
        self.next_request_id = request_id
            .checked_add(1)
            .filter(|next| *next <= MAX_INTEGER);

        let mut version = take(&mut object, "version")?.into_object()?;
        exact_keys(&version, &["major", "minor"])?;
        let major = take(&mut version, "major")?.into_integer()?;
        let minor = take(&mut version, "minor")?.into_integer()?;
        let version_matches =
            major == u64::from(self.protocol.major()) && minor == u64::from(self.protocol.minor());

        let operation = take(&mut object, "operation")?.into_string()?;
        let arguments = take(&mut object, "arguments")?.into_object()?;
        let operation = parse_operation(self.protocol, &operation, arguments)?;
        Ok(Request {
            id: request_id,
            operation,
            version_matches,
        })
    }

    fn get_status(&self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let status = if let Some(session) = self.session {
            let view = self
                .core
                .local_service_status(session)
                .map_err(core_invariant)?;
            status_projection(view)?
        } else {
            frozen_status()
        };
        serialize_success(self.protocol, request_id, StatusResult { status })
    }

    fn create_profile(&mut self, request_id: u64) -> Result<Vec<u8>, HostError> {
        if self.profile.is_some() || self.session.is_some() {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("CapacityExceeded"),
            );
        }
        let profile_view = match self.core.create_synthetic_profile(self.negotiated) {
            Ok(view) => view,
            Err(error) => return Err(core_invariant(error)),
        };
        let profile = profile_view.handle;
        let session = self
            .core
            .open_session(self.negotiated, profile)
            .map_err(core_invariant)?;
        self.profile = Some(profile);
        self.session = Some(session);
        let snapshot = self.project_snapshot(&profile_view, session)?;
        serialize_success(self.protocol, request_id, snapshot)
    }

    fn approve_second_device(&mut self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let Some(profile) = self.profile else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("ApprovalRequired"),
            );
        };
        let current = self.core.profile_view(profile).map_err(core_invariant)?;
        if current.lock_state == LockStateView::Unlocked {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("AlreadyUnlocked"),
            );
        }
        let profile_view = match self.core.simulate_second_device_approval(profile) {
            Ok(view) => view,
            Err(error) => return Err(core_invariant(error)),
        };
        let session = self.session.ok_or_else(core_invariant_error)?;
        let snapshot = self.project_snapshot(&profile_view, session)?;
        serialize_success(self.protocol, request_id, snapshot)
    }

    fn unlock_profile(&mut self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let Some(profile) = self.profile else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("ApprovalRequired"),
            );
        };
        let profile_view = match self
            .core
            .unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
        {
            Ok(view) => view,
            Err(error) => {
                let code = match error.code() {
                    ErrorCode::ApprovalRequired => "ApprovalRequired",
                    ErrorCode::AlreadyUnlocked => "AlreadyUnlocked",
                    _ => return Err(core_invariant(error)),
                };
                return serialize_error(self.protocol, request_id, ResponseError::plain(code));
            }
        };
        self.selected_room = None;
        self.active_attachment = None;
        let session = self.session.ok_or_else(core_invariant_error)?;
        let snapshot = self.project_snapshot(&profile_view, session)?;
        serialize_success(self.protocol, request_id, snapshot)
    }

    fn lock_profile(&mut self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let Some(profile) = self.profile else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("AlreadyLocked"),
            );
        };
        let profile_view = match self.core.lock_profile(profile) {
            Ok(view) => view,
            Err(error) => {
                let code = match error.code() {
                    ErrorCode::AlreadyLocked => "AlreadyLocked",
                    _ => return Err(core_invariant(error)),
                };
                return serialize_error(self.protocol, request_id, ResponseError::plain(code));
            }
        };
        self.active_attachment = None;
        let session = self.session.ok_or_else(core_invariant_error)?;
        let snapshot = self.project_snapshot(&profile_view, session)?;
        serialize_success(self.protocol, request_id, snapshot)
    }

    fn verify_contribution_disabled(
        &self,
        request_id: u64,
        resource: ContributionResource,
    ) -> Result<Vec<u8>, HostError> {
        let Some(session) = self.session else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("ProfileLocked"),
            );
        };
        match self.core.request_contribution_activation(session, resource) {
            Ok(()) => Err(HostError::new(HostErrorCode::UnexpectedContributionSuccess)),
            Err(error)
                if error.code() == ErrorCode::MoratoriumActive
                    && error.detail()
                        == ErrorDetail::Moratorium {
                            kind: MoratoriumKind::Both,
                        } =>
            {
                serialize_error(self.protocol, request_id, ResponseError::moratorium())
            }
            Err(error) if error.code() == ErrorCode::ProfileLocked => serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("ProfileLocked"),
            ),
            Err(error) => Err(core_invariant(error)),
        }
    }

    fn select_room(
        &mut self,
        request_id: u64,
        selector: RoomSelector,
    ) -> Result<Vec<u8>, HostError> {
        let Some(session) = self.session else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("ProfileLocked"),
            );
        };
        let room_list = match self.core.rooms(session) {
            Ok(view) => view,
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        };
        validate_rooms(&room_list, self.unread_counts)?;
        let room = room_list
            .rooms
            .get(selector.index())
            .ok_or_else(core_invariant_error)?;
        self.selected_room = Some(SelectedRoom {
            handle: room.handle,
            selector,
        });
        if !matches!(self.protocol, Protocol::V1 | Protocol::V2) {
            self.active_attachment = None;
        }
        serialize_success(
            self.protocol,
            request_id,
            SelectedRoomResult {
                selected_room: SelectedRoomProjection {
                    selector: selector.name(),
                    title: ROOM_TITLES[selector.index()],
                    unread_count: room.unread_count,
                },
            },
        )
    }

    fn timeline_page(&self, request_id: u64, start: u32, count: u16) -> Result<Vec<u8>, HostError> {
        let Some(session) = self.session else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("ProfileLocked"),
            );
        };
        let room_list = match self.core.rooms(session) {
            Ok(view) => view,
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        };
        validate_rooms(&room_list, self.unread_counts)?;
        let Some(selected) = self.selected_room else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("RoomSelectionRequired"),
            );
        };
        if room_list.rooms[selected.selector.index()].handle != selected.handle {
            return Err(core_invariant_error());
        }
        let page = match self.core.timeline(session, selected.handle, start, count) {
            Ok(view) => view,
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        };
        let requested_end = start
            .checked_add(u32::from(count))
            .ok_or_else(core_invariant_error)?;
        let next_start = requested_end.min(TIMELINE_TOTAL);
        let has_more = next_start < TIMELINE_TOTAL;
        let expected_next = has_more.then_some(next_start);
        if page.total_items != TIMELINE_TOTAL || page.next_start != expected_next {
            return Err(core_invariant_error());
        }
        let expected_count =
            usize::try_from(next_start - start).map_err(|_| core_invariant_error())?;
        if page.items.len() != expected_count {
            return Err(core_invariant_error());
        }
        let items = project_timeline_items(&page.items, start)?;
        serialize_success(
            self.protocol,
            request_id,
            TimelinePageResult {
                page: TimelinePageProjection {
                    has_more,
                    items,
                    next_start,
                    total_items: TIMELINE_TOTAL,
                },
            },
        )
    }

    fn search_room(
        &self,
        request_id: u64,
        term: SearchTerm,
        maximum_results: u16,
    ) -> Result<Vec<u8>, HostError> {
        let Some(session) = self.session else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("ProfileLocked"),
            );
        };
        let room_list = match self.core.rooms(session) {
            Ok(view) => view,
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        };
        validate_rooms(&room_list, self.unread_counts)?;
        let Some(selected) = self.selected_room else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("RoomSelectionRequired"),
            );
        };
        if room_list.rooms[selected.selector.index()].handle != selected.handle {
            return Err(core_invariant_error());
        }
        let search = match self.core.search(
            session,
            selected.handle,
            term.name().as_bytes(),
            maximum_results,
        ) {
            Ok(view) => view,
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        };
        if search.items.len() != usize::from(maximum_results) || !search.truncated {
            return Err(core_invariant_error());
        }
        let mut expected_ordinal = term.first_ordinal();
        let mut items = Vec::with_capacity(search.items.len());
        for item in &search.items {
            items.push(project_timeline_item(item, expected_ordinal)?);
            expected_ordinal = expected_ordinal
                .checked_add(3)
                .ok_or_else(core_invariant_error)?;
        }
        serialize_success(
            self.protocol,
            request_id,
            SearchRoomResult {
                search: SearchProjection {
                    items,
                    truncated: true,
                },
            },
        )
    }

    fn mark_room_read(&mut self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let Some(session) = self.session else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("ProfileLocked"),
            );
        };
        let room_list_before = match self.core.rooms(session) {
            Ok(view) => view,
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        };
        validate_rooms(&room_list_before, self.unread_counts)?;
        let Some(selected) = self.selected_room else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("RoomSelectionRequired"),
            );
        };
        if room_list_before.rooms[selected.selector.index()].handle != selected.handle {
            return Err(core_invariant_error());
        }
        let unread = match self.core.mark_room_read(session, selected.handle) {
            Ok(view) => view,
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        };
        let mut expected_counts = self.unread_counts;
        expected_counts[selected.selector.index()] = 0;
        let room_list = self.core.rooms(session).map_err(core_invariant)?;
        validate_rooms(&room_list, expected_counts)?;
        validate_unread(&unread, &room_list, expected_counts)?;
        self.unread_counts = expected_counts;
        let rooms = ROOM_SELECTORS
            .iter()
            .zip(expected_counts)
            .map(|(selector, unread_count)| UnreadRoomProjection {
                selector,
                unread_count,
            })
            .collect();
        serialize_success(
            self.protocol,
            request_id,
            MarkRoomReadResult {
                unread: UnreadProjection {
                    rooms,
                    total_unread: expected_counts.into_iter().sum(),
                },
            },
        )
    }

    fn selected_access(&self, request_id: u64) -> Result<SelectedAccess, HostError> {
        let Some(session) = self.session else {
            return Ok(SelectedAccess::Modeled(serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("ProfileLocked"),
            )?));
        };
        let room_list = match self.core.rooms(session) {
            Ok(view) => view,
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return Ok(SelectedAccess::Modeled(serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                )?));
            }
            Err(error) => return Err(core_invariant(error)),
        };
        validate_rooms(&room_list, self.unread_counts)?;
        let Some(selected) = self.selected_room else {
            return Ok(SelectedAccess::Modeled(serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("RoomSelectionRequired"),
            )?));
        };
        if room_list.rooms[selected.selector.index()].handle != selected.handle {
            return Err(core_invariant_error());
        }
        Ok(SelectedAccess::Ready(session, selected))
    }

    fn composer_preview(
        &self,
        request_id: u64,
        template: ComposerTemplate,
        attachments: Vec<SyntheticAttachmentKind>,
    ) -> Result<Vec<u8>, HostError> {
        let (session, selected) = match self.selected_access(request_id)? {
            SelectedAccess::Ready(session, selected) => (session, selected),
            SelectedAccess::Modeled(response) => return Ok(response),
        };
        let draft = ComposerDraft::new(template, attachments.clone()).map_err(core_invariant)?;
        let view = match self.core.composer_preview(session, selected.handle, &draft) {
            Ok(view) => view,
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        };
        if view.room != selected.handle
            || view.template != template
            || view.attachments.len() != attachments.len()
        {
            return Err(core_invariant_error());
        }
        let mut projected = Vec::with_capacity(view.attachments.len());
        for (attachment, expected_kind) in view.attachments.iter().zip(attachments) {
            if attachment.kind != expected_kind || attachment.state != AttachmentStateView::Queued {
                return Err(core_invariant_error());
            }
            projected.push(project_attachment(attachment)?);
        }
        serialize_success(
            self.protocol,
            request_id,
            ComposerResult {
                composer: ComposerProjection {
                    attachments: projected,
                    room: selected.selector.name(),
                    template: composer_template_name(template),
                },
            },
        )
    }

    fn start_attachment(
        &mut self,
        request_id: u64,
        kind: SyntheticAttachmentKind,
        completion: AttachmentCompletion,
    ) -> Result<Vec<u8>, HostError> {
        let session = match self.selected_access(request_id)? {
            SelectedAccess::Ready(session, _) => session,
            SelectedAccess::Modeled(response) => return Ok(response),
        };
        if let Some(active) = self.active_attachment {
            let current = self
                .core
                .request_snapshot(session, active.request)
                .map_err(core_invariant)?;
            if matches!(current.status, RequestStatusView::Pending { .. }) {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("AttachmentRequestPending"),
                );
            }
        }
        let operation = AsyncOperation::Attachment(kind);
        let spec = match completion {
            AttachmentCompletion::Succeed => RequestSpec::successful(operation),
            AttachmentCompletion::RetryableFailure => RequestSpec::retryable_failure(operation),
        };
        let now_ms = self.attachment_now(request_id, 0);
        let deadline_ms = now_ms
            .checked_add(ATTACHMENT_DEADLINE_WINDOW_MS)
            .ok_or_else(core_invariant_error)?;
        let started = match self.core.start_request(session, spec, now_ms, deadline_ms) {
            Ok(snapshot) => snapshot,
            Err(error) if error.code() == ErrorCode::LimitExceeded => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("CapacityExceeded"),
                );
            }
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        };
        let active = ActiveAttachment {
            request: started.id,
            kind,
            next_now_ms: now_ms.checked_add(1).ok_or_else(core_invariant_error)?,
        };
        self.active_attachment = Some(active);
        self.serialize_active_attachment(request_id, session, active)
    }

    fn get_attachment(&self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let session = match self.selected_access(request_id)? {
            SelectedAccess::Ready(session, _) => session,
            SelectedAccess::Modeled(response) => return Ok(response),
        };
        let Some(active) = self.active_attachment else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("AttachmentRequestRequired"),
            );
        };
        self.serialize_active_attachment(request_id, session, active)
    }

    fn advance_attachment(&mut self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let session = match self.selected_access(request_id)? {
            SelectedAccess::Ready(session, _) => session,
            SelectedAccess::Modeled(response) => return Ok(response),
        };
        let Some(active) = self.active_attachment else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("AttachmentRequestRequired"),
            );
        };
        let now_ms = self.attachment_now(request_id, active.next_now_ms);
        let next_now_ms = now_ms.checked_add(1).ok_or_else(core_invariant_error)?;
        match self.core.advance_request(session, active.request, now_ms) {
            Ok(_) => {}
            Err(error) if error.code() == ErrorCode::DuplicateTerminalResult => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("DuplicateTerminalResult"),
                );
            }
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        }
        let advanced = ActiveAttachment {
            next_now_ms,
            ..active
        };
        self.active_attachment = Some(advanced);
        self.serialize_active_attachment(request_id, session, advanced)
    }

    fn cancel_attachment(&mut self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let session = match self.selected_access(request_id)? {
            SelectedAccess::Ready(session, _) => session,
            SelectedAccess::Modeled(response) => return Ok(response),
        };
        let Some(active) = self.active_attachment else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("AttachmentRequestRequired"),
            );
        };
        let now_ms = self.attachment_now(request_id, active.next_now_ms);
        let next_now_ms = now_ms.checked_add(1).ok_or_else(core_invariant_error)?;
        match self.core.cancel_request(session, active.request, now_ms) {
            Ok(_) => {}
            Err(error) if error.code() == ErrorCode::DuplicateTerminalResult => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("DuplicateTerminalResult"),
                );
            }
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        }
        let cancelled = ActiveAttachment {
            next_now_ms,
            ..active
        };
        self.active_attachment = Some(cancelled);
        self.serialize_active_attachment(request_id, session, cancelled)
    }

    fn retry_attachment(&mut self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let session = match self.selected_access(request_id)? {
            SelectedAccess::Ready(session, _) => session,
            SelectedAccess::Modeled(response) => return Ok(response),
        };
        let Some(active) = self.active_attachment else {
            return serialize_error(
                self.protocol,
                request_id,
                ResponseError::plain("AttachmentRequestRequired"),
            );
        };
        let now_ms = self.attachment_now(request_id, active.next_now_ms);
        let deadline_ms = now_ms
            .checked_add(ATTACHMENT_DEADLINE_WINDOW_MS)
            .ok_or_else(core_invariant_error)?;
        let retried = match self
            .core
            .retry_request(session, active.request, now_ms, deadline_ms)
        {
            Ok(snapshot) => snapshot,
            Err(error) if error.code() == ErrorCode::RequestNotRetryable => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("RequestNotRetryable"),
                );
            }
            Err(error) if error.code() == ErrorCode::LimitExceeded => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("CapacityExceeded"),
                );
            }
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return serialize_error(
                    self.protocol,
                    request_id,
                    ResponseError::plain("ProfileLocked"),
                );
            }
            Err(error) => return Err(core_invariant(error)),
        };
        let next_now_ms = now_ms.checked_add(1).ok_or_else(core_invariant_error)?;
        let retried = ActiveAttachment {
            request: retried.id,
            kind: active.kind,
            next_now_ms,
        };
        self.active_attachment = Some(retried);
        self.serialize_active_attachment(request_id, session, retried)
    }

    // V4's deterministic fixture clock is one unit per valid request envelope,
    // not elapsed wall time. Earlier versions retain their exact old clock.
    fn attachment_now(&self, request_id: u64, legacy_now: u64) -> u64 {
        if self.protocol.is_v4() {
            request_id
        } else {
            legacy_now
        }
    }

    fn serialize_active_attachment(
        &self,
        request_id: u64,
        session: SessionHandle,
        active: ActiveAttachment,
    ) -> Result<Vec<u8>, HostError> {
        let view = self
            .core
            .attachment_request_view(session, active.request, active.kind)
            .map_err(core_invariant)?;
        serialize_success(
            self.protocol,
            request_id,
            AttachmentResult {
                attachment: project_attachment(&view)?,
            },
        )
    }

    fn project_snapshot(
        &self,
        profile_view: &ProfileView,
        session: SessionHandle,
    ) -> Result<Snapshot, HostError> {
        let profile = profile_projection(profile_view)?;
        let status = status_projection(
            self.core
                .local_service_status(session)
                .map_err(core_invariant)?,
        )?;
        if profile_view.lock_state == LockStateView::Locked {
            return Ok(Snapshot::Locked(LockedSnapshot { profile, status }));
        }
        if profile_view.second_device_approval != SecondDeviceApprovalView::Approved {
            return Err(core_invariant_error());
        }

        let room_view = self.core.rooms(session).map_err(core_invariant)?;
        validate_rooms(&room_view, self.unread_counts)?;
        let mut rooms = Vec::with_capacity(ROOM_TITLES.len());
        for (index, room) in room_view.rooms.iter().enumerate() {
            rooms.push(RoomProjection {
                title: ROOM_TITLES[index],
                unread_count: room.unread_count,
            });
        }

        let first_room = room_view
            .rooms
            .first()
            .ok_or_else(core_invariant_error)?
            .handle;
        let timeline_view = self
            .core
            .timeline(session, first_room, 0, 3)
            .map_err(core_invariant)?;
        if timeline_view.items.len() != TIMELINE_KINDS.len()
            || timeline_view.total_items != TIMELINE_TOTAL
            || timeline_view.next_start != Some(3)
        {
            return Err(core_invariant_error());
        }
        let timeline = project_timeline_items(&timeline_view.items, 0)?;

        let contribution_view = self
            .core
            .contribution_settings(session)
            .map_err(core_invariant)?;
        if contribution_view.len() != CONTRIBUTION_RESOURCES.len() {
            return Err(core_invariant_error());
        }
        let mut contributions = Vec::with_capacity(CONTRIBUTION_RESOURCES.len());
        for (index, setting) in contribution_view.iter().enumerate() {
            if setting.resource != CONTRIBUTION_RESOURCES[index]
                || setting.enabled
                || setting.explanation != CONTRIBUTION_EXPLANATIONS[index]
            {
                return Err(core_invariant_error());
            }
            contributions.push(ContributionProjection {
                enabled: false,
                explanation: CONTRIBUTION_EXPLANATIONS[index],
                resource: CONTRIBUTION_RESOURCE_NAMES[index],
            });
        }

        Ok(Snapshot::Unlocked(UnlockedSnapshot {
            community_title: COMMUNITY_TITLE,
            contributions,
            profile,
            rooms,
            status,
            timeline,
            timeline_total: TIMELINE_TOTAL,
        }))
    }
}

impl ResponseError {
    const fn plain(code: &'static str) -> Self {
        Self::Plain { code }
    }

    const fn moratorium() -> Self {
        Self::Moratorium {
            code: "MoratoriumActive",
            moratorium: "both",
        }
    }
}

const fn composer_template_name(template: ComposerTemplate) -> &'static str {
    match template {
        ComposerTemplate::StatusCheck => "status-check",
        ComposerTemplate::AccessibilityCheck => "accessibility-check",
        ComposerTemplate::RetryPathCheck => "retry-path-check",
    }
}

fn project_attachment(view: &AttachmentView) -> Result<AttachmentProjection, HostError> {
    let (kind, display_name, expected_media_type, media_type, declared_size_bytes) = match view.kind
    {
        SyntheticAttachmentKind::ImageMetadata => (
            "synthetic-image-metadata",
            "synthetic-image-metadata.bin",
            AttachmentMediaType::Image,
            "image",
            32_768,
        ),
        SyntheticAttachmentKind::DocumentMetadata => (
            "synthetic-document-metadata",
            "synthetic-document-metadata.bin",
            AttachmentMediaType::Document,
            "document",
            65_536,
        ),
    };
    if view.display_name != display_name
        || view.media_type != expected_media_type
        || view.declared_size_bytes != declared_size_bytes
    {
        return Err(core_invariant_error());
    }
    let state = match view.state {
        AttachmentStateView::Queued => AttachmentStateProjection::Queued,
        AttachmentStateView::InProgress { progress } => {
            let progress_basis_points = progress.get();
            if !matches!(progress_basis_points, 2_500 | 5_000 | 7_500) {
                return Err(core_invariant_error());
            }
            AttachmentStateProjection::InProgress {
                progress_basis_points,
            }
        }
        AttachmentStateView::Ready => AttachmentStateProjection::Ready,
        AttachmentStateView::Cancelled {
            reason: CancellationReason::User,
        } => AttachmentStateProjection::Cancelled { reason: "user" },
        AttachmentStateView::Failed { code, retryable } => {
            let code = match code {
                AsyncFailureCode::SyntheticTransient => "synthetic-transient",
                AsyncFailureCode::DeadlineExpired => "deadline-expired",
            };
            AttachmentStateProjection::Failed { code, retryable }
        }
    };
    Ok(AttachmentProjection {
        declared_size_bytes,
        display_name,
        kind,
        media_type,
        state,
    })
}

fn parse_composer_template(value: &str) -> Result<ComposerTemplate, HostError> {
    match value {
        "status-check" => Ok(ComposerTemplate::StatusCheck),
        "accessibility-check" => Ok(ComposerTemplate::AccessibilityCheck),
        "retry-path-check" => Ok(ComposerTemplate::RetryPathCheck),
        _ => Err(protocol_violation()),
    }
}

fn parse_attachment_kind(value: &str) -> Result<SyntheticAttachmentKind, HostError> {
    match value {
        "synthetic-image-metadata" => Ok(SyntheticAttachmentKind::ImageMetadata),
        "synthetic-document-metadata" => Ok(SyntheticAttachmentKind::DocumentMetadata),
        _ => Err(protocol_violation()),
    }
}

fn parse_operation(
    protocol: Protocol,
    operation: &str,
    mut arguments: BTreeMap<String, StrictValue>,
) -> Result<Operation, HostError> {
    match operation {
        "get_status" => {
            exact_keys(&arguments, &[])?;
            Ok(Operation::GetStatus)
        }
        "create_profile" => {
            exact_keys(&arguments, &[])?;
            Ok(Operation::CreateProfile)
        }
        "approve_second_device" => {
            exact_keys(&arguments, &[])?;
            Ok(Operation::ApproveSecondDevice)
        }
        "unlock_profile" => {
            exact_keys(&arguments, &[])?;
            Ok(Operation::UnlockProfile)
        }
        "lock_profile" => {
            exact_keys(&arguments, &[])?;
            Ok(Operation::LockProfile)
        }
        "verify_contribution_disabled" => {
            exact_keys(&arguments, &["resource"])?;
            let resource = take(&mut arguments, "resource")?.into_string()?;
            let resource = match resource.as_str() {
                "storage" => ContributionResource::Storage,
                "bandwidth" => ContributionResource::Bandwidth,
                "compute" => ContributionResource::Compute,
                _ => return Err(protocol_violation()),
            };
            Ok(Operation::VerifyContributionDisabled(resource))
        }
        "select_room" if protocol != Protocol::V1 => {
            exact_keys(&arguments, &["room"])?;
            let room = take(&mut arguments, "room")?.into_string()?;
            let selector = match room.as_str() {
                "synthetic-general" => RoomSelector::General,
                "synthetic-accessibility" => RoomSelector::Accessibility,
                "synthetic-diagnostics" => RoomSelector::Diagnostics,
                _ => return Err(protocol_violation()),
            };
            Ok(Operation::SelectRoom(selector))
        }
        "timeline_page" if protocol != Protocol::V1 => {
            exact_keys(&arguments, &["count", "start"])?;
            let count = take(&mut arguments, "count")?.into_integer()?;
            let start = take(&mut arguments, "start")?.into_integer()?;
            let count = u16::try_from(count).map_err(|_| protocol_violation())?;
            let start = u32::try_from(start).map_err(|_| protocol_violation())?;
            if count == 0 || count > MAX_TIMELINE_PAGE_ITEMS || start >= TIMELINE_TOTAL {
                return Err(protocol_violation());
            }
            Ok(Operation::TimelinePage { start, count })
        }
        "search_room" if protocol != Protocol::V1 => {
            exact_keys(&arguments, &["maximum_results", "term"])?;
            let maximum_results = take(&mut arguments, "maximum_results")?.into_integer()?;
            let term = take(&mut arguments, "term")?.into_string()?;
            let maximum_results =
                u16::try_from(maximum_results).map_err(|_| protocol_violation())?;
            if maximum_results == 0 || maximum_results > MAX_SEARCH_RESULTS {
                return Err(protocol_violation());
            }
            let term = match term.as_str() {
                "status" => SearchTerm::Status,
                "attachment" => SearchTerm::Attachment,
                "retry" => SearchTerm::Retry,
                _ => return Err(protocol_violation()),
            };
            Ok(Operation::SearchRoom {
                term,
                maximum_results,
            })
        }
        "mark_room_read" if protocol != Protocol::V1 => {
            exact_keys(&arguments, &[])?;
            Ok(Operation::MarkRoomRead)
        }
        #[cfg(feature = "response-lifetime-evidence")]
        _ if protocol.is_v4() && response_v4::is_view_operation(operation) => {
            response_v4::parse(operation, arguments).map(Operation::ResponseView)
        }
        _ if !matches!(protocol, Protocol::V1 | Protocol::V2) => {
            parse_v3_operation(operation, arguments)
        }
        _ => Err(protocol_violation()),
    }
}

fn parse_v3_operation(
    operation: &str,
    mut arguments: BTreeMap<String, StrictValue>,
) -> Result<Operation, HostError> {
    match operation {
        "composer_preview" => {
            exact_keys(&arguments, &["attachments", "template"])?;
            let attachments = take(&mut arguments, "attachments")?.into_array()?;
            if attachments.len() > MAX_COMPOSER_ATTACHMENTS {
                return Err(protocol_violation());
            }
            let attachments = attachments
                .into_iter()
                .map(|value| {
                    let value = value.into_string()?;
                    parse_attachment_kind(&value)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let template = take(&mut arguments, "template")?.into_string()?;
            let template = parse_composer_template(&template)?;
            Ok(Operation::ComposerPreview {
                template,
                attachments,
            })
        }
        "start_attachment" => {
            exact_keys(&arguments, &["attachment", "completion"])?;
            let kind = take(&mut arguments, "attachment")?.into_string()?;
            let kind = parse_attachment_kind(&kind)?;
            let completion = take(&mut arguments, "completion")?.into_string()?;
            let completion = match completion.as_str() {
                "succeed" => AttachmentCompletion::Succeed,
                "retryable-failure" => AttachmentCompletion::RetryableFailure,
                _ => return Err(protocol_violation()),
            };
            Ok(Operation::StartAttachment { kind, completion })
        }
        "get_attachment" => {
            exact_keys(&arguments, &[])?;
            Ok(Operation::GetAttachment)
        }
        "advance_attachment" => {
            exact_keys(&arguments, &[])?;
            Ok(Operation::AdvanceAttachment)
        }
        "cancel_attachment" => {
            exact_keys(&arguments, &[])?;
            Ok(Operation::CancelAttachment)
        }
        "retry_attachment" => {
            exact_keys(&arguments, &[])?;
            Ok(Operation::RetryAttachment)
        }
        _ => Err(protocol_violation()),
    }
}

fn validate_rooms(view: &RoomListView, expected_unread: [u32; 3]) -> Result<(), HostError> {
    if view.community_title != COMMUNITY_TITLE || view.rooms.len() != ROOM_TITLES.len() {
        return Err(core_invariant_error());
    }
    for (index, room) in view.rooms.iter().enumerate() {
        if room.title != ROOM_TITLES[index] || room.unread_count != expected_unread[index] {
            return Err(core_invariant_error());
        }
    }
    Ok(())
}

fn validate_unread(
    unread: &UnreadStateView,
    rooms: &RoomListView,
    expected_counts: [u32; 3],
) -> Result<(), HostError> {
    let expected_total: u32 = expected_counts.into_iter().sum();
    if unread.rooms.len() != ROOM_TITLES.len() || unread.total_unread != expected_total {
        return Err(core_invariant_error());
    }
    for (index, room) in unread.rooms.iter().enumerate() {
        if room.room != rooms.rooms[index].handle || room.unread_count != expected_counts[index] {
            return Err(core_invariant_error());
        }
    }
    Ok(())
}

fn project_timeline_items(
    items: &[TimelineItemView],
    start: u32,
) -> Result<Vec<TimelineProjection>, HostError> {
    let mut projections = Vec::with_capacity(items.len());
    for (offset, item) in items.iter().enumerate() {
        let offset = u32::try_from(offset).map_err(|_| core_invariant_error())?;
        let ordinal = start.checked_add(offset).ok_or_else(core_invariant_error)?;
        projections.push(project_timeline_item(item, ordinal)?);
    }
    Ok(projections)
}

fn project_timeline_item(
    item: &TimelineItemView,
    expected_ordinal: u32,
) -> Result<TimelineProjection, HostError> {
    let index = usize::try_from(expected_ordinal % 3).map_err(|_| core_invariant_error())?;
    if item.ordinal != expected_ordinal
        || item.kind != TIMELINE_KINDS[index]
        || item.accessible_label != TIMELINE_LABELS[index]
    {
        return Err(core_invariant_error());
    }
    Ok(TimelineProjection {
        accessible_label: TIMELINE_LABELS[index],
        kind: TIMELINE_KIND_NAMES[index],
        ordinal: expected_ordinal,
    })
}

fn frozen_status() -> StatusProjection {
    StatusProjection {
        experimental_linux_spike: true,
        local_only: true,
        network_io_available: false,
        platform_supported: false,
        stable_projection: false,
    }
}

fn status_projection(view: LocalServiceStatusView) -> Result<StatusProjection, HostError> {
    let expected = frozen_status();
    if view.experimental_linux_spike != expected.experimental_linux_spike
        || view.local_only != expected.local_only
        || view.network_io_available != expected.network_io_available
        || view.platform_supported != expected.platform_supported
        || view.stable_projection != expected.stable_projection
    {
        return Err(core_invariant_error());
    }
    Ok(expected)
}

fn profile_projection(view: &ProfileView) -> Result<ProfileProjection, HostError> {
    if view.recovery_warning != RECOVERY_WARNING {
        return Err(core_invariant_error());
    }
    let lock_state = match view.lock_state {
        LockStateView::Locked => "locked",
        LockStateView::Unlocked => "unlocked",
    };
    let approval = match view.second_device_approval {
        SecondDeviceApprovalView::Pending => "pending",
        SecondDeviceApprovalView::Approved => "approved",
    };
    Ok(ProfileProjection {
        approval,
        lock_state,
        recovery_warning: RECOVERY_WARNING,
    })
}

fn serialize_success<T: Serialize>(
    protocol: Protocol,
    request_id: u64,
    result: T,
) -> Result<Vec<u8>, HostError> {
    serialize(&SuccessResponse {
        ok: true,
        protocol: protocol.identifier(),
        request_id,
        result,
        version: Version {
            major: protocol.major(),
            minor: protocol.minor(),
        },
    })
}

fn serialize_error(
    protocol: Protocol,
    request_id: u64,
    error: ResponseError,
) -> Result<Vec<u8>, HostError> {
    serialize(&ErrorResponse {
        error,
        ok: false,
        protocol: protocol.identifier(),
        request_id,
        version: Version {
            major: protocol.major(),
            minor: protocol.minor(),
        },
    })
}

fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>, HostError> {
    let payload = serde_json::to_vec(value).map_err(|_| core_invariant_error())?;
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(HostError::new(HostErrorCode::OutputLimitExceeded));
    }
    Ok(payload)
}

fn core_invariant(_error: ApiError) -> HostError {
    core_invariant_error()
}

const fn core_invariant_error() -> HostError {
    HostError::new(HostErrorCode::CoreInvariantViolation)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::StdioHost;
    use crate::{HostErrorCode, PROTOCOL_ID, PROTOCOL_V2_ID, PROTOCOL_V3_ID};

    fn request(request_id: u64, operation: &str, arguments: &Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "arguments": arguments,
            "operation": operation,
            "protocol": PROTOCOL_ID,
            "request_id": request_id,
            "version": {"major": 1, "minor": 0}
        }))
        .expect("fixture serializes")
    }

    fn dispatch(host: &mut StdioHost, request_id: u64, operation: &str) -> Value {
        serde_json::from_slice(
            &host
                .handle_payload(&request(request_id, operation, &json!({})))
                .expect("request succeeds or produces modeled error"),
        )
        .expect("response is JSON")
    }

    fn v2_request(request_id: u64, operation: &str, arguments: &Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "arguments": arguments,
            "operation": operation,
            "protocol": PROTOCOL_V2_ID,
            "request_id": request_id,
            "version": {"major": 2, "minor": 0}
        }))
        .expect("fixture serializes")
    }

    fn v2_dispatch(
        host: &mut StdioHost,
        request_id: u64,
        operation: &str,
        arguments: &Value,
    ) -> Value {
        serde_json::from_slice(
            &host
                .handle_payload(&v2_request(request_id, operation, arguments))
                .expect("request succeeds or produces modeled error"),
        )
        .expect("response is JSON")
    }

    fn v3_request(request_id: u64, operation: &str, arguments: &Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "arguments": arguments,
            "operation": operation,
            "protocol": PROTOCOL_V3_ID,
            "request_id": request_id,
            "version": {"major": 3, "minor": 0}
        }))
        .expect("fixture serializes")
    }

    fn v3_dispatch(
        host: &mut StdioHost,
        request_id: u64,
        operation: &str,
        arguments: &Value,
    ) -> Value {
        serde_json::from_slice(
            &host
                .handle_payload(&v3_request(request_id, operation, arguments))
                .expect("request succeeds or produces modeled error"),
        )
        .expect("response is JSON")
    }

    #[test]
    fn request_ids_start_at_one_and_strictly_increment() {
        for first in [0, 2] {
            let error = StdioHost::new()
                .expect("host initializes")
                .handle_payload(&request(first, "get_status", &json!({})))
                .expect_err("wrong first identifier is terminal");
            assert_eq!(error.code(), HostErrorCode::ProtocolViolation);
        }
        let mut host = StdioHost::new().expect("host initializes");
        assert_eq!(dispatch(&mut host, 1, "get_status")["ok"], true);
        let error = host
            .handle_payload(&request(3, "get_status", &json!({})))
            .expect_err("skipped identifier is terminal");
        assert_eq!(error.code(), HostErrorCode::ProtocolViolation);
    }

    #[test]
    fn unknown_keys_operations_and_argument_shapes_are_terminal() {
        let cases = [
            br#"{"arguments":{},"operation":"get_status","protocol":"org.wobbegong.client-core-stdio/v1","request_id":1,"version":{"major":1,"minor":0},"extra":true}"#.as_slice(),
            &request(1, "unknown", &json!({})),
            &request(1, "get_status", &json!({"extra": true})),
            &request(
                1,
                "verify_contribution_disabled",
                &json!({"resource": "memory"}),
            ),
        ];
        for payload in cases {
            let error = StdioHost::new()
                .expect("host initializes")
                .handle_payload(payload)
                .expect_err("unknown shape is terminal");
            assert!(matches!(
                error.code(),
                HostErrorCode::InvalidJson | HostErrorCode::ProtocolViolation
            ));
        }
    }

    #[test]
    fn exact_state_order_and_locked_redaction_are_projected() {
        let mut host = StdioHost::new().expect("host initializes");
        let status = dispatch(&mut host, 1, "get_status");
        assert_eq!(
            status["result"],
            json!({"status": {
                "experimental_linux_spike": true,
                "local_only": true,
                "network_io_available": false,
                "platform_supported": false,
                "stable_projection": false
            }})
        );

        let created = dispatch(&mut host, 2, "create_profile");
        assert_eq!(
            created["result"].as_object().map(serde_json::Map::len),
            Some(2)
        );
        assert_eq!(created["result"]["profile"]["lock_state"], "locked");
        assert_eq!(created["result"]["profile"]["approval"], "pending");

        let early = dispatch(&mut host, 3, "unlock_profile");
        assert_eq!(early["error"], json!({"code": "ApprovalRequired"}));

        let approved = dispatch(&mut host, 4, "approve_second_device");
        assert_eq!(approved["result"]["profile"]["approval"], "approved");
        assert_eq!(
            approved["result"].as_object().map(serde_json::Map::len),
            Some(2)
        );

        let unlocked = dispatch(&mut host, 5, "unlock_profile");
        assert_eq!(
            unlocked["result"]["community_title"],
            "Synthetic local community"
        );
        assert_eq!(unlocked["result"]["timeline_total"], 10_000);
        assert_eq!(
            unlocked["result"]["rooms"],
            json!([
                {"title": "Synthetic general", "unread_count": 5},
                {"title": "Synthetic accessibility", "unread_count": 2},
                {"title": "Synthetic diagnostics", "unread_count": 0}
            ])
        );
        assert_eq!(
            unlocked["result"]["timeline"],
            json!([
                {"accessible_label": "Synthetic local status row", "kind": "status", "ordinal": 0},
                {"accessible_label": "Synthetic attachment metadata row", "kind": "attachment", "ordinal": 1},
                {"accessible_label": "Synthetic retry-path announcement row", "kind": "retry_notice", "ordinal": 2}
            ])
        );
        assert_eq!(
            unlocked["result"]["contributions"],
            json!([
                {"enabled": false, "explanation": "Storage contribution is explanatory only; no offer is created.", "resource": "storage"},
                {"enabled": false, "explanation": "Bandwidth contribution is explanatory only; no relay is opened.", "resource": "bandwidth"},
                {"enabled": false, "explanation": "Compute contribution is explanatory only; no work is accepted.", "resource": "compute"}
            ])
        );

        let locked = dispatch(&mut host, 6, "lock_profile");
        assert_eq!(
            locked["result"].as_object().map(serde_json::Map::len),
            Some(2)
        );
        assert!(locked["result"].get("rooms").is_none());
        assert!(locked["result"].get("timeline").is_none());
        assert!(locked["result"].get("contributions").is_none());
    }

    #[test]
    fn modeled_state_errors_are_operation_specific() {
        let mut host = StdioHost::new().expect("host initializes");

        let missing = dispatch(&mut host, 1, "approve_second_device");
        assert_eq!(missing["error"], json!({"code": "ApprovalRequired"}));

        assert_eq!(dispatch(&mut host, 2, "create_profile")["ok"], true);
        let duplicate_profile = dispatch(&mut host, 3, "create_profile");
        assert_eq!(
            duplicate_profile["error"],
            json!({"code": "CapacityExceeded"})
        );

        let early_unlock = dispatch(&mut host, 4, "unlock_profile");
        assert_eq!(early_unlock["error"], json!({"code": "ApprovalRequired"}));
        assert_eq!(dispatch(&mut host, 5, "approve_second_device")["ok"], true);
        assert_eq!(dispatch(&mut host, 6, "unlock_profile")["ok"], true);

        let duplicate_unlock = dispatch(&mut host, 7, "unlock_profile");
        assert_eq!(
            duplicate_unlock["error"],
            json!({"code": "AlreadyUnlocked"})
        );
        assert_eq!(dispatch(&mut host, 8, "lock_profile")["ok"], true);

        let duplicate_lock = dispatch(&mut host, 9, "lock_profile");
        assert_eq!(duplicate_lock["error"], json!({"code": "AlreadyLocked"}));
        let locked_contribution: Value = serde_json::from_slice(
            &host
                .handle_payload(&request(
                    10,
                    "verify_contribution_disabled",
                    &json!({"resource": "storage"}),
                ))
                .expect("locked contribution denial is modeled"),
        )
        .expect("response is JSON");
        assert_eq!(
            locked_contribution["error"],
            json!({"code": "ProfileLocked"})
        );
    }

    #[test]
    fn all_resources_are_denied_by_both_moratoria() {
        let mut host = StdioHost::new().expect("host initializes");
        let _ = dispatch(&mut host, 1, "create_profile");
        let _ = dispatch(&mut host, 2, "approve_second_device");
        let _ = dispatch(&mut host, 3, "unlock_profile");
        for (offset, resource) in ["storage", "bandwidth", "compute"].into_iter().enumerate() {
            let request_id = 4 + u64::try_from(offset).expect("small fixture index");
            let response: Value = serde_json::from_slice(
                &host
                    .handle_payload(&request(
                        request_id,
                        "verify_contribution_disabled",
                        &json!({"resource": resource}),
                    ))
                    .expect("mandatory denial is a modeled response"),
            )
            .expect("response is JSON");
            assert_eq!(
                response["error"],
                json!({"code": "MoratoriumActive", "moratorium": "both"})
            );
            assert_eq!(response["ok"], false);
        }
    }

    #[test]
    fn exact_well_formed_version_mismatch_is_modeled() {
        let mut payload: Value =
            serde_json::from_slice(&request(1, "get_status", &json!({}))).expect("request is JSON");
        payload["version"]["minor"] = json!(1);
        let response: Value = serde_json::from_slice(
            &StdioHost::new()
                .expect("host initializes")
                .handle_payload(&serde_json::to_vec(&payload).expect("fixture serializes"))
                .expect("version mismatch is modeled"),
        )
        .expect("response is JSON");
        assert_eq!(response["error"], json!({"code": "VersionMismatch"}));
    }

    #[test]
    fn v1_default_bytes_and_operation_surface_are_unchanged() {
        let response = StdioHost::new()
            .expect("v1 host initializes")
            .handle_payload(&request(1, "get_status", &json!({})))
            .expect("v1 status succeeds");
        assert_eq!(
            response,
            br#"{"ok":true,"protocol":"org.wobbegong.client-core-stdio/v1","request_id":1,"result":{"status":{"experimental_linux_spike":true,"local_only":true,"network_io_available":false,"platform_supported":false,"stable_projection":false}},"version":{"major":1,"minor":0}}"#
        );

        let error = StdioHost::new()
            .expect("v1 host initializes")
            .handle_payload(&request(
                1,
                "select_room",
                &json!({"room": "synthetic-general"}),
            ))
            .expect_err("v2 operation is absent from v1");
        assert_eq!(error.code(), HostErrorCode::ProtocolViolation);

        let error = StdioHost::new_v2()
            .expect("v2 host initializes")
            .handle_payload(&request(1, "get_status", &json!({})))
            .expect_err("v1 identifier is absent from v2");
        assert_eq!(error.code(), HostErrorCode::ProtocolViolation);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn v2_full_closed_room_browsing_slice_is_exact_and_ordered() {
        let mut host = StdioHost::new_v2().expect("v2 host initializes");
        let mut responses = Vec::new();
        responses.push(v2_dispatch(&mut host, 1, "get_status", &json!({})));
        responses.push(v2_dispatch(&mut host, 2, "create_profile", &json!({})));
        responses.push(v2_dispatch(
            &mut host,
            3,
            "approve_second_device",
            &json!({}),
        ));
        responses.push(v2_dispatch(&mut host, 4, "unlock_profile", &json!({})));
        responses.push(v2_dispatch(
            &mut host,
            5,
            "select_room",
            &json!({"room": "synthetic-general"}),
        ));
        responses.push(v2_dispatch(
            &mut host,
            6,
            "timeline_page",
            &json!({"start": 0, "count": 64}),
        ));
        responses.push(v2_dispatch(
            &mut host,
            7,
            "timeline_page",
            &json!({"start": 64, "count": 64}),
        ));
        responses.push(v2_dispatch(
            &mut host,
            8,
            "search_room",
            &json!({"term": "attachment", "maximum_results": 20}),
        ));
        responses.push(v2_dispatch(&mut host, 9, "mark_room_read", &json!({})));
        for (request_id, resource) in [(10, "storage"), (11, "bandwidth"), (12, "compute")] {
            responses.push(v2_dispatch(
                &mut host,
                request_id,
                "verify_contribution_disabled",
                &json!({"resource": resource}),
            ));
        }
        responses.push(v2_dispatch(&mut host, 13, "lock_profile", &json!({})));
        responses.push(v2_dispatch(
            &mut host,
            14,
            "timeline_page",
            &json!({"start": 128, "count": 1}),
        ));

        for (index, response) in responses.iter().enumerate() {
            assert_eq!(response["protocol"], PROTOCOL_V2_ID);
            assert_eq!(response["version"], json!({"major": 2, "minor": 0}));
            assert_eq!(response["request_id"], index + 1);
            let encoded = serde_json::to_string(response).expect("response reserializes");
            assert!(!encoded.contains("handle"), "opaque handles never project");
            assert!(!encoded.contains("null"), "v2 projects no null values");
        }

        assert_eq!(
            responses[4]["result"],
            json!({"selected_room": {
                "selector": "synthetic-general",
                "title": "Synthetic general",
                "unread_count": 5
            }})
        );
        let first_page = &responses[5]["result"]["page"];
        assert_eq!(first_page["has_more"], true);
        assert_eq!(first_page["next_start"], 64);
        assert_eq!(first_page["total_items"], 10_000);
        assert_eq!(first_page["items"].as_array().map(Vec::len), Some(64));
        assert_eq!(
            first_page["items"][0],
            json!({"accessible_label": "Synthetic local status row", "kind": "status", "ordinal": 0})
        );
        assert_eq!(first_page["items"][63]["ordinal"], 63);

        let second_page = &responses[6]["result"]["page"];
        assert_eq!(second_page["next_start"], 128);
        assert_eq!(second_page["items"][0]["ordinal"], 64);
        assert_eq!(second_page["items"][63]["ordinal"], 127);

        let search = &responses[7]["result"]["search"];
        assert_eq!(search["truncated"], true);
        assert_eq!(search["items"].as_array().map(Vec::len), Some(20));
        assert_eq!(search["items"][0]["ordinal"], 1);
        assert_eq!(search["items"][19]["ordinal"], 58);
        assert!(
            search["items"]
                .as_array()
                .is_some_and(|items| items.iter().all(|item| item["kind"] == "attachment"))
        );

        assert_eq!(
            responses[8]["result"],
            json!({"unread": {
                "rooms": [
                    {"selector": "synthetic-general", "unread_count": 0},
                    {"selector": "synthetic-accessibility", "unread_count": 2},
                    {"selector": "synthetic-diagnostics", "unread_count": 0}
                ],
                "total_unread": 2
            }})
        );
        for response in &responses[9..12] {
            assert_eq!(
                response["error"],
                json!({"code": "MoratoriumActive", "moratorium": "both"})
            );
        }
        assert_eq!(responses[13]["error"], json!({"code": "ProfileLocked"}));
        assert!(responses[13].get("result").is_none());
        assert!(
            host.selected_room.is_some(),
            "lock retains only the opaque selection"
        );
    }

    #[test]
    fn v2_lock_and_selection_errors_are_modeled_without_content() {
        let mut host = StdioHost::new_v2().expect("v2 host initializes");
        let locked_before_profile = [
            ("select_room", json!({"room": "synthetic-general"})),
            ("timeline_page", json!({"start": 0, "count": 1})),
            (
                "search_room",
                json!({"term": "status", "maximum_results": 1}),
            ),
            ("mark_room_read", json!({})),
        ];
        for (index, (operation, arguments)) in locked_before_profile.into_iter().enumerate() {
            let request_id = 1 + u64::try_from(index).expect("small fixture index");
            let response = v2_dispatch(&mut host, request_id, operation, &arguments);
            assert_eq!(response["error"], json!({"code": "ProfileLocked"}));
            assert!(response.get("result").is_none());
        }
        assert_eq!(
            v2_dispatch(&mut host, 5, "create_profile", &json!({}))["ok"],
            true
        );
        let locked_after_create = v2_dispatch(
            &mut host,
            6,
            "timeline_page",
            &json!({"start": 0, "count": 1}),
        );
        assert_eq!(
            locked_after_create["error"],
            json!({"code": "ProfileLocked"})
        );
        assert_eq!(
            v2_dispatch(&mut host, 7, "approve_second_device", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v2_dispatch(&mut host, 8, "unlock_profile", &json!({}))["ok"],
            true
        );
        let no_selection = v2_dispatch(
            &mut host,
            9,
            "timeline_page",
            &json!({"start": 0, "count": 1}),
        );
        assert_eq!(
            no_selection["error"],
            json!({"code": "RoomSelectionRequired"})
        );
        assert!(no_selection.get("result").is_none());
    }

    #[test]
    fn v2_new_operations_reject_unknown_bounded_and_type_confused_inputs() {
        let generated = [
            ("select_room", json!({})),
            ("select_room", json!({"room": "general"})),
            ("select_room", json!({"room": true})),
            (
                "select_room",
                json!({"room": "synthetic-general", "extra": true}),
            ),
            ("timeline_page", json!({"start": 0})),
            ("timeline_page", json!({"start": true, "count": 1})),
            ("timeline_page", json!({"start": 0, "count": true})),
            ("timeline_page", json!({"start": 0, "count": 0})),
            ("timeline_page", json!({"start": 0, "count": 65})),
            ("timeline_page", json!({"start": 10_000, "count": 1})),
            ("timeline_page", json!({"start": 0, "count": 1, "extra": 1})),
            ("search_room", json!({"term": "status"})),
            (
                "search_room",
                json!({"term": "message", "maximum_results": 1}),
            ),
            ("search_room", json!({"term": false, "maximum_results": 1})),
            (
                "search_room",
                json!({"term": "status", "maximum_results": true}),
            ),
            (
                "search_room",
                json!({"term": "status", "maximum_results": 0}),
            ),
            (
                "search_room",
                json!({"term": "status", "maximum_results": 21}),
            ),
            ("mark_room_read", json!({"extra": true})),
        ];
        for (operation, arguments) in generated {
            let error = StdioHost::new_v2()
                .expect("v2 host initializes")
                .handle_payload(&v2_request(1, operation, &arguments))
                .expect_err("invalid operation arguments are terminal");
            assert_eq!(error.code(), HostErrorCode::ProtocolViolation);
        }

        for payload in [
            br#"{"arguments":{"count":1,"start":-1},"operation":"timeline_page","protocol":"org.wobbegong.client-core-stdio/v2","request_id":1,"version":{"major":2,"minor":0}}"#.as_slice(),
            br#"{"arguments":{"count":1.0,"start":0},"operation":"timeline_page","protocol":"org.wobbegong.client-core-stdio/v2","request_id":1,"version":{"major":2,"minor":0}}"#.as_slice(),
            br#"{"arguments":{"maximum_results":1.0,"term":"status"},"operation":"search_room","protocol":"org.wobbegong.client-core-stdio/v2","request_id":1,"version":{"major":2,"minor":0}}"#.as_slice(),
        ] {
            let error = StdioHost::new_v2()
                .expect("v2 host initializes")
                .handle_payload(payload)
                .expect_err("signed and floating values are terminal");
            assert_eq!(error.code(), HostErrorCode::InvalidJson);
        }

        for operation in [
            "open_file",
            "open_listener",
            "send_message",
            "submit_workload",
            "transfer_value",
            "wallet",
        ] {
            let error = StdioHost::new_v2()
                .expect("v2 host initializes")
                .handle_payload(&v2_request(1, operation, &json!({})))
                .expect_err("unmodeled I/O, value, and workload surfaces stay absent");
            assert_eq!(error.code(), HostErrorCode::ProtocolViolation);
        }
    }

    #[test]
    fn v2_all_closed_selectors_terms_and_terminal_page_are_projected() {
        let mut host = StdioHost::new_v2().expect("v2 host initializes");
        assert_eq!(
            v2_dispatch(&mut host, 1, "create_profile", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v2_dispatch(&mut host, 2, "approve_second_device", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v2_dispatch(&mut host, 3, "unlock_profile", &json!({}))["ok"],
            true
        );

        for (request_id, selector, title, unread_count) in [
            (4, "synthetic-general", "Synthetic general", 5),
            (5, "synthetic-accessibility", "Synthetic accessibility", 2),
            (6, "synthetic-diagnostics", "Synthetic diagnostics", 0),
        ] {
            let selected = v2_dispatch(
                &mut host,
                request_id,
                "select_room",
                &json!({"room": selector}),
            );
            assert_eq!(selected["result"]["selected_room"]["selector"], selector);
            assert_eq!(selected["result"]["selected_room"]["title"], title);
            assert_eq!(
                selected["result"]["selected_room"]["unread_count"],
                unread_count
            );
        }

        let terminal_page = v2_dispatch(
            &mut host,
            7,
            "timeline_page",
            &json!({"start": 9_999, "count": 64}),
        );
        assert_eq!(
            terminal_page["result"],
            json!({"page": {
                "has_more": false,
                "items": [{
                    "accessible_label": "Synthetic local status row",
                    "kind": "status",
                    "ordinal": 9_999
                }],
                "next_start": 10_000,
                "total_items": 10_000
            }})
        );

        for (request_id, term, ordinal, kind) in [
            (8, "status", 0, "status"),
            (9, "attachment", 1, "attachment"),
            (10, "retry", 2, "retry_notice"),
        ] {
            let response = v2_dispatch(
                &mut host,
                request_id,
                "search_room",
                &json!({"term": term, "maximum_results": 1}),
            );
            assert_eq!(response["result"]["search"]["items"][0]["ordinal"], ordinal);
            assert_eq!(response["result"]["search"]["items"][0]["kind"], kind);
            assert_eq!(response["result"]["search"]["truncated"], true);
        }
    }

    #[test]
    fn v2_lock_retains_selection_for_denial_but_reunlock_requires_fresh_selection() {
        let mut host = StdioHost::new_v2().expect("v2 host initializes");
        assert_eq!(
            v2_dispatch(&mut host, 1, "create_profile", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v2_dispatch(&mut host, 2, "approve_second_device", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v2_dispatch(&mut host, 3, "unlock_profile", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v2_dispatch(
                &mut host,
                4,
                "select_room",
                &json!({"room": "synthetic-general"}),
            )["ok"],
            true
        );
        assert_eq!(
            v2_dispatch(&mut host, 5, "lock_profile", &json!({}))["ok"],
            true
        );
        assert!(host.selected_room.is_some());
        let locked_page = v2_dispatch(
            &mut host,
            6,
            "timeline_page",
            &json!({"start": 0, "count": 64}),
        );
        assert_eq!(locked_page["error"], json!({"code": "ProfileLocked"}));
        assert!(host.selected_room.is_some());

        assert_eq!(
            v2_dispatch(&mut host, 7, "unlock_profile", &json!({}))["ok"],
            true
        );
        assert!(host.selected_room.is_none());
        let selection_required = v2_dispatch(
            &mut host,
            8,
            "timeline_page",
            &json!({"start": 0, "count": 64}),
        );
        assert_eq!(
            selection_required["error"],
            json!({"code": "RoomSelectionRequired"})
        );
        assert_eq!(
            v2_dispatch(
                &mut host,
                9,
                "select_room",
                &json!({"room": "synthetic-accessibility"}),
            )["ok"],
            true
        );
        let fresh_page = v2_dispatch(
            &mut host,
            10,
            "timeline_page",
            &json!({"start": 0, "count": 64}),
        );
        assert_eq!(fresh_page["ok"], true);
        assert_eq!(fresh_page["result"]["page"]["next_start"], 64);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn v3_composer_and_attachment_lifecycle_are_exact_and_idempotent() {
        let mut host = StdioHost::new_v3().expect("v3 host initializes");
        assert_eq!(
            v3_dispatch(&mut host, 1, "create_profile", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v3_dispatch(&mut host, 2, "approve_second_device", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v3_dispatch(&mut host, 3, "unlock_profile", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v3_dispatch(
                &mut host,
                4,
                "select_room",
                &json!({"room": "synthetic-accessibility"}),
            )["ok"],
            true
        );

        let composer = v3_dispatch(
            &mut host,
            5,
            "composer_preview",
            &json!({
                "attachments": [
                    "synthetic-image-metadata",
                    "synthetic-document-metadata",
                    "synthetic-image-metadata"
                ],
                "template": "accessibility-check"
            }),
        );
        assert_eq!(
            composer["result"],
            json!({"composer": {
                "attachments": [
                    {
                        "declared_size_bytes": 32_768,
                        "display_name": "synthetic-image-metadata.bin",
                        "kind": "synthetic-image-metadata",
                        "media_type": "image",
                        "state": {"status": "queued"}
                    },
                    {
                        "declared_size_bytes": 65_536,
                        "display_name": "synthetic-document-metadata.bin",
                        "kind": "synthetic-document-metadata",
                        "media_type": "document",
                        "state": {"status": "queued"}
                    },
                    {
                        "declared_size_bytes": 32_768,
                        "display_name": "synthetic-image-metadata.bin",
                        "kind": "synthetic-image-metadata",
                        "media_type": "image",
                        "state": {"status": "queued"}
                    }
                ],
                "room": "synthetic-accessibility",
                "template": "accessibility-check"
            }})
        );

        let started = v3_dispatch(
            &mut host,
            6,
            "start_attachment",
            &json!({
                "attachment": "synthetic-document-metadata",
                "completion": "retryable-failure"
            }),
        );
        assert_eq!(
            started["result"]["attachment"]["state"],
            json!({"status": "queued"})
        );
        let queued = v3_dispatch(&mut host, 7, "get_attachment", &json!({}));
        assert_eq!(queued["result"], started["result"]);
        for (request_id, progress) in [(8, 2_500), (9, 5_000), (10, 7_500)] {
            let advanced = v3_dispatch(&mut host, request_id, "advance_attachment", &json!({}));
            assert_eq!(
                advanced["result"]["attachment"]["state"],
                json!({"progress_basis_points": progress, "status": "in-progress"})
            );
        }
        let failed = v3_dispatch(&mut host, 11, "advance_attachment", &json!({}));
        assert_eq!(
            failed["result"]["attachment"]["state"],
            json!({"code": "synthetic-transient", "retryable": true, "status": "failed"})
        );
        let retained = v3_dispatch(&mut host, 12, "get_attachment", &json!({}));
        assert_eq!(retained["result"], failed["result"]);

        let retried = v3_dispatch(&mut host, 13, "retry_attachment", &json!({}));
        assert_eq!(
            retried["result"]["attachment"]["state"],
            json!({"status": "queued"})
        );
        let repeated_retry = v3_dispatch(&mut host, 14, "retry_attachment", &json!({}));
        assert_eq!(
            repeated_retry["error"],
            json!({"code": "RequestNotRetryable"})
        );
        for (request_id, progress) in [(15, 2_500), (16, 5_000), (17, 7_500)] {
            let advanced = v3_dispatch(&mut host, request_id, "advance_attachment", &json!({}));
            assert_eq!(
                advanced["result"]["attachment"]["state"]["progress_basis_points"],
                progress
            );
        }
        let ready = v3_dispatch(&mut host, 18, "advance_attachment", &json!({}));
        assert_eq!(
            ready["result"]["attachment"]["state"],
            json!({"status": "ready"})
        );
        assert_eq!(
            v3_dispatch(&mut host, 19, "get_attachment", &json!({}))["result"],
            ready["result"]
        );
        assert_eq!(
            v3_dispatch(&mut host, 20, "advance_attachment", &json!({}))["error"],
            json!({"code": "DuplicateTerminalResult"})
        );

        let replacement = v3_dispatch(
            &mut host,
            21,
            "start_attachment",
            &json!({
                "attachment": "synthetic-image-metadata",
                "completion": "succeed"
            }),
        );
        assert_eq!(
            replacement["result"]["attachment"]["state"],
            json!({"status": "queued"})
        );
        let cancelled = v3_dispatch(&mut host, 22, "cancel_attachment", &json!({}));
        assert_eq!(
            cancelled["result"]["attachment"]["state"],
            json!({"reason": "user", "status": "cancelled"})
        );
        assert_eq!(
            v3_dispatch(&mut host, 23, "get_attachment", &json!({}))["result"],
            cancelled["result"]
        );
        assert_eq!(
            v3_dispatch(&mut host, 24, "cancel_attachment", &json!({}))["error"],
            json!({"code": "DuplicateTerminalResult"})
        );
        assert_eq!(
            v3_dispatch(&mut host, 25, "retry_attachment", &json!({}))["error"],
            json!({"code": "RequestNotRetryable"})
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn v3_lock_room_and_pending_state_errors_are_ordered_and_redacted() {
        let mut host = StdioHost::new_v3().expect("v3 host initializes");
        for (request_id, operation, arguments) in [
            (
                1,
                "composer_preview",
                json!({"attachments": [], "template": "status-check"}),
            ),
            (
                2,
                "start_attachment",
                json!({"attachment": "synthetic-image-metadata", "completion": "succeed"}),
            ),
            (3, "get_attachment", json!({})),
        ] {
            let response = v3_dispatch(&mut host, request_id, operation, &arguments);
            assert_eq!(response["error"], json!({"code": "ProfileLocked"}));
        }
        assert_eq!(
            v3_dispatch(&mut host, 4, "create_profile", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v3_dispatch(&mut host, 5, "approve_second_device", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v3_dispatch(&mut host, 6, "unlock_profile", &json!({}))["ok"],
            true
        );
        let no_room = v3_dispatch(&mut host, 7, "get_attachment", &json!({}));
        assert_eq!(no_room["error"], json!({"code": "RoomSelectionRequired"}));
        assert_eq!(
            v3_dispatch(
                &mut host,
                8,
                "select_room",
                &json!({"room": "synthetic-general"}),
            )["ok"],
            true
        );
        let no_request = v3_dispatch(&mut host, 9, "get_attachment", &json!({}));
        assert_eq!(
            no_request["error"],
            json!({"code": "AttachmentRequestRequired"})
        );
        assert_eq!(
            v3_dispatch(
                &mut host,
                10,
                "start_attachment",
                &json!({"attachment": "synthetic-image-metadata", "completion": "succeed"}),
            )["ok"],
            true
        );
        let pending_replacement = v3_dispatch(
            &mut host,
            11,
            "start_attachment",
            &json!({"attachment": "synthetic-document-metadata", "completion": "succeed"}),
        );
        assert_eq!(
            pending_replacement["error"],
            json!({"code": "AttachmentRequestPending"})
        );

        assert_eq!(
            v3_dispatch(
                &mut host,
                12,
                "select_room",
                &json!({"room": "synthetic-general"}),
            )["ok"],
            true
        );
        assert!(host.active_attachment.is_none());
        assert_eq!(
            v3_dispatch(&mut host, 13, "get_attachment", &json!({}))["error"],
            json!({"code": "AttachmentRequestRequired"})
        );
        assert_eq!(
            v3_dispatch(
                &mut host,
                14,
                "start_attachment",
                &json!({"attachment": "synthetic-image-metadata", "completion": "succeed"}),
            )["ok"],
            true
        );
        assert_eq!(
            v3_dispatch(&mut host, 15, "lock_profile", &json!({}))["ok"],
            true
        );
        assert!(host.active_attachment.is_none());
        assert_eq!(
            v3_dispatch(&mut host, 16, "get_attachment", &json!({}))["error"],
            json!({"code": "ProfileLocked"})
        );
        assert_eq!(
            v3_dispatch(&mut host, 17, "unlock_profile", &json!({}))["ok"],
            true
        );
        assert_eq!(
            v3_dispatch(&mut host, 18, "get_attachment", &json!({}))["error"],
            json!({"code": "RoomSelectionRequired"})
        );
        assert_eq!(
            v3_dispatch(
                &mut host,
                19,
                "select_room",
                &json!({"room": "synthetic-diagnostics"}),
            )["ok"],
            true
        );
        assert_eq!(
            v3_dispatch(&mut host, 20, "get_attachment", &json!({}))["error"],
            json!({"code": "AttachmentRequestRequired"})
        );
    }

    #[test]
    fn v3_rejects_every_open_or_type_confused_surface_and_v2_stays_closed() {
        let invalid = [
            ("composer_preview", json!({"attachments": []})),
            (
                "composer_preview",
                json!({"attachments": "synthetic-image-metadata", "template": "status-check"}),
            ),
            (
                "composer_preview",
                json!({"attachments": [true], "template": "status-check"}),
            ),
            (
                "composer_preview",
                json!({"attachments": ["file"], "template": "status-check"}),
            ),
            (
                "composer_preview",
                json!({
                    "attachments": [
                        "synthetic-image-metadata",
                        "synthetic-image-metadata",
                        "synthetic-image-metadata",
                        "synthetic-image-metadata",
                        "synthetic-image-metadata"
                    ],
                    "template": "status-check"
                }),
            ),
            (
                "composer_preview",
                json!({"attachments": [], "template": "caller-text"}),
            ),
            (
                "composer_preview",
                json!({"attachments": [], "template": "status-check", "body": "hello"}),
            ),
            (
                "start_attachment",
                json!({"attachment": "synthetic-image-metadata"}),
            ),
            (
                "start_attachment",
                json!({"attachment": "/tmp/file", "completion": "succeed"}),
            ),
            (
                "start_attachment",
                json!({"attachment": "synthetic-image-metadata", "completion": true}),
            ),
            (
                "start_attachment",
                json!({"attachment": "synthetic-image-metadata", "completion": "deadline"}),
            ),
            ("get_attachment", json!({"request_id": 1})),
            ("advance_attachment", json!({"now_ms": 1})),
            ("cancel_attachment", json!({"path": "/tmp/file"})),
            ("retry_attachment", json!({"deadline_ms": 100})),
        ];
        for (operation, arguments) in invalid {
            let error = StdioHost::new_v3()
                .expect("v3 host initializes")
                .handle_payload(&v3_request(1, operation, &arguments))
                .expect_err("open or type-confused v3 input is terminal");
            assert_eq!(error.code(), HostErrorCode::ProtocolViolation);
        }

        for operation in [
            "open_file",
            "send_message",
            "open_listener",
            "submit_workload",
            "train_model",
            "transfer_value",
            "wallet",
            "bid",
        ] {
            let error = StdioHost::new_v3()
                .expect("v3 host initializes")
                .handle_payload(&v3_request(1, operation, &json!({})))
                .expect_err("unmodeled I/O, work, and value operations remain absent");
            assert_eq!(error.code(), HostErrorCode::ProtocolViolation);
        }

        let v2_error = StdioHost::new_v2()
            .expect("v2 host initializes")
            .handle_payload(&v2_request(
                1,
                "composer_preview",
                &json!({"attachments": [], "template": "status-check"}),
            ))
            .expect_err("v3 operations are absent from v2");
        assert_eq!(v2_error.code(), HostErrorCode::ProtocolViolation);
    }

    #[test]
    fn v3_request_table_exhaustion_is_bounded_and_modeled() {
        let mut host = StdioHost::new_v3().expect("v3 host initializes");
        let _ = v3_dispatch(&mut host, 1, "create_profile", &json!({}));
        let _ = v3_dispatch(&mut host, 2, "approve_second_device", &json!({}));
        let _ = v3_dispatch(&mut host, 3, "unlock_profile", &json!({}));
        let _ = v3_dispatch(
            &mut host,
            4,
            "select_room",
            &json!({"room": "synthetic-general"}),
        );
        let mut request_id = 5_u64;
        for _ in 0..64 {
            let started = v3_dispatch(
                &mut host,
                request_id,
                "start_attachment",
                &json!({"attachment": "synthetic-image-metadata", "completion": "succeed"}),
            );
            assert_eq!(started["ok"], true);
            request_id += 1;
            for _ in 0..4 {
                let _ = v3_dispatch(&mut host, request_id, "advance_attachment", &json!({}));
                request_id += 1;
            }
        }
        let bounded = v3_dispatch(
            &mut host,
            request_id,
            "start_attachment",
            &json!({"attachment": "synthetic-document-metadata", "completion": "succeed"}),
        );
        assert_eq!(bounded["error"], json!({"code": "CapacityExceeded"}));
    }
}
