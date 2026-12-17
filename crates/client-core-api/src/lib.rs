//! Experimental, local-only `ClientCoreApi` boundary model for the ADR 0013
//! Linux-desktop spike. The separately opt-in Linux `candidate_store` adapter
//! performs bounded synthetic filesystem I/O; the logical API remains in-memory.
//!
//! This crate is a deterministic Rust fixture, not a stable API, stable FFI or
//! IPC contract, desktop client, framework selection, production core, or
//! Linux support claim. The logical fixture performs no network, filesystem, operating-system,
//! cryptographic, or background-work I/O. Every profile, room, event,
//! attachment, external action, and asynchronous result is synthetic.
//!
//! The boundary accepts no identity or recovery secret, real user identity,
//! peer address, arbitrary conversation body, file path, executable work, or
//! economic value. Long-lived values are opaque, instance-bound, and
//! generation-checked. Owned view models expose only fixed fixture labels.
//! Untrusted textual input is bounded before strict UTF-8 validation, never
//! retained, and never copied into errors or diagnostics.
//!
//! Both independent moratoria remain active. The **crypto-economic
//! moratorium** prohibits live or transferable credits, tokens, wallets,
//! rewards, bids, auctions, settlement, and cash paths. The
//! **workload-safety moratorium** prohibits external anonymous jobs,
//! requester-supplied or arbitrary code, private AI work, training, and
//! fine-tuning. [`ClientCoreApi::request_contribution_activation`] always
//! rejects; no API state can lift either moratorium.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "candidate-media-evidence")]
pub mod candidate_media;
#[cfg(feature = "candidate-restart-evidence")]
pub mod candidate_restart;
#[cfg(all(feature = "candidate-store-evidence", target_os = "linux"))]
pub mod candidate_store;
#[cfg(feature = "response-lifetime-evidence")]
pub mod response_lifetime;

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use std::sync::atomic::{AtomicU64, Ordering};

/// Exact logical API version implemented by this experimental fixture.
pub const CLIENT_CORE_API_VERSION: ApiVersion = ApiVersion::new(1, 0);
/// The crypto-economic moratorium is unconditionally active.
pub const CRYPTO_ECONOMIC_MORATORIUM_ACTIVE: bool = true;
/// The workload-safety moratorium is unconditionally active.
pub const WORKLOAD_SAFETY_MORATORIUM_ACTIVE: bool = true;

/// Maximum simultaneously retained synthetic profile slots.
pub const MAX_PROFILES: usize = 4;
/// Maximum simultaneously retained client session slots.
pub const MAX_SESSIONS: usize = 8;
/// Maximum pending external actions retained by one API instance.
pub const MAX_PENDING_ACTIONS: usize = 16;
/// Maximum request and terminal-replay records retained by one session.
pub const MAX_REQUESTS_PER_SESSION: usize = 64;
/// Maximum accepted deep-link byte length.
pub const MAX_DEEP_LINK_BYTES: usize = 256;
/// Maximum accepted synthetic search-term byte length.
pub const MAX_SEARCH_QUERY_BYTES: usize = 32;
/// Maximum timeline items returned in one owned page.
pub const MAX_TIMELINE_PAGE_ITEMS: u16 = 64;
/// Number of virtual synthetic timeline items in each fixture room.
pub const SYNTHETIC_TIMELINE_ITEMS: u32 = 10_000;
/// Maximum search results returned in one owned result.
pub const MAX_SEARCH_RESULTS: u16 = 20;
/// Maximum attachment metadata records in one composer preview.
pub const MAX_COMPOSER_ATTACHMENTS: usize = 4;
/// Maximum diagnostics export size accepted or produced by this model.
pub const MAX_DIAGNOSTICS_EXPORT_BYTES: usize = 1_024;
/// Maximum duration between request creation and deadline, in milliseconds.
pub const MAX_REQUEST_DEADLINE_WINDOW_MS: u64 = 300_000;

const REQUEST_PROGRESS_STEP: u16 = 2_500;
const PROGRESS_COMPLETE: u16 = 10_000;
const ROOM_COUNT: usize = 3;
static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

fn allocate_instance_id(counter: &AtomicU64) -> Result<u64, ApiError> {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = match current {
            0 => return Err(ApiError::plain(ErrorCode::GenerationExhausted)),
            u64::MAX => 0,
            _ => current + 1,
        };
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(previous) => return Ok(previous),
            Err(observed) => current = observed,
        }
    }
}

/// Two-component experimental API version.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ApiVersion {
    major: u16,
    minor: u16,
}

impl ApiVersion {
    /// Creates a version value. Negotiation accepts only exact equality.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Returns the major component.
    #[must_use]
    pub const fn major(self) -> u16 {
        self.major
    }

    /// Returns the minor component.
    #[must_use]
    pub const fn minor(self) -> u16 {
        self.minor
    }
}

/// Input or output field named by a deterministic bound error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputField {
    /// Deep-link bytes.
    DeepLinkBytes,
    /// Synthetic search-term bytes.
    SearchQueryBytes,
    /// Timeline page item count or cursor.
    TimelineItems,
    /// Search result count.
    SearchResults,
    /// Composer attachment count.
    ComposerAttachments,
    /// Diagnostics bytes.
    DiagnosticsBytes,
    /// Active profile count.
    Profiles,
    /// Active session count.
    Sessions,
    /// Pending external-action count.
    PendingActions,
    /// Per-session request-record count.
    Requests,
    /// Request deadline window in milliseconds.
    RequestDeadlineWindowMs,
}

/// Opaque object category associated with a handle error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandleKind {
    /// Negotiated API capability.
    Negotiation,
    /// Synthetic profile.
    Profile,
    /// Client session.
    Session,
    /// Synthetic room.
    Room,
    /// Pending external action.
    ExternalAction,
    /// Bounded asynchronous request.
    Request,
}

/// Independent moratorium associated with a denied operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MoratoriumKind {
    /// Both independent moratoria deny the requested real contribution path.
    Both,
}

/// Stable structured category for a boundary rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    /// Exact API negotiation failed.
    VersionMismatch,
    /// A negotiation capability came from another instance or version.
    InvalidNegotiation,
    /// A bounded byte string was not valid UTF-8.
    InvalidUtf8,
    /// A bounded byte string contained an embedded NUL.
    EmbeddedNul,
    /// A byte, count, cursor, or duration bound was exceeded.
    LimitExceeded,
    /// A valid bounded string was not one of the closed synthetic fixtures.
    UnsupportedSyntheticValue,
    /// An opaque handle did not identify an object of the expected instance.
    InvalidHandle,
    /// An opaque handle generation no longer matches the live slot.
    StaleHandle,
    /// A room, action, or request belongs to another profile or session.
    CrossScopeHandle,
    /// A profile is locked and therefore cannot expose authorized content.
    ProfileLocked,
    /// A requested lock transition targeted an already locked profile.
    AlreadyLocked,
    /// A requested unlock transition targeted an already unlocked profile.
    AlreadyUnlocked,
    /// The synthetic second-device approval has not occurred.
    ApprovalRequired,
    /// The requested external action has not been reauthorized.
    AuthorizationRequired,
    /// A lock transition invalidated an earlier external-action authorization.
    ReauthorizationRequired,
    /// The deep-link scheme or exact route was rejected.
    DeepLinkRejected,
    /// A profile cannot be retired while a session remains open.
    ActiveSession,
    /// A profile must be locked before it can be retired.
    RetirementRequiresLock,
    /// A request deadline was not later than the observed time.
    DeadlineExpired,
    /// A request transition supplied a time earlier than its last observation.
    TimeRegression,
    /// A terminal request was asked to transition a second time.
    DuplicateTerminalResult,
    /// A retry targeted a result that is not retryable.
    RequestNotRetryable,
    /// A request did not have the operation required by a view projection.
    RequestKindMismatch,
    /// A generation or sequence counter exhausted instead of wrapping.
    GenerationExhausted,
    /// Both moratoria deny contribution activation.
    MoratoriumActive,
}

/// Deterministic, non-textual detail associated with an [`ApiError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorDetail {
    /// No additional detail is needed.
    None,
    /// Exact version mismatch.
    Version {
        /// Version required by the core.
        expected: ApiVersion,
        /// Version offered by the shell.
        received: ApiVersion,
    },
    /// A size, count, cursor, or duration bound.
    Limit {
        /// Bounded field.
        field: InputField,
        /// Inclusive maximum accepted value.
        limit: u64,
        /// Rejected observed value, saturated to `u64::MAX` if necessary.
        actual: u64,
    },
    /// Opaque handle category.
    Handle {
        /// Expected object category.
        kind: HandleKind,
    },
    /// Active moratorium category.
    Moratorium {
        /// Moratorium that denied the request.
        kind: MoratoriumKind,
    },
    /// Deadline and observed synthetic monotonic time.
    Deadline {
        /// Request deadline in milliseconds.
        deadline_ms: u64,
        /// Current observed time in milliseconds.
        observed_ms: u64,
    },
    /// Previous and regressed synthetic monotonic time.
    TimeRegression {
        /// Last accepted observation in milliseconds.
        previous_ms: u64,
        /// Rejected earlier observation in milliseconds.
        observed_ms: u64,
    },
}

/// Deterministic structured boundary error.
///
/// Its display text and detail never include user-controlled text/content,
/// fixture content, opaque handle bits, or secret material. Structured numeric
/// details may echo a caller-supplied version, size, deadline, or observed time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApiError {
    code: ErrorCode,
    detail: ErrorDetail,
}

impl ApiError {
    const fn plain(code: ErrorCode) -> Self {
        Self {
            code,
            detail: ErrorDetail::None,
        }
    }

    const fn handle(code: ErrorCode, kind: HandleKind) -> Self {
        Self {
            code,
            detail: ErrorDetail::Handle { kind },
        }
    }

    const fn limit(field: InputField, limit: u64, actual: u64) -> Self {
        Self {
            code: ErrorCode::LimitExceeded,
            detail: ErrorDetail::Limit {
                field,
                limit,
                actual,
            },
        }
    }

    const fn deadline(code: ErrorCode, deadline_ms: u64, observed_ms: u64) -> Self {
        Self {
            code,
            detail: ErrorDetail::Deadline {
                deadline_ms,
                observed_ms,
            },
        }
    }

    const fn time_regression(previous_ms: u64, observed_ms: u64) -> Self {
        Self {
            code: ErrorCode::TimeRegression,
            detail: ErrorDetail::TimeRegression {
                previous_ms,
                observed_ms,
            },
        }
    }

    /// Returns the stable error category.
    #[must_use]
    pub const fn code(self) -> ErrorCode {
        self.code
    }

    /// Returns bounded, non-textual diagnostic detail.
    #[must_use]
    pub const fn detail(self) -> ErrorDetail {
        self.detail
    }
}

impl Display for ApiError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self.code {
            ErrorCode::VersionMismatch => "exact API version mismatch",
            ErrorCode::InvalidNegotiation => "invalid negotiation capability",
            ErrorCode::InvalidUtf8 => "input is not valid UTF-8",
            ErrorCode::EmbeddedNul => "embedded NUL is not allowed",
            ErrorCode::LimitExceeded => "declared boundary limit exceeded",
            ErrorCode::UnsupportedSyntheticValue => "unsupported synthetic fixture value",
            ErrorCode::InvalidHandle => "invalid opaque handle",
            ErrorCode::StaleHandle => "stale opaque handle generation",
            ErrorCode::CrossScopeHandle => "opaque handle belongs to another scope",
            ErrorCode::ProfileLocked => "profile is locked",
            ErrorCode::AlreadyLocked => "profile is already locked",
            ErrorCode::AlreadyUnlocked => "profile is already unlocked",
            ErrorCode::ApprovalRequired => "synthetic second-device approval is required",
            ErrorCode::AuthorizationRequired => "external action authorization is required",
            ErrorCode::ReauthorizationRequired => "reauthorization is required",
            ErrorCode::DeepLinkRejected => "deep link rejected",
            ErrorCode::ActiveSession => "profile still has an active session",
            ErrorCode::RetirementRequiresLock => "profile retirement requires locked state",
            ErrorCode::DeadlineExpired => "request deadline expired",
            ErrorCode::TimeRegression => "request time regressed",
            ErrorCode::DuplicateTerminalResult => "request already has a terminal result",
            ErrorCode::RequestNotRetryable => "request result is not retryable",
            ErrorCode::RequestKindMismatch => "request kind does not match view projection",
            ErrorCode::GenerationExhausted => "opaque generation counter exhausted",
            ErrorCode::MoratoriumActive => "both independent moratoria remain active",
        })
    }
}

impl Error for ApiError {}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn next_generation(value: u32) -> Result<u32, ApiError> {
    value
        .checked_add(1)
        .ok_or_else(|| ApiError::plain(ErrorCode::GenerationExhausted))
}

fn checked_text(bytes: &[u8], maximum: usize, field: InputField) -> Result<&str, ApiError> {
    if bytes.len() > maximum {
        return Err(ApiError::limit(
            field,
            usize_to_u64(maximum),
            usize_to_u64(bytes.len()),
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ApiError::plain(ErrorCode::InvalidUtf8))?;
    if text.as_bytes().contains(&0) {
        return Err(ApiError::plain(ErrorCode::EmbeddedNul));
    }
    Ok(text)
}

macro_rules! opaque_generation_handle {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name {
            instance: u64,
            slot: u16,
            generation: u32,
        }

        impl Debug for $name {
            fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(concat!(stringify!($name), "(<opaque>)"))
            }
        }
    };
}

opaque_generation_handle!(
    /// Opaque, instance-bound, generation-checked synthetic profile handle.
    ProfileHandle
);
opaque_generation_handle!(
    /// Opaque, instance-bound, generation-checked client session handle.
    SessionHandle
);
opaque_generation_handle!(
    /// Opaque, profile-bound handle for one fixed synthetic room.
    RoomHandle
);
opaque_generation_handle!(
    /// Opaque, generation-checked pending deep-link or notification action.
    PendingActionHandle
);

/// Opaque request identifier bound to one session generation.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RequestId {
    instance: u64,
    session_slot: u16,
    session_generation: u32,
    sequence: u32,
}

impl Debug for RequestId {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RequestId(<opaque>)")
    }
}

/// Opaque proof that one shell and core agreed on the exact API version.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct NegotiatedApi {
    instance: u64,
    version: ApiVersion,
}

impl NegotiatedApi {
    /// Returns the exact negotiated version without exposing capability bits.
    #[must_use]
    pub const fn version(self) -> ApiVersion {
        self.version
    }
}

impl Debug for NegotiatedApi {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NegotiatedApi(<opaque>)")
    }
}

/// Authorization-visible lock state for one synthetic profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockStateView {
    /// Only the non-content profile shell may be rendered.
    Locked,
    /// Current-session content projections may be requested.
    Unlocked,
}

/// State of the synthetic second-device approval fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecondDeviceApprovalView {
    /// Approval has not yet been simulated.
    Pending,
    /// The fixed local approval fixture completed.
    Approved,
}

/// Fixed proof used by the local fixture instead of a password or secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticUnlockApproval {
    /// Simulated approval from the fixture's second device.
    ApprovedSecondDevice,
}

/// Minimal owned profile shell safe to render while locked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileView {
    /// Opaque profile handle.
    pub handle: ProfileHandle,
    /// Current lock state.
    pub lock_state: LockStateView,
    /// Current synthetic approval state.
    pub second_device_approval: SecondDeviceApprovalView,
    /// Fixed warning that the fixture has no real recovery material.
    pub recovery_warning: String,
}

/// Local-only fixture status; it is not product or platform-support evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct LocalServiceStatusView {
    /// Always true: this crate is an experimental fixture.
    pub experimental_linux_spike: bool,
    /// Always true: all behavior is local and synthetic.
    pub local_only: bool,
    /// Always false: the model has no network path.
    pub network_io_available: bool,
    /// Always false: this is not a stable FFI or IPC projection.
    pub stable_projection: bool,
    /// Always false: no desktop client or support claim follows.
    pub platform_supported: bool,
}

/// Owned view of one fixed synthetic room.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomView {
    /// Opaque room handle bound to its profile generation.
    pub handle: RoomHandle,
    /// Fixed non-user room label.
    pub title: String,
    /// Synthetic unread count.
    pub unread_count: u32,
}

/// Owned community and room-navigation projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomListView {
    /// Fixed synthetic community label.
    pub community_title: String,
    /// Exactly three fixture rooms.
    pub rooms: Vec<RoomView>,
}

/// Non-content type of one virtual timeline row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimelineItemKind {
    /// Fixed service-status placeholder.
    Status,
    /// Fixed attachment-metadata placeholder.
    Attachment,
    /// Fixed accessible retry placeholder.
    RetryNotice,
}

/// Owned synthetic timeline row with no conversation body or identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimelineItemView {
    /// Stable ordinal inside the virtual fixture timeline.
    pub ordinal: u32,
    /// Non-content fixture type.
    pub kind: TimelineItemKind,
    /// Fixed accessible label containing no user-controlled text.
    pub accessible_label: String,
}

/// Bounded owned timeline page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimelinePageView {
    /// Returned rows, never more than [`MAX_TIMELINE_PAGE_ITEMS`].
    pub items: Vec<TimelineItemView>,
    /// Next virtual ordinal, or `None` at the fixed fixture end.
    pub next_start: Option<u32>,
    /// Total virtual row count in the room.
    pub total_items: u32,
}

/// Bounded search result over only the fixed synthetic timeline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchResultsView {
    /// Matching fixed rows, never more than [`MAX_SEARCH_RESULTS`].
    pub items: Vec<TimelineItemView>,
    /// True when further fixture matches were intentionally omitted.
    pub truncated: bool,
}

/// Unread projection for one room.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnreadRoomView {
    /// Opaque room handle.
    pub room: RoomHandle,
    /// Synthetic unread count.
    pub unread_count: u32,
}

/// Complete fixed-size unread projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnreadStateView {
    /// Per-room state in deterministic room order.
    pub rooms: Vec<UnreadRoomView>,
    /// Saturating sum of the synthetic per-room counts.
    pub total_unread: u32,
}

/// Fixed composer body template; arbitrary conversation text is not accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComposerTemplate {
    /// Fixed status-check placeholder.
    StatusCheck,
    /// Fixed accessibility-test placeholder.
    AccessibilityCheck,
    /// Fixed retry-path placeholder.
    RetryPathCheck,
}

/// Closed set of attachment fixtures; no path or caller-provided file name is accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticAttachmentKind {
    /// Small fixed image-metadata fixture; no image bytes are present.
    ImageMetadata,
    /// Small fixed document-metadata fixture; no document bytes are present.
    DocumentMetadata,
}

/// Bounded synthetic composer draft.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComposerDraft {
    template: ComposerTemplate,
    attachments: Vec<SyntheticAttachmentKind>,
}

impl ComposerDraft {
    /// Creates a draft from a fixed template and bounded attachment kinds.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::LimitExceeded`] before retaining an oversized
    /// attachment collection.
    pub fn new(
        template: ComposerTemplate,
        attachments: Vec<SyntheticAttachmentKind>,
    ) -> Result<Self, ApiError> {
        if attachments.len() > MAX_COMPOSER_ATTACHMENTS {
            return Err(ApiError::limit(
                InputField::ComposerAttachments,
                usize_to_u64(MAX_COMPOSER_ATTACHMENTS),
                usize_to_u64(attachments.len()),
            ));
        }
        Ok(Self {
            template,
            attachments,
        })
    }

    /// Returns the closed synthetic body template.
    #[must_use]
    pub const fn template(&self) -> ComposerTemplate {
        self.template
    }

    /// Returns the bounded attachment kinds.
    #[must_use]
    pub fn attachments(&self) -> &[SyntheticAttachmentKind] {
        &self.attachments
    }
}

/// Fixed attachment media category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachmentMediaType {
    /// Synthetic image metadata.
    Image,
    /// Synthetic document metadata.
    Document,
}

/// Basis-point progress constrained to `0..=10_000`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProgressBasisPoints(u16);

impl ProgressBasisPoints {
    /// Creates bounded progress.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::LimitExceeded`] above 10,000 basis points.
    pub fn new(value: u16) -> Result<Self, ApiError> {
        if value > PROGRESS_COMPLETE {
            return Err(ApiError::limit(
                InputField::Requests,
                u64::from(PROGRESS_COMPLETE),
                u64::from(value),
            ));
        }
        Ok(Self(value))
    }

    /// Returns the progress value in basis points.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Deterministic asynchronous failure code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncFailureCode {
    /// The fixed deadline elapsed before completion.
    DeadlineExpired,
    /// Explicit synthetic transient failure used by the retry-path fixture.
    SyntheticTransient,
}

/// Deterministic cancellation reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancellationReason {
    /// Explicit caller cancellation.
    User,
}

/// Safe attachment progress/cancellation/error-retry projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachmentStateView {
    /// Request exists but has not advanced.
    Queued,
    /// Request is in progress.
    InProgress {
        /// Deterministic progress in basis points.
        progress: ProgressBasisPoints,
    },
    /// Request completed and only metadata is ready.
    Ready,
    /// Request was cancelled.
    Cancelled {
        /// Why the synthetic request stopped.
        reason: CancellationReason,
    },
    /// Request failed without retaining caller content.
    Failed {
        /// Stable synthetic failure category.
        code: AsyncFailureCode,
        /// Whether [`ClientCoreApi::retry_request`] may create a fresh request.
        retryable: bool,
    },
}

/// Owned metadata-only attachment view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachmentView {
    /// Closed synthetic attachment kind.
    pub kind: SyntheticAttachmentKind,
    /// Fixed non-user display name.
    pub display_name: String,
    /// Fixed media category.
    pub media_type: AttachmentMediaType,
    /// Declared synthetic byte count; no corresponding bytes are read.
    pub declared_size_bytes: u64,
    /// Current bounded request state.
    pub state: AttachmentStateView,
}

/// Owned composer preview containing no arbitrary conversation body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComposerView {
    /// Destination synthetic room.
    pub room: RoomHandle,
    /// Closed fixed body template.
    pub template: ComposerTemplate,
    /// Bounded metadata-only attachments.
    pub attachments: Vec<AttachmentView>,
}

/// Kind of deterministic bounded asynchronous request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncOperation {
    /// Virtual timeline preparation.
    Timeline,
    /// Fixed synthetic search preparation.
    Search,
    /// Local-only composer preview preparation.
    ComposerPreview,
    /// Metadata-only attachment preparation.
    Attachment(SyntheticAttachmentKind),
    /// Privacy-safe diagnostics preparation.
    Diagnostics,
}

/// Synthetic terminal behavior selected when constructing a fixture request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticCompletion {
    /// Complete successfully after deterministic progress steps.
    Succeed,
    /// Complete with one retryable synthetic failure.
    RetryableFailure,
}

/// Validated request plan containing no external work or caller code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestSpec {
    operation: AsyncOperation,
    completion: SyntheticCompletion,
}

impl RequestSpec {
    /// Creates a successful fixed request plan.
    #[must_use]
    pub const fn successful(operation: AsyncOperation) -> Self {
        Self {
            operation,
            completion: SyntheticCompletion::Succeed,
        }
    }

    /// Creates the accessible deterministic error/retry fixture.
    #[must_use]
    pub const fn retryable_failure(operation: AsyncOperation) -> Self {
        Self {
            operation,
            completion: SyntheticCompletion::RetryableFailure,
        }
    }

    /// Returns the fixed operation category.
    #[must_use]
    pub const fn operation(self) -> AsyncOperation {
        self.operation
    }
}

/// Safe successful terminal projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestOutputView {
    /// Timeline view data may now be requested synchronously.
    TimelineReady,
    /// Search view data may now be requested synchronously.
    SearchReady,
    /// Composer preview is locally ready; nothing was sent.
    ComposerPreviewReady,
    /// Attachment metadata is ready; no file was opened or sent.
    AttachmentMetadataReady,
    /// Privacy-safe diagnostics may now be exported.
    DiagnosticsReady,
}

/// Current request state. Exactly one terminal variant can be installed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestStatusView {
    /// Request remains pending.
    Pending {
        /// Deterministic progress in basis points.
        progress: ProgressBasisPoints,
    },
    /// Request completed successfully.
    Completed {
        /// Safe operation-specific completion category.
        output: RequestOutputView,
    },
    /// Request was cancelled.
    Cancelled {
        /// Deterministic cancellation reason.
        reason: CancellationReason,
    },
    /// Request failed.
    Failed {
        /// Stable failure category.
        code: AsyncFailureCode,
        /// Whether a fresh bounded retry may be created.
        retryable: bool,
    },
}

/// Owned request snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestSnapshot {
    /// Opaque request identifier.
    pub id: RequestId,
    /// Closed operation category.
    pub operation: AsyncOperation,
    /// Fixed deadline in synthetic monotonic milliseconds.
    pub deadline_ms: u64,
    /// Current progress or exactly one retained terminal result.
    pub status: RequestStatusView,
}

/// Safe external action type produced by strict parsing or a closed enum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalActionKind {
    /// Navigate to the fixed synthetic general room after authorization.
    OpenSyntheticRoom,
    /// Navigate to the fixed synthetic inbox after authorization.
    OpenSyntheticInbox,
}

/// Closed notification action supplied by a platform adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NotificationAction {
    /// Open the synthetic inbox after core reauthorization.
    OpenSyntheticInbox,
}

/// Authorization state of a pending external action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalActionAuthorizationView {
    /// Current unlocked authorization has not been supplied.
    Required,
    /// Authorized in the current profile unlock generation.
    Authorized,
    /// A lock/unlock transition invalidated the prior authorization.
    ReauthorizationRequired,
}

/// Inert pending external action; it cannot itself mutate durable state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingActionView {
    /// Opaque pending-action handle.
    pub handle: PendingActionHandle,
    /// Safe fixed action type.
    pub kind: ExternalActionKind,
    /// Current authorization state.
    pub authorization: ExternalActionAuthorizationView,
}

/// Authorized navigation result returned only after an explicit execution call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizedRouteView {
    /// Navigate to a profile-bound synthetic room.
    Room(RoomHandle),
    /// Navigate to the fixed synthetic inbox surface.
    Inbox,
}

/// Resource category shown only in disabled explanatory settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContributionResource {
    /// Explanatory storage limit.
    Storage,
    /// Explanatory bandwidth limit.
    Bandwidth,
    /// Explanatory compute limit.
    Compute,
}

/// Permanently disabled contribution setting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContributionSettingView {
    /// Explanatory resource category.
    pub resource: ContributionResource,
    /// Always false in this spike.
    pub enabled: bool,
    /// Fixed explanation containing no live offer or economic state.
    pub explanation: String,
}

/// Bounded privacy-safe diagnostics bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticsExport {
    format_version: ApiVersion,
    bytes: Vec<u8>,
}

impl DiagnosticsExport {
    /// Returns the diagnostics format version.
    #[must_use]
    pub const fn format_version(&self) -> ApiVersion {
        self.format_version
    }

    /// Returns bounded UTF-8 diagnostics containing counts and safety flags only.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProfileLockState {
    Locked,
    Unlocked,
}

struct ProfileState {
    lock_state: ProfileLockState,
    approved: bool,
    authorization_epoch: u32,
    unread: [u32; ROOM_COUNT],
}

struct ProfileSlot {
    generation: u32,
    state: Option<ProfileState>,
}

struct SessionState {
    profile: ProfileHandle,
    #[cfg(feature = "candidate-media-evidence")]
    call: Option<candidate_media::CallState>,
    #[cfg(feature = "candidate-media-evidence")]
    next_call: u32,
    next_request_sequence: u32,
    requests: BTreeMap<u32, RequestRecord>,
}

struct SessionSlot {
    generation: u32,
    state: Option<SessionState>,
}

#[derive(Clone, Copy)]
struct ActionState {
    profile: ProfileHandle,
    kind: ExternalActionKind,
    authorized_epoch: Option<u32>,
}

struct ActionSlot {
    generation: u32,
    state: Option<ActionState>,
}

#[derive(Clone, Copy)]
enum TerminalRequestState {
    Completed(RequestOutputView),
    Cancelled(CancellationReason),
    Failed {
        code: AsyncFailureCode,
        retryable: bool,
    },
}

#[derive(Clone, Copy)]
struct RequestRecord {
    id: RequestId,
    operation: AsyncOperation,
    completion: SyntheticCompletion,
    deadline_ms: u64,
    last_observed_ms: u64,
    authorization_epoch: u32,
    progress: u16,
    terminal: Option<TerminalRequestState>,
    retry_consumed: bool,
}

impl RequestRecord {
    fn snapshot(self) -> RequestSnapshot {
        let status = match self.terminal {
            Some(TerminalRequestState::Completed(output)) => {
                RequestStatusView::Completed { output }
            }
            Some(TerminalRequestState::Cancelled(reason)) => {
                RequestStatusView::Cancelled { reason }
            }
            Some(TerminalRequestState::Failed { code, retryable }) => RequestStatusView::Failed {
                code,
                retryable: retryable && !self.retry_consumed,
            },
            None => RequestStatusView::Pending {
                progress: ProgressBasisPoints(self.progress),
            },
        };
        RequestSnapshot {
            id: self.id,
            operation: self.operation,
            deadline_ms: self.deadline_ms,
            status,
        }
    }
}

/// Deterministic local state machine for the experimental logical client boundary.
///
/// The type owns only bounded synthetic state. It intentionally exposes no
/// transport, filesystem, operating-system, cryptographic, key, arbitrary
/// content, economic, or execution interface.
pub struct ClientCoreApi {
    instance: u64,
    profiles: Vec<ProfileSlot>,
    sessions: Vec<SessionSlot>,
    actions: Vec<ActionSlot>,
}

impl ClientCoreApi {
    /// Creates an empty local-only fixture with a process-unique opaque instance ID.
    ///
    /// Instance IDs are never accepted from a caller and are not reused during
    /// the process lifetime, so capabilities from distinct live or retired API
    /// objects cannot alias.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::GenerationExhausted`] rather than wrapping after
    /// every nonzero 64-bit instance ID has been allocated.
    pub fn new() -> Result<Self, ApiError> {
        let instance = allocate_instance_id(&NEXT_INSTANCE_ID)?;
        Ok(Self {
            instance,
            profiles: Vec::new(),
            sessions: Vec::new(),
            actions: Vec::new(),
        })
    }

    /// Returns the one exact version implemented by this instance.
    #[must_use]
    pub const fn version(&self) -> ApiVersion {
        CLIENT_CORE_API_VERSION
    }

    /// Negotiates the API using exact equality rather than a permissive range.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::VersionMismatch`] with structured version detail
    /// whenever either component differs.
    pub fn negotiate(&self, requested: ApiVersion) -> Result<NegotiatedApi, ApiError> {
        if requested != CLIENT_CORE_API_VERSION {
            return Err(ApiError {
                code: ErrorCode::VersionMismatch,
                detail: ErrorDetail::Version {
                    expected: CLIENT_CORE_API_VERSION,
                    received: requested,
                },
            });
        }
        Ok(NegotiatedApi {
            instance: self.instance,
            version: requested,
        })
    }

    fn require_negotiated(&self, negotiated: NegotiatedApi) -> Result<(), ApiError> {
        if negotiated.instance != self.instance || negotiated.version != CLIENT_CORE_API_VERSION {
            return Err(ApiError::handle(
                ErrorCode::InvalidNegotiation,
                HandleKind::Negotiation,
            ));
        }
        Ok(())
    }

    fn allocate_profile_slot(&mut self) -> Result<usize, ApiError> {
        if let Some(index) = self.profiles.iter().position(|slot| slot.state.is_none()) {
            return Ok(index);
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(ApiError::limit(
                InputField::Profiles,
                usize_to_u64(MAX_PROFILES),
                usize_to_u64(self.profiles.len().saturating_add(1)),
            ));
        }
        self.profiles.push(ProfileSlot {
            generation: 1,
            state: None,
        });
        Ok(self.profiles.len() - 1)
    }

    fn allocate_session_slot(&mut self) -> Result<usize, ApiError> {
        if let Some(index) = self.sessions.iter().position(|slot| slot.state.is_none()) {
            return Ok(index);
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(ApiError::limit(
                InputField::Sessions,
                usize_to_u64(MAX_SESSIONS),
                usize_to_u64(self.sessions.len().saturating_add(1)),
            ));
        }
        self.sessions.push(SessionSlot {
            generation: 1,
            state: None,
        });
        Ok(self.sessions.len() - 1)
    }

    fn allocate_action_slot(&mut self) -> Result<usize, ApiError> {
        if let Some(index) = self.actions.iter().position(|slot| slot.state.is_none()) {
            return Ok(index);
        }
        if self.actions.len() >= MAX_PENDING_ACTIONS {
            return Err(ApiError::limit(
                InputField::PendingActions,
                usize_to_u64(MAX_PENDING_ACTIONS),
                usize_to_u64(self.actions.len().saturating_add(1)),
            ));
        }
        self.actions.push(ActionSlot {
            generation: 1,
            state: None,
        });
        Ok(self.actions.len() - 1)
    }

    fn profile_index(&self, handle: ProfileHandle) -> Result<usize, ApiError> {
        if handle.instance != self.instance {
            return Err(ApiError::handle(
                ErrorCode::InvalidHandle,
                HandleKind::Profile,
            ));
        }
        let index = usize::from(handle.slot);
        let slot = self
            .profiles
            .get(index)
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        if slot.generation != handle.generation {
            return Err(ApiError::handle(
                ErrorCode::StaleHandle,
                HandleKind::Profile,
            ));
        }
        if slot.state.is_none() {
            return Err(ApiError::handle(
                ErrorCode::InvalidHandle,
                HandleKind::Profile,
            ));
        }
        Ok(index)
    }

    fn session_index(&self, handle: SessionHandle) -> Result<usize, ApiError> {
        if handle.instance != self.instance {
            return Err(ApiError::handle(
                ErrorCode::InvalidHandle,
                HandleKind::Session,
            ));
        }
        let index = usize::from(handle.slot);
        let slot = self
            .sessions
            .get(index)
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Session))?;
        if slot.generation != handle.generation {
            return Err(ApiError::handle(
                ErrorCode::StaleHandle,
                HandleKind::Session,
            ));
        }
        if slot.state.is_none() {
            return Err(ApiError::handle(
                ErrorCode::InvalidHandle,
                HandleKind::Session,
            ));
        }
        Ok(index)
    }

    fn action_index(&self, handle: PendingActionHandle) -> Result<usize, ApiError> {
        if handle.instance != self.instance {
            return Err(ApiError::handle(
                ErrorCode::InvalidHandle,
                HandleKind::ExternalAction,
            ));
        }
        let index = usize::from(handle.slot);
        let slot = self.actions.get(index).ok_or_else(|| {
            ApiError::handle(ErrorCode::InvalidHandle, HandleKind::ExternalAction)
        })?;
        if slot.generation != handle.generation {
            return Err(ApiError::handle(
                ErrorCode::StaleHandle,
                HandleKind::ExternalAction,
            ));
        }
        if slot.state.is_none() {
            return Err(ApiError::handle(
                ErrorCode::InvalidHandle,
                HandleKind::ExternalAction,
            ));
        }
        Ok(index)
    }

    fn session_profile(&self, session: SessionHandle) -> Result<ProfileHandle, ApiError> {
        let session_index = self.session_index(session)?;
        let state = self.sessions[session_index]
            .state
            .as_ref()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Session))?;
        self.profile_index(state.profile)?;
        Ok(state.profile)
    }

    fn unlocked_profile(&self, session: SessionHandle) -> Result<(ProfileHandle, u32), ApiError> {
        let profile = self.session_profile(session)?;
        let index = self.profile_index(profile)?;
        let state = self.profiles[index]
            .state
            .as_ref()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        if state.lock_state != ProfileLockState::Unlocked {
            return Err(ApiError::plain(ErrorCode::ProfileLocked));
        }
        Ok((profile, state.authorization_epoch))
    }

    fn profile_view_at(
        &self,
        index: usize,
        handle: ProfileHandle,
    ) -> Result<ProfileView, ApiError> {
        let state = self.profiles[index]
            .state
            .as_ref()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        Ok(ProfileView {
            handle,
            lock_state: match state.lock_state {
                ProfileLockState::Locked => LockStateView::Locked,
                ProfileLockState::Unlocked => LockStateView::Unlocked,
            },
            second_device_approval: if state.approved {
                SecondDeviceApprovalView::Approved
            } else {
                SecondDeviceApprovalView::Pending
            },
            recovery_warning: String::from(
                "Synthetic fixture only: no recovery secret exists or is accepted.",
            ),
        })
    }

    /// Creates one locked synthetic profile after exact version negotiation.
    ///
    /// No display name, identity, key, password, or recovery input is accepted.
    ///
    /// # Errors
    ///
    /// Rejects an invalid negotiation capability or profile-table exhaustion.
    pub fn create_synthetic_profile(
        &mut self,
        negotiated: NegotiatedApi,
    ) -> Result<ProfileView, ApiError> {
        self.require_negotiated(negotiated)?;
        let index = self.allocate_profile_slot()?;
        let generation = self.profiles[index].generation;
        let slot = u16::try_from(index)
            .map_err(|_| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        let handle = ProfileHandle {
            instance: self.instance,
            slot,
            generation,
        };
        self.profiles[index].state = Some(ProfileState {
            lock_state: ProfileLockState::Locked,
            approved: false,
            authorization_epoch: 0,
            unread: [5, 2, 0],
        });
        self.profile_view_at(index, handle)
    }

    /// Returns the non-content profile shell in either lock state.
    ///
    /// # Errors
    ///
    /// Rejects invalid or stale profile handles.
    pub fn profile_view(&self, profile: ProfileHandle) -> Result<ProfileView, ApiError> {
        let index = self.profile_index(profile)?;
        self.profile_view_at(index, profile)
    }

    /// Completes the fixed local second-device approval fixture.
    ///
    /// # Errors
    ///
    /// Rejects invalid or stale profile handles.
    pub fn simulate_second_device_approval(
        &mut self,
        profile: ProfileHandle,
    ) -> Result<ProfileView, ApiError> {
        let index = self.profile_index(profile)?;
        let state = self.profiles[index]
            .state
            .as_mut()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        state.approved = true;
        self.profile_view_at(index, profile)
    }

    /// Unlocks an approved synthetic profile and advances its authorization generation.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale handles, missing fixture approval, duplicate
    /// unlock, or generation exhaustion.
    pub fn unlock_profile(
        &mut self,
        profile: ProfileHandle,
        _approval: SyntheticUnlockApproval,
    ) -> Result<ProfileView, ApiError> {
        let index = self.profile_index(profile)?;
        let state = self.profiles[index]
            .state
            .as_mut()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        if !state.approved {
            return Err(ApiError::plain(ErrorCode::ApprovalRequired));
        }
        if state.lock_state == ProfileLockState::Unlocked {
            return Err(ApiError::plain(ErrorCode::AlreadyUnlocked));
        }
        state.authorization_epoch = next_generation(state.authorization_epoch)?;
        state.lock_state = ProfileLockState::Unlocked;
        self.profile_view_at(index, profile)
    }

    /// Locks a profile, advances authorization generation, and erases every
    /// retained synthetic request record in its sessions.
    ///
    /// Request sequence counters are not reset, so a request identifier issued
    /// before lock can never alias one issued after a later unlock. Removing the
    /// records both confines their views and restores the bounded request-table
    /// capacity for the next authorization generation.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale handles, a duplicate lock, or generation exhaustion.
    pub fn lock_profile(&mut self, profile: ProfileHandle) -> Result<ProfileView, ApiError> {
        let index = self.profile_index(profile)?;
        {
            let state = self.profiles[index]
                .state
                .as_mut()
                .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
            if state.lock_state == ProfileLockState::Locked {
                return Err(ApiError::plain(ErrorCode::AlreadyLocked));
            }
            state.authorization_epoch = next_generation(state.authorization_epoch)?;
            state.lock_state = ProfileLockState::Locked;
        }
        for slot in &mut self.sessions {
            if let Some(session) = slot.state.as_mut()
                && session.profile == profile
            {
                session.requests.clear();
                #[cfg(feature = "candidate-media-evidence")]
                {
                    session.call = None;
                }
            }
        }
        self.profile_view_at(index, profile)
    }

    /// Permanently retires a locked profile slot and advances its generation.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale handles, unlocked state, active sessions, or
    /// generation exhaustion. Old handles never become valid after slot reuse.
    pub fn retire_profile(&mut self, profile: ProfileHandle) -> Result<(), ApiError> {
        let index = self.profile_index(profile)?;
        let state = self.profiles[index]
            .state
            .as_ref()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        if state.lock_state != ProfileLockState::Locked {
            return Err(ApiError::plain(ErrorCode::RetirementRequiresLock));
        }
        let active_session = self.sessions.iter().any(|slot| {
            slot.state
                .as_ref()
                .is_some_and(|session| session.profile == profile)
        });
        if active_session {
            return Err(ApiError::plain(ErrorCode::ActiveSession));
        }
        let next = next_generation(self.profiles[index].generation)?;
        let action_updates = self
            .actions
            .iter()
            .enumerate()
            .filter(|(_, action)| {
                action
                    .state
                    .is_some_and(|pending| pending.profile == profile)
            })
            .map(|(action_index, action)| {
                next_generation(action.generation).map(|generation| (action_index, generation))
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.profiles[index].state = None;
        self.profiles[index].generation = next;
        for (action_index, generation) in action_updates {
            self.actions[action_index].state = None;
            self.actions[action_index].generation = generation;
        }
        Ok(())
    }

    /// Opens an opaque session for a profile after exact version negotiation.
    ///
    /// A session may open while locked so the shell can render [`ProfileView`],
    /// but all content-bearing projections still fail closed.
    ///
    /// # Errors
    ///
    /// Rejects invalid negotiation/profile handles or session-table exhaustion.
    pub fn open_session(
        &mut self,
        negotiated: NegotiatedApi,
        profile: ProfileHandle,
    ) -> Result<SessionHandle, ApiError> {
        self.require_negotiated(negotiated)?;
        self.profile_index(profile)?;
        let index = self.allocate_session_slot()?;
        let generation = self.sessions[index].generation;
        let slot = u16::try_from(index)
            .map_err(|_| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Session))?;
        let handle = SessionHandle {
            instance: self.instance,
            slot,
            generation,
        };
        self.sessions[index].state = Some(SessionState {
            profile,
            #[cfg(feature = "candidate-media-evidence")]
            call: None,
            #[cfg(feature = "candidate-media-evidence")]
            next_call: 1,
            next_request_sequence: 1,
            requests: BTreeMap::new(),
        });
        Ok(handle)
    }

    /// Closes a session and invalidates all of its request identifiers.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale handles or generation exhaustion.
    pub fn close_session(&mut self, session: SessionHandle) -> Result<(), ApiError> {
        let index = self.session_index(session)?;
        let next = next_generation(self.sessions[index].generation)?;
        self.sessions[index].state = None;
        self.sessions[index].generation = next;
        Ok(())
    }

    /// Returns explicit local-only service capability labels.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale sessions. This non-content view is available while locked.
    pub fn local_service_status(
        &self,
        session: SessionHandle,
    ) -> Result<LocalServiceStatusView, ApiError> {
        self.session_profile(session)?;
        Ok(LocalServiceStatusView {
            experimental_linux_spike: true,
            local_only: true,
            network_io_available: false,
            stable_projection: false,
            platform_supported: false,
        })
    }
}

impl ClientCoreApi {
    fn room_handle(profile: ProfileHandle, room_index: usize) -> Result<RoomHandle, ApiError> {
        let profile_slot = usize::from(profile.slot);
        let composite = profile_slot
            .checked_mul(ROOM_COUNT)
            .and_then(|value| value.checked_add(room_index))
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Room))?;
        let slot = u16::try_from(composite)
            .map_err(|_| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Room))?;
        Ok(RoomHandle {
            instance: profile.instance,
            slot,
            generation: profile.generation,
        })
    }

    fn room_index_for_session(
        &self,
        session: SessionHandle,
        room: RoomHandle,
    ) -> Result<(ProfileHandle, usize), ApiError> {
        let (profile, _) = self.unlocked_profile(session)?;
        if room.instance != self.instance {
            return Err(ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Room));
        }
        let composite = usize::from(room.slot);
        let profile_slot = composite / ROOM_COUNT;
        let room_index = composite % ROOM_COUNT;
        if profile_slot != usize::from(profile.slot) || room.generation != profile.generation {
            return Err(ApiError::handle(
                ErrorCode::CrossScopeHandle,
                HandleKind::Room,
            ));
        }
        Ok((profile, room_index))
    }

    fn room_title(index: usize) -> &'static str {
        match index {
            0 => "Synthetic general",
            1 => "Synthetic accessibility",
            _ => "Synthetic diagnostics",
        }
    }

    fn timeline_item(ordinal: u32) -> TimelineItemView {
        let (kind, label) = match ordinal % 3 {
            0 => (TimelineItemKind::Status, "Synthetic local status row"),
            1 => (
                TimelineItemKind::Attachment,
                "Synthetic attachment metadata row",
            ),
            _ => (
                TimelineItemKind::RetryNotice,
                "Synthetic retry-path announcement row",
            ),
        };
        TimelineItemView {
            ordinal,
            kind,
            accessible_label: String::from(label),
        }
    }

    /// Lists the fixed community and three profile-bound synthetic rooms.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale sessions or locked profiles.
    pub fn rooms(&self, session: SessionHandle) -> Result<RoomListView, ApiError> {
        let (profile, _) = self.unlocked_profile(session)?;
        let profile_index = self.profile_index(profile)?;
        let state = self.profiles[profile_index]
            .state
            .as_ref()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        let mut rooms = Vec::with_capacity(ROOM_COUNT);
        for index in 0..ROOM_COUNT {
            rooms.push(RoomView {
                handle: Self::room_handle(profile, index)?,
                title: String::from(Self::room_title(index)),
                unread_count: state.unread[index],
            });
        }
        Ok(RoomListView {
            community_title: String::from("Synthetic local community"),
            rooms,
        })
    }

    /// Returns one bounded virtualized timeline page with fixed placeholder rows.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale/cross-profile handles, locked profiles, a zero or
    /// oversized page count, or a cursor outside the fixed timeline.
    pub fn timeline(
        &self,
        session: SessionHandle,
        room: RoomHandle,
        start: u32,
        count: u16,
    ) -> Result<TimelinePageView, ApiError> {
        self.room_index_for_session(session, room)?;
        if count == 0 || count > MAX_TIMELINE_PAGE_ITEMS {
            return Err(ApiError::limit(
                InputField::TimelineItems,
                u64::from(MAX_TIMELINE_PAGE_ITEMS),
                u64::from(count),
            ));
        }
        if start >= SYNTHETIC_TIMELINE_ITEMS {
            return Err(ApiError::limit(
                InputField::TimelineItems,
                u64::from(SYNTHETIC_TIMELINE_ITEMS - 1),
                u64::from(start),
            ));
        }
        let requested_end = start.checked_add(u32::from(count)).ok_or_else(|| {
            ApiError::limit(InputField::TimelineItems, u64::from(u32::MAX), u64::MAX)
        })?;
        let end = requested_end.min(SYNTHETIC_TIMELINE_ITEMS);
        let result_count = usize::try_from(end - start).map_err(|_| {
            ApiError::limit(
                InputField::TimelineItems,
                u64::from(MAX_TIMELINE_PAGE_ITEMS),
                u64::from(count),
            )
        })?;
        let mut items = Vec::with_capacity(result_count);
        for ordinal in start..end {
            items.push(Self::timeline_item(ordinal));
        }
        Ok(TimelinePageView {
            items,
            next_start: (end < SYNTHETIC_TIMELINE_ITEMS).then_some(end),
            total_items: SYNTHETIC_TIMELINE_ITEMS,
        })
    }

    /// Searches only closed ASCII fixture terms: `status`, `attachment`, or `retry`.
    ///
    /// The bounded input is validated and discarded; it is never retained or
    /// included in errors or diagnostics.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale/cross-profile handles, locked profiles, oversized
    /// or invalid UTF-8/NUL input, unsupported terms, and invalid result counts.
    pub fn search(
        &self,
        session: SessionHandle,
        room: RoomHandle,
        query: &[u8],
        maximum_results: u16,
    ) -> Result<SearchResultsView, ApiError> {
        self.room_index_for_session(session, room)?;
        if maximum_results == 0 || maximum_results > MAX_SEARCH_RESULTS {
            return Err(ApiError::limit(
                InputField::SearchResults,
                u64::from(MAX_SEARCH_RESULTS),
                u64::from(maximum_results),
            ));
        }
        let term = checked_text(query, MAX_SEARCH_QUERY_BYTES, InputField::SearchQueryBytes)?;
        let remainder = match term {
            "status" => 0,
            "attachment" => 1,
            "retry" => 2,
            _ => return Err(ApiError::plain(ErrorCode::UnsupportedSyntheticValue)),
        };
        let mut items = Vec::with_capacity(usize::from(maximum_results));
        let mut ordinal = remainder;
        while items.len() < usize::from(maximum_results) && ordinal < SYNTHETIC_TIMELINE_ITEMS {
            items.push(Self::timeline_item(ordinal));
            ordinal = ordinal.saturating_add(3);
        }
        Ok(SearchResultsView {
            truncated: ordinal < SYNTHETIC_TIMELINE_ITEMS,
            items,
        })
    }

    /// Returns bounded unread state for all fixture rooms.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale sessions or locked profiles.
    pub fn unread_state(&self, session: SessionHandle) -> Result<UnreadStateView, ApiError> {
        let (profile, _) = self.unlocked_profile(session)?;
        let index = self.profile_index(profile)?;
        let state = self.profiles[index]
            .state
            .as_ref()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        let mut rooms = Vec::with_capacity(ROOM_COUNT);
        let mut total_unread = 0_u32;
        for room_index in 0..ROOM_COUNT {
            let unread_count = state.unread[room_index];
            total_unread = total_unread.saturating_add(unread_count);
            rooms.push(UnreadRoomView {
                room: Self::room_handle(profile, room_index)?,
                unread_count,
            });
        }
        Ok(UnreadStateView {
            rooms,
            total_unread,
        })
    }

    /// Marks one synthetic room read after current authorization is rechecked.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale/cross-profile handles or locked profiles.
    pub fn mark_room_read(
        &mut self,
        session: SessionHandle,
        room: RoomHandle,
    ) -> Result<UnreadStateView, ApiError> {
        let (profile, room_index) = self.room_index_for_session(session, room)?;
        let profile_index = self.profile_index(profile)?;
        let state = self.profiles[profile_index]
            .state
            .as_mut()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        state.unread[room_index] = 0;
        self.unread_state(session)
    }

    fn attachment_metadata(
        kind: SyntheticAttachmentKind,
        state: AttachmentStateView,
    ) -> AttachmentView {
        match kind {
            SyntheticAttachmentKind::ImageMetadata => AttachmentView {
                kind,
                display_name: String::from("synthetic-image-metadata.bin"),
                media_type: AttachmentMediaType::Image,
                declared_size_bytes: 32_768,
                state,
            },
            SyntheticAttachmentKind::DocumentMetadata => AttachmentView {
                kind,
                display_name: String::from("synthetic-document-metadata.bin"),
                media_type: AttachmentMediaType::Document,
                declared_size_bytes: 65_536,
                state,
            },
        }
    }

    /// Creates an owned, metadata-only composer preview for one synthetic room.
    ///
    /// It stores and sends nothing; the body is a closed enum and attachments
    /// contain no file path or bytes.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale/cross-profile handles or locked profiles.
    pub fn composer_preview(
        &self,
        session: SessionHandle,
        room: RoomHandle,
        draft: &ComposerDraft,
    ) -> Result<ComposerView, ApiError> {
        self.room_index_for_session(session, room)?;
        let attachments = draft
            .attachments()
            .iter()
            .copied()
            .map(|kind| Self::attachment_metadata(kind, AttachmentStateView::Queued))
            .collect();
        Ok(ComposerView {
            room,
            template: draft.template(),
            attachments,
        })
    }
}

impl ClientCoreApi {
    fn validate_deadline(now_ms: u64, deadline_ms: u64) -> Result<(), ApiError> {
        if deadline_ms <= now_ms {
            return Err(ApiError::deadline(
                ErrorCode::DeadlineExpired,
                deadline_ms,
                now_ms,
            ));
        }
        let window = deadline_ms - now_ms;
        if window > MAX_REQUEST_DEADLINE_WINDOW_MS {
            return Err(ApiError::limit(
                InputField::RequestDeadlineWindowMs,
                MAX_REQUEST_DEADLINE_WINDOW_MS,
                window,
            ));
        }
        Ok(())
    }

    fn request_output(operation: AsyncOperation) -> RequestOutputView {
        match operation {
            AsyncOperation::Timeline => RequestOutputView::TimelineReady,
            AsyncOperation::Search => RequestOutputView::SearchReady,
            AsyncOperation::ComposerPreview => RequestOutputView::ComposerPreviewReady,
            AsyncOperation::Attachment(_) => RequestOutputView::AttachmentMetadataReady,
            AsyncOperation::Diagnostics => RequestOutputView::DiagnosticsReady,
        }
    }

    fn request_location(
        &self,
        session: SessionHandle,
        request: RequestId,
    ) -> Result<(usize, u32, u32), ApiError> {
        let (_, current_epoch) = self.unlocked_profile(session)?;
        if request.instance != self.instance {
            return Err(ApiError::handle(
                ErrorCode::InvalidHandle,
                HandleKind::Request,
            ));
        }
        if request.session_slot != session.slot || request.session_generation != session.generation
        {
            return Err(ApiError::handle(
                ErrorCode::CrossScopeHandle,
                HandleKind::Request,
            ));
        }
        let session_index = self.session_index(session)?;
        let session_state = self.sessions[session_index]
            .state
            .as_ref()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Session))?;
        let record = session_state
            .requests
            .get(&request.sequence)
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Request))?;
        if record.id != request {
            return Err(ApiError::handle(
                ErrorCode::InvalidHandle,
                HandleKind::Request,
            ));
        }
        if record.authorization_epoch != current_epoch {
            return Err(ApiError::plain(ErrorCode::ReauthorizationRequired));
        }
        Ok((session_index, request.sequence, current_epoch))
    }

    /// Starts one bounded deterministic request record.
    ///
    /// No task, callback, thread, network operation, file operation, or caller
    /// code is launched. Call [`Self::advance_request`] synchronously to advance
    /// the fixture by one fixed progress step.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale sessions, locked profiles, expired/oversized
    /// deadlines, request-table exhaustion, or sequence exhaustion.
    pub fn start_request(
        &mut self,
        session: SessionHandle,
        spec: RequestSpec,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<RequestSnapshot, ApiError> {
        let (_, authorization_epoch) = self.unlocked_profile(session)?;
        Self::validate_deadline(now_ms, deadline_ms)?;
        let session_index = self.session_index(session)?;
        let state = self.sessions[session_index]
            .state
            .as_mut()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Session))?;
        if state.requests.len() >= MAX_REQUESTS_PER_SESSION {
            return Err(ApiError::limit(
                InputField::Requests,
                usize_to_u64(MAX_REQUESTS_PER_SESSION),
                usize_to_u64(state.requests.len().saturating_add(1)),
            ));
        }
        let sequence = state.next_request_sequence;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| ApiError::plain(ErrorCode::GenerationExhausted))?;
        let id = RequestId {
            instance: self.instance,
            session_slot: session.slot,
            session_generation: session.generation,
            sequence,
        };
        let record = RequestRecord {
            id,
            operation: spec.operation,
            completion: spec.completion,
            deadline_ms,
            last_observed_ms: now_ms,
            authorization_epoch,
            progress: 0,
            terminal: None,
            retry_consumed: false,
        };
        state.next_request_sequence = next_sequence;
        state.requests.insert(sequence, record);
        Ok(record.snapshot())
    }

    /// Advances one request by a fixed 2,500-basis-point step.
    ///
    /// The fourth successful advance installs exactly one terminal result. A
    /// time at or beyond the deadline installs one retryable deadline failure.
    /// Any later transition attempt returns
    /// [`ErrorCode::DuplicateTerminalResult`] without replacing that result.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale/cross-session request handles, locked or
    /// reauthorized profiles, time regression, or a duplicate terminal event.
    pub fn advance_request(
        &mut self,
        session: SessionHandle,
        request: RequestId,
        now_ms: u64,
    ) -> Result<RequestSnapshot, ApiError> {
        let (session_index, sequence, _) = self.request_location(session, request)?;
        let state = self.sessions[session_index]
            .state
            .as_mut()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Session))?;
        let record = state
            .requests
            .get_mut(&sequence)
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Request))?;
        if record.terminal.is_some() {
            return Err(ApiError::plain(ErrorCode::DuplicateTerminalResult));
        }
        if now_ms < record.last_observed_ms {
            return Err(ApiError::time_regression(record.last_observed_ms, now_ms));
        }
        record.last_observed_ms = now_ms;
        if now_ms >= record.deadline_ms {
            record.terminal = Some(TerminalRequestState::Failed {
                code: AsyncFailureCode::DeadlineExpired,
                retryable: true,
            });
            return Ok(record.snapshot());
        }
        record.progress = record
            .progress
            .saturating_add(REQUEST_PROGRESS_STEP)
            .min(PROGRESS_COMPLETE);
        if record.progress == PROGRESS_COMPLETE {
            record.terminal = Some(match record.completion {
                SyntheticCompletion::Succeed => {
                    TerminalRequestState::Completed(Self::request_output(record.operation))
                }
                SyntheticCompletion::RetryableFailure => TerminalRequestState::Failed {
                    code: AsyncFailureCode::SyntheticTransient,
                    retryable: true,
                },
            });
        }
        Ok(record.snapshot())
    }

    /// Cancels a pending request with exactly one terminal result.
    ///
    /// If the deadline has already elapsed, the deadline failure wins instead
    /// of a caller-selected cancellation result.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale/cross-session request handles, locked or
    /// reauthorized profiles, time regression, or duplicate terminal delivery.
    pub fn cancel_request(
        &mut self,
        session: SessionHandle,
        request: RequestId,
        now_ms: u64,
    ) -> Result<RequestSnapshot, ApiError> {
        let (session_index, sequence, _) = self.request_location(session, request)?;
        let state = self.sessions[session_index]
            .state
            .as_mut()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Session))?;
        let record = state
            .requests
            .get_mut(&sequence)
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Request))?;
        if record.terminal.is_some() {
            return Err(ApiError::plain(ErrorCode::DuplicateTerminalResult));
        }
        if now_ms < record.last_observed_ms {
            return Err(ApiError::time_regression(record.last_observed_ms, now_ms));
        }
        record.last_observed_ms = now_ms;
        record.terminal = Some(if now_ms >= record.deadline_ms {
            TerminalRequestState::Failed {
                code: AsyncFailureCode::DeadlineExpired,
                retryable: true,
            }
        } else {
            TerminalRequestState::Cancelled(CancellationReason::User)
        });
        Ok(record.snapshot())
    }

    /// Returns an idempotent state snapshot without delivering a new terminal event.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale/cross-session request handles, locked profiles, or
    /// a request invalidated by a lock transition.
    pub fn request_snapshot(
        &self,
        session: SessionHandle,
        request: RequestId,
    ) -> Result<RequestSnapshot, ApiError> {
        let (session_index, sequence, _) = self.request_location(session, request)?;
        let state = self.sessions[session_index]
            .state
            .as_ref()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Session))?;
        let record = state
            .requests
            .get(&sequence)
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Request))?;
        Ok(record.snapshot())
    }

    /// Creates one fresh successful request from one retryable terminal failure.
    ///
    /// The old terminal record remains retained with its one-use retry authority
    /// consumed, so repeated calls cannot amplify one failure into multiple
    /// requests or mistake the old result for the new request.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale/cross-session handles, locked or reauthorized
    /// profiles, non-retryable states, or invalid new request bounds.
    pub fn retry_request(
        &mut self,
        session: SessionHandle,
        failed_request: RequestId,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<RequestSnapshot, ApiError> {
        let (session_index, sequence, authorization_epoch) =
            self.request_location(session, failed_request)?;
        Self::validate_deadline(now_ms, deadline_ms)?;
        let state = self.sessions[session_index]
            .state
            .as_mut()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Session))?;
        if state.requests.len() >= MAX_REQUESTS_PER_SESSION {
            return Err(ApiError::limit(
                InputField::Requests,
                usize_to_u64(MAX_REQUESTS_PER_SESSION),
                usize_to_u64(state.requests.len().saturating_add(1)),
            ));
        }
        let operation = {
            let record = state
                .requests
                .get(&sequence)
                .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Request))?;
            match record.terminal {
                Some(TerminalRequestState::Failed {
                    retryable: true, ..
                }) if !record.retry_consumed => record.operation,
                _ => return Err(ApiError::plain(ErrorCode::RequestNotRetryable)),
            }
        };
        let new_sequence = state.next_request_sequence;
        let next_sequence = new_sequence
            .checked_add(1)
            .ok_or_else(|| ApiError::plain(ErrorCode::GenerationExhausted))?;
        let id = RequestId {
            instance: self.instance,
            session_slot: session.slot,
            session_generation: session.generation,
            sequence: new_sequence,
        };
        let new_record = RequestRecord {
            id,
            operation,
            completion: SyntheticCompletion::Succeed,
            deadline_ms,
            last_observed_ms: now_ms,
            authorization_epoch,
            progress: 0,
            terminal: None,
            retry_consumed: false,
        };
        state
            .requests
            .get_mut(&sequence)
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Request))?
            .retry_consumed = true;
        state.next_request_sequence = next_sequence;
        state.requests.insert(new_sequence, new_record);
        Ok(new_record.snapshot())
    }

    /// Projects an attachment request into metadata/progress/cancel/error-retry state.
    ///
    /// # Errors
    ///
    /// Returns all errors from [`Self::request_snapshot`] and rejects requests
    /// that are not for the supplied attachment kind.
    pub fn attachment_request_view(
        &self,
        session: SessionHandle,
        request: RequestId,
        expected_kind: SyntheticAttachmentKind,
    ) -> Result<AttachmentView, ApiError> {
        let snapshot = self.request_snapshot(session, request)?;
        if snapshot.operation != AsyncOperation::Attachment(expected_kind) {
            return Err(ApiError::plain(ErrorCode::RequestKindMismatch));
        }
        let state = match snapshot.status {
            RequestStatusView::Pending { progress } if progress.get() == 0 => {
                AttachmentStateView::Queued
            }
            RequestStatusView::Pending { progress } => AttachmentStateView::InProgress { progress },
            RequestStatusView::Completed { .. } => AttachmentStateView::Ready,
            RequestStatusView::Cancelled { reason } => AttachmentStateView::Cancelled { reason },
            RequestStatusView::Failed { code, retryable } => {
                AttachmentStateView::Failed { code, retryable }
            }
        };
        Ok(Self::attachment_metadata(expected_kind, state))
    }
}

impl ClientCoreApi {
    fn store_pending_action(
        &mut self,
        profile: ProfileHandle,
        kind: ExternalActionKind,
    ) -> Result<PendingActionView, ApiError> {
        self.profile_index(profile)?;
        let index = self.allocate_action_slot()?;
        let generation = self.actions[index].generation;
        let slot = u16::try_from(index)
            .map_err(|_| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::ExternalAction))?;
        let handle = PendingActionHandle {
            instance: self.instance,
            slot,
            generation,
        };
        self.actions[index].state = Some(ActionState {
            profile,
            kind,
            authorized_epoch: None,
        });
        Ok(PendingActionView {
            handle,
            kind,
            authorization: ExternalActionAuthorizationView::Required,
        })
    }

    /// Strictly parses a bounded deep link into an inert pending action.
    ///
    /// Only the exact ASCII routes
    /// `wobbegong-spike://room/synthetic-general` and
    /// `wobbegong-spike://inbox` are accepted. Query strings, fragments,
    /// alternate schemes, embedded NULs, invalid UTF-8, and oversized input
    /// fail closed. Input bytes are validated and discarded.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale profiles, malformed or unsupported input, and
    /// pending-action-table exhaustion.
    pub fn ingest_deep_link(
        &mut self,
        profile: ProfileHandle,
        input: &[u8],
    ) -> Result<PendingActionView, ApiError> {
        self.profile_index(profile)?;
        let route = checked_text(input, MAX_DEEP_LINK_BYTES, InputField::DeepLinkBytes)?;
        let kind = match route {
            "wobbegong-spike://room/synthetic-general" => ExternalActionKind::OpenSyntheticRoom,
            "wobbegong-spike://inbox" => ExternalActionKind::OpenSyntheticInbox,
            _ => return Err(ApiError::plain(ErrorCode::DeepLinkRejected)),
        };
        self.store_pending_action(profile, kind)
    }

    /// Converts a closed, content-free notification action into inert pending state.
    ///
    /// Notification bodies, sender names, room names, and attachment names do
    /// not cross this API.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale profiles or pending-action-table exhaustion.
    pub fn ingest_notification_action(
        &mut self,
        profile: ProfileHandle,
        action: NotificationAction,
    ) -> Result<PendingActionView, ApiError> {
        let kind = match action {
            NotificationAction::OpenSyntheticInbox => ExternalActionKind::OpenSyntheticInbox,
        };
        self.store_pending_action(profile, kind)
    }

    /// Returns safe state for one inert pending external action.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale or cross-profile handles.
    pub fn pending_action_view(
        &self,
        profile: ProfileHandle,
        action: PendingActionHandle,
    ) -> Result<PendingActionView, ApiError> {
        let profile_index = self.profile_index(profile)?;
        let action_index = self.action_index(action)?;
        let pending = self.actions[action_index].state.ok_or_else(|| {
            ApiError::handle(ErrorCode::InvalidHandle, HandleKind::ExternalAction)
        })?;
        if pending.profile != profile {
            return Err(ApiError::handle(
                ErrorCode::CrossScopeHandle,
                HandleKind::ExternalAction,
            ));
        }
        let profile_state = self.profiles[profile_index]
            .state
            .as_ref()
            .ok_or_else(|| ApiError::handle(ErrorCode::InvalidHandle, HandleKind::Profile))?;
        let authorization = match pending.authorized_epoch {
            None => ExternalActionAuthorizationView::Required,
            Some(epoch)
                if profile_state.lock_state == ProfileLockState::Unlocked
                    && epoch == profile_state.authorization_epoch =>
            {
                ExternalActionAuthorizationView::Authorized
            }
            Some(_) => ExternalActionAuthorizationView::ReauthorizationRequired,
        };
        Ok(PendingActionView {
            handle: action,
            kind: pending.kind,
            authorization,
        })
    }

    /// Reauthorizes a pending action in the current unlocked generation.
    ///
    /// Parsing or notification receipt alone never authorizes a durable effect.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale/cross-profile handles or a locked profile.
    pub fn authorize_external_action(
        &mut self,
        session: SessionHandle,
        action: PendingActionHandle,
    ) -> Result<PendingActionView, ApiError> {
        let (profile, authorization_epoch) = self.unlocked_profile(session)?;
        let action_index = self.action_index(action)?;
        let pending = self.actions[action_index].state.as_mut().ok_or_else(|| {
            ApiError::handle(ErrorCode::InvalidHandle, HandleKind::ExternalAction)
        })?;
        if pending.profile != profile {
            return Err(ApiError::handle(
                ErrorCode::CrossScopeHandle,
                HandleKind::ExternalAction,
            ));
        }
        pending.authorized_epoch = Some(authorization_epoch);
        self.pending_action_view(profile, action)
    }

    /// Executes one currently authorized route and consumes its action handle.
    ///
    /// This returns only navigation intent; it does not join a community,
    /// disclose content, access a network, or perform another durable effect.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale/cross-profile handles, locked profiles, missing
    /// authorization, authorization invalidated by lock/unlock, or generation
    /// exhaustion.
    pub fn execute_external_action(
        &mut self,
        session: SessionHandle,
        action: PendingActionHandle,
    ) -> Result<AuthorizedRouteView, ApiError> {
        let (profile, authorization_epoch) = self.unlocked_profile(session)?;
        let action_index = self.action_index(action)?;
        let pending = self.actions[action_index].state.ok_or_else(|| {
            ApiError::handle(ErrorCode::InvalidHandle, HandleKind::ExternalAction)
        })?;
        if pending.profile != profile {
            return Err(ApiError::handle(
                ErrorCode::CrossScopeHandle,
                HandleKind::ExternalAction,
            ));
        }
        match pending.authorized_epoch {
            None => return Err(ApiError::plain(ErrorCode::AuthorizationRequired)),
            Some(epoch) if epoch != authorization_epoch => {
                return Err(ApiError::plain(ErrorCode::ReauthorizationRequired));
            }
            Some(_) => {}
        }
        let route = match pending.kind {
            ExternalActionKind::OpenSyntheticRoom => {
                AuthorizedRouteView::Room(Self::room_handle(profile, 0)?)
            }
            ExternalActionKind::OpenSyntheticInbox => AuthorizedRouteView::Inbox,
        };
        let next = next_generation(self.actions[action_index].generation)?;
        self.actions[action_index].state = None;
        self.actions[action_index].generation = next;
        Ok(route)
    }

    /// Returns three explanatory contribution settings that are always disabled.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale sessions or locked profiles.
    pub fn contribution_settings(
        &self,
        session: SessionHandle,
    ) -> Result<Vec<ContributionSettingView>, ApiError> {
        self.unlocked_profile(session)?;
        Ok(vec![
            ContributionSettingView {
                resource: ContributionResource::Storage,
                enabled: false,
                explanation: String::from(
                    "Storage contribution is explanatory only; no offer is created.",
                ),
            },
            ContributionSettingView {
                resource: ContributionResource::Bandwidth,
                enabled: false,
                explanation: String::from(
                    "Bandwidth contribution is explanatory only; no relay is opened.",
                ),
            },
            ContributionSettingView {
                resource: ContributionResource::Compute,
                enabled: false,
                explanation: String::from(
                    "Compute contribution is explanatory only; no work is accepted.",
                ),
            },
        ])
    }

    /// Always denies attempted contribution activation under both moratoria.
    ///
    /// No state flag, profile state, or resource kind can make this succeed.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ProfileLocked`] before authorization, otherwise
    /// always returns [`ErrorCode::MoratoriumActive`].
    pub fn request_contribution_activation(
        &self,
        session: SessionHandle,
        _resource: ContributionResource,
    ) -> Result<(), ApiError> {
        self.unlocked_profile(session)?;
        Err(ApiError {
            code: ErrorCode::MoratoriumActive,
            detail: ErrorDetail::Moratorium {
                kind: MoratoriumKind::Both,
            },
        })
    }

    /// Exports bounded deterministic diagnostics containing counts and safety flags only.
    ///
    /// The export excludes handles, instance IDs, room labels, search input,
    /// deep links, notification state, composer templates, attachment names,
    /// profile state, and timeline rows. Counts are scoped to the profile owning
    /// the authorized session; activity belonging to another local profile is
    /// neither counted nor disclosed.
    ///
    /// # Errors
    ///
    /// Rejects invalid/stale sessions, locked profiles, a zero/oversized caller
    /// limit, or a caller limit smaller than the fixed export.
    pub fn export_diagnostics(
        &self,
        session: SessionHandle,
        maximum_bytes: usize,
    ) -> Result<DiagnosticsExport, ApiError> {
        let (profile, _) = self.unlocked_profile(session)?;
        if maximum_bytes == 0 || maximum_bytes > MAX_DIAGNOSTICS_EXPORT_BYTES {
            return Err(ApiError::limit(
                InputField::DiagnosticsBytes,
                usize_to_u64(MAX_DIAGNOSTICS_EXPORT_BYTES),
                usize_to_u64(maximum_bytes),
            ));
        }
        let active_profiles = 1_usize;
        let active_sessions = self
            .sessions
            .iter()
            .filter(|slot| {
                slot.state
                    .as_ref()
                    .is_some_and(|state| state.profile == profile)
            })
            .count();
        let pending_actions = self
            .actions
            .iter()
            .filter(|slot| slot.state.is_some_and(|pending| pending.profile == profile))
            .count();
        let mut pending_requests = 0_usize;
        let mut terminal_requests = 0_usize;
        for session_slot in &self.sessions {
            if let Some(state) = session_slot
                .state
                .as_ref()
                .filter(|state| state.profile == profile)
            {
                for request in state.requests.values() {
                    if request.terminal.is_some() {
                        terminal_requests = terminal_requests.saturating_add(1);
                    } else {
                        pending_requests = pending_requests.saturating_add(1);
                    }
                }
            }
        }
        let diagnostics = format!(
            concat!(
                "wobbegong-client-core-api-diagnostics-v1\n",
                "api=1.0\n",
                "fixture=synthetic-linux-boundary\n",
                "network=absent\n",
                "stable_projection=false\n",
                "platform_support=false\n",
                "crypto_economic_moratorium=active\n",
                "workload_safety_moratorium=active\n",
                "scope=authorized-profile\n",
                "active_profiles={}\n",
                "active_sessions={}\n",
                "pending_actions={}\n",
                "pending_requests={}\n",
                "terminal_requests={}\n"
            ),
            active_profiles, active_sessions, pending_actions, pending_requests, terminal_requests,
        );
        let bytes = diagnostics.into_bytes();
        if bytes.len() > maximum_bytes {
            return Err(ApiError::limit(
                InputField::DiagnosticsBytes,
                usize_to_u64(maximum_bytes),
                usize_to_u64(bytes.len()),
            ));
        }
        Ok(DiagnosticsExport {
            format_version: CLIENT_CORE_API_VERSION,
            bytes,
        })
    }
}

#[cfg(test)]
mod atomic_allocation_compatibility_tests {
    use super::{AtomicU64, Ordering, allocate_instance_id as allocate};
    use std::sync::{Barrier, Mutex};

    #[test]
    fn zero_and_final_identifier_follow_the_original_policy() {
        let zero = AtomicU64::new(0);
        assert!(allocate(&zero).is_err());
        assert_eq!(zero.load(Ordering::Relaxed), 0);
        let end = AtomicU64::new(u64::MAX);
        assert_eq!(allocate(&end).unwrap(), u64::MAX);
        for _ in 0..4 {
            assert!(allocate(&end).is_err());
            assert_eq!(end.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn concurrent_allocations_are_unique_and_cover_the_exact_sequence() {
        let counter = AtomicU64::new(1);
        let values = Mutex::new(Vec::new());
        let barrier = Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let (counter, values, barrier) = (&counter, &values, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..128 {
                        let value = allocate(counter).unwrap();
                        values.lock().unwrap().push(value);
                    }
                });
            }
        });
        let mut values = values.into_inner().unwrap();
        values.sort_unstable();
        assert_eq!(values, (1..=1024).collect::<Vec<_>>());
        assert_eq!(counter.load(Ordering::Relaxed), 1025);
    }

    #[test]
    fn contended_exhaustion_never_reopens_or_duplicates_the_counter() {
        let initial = u64::MAX - 8;
        let counter = AtomicU64::new(initial);
        let values = Mutex::new(Vec::new());
        let barrier = Barrier::new(16);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                let (counter, values, barrier) = (&counter, &values, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    if let Ok(value) = allocate(counter) {
                        values.lock().unwrap().push(value);
                    }
                });
            }
        });
        let mut values = values.into_inner().unwrap();
        values.sort_unstable();
        assert_eq!(values, (initial..=u64::MAX).collect::<Vec<_>>());
        assert_eq!(counter.load(Ordering::Relaxed), 0);
        for _ in 0..4 {
            assert!(allocate(&counter).is_err());
            assert_eq!(counter.load(Ordering::Relaxed), 0);
        }
    }
}
