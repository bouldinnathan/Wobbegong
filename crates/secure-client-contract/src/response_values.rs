//! Closed experimental syntax selectors; none is an observed native fact.
use core::fmt;

/// Disjoint response domain; not the existing command or secure-v1 domain.
pub const RESPONSE_DOMAIN_V1: &[u8] = b"org.wobbegong.secure-client.response";
/// Disjoint GUI-to-core control domain.
pub const CONTROL_DOMAIN_V1: &[u8] = b"org.wobbegong.secure-client.control";
/// Fixed-suite declaration, not peer or process authentication.
pub const PROTOCOL_DOMAIN_V1: &[u8] = b"org.wobbegong.secure-client.protocol";
/// Exact syntax version in all three new experimental domains.
pub const RESPONSE_VERSION_V1: u64 = 1;
/// Full encoded response ceiling, including its envelope and payload.
pub const MAX_RESPONSE_BYTES_V1: usize = 65_536;
/// Full encoded small-control/hello ceiling.
pub const MAX_CONTROL_BYTES_V1: usize = 1_024;
/// Maximum CBOR items in a complete response, enforced before each head.
pub const MAX_RESPONSE_ITEMS_V1: usize = 1_024;

/// Content-free structural refusal; not an operation outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseWireErrorCodeV1 {
    /// Zero or increased caller ceiling.
    InvalidLimits,
    /// Input/output/item ceiling exceeded.
    RecordLimit,
    /// Wrong type, key, length or truncated encoding.
    MalformedEncoding,
    /// Indefinite or nonminimal CBOR.
    NonCanonicalEncoding,
    /// Wrong exact domain.
    UnsupportedDomain,
    /// Wrong version or fixed composite suite.
    UnsupportedVersion,
    /// Unallocated closed selector.
    UnknownSelector,
    /// Field bound or nonzero requirement failed.
    InvalidField,
    /// Typed reference is in the wrong position.
    WrongReferenceKind,
    /// Individually valid fields contradict the fixed grammar.
    InvalidRelation,
    /// Bytes follow the complete record.
    TrailingBytes,
    /// Preflight refused output without writing any bytes.
    BufferTooSmall,
}

/// Redacted syntax error with no payload, identifier, offset or native context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponseWireErrorV1(pub(crate) ResponseWireErrorCodeV1);
impl ResponseWireErrorV1 {
    /// Return the closed syntax category only.
    #[must_use]
    pub const fn code(self) -> ResponseWireErrorCodeV1 {
        self.0
    }
}
impl fmt::Display for ResponseWireErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "secure client response syntax rejected: {:?}", self.0)
    }
}
impl core::error::Error for ResponseWireErrorV1 {}
pub(crate) type Result<T> = core::result::Result<T, ResponseWireErrorV1>;

macro_rules! selectors {
    ($name:ident, $($variant:ident = $number:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(u8)]
        #[doc = concat!("Closed experimental ", stringify!($name), "; syntax, not authority.")]
        pub enum $name {
            $(#[doc = concat!(stringify!($variant), " candidate selector.")]
            $variant = $number,)+
        }
        impl $name {
            /// Exact experimental domain-local integer, not Rust ABI bytes.
            #[must_use]
            pub const fn number(self) -> u8 { self as u8 }
        }
        impl TryFrom<u64> for $name {
            type Error = ResponseWireErrorV1;
            fn try_from(value: u64) -> Result<Self> {
                match value {
                    $($number => Ok(Self::$variant),)+
                    _ => Err(ResponseWireErrorV1(ResponseWireErrorCodeV1::UnknownSelector)),
                }
            }
        }
    };
}

selectors!(
    ResponseKindV1,
    RequestRejected = 1,
    RequestAccepted = 2,
    TerminalNotice = 3,
    ViewReady = 4,
    ViewDelivery = 5,
    ViewUnavailable = 6,
    ObservationUpdate = 7,
    ObservationEnded = 8,
    Invalidation = 9,
    ControlReceipt = 10
);
selectors!(
    ControlKindV1,
    ConsumeView = 1,
    ReleaseView = 2,
    AcknowledgeTerminal = 3,
    StopObservation = 4,
    ReleaseResource = 5
);
selectors!(
    ViewKindV1,
    ProfileList = 1,
    Lifecycle = 2,
    Initialization = 3,
    LockStatus = 4,
    LifecycleSubscription = 5,
    Detached = 6,
    ContactComparison = 7,
    Contact = 8,
    Conversation = 9,
    MessagePage = 10,
    SearchPage = 11,
    DraftPreview = 12,
    Operation = 13,
    DeliverySubscription = 14,
    Cancellation = 15,
    RecoveryPreview = 16,
    RecoveryOutcome = 17,
    RevocationPreview = 18,
    RevocationOutcome = 19,
    DeletionPreview = 20,
    DeletionOutcome = 21,
    RedactedDiagnostics = 22,
    InertNavigation = 23,
    LifecycleObservation = 24,
    DeliveryObservation = 25,
    ConversationList = 26,
    HistoryImport = 27,
    ContactOperationList = 28,
    ContactAbandonmentPreview = 29,
    ContactAbandonmentOutcome = 30,
    RecoveryCandidate = 31,
    ContactInvitation = 32
);
selectors!(
    ContactOperationPhaseV1,
    Prepared = 1,
    Applied = 2,
    AlreadyApplied = 3,
    Abandoned = 4
);
selectors!(
    LifecycleStateV1,
    Locked = 1,
    Unlocking = 2,
    Unlocked = 3,
    Unavailable = 4,
    Fenced = 5
);
selectors!(
    RefusalV1,
    Unsupported = 1,
    Invalid = 2,
    Limit = 3,
    Busy = 4,
    Stale = 5,
    Closed = 6,
    Locked = 7,
    Unavailable = 8,
    Fenced = 9,
    NotAuthorized = 10,
    Expired = 11,
    Cancelled = 12,
    Indeterminate = 13
);
selectors!(
    EffectDispositionV1,
    NotApplicable = 1,
    NotApplied = 2,
    Committed = 3,
    Indeterminate = 4
);
selectors!(ApplicationDispositionV1, Applied = 1, AlreadyApplied = 2);
selectors!(
    PropagationStateV1,
    NotStarted = 1,
    Pending = 2,
    Partial = 3,
    DeclaredTargetsSatisfied = 4,
    Indeterminate = 5
);
selectors!(CleanupStateV1, Unacknowledged = 1, Quiesced = 2);
selectors!(CompletionV1, Succeeded = 1, Refused = 2);
selectors!(
    ControlDispositionV1,
    Applied = 1,
    NoCurrentTarget = 2,
    Refused = 3
);
selectors!(
    DeliveryStateV1,
    LocalQueued = 1,
    SubmissionIndeterminate = 2,
    CarrierAccepted = 3,
    CarrierStored = 4,
    CarrierPartial = 5,
    RecipientAcknowledged = 6,
    CancellationIndeterminate = 7,
    CancellationTooLate = 8,
    Cancelled = 9,
    Expired = 10,
    BlockedByPolicy = 11,
    Unavailable = 12
);
selectors!(
    InitializationProgressV1,
    Initialized = 1,
    Reconciled = 2,
    ReconciliationRequired = 3
);
selectors!(AuthorV1, SelfAuthored = 1, Peer = 2);
selectors!(
    CancellationDispositionV1,
    CancelledBeforeEffect = 1,
    CancellationRequested = 2,
    AlreadyTerminal = 3,
    UnknownTarget = 4
);
selectors!(
    NavigationActionV1,
    Profile = 1,
    Conversation = 2,
    Settings = 3,
    Dismiss = 4
);
selectors!(
    ObservationEndReasonV1,
    Stopped = 1,
    AuthorizationLost = 2,
    ProfileChanged = 3,
    Unavailable = 4,
    Fenced = 5,
    Expired = 6,
    SequenceExhausted = 7
);
selectors!(ProtocolRoleV1, Core = 1, Gui = 2);
selectors!(ProtocolLaneV1, Control = 1, Data = 2);

/// Caller-lowered limits. Structural and small-control ceilings remain compiled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponseDecodeLimitsV1 {
    pub(crate) record: usize,
    pub(crate) text: usize,
    pub(crate) page: usize,
}
impl ResponseDecodeLimitsV1 {
    /// Lower complete-record, body-text and page-item ceilings.
    /// # Errors
    /// Rejects zero or any limit above 65536, 8192 or 64 respectively.
    pub fn new(record: usize, text: usize, page: usize) -> Result<Self> {
        if !(1..=MAX_RESPONSE_BYTES_V1).contains(&record)
            || !(1..=8192).contains(&text)
            || !(1..=64).contains(&page)
        {
            return Err(ResponseWireErrorV1(ResponseWireErrorCodeV1::InvalidLimits));
        }
        Ok(Self { record, text, page })
    }
    /// Complete input ceiling.
    #[must_use]
    pub const fn record_bytes(self) -> usize {
        self.record
    }
    /// Individual message/draft UTF-8 byte ceiling.
    #[must_use]
    pub const fn text_bytes(self) -> usize {
        self.text
    }
    /// Maximum message-page entries.
    #[must_use]
    pub const fn page_items(self) -> usize {
        self.page
    }
}
impl Default for ResponseDecodeLimitsV1 {
    fn default() -> Self {
        Self {
            record: MAX_RESPONSE_BYTES_V1,
            text: 8192,
            page: 64,
        }
    }
}

pub(crate) fn require(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(ResponseWireErrorV1(ResponseWireErrorCodeV1::InvalidField))
    }
}
pub(crate) fn relation(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(ResponseWireErrorV1(
            ResponseWireErrorCodeV1::InvalidRelation,
        ))
    }
}
pub(crate) fn nonzero(value: &[u8; 16]) -> Result<()> {
    require(value.iter().any(|byte| *byte != 0))
}

impl ViewKindV1 {
    /// Fixed view family when an existing command publishes `ViewReady`.
    ///
    /// This mapping never requires a successful command to publish a view. In
    /// particular, `ReleaseContactInvitation` has the contact-invitation family
    /// only for response-shape validation; its successful cleanup terminal is
    /// intentionally viewless.
    #[must_use]
    pub const fn for_command(command: crate::command::CommandKindV1) -> Self {
        use crate::command::CommandKindV1 as C;
        match command {
            C::ListProfiles => Self::ProfileList,
            C::SelectProfile | C::Unlock => Self::Lifecycle,
            C::CreateIdentity | C::ResumeInitialization => Self::Initialization,
            C::Lock => Self::LockStatus,
            C::ObserveLifecycle => Self::LifecycleSubscription,
            C::Detach => Self::Detached,
            C::VerifyContact => Self::ContactComparison,
            C::ConfirmContact => Self::Contact,
            C::SelectConversation => Self::Conversation,
            C::ReadPage => Self::MessagePage,
            C::Search => Self::SearchPage,
            C::PrepareDraft => Self::DraftPreview,
            C::SendDm | C::Retry => Self::Operation,
            C::ObserveDelivery => Self::DeliverySubscription,
            C::CancelPending => Self::Cancellation,
            C::PrepareRecovery => Self::RecoveryPreview,
            C::ConfirmRecovery => Self::RecoveryOutcome,
            C::RegisterRecoveryCandidate => Self::RecoveryCandidate,
            C::IssueContactInvitation | C::ReadContactInvitation | C::ReleaseContactInvitation => {
                Self::ContactInvitation
            }
            C::PrepareRevocation => Self::RevocationPreview,
            C::RevokeDevice => Self::RevocationOutcome,
            C::PrepareDeletion => Self::DeletionPreview,
            C::DeleteOwned => Self::DeletionOutcome,
            C::ExportDiagnostics => Self::RedactedDiagnostics,
            C::OpenExternalAction => Self::InertNavigation,
            C::ListConversations => Self::ConversationList,
            C::ListContactOperations => Self::ContactOperationList,
            C::PrepareContactAbandonment => Self::ContactAbandonmentPreview,
            C::AbandonContactOperation => Self::ContactAbandonmentOutcome,
            C::BeginHistoryImport | C::AppendHistoryImport | C::FinishHistoryImport => {
                Self::HistoryImport
            }
        }
    }
}

pub(crate) const fn persistent(command: crate::command::CommandKindV1) -> bool {
    use crate::command::CommandKindV1 as C;
    matches!(
        command,
        C::CreateIdentity
            | C::ResumeInitialization
            | C::ConfirmContact
            | C::SendDm
            | C::Retry
            | C::ConfirmRecovery
            | C::RevokeDevice
            | C::DeleteOwned
            | C::AbandonContactOperation
    )
}
