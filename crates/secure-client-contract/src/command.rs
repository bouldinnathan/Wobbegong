//! Borrowed command syntax. Every value remains untrusted after validation.

use core::fmt;

/// Disjoint experimental command domain; not an event/carrier schema ID.
pub const COMMAND_DOMAIN_V1: &[u8] = b"org.wobbegong.secure-client.command";
/// The only syntax version accepted in this domain.
pub const COMMAND_VERSION_V1: u64 = 1;
/// Complete encoded command ceiling.
pub const MAX_COMMAND_BYTES_V1: usize = 65_536;
/// Maximum draft UTF-8 bytes, matching the endpoint text ceiling.
pub const MAX_DRAFT_BYTES_V1: usize = 8_192;
/// Maximum query UTF-8 bytes.
pub const MAX_QUERY_BYTES_V1: usize = 256;
/// Maximum inert action candidate UTF-8 bytes.
pub const MAX_ACTION_BYTES_V1: usize = 2_048;
/// Maximum opaque invite candidate bytes; not embedded invite validation.
pub const MAX_INVITE_BYTES_V1: usize = 512;
/// Maximum canonical signed recovery offer accepted as untrusted ingress.
pub const MAX_RECOVERY_OFFER_BYTES_V1: usize = 512;
/// Maximum serialized invitation file, including its fixed header.
pub const MAX_CONTACT_INVITATION_FILE_BYTES_V1: usize =
    20 + MAX_INVITE_BYTES_V1 + MAX_HISTORY_IMPORT_BYTES_V1;
/// Maximum invitation file chunk returned in one response view.
pub const MAX_CONTACT_INVITATION_CHUNK_BYTES_V1: usize = 32 * 1024;
/// Maximum untrusted complete history resource; never inline in one record.
pub const MAX_HISTORY_IMPORT_BYTES_V1: usize = 144 * 1024;
/// Maximum sequential history-import chunk, within the existing record ceiling.
pub const MAX_HISTORY_CHUNK_BYTES_V1: usize = 32 * 1024;
/// Maximum recovery conversation references.
pub const MAX_RECOVERY_REFERENCES_V1: usize = 32;

/// Content-free syntax failure, never an authorization result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandWireErrorCodeV1 {
    /// A caller limit is zero or exceeds a hard ceiling.
    InvalidLimits,
    /// The complete input/output record exceeds its allowed size.
    RecordLimit,
    /// Wrong/truncated CBOR shape, key or primitive type.
    MalformedEncoding,
    /// A CBOR head is indefinite or not shortest.
    NonCanonicalEncoding,
    /// The exact command domain is absent.
    UnsupportedDomain,
    /// The command version is unsupported.
    UnsupportedVersion,
    /// The command number is unallocated.
    UnknownCommand,
    /// A field violates a bound or its fixed shape.
    InvalidField,
    /// A reference is used in the wrong typed position.
    WrongReferenceKind,
    /// Bytes follow the complete command.
    TrailingBytes,
    /// Caller output cannot hold the complete encoding; no bytes were written.
    BufferTooSmall,
}

/// Redacted error with no caller values, bytes, offsets or backend context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommandWireErrorV1 {
    code: CommandWireErrorCodeV1,
}

impl CommandWireErrorV1 {
    pub(crate) const fn new(code: CommandWireErrorCodeV1) -> Self {
        Self { code }
    }

    /// Returns only the closed category.
    #[must_use]
    pub const fn code(self) -> CommandWireErrorCodeV1 {
        self.code
    }
}

impl fmt::Display for CommandWireErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "secure client command rejected: {:?}", self.code)
    }
}
impl core::error::Error for CommandWireErrorV1 {}

type Result<T> = core::result::Result<T, CommandWireErrorV1>;

macro_rules! selectors {
    ($name:ident, $error:ident, $($variant:ident = $number:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(u8)]
        #[doc = concat!("Closed experimental ", stringify!($name), " selector, not authority.")]
        pub enum $name {
            $(#[doc = concat!(stringify!($variant), " syntax selector.")]
              $variant = $number,)+
        }
        impl $name {
            /// Returns the fixed domain-local number, not a Rust ABI encoding.
            #[must_use]
            pub const fn number(self) -> u8 { self as u8 }
        }
        impl TryFrom<u64> for $name {
            type Error = CommandWireErrorV1;
            fn try_from(number: u64) -> Result<Self> {
                match number {
                    $($number => Ok(Self::$variant),)+
                    _ => Err(CommandWireErrorV1::new(CommandWireErrorCodeV1::$error)),
                }
            }
        }
    };
}

selectors!(
    CommandKindV1,
    UnknownCommand,
    ListProfiles = 1,
    SelectProfile = 2,
    CreateIdentity = 3,
    ResumeInitialization = 4,
    Unlock = 5,
    Lock = 6,
    ObserveLifecycle = 7,
    Detach = 8,
    VerifyContact = 9,
    ConfirmContact = 10,
    SelectConversation = 11,
    ReadPage = 12,
    Search = 13,
    PrepareDraft = 14,
    SendDm = 15,
    ObserveDelivery = 16,
    CancelPending = 17,
    Retry = 18,
    PrepareRecovery = 19,
    ConfirmRecovery = 20,
    PrepareRevocation = 21,
    RevokeDevice = 22,
    PrepareDeletion = 23,
    DeleteOwned = 24,
    ExportDiagnostics = 25,
    OpenExternalAction = 26,
    ListConversations = 27,
    BeginHistoryImport = 28,
    AppendHistoryImport = 29,
    FinishHistoryImport = 30,
    ListContactOperations = 31,
    PrepareContactAbandonment = 32,
    AbandonContactOperation = 33,
    RegisterRecoveryCandidate = 34,
    IssueContactInvitation = 35,
    ReadContactInvitation = 36,
    ReleaseContactInvitation = 37,
);

selectors!(
    ReferenceKindV1,
    WrongReferenceKind,
    Profile = 1,
    Contact = 2,
    Conversation = 3,
    Cursor = 4,
    Draft = 5,
    Operation = 6,
    Request = 7,
    Intent = 8,
    HistoryCandidate = 9,
    RecoveryCandidate = 10,
    Range = 11,
    Device = 12,
    OwnedEvent = 13,
    ContactOperation = 14,
    ContactInvitation = 15,
);

/// Requested direction for a newly signed contact invitation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ContactInvitationDirectionV1 {
    /// Invite the recipient to begin the contact confirmation.
    Offer = 1,
    /// Respond to an existing contact invitation.
    Response = 2,
}

/// Caller-selected lower limits; other argument ceilings remain fixed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommandDecodeLimitsV1 {
    pub(crate) record_bytes: usize,
    pub(crate) text_bytes: usize,
}

impl CommandDecodeLimitsV1 {
    /// Constructs nonzero lower limits, without enlarging compiled ceilings.
    ///
    /// # Errors
    /// Returns `InvalidLimits` for zero or excessive limits.
    pub fn new(record_bytes: usize, text_bytes: usize) -> Result<Self> {
        if record_bytes == 0
            || record_bytes > MAX_COMMAND_BYTES_V1
            || text_bytes == 0
            || text_bytes > MAX_DRAFT_BYTES_V1
        {
            return Err(CommandWireErrorV1::new(
                CommandWireErrorCodeV1::InvalidLimits,
            ));
        }
        Ok(Self {
            record_bytes,
            text_bytes,
        })
    }

    /// Returns the complete input ceiling.
    #[must_use]
    pub const fn record_bytes(self) -> usize {
        self.record_bytes
    }

    /// Returns the draft UTF-8 byte ceiling.
    #[must_use]
    pub const fn text_bytes(self) -> usize {
        self.text_bytes
    }
}

impl Default for CommandDecodeLimitsV1 {
    fn default() -> Self {
        Self {
            record_bytes: MAX_COMMAND_BYTES_V1,
            text_bytes: MAX_DRAFT_BYTES_V1,
        }
    }
}

/// A kind-tagged borrowed lookup candidate, never a capability or verified owner.
pub struct UntrustedReferenceV1<'a> {
    kind: ReferenceKindV1,
    opaque: &'a [u8; 16],
}

impl<'a> UntrustedReferenceV1<'a> {
    /// Validates only a nonzero opaque value for a known reference kind.
    ///
    /// # Errors
    /// Rejects an all-zero value; does not verify issuance or scope.
    pub fn new(kind: ReferenceKindV1, opaque: &'a [u8; 16]) -> Result<Self> {
        nonzero(opaque)?;
        Ok(Self { kind, opaque })
    }

    /// Returns the untrusted declared kind.
    #[must_use]
    pub const fn kind(&self) -> ReferenceKindV1 {
        self.kind
    }

    /// Borrows the opaque candidate for a later authorized registry lookup.
    #[must_use]
    pub const fn opaque(&self) -> &'a [u8; 16] {
        self.opaque
    }

    pub(crate) fn require(&self, expected: ReferenceKindV1) -> Result<()> {
        if self.kind != expected {
            return Err(CommandWireErrorV1::new(
                CommandWireErrorCodeV1::WrongReferenceKind,
            ));
        }
        nonzero(self.opaque)
    }
}

impl fmt::Debug for UntrustedReferenceV1<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UntrustedReferenceV1([redacted])")
    }
}

enum ReferenceSource<'a> {
    Values(&'a [UntrustedReferenceV1<'a>]),
    Encoded(&'a [u8]),
    OpaqueConversations(&'a [[u8; 16]]),
}

/// Nonempty, bounded, sorted recovery conversation candidates, borrowing storage.
pub struct RecoveryReferencesV1<'a> {
    source: ReferenceSource<'a>,
}

impl<'a> RecoveryReferencesV1<'a> {
    /// Borrows a sorted set of one through 32 conversation references.
    ///
    /// # Errors
    /// Rejects wrong kinds, empty/excessive/unsorted lists and duplicates.
    pub fn new(references: &'a [UntrustedReferenceV1<'a>]) -> Result<Self> {
        let value = Self {
            source: ReferenceSource::Values(references),
        };
        value.validate()?;
        Ok(value)
    }

    /// Borrows a fixed projection of opaque conversation references without allocating.
    ///
    /// This is for trusted code that already retained the validated opaque values;
    /// it performs the same nonzero, sorted, unique and count checks as `new`.
    /// # Errors
    /// Rejects empty, excessive, zero, unsorted or duplicate references.
    pub fn from_opaque_conversations(references: &'a [[u8; 16]]) -> Result<Self> {
        let value = Self {
            source: ReferenceSource::OpaqueConversations(references),
        };
        value.validate()?;
        Ok(value)
    }

    pub(crate) fn from_encoded(bytes: &'a [u8]) -> Result<Self> {
        // Each shortest bstr(17) occupies exactly 18 bytes, with kind byte 3.
        if bytes.is_empty() || bytes.len() > MAX_RECOVERY_REFERENCES_V1 * 18 {
            return Err(CommandWireErrorV1::new(
                CommandWireErrorCodeV1::InvalidField,
            ));
        }
        let (items, remainder) = bytes.as_chunks::<18>();
        if !remainder.is_empty()
            || items
                .iter()
                .any(|item| item[0] != 0x51 || item[1] != ReferenceKindV1::Conversation.number())
        {
            return Err(CommandWireErrorV1::new(
                CommandWireErrorCodeV1::InvalidField,
            ));
        }
        let value = Self {
            source: ReferenceSource::Encoded(bytes),
        };
        value.validate()?;
        Ok(value)
    }

    /// Returns the number of borrowed references.
    #[must_use]
    pub fn len(&self) -> usize {
        match self.source {
            ReferenceSource::Values(values) => values.len(),
            ReferenceSource::Encoded(bytes) => bytes.len() / 18,
            ReferenceSource::OpaqueConversations(values) => values.len(),
        }
    }

    /// Validated lists are never empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns one borrowed untrusted candidate without allocating a collection.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<UntrustedReferenceV1<'a>> {
        match self.source {
            ReferenceSource::Values(values) => {
                let value = values.get(index)?;
                Some(UntrustedReferenceV1 {
                    kind: value.kind,
                    opaque: value.opaque,
                })
            }
            ReferenceSource::Encoded(bytes) => {
                let start = index.checked_mul(18)?.checked_add(2)?;
                let opaque = bytes.get(start..start.checked_add(16)?)?.try_into().ok()?;
                UntrustedReferenceV1::new(ReferenceKindV1::Conversation, opaque).ok()
            }
            ReferenceSource::OpaqueConversations(values) => {
                UntrustedReferenceV1::new(ReferenceKindV1::Conversation, values.get(index)?).ok()
            }
        }
    }

    fn validate(&self) -> Result<()> {
        if self.is_empty() || self.len() > MAX_RECOVERY_REFERENCES_V1 {
            return Err(CommandWireErrorV1::new(
                CommandWireErrorCodeV1::InvalidField,
            ));
        }
        let mut previous: Option<&[u8; 16]> = None;
        for index in 0..self.len() {
            let value = self
                .get(index)
                .ok_or_else(|| CommandWireErrorV1::new(CommandWireErrorCodeV1::InvalidField))?;
            value.require(ReferenceKindV1::Conversation)?;
            if previous.is_some_and(|earlier| earlier >= value.opaque) {
                return Err(CommandWireErrorV1::new(
                    CommandWireErrorCodeV1::InvalidField,
                ));
            }
            previous = Some(value.opaque);
        }
        Ok(())
    }
}

impl fmt::Debug for RecoveryReferencesV1<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryReferencesV1([redacted])")
    }
}

/// Untrusted logical arguments. Constructing a variant does not validate it;
/// `UntrustedRequestV1::new` and the canonical decoder enforce the fixed shape.
/// No variant executes work or establishes ownership/authentication.
#[allow(missing_docs)] // Variant/field semantics and exact kinds are fixed in the CDDL/README.
pub enum UntrustedCommandV1<'a> {
    ListProfiles,
    SelectProfile {
        profile: UntrustedReferenceV1<'a>,
    },
    CreateIdentity,
    ResumeInitialization,
    Unlock,
    Lock,
    ObserveLifecycle,
    Detach,
    /// Detach the current profile and request its local recovery window.
    /// The parent still authorizes the selected profile and completes cleanup.
    DetachForRecovery,
    VerifyContact {
        invite: &'a [u8],
        history: UntrustedReferenceV1<'a>,
    },
    ConfirmContact {
        intent: UntrustedReferenceV1<'a>,
    },
    SelectConversation {
        contact: UntrustedReferenceV1<'a>,
    },
    ReadPage {
        conversation: UntrustedReferenceV1<'a>,
        count: u8,
        cursor: Option<UntrustedReferenceV1<'a>>,
    },
    Search {
        conversation: UntrustedReferenceV1<'a>,
        query: &'a str,
        count: u8,
        cursor: Option<UntrustedReferenceV1<'a>>,
    },
    PrepareDraft {
        conversation: UntrustedReferenceV1<'a>,
        body: &'a str,
    },
    SendDm {
        draft: UntrustedReferenceV1<'a>,
    },
    ObserveDelivery {
        operation: UntrustedReferenceV1<'a>,
    },
    CancelPending {
        request: UntrustedReferenceV1<'a>,
    },
    Retry {
        operation: UntrustedReferenceV1<'a>,
    },
    PrepareRecovery {
        candidate: UntrustedReferenceV1<'a>,
        conversations: RecoveryReferencesV1<'a>,
        range: UntrustedReferenceV1<'a>,
    },
    ConfirmRecovery {
        intent: UntrustedReferenceV1<'a>,
    },
    PrepareRevocation {
        device: UntrustedReferenceV1<'a>,
    },
    RevokeDevice {
        intent: UntrustedReferenceV1<'a>,
    },
    PrepareDeletion {
        event: UntrustedReferenceV1<'a>,
    },
    DeleteOwned {
        intent: UntrustedReferenceV1<'a>,
    },
    ExportDiagnostics,
    OpenExternalAction {
        candidate: &'a str,
    },
    ListConversations {
        count: u8,
        cursor: Option<UntrustedReferenceV1<'a>>,
    },
    BeginHistoryImport {
        total_bytes: u32,
    },
    AppendHistoryImport {
        candidate: UntrustedReferenceV1<'a>,
        offset: u32,
        bytes: &'a [u8],
    },
    FinishHistoryImport {
        candidate: UntrustedReferenceV1<'a>,
    },
    ListContactOperations {
        cursor: Option<UntrustedReferenceV1<'a>>,
    },
    PrepareContactAbandonment {
        operation: UntrustedReferenceV1<'a>,
    },
    AbandonContactOperation {
        intent: UntrustedReferenceV1<'a>,
    },
    RegisterRecoveryCandidate {
        offer: &'a [u8],
    },
    /// Request one fresh invitation file from the currently selected native owner.
    IssueContactInvitation {
        /// Direction to sign into the new invitation.
        direction: ContactInvitationDirectionV1,
    },
    /// Read one bounded chunk from a previously issued invitation file.
    ReadContactInvitation {
        invitation: UntrustedReferenceV1<'a>,
        offset: u32,
    },
    /// Release the retained invitation file and its remaining chunks.
    ///
    /// A successful cleanup reply is terminal-only: `Succeeded` with
    /// `NotApplicable`, no refusal, and no view token. It neither revokes the
    /// signed invitation nor proves deletion of copies outside the core owner.
    ReleaseContactInvitation {
        invitation: UntrustedReferenceV1<'a>,
    },
}

impl UntrustedCommandV1<'_> {
    /// Returns a syntax selector only, not an admitted operation.
    #[must_use]
    pub const fn kind(&self) -> CommandKindV1 {
        match self {
            Self::ListProfiles => CommandKindV1::ListProfiles,
            Self::SelectProfile { .. } => CommandKindV1::SelectProfile,
            Self::CreateIdentity => CommandKindV1::CreateIdentity,
            Self::ResumeInitialization => CommandKindV1::ResumeInitialization,
            Self::Unlock => CommandKindV1::Unlock,
            Self::Lock => CommandKindV1::Lock,
            Self::ObserveLifecycle => CommandKindV1::ObserveLifecycle,
            Self::Detach | Self::DetachForRecovery => CommandKindV1::Detach,
            Self::VerifyContact { .. } => CommandKindV1::VerifyContact,
            Self::ConfirmContact { .. } => CommandKindV1::ConfirmContact,
            Self::SelectConversation { .. } => CommandKindV1::SelectConversation,
            Self::ReadPage { .. } => CommandKindV1::ReadPage,
            Self::Search { .. } => CommandKindV1::Search,
            Self::PrepareDraft { .. } => CommandKindV1::PrepareDraft,
            Self::SendDm { .. } => CommandKindV1::SendDm,
            Self::ObserveDelivery { .. } => CommandKindV1::ObserveDelivery,
            Self::CancelPending { .. } => CommandKindV1::CancelPending,
            Self::Retry { .. } => CommandKindV1::Retry,
            Self::PrepareRecovery { .. } => CommandKindV1::PrepareRecovery,
            Self::ConfirmRecovery { .. } => CommandKindV1::ConfirmRecovery,
            Self::PrepareRevocation { .. } => CommandKindV1::PrepareRevocation,
            Self::RevokeDevice { .. } => CommandKindV1::RevokeDevice,
            Self::PrepareDeletion { .. } => CommandKindV1::PrepareDeletion,
            Self::DeleteOwned { .. } => CommandKindV1::DeleteOwned,
            Self::ExportDiagnostics => CommandKindV1::ExportDiagnostics,
            Self::OpenExternalAction { .. } => CommandKindV1::OpenExternalAction,
            Self::ListConversations { .. } => CommandKindV1::ListConversations,
            Self::BeginHistoryImport { .. } => CommandKindV1::BeginHistoryImport,
            Self::AppendHistoryImport { .. } => CommandKindV1::AppendHistoryImport,
            Self::FinishHistoryImport { .. } => CommandKindV1::FinishHistoryImport,
            Self::ListContactOperations { .. } => CommandKindV1::ListContactOperations,
            Self::PrepareContactAbandonment { .. } => CommandKindV1::PrepareContactAbandonment,
            Self::AbandonContactOperation { .. } => CommandKindV1::AbandonContactOperation,
            Self::RegisterRecoveryCandidate { .. } => CommandKindV1::RegisterRecoveryCandidate,
            Self::IssueContactInvitation { .. } => CommandKindV1::IssueContactInvitation,
            Self::ReadContactInvitation { .. } => CommandKindV1::ReadContactInvitation,
            Self::ReleaseContactInvitation { .. } => CommandKindV1::ReleaseContactInvitation,
        }
    }

    pub(crate) fn validate(&self, text_limit: usize) -> Result<()> {
        use ReferenceKindV1 as Kind;
        match self {
            Self::ListProfiles
            | Self::CreateIdentity
            | Self::ResumeInitialization
            | Self::Unlock
            | Self::Lock
            | Self::ObserveLifecycle
            | Self::Detach
            | Self::DetachForRecovery
            | Self::ExportDiagnostics
            | Self::IssueContactInvitation { .. } => Ok(()),
            Self::ReadContactInvitation { invitation, offset } => {
                validate_contact_invitation_read(invitation, *offset)
            }
            Self::ReleaseContactInvitation { invitation } => {
                invitation.require(Kind::ContactInvitation)
            }
            Self::RegisterRecoveryCandidate { offer } => {
                length(offer.len(), MAX_RECOVERY_OFFER_BYTES_V1)
            }
            Self::SelectProfile { profile } => profile.require(Kind::Profile),
            Self::VerifyContact { invite, history } => {
                length(invite.len(), MAX_INVITE_BYTES_V1)?;
                history.require(Kind::HistoryCandidate)
            }
            Self::ConfirmContact { intent }
            | Self::AbandonContactOperation { intent }
            | Self::ConfirmRecovery { intent }
            | Self::RevokeDevice { intent }
            | Self::DeleteOwned { intent } => intent.require(Kind::Intent),
            Self::SelectConversation { contact } => contact.require(Kind::Contact),
            Self::ReadPage {
                conversation,
                count,
                cursor,
            } => page(conversation, *count, cursor.as_ref()),
            Self::Search {
                conversation,
                query,
                count,
                cursor,
            } => {
                page(conversation, *count, cursor.as_ref())?;
                length(query.len(), MAX_QUERY_BYTES_V1)
            }
            Self::PrepareDraft { conversation, body } => {
                conversation.require(Kind::Conversation)?;
                length(body.len(), text_limit)
            }
            Self::SendDm { draft } => draft.require(Kind::Draft),
            Self::ObserveDelivery { operation } | Self::Retry { operation } => {
                operation.require(Kind::Operation)
            }
            Self::CancelPending { request } => request.require(Kind::Request),
            Self::PrepareRecovery {
                candidate,
                conversations,
                range,
            } => {
                candidate.require(Kind::RecoveryCandidate)?;
                conversations.validate()?;
                range.require(Kind::Range)
            }
            Self::PrepareRevocation { device } => device.require(Kind::Device),
            Self::PrepareDeletion { event } => event.require(Kind::OwnedEvent),
            Self::OpenExternalAction { candidate } => length(candidate.len(), MAX_ACTION_BYTES_V1),
            Self::BeginHistoryImport { total_bytes } => validate_history_import(*total_bytes),
            Self::AppendHistoryImport {
                candidate,
                offset,
                bytes,
            } => {
                candidate.require(Kind::HistoryCandidate)?;
                length(bytes.len(), MAX_HISTORY_CHUNK_BYTES_V1)?;
                let end = u64::from(*offset) + bytes.len() as u64;
                if end > MAX_HISTORY_IMPORT_BYTES_V1 as u64 {
                    return Err(CommandWireErrorV1::new(
                        CommandWireErrorCodeV1::InvalidField,
                    ));
                }
                Ok(())
            }
            Self::FinishHistoryImport { candidate } => candidate.require(Kind::HistoryCandidate),
            Self::ListContactOperations { cursor } => cursor
                .as_ref()
                .map_or(Ok(()), |cursor| cursor.require(Kind::Cursor)),
            Self::PrepareContactAbandonment { operation } => {
                operation.require(Kind::ContactOperation)
            }
            Self::ListConversations { count, cursor } => {
                length(usize::from(*count), 32)?;
                if let Some(cursor) = cursor {
                    cursor.require(Kind::Cursor)?;
                }
                Ok(())
            }
        }
    }
}

fn validate_contact_invitation_read(
    invitation: &UntrustedReferenceV1<'_>,
    offset: u32,
) -> Result<()> {
    if u64::from(offset) >= MAX_CONTACT_INVITATION_FILE_BYTES_V1 as u64 {
        return Err(CommandWireErrorV1::new(
            CommandWireErrorCodeV1::InvalidField,
        ));
    }
    invitation.require(ReferenceKindV1::ContactInvitation)
}

fn validate_history_import(total_bytes: u32) -> Result<()> {
    length(
        usize::try_from(total_bytes)
            .map_err(|_| CommandWireErrorV1::new(CommandWireErrorCodeV1::InvalidField))?,
        MAX_HISTORY_IMPORT_BYTES_V1,
    )
}

impl fmt::Debug for UntrustedCommandV1<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UntrustedCommandV1([redacted])")
    }
}

/// Shape-checked but unauthenticated request. No equality implies authority.
pub struct UntrustedRequestV1<'a> {
    attachment: &'a [u8; 16],
    request_id: u64,
    command: UntrustedCommandV1<'a>,
}

impl<'a> UntrustedRequestV1<'a> {
    /// Checks nonzero identifiers and fixed command bounds, not live admission.
    ///
    /// # Errors
    /// Rejects zero identifiers, bad argument kinds, bounds or selection order.
    pub fn new(
        attachment: &'a [u8; 16],
        request_id: u64,
        command: UntrustedCommandV1<'a>,
    ) -> Result<Self> {
        nonzero(attachment)?;
        if request_id == 0 {
            return Err(CommandWireErrorV1::new(
                CommandWireErrorCodeV1::InvalidField,
            ));
        }
        command.validate(MAX_DRAFT_BYTES_V1)?;
        Ok(Self {
            attachment,
            request_id,
            command,
        })
    }

    /// Returns the untrusted claimed attachment incarnation.
    #[must_use]
    pub const fn attachment(&self) -> &'a [u8; 16] {
        self.attachment
    }

    /// Returns the untrusted request number; no sequencing check occurred.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Borrows the shape-checked, still untrusted arguments.
    #[must_use]
    pub const fn command(&self) -> &UntrustedCommandV1<'a> {
        &self.command
    }
}

impl fmt::Debug for UntrustedRequestV1<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UntrustedRequestV1([redacted])")
    }
}

fn nonzero(bytes: &[u8; 16]) -> Result<()> {
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(CommandWireErrorV1::new(
            CommandWireErrorCodeV1::InvalidField,
        ));
    }
    Ok(())
}

fn length(actual: usize, maximum: usize) -> Result<()> {
    if actual == 0 || actual > maximum {
        return Err(CommandWireErrorV1::new(
            CommandWireErrorCodeV1::InvalidField,
        ));
    }
    Ok(())
}

fn page(
    conversation: &UntrustedReferenceV1<'_>,
    count: u8,
    cursor: Option<&UntrustedReferenceV1<'_>>,
) -> Result<()> {
    conversation.require(ReferenceKindV1::Conversation)?;
    length(usize::from(count), 64)?;
    if let Some(cursor) = cursor {
        cursor.require(ReferenceKindV1::Cursor)?;
    }
    Ok(())
}
