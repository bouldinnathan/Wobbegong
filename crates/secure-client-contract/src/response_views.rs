//! Borrowed, bounded view candidates, never authorized snapshots.
use crate::command::{RecoveryReferencesV1, ReferenceKindV1, UntrustedReferenceV1};
pub use crate::contact_operation_views::{ContactOperationEntriesV1, ContactOperationEntryV1};
use crate::response_values::{
    ApplicationDispositionV1, AuthorV1, CancellationDispositionV1, CleanupStateV1, DeliveryStateV1,
    EffectDispositionV1, InitializationProgressV1, LifecycleStateV1, NavigationActionV1,
    PropagationStateV1, ResponseWireErrorCodeV1, ResponseWireErrorV1, ViewKindV1,
};
use crate::response_values::{Result, relation, require};
use core::fmt;

/// One profile-list candidate. Ordinals are labels, never registry authority.
#[allow(missing_docs)]
pub struct ProfileEntryV1<'a> {
    pub profile: UntrustedReferenceV1<'a>,
    pub ordinal: u8,
}
/// One conversation candidate, not proof of a pin, fresh comparison or ownership.
#[allow(missing_docs)]
pub struct ConversationEntryV1<'a> {
    pub conversation: UntrustedReferenceV1<'a>,
    pub ordinal: u8,
    pub peer_identity: &'a [u8; 32],
}
/// One literal message candidate, not an authenticated message or repository row.
#[allow(missing_docs)]
pub struct MessageItemV1<'a> {
    pub ordinal: u8,
    pub author: AuthorV1,
    pub body: &'a str,
    pub owned_event: Option<UntrustedReferenceV1<'a>>,
}

enum ProfileSource<'a> {
    Values(&'a [ProfileEntryV1<'a>]),
    Encoded(&'a [u8], usize),
}
/// At most four borrowed, ordered and distinct profile candidates.
pub struct ProfileEntriesV1<'a> {
    source: ProfileSource<'a>,
}
enum ConversationSource<'a> {
    Values(&'a [ConversationEntryV1<'a>]),
    Encoded(&'a [u8], usize),
}
/// At most 32 borrowed one-to-one conversation candidates, never an issued registry.
pub struct ConversationEntriesV1<'a> {
    source: ConversationSource<'a>,
}
enum MessageSource<'a> {
    Values(&'a [MessageItemV1<'a>]),
    Encoded(&'a [u8], usize),
}
/// At most 64 borrowed message candidates. The enclosing encoder checks full size.
pub struct MessageItemsV1<'a> {
    source: MessageSource<'a>,
}

fn borrow_ref<'a>(value: &UntrustedReferenceV1<'a>) -> Option<UntrustedReferenceV1<'a>> {
    UntrustedReferenceV1::new(value.kind(), value.opaque()).ok()
}
impl<'a> ProfileEntriesV1<'a> {
    /// Borrow entries without copying. An empty profile list is valid.
    /// # Errors
    /// Refuses excessive, duplicate, unordered or wrong-kind entries.
    pub fn new(values: &'a [ProfileEntryV1<'a>]) -> Result<Self> {
        let value = Self {
            source: ProfileSource::Values(values),
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn from_encoded(bytes: &'a [u8], count: usize) -> Result<Self> {
        let value = Self {
            source: ProfileSource::Encoded(bytes, count),
        };
        value.validate()?;
        Ok(value)
    }
    /// Number of borrowed profile entries.
    #[must_use]
    pub fn len(&self) -> usize {
        match self.source {
            ProfileSource::Values(v) => v.len(),
            ProfileSource::Encoded(_, n) => n,
        }
    }
    /// Whether the profile list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Returns one borrowed candidate. Re-decoding is bounded by four entries.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<ProfileEntryV1<'a>> {
        if index >= self.len() {
            return None;
        }
        match self.source {
            ProfileSource::Values(v) => {
                let v = v.get(index)?;
                Some(ProfileEntryV1 {
                    profile: borrow_ref(&v.profile)?,
                    ordinal: v.ordinal,
                })
            }
            ProfileSource::Encoded(bytes, _) => {
                crate::response_codec::profile_at(bytes, index).ok()
            }
        }
    }
    fn validate(&self) -> Result<()> {
        require(self.len() <= 4)?;
        let mut previous = 0;
        for index in 0..self.len() {
            let entry = self
                .get(index)
                .ok_or(ResponseWireErrorV1(ResponseWireErrorCodeV1::InvalidField))?;
            require(
                entry.profile.kind() == ReferenceKindV1::Profile
                    && (1..=4).contains(&entry.ordinal)
                    && entry.ordinal > previous,
            )?;
            for earlier in 0..index {
                let other = self
                    .get(earlier)
                    .ok_or(ResponseWireErrorV1(ResponseWireErrorCodeV1::InvalidField))?;
                relation(other.profile.opaque() != entry.profile.opaque())?;
            }
            previous = entry.ordinal;
        }
        Ok(())
    }
}
impl<'a> MessageItemsV1<'a> {
    /// Borrow an ordered bounded message page, without authenticating its entries.
    /// # Errors
    /// Refuses oversized/empty bodies, nonincreasing ordinals, wrong refs and peer deletion refs.
    pub fn new(values: &'a [MessageItemV1<'a>]) -> Result<Self> {
        let value = Self {
            source: MessageSource::Values(values),
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn from_encoded(bytes: &'a [u8], count: usize) -> Result<Self> {
        let value = Self {
            source: MessageSource::Encoded(bytes, count),
        };
        value.validate()?;
        Ok(value)
    }
    /// Number of borrowed message entries.
    #[must_use]
    pub fn len(&self) -> usize {
        match self.source {
            MessageSource::Values(v) => v.len(),
            MessageSource::Encoded(_, n) => n,
        }
    }
    /// Whether this page is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Returns one borrowed candidate; bounded replay of validated item syntax only.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<MessageItemV1<'a>> {
        if index >= self.len() {
            return None;
        }
        match self.source {
            MessageSource::Values(v) => {
                let v = v.get(index)?;
                Some(MessageItemV1 {
                    ordinal: v.ordinal,
                    author: v.author,
                    body: v.body,
                    owned_event: match &v.owned_event {
                        Some(r) => Some(borrow_ref(r)?),
                        None => None,
                    },
                })
            }
            MessageSource::Encoded(bytes, _) => {
                crate::response_codec::message_at(bytes, index).ok()
            }
        }
    }
    fn validate(&self) -> Result<()> {
        require(self.len() <= 64)?;
        let mut previous = 0;
        for index in 0..self.len() {
            let item = self
                .get(index)
                .ok_or(ResponseWireErrorV1(ResponseWireErrorCodeV1::InvalidField))?;
            require(
                (1..=64).contains(&item.ordinal)
                    && item.ordinal > previous
                    && (1..=8192).contains(&item.body.len()),
            )?;
            if let Some(reference) = item.owned_event {
                require(reference.kind() == ReferenceKindV1::OwnedEvent)?;
                relation(item.author == AuthorV1::SelfAuthored)?;
            }
            previous = item.ordinal;
        }
        Ok(())
    }
}

impl<'a> ConversationEntriesV1<'a> {
    /// Borrow a bounded page; an empty page, including one with a cursor, is valid.
    /// # Errors
    /// Refuses excessive, wrong-kind, unordered, duplicate-reference or duplicate-peer entries.
    pub fn new(values: &'a [ConversationEntryV1<'a>]) -> Result<Self> {
        let value = Self {
            source: ConversationSource::Values(values),
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn from_encoded(bytes: &'a [u8], count: usize) -> Result<Self> {
        let value = Self {
            source: ConversationSource::Encoded(bytes, count),
        };
        value.validate()?;
        Ok(value)
    }
    /// Number of syntactic entries; not the total available native conversations.
    #[must_use]
    pub const fn len(&self) -> usize {
        match self.source {
            ConversationSource::Values(values) => values.len(),
            ConversationSource::Encoded(_, count) => count,
        }
    }
    /// Whether this page contains no entries; not an end-of-catalogue assertion.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Borrow one candidate without allocating or proving issuance/authentication.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<ConversationEntryV1<'a>> {
        match self.source {
            ConversationSource::Values(values) => values.get(index).and_then(|value| {
                Some(ConversationEntryV1 {
                    conversation: borrow_ref(&value.conversation)?,
                    ordinal: value.ordinal,
                    peer_identity: value.peer_identity,
                })
            }),
            ConversationSource::Encoded(bytes, count) => {
                if index >= count {
                    return None;
                }
                crate::response_codec::conversation_at(bytes, index).ok()
            }
        }
    }
    fn validate(&self) -> Result<()> {
        require(self.len() <= 32)?;
        let mut previous = 0;
        for index in 0..self.len() {
            let entry = self
                .get(index)
                .ok_or(ResponseWireErrorV1(ResponseWireErrorCodeV1::InvalidField))?;
            relation(entry.conversation.kind() == ReferenceKindV1::Conversation)?;
            require((1..=32).contains(&entry.ordinal) && entry.ordinal > previous)?;
            for earlier in 0..index {
                let other = self
                    .get(earlier)
                    .ok_or(ResponseWireErrorV1(ResponseWireErrorCodeV1::InvalidField))?;
                relation(entry.conversation.opaque() != other.conversation.opaque())?;
                relation(entry.peer_identity != other.peer_identity)?;
            }
            previous = entry.ordinal;
        }
        Ok(())
    }
}

/// All ordinary and observation payload families; not verified native outcomes.
/// The enclosing response constructor/encoder enforces exact field relationships.
#[allow(missing_docs)]
pub enum UntrustedViewV1<'a> {
    /// Historical phases only; no current pin or retry permission is represented.
    ContactOperationList {
        entries: ContactOperationEntriesV1<'a>,
        cursor: Option<UntrustedReferenceV1<'a>>,
    },
    /// Exact Prepared-operation preview; a fresh ceremony must still be admitted.
    ContactAbandonmentPreview {
        intent: UntrustedReferenceV1<'a>,
        operation: UntrustedReferenceV1<'a>,
        peer_identity: &'a [u8; 32],
    },
    /// Abandoned historical entry; not an installed or removed contact pin.
    ContactAbandonmentOutcome {
        operation: UntrustedReferenceV1<'a>,
    },
    /// Untrusted upload progress; complete bytes do not establish identity trust.
    HistoryImport {
        candidate: UntrustedReferenceV1<'a>,
        received_bytes: u32,
        total_bytes: u32,
        complete: bool,
    },
    /// One bounded opaque-file chunk; bytes remain untrusted presentation data.
    ContactInvitation {
        invitation: UntrustedReferenceV1<'a>,
        offset: u32,
        total_bytes: u32,
        bytes: &'a [u8],
        complete: bool,
    },
    ProfileList {
        entries: ProfileEntriesV1<'a>,
    },
    Lifecycle {
        state: LifecycleStateV1,
    },
    Initialization {
        state: LifecycleStateV1,
        progress: InitializationProgressV1,
    },
    LockStatus {
        state: LifecycleStateV1,
        cleanup: CleanupStateV1,
    },
    LifecycleSubscription {
        subscription_token: &'a [u8; 16],
        state: LifecycleStateV1,
    },
    Detached {
        cleanup: CleanupStateV1,
    },
    ContactComparison {
        intent: UntrustedReferenceV1<'a>,
        safety_code: &'a [u8; 32],
    },
    Contact {
        contact: UntrustedReferenceV1<'a>,
        application: ApplicationDispositionV1,
    },
    Conversation {
        conversation: UntrustedReferenceV1<'a>,
        contact: UntrustedReferenceV1<'a>,
    },
    MessagePage {
        conversation: UntrustedReferenceV1<'a>,
        items: MessageItemsV1<'a>,
        cursor: Option<UntrustedReferenceV1<'a>>,
    },
    SearchPage {
        conversation: UntrustedReferenceV1<'a>,
        query: &'a str,
        items: MessageItemsV1<'a>,
        cursor: Option<UntrustedReferenceV1<'a>>,
    },
    DraftPreview {
        draft: UntrustedReferenceV1<'a>,
        conversation: UntrustedReferenceV1<'a>,
        body: &'a str,
    },
    Operation {
        operation: UntrustedReferenceV1<'a>,
        application: ApplicationDispositionV1,
        delivery: DeliveryStateV1,
    },
    DeliverySubscription {
        subscription_token: &'a [u8; 16],
        operation: UntrustedReferenceV1<'a>,
        delivery: DeliveryStateV1,
    },
    Cancellation {
        target_request: UntrustedReferenceV1<'a>,
        disposition: CancellationDispositionV1,
        target_effect: EffectDispositionV1,
    },
    RecoveryPreview {
        intent: UntrustedReferenceV1<'a>,
        target_device: &'a [u8; 32],
        source_device: &'a [u8; 32],
        recovery_authority: &'a [u8; 32],
        expiry_bucket: u64,
        conversations: RecoveryReferencesV1<'a>,
        range_start: u64,
        range_end: u64,
        live_count: u32,
        tombstone_count: u32,
    },
    /// A parsed recovery offer candidate; reference ownership remains session-local.
    RecoveryCandidate {
        candidate: UntrustedReferenceV1<'a>,
        target_device: &'a [u8; 32],
        expiry_bucket: u64,
    },
    RecoveryOutcome {
        operation: UntrustedReferenceV1<'a>,
        application: ApplicationDispositionV1,
        propagation: PropagationStateV1,
    },
    RevocationPreview {
        intent: UntrustedReferenceV1<'a>,
        device: UntrustedReferenceV1<'a>,
        target_device: &'a [u8; 32],
        target_is_current_device: bool,
    },
    RevocationOutcome {
        operation: UntrustedReferenceV1<'a>,
        application: ApplicationDispositionV1,
        propagation: PropagationStateV1,
    },
    DeletionPreview {
        intent: UntrustedReferenceV1<'a>,
        event: UntrustedReferenceV1<'a>,
        conversation: UntrustedReferenceV1<'a>,
        preview: &'a str,
    },
    DeletionOutcome {
        operation: UntrustedReferenceV1<'a>,
        application: ApplicationDispositionV1,
        propagation: PropagationStateV1,
    },
    RedactedDiagnostics {
        profiles: u8,
        pending: u8,
        retained_requests: u8,
        views: u8,
        subscriptions: u8,
        resource_references: u16,
        lifecycle: LifecycleStateV1,
    },
    InertNavigation {
        action: NavigationActionV1,
        profile: Option<UntrustedReferenceV1<'a>>,
        conversation: Option<UntrustedReferenceV1<'a>>,
    },
    LifecycleObservation {
        state: LifecycleStateV1,
        terminal: bool,
    },
    DeliveryObservation {
        operation: UntrustedReferenceV1<'a>,
        delivery: DeliveryStateV1,
    },
    ConversationList {
        entries: ConversationEntriesV1<'a>,
        cursor: Option<UntrustedReferenceV1<'a>>,
    },
}
impl UntrustedViewV1<'_> {
    /// Fixed experimental view selector; independent from any command authorization.
    #[must_use]
    pub const fn kind(&self) -> ViewKindV1 {
        match self {
            Self::ProfileList { .. } => ViewKindV1::ProfileList,
            Self::Lifecycle { .. } => ViewKindV1::Lifecycle,
            Self::Initialization { .. } => ViewKindV1::Initialization,
            Self::LockStatus { .. } => ViewKindV1::LockStatus,
            Self::LifecycleSubscription { .. } => ViewKindV1::LifecycleSubscription,
            Self::Detached { .. } => ViewKindV1::Detached,
            Self::ContactComparison { .. } => ViewKindV1::ContactComparison,
            Self::Contact { .. } => ViewKindV1::Contact,
            Self::Conversation { .. } => ViewKindV1::Conversation,
            Self::MessagePage { .. } => ViewKindV1::MessagePage,
            Self::SearchPage { .. } => ViewKindV1::SearchPage,
            Self::DraftPreview { .. } => ViewKindV1::DraftPreview,
            Self::Operation { .. } => ViewKindV1::Operation,
            Self::DeliverySubscription { .. } => ViewKindV1::DeliverySubscription,
            Self::Cancellation { .. } => ViewKindV1::Cancellation,
            Self::RecoveryPreview { .. } => ViewKindV1::RecoveryPreview,
            Self::RecoveryCandidate { .. } => ViewKindV1::RecoveryCandidate,
            Self::RecoveryOutcome { .. } => ViewKindV1::RecoveryOutcome,
            Self::RevocationPreview { .. } => ViewKindV1::RevocationPreview,
            Self::RevocationOutcome { .. } => ViewKindV1::RevocationOutcome,
            Self::DeletionPreview { .. } => ViewKindV1::DeletionPreview,
            Self::DeletionOutcome { .. } => ViewKindV1::DeletionOutcome,
            Self::RedactedDiagnostics { .. } => ViewKindV1::RedactedDiagnostics,
            Self::InertNavigation { .. } => ViewKindV1::InertNavigation,
            Self::LifecycleObservation { .. } => ViewKindV1::LifecycleObservation,
            Self::DeliveryObservation { .. } => ViewKindV1::DeliveryObservation,
            Self::ConversationList { .. } => ViewKindV1::ConversationList,
            Self::HistoryImport { .. } => ViewKindV1::HistoryImport,
            Self::ContactInvitation { .. } => ViewKindV1::ContactInvitation,
            Self::ContactOperationList { .. } => ViewKindV1::ContactOperationList,
            Self::ContactAbandonmentPreview { .. } => ViewKindV1::ContactAbandonmentPreview,
            Self::ContactAbandonmentOutcome { .. } => ViewKindV1::ContactAbandonmentOutcome,
        }
    }
}
macro_rules! redacted {
    ($($name:ident),+ $(,)?)=>{$(
        impl fmt::Debug for $name<'_> {
            fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result { f.write_str(concat!(stringify!($name),"([redacted])")) }
        }
    )+};
}
redacted!(
    ProfileEntryV1,
    MessageItemV1,
    ProfileEntriesV1,
    MessageItemsV1,
    ConversationEntryV1,
    ConversationEntriesV1,
    UntrustedViewV1
);
