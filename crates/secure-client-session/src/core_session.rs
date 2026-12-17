//! Owned core request bookkeeping; no native dispatch/authentication authority.
use crate::{
    AttachmentStorageV1, BufferClassV1, IncomingProtocolV1, LinuxProtocolOwnerV1,
    ProtocolQueueResultV1, RetainedBytesV1, StorageErrorV1, retained::MetadataCharge,
};
use age::{CoreViewAgeV1, LinuxViewAgeClockV1, UntrustedViewScopeV1};
#[cfg(feature = "linux-core-unlock-intent-evidence")]
use contract::{
    command::{CommandDecodeLimitsV1, UntrustedCommandV1},
    decode_canonical_command_v1,
};
use contract::{
    command::{CommandKindV1, ReferenceKindV1, UntrustedReferenceV1},
    encode_command_into_v1, encode_response_into_v1, encoded_command_len_v1,
    encoded_response_len_v1,
    response::{
        CompletionV1, ControlDispositionV1, ControlKindV1, EffectDispositionV1, LifecycleStateV1,
        RefusalV1, UntrustedControlV1, UntrustedResponseEnvelopeV1, UntrustedResponseV1,
        UntrustedViewV1, ViewKindV1,
    },
};
use core::{fmt, mem};
use std::boxed::Box;
#[cfg(feature = "linux-core-unlock-intent-evidence")]
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::Duration,
};
use zeroize::Zeroizing;

#[path = "core_tokens.rs"]
mod tokens;
use tokens::Tokens;

#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub use catalogue_request::draft::send::outcome::delivery::CoreDeliveryObservationBindingV1;
#[cfg(feature = "linux-core-unlock-intent-evidence")]
use catalogue_request::draft::send::outcome::delivery::request as delivery_request;
#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub use delivery_request::{
    CoreDeliveryObservationHandoffV1, CoreDeliveryObservationWorkV1, CoreDeliverySourceBackingV1,
};

#[path = "core_closure_notice.rs"]
mod closure_notice;
pub use closure_notice::CoreClosureNoticeV1;
#[cfg(feature = "linux-client-attachment-evidence")]
pub(crate) use closure_notice::poll_attachment_core;

#[cfg(feature = "linux-core-profile-evidence")]
#[path = "core_profiles.rs"]
mod profiles;
#[cfg(feature = "linux-core-profile-evidence")]
use profiles::Profiles;

#[cfg(feature = "linux-core-profile-evidence")]
#[path = "core_profile_work.rs"]
mod profile_work;
#[cfg(feature = "linux-core-profile-evidence")]
pub use profile_work::{CoreProfileDetachWorkV1, CoreProfileSelectionWorkV1};

#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[path = "core_unlock_intent.rs"]
mod unlock_intent;
#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub use unlock_intent::{CoreCompletedUnlockV1, CoreUnlockIntentV1};

#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[path = "core_catalogue_request.rs"]
mod catalogue_request;
#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[path = "core_contact_invitation.rs"]
mod contact_invitation;
#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub use catalogue_request::contact::{
    CoreContactComparisonDataChargeV1, CoreContactComparisonOutputFenceV1,
    CoreContactComparisonReservationV1, CoreContactConfirmationHandoffV1,
    CoreContactConfirmationWorkV1, CoreContactOutcomeOutputFenceV1, CoreContactOutcomeResourcesV1,
    CoreContactPromptBackingV1, CoreConversationOutputFenceV1, CoreConversationResourcesV1,
    CoreConversationSelectionHandoffV1, CoreConversationSelectionWorkV1,
};
#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub use catalogue_request::{
    CoreContactAbandonmentConfirmationHandoffV1, CoreContactAbandonmentConfirmationWorkV1,
    CoreContactAbandonmentDataChargeV1, CoreContactAbandonmentOutcomeOutputFenceV1,
    CoreContactAbandonmentOutcomeResourcesV1, CoreContactAbandonmentOutputFenceV1,
    CoreContactAbandonmentPreviewHandoffV1, CoreContactAbandonmentPreviewWorkV1,
    CoreContactAbandonmentResourcesV1, CoreContactAuthenticationBackingV1,
    CoreContactComparisonHandoffV1, CoreContactComparisonWorkV1, CoreContactJournalDataChargeV1,
    CoreContactJournalHandoffV1, CoreContactJournalOutputFenceV1, CoreContactJournalReservationV1,
    CoreContactJournalWorkV1, CoreConversationListHandoffV1, CoreConversationListOutputFenceV1,
    CoreConversationListReservationV1, CoreConversationListWorkV1, CoreMessageDraftDataChargeV1,
    CoreMessageDraftHandoffV1, CoreMessageDraftOutputFenceV1, CoreMessageDraftResourcesV1,
    CoreMessageDraftWorkV1, CoreMessagePageDataChargeV1, CoreMessagePageHandoffV1,
    CoreMessagePageOutputFenceV1, CoreMessagePageReservationV1, CoreMessagePageWorkV1,
    CoreMessageSendDataChargeV1, CoreMessageSendHandoffV1, CoreMessageSendOutcomeOutputFenceV1,
    CoreMessageSendOutcomeResourcesV1, CoreMessageSendPreparationBackingV1, CoreMessageSendWorkV1,
};
#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub use contact_invitation::{CoreContactInvitationHandoffV1, CoreContactInvitationWorkV1};

#[cfg(feature = "linux-core-profile-evidence")]
#[path = "core_observations.rs"]
mod observations;
#[cfg(feature = "linux-core-profile-evidence")]
pub use observations::{CoreLifecycleCaptureV1, CoreLifecycleObservationV1};

const REQUESTS: usize = 64;
const PENDING: usize = 8;
const VIEWS: usize = 8;
const CONTROLS: usize = 3;
const WORK_NS: u64 = 30_000_000_000;
const CONTROL_NS: u64 = 5_000_000_000;
const MS: u64 = 1_000_000;

#[cfg(feature = "linux-core-unlock-intent-evidence")]
fn lifecycle_control_command(command: CommandKindV1) -> bool {
    matches!(
        command,
        CommandKindV1::Lock | CommandKindV1::SelectProfile | CommandKindV1::Detach
    )
}

fn history_command(command: CommandKindV1) -> bool {
    matches!(
        command,
        CommandKindV1::BeginHistoryImport
            | CommandKindV1::AppendHistoryImport
            | CommandKindV1::FinishHistoryImport
    )
}

fn content_view_command(command: CommandKindV1) -> bool {
    matches!(
        command,
        CommandKindV1::ListConversations
            | CommandKindV1::SelectConversation
            | CommandKindV1::ReadPage
            | CommandKindV1::PrepareDraft
            | CommandKindV1::SendDm
            | CommandKindV1::ListContactOperations
            | CommandKindV1::VerifyContact
            | CommandKindV1::ConfirmContact
            | CommandKindV1::PrepareContactAbandonment
            | CommandKindV1::AbandonContactOperation
            | CommandKindV1::PrepareRecovery
            | CommandKindV1::ConfirmRecovery
    )
}
#[cfg(feature = "linux-core-unlock-intent-evidence")]
fn contact_invitation_view_command(command: CommandKindV1) -> bool {
    matches!(
        command,
        CommandKindV1::IssueContactInvitation | CommandKindV1::ReadContactInvitation
    )
}
fn resource_view_command(command: CommandKindV1) -> bool {
    history_command(command)
        || content_view_command(command)
        || {
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            {
                contact_invitation_view_command(command)
            }
            #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
            {
                false
            }
        }
        || matches!(
            command,
            CommandKindV1::ListProfiles | CommandKindV1::ObserveDelivery
        )
}

/// Fixed content-free refusal; never a backend message, payload or identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreSessionErrorV1;
impl fmt::Display for CoreSessionErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secure core session unavailable")
    }
}
impl core::error::Error for CoreSessionErrorV1 {}
type Result<T> = core::result::Result<T, CoreSessionErrorV1>;

/// Recovery command captured by the default-disabled trusted-core handoff.
/// References are attachment-local opaque names; this value grants no native read,
/// recovery approval, output or repository authority.
#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::large_enum_variant,
    reason = "The fixed 32-reference prepare variant avoids heap allocation and preserves the bounded recovery wire shape."
)]
pub enum CoreRecoveryInputV1 {
    /// Target-first request selecting the candidate offer and bounded history.
    Prepare {
        /// Core-issued opaque intent reference for the eventual preview.
        intent: [u8; 16],
        /// Opaque target-offer candidate reference.
        candidate: [u8; 16],
        /// Bounded selected conversation references, followed by zeroed slots.
        conversations: [[u8; 16]; 32],
        /// Number of selected conversation references.
        conversation_count: u8,
        /// Opaque inclusive range reference.
        range: [u8; 16],
    },
    /// Source-device approval for the exact previously displayed intent.
    Confirm {
        /// Opaque core-issued recovery intent reference.
        intent: [u8; 16],
    },
}

/// Public identity and scope values returned by a native-validated preview.
#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreRecoveryPreviewV1 {
    target_device: [u8; 32],
    source_device: [u8; 32],
    recovery_authority: [u8; 32],
    expiry_bucket: u64,
    range_start: u64,
    range_end: u64,
    live_count: u32,
    tombstone_count: u32,
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
impl CoreRecoveryPreviewV1 {
    /// Validate bounded, nonzero public review metadata.
    /// # Errors
    /// Zero identity/authority or inverted range.
    #[allow(
        clippy::too_many_arguments,
        reason = "These eight values are the complete fixed review tuple and are validated together before projection."
    )]
    pub fn new(
        target_device: [u8; 32],
        source_device: [u8; 32],
        recovery_authority: [u8; 32],
        expiry_bucket: u64,
        range_start: u64,
        range_end: u64,
        live_count: u32,
        tombstone_count: u32,
    ) -> Result<Self> {
        if target_device == [0; 32]
            || source_device == [0; 32]
            || recovery_authority == [0; 32]
            || range_start > range_end
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(Self {
            target_device,
            source_device,
            recovery_authority,
            expiry_bucket,
            range_start,
            range_end,
            live_count,
            tombstone_count,
        })
    }
}

/// Typed terminal outcome returned after native recovery application.
#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreRecoveryOutcomeV1 {
    operation: [u8; 16],
    application: contract::response::ApplicationDispositionV1,
    propagation: contract::response::PropagationStateV1,
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
impl CoreRecoveryOutcomeV1 {
    /// Validate the native operation reference and retain truthful propagation state.
    /// # Errors
    /// A zero operation reference.
    pub fn new(
        operation: [u8; 16],
        application: contract::response::ApplicationDispositionV1,
        propagation: contract::response::PropagationStateV1,
    ) -> Result<Self> {
        if operation == [0; 16] {
            return Err(CoreSessionErrorV1);
        }
        Ok(Self {
            operation,
            application,
            propagation,
        })
    }
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[derive(Clone, Copy)]
#[allow(
    clippy::large_enum_variant,
    reason = "The preview projection carries a fixed bounded reference array to avoid heap allocation."
)]
enum RecoveryProjection {
    Preview {
        intent: [u8; 16],
        conversations: [[u8; 16]; 32],
        conversation_count: u8,
        review: CoreRecoveryPreviewV1,
    },
    Outcome(CoreRecoveryOutcomeV1),
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[derive(Clone, Copy, Eq, PartialEq)]
enum RecoveryStatus {
    Active,
    Retired,
    Abandoned,
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[derive(Clone, Copy, Eq, PartialEq)]
enum RecoveryWorkStatus {
    Queued,
    Held,
    Refused,
    Completed,
    Retired,
    Abandoned,
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
struct RecoveryPending {
    number: u64,
    input: CoreRecoveryInputV1,
    original: RetainedBytesV1,
    deadline: u64,
    clock: RefCell<crate::clock::ProtocolClock>,
    status: Cell<RecoveryWorkStatus>,
    terminal_refusal: Cell<Option<RefusalV1>>,
    projection: Cell<Option<RecoveryProjection>>,
    _memory: MetadataCharge,
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
impl RecoveryPending {
    fn remaining_or_expired(&self) -> Result<Option<Duration>> {
        self.original
            .check_current()
            .map_err(|_| CoreSessionErrorV1)?;
        let now = self
            .clock
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .current_time()
            .map_err(|_| CoreSessionErrorV1)?;
        Ok(self
            .deadline
            .checked_sub(now)
            .filter(|remaining| *remaining > 0)
            .map(Duration::from_nanos))
    }

    fn remaining(&self) -> Result<Duration> {
        self.remaining_or_expired()?.ok_or(CoreSessionErrorV1)
    }
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
struct RecoveryShared {
    scope: CoreCompletedUnlockV1,
    status: Cell<RecoveryStatus>,
    pending: RefCell<[Option<Rc<RecoveryPending>>; PENDING]>,
    issued_intent: Cell<Option<[u8; 16]>>,
    _memory: MetadataCharge,
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
fn issue_recovery_intent(current: &Cell<Option<[u8; 16]>>, intent: [u8; 16]) -> Result<()> {
    if intent == [0; 16] || current.get() == Some(intent) {
        return Err(CoreSessionErrorV1);
    }
    current.set(Some(intent));
    Ok(())
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
fn consume_recovery_intent(current: &Cell<Option<[u8; 16]>>, intent: [u8; 16]) -> bool {
    if current.get() != Some(intent) {
        return false;
    }
    current.set(None);
    true
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
impl RecoveryShared {
    fn issue_intent(&self, intent: [u8; 16]) -> Result<()> {
        issue_recovery_intent(&self.issued_intent, intent)
    }

    fn consume_intent(&self, intent: [u8; 16]) -> bool {
        consume_recovery_intent(&self.issued_intent, intent)
    }

    fn check(&self) -> Result<()> {
        if self.status.get() != RecoveryStatus::Active
            || !self.scope.is_current()?
            || self
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .iter()
                .flatten()
                .any(|pending| pending.status.get() == RecoveryWorkStatus::Abandoned)
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    fn check_for(&self, owner: &std::rc::Rc<unlock_intent::PendingUnlock>) -> Result<()> {
        self.check()?;
        self.scope.check_for(owner)
    }

    fn remaining(&self, pending: &RecoveryPending) -> Result<Duration> {
        self.check()?;
        if !matches!(
            pending.status.get(),
            RecoveryWorkStatus::Queued | RecoveryWorkStatus::Held
        ) {
            return Err(CoreSessionErrorV1);
        }
        pending.remaining()
    }
}

#[cfg(all(test, feature = "linux-core-unlock-intent-evidence"))]
mod recovery_intent_tests {
    use super::{Cell, consume_recovery_intent, issue_recovery_intent};

    #[test]
    fn latest_issued_intent_replaces_old_and_can_be_consumed_once() {
        let current = Cell::new(None);
        let first = [0x11; 16];
        let latest = [0x22; 16];
        assert!(issue_recovery_intent(&current, first).is_ok());
        assert!(issue_recovery_intent(&current, latest).is_ok());
        assert!(!consume_recovery_intent(&current, first));
        assert!(consume_recovery_intent(&current, latest));
        assert!(!consume_recovery_intent(&current, latest));
        assert!(issue_recovery_intent(&current, [0; 16]).is_err());
    }
}

/// Exclusive, default-disabled intake for typed recovery requests.
/// Installation enables routing only; a native consumer must separately check
/// custody, approval, lifetime, and all output constraints.
#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub struct CoreRecoveryHandoffV1 {
    shared: Rc<RecoveryShared>,
}

/// One accepted recovery request with its original retained command and deadline.
#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub struct CoreRecoveryWorkV1 {
    pending: Rc<RecoveryPending>,
    shared: Rc<RecoveryShared>,
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
impl CoreRecoveryHandoffV1 {
    /// Observe whether this intake remains attached to its original core.
    /// # Errors
    /// Core/storage loss, abandoned work or reentrant access.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.check()?;
        Ok(true)
    }

    /// Take the next queued typed recovery request once.
    /// # Errors
    /// Core/storage loss, request expiry or reentrant access.
    pub fn take_request(&mut self) -> Result<Option<CoreRecoveryWorkV1>> {
        self.shared.check()?;
        let pending = self
            .shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .iter()
            .flatten()
            .find(|pending| pending.status.get() == RecoveryWorkStatus::Queued)
            .cloned();
        let Some(pending) = pending else {
            return Ok(None);
        };
        self.shared.remaining(&pending)?;
        pending.status.set(RecoveryWorkStatus::Held);
        Ok(Some(CoreRecoveryWorkV1 {
            pending,
            shared: Rc::clone(&self.shared),
        }))
    }
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
impl Drop for CoreRecoveryHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == RecoveryStatus::Active {
            self.shared.status.set(RecoveryStatus::Abandoned);
        }
    }
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
impl CoreRecoveryWorkV1 {
    /// Borrow the exact typed input while its original request remains current.
    /// # Errors
    /// Wrong work phase, expired request or core/storage loss.
    pub fn input(&self) -> Result<&CoreRecoveryInputV1> {
        self.check_current()?;
        Ok(&self.pending.input)
    }

    /// Check the original retained request and unrenewed deadline.
    /// # Errors
    /// Refused, retired, abandoned or expired work.
    pub fn check_current(&self) -> Result<()> {
        if self.pending.status.get() != RecoveryWorkStatus::Held {
            return Err(CoreSessionErrorV1);
        }
        self.shared.remaining(&self.pending).map(|_| ())
    }

    /// Finish this request with an explicit unavailable refusal; no view or effect is implied.
    /// # Errors
    /// Original request or core/storage loss.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.check_current()?;
        self.pending
            .terminal_refusal
            .set(Some(RefusalV1::Unavailable));
        self.pending.status.set(RecoveryWorkStatus::Refused);
        Ok(())
    }

    /// Complete a `PrepareRecovery` request with its checked public review values.
    ///
    /// The native consumer must derive these fields from a fresh authenticated
    /// recovery review while retaining its source/target custody guards. The core
    /// binds the projection to this original request and deadline before delivery.
    /// # Errors
    /// Wrong work kind, stale/expired request, or repeated completion.
    pub fn complete_preview(self, preview: CoreRecoveryPreviewV1) -> Result<()> {
        self.check_current()?;
        let CoreRecoveryInputV1::Prepare {
            intent,
            conversations,
            conversation_count,
            ..
        } = self.pending.input
        else {
            return Err(CoreSessionErrorV1);
        };
        if self.pending.projection.get().is_some() {
            return Err(CoreSessionErrorV1);
        }
        self.shared.issue_intent(intent)?;
        self.pending
            .projection
            .set(Some(RecoveryProjection::Preview {
                intent,
                conversations,
                conversation_count,
                review: preview,
            }));
        self.pending.status.set(RecoveryWorkStatus::Completed);
        Ok(())
    }

    /// Complete a `ConfirmRecovery` request with its native application result.
    /// # Errors
    /// Wrong work kind, stale/expired request, or repeated completion.
    pub fn complete_outcome(self, outcome: CoreRecoveryOutcomeV1) -> Result<()> {
        self.check_current()?;
        if !matches!(self.pending.input, CoreRecoveryInputV1::Confirm { .. })
            || self.pending.projection.get().is_some()
        {
            return Err(CoreSessionErrorV1);
        }
        self.pending
            .projection
            .set(Some(RecoveryProjection::Outcome(outcome)));
        self.pending.status.set(RecoveryWorkStatus::Completed);
        Ok(())
    }
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
impl Drop for CoreRecoveryWorkV1 {
    fn drop(&mut self) {
        if self.pending.status.get() == RecoveryWorkStatus::Held {
            self.pending.status.set(RecoveryWorkStatus::Abandoned);
            self.shared.status.set(RecoveryStatus::Abandoned);
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Accept,
    Capture,
    #[cfg(feature = "linux-core-profile-evidence")]
    NativePending,
    Terminal,
    Ready,
    Complete,
}
impl Phase {
    fn pending(self) -> bool {
        #[cfg(feature = "linux-core-profile-evidence")]
        if self == Self::NativePending {
            return true;
        }
        matches!(self, Self::Accept | Self::Capture | Self::Terminal)
    }
    fn terminal_published(self) -> bool {
        matches!(self, Self::Ready | Self::Complete)
    }
}
struct Snapshot {
    pending: u8,
    requests: u8,
    views: u8,
    profiles: u8,
    subscriptions: u8,
    resource_references: u16,
    deadline: u64,
    age: CoreViewAgeV1,
}
struct Request {
    number: u64,
    command: CommandKindV1,
    generation: u64,
    reference: Zeroizing<[u8; 16]>,
    terminal: Zeroizing<[u8; 16]>,
    view: Zeroizing<[u8; 16]>,
    original: Option<RetainedBytesV1>,
    work_deadline: u64,
    phase: Phase,
    snapshot: Option<Snapshot>,
    view_attempted: bool,
    refusal: Option<RefusalV1>,
    #[cfg(feature = "linux-core-profile-evidence")]
    profile_target: Option<::profiles::ProfileSlotV1>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    unlock_selection: Option<(::profiles::ProfileSelectionV1, u64)>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    history_reply: Option<std::rc::Rc<catalogue_request::history::Reply>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    send_dispatch_effect: Option<std::rc::Rc<catalogue_request::draft::send::DispatchEffect>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    contact_dispatch_effect:
        Option<std::rc::Rc<catalogue_request::contact::confirmation::DispatchEffect>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    abandonment_dispatch_effect: Option<
        std::rc::Rc<catalogue_request::contact_journal::abandonment::confirmation::DispatchEffect>,
    >,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    recovery_projection: Option<RecoveryProjection>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    invitation_input: Option<contact_invitation::RequestInput>,
    // This marker is set only after the retained invitation completion accepts
    // the exact currently published file reference. It is deliberately not
    // inferred from a command selector or from the absence of a snapshot.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    invitation_release_succeeded: bool,
    // Keep the actual boxed record charged through terminal acknowledgement,
    // including after its original input and view have been erased.
    _metadata: MetadataCharge,
}
impl Request {
    fn metadata_bytes() -> usize {
        mem::size_of::<Self>() + 64
    }
    fn completed_invitation_release(&self, has_view: bool) -> Result<bool> {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let succeeded = self.invitation_release_succeeded;
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let succeeded = false;
        if succeeded
            && (self.command != CommandKindV1::ReleaseContactInvitation
                || has_view
                || self.refusal.is_some())
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(succeeded)
    }
    fn effect(&self, has_view: bool) -> Result<EffectDispositionV1> {
        // Preserve uncertainty independently of handoff/source retirement. A
        // dispatch marker is never proof of a commit or permission for a view.
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let send_attempted = self
            .send_dispatch_effect
            .as_ref()
            .is_some_and(|effect| effect.attempted());
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let send_attempted = false;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let send_committed = self
            .send_dispatch_effect
            .as_ref()
            .is_some_and(|effect| effect.committed());
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let send_committed = false;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let contact_attempted = self
            .contact_dispatch_effect
            .as_ref()
            .is_some_and(|effect| effect.attempted());
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let contact_attempted = false;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let contact_committed = self
            .contact_dispatch_effect
            .as_ref()
            .is_some_and(|effect| effect.committed());
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let contact_committed = false;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let abandonment_attempted = self
            .abandonment_dispatch_effect
            .as_ref()
            .is_some_and(|effect| effect.attempted());
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let abandonment_attempted = false;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let abandonment_committed = self
            .abandonment_dispatch_effect
            .as_ref()
            .is_some_and(|effect| effect.committed());
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let abandonment_committed = false;
        Ok(match (self.command, has_view) {
            (CommandKindV1::SendDm, true) if send_committed => EffectDispositionV1::Committed,
            (CommandKindV1::SendDm, true) => return Err(CoreSessionErrorV1),
            (CommandKindV1::SendDm, false) if send_attempted => EffectDispositionV1::Indeterminate,
            (CommandKindV1::SendDm, false) => EffectDispositionV1::NotApplied,
            (CommandKindV1::ConfirmContact, true) if contact_committed => {
                EffectDispositionV1::Committed
            }
            (CommandKindV1::AbandonContactOperation, true) if abandonment_committed => {
                EffectDispositionV1::Committed
            }
            (CommandKindV1::ConfirmContact | CommandKindV1::AbandonContactOperation, true) => {
                return Err(CoreSessionErrorV1);
            }
            (CommandKindV1::ConfirmContact, false) if contact_attempted => {
                EffectDispositionV1::Indeterminate
            }
            (CommandKindV1::AbandonContactOperation, false) if abandonment_attempted => {
                EffectDispositionV1::Indeterminate
            }
            // Neither marker grants mutation or proves a durable native outcome.
            (CommandKindV1::ConfirmContact | CommandKindV1::AbandonContactOperation, false) => {
                EffectDispositionV1::NotApplied
            }
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            (CommandKindV1::ConfirmRecovery, true)
                if matches!(
                    self.recovery_projection,
                    Some(RecoveryProjection::Outcome(_))
                ) =>
            {
                EffectDispositionV1::Committed
            }
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            (CommandKindV1::ConfirmRecovery, true) => return Err(CoreSessionErrorV1),
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            (CommandKindV1::ConfirmRecovery, false) => EffectDispositionV1::NotApplied,
            _ => EffectDispositionV1::NotApplicable,
        })
    }
}
#[derive(Clone, Copy)]
enum After {
    None,
    Accepted(u64),
    Terminal(u64, bool),
    Ready(u64),
    Delivery(u64, u64),
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    DeliveryUpdateReady(u64),
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    DeliveryUpdateDelivery(u64, u64),
    #[cfg(feature = "linux-core-profile-evidence")]
    ObservationReady(usize),
    #[cfg(feature = "linux-core-profile-evidence")]
    ObservationDelivery(usize, u64),
}
impl After {
    fn request(self) -> Option<u64> {
        match self {
            Self::None => None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            Self::DeliveryUpdateReady(_) | Self::DeliveryUpdateDelivery(_, _) => None,
            #[cfg(feature = "linux-core-profile-evidence")]
            Self::ObservationReady(_) | Self::ObservationDelivery(_, _) => None,
            Self::Accepted(n) | Self::Terminal(n, _) | Self::Ready(n) | Self::Delivery(n, _) => {
                Some(n)
            }
        }
    }
}
struct Outgoing {
    bytes: RetainedBytesV1,
    deadline: u64,
    after: After,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    constraint: Option<channel::TlsOutputConstraintV1>,
}
enum Candidate {
    Command {
        number: u64,
        command: CommandKindV1,
        original: Option<RetainedBytesV1>,
        target: Option<Zeroizing<[u8; 16]>>,
    },
    Ack {
        number: u64,
        request: Zeroizing<[u8; 16]>,
        terminal: Zeroizing<[u8; 16]>,
    },
    Consume {
        number: u64,
        token: Zeroizing<[u8; 16]>,
    },
    Release {
        number: u64,
        token: Zeroizing<[u8; 16]>,
    },
    StopObservation {
        number: u64,
        token: Zeroizing<[u8; 16]>,
    },
    ReleaseResource {
        number: u64,
        kind: ReferenceKindV1,
        token: Zeroizing<[u8; 16]>,
    },
}
impl Candidate {
    #[allow(
        clippy::fn_params_excessive_bools,
        clippy::too_many_arguments,
        reason = "Private byte-retention switches derive from the actual core; separate admission rechecks every live owner. None is a public authorization input."
    )]
    fn capture(
        input: IncomingProtocolV1<'_>,
        storage: &mut AttachmentStorageV1,
        profiles: bool,
        profile_work: bool,
        unlock_intents: bool,
        catalogue_handoff: bool,
        message_handoff: bool,
        draft_handoff: bool,
        send_handoff: bool,
        history_ingress: bool,
        contact_handoff: bool,
        contact_journal_handoff: bool,
        contact_abandonment_handoff: bool,
    ) -> Result<Self> {
        Self::capture_with_recovery(
            input,
            storage,
            profiles,
            profile_work,
            unlock_intents,
            catalogue_handoff,
            message_handoff,
            draft_handoff,
            send_handoff,
            history_ingress,
            contact_handoff,
            contact_journal_handoff,
            contact_abandonment_handoff,
            false,
        )
    }

    #[allow(
        clippy::fn_params_excessive_bools,
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Private byte-retention switches derive from the actual core; separate admission rechecks every live owner. None is a public authorization input."
    )]
    fn capture_with_recovery(
        input: IncomingProtocolV1<'_>,
        storage: &mut AttachmentStorageV1,
        profiles: bool,
        profile_work: bool,
        unlock_intents: bool,
        catalogue_handoff: bool,
        message_handoff: bool,
        draft_handoff: bool,
        send_handoff: bool,
        history_ingress: bool,
        contact_handoff: bool,
        contact_journal_handoff: bool,
        contact_abandonment_handoff: bool,
        recovery_handoff: bool,
    ) -> Result<Self> {
        Ok(match input {
            IncomingProtocolV1::Command(value) => {
                let command = value.command().kind();
                let original = if command == CommandKindV1::ExportDiagnostics
                    || matches!(
                        command,
                        CommandKindV1::IssueContactInvitation
                            | CommandKindV1::ReadContactInvitation
                            | CommandKindV1::ReleaseContactInvitation
                    )
                    || (profiles && command == CommandKindV1::ListProfiles)
                    || (unlock_intents
                        && matches!(command, CommandKindV1::Unlock | CommandKindV1::Lock))
                    || (catalogue_handoff
                        && matches!(
                            command,
                            CommandKindV1::ListConversations | CommandKindV1::SelectConversation
                        ))
                    || (message_handoff && command == CommandKindV1::ReadPage)
                    || (draft_handoff && command == CommandKindV1::PrepareDraft)
                    || (send_handoff
                        && matches!(
                            command,
                            CommandKindV1::SendDm | CommandKindV1::ObserveDelivery
                        ))
                    || (contact_journal_handoff && command == CommandKindV1::ListContactOperations)
                    || (contact_abandonment_handoff
                        && matches!(
                            command,
                            CommandKindV1::PrepareContactAbandonment
                                | CommandKindV1::AbandonContactOperation
                        ))
                    || (history_ingress && history_command(command))
                    || (contact_handoff
                        && matches!(
                            command,
                            CommandKindV1::VerifyContact | CommandKindV1::ConfirmContact
                        ))
                    || (recovery_handoff
                        && matches!(
                            command,
                            CommandKindV1::PrepareRecovery | CommandKindV1::ConfirmRecovery
                        ))
                    || (profile_work
                        && matches!(
                            command,
                            CommandKindV1::SelectProfile
                                | CommandKindV1::Detach
                                | CommandKindV1::ObserveLifecycle
                        )) {
                    let length = encoded_command_len_v1(&value).map_err(|_| CoreSessionErrorV1)?;
                    Some(
                        storage
                            .capture(BufferClassV1::Data, length, |bytes| {
                                encode_command_into_v1(&value, bytes)
                                    .map(|_| ())
                                    .map_err(|_| StorageErrorV1::Unavailable)
                            })
                            .map_err(|_| CoreSessionErrorV1)?,
                    )
                } else {
                    None
                };
                Self::Command {
                    number: value.request_id(),
                    command,
                    original,
                    target: match value.command() {
                        contract::command::UntrustedCommandV1::SelectProfile { profile } => {
                            Some(Zeroizing::new(*profile.opaque()))
                        }
                        contract::command::UntrustedCommandV1::ListConversations {
                            cursor, ..
                        } if catalogue_handoff => {
                            cursor.as_ref().map(|value| Zeroizing::new(*value.opaque()))
                        }
                        _ => None,
                    },
                }
            }
            IncomingProtocolV1::Control(value) => {
                let number = value.control_number();
                match value.control() {
                    UntrustedControlV1::AcknowledgeTerminal {
                        request,
                        terminal_token,
                    } => Self::Ack {
                        number,
                        request: Zeroizing::new(*request.opaque()),
                        terminal: Zeroizing::new(**terminal_token),
                    },
                    UntrustedControlV1::ConsumeView { view_token } => Self::Consume {
                        number,
                        token: Zeroizing::new(**view_token),
                    },
                    UntrustedControlV1::ReleaseView { view_token } => Self::Release {
                        number,
                        token: Zeroizing::new(**view_token),
                    },
                    UntrustedControlV1::ReleaseResource { resource } => Self::ReleaseResource {
                        number,
                        kind: resource.kind(),
                        token: Zeroizing::new(*resource.opaque()),
                    },
                    UntrustedControlV1::StopObservation { subscription_token } => {
                        Self::StopObservation {
                            number,
                            token: Zeroizing::new(**subscription_token),
                        }
                    }
                }
            }
            IncomingProtocolV1::Response(_) => return Err(CoreSessionErrorV1),
        })
    }
}
#[allow(
    clippy::struct_excessive_bools,
    reason = "Native Detach, exact ACK, sealed intake and full writes are distinct monotonic milestones, checked together before completion."
)]
struct State {
    closure_notice: closure_notice::Recorder,
    protocol: LinuxProtocolOwnerV1,
    storage: AttachmentStorageV1,
    attachment: Zeroizing<[u8; 16]>,
    issuer: Tokens,
    clock: LinuxViewAgeClockV1,
    generation: u64,
    #[cfg(feature = "linux-core-profile-evidence")]
    profiles: Option<Profiles>,
    #[cfg(feature = "linux-core-profile-evidence")]
    profile_work: Option<std::rc::Rc<profile_work::PendingProfileWork>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    unlock_intents: bool,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    unlock_work: Option<std::rc::Rc<unlock_intent::PendingUnlock>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    unlock_retiring: bool,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    catalogue_handoff: Option<std::rc::Rc<catalogue_request::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    history_ingress: Option<std::rc::Rc<catalogue_request::history::Table>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    contact_handoff: Option<std::rc::Rc<catalogue_request::contact::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    invitation_handoff: Option<std::rc::Rc<contact_invitation::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    invitation_completion: Option<contact_invitation::Completion>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    recovery_handoff: Option<Rc<RecoveryShared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    contact_journal_handoff: Option<std::rc::Rc<catalogue_request::contact_journal::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    contact_abandonment_handoff:
        Option<std::rc::Rc<catalogue_request::contact_journal::abandonment::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    abandonment_confirmation_handoff:
        Option<std::rc::Rc<catalogue_request::contact_journal::abandonment::confirmation::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    abandonment_output_retirement: Option<
        catalogue_request::contact_journal::abandonment::confirmation::retirement::Retirement,
    >,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    journal_completions: [Option<catalogue_request::contact_journal::Completion>;
        catalogue_request::contact_journal::PAGES],
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    contact_completion: Option<catalogue_request::contact::delivery::Completion>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    contact_outcome_completion:
        Option<catalogue_request::contact::confirmation::outcome::Completion>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    conversation_selection_handoff:
        Option<std::rc::Rc<catalogue_request::contact::confirmation::outcome::selection::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    conversation_completion:
        Option<catalogue_request::contact::confirmation::outcome::selection::delivery::Completion>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    abandonment_completion: Option<catalogue_request::contact_journal::abandonment::Completion>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    abandonment_outcome_completion:
        Option<catalogue_request::contact_journal::abandonment::confirmation::outcome::Completion>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    contact_confirmation_handoff:
        Option<std::rc::Rc<catalogue_request::contact::confirmation::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    contact_output_retirement:
        Option<catalogue_request::contact::confirmation::retirement::Retirement>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    message_handoff: Option<std::rc::Rc<catalogue_request::message::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    draft_handoff: Option<std::rc::Rc<catalogue_request::draft::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    send_handoff: Option<std::rc::Rc<catalogue_request::draft::send::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    delivery_handoff: Option<Rc<delivery_request::Shared>>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    delivery_completion: Option<delivery_request::output::Completion>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    send_output_retirement: Option<catalogue_request::draft::send::retirement::Retirement>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    message_send_outcome_completion: Option<catalogue_request::draft::send::outcome::Completion>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    draft_completion: Option<catalogue_request::draft::Completion>,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    message_completions:
        [Option<catalogue_request::message::Completion>; catalogue_request::message::PAGES],
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    catalogue_completions: [Option<catalogue_request::Completion>; catalogue_request::PAGES],
    #[cfg(feature = "linux-core-profile-evidence")]
    profile_detaching: bool,
    #[cfg(feature = "linux-core-profile-evidence")]
    profile_epilogue_deadline: Option<u64>,
    #[cfg(feature = "linux-core-profile-evidence")]
    profile_detach_acked: bool,
    #[cfg(feature = "linux-core-profile-evidence")]
    profile_output_retiring: bool,
    #[cfg(feature = "linux-core-profile-evidence")]
    profile_output_drained: bool,
    #[cfg(feature = "linux-core-profile-evidence")]
    observations: [Option<observations::Observation>; observations::OBSERVATIONS],
    requests: [Option<Box<Request>>; REQUESTS],
    data: Option<Outgoing>,
    controls: [Option<Outgoing>; CONTROLS],
    invalidation: Option<Outgoing>,
    // Fixed table, queued-control metadata and scratch are reserved before owners.
    _metadata: MetadataCharge,
}
impl State {
    fn new(mut protocol: LinuxProtocolOwnerV1, mut storage: AttachmentStorageV1) -> Result<Self> {
        let attachment = protocol
            .fresh_core_context()
            .map_err(|_| CoreSessionErrorV1)?;
        let metadata = LinuxCoreSessionV1::reserve_metadata(&mut storage)?;
        Ok(Self {
            closure_notice: closure_notice::Recorder::default(),
            protocol,
            storage,
            attachment: Zeroizing::new(attachment),
            issuer: Tokens::new()?,
            clock: LinuxViewAgeClockV1::new(attachment).map_err(|_| CoreSessionErrorV1)?,
            generation: 1,
            #[cfg(feature = "linux-core-profile-evidence")]
            profiles: None,
            #[cfg(feature = "linux-core-profile-evidence")]
            profile_work: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            unlock_intents: false,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            unlock_work: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            unlock_retiring: false,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            catalogue_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            history_ingress: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            contact_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            invitation_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            invitation_completion: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            recovery_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            contact_journal_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            contact_abandonment_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            abandonment_confirmation_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            abandonment_output_retirement: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            journal_completions: std::array::from_fn(|_| None),
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            contact_completion: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            contact_outcome_completion: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            conversation_selection_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            conversation_completion: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            abandonment_completion: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            abandonment_outcome_completion: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            contact_confirmation_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            contact_output_retirement: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            message_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            draft_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            send_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            delivery_handoff: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            delivery_completion: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            send_output_retirement: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            message_send_outcome_completion: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            draft_completion: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            message_completions: std::array::from_fn(|_| None),
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            catalogue_completions: std::array::from_fn(|_| None),
            #[cfg(feature = "linux-core-profile-evidence")]
            profile_detaching: false,
            #[cfg(feature = "linux-core-profile-evidence")]
            profile_epilogue_deadline: None,
            #[cfg(feature = "linux-core-profile-evidence")]
            profile_detach_acked: false,
            #[cfg(feature = "linux-core-profile-evidence")]
            profile_output_retiring: false,
            #[cfg(feature = "linux-core-profile-evidence")]
            profile_output_drained: false,
            #[cfg(feature = "linux-core-profile-evidence")]
            observations: core::array::from_fn(|_| None),
            requests: core::array::from_fn(|_| None),
            data: None,
            controls: core::array::from_fn(|_| None),
            invalidation: None,
            _metadata: metadata,
        })
    }
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_abandonment_confirmation_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.abandonment_confirmation_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }

    #[cfg(feature = "linux-core-profile-evidence")]
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn content_projection_retiring(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.abandonment_output_retirement.is_some()
                || self.contact_output_retirement.is_some()
                || self.send_output_retirement.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_contact_abandonment_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.contact_abandonment_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_contact_journal_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.contact_journal_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_contact_confirmation_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.contact_confirmation_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_contact_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.contact_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_history_ingress(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.history_ingress.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_message_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.message_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }

    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_draft_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.draft_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }

    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_delivery_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.delivery_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_send_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.send_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }

    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_catalogue_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.catalogue_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_recovery_handoff(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.recovery_handoff.is_some()
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-unlock-intent-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_unlock_intents(&self) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.unlock_intents
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-profile-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_profiles(&self) -> bool {
        #[cfg(feature = "linux-core-profile-evidence")]
        {
            self.profiles.is_some()
        }
        #[cfg(not(feature = "linux-core-profile-evidence"))]
        {
            false
        }
    }
    #[cfg_attr(
        not(feature = "linux-core-profile-evidence"),
        allow(clippy::unused_self)
    )]
    fn profile_counts(&self) -> (u8, u16) {
        #[cfg(feature = "linux-core-profile-evidence")]
        if let Some(profiles) = &self.profiles {
            let references = profiles.reference_count();
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.catalogue_reference_count());
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.message_reference_count());
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.draft_reference_count());
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.message_send_outcome_reference_count());
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.history_reference_count());
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.contact_reference_count());
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.contact_outcome_reference_count());
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.conversation_reference_count());
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.journal_reference_count());
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.abandonment_reference_count());
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let references = references.saturating_add(self.abandonment_outcome_reference_count());
            return (profiles.count(), references);
        }
        (0, 0)
    }
    #[cfg_attr(
        not(feature = "linux-core-profile-evidence"),
        allow(clippy::unused_self)
    )]
    fn has_profile_work(&self) -> bool {
        #[cfg(feature = "linux-core-profile-evidence")]
        {
            self.profiles.as_ref().is_some_and(Profiles::work_enabled)
        }
        #[cfg(not(feature = "linux-core-profile-evidence"))]
        {
            false
        }
    }
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    fn check_recovery_handoff(&self) -> Result<()> {
        if let Some(shared) = &self.recovery_handoff {
            let owner = self.unlock_work.as_ref().ok_or(CoreSessionErrorV1)?;
            shared.check_for(owner)?;
        }
        Ok(())
    }

    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    fn retire_recovery_handoff(&mut self) -> Result<()> {
        if let Some(shared) = self.recovery_handoff.take() {
            shared.status.set(RecoveryStatus::Retired);
            let mut pending = shared
                .pending
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?;
            for slot in pending.iter_mut() {
                if let Some(work) = slot.take() {
                    work.status.set(RecoveryWorkStatus::Retired);
                }
            }
        }
        for request in self.requests.iter_mut().flatten().filter(|request| {
            matches!(
                request.command,
                CommandKindV1::PrepareRecovery | CommandKindV1::ConfirmRecovery
            ) && request.phase.pending()
        }) {
            request.refusal = Some(RefusalV1::Stale);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
        Ok(())
    }

    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    fn check_retained_handoffs(&mut self) -> Result<()> {
        fixture_guard!(self.check_unlock_intent(), "native-core-unlock-refused")?;
        fixture_guard!(
            self.check_catalogue_handoff(),
            "native-core-catalogue-refused"
        )?;
        fixture_guard!(self.check_history_ingress(), "native-core-history-refused")?;
        fixture_guard!(self.check_contact_handoff(), "native-core-contact-refused")?;
        fixture_guard!(
            self.check_contact_invitation_handoff(),
            "native-core-invitation-refused"
        )?;
        fixture_guard!(
            self.check_recovery_handoff(),
            "native-core-recovery-refused"
        )?;
        fixture_guard!(
            self.check_contact_journal_handoff(),
            "native-core-journal-refused"
        )?;
        fixture_guard!(
            self.check_contact_abandonment_handoff(),
            "native-core-abandonment-refused"
        )?;
        fixture_guard!(
            self.check_abandonment_confirmation_handoff(),
            "native-core-abandonment-confirm-refused"
        )?;
        fixture_guard!(
            self.check_contact_confirmation_handoff(),
            "native-core-confirmation-refused"
        )?;
        fixture_guard!(
            self.check_conversation_selection_handoff(),
            "native-core-selection-refused"
        )?;
        fixture_guard!(self.check_message_handoff(), "native-core-message-refused")?;
        fixture_guard!(self.check_draft_handoff(), "native-core-draft-refused")?;
        fixture_guard!(self.check_send_handoff(), "native-core-send-refused")?;
        self.check_delivery_handoff()?;
        fixture_guard!(
            self.check_content_completions(),
            "native-core-completions-refused"
        )?;
        Ok(())
    }
    fn check_pending_deadlines(&self, now: u64) -> Result<()> {
        if self.data.as_ref().is_some_and(|v| now >= v.deadline) {
            return fixture_guard!(Err(CoreSessionErrorV1), "native-core-data-expired");
        }
        if self
            .invalidation
            .as_ref()
            .is_some_and(|v| now >= v.deadline)
        {
            return fixture_guard!(Err(CoreSessionErrorV1), "native-core-invalidation-expired");
        }
        if self.controls.iter().flatten().any(|v| now >= v.deadline) {
            return fixture_guard!(Err(CoreSessionErrorV1), "native-core-control-expired");
        }
        if let Some(request) = self
            .requests
            .iter()
            .flatten()
            .find(|r| r.phase.pending() && now >= r.work_deadline)
        {
            #[cfg(feature = "linux-process-tests")]
            {
                std::eprintln!(
                    "{}",
                    match request.command {
                        CommandKindV1::ConfirmContact => "native-expired-confirm-contact",
                        CommandKindV1::VerifyContact => "native-expired-verify-contact",
                        _ => "native-expired-other-command",
                    }
                );
                std::eprintln!(
                    "{}",
                    match request.phase {
                        Phase::Accept => "native-expired-phase-accept",
                        Phase::Capture => "native-expired-phase-capture",
                        Phase::Terminal => "native-expired-phase-terminal",
                        #[cfg(feature = "linux-core-profile-evidence")]
                        Phase::NativePending => "native-expired-phase-native",
                        _ => "native-expired-phase-other",
                    }
                );
            }
            #[cfg(not(feature = "linux-process-tests"))]
            let _ = request;
            return fixture_guard!(Err(CoreSessionErrorV1), "native-core-request-expired");
        }
        Ok(())
    }
    fn check(&mut self) -> Result<u64> {
        if self.storage.is_closed() || self.clock.is_closed() {
            return fixture_guard!(Err(CoreSessionErrorV1), "native-core-storage-clock-refused");
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.check_retained_handoffs()?;
        #[cfg(feature = "linux-core-profile-evidence")]
        if self
            .profile_work
            .as_ref()
            .is_some_and(|work| !work.is_live())
        {
            return fixture_guard!(Err(CoreSessionErrorV1), "native-core-profile-work-refused");
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if let Some(profiles) = &self.profiles {
            fixture_guard!(profiles.check(), "native-core-profile-refused")?;
        }
        let now = fixture_guard!(
            self.protocol.current_time().map_err(|_| CoreSessionErrorV1),
            "native-core-protocol-clock-refused"
        )?;
        #[cfg(feature = "linux-core-profile-evidence")]
        fixture_guard!(
            self.check_observations(now),
            "native-core-observation-refused"
        )?;
        #[cfg(feature = "linux-core-profile-evidence")]
        if self
            .profile_epilogue_deadline
            .is_some_and(|deadline| now >= deadline)
        {
            return fixture_guard!(Err(CoreSessionErrorV1), "native-core-epilogue-expired");
        }
        self.check_pending_deadlines(now)?;
        for r in self.requests.iter_mut().flatten() {
            if r.snapshot.as_ref().is_some_and(|s| now >= s.deadline) {
                r.snapshot = None;
                #[cfg(feature = "linux-core-unlock-intent-evidence")]
                {
                    r.history_reply = None;
                }
            }
        }
        Ok(now)
    }
    fn count(&self) -> usize {
        self.requests.iter().flatten().count()
    }
    fn pending(&self) -> usize {
        self.requests
            .iter()
            .flatten()
            .filter(|r| r.phase.pending())
            .count()
    }
    fn views(&self) -> usize {
        // Every currently supported admitted command owns one bounded view.
        // Keep its metadata reservation through terminal ACK, matching the client;
        // erasing a consumed/expired payload cannot authorize a ninth view entry.
        #[cfg(feature = "linux-core-profile-evidence")]
        {
            self.count() + self.observation_count()
        }
        #[cfg(not(feature = "linux-core-profile-evidence"))]
        {
            self.count()
        }
    }
    fn index(&self, number: u64) -> Result<usize> {
        self.requests
            .iter()
            .position(|r| r.as_ref().is_some_and(|r| r.number == number))
            .ok_or(CoreSessionErrorV1)
    }
    fn encode(
        &mut self,
        response: UntrustedResponseV1<'_>,
        class: BufferClassV1,
        deadline: u64,
        after: After,
    ) -> Result<Outgoing> {
        let output = Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            response,
            class,
            deadline,
            after,
        )?;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let output = {
            let mut output = output;
            self.constrain_history_output(&mut output)?;
            output
        };
        Ok(output)
    }
    fn encode_parts(
        storage: &mut AttachmentStorageV1,
        attachment: &[u8; 16],
        response: UntrustedResponseV1<'_>,
        class: BufferClassV1,
        deadline: u64,
        after: After,
    ) -> Result<Outgoing> {
        let response = UntrustedResponseEnvelopeV1::new(attachment, response)
            .map_err(|_| CoreSessionErrorV1)?;
        let length = encoded_response_len_v1(&response).map_err(|_| CoreSessionErrorV1)?;
        let bytes = storage
            .capture(class, length, |bytes| {
                encode_response_into_v1(&response, bytes)
                    .map(|_| ())
                    .map_err(|_| StorageErrorV1::Unavailable)
            })
            .map_err(|_| CoreSessionErrorV1)?;
        Ok(Outgoing {
            bytes,
            deadline,
            after,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            constraint: None,
        })
    }
    fn small(&mut self, response: UntrustedResponseV1<'_>, now: u64) -> Result<()> {
        let slot = self
            .controls
            .iter()
            .position(Option::is_none)
            .ok_or(CoreSessionErrorV1)?;
        let deadline = now.checked_add(CONTROL_NS).ok_or(CoreSessionErrorV1)?;
        self.controls[slot] =
            Some(self.encode(response, BufferClassV1::Control, deadline, After::None)?);
        Ok(())
    }
    fn receipt(
        &mut self,
        number: u64,
        kind: ControlKindV1,
        disposition: ControlDispositionV1,
        now: u64,
    ) -> Result<()> {
        self.small(
            UntrustedResponseV1::ControlReceipt {
                control_number: number,
                control: kind,
                disposition,
            },
            now,
        )
    }
    fn unavailable(&mut self, number: u64, refusal: RefusalV1, now: u64) -> Result<()> {
        self.small(
            UntrustedResponseV1::ViewUnavailable {
                control_number: number,
                refusal,
            },
            now,
        )
    }
    fn unavailable_view(
        &mut self,
        index: usize,
        number: u64,
        refusal: RefusalV1,
        now: u64,
    ) -> Result<()> {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.requests[index]
                .as_mut()
                .ok_or(CoreSessionErrorV1)?
                .history_reply = None;
        }
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let _ = index;
        self.unavailable(number, refusal, now)
    }
    fn reject(
        &mut self,
        number: u64,
        command: CommandKindV1,
        refusal: RefusalV1,
        now: u64,
    ) -> Result<()> {
        if self.data.is_some() {
            return Err(CoreSessionErrorV1);
        }
        self.data = Some(self.encode(
            UntrustedResponseV1::RequestRejected {
                request_number: number,
                command,
                refusal,
            },
            BufferClassV1::Data,
            now.checked_add(CONTROL_NS).ok_or(CoreSessionErrorV1)?,
            After::None,
        )?);
        if command == CommandKindV1::SendDm && refusal != RefusalV1::Indeterminate {
            self.closure_notice.refused(number);
        } else if refusal == RefusalV1::Unsupported {
            self.closure_notice.unsupported();
        }
        Ok(())
    }
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    fn resource_request_refusal(
        &mut self,
        command: CommandKindV1,
        original: &RetainedBytesV1,
        target: Option<&[u8; 16]>,
    ) -> Result<Option<RefusalV1>> {
        match command {
            CommandKindV1::ListContactOperations => self.contact_journal_refusal(original),
            CommandKindV1::PrepareContactAbandonment => self.contact_abandonment_refusal(original),
            CommandKindV1::AbandonContactOperation => {
                self.abandonment_confirmation_refusal(original)
            }
            CommandKindV1::VerifyContact => self.contact_request_refusal(original),
            CommandKindV1::ConfirmContact => self.contact_confirmation_refusal(original),
            CommandKindV1::IssueContactInvitation
            | CommandKindV1::ReadContactInvitation
            | CommandKindV1::ReleaseContactInvitation => {
                self.contact_invitation_request_refusal(original)
            }
            CommandKindV1::SelectConversation => self.conversation_selection_refusal(original),
            CommandKindV1::ReadPage => self.message_request_refusal(original),
            CommandKindV1::PrepareDraft => self.draft_request_refusal(original),
            CommandKindV1::SendDm => self.send_request_refusal(original),
            CommandKindV1::ObserveDelivery => self.delivery_request_refusal(original),
            CommandKindV1::ListConversations => self.catalogue_request_refusal(target, original),
            _ => Ok(None),
        }
    }
    fn command_unavailable(&self, command: CommandKindV1) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let selection = self.conversation_selection_handoff.is_some();
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let selection = false;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let invitation = self.has_contact_invitation_handoff()
            && matches!(
                command,
                CommandKindV1::IssueContactInvitation
                    | CommandKindV1::ReadContactInvitation
                    | CommandKindV1::ReleaseContactInvitation
            );
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let invitation = false;
        command != CommandKindV1::ExportDiagnostics
            && !(selection && command == CommandKindV1::SelectConversation)
            && !(self.has_catalogue_handoff() && command == CommandKindV1::ListConversations)
            && !(self.has_message_handoff() && command == CommandKindV1::ReadPage)
            && !(self.has_draft_handoff() && command == CommandKindV1::PrepareDraft)
            && !(self.has_send_handoff() && command == CommandKindV1::SendDm)
            && !(self.has_delivery_handoff() && command == CommandKindV1::ObserveDelivery)
            && !(self.has_history_ingress() && history_command(command))
            && !(self.has_contact_handoff() && command == CommandKindV1::VerifyContact)
            && !invitation
            && !(self.has_contact_journal_handoff()
                && command == CommandKindV1::ListContactOperations)
            && !(self.has_contact_abandonment_handoff()
                && command == CommandKindV1::PrepareContactAbandonment)
            && !(self.has_abandonment_confirmation_handoff()
                && command == CommandKindV1::AbandonContactOperation)
            && !(self.has_contact_confirmation_handoff()
                && command == CommandKindV1::ConfirmContact)
            && !(self.has_recovery_handoff()
                && matches!(
                    command,
                    CommandKindV1::PrepareRecovery | CommandKindV1::ConfirmRecovery
                ))
            && !(self.has_profiles() && command == CommandKindV1::ListProfiles)
            && !(self.has_unlock_intents()
                && matches!(command, CommandKindV1::Unlock | CommandKindV1::Lock))
            && !(self.has_profile_work()
                && matches!(
                    command,
                    CommandKindV1::SelectProfile
                        | CommandKindV1::Detach
                        | CommandKindV1::ObserveLifecycle
                ))
    }
    fn vacant_request_index(&self) -> Result<usize> {
        self.requests
            .iter()
            .position(Option::is_none)
            .ok_or(CoreSessionErrorV1)
    }
    fn unavailable_reason(command: CommandKindV1) -> RefusalV1 {
        // Search has no core implementation. Other commands may instead
        // lack a currently admitted owner and must remain unavailable.
        if command == CommandKindV1::Search {
            RefusalV1::Unsupported
        } else {
            RefusalV1::Unavailable
        }
    }
    fn command(
        &mut self,
        number: u64,
        command: CommandKindV1,
        original: Option<RetainedBytesV1>,
        target: Option<&[u8; 16]>,
        began: u64,
    ) -> Result<()> {
        self.closure_notice.begin_command(number, command);
        #[cfg(feature = "linux-core-profile-evidence")]
        if self.profile_detaching {
            return self.reject(number, command, RefusalV1::Unavailable, began);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.content_projection_retiring() && !lifecycle_control_command(command) {
            return self.reject(number, command, RefusalV1::Busy, began);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if lifecycle_control_command(command) {
            self.retire_recovery_handoff()?;
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.supersede_unlock_intent(command)?;
        if self.command_unavailable(command) {
            return self.reject(number, command, Self::unavailable_reason(command), began);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.unlock_retiring && !lifecycle_control_command(command) {
            return self.reject(number, command, RefusalV1::Busy, began);
        }
        if self.count() == REQUESTS || self.pending() == PENDING || self.views() >= VIEWS {
            return self.reject(number, command, RefusalV1::Limit, began);
        }
        let original = original.ok_or(CoreSessionErrorV1)?;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if let Some(refusal) = self.resource_request_refusal(command, &original, target)? {
            return self.reject(number, command, refusal, began);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let unlock_selection = if command == CommandKindV1::Unlock {
            match self.unlock_selection()? {
                Ok(selection) => Some(selection),
                Err(refusal) => return self.reject(number, command, refusal, began),
            }
        } else {
            None
        };
        #[cfg(feature = "linux-core-profile-evidence")]
        let profile_target = match self.resolve_profile_target(command, target)? {
            Ok(slot) => slot,
            Err(refusal) => return self.reject(number, command, refusal, began),
        };
        #[cfg(not(feature = "linux-core-profile-evidence"))]
        let _ = target;
        let index = self.vacant_request_index()?;
        // Every issued name is burned even if publication later fails; never reuse.
        let reference = self.issuer.issue()?;
        let terminal = self.issuer.issue()?;
        let view = self.issuer.issue()?;
        let metadata = original
            .charge_core_work_metadata(Request::metadata_bytes())
            .map_err(|_| CoreSessionErrorV1)?;
        self.requests[index] = Some(Box::new(Request {
            number,
            command,
            generation: self.generation,
            reference,
            terminal,
            view,
            original: Some(original),
            work_deadline: began.checked_add(WORK_NS).ok_or(CoreSessionErrorV1)?,
            phase: Phase::Accept,
            snapshot: None,
            view_attempted: false,
            refusal: None,
            #[cfg(feature = "linux-core-profile-evidence")]
            profile_target,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            unlock_selection,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            history_reply: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            send_dispatch_effect: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            contact_dispatch_effect: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            abandonment_dispatch_effect: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            recovery_projection: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            invitation_input: None,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            invitation_release_succeeded: false,
            _metadata: metadata,
        }));
        #[cfg(feature = "linux-core-profile-evidence")]
        if command == CommandKindV1::Detach {
            self.profile_detaching = true;
        }
        Ok(())
    }
    fn flush(&mut self, outgoing: &mut Outgoing) -> Result<bool> {
        // Revalidate the retained native owner immediately before any queued
        // output; a previously captured profile view is not continued authority.
        self.check()?;
        if let After::Terminal(number, true) = outgoing.after {
            let request = self.requests[self.index(number)?]
                .as_ref()
                .ok_or(CoreSessionErrorV1)?;
            if request.snapshot.is_none() || request.generation != self.generation {
                return Err(CoreSessionErrorV1);
            }
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if outgoing.constraint.is_some() {
            // Do not consume a non-cloneable guard on ordinary backpressure.
            // This exclusive owner cannot enqueue another record between the
            // idle check and queue call; unexpected refusal is fail-closed.
            if !self
                .protocol
                .data_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
            {
                return Ok(false);
            }
            let constraint = outgoing.constraint.take().ok_or(CoreSessionErrorV1)?;
            let queued = self
                .protocol
                .queue_constrained_retained_response(
                    &mut self.storage,
                    &outgoing.bytes,
                    outgoing.deadline,
                    constraint,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            return if queued == ProtocolQueueResultV1::Queued {
                Ok(true)
            } else {
                Err(CoreSessionErrorV1)
            };
        }
        let queued = self
            .storage
            .with_bytes(&outgoing.bytes, |bytes| {
                Ok(self
                    .protocol
                    .queue_retained_response(bytes, outgoing.deadline))
            })
            .map_err(|_| CoreSessionErrorV1)?
            .map_err(|_| CoreSessionErrorV1)?;
        Ok(queued == ProtocolQueueResultV1::Queued)
    }
    fn flush_outputs(&mut self) -> Result<bool> {
        let mut progressed = false;
        if self.invalidation.is_some() {
            // Never enqueue a second reserved TLS record. A pending replacement
            // coalesces locally under its earliest deadline until control drains.
            if !self
                .protocol
                .control_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
            {
                return Ok(false);
            }
            let mut output = self.invalidation.take().ok_or(CoreSessionErrorV1)?;
            if !self.flush(&mut output)? {
                self.invalidation = Some(output);
                return Ok(false);
            }
            progressed = true;
        }
        for i in 0..CONTROLS {
            let Some(mut output) = self.controls[i].take() else {
                continue;
            };
            if self.flush(&mut output)? {
                progressed = true;
            } else {
                self.controls[i] = Some(output);
                break;
            }
        }
        if let Some(mut output) = self.data.take() {
            if self.flush(&mut output)? {
                self.after(output.after)?;
                progressed = true;
            } else {
                self.data = Some(output);
            }
        }
        Ok(progressed)
    }
    fn after(&mut self, after: After) -> Result<()> {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.after_delivery_update(after)? {
            return Ok(());
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if self.after_observation(after)? {
            return Ok(());
        }
        let Some(number) = after.request() else {
            return Ok(());
        };
        let index = self.index(number)?;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let commit_invitation_release = matches!(after, After::Terminal(_, false))
            && self.requests[index]
                .as_ref()
                .is_some_and(|request| request.invitation_release_succeeded);
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if commit_invitation_release {
            self.commit_contact_invitation_release(number)?;
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if matches!(after, After::Terminal(_, true)) {
            let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
            if request.command == CommandKindV1::Unlock && request.phase == Phase::Terminal {
                // Only reached after the existing checked encrypted queue accepts
                // this terminal, not on capture/encoding or a blocked output.
                self.record_unlock_terminal_queued(number)?;
            }
        }
        let r = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        match after {
            After::Accepted(_) if r.phase == Phase::Accept => r.phase = Phase::Capture,
            After::Terminal(_, has_view) if r.phase == Phase::Terminal => {
                if r.command == CommandKindV1::SendDm
                    && !has_view
                    && r.refusal != Some(RefusalV1::Indeterminate)
                    && matches!(r.effect(has_view), Ok(EffectDispositionV1::NotApplied))
                {
                    self.closure_notice.refused(number);
                }
                r.phase = if has_view {
                    Phase::Ready
                } else {
                    Phase::Complete
                };
                r.original = None;
            }
            After::Ready(_) if r.phase == Phase::Ready => r.phase = Phase::Complete,
            After::Delivery(_, _) if r.phase == Phase::Complete => {
                #[cfg(feature = "linux-core-profile-evidence")]
                {
                    let command = r.command;
                    let generation = r.generation;
                    self.after_delivery(number, command, generation)?;
                }
            }
            _ => return Err(CoreSessionErrorV1),
        }
        Ok(())
    }
    #[cfg(feature = "linux-core-profile-evidence")]
    fn after_delivery(
        &mut self,
        number: u64,
        command: CommandKindV1,
        generation: u64,
    ) -> Result<()> {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::ObserveDelivery {
            return self.publish_delivery_subscription(number);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::SendDm {
            self.publish_message_send_outcome(number)?;
            self.closure_notice.queued(number);
            return Ok(());
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::PrepareDraft {
            return self.publish_draft(number);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if history_command(command) {
            return self.publish_history(number);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::ReadPage {
            self.publish_message(number)?;
            return Ok(());
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::VerifyContact {
            return self.publish_contact(number);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if contact_invitation_view_command(command) {
            return self.publish_contact_invitation(number);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::ListContactOperations {
            return self.publish_journal(number);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::PrepareContactAbandonment {
            return self.publish_abandonment(number);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::AbandonContactOperation {
            return self.publish_abandonment_outcome(number);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::ConfirmContact {
            return self.publish_contact_outcome(number);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::SelectConversation {
            return self.publish_conversation(number);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::ListConversations {
            self.publish_catalogue(number)?;
            return Ok(());
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if command == CommandKindV1::ListProfiles && generation == self.generation {
            self.profiles
                .as_mut()
                .ok_or(CoreSessionErrorV1)?
                .mark_published()?;
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if command == CommandKindV1::ObserveLifecycle {
            self.publish_observation(number)?;
        }
        Ok(())
    }
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    fn decode_recovery_input(
        &mut self,
        original: &RetainedBytesV1,
        number: u64,
        command: CommandKindV1,
    ) -> Result<CoreRecoveryInputV1> {
        self.storage
            .with_bytes(original, |bytes| {
                let request = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if request.request_id() != number {
                    return Err(StorageErrorV1::Unavailable);
                }
                match (command, request.command()) {
                    (
                        CommandKindV1::PrepareRecovery,
                        UntrustedCommandV1::PrepareRecovery {
                            candidate,
                            conversations,
                            range,
                        },
                    ) => {
                        let mut selected = [[0; 16]; 32];
                        for (index, slot) in selected.iter_mut().enumerate() {
                            let Some(reference) = conversations.get(index) else {
                                break;
                            };
                            slot.copy_from_slice(reference.opaque());
                        }
                        Ok(CoreRecoveryInputV1::Prepare {
                            intent: [0; 16],
                            candidate: *candidate.opaque(),
                            conversations: selected,
                            conversation_count: conversations
                                .len()
                                .try_into()
                                .map_err(|_| StorageErrorV1::Unavailable)?,
                            range: *range.opaque(),
                        })
                    }
                    (
                        CommandKindV1::ConfirmRecovery,
                        UntrustedCommandV1::ConfirmRecovery { intent },
                    ) => Ok(CoreRecoveryInputV1::Confirm {
                        intent: *intent.opaque(),
                    }),
                    _ => Err(StorageErrorV1::Unavailable),
                }
            })
            .map_err(|_| CoreSessionErrorV1)
    }

    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    fn begin_recovery_request(&mut self, index: usize) -> Result<()> {
        let (number, command, deadline, original) = {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            if !matches!(
                request.command,
                CommandKindV1::PrepareRecovery | CommandKindV1::ConfirmRecovery
            ) || request.phase != Phase::Capture
            {
                return Err(CoreSessionErrorV1);
            }
            if request.refusal.is_some() || request.generation != self.generation {
                request.refusal = Some(RefusalV1::Stale);
                request.phase = Phase::Terminal;
                return Ok(());
            }
            (
                request.number,
                request.command,
                request.work_deadline,
                request.original.take().ok_or(CoreSessionErrorV1)?,
            )
        };
        let shared = self
            .recovery_handoff
            .as_ref()
            .map(Rc::clone)
            .ok_or(CoreSessionErrorV1)?;
        let owner = self.unlock_work.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check_for(owner)?;
        let memory = original
            .charge_core_work_metadata(
                mem::size_of::<RecoveryPending>() + mem::size_of::<CoreRecoveryWorkV1>() + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let input = match self.decode_recovery_input(&original, number, command)? {
            CoreRecoveryInputV1::Prepare {
                candidate,
                conversations,
                conversation_count,
                range,
                ..
            } => CoreRecoveryInputV1::Prepare {
                intent: *self.issuer.issue()?,
                candidate,
                conversations,
                conversation_count,
                range,
            },
            CoreRecoveryInputV1::Confirm { intent } => {
                if !shared.consume_intent(intent) {
                    let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                    request.refusal = Some(RefusalV1::Stale);
                    request.phase = Phase::Terminal;
                    return Ok(());
                }
                CoreRecoveryInputV1::Confirm { intent }
            }
        };
        let mut clock = crate::clock::ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        let pending = Rc::new(RecoveryPending {
            number,
            input,
            original,
            deadline,
            clock: RefCell::new(clock),
            status: Cell::new(RecoveryWorkStatus::Queued),
            terminal_refusal: Cell::new(None),
            projection: Cell::new(None),
            _memory: memory,
        });
        pending.remaining()?;
        let mut slots = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let slot = slots
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(CoreSessionErrorV1)?;
        *slot = Some(pending);
        self.requests[index]
            .as_mut()
            .ok_or(CoreSessionErrorV1)?
            .phase = Phase::NativePending;
        Ok(())
    }

    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    fn collect_recovery_requests(&mut self) -> Result<bool> {
        let Some(shared) = self.recovery_handoff.as_ref().map(Rc::clone) else {
            return Ok(false);
        };
        let owner = self.unlock_work.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check_for(owner)?;
        let mut finished = [None; PENDING];
        let mut finished_count = 0;
        {
            let mut slots = shared
                .pending
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?;
            for slot in slots.iter_mut() {
                let Some(pending) = slot.as_ref() else {
                    continue;
                };
                if matches!(
                    pending.status.get(),
                    RecoveryWorkStatus::Queued | RecoveryWorkStatus::Held
                ) && pending.remaining_or_expired()?.is_none()
                {
                    pending.terminal_refusal.set(Some(RefusalV1::Expired));
                    pending.status.set(RecoveryWorkStatus::Refused);
                }
                if pending.status.get() == RecoveryWorkStatus::Refused {
                    let entry = finished.get_mut(finished_count).ok_or(CoreSessionErrorV1)?;
                    *entry = Some((pending.number, None, pending.terminal_refusal.get()));
                    finished_count += 1;
                    pending.status.set(RecoveryWorkStatus::Retired);
                    *slot = None;
                } else if pending.status.get() == RecoveryWorkStatus::Completed {
                    let projection = pending.projection.get().ok_or(CoreSessionErrorV1)?;
                    let entry = finished.get_mut(finished_count).ok_or(CoreSessionErrorV1)?;
                    *entry = Some((pending.number, Some(projection), None));
                    finished_count += 1;
                    pending.status.set(RecoveryWorkStatus::Retired);
                    *slot = None;
                }
            }
        }
        for (number, projection, refusal) in finished.into_iter().flatten() {
            let index = self.index(number)?;
            {
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                if request.command != CommandKindV1::PrepareRecovery
                    && request.command != CommandKindV1::ConfirmRecovery
                {
                    return Err(CoreSessionErrorV1);
                }
                if request.phase != Phase::NativePending {
                    return Err(CoreSessionErrorV1);
                }
                if let Some(projection) = projection {
                    let valid = matches!(
                        (request.command, projection),
                        (
                            CommandKindV1::PrepareRecovery,
                            RecoveryProjection::Preview { .. }
                        ) | (
                            CommandKindV1::ConfirmRecovery,
                            RecoveryProjection::Outcome(_)
                        )
                    );
                    if !valid {
                        return Err(CoreSessionErrorV1);
                    }
                    request.recovery_projection = Some(projection);
                } else {
                    request.refusal = Some(refusal.unwrap_or(RefusalV1::Unavailable));
                    request.phase = Phase::Terminal;
                }
            }
            if projection.is_some() {
                self.capture_snapshot(index)?;
            }
        }
        Ok(finished_count != 0)
    }

    #[cfg(any(
        feature = "linux-core-profile-evidence",
        feature = "linux-core-unlock-intent-evidence"
    ))]
    fn refuse_capture(&mut self, index: usize) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        request.snapshot = None;
        request.refusal = Some(RefusalV1::Unavailable);
        request.phase = Phase::Terminal;
        Ok(())
    }
    fn capture(&mut self, i: usize) -> Result<()> {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.unlock_retiring
            && !matches!(
                self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command,
                CommandKindV1::Lock | CommandKindV1::SelectProfile | CommandKindV1::Detach
            )
        {
            return self.refuse_capture(i);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        match self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command {
            CommandKindV1::SelectConversation => return self.begin_conversation_selection(i),
            CommandKindV1::Unlock => return self.begin_unlock_intent(i),
            CommandKindV1::ListConversations => return self.begin_catalogue_request(i),
            CommandKindV1::ReadPage => return self.begin_message_request(i),
            CommandKindV1::PrepareDraft => return self.begin_draft_request(i),
            CommandKindV1::SendDm => return self.begin_send_request(i),
            CommandKindV1::ObserveDelivery => return self.begin_delivery_request(i),
            CommandKindV1::PrepareRecovery | CommandKindV1::ConfirmRecovery => {
                return self.begin_recovery_request(i);
            }
            _ => (),
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command
            == CommandKindV1::ListContactOperations
        {
            return self.begin_contact_journal_request(i);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command
            == CommandKindV1::PrepareContactAbandonment
        {
            return self.begin_contact_abandonment(i);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command
            == CommandKindV1::AbandonContactOperation
        {
            return self.begin_abandonment_confirmation(i);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if history_command(self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command) {
            return self.begin_history_import(i);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command
            == CommandKindV1::VerifyContact
        {
            return self.begin_contact_request(i);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if contact_invitation::contact_invitation_command(
            self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command,
        ) {
            return self.begin_contact_invitation_request(i);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command
            == CommandKindV1::ConfirmContact
        {
            return self.begin_contact_confirmation(i);
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if self.profile_detaching
            && self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command != CommandKindV1::Detach
        {
            return self.refuse_capture(i);
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command
            == CommandKindV1::ObserveLifecycle
        {
            return self.begin_observation(i);
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if matches!(
            self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command,
            CommandKindV1::SelectProfile | CommandKindV1::Lock | CommandKindV1::Detach
        ) {
            if matches!(
                self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command,
                CommandKindV1::SelectProfile | CommandKindV1::Lock
            ) && self.requests[i]
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .generation
                != self.generation
            {
                self.requests[i].as_mut().ok_or(CoreSessionErrorV1)?.phase = Phase::Terminal;
                return Ok(());
            }
            return self.begin_profile_selection(i);
        }
        self.capture_snapshot(i)
    }
    fn capture_snapshot(&mut self, i: usize) -> Result<()> {
        let now = self.check()?;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.unlock_retiring {
            let request = self.requests[i].as_mut().ok_or(CoreSessionErrorV1)?;
            request.snapshot = None;
            request.refusal = Some(RefusalV1::Unavailable);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let r = self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?;
        if r.generation != self.generation {
            self.requests[i].as_mut().ok_or(CoreSessionErrorV1)?.phase = Phase::Terminal;
            return Ok(());
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if r.command == CommandKindV1::ListProfiles {
            self.profiles
                .as_mut()
                .ok_or(CoreSessionErrorV1)?
                .replenish(&mut self.issuer)?;
        }
        let scope = UntrustedViewScopeV1::new(*self.attachment, *r.view, r.generation)
            .map_err(|_| CoreSessionErrorV1)?;
        let age = self
            .clock
            .capture_view(&scope)
            .map_err(|_| CoreSessionErrorV1)?;
        // These are actual attachment/registry counts, not native readiness.
        let (profiles, references) = self.profile_counts();
        let snapshot = Snapshot {
            pending: self.pending().try_into().map_err(|_| CoreSessionErrorV1)?,
            requests: self.count().try_into().map_err(|_| CoreSessionErrorV1)?,
            views: self.views().try_into().map_err(|_| CoreSessionErrorV1)?,
            profiles,
            subscriptions: {
                #[cfg(feature = "linux-core-profile-evidence")]
                {
                    self.observation_count()
                        .try_into()
                        .map_err(|_| CoreSessionErrorV1)?
                }
                #[cfg(not(feature = "linux-core-profile-evidence"))]
                {
                    0
                }
            },
            resource_references: references
                .checked_add(self.count().try_into().map_err(|_| CoreSessionErrorV1)?)
                .ok_or(CoreSessionErrorV1)?,
            deadline: now.checked_add(CONTROL_NS).ok_or(CoreSessionErrorV1)?,
            age,
        };
        let r = self.requests[i].as_mut().ok_or(CoreSessionErrorV1)?;
        r.snapshot = Some(snapshot);
        r.phase = Phase::Terminal;
        Ok(())
    }
    #[cfg(feature = "linux-core-profile-evidence")]
    fn collect_owned_requests(&mut self) -> Result<bool> {
        let collected = self.collect_profile_selection()?;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_unlock_intent()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_message_request()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_delivery_request()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_send_request()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_draft_request()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_conversation_selection()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_contact_confirmation()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_contact_request()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_contact_invitation_request()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_contact_journal_request()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_abandonment_confirmation()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_contact_abandonment()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_catalogue_request()? || collected;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let collected = self.collect_recovery_requests()? || collected;
        Ok(collected)
    }
    fn advance(&mut self) -> Result<bool> {
        #[cfg(feature = "linux-core-profile-evidence")]
        let collected = self.collect_owned_requests()?;
        #[cfg(not(feature = "linux-core-profile-evidence"))]
        let collected = false;
        if self.data.is_some() {
            return Ok(collected);
        }
        let Some(i) = self.requests.iter().position(|r| {
            r.as_ref().is_some_and(|r| {
                #[cfg(feature = "linux-core-profile-evidence")]
                if r.phase == Phase::NativePending {
                    return false;
                }
                r.phase != Phase::Complete
            })
        }) else {
            return Ok(collected);
        };
        let phase = self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.phase;
        if phase == Phase::Capture {
            self.capture(i)?;
            return Ok(true);
        }
        let r = self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?;
        let number = r.number;
        let command = r.command;
        let deadline = r.work_deadline;
        let reference = Zeroizing::new(*r.reference);
        let terminal = Zeroizing::new(*r.terminal);
        let view = Zeroizing::new(*r.view);
        let has_view = r.snapshot.is_some() && r.generation == self.generation;
        let invitation_release_succeeded = r.completed_invitation_release(has_view)?;
        let effect = r.effect(has_view)?;
        // An unqueued successful terminal must not outlive the snapshot it
        // announces, even when expiry happens inside the lower queue fence.
        let deadline = if matches!(phase, Phase::Terminal | Phase::Ready) && has_view {
            deadline.min(r.snapshot.as_ref().ok_or(CoreSessionErrorV1)?.deadline)
        } else {
            deadline
        };
        let request = UntrustedReferenceV1::new(ReferenceKindV1::Request, &reference)
            .map_err(|_| CoreSessionErrorV1)?;
        let (response, after) = match phase {
            Phase::Accept => (
                UntrustedResponseV1::RequestAccepted {
                    request_number: number,
                    command,
                    request,
                },
                After::Accepted(number),
            ),
            Phase::Terminal => (
                UntrustedResponseV1::TerminalNotice {
                    request_number: number,
                    command,
                    request,
                    terminal_token: &terminal,
                    completion: if has_view || invitation_release_succeeded {
                        CompletionV1::Succeeded
                    } else {
                        CompletionV1::Refused
                    },
                    effect,
                    refusal: if has_view || invitation_release_succeeded {
                        None
                    } else if effect == EffectDispositionV1::Indeterminate {
                        Some(RefusalV1::Indeterminate)
                    } else {
                        Some(if r.generation == self.generation {
                            r.refusal.unwrap_or(RefusalV1::Expired)
                        } else {
                            RefusalV1::Stale
                        })
                    },
                    view_token: has_view.then_some(&*view),
                },
                After::Terminal(number, has_view),
            ),
            Phase::Ready => (
                UntrustedResponseV1::ViewReady {
                    request_number: number,
                    command,
                    view_token: &view,
                    view_kind: ViewKindV1::for_command(command),
                    projection_generation: r.generation,
                },
                After::Ready(number),
            ),
            _ => return Err(CoreSessionErrorV1),
        };
        let output = self.encode(response, BufferClassV1::Data, deadline, after)?;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let output = {
            let mut output = output;
            output.constraint = self.delivery_subscription_constraint(after)?;
            if output.constraint.is_none() {
                output.constraint = self.content_constraint(after)?;
            }
            output
        };
        self.data = Some(output);
        Ok(true)
    }
    fn cancel_data(&mut self, number: u64) {
        if self
            .data
            .as_ref()
            .is_some_and(|v| v.after.request() == Some(number))
        {
            self.data = None;
        }
    }
    fn ack(
        &mut self,
        number: u64,
        reference: &[u8; 16],
        terminal: &[u8; 16],
        now: u64,
    ) -> Result<()> {
        let index = self.requests.iter().position(|r| {
            r.as_ref().is_some_and(|r| {
                r.phase.terminal_published()
                    && &*r.reference == reference
                    && &*r.terminal == terminal
            })
        });
        let disposition = if index.is_some() {
            ControlDispositionV1::Applied
        } else {
            ControlDispositionV1::NoCurrentTarget
        };
        // Reserve receipt before retiring any record. Durable operations are absent.
        self.receipt(number, ControlKindV1::AcknowledgeTerminal, disposition, now)?;
        if let Some(i) = index {
            #[cfg(feature = "linux-core-profile-evidence")]
            self.discard_observation_install(
                self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.number,
                now,
            )?;
            let r = self.requests[i].take().ok_or(CoreSessionErrorV1)?;
            #[cfg(feature = "linux-core-profile-evidence")]
            if r.command == CommandKindV1::Detach && r.refusal.is_none() {
                if !self.profile_detaching
                    || self.profile_epilogue_deadline.is_none()
                    || self.profile_work.is_some()
                    || self.profile_detach_acked
                {
                    return Err(CoreSessionErrorV1);
                }
                self.profile_detach_acked = true;
            }
            self.cancel_data(r.number);
        }
        Ok(())
    }
    fn release(&mut self, number: u64, token: &[u8; 16], now: u64) -> Result<()> {
        let index = self.requests.iter().position(|r| {
            r.as_ref().is_some_and(|r| {
                r.phase == Phase::Complete && &*r.view == token && !r.view_attempted
            })
        });
        #[cfg(feature = "linux-core-profile-evidence")]
        if index.is_none() && self.release_observation_view(token) {
            return self.receipt(
                number,
                ControlKindV1::ReleaseView,
                ControlDispositionV1::Applied,
                now,
            );
        }
        let disposition = if index.is_some() {
            ControlDispositionV1::Applied
        } else {
            ControlDispositionV1::NoCurrentTarget
        };
        self.receipt(number, ControlKindV1::ReleaseView, disposition, now)?;
        if let Some(i) = index {
            #[cfg(feature = "linux-core-profile-evidence")]
            self.discard_observation_install(
                self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.number,
                now,
            )?;
            let r = self.requests[i].as_mut().ok_or(CoreSessionErrorV1)?;
            r.snapshot = None;
            r.view_attempted = true;
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            {
                r.history_reply = None;
            }
        }
        Ok(())
    }
    fn release_resource(
        &mut self,
        number: u64,
        kind: ReferenceKindV1,
        token: &[u8; 16],
        now: u64,
    ) -> Result<()> {
        #[cfg(feature = "linux-core-profile-evidence")]
        let index = self
            .profiles
            .as_ref()
            .map(|profiles| profiles.released_index(kind, token))
            .transpose()?
            .flatten();
        #[cfg(not(feature = "linux-core-profile-evidence"))]
        let index: Option<usize> = {
            let _ = (kind, token);
            None
        };
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let content = self.has_content_reference(kind, token)?;
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let content = false;
        if index.is_none() && !content {
            return self.receipt(
                number,
                ControlKindV1::ReleaseResource,
                ControlDispositionV1::NoCurrentTarget,
                now,
            );
        }
        let generation = self.generation.checked_add(1).ok_or(CoreSessionErrorV1)?;
        // Reserve all bounded outputs before retiring the exact reference. The
        // wire only has attachment-wide invalidation, so all views are retired.
        self.receipt(
            number,
            ControlKindV1::ReleaseResource,
            ControlDispositionV1::Applied,
            now,
        )?;
        let pending_delivery = self.data.as_ref().and_then(|data| match data.after {
            After::Delivery(_, control) => Some(control),
            _ => None,
        });
        if let Some(control) = pending_delivery {
            self.unavailable(control, RefusalV1::Stale, now)?;
        }
        let deadline = now.checked_add(CONTROL_NS).ok_or(CoreSessionErrorV1)?;
        let deadline = self
            .invalidation
            .take()
            .map_or(deadline, |old| deadline.min(old.deadline));
        self.invalidation = Some(self.encode(
            UntrustedResponseV1::Invalidation {
                projection_generation: generation,
                state: LifecycleStateV1::Unavailable,
                terminal: false,
            },
            BufferClassV1::Invalidation,
            deadline,
            After::None,
        )?);
        self.clock.invalidate().map_err(|_| CoreSessionErrorV1)?;
        #[cfg(feature = "linux-core-profile-evidence")]
        if let Some(index) = index {
            self.profiles
                .as_mut()
                .ok_or(CoreSessionErrorV1)?
                .retire(index)?;
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.release_content_reference(kind, token)?;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.release_history_reference(kind, token)?;
        #[cfg(not(feature = "linux-core-profile-evidence"))]
        let _ = index;
        self.generation = generation;
        #[cfg(feature = "linux-core-profile-evidence")]
        self.invalidate_observation_records(now)?;
        for request in self.requests.iter_mut().flatten() {
            request.snapshot = None;
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            {
                request.history_reply = None;
            }
        }
        if pending_delivery.is_some()
            || self
                .data
                .as_ref()
                .is_some_and(|data| matches!(data.after, After::Terminal(_, _)))
        {
            self.data = None;
        }
        Ok(())
    }
    fn consume_view_age(
        &mut self,
        age: CoreViewAgeV1,
        deadline: u64,
        number: u64,
    ) -> Result<(u64, u64)> {
        let budget = self
            .clock
            .consume_core_view(age, number)
            .map_err(|_| CoreSessionErrorV1)?;
        let now = self.check()?;
        let remaining = deadline.checked_sub(now).ok_or(CoreSessionErrorV1)? / MS;
        Ok((now, remaining.min(budget.remaining_age_ms())))
    }
    fn consume(&mut self, number: u64, token: &[u8; 16], now: u64) -> Result<()> {
        let Some(i) = self.requests.iter().position(|r| {
            r.as_ref().is_some_and(|r| {
                r.phase == Phase::Complete && &*r.view == token && !r.view_attempted
            })
        }) else {
            #[cfg(feature = "linux-core-profile-evidence")]
            {
                return self.consume_observation_view(number, token, now);
            }
            #[cfg(not(feature = "linux-core-profile-evidence"))]
            return self.unavailable(number, RefusalV1::Stale, now);
        };
        #[cfg(feature = "linux-core-profile-evidence")]
        if self.requests[i].as_ref().ok_or(CoreSessionErrorV1)?.command
            == CommandKindV1::ObserveLifecycle
        {
            return self.consume_observation_install(number, i, now);
        }
        let r = self.requests[i].as_mut().ok_or(CoreSessionErrorV1)?;
        r.view_attempted = true;
        let snapshot = r.snapshot.take(); // One-use even when expired or output blocked.
        let request_number = r.number;
        let command = r.command;
        let generation = r.generation;
        let view = Zeroizing::new(*r.view);
        let Some(snapshot) = snapshot else {
            return self.unavailable_view(
                i,
                number,
                if generation == self.generation {
                    RefusalV1::Expired
                } else {
                    RefusalV1::Stale
                },
                now,
            );
        };
        if self.data.is_some() {
            return self.unavailable_view(i, number, RefusalV1::Busy, now);
        }
        let payload = if resource_view_command(command) {
            None
        } else {
            Some(self.snapshot_payload(i, &snapshot)?)
        };
        let (now, remaining) = self.consume_view_age(snapshot.age, snapshot.deadline, number)?;
        if remaining == 0 {
            return self.unavailable_view(i, number, RefusalV1::Expired, now);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if command == CommandKindV1::ObserveDelivery || history_command(command) {
            self.data =
                Some(self.request_resource_delivery(i, number, remaining, snapshot.deadline)?);
            return Ok(());
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if contact_invitation_view_command(command) {
            self.data = Some(self.contact_invitation_delivery(
                request_number,
                number,
                &view,
                generation,
                remaining,
                snapshot.deadline,
            )?);
            return Ok(());
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if content_view_command(command) {
            self.data = Some(self.content_delivery(
                request_number,
                number,
                &view,
                generation,
                remaining,
                snapshot.deadline,
            )?);
            return Ok(());
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if command == CommandKindV1::ListProfiles {
            self.data = Some(self.profile_delivery(i, number, remaining, snapshot.deadline)?);
            return Ok(());
        }
        let response = UntrustedResponseV1::ViewDelivery {
            control_number: number,
            view_token: &view,
            projection_generation: generation,
            remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
            payload: payload.ok_or(CoreSessionErrorV1)?,
        };
        self.data = Some(self.encode(
            response,
            BufferClassV1::Data,
            snapshot.deadline,
            After::Delivery(request_number, number),
        )?);
        Ok(())
    }
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    fn request_resource_delivery(
        &mut self,
        index: usize,
        control: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        if self.requests[index]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .command
            == CommandKindV1::ObserveDelivery
        {
            self.delivery_subscription_for_request(index, control, remaining, deadline)
        } else {
            self.history_delivery(index, control, remaining, deadline)
        }
    }
    #[cfg(feature = "linux-core-profile-evidence")]
    fn profile_delivery(
        &mut self,
        index: usize,
        control: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
        self.profiles
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .with_view(|payload| {
                Self::encode_parts(
                    &mut self.storage,
                    &self.attachment,
                    UntrustedResponseV1::ViewDelivery {
                        control_number: control,
                        view_token: &request.view,
                        projection_generation: request.generation,
                        remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                        payload,
                    },
                    BufferClassV1::Data,
                    deadline,
                    After::Delivery(request.number, control),
                )
            })
    }
    fn snapshot_payload(
        &self,
        index: usize,
        snapshot: &Snapshot,
    ) -> Result<UntrustedViewV1<'static>> {
        let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if request.command == CommandKindV1::Unlock {
            self.check_unlocked_projection(request.number)?;
            return Ok(UntrustedViewV1::Lifecycle {
                state: LifecycleStateV1::Unlocked,
            });
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if request.command == CommandKindV1::Detach {
            if !self.profile_detaching || self.profile_epilogue_deadline.is_none() {
                return Err(CoreSessionErrorV1);
            }
            self.profiles
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .check_unselected()?;
            return Ok(UntrustedViewV1::Detached {
                cleanup: contract::response::CleanupStateV1::Unacknowledged,
            });
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        if matches!(
            request.command,
            CommandKindV1::SelectProfile | CommandKindV1::Lock
        ) {
            let target = request.profile_target.ok_or(CoreSessionErrorV1)?;
            self.profiles
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .check_selection(target)?;
            if request.command == CommandKindV1::Lock {
                return Ok(UntrustedViewV1::LockStatus {
                    state: LifecycleStateV1::Locked,
                    // Selected native retirement is not all-client Quiesced.
                    cleanup: contract::response::CleanupStateV1::Unacknowledged,
                });
            }
            return Ok(UntrustedViewV1::Lifecycle {
                state: LifecycleStateV1::Locked,
            });
        }
        if request.command != CommandKindV1::ExportDiagnostics {
            return Err(CoreSessionErrorV1);
        }
        Ok(UntrustedViewV1::RedactedDiagnostics {
            profiles: snapshot.profiles,
            pending: snapshot.pending,
            retained_requests: snapshot.requests,
            views: snapshot.views,
            subscriptions: snapshot.subscriptions,
            resource_references: snapshot.resource_references,
            lifecycle: LifecycleStateV1::Unavailable,
        })
    }

    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    fn recovery_delivery(
        &mut self,
        request_number: u64,
        control_number: u64,
        view_token: &[u8; 16],
        generation: u64,
        remaining_age_ms: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let projection = self.requests[self.index(request_number)?]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .recovery_projection
            .ok_or(CoreSessionErrorV1)?;
        match projection {
            RecoveryProjection::Preview {
                intent,
                conversations,
                conversation_count,
                review,
            } => {
                let intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &intent)
                    .map_err(|_| CoreSessionErrorV1)?;
                let count = usize::from(conversation_count);
                let selected = conversations.get(..count).ok_or(CoreSessionErrorV1)?;
                let conversations =
                    contract::command::RecoveryReferencesV1::from_opaque_conversations(selected)
                        .map_err(|_| CoreSessionErrorV1)?;
                self.encode(
                    UntrustedResponseV1::ViewDelivery {
                        control_number,
                        view_token,
                        projection_generation: generation,
                        remaining_age_ms: remaining_age_ms
                            .try_into()
                            .map_err(|_| CoreSessionErrorV1)?,
                        payload: UntrustedViewV1::RecoveryPreview {
                            intent,
                            target_device: &review.target_device,
                            source_device: &review.source_device,
                            recovery_authority: &review.recovery_authority,
                            expiry_bucket: review.expiry_bucket,
                            conversations,
                            range_start: review.range_start,
                            range_end: review.range_end,
                            live_count: review.live_count,
                            tombstone_count: review.tombstone_count,
                        },
                    },
                    BufferClassV1::Data,
                    deadline,
                    After::Delivery(request_number, control_number),
                )
            }
            RecoveryProjection::Outcome(outcome) => {
                let operation =
                    UntrustedReferenceV1::new(ReferenceKindV1::Operation, &outcome.operation)
                        .map_err(|_| CoreSessionErrorV1)?;
                self.encode(
                    UntrustedResponseV1::ViewDelivery {
                        control_number,
                        view_token,
                        projection_generation: generation,
                        remaining_age_ms: remaining_age_ms
                            .try_into()
                            .map_err(|_| CoreSessionErrorV1)?,
                        payload: UntrustedViewV1::RecoveryOutcome {
                            operation,
                            application: outcome.application,
                            propagation: outcome.propagation,
                        },
                    },
                    BufferClassV1::Data,
                    deadline,
                    After::Delivery(request_number, control_number),
                )
            }
        }
    }
    fn apply(&mut self, candidate: Candidate, began: u64) -> Result<()> {
        match candidate {
            Candidate::Command {
                number,
                command,
                original,
                target,
            } => self.command(number, command, original, target.as_deref(), began),
            Candidate::Ack {
                number,
                request,
                terminal,
            } => self.ack(number, &request, &terminal, began),
            Candidate::Consume { number, token } => self.consume(number, &token, began),
            Candidate::Release { number, token } => self.release(number, &token, began),
            Candidate::ReleaseResource {
                number,
                kind,
                token,
            } => self.release_resource(number, kind, &token, began),
            Candidate::StopObservation { number, token } => {
                #[cfg(feature = "linux-core-profile-evidence")]
                {
                    #[cfg(feature = "linux-core-unlock-intent-evidence")]
                    if self.stop_delivery_subscription(&token, began)? {
                        return Ok(());
                    }
                    self.stop_observation(number, &token, began)
                }
                #[cfg(not(feature = "linux-core-profile-evidence"))]
                {
                    let _ = token;
                    self.receipt(
                        number,
                        ControlKindV1::StopObservation,
                        ControlDispositionV1::NoCurrentTarget,
                        began,
                    )
                }
            }
        }
    }
    fn drive(&mut self) -> Result<bool> {
        #[cfg(feature = "linux-core-profile-evidence")]
        if self.profile_output_retiring {
            let drained = self
                .protocol
                .poll_output_retirement()
                .map_err(|_| CoreSessionErrorV1)?;
            self.profile_output_drained = drained;
            return Ok(drained);
        }
        #[cfg(feature = "linux-core-profile-evidence")]
        let observed = self.collect_observations()?;
        #[cfg(not(feature = "linux-core-profile-evidence"))]
        let observed = false;
        // Stage a native notification's invalidation before any further writes.
        // Captures and core tickets themselves never perform protocol I/O.
        let mut progressed = observed;
        if observed {
            progressed |= self.flush_outputs()?;
        }
        progressed |= self.protocol.poll_once().map_err(|_| CoreSessionErrorV1)?;
        progressed |= self.flush_outputs()?;
        // Held control input always precedes a new command. Do not admit further
        // controls while all three bounded reply slots are retained.
        if self.controls.iter().any(Option::is_none) {
            let began = self.check()?;
            let profiles = self.has_profiles();
            let profile_work = self.has_profile_work();
            let unlock_intents = self.has_unlock_intents();
            let catalogue_handoff = self.has_catalogue_handoff();
            let message_handoff = self.has_message_handoff();
            let draft_handoff = self.has_draft_handoff();
            let send_handoff = self.has_send_handoff();
            let contact_handoff = self.has_contact_handoff();
            let contact_journal_handoff = self.has_contact_journal_handoff();
            let contact_abandonment_handoff = self.has_contact_abandonment_handoff();
            let recovery_handoff = self.has_recovery_handoff();
            let history_ingress = self.has_history_ingress();
            let incoming = self
                .protocol
                .with_next_core_candidate(self.data.is_none(), |input| {
                    if recovery_handoff {
                        Candidate::capture_with_recovery(
                            input,
                            &mut self.storage,
                            profiles,
                            profile_work,
                            unlock_intents,
                            catalogue_handoff,
                            message_handoff,
                            draft_handoff,
                            send_handoff,
                            history_ingress,
                            contact_handoff,
                            contact_journal_handoff,
                            contact_abandonment_handoff,
                            true,
                        )
                    } else {
                        Candidate::capture(
                            input,
                            &mut self.storage,
                            profiles,
                            profile_work,
                            unlock_intents,
                            catalogue_handoff,
                            message_handoff,
                            draft_handoff,
                            send_handoff,
                            history_ingress,
                            contact_handoff,
                            contact_journal_handoff,
                            contact_abandonment_handoff,
                        )
                    }
                })
                .map_err(|_| CoreSessionErrorV1)?;
            if let Some(candidate) = incoming {
                self.check()?;
                self.apply(candidate?, began)?;
                progressed = true;
            }
        }
        progressed |= self.advance()?;
        #[cfg(feature = "linux-core-profile-evidence")]
        {
            if !self.content_projection_retiring() {
                progressed |= self.advance_observations()?;
            }
        }
        progressed |= self.flush_outputs()?;
        #[cfg(feature = "linux-core-profile-evidence")]
        self.try_retire_profile_output()?;
        Ok(progressed)
    }

    #[cfg(feature = "linux-core-profile-evidence")]
    fn try_retire_profile_output(&mut self) -> Result<()> {
        if self.profile_output_retiring {
            return Err(CoreSessionErrorV1);
        }
        if self.profile_detach_acked
            && self.count() == 0
            && self.profile_work.is_none()
            && self.observation_count() == 0
            && self.data.is_none()
            && self.invalidation.is_none()
            && self.controls.iter().all(Option::is_none)
        {
            self.check()?;
            if !self.profile_detaching || self.profile_epilogue_deadline.is_none() {
                return Err(CoreSessionErrorV1);
            }
            self.profiles
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .check_unselected()?;
            // All core replies, including the exact Applied ACK receipt, are
            // queued before sealing. They are not yet necessarily written/read.
            // Stop intake now: the next transport turn writes output only, so a
            // peer closing after its final receipt cannot race an input EOF read.
            self.protocol
                .begin_output_retirement()
                .map_err(|_| CoreSessionErrorV1)?;
            self.profile_output_retiring = true;
        }
        Ok(())
    }
}

/// Own actual core-role encrypted protocol, bounded request records and views.
///
/// The ordinary constructor executes only attachment-local diagnostics; profile/
/// unlock/messaging commands receive Unavailable without native work. This is not
/// admitted production IPC, fresh authentication or a generic native dispatcher.
/// The separate opt-in `with_profiles` constructor also enables configuration
/// ordinals/references only; it cannot select, open or unlock a native profile.
pub struct LinuxCoreSessionV1 {
    state: Option<State>,
    closure_notice: CoreClosureNoticeV1,
}

// The outer owner also embeds the protocol's inline transport buffers. Keep
// them in place under one exclusive borrow without weakening any operation
// fence. Failure/unwind drops the entire core in its original field order.
struct Operation<'a> {
    owner: &'a mut LinuxCoreSessionV1,
    armed: bool,
}
impl Drop for Operation<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.close();
        }
    }
}

impl LinuxCoreSessionV1 {
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-client-attachment-evidence"
    ))]
    pub(crate) fn check_authentication_host_backing(
        &mut self,
        backing: &crate::CoreAuthenticationHostBackingV1,
    ) -> Result<()> {
        self.run(|state| {
            backing
                .check_storage(&state.storage)
                .map_err(|_| CoreSessionErrorV1)
        })
    }

    // Check-only local observation. None is ordinary; Some(false) is sealed
    // queued output; Some(true) follows actual complete output-only writes.
    // No child, source, peer-consumption or cleanup permission is established.
    #[cfg(all(
        feature = "linux-core-profile-evidence",
        any(test, feature = "linux-client-attachment-evidence")
    ))]
    pub(crate) fn profile_retirement_state(&mut self) -> Result<Option<bool>> {
        self.run(|state| {
            if !state.profile_output_retiring {
                return Ok(None);
            }
            if !state.profile_detaching
                || !state.profile_detach_acked
                || state.profile_epilogue_deadline.is_none()
                || state.profile_work.is_some()
                || state.count() != 0
                || state.observation_count() != 0
                || state.data.is_some()
                || state.invalidation.is_some()
                || state.controls.iter().any(Option::is_some)
            {
                return Err(CoreSessionErrorV1);
            }
            state
                .profiles
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .check_unselected()?;
            Ok(Some(state.profile_output_drained))
        })
    }

    fn metadata_bytes() -> usize {
        #[cfg(feature = "linux-core-profile-evidence")]
        let profile_work_bytes = mem::size_of::<profile_work::PendingProfileWork>()
            + observations::OBSERVATIONS
                * (mem::size_of::<observations::Shared>()
                    + mem::size_of::<CoreLifecycleObservationV1>()
                    + mem::size_of::<CoreLifecycleCaptureV1<'static>>()
                    + 4 * mem::size_of::<usize>())
            + mem::size_of::<CoreProfileSelectionWorkV1>()
            + mem::size_of::<CoreProfileDetachWorkV1>()
            + mem::size_of::<::profiles::NativeProfileAttachmentWatchV1>()
            + 4 * mem::size_of::<usize>();
        #[cfg(not(feature = "linux-core-profile-evidence"))]
        let profile_work_bytes = 0;
        // Include aligned fixed notices retained outside State by core/attachment.
        mem::size_of::<State>()
            + 2 * mem::size_of::<Candidate>()
            + 1024
            + profile_work_bytes
            + 2 * mem::size_of::<u64>()
    }

    /// Adopt a pristine core protocol and storage; issue no native permissions.
    /// Entropy is obtained internally; no caller tokens/seeds/results are accepted.
    /// # Errors
    /// Wrong/used role, nonpristine storage, entropy or owner failure consumes inputs.
    pub fn new(protocol: LinuxProtocolOwnerV1, storage: AttachmentStorageV1) -> Result<Self> {
        let mut owner = Self {
            closure_notice: CoreClosureNoticeV1::Unavailable,
            state: Some(State::new(protocol, storage)?),
        };
        owner.run(|_| Ok(()))?;
        Ok(owner)
    }
    fn reserve_metadata(
        storage: &mut AttachmentStorageV1,
    ) -> Result<crate::retained::MetadataCharge> {
        storage
            .reserve_client_metadata(Self::metadata_bytes())
            .map_err(|_| CoreSessionErrorV1)
    }
    /// Bind a real, live, unselected native registry attachment before any work.
    ///
    /// `ListProfiles` gains a bounded age-limited view of configured ordinals and
    /// internally issued attachment-local names. No caller path, label, token,
    /// permission Boolean or generic provider is accepted. The owner is checked
    /// during each poll and before output. Closure/topology loss destroys this
    /// core and drops its configuration lease; no native cleanup is claimed.
    /// Selection, unlock and all other native commands remain unavailable.
    /// This is not installed-launcher, display or fresh-human authorization.
    /// # Errors
    /// Refuses nonpristine protocol/storage, preselected/closed/stale registry
    /// attachment, entropy or retention failure, consuming all supplied owners.
    #[cfg(feature = "linux-core-profile-evidence")]
    pub fn with_profiles(
        protocol: LinuxProtocolOwnerV1,
        storage: AttachmentStorageV1,
        profiles: ::profiles::NativeProfileAttachmentV1,
    ) -> Result<Self> {
        let mut owner = Self::new(protocol, storage)?;
        owner.run(|state| {
            state.profiles = Some(Profiles::new(profiles, &mut state.issuer)?);
            Ok(())
        })?;
        Ok(owner)
    }

    /// Install bounded recovery request intake on this exact completed-unlock core.
    ///
    /// This routes only typed `PrepareRecovery` and `ConfirmRecovery` commands to
    /// a native consumer. It grants no custody, approval, transfer, or publication
    /// authority; the consumer must independently check native owners and return
    /// only through a future core-bound result path.
    /// # Errors
    /// Wrong/retired unlock, duplicate intake, or fixed retention exhaustion closes
    /// the core and consumes the supplied scope.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub fn install_recovery_handoff(
        &mut self,
        scope: CoreCompletedUnlockV1,
    ) -> Result<CoreRecoveryHandoffV1> {
        self.run(|state| {
            if !state.unlock_intents || state.unlock_retiring || state.recovery_handoff.is_some() {
                return Err(CoreSessionErrorV1);
            }
            let owner = state.unlock_work.as_ref().ok_or(CoreSessionErrorV1)?;
            scope.check_for(owner)?;
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<RecoveryShared>()
                        + mem::size_of::<CoreRecoveryHandoffV1>()
                        + PENDING * (mem::size_of::<RecoveryPending>() + 512)
                        + 1024,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(RecoveryShared {
                scope,
                status: Cell::new(RecoveryStatus::Active),
                pending: RefCell::new(core::array::from_fn(|_| None)),
                issued_intent: Cell::new(None),
                _memory: memory,
            });
            shared.check_for(owner)?;
            state.recovery_handoff = Some(Rc::clone(&shared));
            Ok(CoreRecoveryHandoffV1 { shared })
        })
    }

    fn run<R>(&mut self, work: impl FnOnce(&mut State) -> Result<R>) -> Result<R> {
        let mut operation = Operation {
            owner: self,
            armed: true,
        };
        let state = fixture_guard!(
            operation.owner.state.as_mut().ok_or(CoreSessionErrorV1),
            "native-core-state-absent"
        )?;
        fixture_guard!(state.check(), "native-core-before-refused")?;
        let result = fixture_guard!(work(state), "native-core-action-refused")?;
        fixture_guard!(state.check(), "native-core-after-refused")?;
        state.closure_notice.checkpoint();
        operation.armed = false;
        Ok(result)
    }
    /// Drive bounded core intake/output and original deadlines. No background task.
    /// # Errors
    /// Loss, malformed input, exhausted IDs or unpublishable expired output closes.
    pub fn poll_once(&mut self) -> Result<bool> {
        self.run(State::drive)
    }
    /// Wait at most one second, then process bounded work and original deadlines.
    /// # Errors
    /// Same fail-closed behavior as `poll_once`; no native cleanup ACK is implied.
    pub fn wait_once(&mut self) -> Result<bool> {
        self.run(|state| {
            #[cfg(feature = "linux-core-profile-evidence")]
            if state.profile_output_retiring {
                // The enclosing child/source reactor supplies pacing during this
                // bounded epilogue; never resume input/readiness waits after seal.
                return state.drive();
            }
            if state.drive()? {
                return Ok(true);
            }
            #[cfg(feature = "linux-core-profile-evidence")]
            if state.profile_output_retiring {
                return Ok(false);
            }
            state
                .protocol
                .wait_for_activity()
                .map_err(|_| CoreSessionErrorV1)?;
            state.check()?;
            state.drive()
        })
    }
    /// Destroy request/view/token/storage/protocol ownership, not durable data.
    pub fn close(&mut self) {
        if let Some(state) = &self.state {
            self.closure_notice = state.closure_notice.on_close();
        }
        self.state = None;
    }
    /// Fixed historical feedback after local closure, never a native permit.
    /// Does not cover renderer attempts this core never observed or prove cleanup.
    #[must_use]
    pub fn closure_notice(&self) -> Option<CoreClosureNoticeV1> {
        self.is_closed().then_some(self.closure_notice)
    }
    /// Observed local closure, not asynchronous OS cleanup or product admission.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.is_none()
    }
}
impl fmt::Debug for LinuxCoreSessionV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxCoreSessionV1([redacted])")
    }
}

#[cfg(test)]
#[path = "core_session_tests.rs"]
mod tests;

#[cfg(all(test, feature = "linux-core-profile-evidence"))]
#[path = "core_profile_tests.rs"]
mod profile_tests;

// Private fault/state fixtures complement, but never replace, actual-pipe tests.
// Direct `after` transitions below model publication checkpoints, not native
// admission, human authentication or evidence that a wire record was sent.
#[cfg(test)]
mod invariants {
    use super::*;
    use crate::StoragePoolV1;
    use contract::{
        command::{ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1, UntrustedRequestV1},
        decode_canonical_response_v1,
        response::ResponseDecodeLimitsV1,
    };
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn fixture() -> (StoragePoolV1, LinuxCoreSessionV1, LinuxProtocolOwnerV1) {
        let mut pool = StoragePoolV1::test_isolated();
        let (core, gui) = super::tests::protocols();
        let core = LinuxCoreSessionV1::new(core, pool.attach().unwrap()).unwrap();
        (pool, core, gui)
    }
    fn admit(state: &mut State, number: u64) {
        let attachment = Zeroizing::new(*state.attachment);
        let request =
            UntrustedRequestV1::new(&attachment, number, UntrustedCommandV1::ExportDiagnostics)
                .unwrap();
        let candidate = Candidate::capture(
            IncomingProtocolV1::Command(request),
            &mut state.storage,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
        )
        .unwrap();
        let now = state.check().unwrap();
        state.apply(candidate, now).unwrap();
    }
    fn complete(state: &mut State, number: u64) {
        state.after(After::Accepted(number)).unwrap();
        assert!(state.advance().unwrap());
        let r = state.requests[state.index(number).unwrap()]
            .as_ref()
            .unwrap();
        assert!(r.phase == Phase::Terminal && r.snapshot.is_some());
        state.after(After::Terminal(number, true)).unwrap();
        state.after(After::Ready(number)).unwrap();
    }
    fn clear_controls(state: &mut State) {
        state.controls = core::array::from_fn(|_| None);
    }

    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    #[test]
    fn recovery_intake_captures_only_opted_in_typed_command_fields() {
        let (_pool, mut core, _client) = fixture();
        let candidate = [7; 16];
        let conversation = [9; 16];
        let range = [11; 16];
        let candidate_ref =
            UntrustedReferenceV1::new(ReferenceKindV1::RecoveryCandidate, &candidate).unwrap();
        let conversation_ref =
            UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &conversation).unwrap();
        let range_ref = UntrustedReferenceV1::new(ReferenceKindV1::Range, &range).unwrap();
        let selected_refs = [conversation_ref];
        let conversations = contract::command::RecoveryReferencesV1::new(&selected_refs).unwrap();
        let command = UntrustedCommandV1::PrepareRecovery {
            candidate: candidate_ref,
            conversations,
            range: range_ref,
        };
        let request = UntrustedRequestV1::new(&tests::ATTACHMENT, 20, command).unwrap();
        let state = core.state.as_mut().unwrap();
        assert!(state.command_unavailable(CommandKindV1::PrepareRecovery));
        let admitted = Candidate::capture_with_recovery(
            IncomingProtocolV1::Command(request),
            &mut state.storage,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            true,
        )
        .unwrap();
        let Candidate::Command {
            number,
            command,
            original: Some(original),
            ..
        } = admitted
        else {
            panic!("opted-in recovery command was not retained");
        };
        assert_eq!(number, 20);
        assert_eq!(command, CommandKindV1::PrepareRecovery);
        let mut selected = [[0; 16]; 32];
        selected[0] = conversation;
        assert_eq!(
            state
                .decode_recovery_input(&original, number, command)
                .unwrap(),
            CoreRecoveryInputV1::Prepare {
                intent: [0; 16],
                candidate,
                conversations: selected,
                conversation_count: 1,
                range,
            }
        );
    }
    fn last_control(state: &mut State, check: impl FnOnce(&UntrustedResponseV1<'_>)) {
        let outgoing = state.controls.iter().flatten().last().unwrap();
        state
            .storage
            .with_bytes(&outgoing.bytes, |bytes| {
                let value =
                    decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default()).unwrap();
                check(value.record());
                Ok(())
            })
            .unwrap();
    }
    fn release(state: &mut State, number: u64) {
        let token = Zeroizing::new(
            *state.requests[state.index(number).unwrap()]
                .as_ref()
                .unwrap()
                .view,
        );
        let now = state.check().unwrap();
        state.release(number, &token, now).unwrap();
        clear_controls(state);
    }

    #[test]
    fn contact_recovery_syntax_never_installs_intake_or_claims_a_native_effect() {
        for enabled in [false, true] {
            for selected in 0..4 {
                let (pool, mut core, _gui) = fixture();
                let baseline = pool.test_usage();
                let state = core.state.as_mut().unwrap();
                let attachment = Zeroizing::new(*state.attachment);
                let name = [0x5a; 16];
                let reference = |kind| UntrustedReferenceV1::new(kind, &name).unwrap();
                let command = match selected {
                    0 => UntrustedCommandV1::ListContactOperations { cursor: None },
                    1 => UntrustedCommandV1::ListContactOperations {
                        cursor: Some(reference(ReferenceKindV1::Cursor)),
                    },
                    2 => UntrustedCommandV1::PrepareContactAbandonment {
                        operation: reference(ReferenceKindV1::ContactOperation),
                    },
                    _ => UntrustedCommandV1::AbandonContactOperation {
                        intent: reference(ReferenceKindV1::Intent),
                    },
                };
                let kind = command.kind();
                let request = UntrustedRequestV1::new(&attachment, 1, command).unwrap();
                let candidate = Candidate::capture(
                    IncomingProtocolV1::Command(request),
                    &mut state.storage,
                    enabled,
                    enabled,
                    enabled,
                    enabled,
                    enabled,
                    false,
                    false,
                    false,
                    enabled,
                    enabled,
                    false,
                )
                .unwrap();
                // Enabling journal byte capture does not enable native intake
                // on this core. Other contact commands still capture no input.
                let captured = enabled && kind == CommandKindV1::ListContactOperations;
                assert!(matches!(&candidate, Candidate::Command {
                    command, original, target: None, ..
                } if *command == kind && original.is_some() == captured));
                if !captured {
                    assert_eq!(pool.test_usage(), baseline);
                }
                let now = state.check().unwrap();
                state.apply(candidate, now).unwrap();
                assert_eq!((state.count(), state.pending(), state.views()), (0, 0, 0));
                state
                    .storage
                    .with_bytes(&state.data.as_ref().unwrap().bytes, |bytes| {
                        let response =
                            decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default())
                                .unwrap();
                        assert!(
                            matches!(response.record(), UntrustedResponseV1::RequestRejected {
                        request_number: 1, command, refusal: RefusalV1::Unavailable,
                    } if *command == kind)
                        );
                        Ok(())
                    })
                    .unwrap();
                core.close();
                assert_eq!(pool.test_usage(), (0, 0));
            }
        }
    }

    #[test]
    fn conversation_discovery_syntax_does_not_enable_private_output() {
        for flags in [(false, false, false), (true, true, true)] {
            for continued in [false, true] {
                let (pool, mut core, _gui) = fixture();
                let baseline = pool.test_usage();
                let state = core.state.as_mut().unwrap();
                let attachment = Zeroizing::new(*state.attachment);
                let cursor = [0x5a; 16];
                let request = UntrustedRequestV1::new(
                    &attachment,
                    1,
                    UntrustedCommandV1::ListConversations {
                        count: 32,
                        cursor: continued.then(|| {
                            UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &cursor).unwrap()
                        }),
                    },
                )
                .unwrap();
                let candidate = Candidate::capture(
                    IncomingProtocolV1::Command(request),
                    &mut state.storage,
                    flags.0,
                    flags.1,
                    flags.2,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                )
                .unwrap();
                assert!(matches!(
                    candidate,
                    Candidate::Command {
                        command: CommandKindV1::ListConversations,
                        original: None,
                        target: None,
                        ..
                    }
                ));
                assert_eq!(pool.test_usage(), baseline);
                let now = state.check().unwrap();
                state.apply(candidate, now).unwrap();
                assert_eq!((state.count(), state.pending(), state.views()), (0, 0, 0));
                let outgoing = state.data.as_ref().unwrap();
                state
                    .storage
                    .with_bytes(&outgoing.bytes, |bytes| {
                        let response =
                            decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default())
                                .unwrap();
                        assert!(matches!(
                            response.record(),
                            UntrustedResponseV1::RequestRejected {
                                request_number: 1,
                                command: CommandKindV1::ListConversations,
                                refusal: RefusalV1::Unavailable,
                            }
                        ));
                        Ok(())
                    })
                    .unwrap();
                core.close();
                assert_eq!(pool.test_usage(), (0, 0));
            }
        }
    }

    #[test]
    fn core_owner_is_not_duplicable_or_sendable_and_diagnostics_are_fixed() {
        macro_rules! not_implemented {
            ($ty:ty, $bound:path) => {
                const _: fn() = || {
                    trait AmbiguousIfImplemented<A> {
                        fn probe() {}
                    }
                    impl<T> AmbiguousIfImplemented<()> for T {}
                    impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
                    let _ = <$ty as AmbiguousIfImplemented<_>>::probe;
                };
            };
        }
        not_implemented!(LinuxCoreSessionV1, Clone);
        not_implemented!(LinuxCoreSessionV1, Copy);
        not_implemented!(LinuxCoreSessionV1, Send);
        not_implemented!(LinuxCoreSessionV1, Sync);
        let (_pool, core, _gui) = fixture();
        assert_eq!(std::format!("{core:?}"), "LinuxCoreSessionV1([redacted])");
        assert_eq!(std::format!("{CoreSessionErrorV1:?}"), "CoreSessionErrorV1");
        assert_eq!(
            std::format!("{CoreSessionErrorV1}"),
            "secure core session unavailable"
        );
    }

    #[test]
    fn encoded_unpublished_terminal_cannot_outlive_its_snapshot() {
        for taken in [false, true] {
            let (pool, mut core, _gui) = fixture();
            let state = core.state.as_mut().unwrap();
            admit(state, 1);
            state.after(After::Accepted(1)).unwrap();
            state.advance().unwrap(); // actual bounded capture
            state.advance().unwrap(); // encode, deliberately do not queue
            assert!(matches!(
                state.data.as_ref().unwrap().after,
                After::Terminal(1, true)
            ));
            assert_eq!(
                state.data.as_ref().unwrap().deadline,
                state.requests[0]
                    .as_ref()
                    .unwrap()
                    .snapshot
                    .as_ref()
                    .unwrap()
                    .deadline
            );
            let output = if taken { state.data.take() } else { None };
            // Private expiry cut, not an OS clock mutation. Cover both retained
            // output and the temporary output removed before flush's own fence.
            state.requests[0]
                .as_mut()
                .unwrap()
                .snapshot
                .as_mut()
                .unwrap()
                .deadline = 0;
            let result = if let Some(mut output) = output {
                core.run(|state| state.flush(&mut output))
            } else {
                core.poll_once()
            };
            assert!(result.is_err());
            assert!(core.is_closed());
            assert_eq!(pool.test_usage(), (0, 0));
        }
    }

    #[test]
    fn exact_but_unpublished_guesses_cannot_retire_or_consume_reserved_names() {
        let (_pool, mut core, _gui) = fixture();
        let state = core.state.as_mut().unwrap();
        admit(state, 1);
        let r = state.requests[0].as_ref().unwrap();
        let reference = Zeroizing::new(*r.reference);
        let terminal = Zeroizing::new(*r.terminal);
        let view = Zeroizing::new(*r.view);
        let now = state.check().unwrap();
        state.ack(1, &reference, &terminal, now).unwrap();
        last_control(state, |r| {
            assert!(matches!(
                r,
                UntrustedResponseV1::ControlReceipt {
                    disposition: ControlDispositionV1::NoCurrentTarget,
                    ..
                }
            ));
        });
        state.release(2, &view, now).unwrap();
        last_control(state, |r| {
            assert!(matches!(
                r,
                UntrustedResponseV1::ControlReceipt {
                    disposition: ControlDispositionV1::NoCurrentTarget,
                    ..
                }
            ));
        });
        state.consume(3, &view, now).unwrap();
        last_control(state, |r| {
            assert!(matches!(
                r,
                UntrustedResponseV1::ViewUnavailable {
                    refusal: RefusalV1::Stale,
                    ..
                }
            ));
        });
        assert_eq!((state.count(), state.pending(), state.views()), (1, 1, 1));
        let r = state.requests[0].as_ref().unwrap();
        assert!(r.phase == Phase::Accept && !r.view_attempted && r.snapshot.is_none());
        assert!(r.original.is_some());
    }

    #[test]
    fn reserved_pending_view_and_unacknowledged_request_caps_do_not_evict() {
        let (pool, mut core, _gui) = fixture();
        super::tests::prime_storage_slots(&mut core.state.as_mut().unwrap().storage, 16);
        let baseline = pool.test_usage();
        let state = core.state.as_mut().unwrap();
        for number in 1..=8 {
            admit(state, number);
        }
        assert_eq!((state.count(), state.pending(), state.views()), (8, 8, 8));
        admit(state, 9);
        assert_eq!(state.count(), 8);
        assert!(state.data.is_some());
        state.data = None;
        for number in 1..=8 {
            complete(state, number);
        }
        assert_eq!((state.pending(), state.views()), (0, 8));
        admit(state, 10);
        assert_eq!(state.count(), 8);
        assert!(state.data.is_some());
        state.data = None;
        for number in 1..=8 {
            release(state, number);
        }
        assert_eq!((state.count(), state.pending(), state.views()), (8, 0, 8));
        // Payload release retains each charged terminal record until exact ACK.
        assert_eq!(
            pool.test_usage(),
            (baseline.0 + 8 * Request::metadata_bytes(), baseline.1)
        );
        let first = Zeroizing::new(*state.requests[0].as_ref().unwrap().reference);
        admit(state, 11);
        assert_eq!(state.count(), 8);
        assert!(state.requests[0].as_ref().unwrap().reference.eq(&first));
        let outgoing = state.data.as_ref().unwrap();
        state
            .storage
            .with_bytes(&outgoing.bytes, |bytes| {
                let response =
                    decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default()).unwrap();
                assert!(matches!(
                    response.record(),
                    UntrustedResponseV1::RequestRejected {
                        request_number: 11,
                        refusal: RefusalV1::Limit,
                        ..
                    }
                ));
                Ok(())
            })
            .unwrap();
        core.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn live_request_backing_survives_release_and_wrong_ack_then_reclaims_on_exact_ack() {
        let (pool, mut core, _gui) = fixture();
        super::tests::prime_storage_slots(&mut core.state.as_mut().unwrap().storage, 2);
        let baseline = pool.test_usage();
        let state = core.state.as_mut().unwrap();
        assert_eq!(state.requests.len(), 64);
        for number in 1..=2 {
            admit(state, number);
            complete(state, number);
            release(state, number);
            let request = state.requests[state.index(number).unwrap()]
                .as_ref()
                .unwrap();
            let reference = Zeroizing::new(*request.reference);
            let terminal = Zeroizing::new(*request.terminal);
            let wrong = Zeroizing::new(*request.view);
            assert_eq!(
                pool.test_usage(),
                (baseline.0 + Request::metadata_bytes(), baseline.1)
            );
            let now = state.check().unwrap();
            state.ack(10 + number * 2, &reference, &wrong, now).unwrap();
            clear_controls(state);
            assert_eq!(state.count(), 1);
            assert_eq!(pool.test_usage().0, baseline.0 + Request::metadata_bytes());
            state
                .ack(11 + number * 2, &reference, &terminal, now)
                .unwrap();
            clear_controls(state);
            assert_eq!(state.count(), 0);
            assert_eq!(pool.test_usage(), baseline);
        }
        core.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn expired_snapshot_is_erased_but_terminal_metadata_waits_for_exact_ack() {
        let (pool, mut core, _gui) = fixture();
        super::tests::prime_storage_slots(&mut core.state.as_mut().unwrap().storage, 2);
        let baseline = pool.test_usage();
        let state = core.state.as_mut().unwrap();
        admit(state, 1);
        complete(state, 1);
        let now = state.check().unwrap();
        let r = state.requests[0].as_mut().unwrap();
        let token = Zeroizing::new(*r.view);
        let reference = Zeroizing::new(*r.reference);
        let terminal = Zeroizing::new(*r.terminal);
        r.snapshot.as_mut().unwrap().deadline = now;
        let now = state.check().unwrap();
        assert!(state.requests[0].as_ref().unwrap().snapshot.is_none());
        assert_eq!((state.count(), state.views()), (1, 1));
        state.consume(1, &token, now).unwrap();
        last_control(state, |r| {
            assert!(matches!(
                r,
                UntrustedResponseV1::ViewUnavailable {
                    refusal: RefusalV1::Expired,
                    ..
                }
            ));
        });
        state.consume(2, &token, now).unwrap();
        last_control(state, |r| {
            assert!(matches!(
                r,
                UntrustedResponseV1::ViewUnavailable {
                    refusal: RefusalV1::Stale,
                    ..
                }
            ));
        });
        clear_controls(state);
        state.ack(3, &reference, &token, now).unwrap();
        assert_eq!(state.count(), 1);
        state.ack(4, &reference, &terminal, now).unwrap();
        assert_eq!(state.count(), 0);
        clear_controls(state);
        assert_eq!(pool.test_usage(), baseline);
    }

    #[test]
    fn receipt_capacity_is_reserved_before_ack_or_release_changes_state() {
        let (_pool, mut core, _gui) = fixture();
        let state = core.state.as_mut().unwrap();
        admit(state, 1);
        complete(state, 1);
        let r = state.requests[0].as_ref().unwrap();
        let reference = Zeroizing::new(*r.reference);
        let terminal = Zeroizing::new(*r.terminal);
        let view = Zeroizing::new(*r.view);
        let now = state.check().unwrap();
        for number in 1..=3 {
            state.unavailable(number, RefusalV1::Stale, now).unwrap();
        }
        assert!(state.ack(4, &reference, &terminal, now).is_err());
        assert!(state.release(4, &view, now).is_err());
        let r = state.requests[0].as_ref().unwrap();
        assert!(r.snapshot.is_some() && !r.view_attempted);
        assert_eq!(state.count(), 1);
    }

    #[test]
    fn shortened_original_age_and_busy_consume_never_restart_or_reuse_view() {
        let (_pool, mut core, _gui) = fixture();
        let state = core.state.as_mut().unwrap();
        admit(state, 1);
        complete(state, 1);
        let now = state.check().unwrap();
        let r = state.requests[0].as_mut().unwrap();
        let token = Zeroizing::new(*r.view);
        let deadline = now + 1_000 * MS;
        r.snapshot.as_mut().unwrap().deadline = deadline;
        state.consume(1, &token, now).unwrap();
        let outgoing = state.data.as_ref().unwrap();
        assert_eq!(outgoing.deadline, deadline);
        state
            .storage
            .with_bytes(&outgoing.bytes, |bytes| {
                let response =
                    decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default()).unwrap();
                assert!(matches!(
                    response.record(),
                    UntrustedResponseV1::ViewDelivery {
                        remaining_age_ms: 1..=1_000,
                        ..
                    }
                ));
                Ok(())
            })
            .unwrap();
        assert!(state.requests[0].as_ref().unwrap().snapshot.is_none());
        // A second view is consumed even when its data output cannot be staged.
        state.data = None;
        admit(state, 2);
        complete(state, 2);
        let token2 = Zeroizing::new(*state.requests[1].as_ref().unwrap().view);
        state
            .reject(3, CommandKindV1::ListProfiles, RefusalV1::Unavailable, now)
            .unwrap();
        state.consume(2, &token2, now).unwrap();
        last_control(state, |r| {
            assert!(matches!(
                r,
                UntrustedResponseV1::ViewUnavailable {
                    refusal: RefusalV1::Busy,
                    ..
                }
            ));
        });
        state.data = None;
        state.consume(3, &token2, now).unwrap();
        last_control(state, |r| {
            assert!(matches!(
                r,
                UntrustedResponseV1::ViewUnavailable {
                    refusal: RefusalV1::Stale,
                    ..
                }
            ));
        });
    }

    #[test]
    fn unready_output_and_pending_work_keep_original_deadlines_and_close() {
        for output in [false, true] {
            let (pool, mut core, _gui) = fixture();
            let state = core.state.as_mut().unwrap();
            let now = state.check().unwrap();
            if output {
                state
                    .reject(1, CommandKindV1::ListProfiles, RefusalV1::Unavailable, now)
                    .unwrap();
                let deadline = state.data.as_ref().unwrap().deadline;
                assert!(!state.flush_outputs().unwrap());
                assert_eq!(state.data.as_ref().unwrap().deadline, deadline);
                state.data.as_mut().unwrap().deadline = state.check().unwrap();
            } else {
                admit(state, 1);
                state.requests[0].as_mut().unwrap().work_deadline = state.check().unwrap();
            }
            assert!(core.poll_once().is_err());
            assert!(core.is_closed());
            assert_eq!(pool.test_usage(), (0, 0));
        }
    }

    #[test]
    fn stale_ack_after_slot_reuse_cannot_retire_new_record_or_output() {
        let (_pool, mut core, _gui) = fixture();
        let state = core.state.as_mut().unwrap();
        admit(state, 1);
        complete(state, 1);
        let r = state.requests[0].as_ref().unwrap();
        let reference = Zeroizing::new(*r.reference);
        let terminal = Zeroizing::new(*r.terminal);
        let now = state.check().unwrap();
        state.ack(1, &reference, &terminal, now).unwrap();
        clear_controls(state);
        admit(state, 2);
        complete(state, 2);
        let r = state.requests[0].as_ref().unwrap();
        assert!(*r.reference != *reference && *r.terminal != *terminal);
        state.ack(2, &reference, &terminal, now).unwrap();
        last_control(state, |r| {
            assert!(matches!(
                r,
                UntrustedResponseV1::ControlReceipt {
                    disposition: ControlDispositionV1::NoCurrentTarget,
                    ..
                }
            ));
        });
        assert_eq!(state.count(), 1);
        assert_eq!(state.requests[0].as_ref().unwrap().number, 2);
    }

    #[test]
    fn pool_loss_and_unwinding_destroy_request_and_snapshot_ownership() {
        for unwind in [false, true] {
            let (mut pool, mut core, _gui) = fixture();
            let state = core.state.as_mut().unwrap();
            admit(state, 1);
            complete(state, 1);
            if unwind {
                assert!(
                    catch_unwind(AssertUnwindSafe(|| {
                        let _ = core.run::<()>(|_| panic!("fixed private fixture unwind"));
                    }))
                    .is_err()
                );
            } else {
                pool.close();
                assert!(core.poll_once().is_err());
            }
            assert!(core.is_closed());
            assert_eq!(pool.test_usage(), (0, 0));
        }
    }
}
