//! Evidence-only lifecycle ownership and opt-in Linux login1 adapter; no product authority.

#[path = "native_lifecycle_delivery_receipt.rs"]
mod delivery_receipt;

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_contact_invitation_file.rs"]
mod invitation_file;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub use invitation_file::NativeContactInvitationFileV1;

use super::{NativeFirstDeviceError, NativeFirstDeviceSessionV1};
use crate::integration_evidence::owned_contact::QueuedContactPin;
use crate::integration_evidence::owned_dm::QueuedOwnedDm;
use crate::integration_evidence::owned_incoming_ack::QueuedOwnedIncomingAck;
use crate::integration_evidence::owned_receive::QueuedOwnedIncoming;
use crate::integration_evidence::owned_received_ack::QueuedOwnedReceivedAck;
use crate::integration_evidence::{
    AtomicDmEvidenceCommit, ContactInviteRequestV1, FirstDeviceInitializationV1,
    FirstDeviceUnlockStateV1, NativeRecoveredDeviceError, OwnedContactPinOutcomeV1,
    OwnedContactPinRequestV1, OwnedDmRequestV1, OwnedIncomingAckOutcomeV1,
    OwnedIncomingAckRequestV1, OwnedIncomingOutcomeV1, OwnedIncomingRequestV1,
    OwnedPrekeyInventoryV1, OwnedPrekeyIssueOutcomeV1, OwnedPrekeyIssueRequestV1,
    OwnedReceivedAckOutcomeV1, OwnedReceivedAckRequestV1, RegisteredRecoveryExportCommitV2,
};
use std::fmt::{Debug, Display, Formatter};
use std::future::{Future, pending, poll_fn};
use std::sync::{Arc, Weak};
use std::task::Poll;
use std::time::Duration;
#[cfg(test)]
use tokio::sync::oneshot;
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, LocalSet};
use tokio::time::{Instant, sleep_until, timeout_at};
use wobbegong_secure_identity::{
    DeviceId, DeviceManifest, ExpiringContactInviteV1, VerifiedContact,
};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_recovery_wire::{CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1};
use wobbegong_secure_repository_linux::NativeRepositoryConfig;

#[path = "native_lifecycle_owner.rs"]
mod owners;
pub use owners::NativeRecoveredLifecycleControllerV1;
use owners::Session;

#[path = "native_lifecycle_reply_admission.rs"]
mod reply_admission;

type ReplyReceiver = reply_admission::Receiver<Result<Response, NativeLifecycleErrorV1>>;

fn reply_channel(
    requests: &mpsc::Sender<Request>,
    budget: &reply_admission::Budget,
) -> Result<
    (
        reply_admission::Sender<Result<Response, NativeLifecycleErrorV1>>,
        ReplyReceiver,
    ),
    NativeLifecycleErrorV1,
> {
    if requests.is_closed() {
        return Err(NativeLifecycleErrorV1::Stopped);
    }
    budget.channel().map_err(|_| NativeLifecycleErrorV1::Busy)
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_contact_recovery.rs"]
mod contact_recovery;

#[cfg(feature = "native-linux-selected-unlock-evidence")]
#[path = "native_selected_unlock.rs"]
mod selected_unlock;

#[path = "native_lifecycle_package.rs"]
mod package;

#[cfg(feature = "native-linux-file-io-evidence")]
#[path = "native_lifecycle_file_io.rs"]
mod file_io;
#[cfg(feature = "native-linux-file-io-evidence")]
pub use file_io::NativeFilePackagePathRequestV1;
#[cfg(all(
    feature = "native-linux-file-io-evidence",
    feature = "native-linux-supervised-carrier-evidence"
))]
pub use file_io::prepared::{
    NativePreparedFileActionV1, NativePreparedFileOutcomeV1, NativePreparedFileRequestV1,
};

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
#[path = "native_lifecycle_carrier.rs"]
mod carrier;

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
#[path = "native_outbox_coordinator.rs"]
mod outbox_coordinator;
#[cfg(feature = "native-linux-supervised-carrier-evidence")]
pub use outbox_coordinator::NativeOutboxCoordinatorV1;

#[cfg(feature = "native-linux-live-private-revocation-evidence")]
#[path = "native_live_revocation.rs"]
mod live_revocation;
#[cfg(feature = "native-linux-live-private-revocation-evidence")]
pub use live_revocation::{NativePrivateRevocationDeliveryV1, NativePrivateRevocationReceptionV1};

#[cfg(test)]
#[path = "native_recovered_lifecycle_tests.rs"]
mod recovered_tests;

#[cfg(test)]
#[path = "native_lifecycle_reply_tests.rs"]
mod reply_tests;

#[cfg(test)]
#[path = "native_lifecycle_deadline_tests.rs"]
mod deadline_tests;

#[cfg(test)]
#[path = "native_lifecycle_ack_restore_tests.rs"]
mod ack_restore_tests;
#[cfg(test)]
pub(in crate::integration_evidence::first_device) use ack_restore_tests::check_restored_ack_publication_for_test;

#[path = "native_logind.rs"]
mod logind;
pub use logind::{NativeLogindErrorV1, NativeLogindGuardV1};
#[cfg(feature = "native-linux-client-launcher-evidence")]
pub use logind::{NativeLogindStartupCleanupV1, NativeLogindStartupV1};
#[cfg(feature = "native-linux-core-profile-attachment-evidence")]
pub use logind::{NativeProfileCleanupStateV1, NativeProfileSupervisorV1};

#[cfg(feature = "native-linux-profile-lifecycle-evidence")]
#[path = "native_profile_lifecycle.rs"]
mod profiles;

#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
#[path = "native_abandonment_authentication.rs"]
mod abandonment_authentication;
#[cfg(feature = "native-linux-core-profile-attachment-evidence")]
#[path = "native_attached_profiles.rs"]
mod attached_profiles;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[path = "native_client_content.rs"]
mod client_content;
#[cfg(all(
    feature = "native-linux-core-unlock-composition-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
#[path = "native_contact_supervision.rs"]
mod contact_supervision;
#[cfg(feature = "native-linux-core-profile-evidence")]
#[path = "native_core_observations.rs"]
mod core_observations;
#[cfg(feature = "native-linux-core-profile-evidence")]
#[path = "native_core_profiles.rs"]
mod core_profiles;
#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-core-unlock-composition-evidence"
))]
#[path = "native_credential_host.rs"]
mod credential_host;
#[cfg(feature = "native-linux-core-attempt-composition-evidence")]
#[path = "native_unlock_attempt.rs"]
mod unlock_attempt;
#[cfg(feature = "native-linux-core-unlock-context-evidence")]
#[path = "native_unlock_context.rs"]
mod unlock_context;
#[cfg(all(
    feature = "native-linux-core-unlock-context-evidence",
    feature = "native-linux-authentication-prompt-evidence"
))]
#[path = "native_unlock_prompt.rs"]
mod unlock_prompt;
#[cfg(feature = "native-linux-core-profile-evidence")]
pub use core_profiles::{NativeCoreProfileErrorV1, NativeCoreProfilesV1};
#[cfg(feature = "native-linux-client-attachment-evidence")]
pub use logind::{NativeRendererStartupNotificationV1, NativeRendererStartupRequestV1};
#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
pub(in crate::integration_evidence) use profiles::ConfirmedAbandonment;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(in crate::integration_evidence) use profiles::ConfirmedContact;
#[cfg(all(
    feature = "native-linux-profile-lifecycle-evidence",
    feature = "native-linux-client-attachment-evidence"
))]
pub use profiles::NativeProfileAttachmentDriverV1;
#[cfg(feature = "native-linux-profile-lifecycle-evidence")]
pub use profiles::{
    MAX_PROFILE_LIFECYCLE_SUBSCRIPTIONS_V1, NativeProfileLifecycleErrorV1,
    NativeProfileLifecycleSubscriptionV1, NativeProfileLifecycleV1, NativeProfileRoleV1,
};
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub use profiles::{
    NativeProfileAbandonmentCheckV1, NativeProfileAbandonmentConfirmationV1,
    NativeProfileAbandonmentReadV1, NativeProfileJournalReadV1, NativeProfileJournalV1,
};
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub use profiles::{
    NativeProfileCatalogueReadV1, NativeProfileCatalogueV1, NativeProfileContactCeremonyV1,
    NativeProfileContactComparisonV1, NativeProfileContactReadV1, NativeProfileMessageDraftReadV1,
    NativeProfileMessageDraftV1, NativeProfileMessagePageV1, NativeProfileMessageReadV1,
};
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub use profiles::{
    NativeProfileContactPromptV1, NativeProfileConversationReadV1, NativeProfileConversationV1,
    NativeProfileSelectedDraftReadV1, NativeProfileSelectedDraftV1,
    NativeProfileSelectedMessagePageV1, NativeProfileSelectedMessageReadV1,
};

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_snapshot_fence.rs"]
mod snapshot;

#[path = "native_lifecycle_view.rs"]
mod views;
pub use views::{
    MAX_NATIVE_LIFECYCLE_SUBSCRIPTIONS_V1, NativeLifecycleSubscriptionErrorV1,
    NativeLifecycleSubscriptionV1, NativeLifecycleViewV1,
};

const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_IDLE_TIMEOUT: Duration = Duration::from_hours(24);

/// Trusted-controller observations, not authenticated OS evidence or permits.
/// Manual trusted ingress; the native login1 constructor owns its own source.
/// This is not an ingress for plugins, network traffic or imported JSON.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeLifecycleObservationV1 {
    /// No complete trusted OS observation exists yet.
    Unknown,
    /// The trusted adapter has checked *all* lock, sleep, idle and active state.
    /// A logind `Active` hint alone is insufficient. This never auto-unlocks.
    Active,
    /// A session lock was requested or observed.
    SessionLocked,
    /// The desktop session is inactive.
    SessionInactive,
    /// A trusted OS idle observation requests locking.
    Idle,
    /// A pre-suspend notification requests locking.
    Suspending,
    /// Resume is not unlock: require a new complete active observation first.
    Resumed,
    /// Lost/untrusted/replaced observation source; terminal for this controller.
    SourceLost,
}

#[derive(Clone, Copy)]
struct Observation {
    revision: u64,
    value: NativeLifecycleObservationV1,
}

impl Observation {
    fn advance(&mut self) {
        if let Some(next) = self.revision.checked_add(1) {
            self.revision = next;
        } else {
            self.value = NativeLifecycleObservationV1::SourceLost;
        }
    }
}

/// Content-free observation ingress for a trusted native owner/test fixture.
/// Clones share revocation history. The adapter must explicitly report source
/// loss even if some other trusted component retains a clone.
#[derive(Clone)]
pub struct NativeLifecycleObserverV1 {
    sender: Arc<watch::Sender<Observation>>,
}

impl Debug for NativeLifecycleObserverV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeLifecycleObserverV1([redacted])")
    }
}

impl NativeLifecycleObserverV1 {
    /// Updates a complete trusted observation. Even a coalesced lock/active
    /// sequence changes the revision and revokes work admitted before it.
    /// Repeated identical observations do not extend the idle deadline.
    pub fn observe(&self, value: NativeLifecycleObservationV1) {
        self.sender.send_if_modified(|current| {
            if current.value == NativeLifecycleObservationV1::SourceLost || current.value == value {
                return false;
            }
            current.value = value;
            current.advance();
            true
        });
    }

    /// Requests immediate cooperative revocation without declaring OS state
    /// clear. Work is cancelled when the owner next runs; no receipt is implied.
    pub fn lock(&self) {
        self.sender.send_modify(Observation::advance);
    }
}

/// Bounded controller failures. An interrupted initialization may have committed;
/// inspect it with explicit existing-state unlock, never blindly recreate it.
#[derive(Debug)]
pub enum NativeLifecycleErrorV1 {
    /// Idle timeout must be positive and at most 24 hours.
    InvalidIdleTimeout,
    /// At most one request may wait behind an active operation.
    Busy,
    /// No complete current active observation or unlocked session is available.
    NotReady,
    /// A lifecycle change, idle deadline, or operation timeout interrupted work.
    Interrupted,
    /// The owner stopped or the response could not be delivered.
    Stopped,
    /// The existing native boundary refused custody/identity state.
    Session(NativeFirstDeviceError),
    /// The ordinary recovered-device custody boundary refused the operation.
    RecoveredSession(NativeRecoveredDeviceError),
    /// A private dispatch command is not permitted for this fixed owner kind.
    RoleDenied,
    /// Bounded file-work refusal; late failure does not establish rollback.
    #[cfg(feature = "native-linux-file-io-evidence")]
    FileIo(crate::integration_evidence::FilePackageIoError),
}

impl Display for NativeLifecycleErrorV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidIdleTimeout => "native lifecycle: invalid idle timeout",
            Self::Busy => "native lifecycle: busy",
            Self::NotReady => "native lifecycle: not ready",
            Self::Interrupted => "native lifecycle: interrupted; inspect retained state",
            Self::Stopped => "native lifecycle: stopped",
            Self::Session(_) => "native lifecycle: session refused",
            Self::RecoveredSession(_) => "native lifecycle: recovered session refused",
            Self::RoleDenied => "native lifecycle: owner role refused",
            #[cfg(feature = "native-linux-file-io-evidence")]
            Self::FileIo(_) => "native lifecycle: file work refused; inspect retained package",
        })
    }
}

impl std::error::Error for NativeLifecycleErrorV1 {}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[path = "native_message_draft_queue.rs"]
mod draft_queue;

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[path = "native_message_send_queue.rs"]
mod send_queue;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub use send_queue::NativeProfileMessageSendV1;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub(in crate::integration_evidence) use send_queue::{PreparedSend, SendOrigin, SendSource};

enum Command {
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    LiveRevocation(Box<live_revocation::OwnerRequest>),
    #[cfg(all(
        feature = "native-linux-file-io-evidence",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    PreparedFileIo(file_io::prepared::QueuedPreparedFile),
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    InspectPreparedFilePackage(wobbegong_carrier_api::DurableOperationId),
    #[cfg(feature = "native-linux-file-io-evidence")]
    AttachFileIo(crate::integration_evidence::ManagedFilePackageIoV1),
    #[cfg(feature = "native-linux-file-io-evidence")]
    FileIo(crate::integration_evidence::file_io_linux::asynchronous::QueuedFileIoRequest),
    #[cfg(feature = "native-linux-file-io-evidence")]
    OpenFileOnDisk(file_io::QueuedFileOpen),
    OpenFilePackage(crate::integration_evidence::native_file_package::QueuedFilePackageOpen),
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    AttachCarrier(crate::integration_evidence::ManagedCarrierProxyV1),
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    DispatchCarrier(carrier::QueuedDispatch),
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    ImportFile(carrier::QueuedFileImport),
    // Unit-binary-only ownership probe. No native custody or public constructor.
    #[cfg(all(test, feature = "native-linux-supervised-carrier-evidence"))]
    InstallCarrierFixture(crate::integration_evidence::ManagedCarrierProxyV1),
    Create(NativeRepositoryConfig),
    Resume(NativeRepositoryConfig),
    Unlock(NativeRepositoryConfig),
    #[cfg(feature = "native-linux-selected-unlock-evidence")]
    UnlockSelected(selected_unlock::Opening),
    Manifest,
    History,
    LocalDevice,
    PrepareDm(Box<QueuedOwnedDm>),
    ReceiveDm(Box<QueuedOwnedIncoming>),
    ReceiveAck(Box<QueuedOwnedReceivedAck>),
    QueueIncomingAck(Box<QueuedOwnedIncomingAck>),
    RestoreQueuedAck(
        crate::integration_evidence::OpaqueStateHandle,
        crate::ExpiryBucket,
    ),
    PinContact(Box<QueuedContactPin>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    ConfirmContact(std::rc::Rc<ConfirmedContact>),
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    AbandonConfirmedContact(std::rc::Rc<ConfirmedAbandonment>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    ListContactJournal(Box<contact_recovery::JournalRead>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    AbandonContactJournal(Box<crate::integration_evidence::ContactJournalEntryV1>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    CheckContactAbandonment(Box<contact_recovery::AbandonmentRead>),
    ReadContact(VerifiedContact),
    InspectContact(Box<ContactComparisonQuery>),
    ResolveClientConversation(VerifiedContact),
    ScanOutboxDm(Box<crate::integration_evidence::OutboxDmScanV1>),
    ListClientConversations(Box<crate::integration_evidence::ClientConversationListRequestV1>),
    ReadMessagePage(Box<crate::integration_evidence::MessagePageRequestV1>),
    ReadDeliveryReceipt(
        Box<crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1>,
    ),
    PrepareClientMessageDraft(Box<crate::integration_evidence::ClientMessageDraftRequestV1>),
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    PrepareChargedClientDraft(Box<draft_queue::DraftRequest>),
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    CommitStoredDraft(std::rc::Rc<PreparedSend>),
    IssuePrekeys(OwnedPrekeyIssueRequestV1),
    IssueContactInvite(ContactInviteRequestV1),
    PrekeyInventory,
    ReviewAccountRecovery {
        current_bucket: u64,
        offer: Box<CanonicalRecoveryOfferV1>,
    },
    #[cfg(feature = "native-device-recovery-operations")]
    ReviewRecovery {
        current_bucket: u64,
        offer: Box<CanonicalRecoveryOfferV1>,
        selection: CanonicalRecoverySelectionV1,
    },
    ExportRecovery {
        current_bucket: u64,
        offer: Box<CanonicalRecoveryOfferV1>,
        selection: Option<CanonicalRecoverySelectionV1>,
    },
    Activity,
    #[cfg(test)]
    Pending(oneshot::Sender<()>, tests::DropFlag),
    #[cfg(test)]
    Touch(std::sync::Arc<std::sync::atomic::AtomicUsize>),
    // Unit-only passive completion probe; no native result or public constructor.
    #[cfg(test)]
    SnapshotTouch(std::sync::Arc<std::sync::atomic::AtomicUsize>),
    #[cfg(test)]
    WaitForRelease {
        started: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
        dropped: tests::DropFlag,
        touches: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    },
    #[cfg(test)]
    AssertCleared,
    #[cfg(test)]
    RevokeOnComplete(NativeLifecycleObserverV1),
}

enum Response {
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    LiveRevocation(Box<crate::integration_evidence::ContactRevocationPathResultV1>),
    #[cfg(all(
        feature = "native-linux-file-io-evidence",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    PreparedFileIo(Box<NativePreparedFileOutcomeV1>),
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    PreparedFileExport(Box<crate::integration_evidence::PreparedFileExportV1>),
    #[cfg(feature = "native-linux-file-io-evidence")]
    FileIo(Box<crate::integration_evidence::FilePackageIoOutcomeV1>),
    FilePackageOpened(Box<crate::integration_evidence::OpenedEncryptedFilePackageV1>),
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    FilePackageExported(Box<crate::integration_evidence::EncodedEncryptedFilePackageV1>),
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    CarrierState(crate::integration_evidence::OwnedCarrierStateV1),
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    FileExported(Box<wobbegong_carrier_api::SealedSubmission>),
    Initialized(FirstDeviceInitializationV1),
    Manifest(DeviceManifest),
    History(Box<CanonicalIdentityHistoryV2>),
    LocalDevice(DeviceId),
    RecoveryExport(Box<RegisteredRecoveryExportCommitV2>),
    RecoveryAccountReview(crate::RegisteredRecoveryCandidateV2),
    #[cfg(feature = "native-device-recovery-operations")]
    RecoveryReview(Box<crate::native_device_recovery_operations::RegisteredRecoveryReviewV2>),
    PreparedDm(Box<AtomicDmEvidenceCommit>),
    ReceivedDm(Box<OwnedIncomingOutcomeV1>),
    ReceivedAck(Box<OwnedReceivedAckOutcomeV1>),
    QueuedIncomingAck(Box<OwnedIncomingAckOutcomeV1>),
    PinnedContact(OwnedContactPinOutcomeV1),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    ContactJournal(Box<contact_recovery::JournalPage>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    ContactAbandoned(Box<crate::integration_evidence::ContactJournalEntryV1>),
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    ContactAbandonmentCommitted(Box<contact_recovery::CommittedAbandonment>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    ContactAbandonmentChecked(Box<contact_recovery::AbandonmentCheck>),
    ContactHistory(Box<Option<CanonicalIdentityHistoryV2>>),
    ContactComparison(Box<crate::integration_evidence::ClientContactComparisonV1>),
    ClientConversation(Box<crate::integration_evidence::ClientConversationV1>),
    OutboxDmPage(Box<crate::integration_evidence::OutboxDmPageV1>),
    ClientConversations(Box<crate::integration_evidence::ClientConversationListV1>),
    MessagePage(Box<crate::integration_evidence::MessagePageV1>),
    DeliveryReceipt(
        Box<crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1>,
    ),
    ClientMessageDraft(Box<crate::integration_evidence::ClientMessageDraftV1>),
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    ChargedClientDraft(Box<draft_queue::DraftResult>),
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    CommittedClientDm(crate::integration_evidence::ClientDmCommitEvidenceV1),
    IssuedPrekeys(OwnedPrekeyIssueOutcomeV1),
    ContactInvite(Box<ExpiringContactInviteV1>),
    PrekeyInventory(OwnedPrekeyInventoryV1),
    Done,
}

struct Request {
    revision: u64,
    epoch: u64,
    deadline: Instant,
    command: Command,
    reply: reply_admission::Sender<Result<Response, NativeLifecycleErrorV1>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Status {
    revision: u64,
    epoch: u64,
    state: FirstDeviceUnlockStateV1,
    idle_deadline: Option<Instant>,
}

// Native task abort and selected-binding loss can destroy run_owner without
// executing its final lock/publication. Keep a separate sender alive until the
// ENTIRE future (session, in-flight operation and attached worker bindings) has
// been destroyed, then publish terminal unavailability. Mere channel closure,
// an abort request, or a destructor panic is never this cleanup observation.
// Construct before spawning so an unpolled owner's destruction is covered too.
struct RetiringOwner<F> {
    owner: Option<std::pin::Pin<Box<F>>>,
    status: watch::Sender<Status>,
}
impl<F> RetiringOwner<F> {
    fn new(owner: F, status: watch::Sender<Status>) -> Self {
        Self {
            owner: Some(Box::pin(owner)),
            status,
        }
    }

    fn retire(&mut self) {
        if let Some(owner) = self.owner.take() {
            drop(owner);
            self.status.send_modify(|status| {
                // Preserve a terminal state already established by the owner,
                // especially its sticky fence. Only a still-unsafe projection
                // needs replacement after the actual future is gone.
                if !matches!(
                    status.state,
                    FirstDeviceUnlockStateV1::Locked
                        | FirstDeviceUnlockStateV1::Fenced
                        | FirstDeviceUnlockStateV1::Unavailable
                ) {
                    status.state = FirstDeviceUnlockStateV1::Unavailable;
                }
                status.idle_deadline = None;
            });
        }
    }
}
impl<F: Future<Output = ()>> Future for RetiringOwner<F> {
    type Output = ();

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let result = this
            .owner
            .as_mut()
            .expect("native owner polled after retirement")
            .as_mut()
            .poll(cx);
        if result.is_ready() {
            this.retire();
        }
        result
    }
}
impl<F> Drop for RetiringOwner<F> {
    fn drop(&mut self) {
        self.retire();
    }
}

// Shared by borrowed controller requests and the non-owning selected operation.
// Receivers carry observations only; they never keep the actual owner alive.
fn check_response_state(
    observations: &watch::Receiver<Observation>,
    status: &watch::Receiver<Status>,
    revision: u64,
    epoch: u64,
    request_deadline: Instant,
) -> Result<(), NativeLifecycleErrorV1> {
    let current = observations.borrow();
    let status_value = status.borrow();
    if current.revision != revision
        || current.value != NativeLifecycleObservationV1::Active
        || status_value.revision != revision
        || status_value.epoch != epoch
        || observations.has_changed().is_err()
        || status.has_changed().is_err()
        || !before_deadlines(Instant::now(), request_deadline, status_value.idle_deadline)
    {
        return Err(NativeLifecycleErrorV1::Interrupted);
    }
    Ok(())
}

// The original catalogue fence also governs message and contact-comparison reads.
// Its weak sender permits supervision/shutdown while any read is retained,
// even on an undriven set. Only the fixed private SnapshotQuery families enter.
// Capture before returning the future: first polling must not renew a deadline
// or adopt a later active source/epoch. No custody/output authority is created.
#[derive(Clone)]
pub(in crate::integration_evidence) struct CatalogueRead {
    requests: mpsc::WeakSender<Request>,
    reply_budget: reply_admission::Budget,
    observations: watch::Receiver<Observation>,
    status: watch::Receiver<Status>,
    revision: u64,
    epoch: u64,
    deadline: Instant,
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    profile: Option<profiles::CatalogueScope>,
}

impl CatalogueRead {
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    async fn execute_confirmed_contact(
        self,
        confirmed: std::rc::Rc<ConfirmedContact>,
    ) -> Result<OwnedContactPinOutcomeV1, NativeLifecycleErrorV1> {
        confirmed
            .check()
            .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
        self.check_invite_owner()?;
        let requests = self
            .requests
            .upgrade()
            .ok_or(NativeLifecycleErrorV1::Interrupted)?;
        let (reply, receive) = reply_channel(&requests, &self.reply_budget)?;
        requests
            .try_send(Request {
                revision: self.revision,
                epoch: self.epoch,
                deadline: self.deadline,
                command: Command::ConfirmContact(std::rc::Rc::clone(&confirmed)),
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => NativeLifecycleErrorV1::Busy,
                mpsc::error::TrySendError::Closed(_) => NativeLifecycleErrorV1::Stopped,
            })?;
        drop(requests);
        let mut receive = std::pin::pin!(timeout_at(self.deadline, receive));
        let response = poll_fn(|cx| {
            confirmed
                .check()
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            self.check_invite_owner()?;
            let response = receive.as_mut().poll(cx);
            self.check_invite_owner()?;
            confirmed
                .check()
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            response.map(|response| {
                response
                    .map_err(|_| NativeLifecycleErrorV1::Interrupted)
                    .and_then(|response| response.map_err(|_| NativeLifecycleErrorV1::Stopped))
                    .and_then(|response| response)
            })
        })
        .await?;
        confirmed
            .check()
            .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
        match response {
            Response::PinnedContact(outcome) => Ok(outcome),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }

    fn check_response(&self) -> Result<(), NativeLifecycleErrorV1> {
        self.check_pending()?;
        check_response_state(
            &self.observations,
            &self.status,
            self.revision,
            self.epoch,
            self.deadline,
        )
    }

    fn new(owner: &NativeLifecycleControllerV1) -> Result<Self, NativeLifecycleErrorV1> {
        let observation = *owner.observations.borrow();
        if observation.value != NativeLifecycleObservationV1::Active {
            return Err(NativeLifecycleErrorV1::NotReady);
        }
        if owner.task.as_ref().is_none_or(JoinHandle::is_finished) {
            return Err(NativeLifecycleErrorV1::Stopped);
        }
        let read = Self {
            requests: owner.requests.downgrade(),
            reply_budget: owner.reply_budget.clone(),
            observations: owner.observations.clone(),
            status: owner.status.clone(),
            revision: observation.revision,
            epoch: owner.status.borrow().epoch,
            deadline: Instant::now() + OPERATION_TIMEOUT,
            #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
            profile: owner.profile.clone(),
        };
        read.check_pending()?;
        Ok(read)
    }

    fn check_pending(&self) -> Result<(), NativeLifecycleErrorV1> {
        // Do the selected-filesystem check before the source/clock checks below:
        // a slow observation cannot extend the original operation or idle cap.
        #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
        if let Some(profile) = &self.profile {
            profile
                .check()
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
        }
        if self
            .requests
            .upgrade()
            .is_none_or(|owner| owner.is_closed())
        {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        let observed = self.observations.borrow();
        let status = self.status.borrow();
        // Active can precede its native acknowledgement at admission. Final
        // consumption below still requires the exact acknowledged revision.
        if observed.revision != self.revision
            || observed.value != NativeLifecycleObservationV1::Active
            || status.epoch != self.epoch
            || status.revision > self.revision
            || self.observations.has_changed().is_err()
            || self.status.has_changed().is_err()
            || !{
                let before = before_deadlines(Instant::now(), self.deadline, status.idle_deadline);
                #[cfg(test)]
                if !before {
                    eprintln!("native-contact-read-deadline");
                }
                before
            }
        {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        Ok(())
    }

    async fn execute(
        self,
        query: crate::integration_evidence::ClientConversationListRequestV1,
    ) -> Result<crate::integration_evidence::ClientConversationListV1, NativeLifecycleErrorV1> {
        match self
            .execute_snapshot(SnapshotQuery::Conversations(Box::new(query)))
            .await?
        {
            Response::ClientConversations(page) => Ok(*page),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }

    async fn execute_messages(
        self,
        query: crate::integration_evidence::MessagePageRequestV1,
    ) -> Result<crate::integration_evidence::MessagePageV1, NativeLifecycleErrorV1> {
        match self
            .execute_snapshot(SnapshotQuery::Messages(Box::new(query)))
            .await?
        {
            Response::MessagePage(page) => Ok(*page),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    async fn execute_charged_messages(
        self,
        query: crate::integration_evidence::MessagePageRequestV1,
        charge: wobbegong_secure_client_session::CoreMessagePageDataChargeV1,
    ) -> Result<crate::integration_evidence::MessagePageV1, NativeLifecycleErrorV1> {
        match self
            .execute_snapshot_with_charge(SnapshotQuery::Messages(Box::new(query)), Some(charge))
            .await?
        {
            Response::MessagePage(page) => Ok(*page),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }

    async fn execute_draft(
        self,
        query: crate::integration_evidence::ClientMessageDraftRequestV1,
    ) -> Result<crate::integration_evidence::ClientMessageDraftV1, NativeLifecycleErrorV1> {
        match self
            .execute_snapshot(SnapshotQuery::Draft(Box::new(query)))
            .await?
        {
            Response::ClientMessageDraft(page) => Ok(*page),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }

    async fn execute_contact(
        self,
        query: Box<ContactComparisonQuery>,
    ) -> Result<crate::integration_evidence::ClientContactComparisonV1, NativeLifecycleErrorV1>
    {
        match self.execute_snapshot(SnapshotQuery::Contact(query)).await? {
            Response::ContactComparison(comparison) => Ok(*comparison),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    async fn execute_conversation(
        self,
        peer: VerifiedContact,
    ) -> Result<crate::integration_evidence::ClientConversationV1, NativeLifecycleErrorV1> {
        match self
            .execute_snapshot(SnapshotQuery::Conversation(peer))
            .await?
        {
            Response::ClientConversation(conversation) => Ok(*conversation),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    fn check_invite_owner(&self) -> Result<(), NativeLifecycleErrorV1> {
        self.check_response()?;
        if self.status.borrow().state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        self.check_response()
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    async fn execute_fresh_invite(
        self,
        request: ContactInviteRequestV1,
        mut time: crate::integration_evidence::native_contact_prompt::invite_time::ContactTime,
    ) -> Result<ExpiringContactInviteV1, NativeLifecycleErrorV1> {
        let mut operation = std::pin::pin!(
            self.clone()
                .execute_snapshot(SnapshotQuery::FreshInvite(request))
        );
        let response = poll_fn(|context| {
            self.check_invite_owner()?;
            time.check()
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            let result = operation.as_mut().poll(context);
            time.check()
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            self.check_invite_owner()?;
            result
        })
        .await?;
        match response {
            Response::ContactInvite(invite) => {
                time.check_issued(&invite, request)
                    .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
                self.check_invite_owner()?;
                time.check_issued(&invite, request)
                    .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
                Ok(*invite)
            }
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }

    // Fixed queries and explicitly typed owner operations share this queue.
    // Fresh issuance has its own clock.
    // No caller-provided command, future, result or callback can enter it.
    async fn execute_snapshot(
        self,
        query: SnapshotQuery,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        self.execute_snapshot_with_charge(
            query,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            None,
        )
        .await
    }

    async fn execute_snapshot_with_charge(
        self,
        query: SnapshotQuery,
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")] charge: Option<
            wobbegong_secure_client_session::CoreMessagePageDataChargeV1,
        >,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        self.check_pending()?;
        // A strong sender exists only during synchronous enqueue, never across
        // an await or user callback. The original controller retains ownership.
        let requests = self
            .requests
            .upgrade()
            .ok_or(NativeLifecycleErrorV1::Interrupted)?;
        let (reply, receive) = reply_channel(&requests, &self.reply_budget)?;
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        let reply = {
            let mut reply = reply;
            if let Some(charge) = charge {
                reply
                    .retain_message_charge(charge)
                    .map_err(|()| NativeLifecycleErrorV1::Interrupted)?;
            }
            reply
        };
        requests
            .try_send(Request {
                revision: self.revision,
                epoch: self.epoch,
                deadline: self.deadline,
                command: match query {
                    SnapshotQuery::OutboxDm(query) => Command::ScanOutboxDm(query),
                    SnapshotQuery::Conversations(query) => Command::ListClientConversations(query),
                    SnapshotQuery::Messages(query) => Command::ReadMessagePage(query),
                    SnapshotQuery::DeliveryReceipt(scan) => Command::ReadDeliveryReceipt(scan),
                    SnapshotQuery::Draft(query) => Command::PrepareClientMessageDraft(query),
                    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
                    SnapshotQuery::LiveRevocation(request) => Command::LiveRevocation(request),
                    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                    SnapshotQuery::ChargedDraft(query) => Command::PrepareChargedClientDraft(query),
                    SnapshotQuery::Contact(query) => Command::InspectContact(query),
                    SnapshotQuery::QueuedAck(claim, at) => Command::RestoreQueuedAck(claim, at),
                    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
                    SnapshotQuery::DueRestoredDmDispatch(operation, now_ms) => {
                        Command::DispatchCarrier(carrier::QueuedDispatch::due_restored_dm(
                            operation, now_ms,
                        ))
                    }
                    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
                    SnapshotQuery::RestoredDmDispatch(operation, kind, now_ms) => {
                        Command::DispatchCarrier(carrier::QueuedDispatch::restored_dm(
                            operation, kind, now_ms,
                        ))
                    }
                    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                    SnapshotQuery::InvitationHistory => Command::History,
                    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                    SnapshotQuery::Conversation(peer) => Command::ResolveClientConversation(peer),
                    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                    SnapshotQuery::FreshInvite(request) => Command::IssueContactInvite(request),
                },
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => NativeLifecycleErrorV1::Busy,
                mpsc::error::TrySendError::Closed(_) => NativeLifecycleErrorV1::Stopped,
            })?;
        drop(requests);
        let mut receive = std::pin::pin!(timeout_at(self.deadline, receive));
        let response = poll_fn(|cx| {
            let pending = self.check_pending();
            // The owner advances its epoch on an operation error before sending
            // that error. Preserve the existing native refusal classification:
            // it carries no page or permission. Polling this private reply/timer
            // cannot execute native work. Pending or successful replies still
            // require both fences; no stale success can pass this exception.
            match receive.as_mut().poll(cx) {
                Poll::Ready(Ok(Ok(Err(error)))) => Poll::Ready(Err(error)),
                result => {
                    pending?;
                    self.check_pending()?;
                    result.map(|result| {
                        result
                            .map_err(|_| NativeLifecycleErrorV1::Interrupted)
                            .and_then(|result| result.map_err(|_| NativeLifecycleErrorV1::Stopped))
                            .and_then(|result| result)
                    })
                }
            }
        })
        .await?;
        check_response_state(
            &self.observations,
            &self.status,
            self.revision,
            self.epoch,
            self.deadline,
        )?;
        if self.status.borrow().state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        Ok(response)
    }
}

enum SnapshotQuery {
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    LiveRevocation(Box<live_revocation::OwnerRequest>),
    OutboxDm(Box<crate::integration_evidence::OutboxDmScanV1>),
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    DueRestoredDmDispatch(wobbegong_carrier_api::DurableOperationId, u64),
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    RestoredDmDispatch(
        wobbegong_carrier_api::DurableOperationId,
        wobbegong_secure_repository::CarrierCallKind,
        u64,
    ),
    QueuedAck(
        crate::integration_evidence::OpaqueStateHandle,
        crate::ExpiryBucket,
    ),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    InvitationHistory,
    DeliveryReceipt(
        Box<crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1>,
    ),
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    ChargedDraft(Box<draft_queue::DraftRequest>),
    Conversations(Box<crate::integration_evidence::ClientConversationListRequestV1>),
    Messages(Box<crate::integration_evidence::MessagePageRequestV1>),
    Draft(Box<crate::integration_evidence::ClientMessageDraftRequestV1>),
    Contact(Box<ContactComparisonQuery>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Conversation(VerifiedContact),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    FreshInvite(ContactInviteRequestV1),
}

struct ContactComparisonQuery {
    candidate: crate::integration_evidence::ClientContactCandidateV1,
    direction: wobbegong_secure_identity::InviteDirectionV1,
    current_bucket: u64,
}

/// Owns one continuously driven, non-Send native lifecycle task on a `LocalSet`.
/// The caller must drive that set. Manual `start_in` requires a trusted observer;
/// `start_logind_in` supplies a caller-session-bound Linux adapter. There is no
/// repository, key, arbitrary signing, carrier or raw-session getter.
///
/// Source loss, in-flight cancellation, idle expiry and shutdown drop custody.
/// Owner-side completion still occurs at successful response send; dropping a
/// completed receiver does not revoke a session. Consuming a buffered success
/// additionally rechecks observation revision, revocation epoch, source/owner
/// liveness, current idle deadline and a 30-second admission-to-consumption cap.
/// Queueing and every operation poll share that same admission deadline; no
/// new execution allowance starts at dequeue. Waiting callers also time out
/// while an owner is undriven, without acknowledging that owner's cleanup.
/// Refusal can hide a completed commit; it is not rollback or a receipt ACK.
/// Returned values can subsequently become stale: the shell must keep consuming
/// view invalidations and clear its own displayed/copied data on every change.
/// This is cooperative async cancellation, not a real-time pre-suspend erasure
/// guarantee. `Instant` alone does not establish time spent in system suspend.
pub struct NativeLifecycleControllerV1 {
    requests: mpsc::Sender<Request>,
    reply_budget: reply_admission::Budget,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    outbox_coordinator: std::rc::Rc<std::cell::Cell<bool>>,
    observations: watch::Receiver<Observation>,
    // A lock request must not keep a lost trusted observation source alive.
    lock_source: Weak<watch::Sender<Observation>>,
    status: watch::Receiver<Status>,
    task: Option<JoinHandle<()>>,
    views: views::Subscriptions,
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    snapshot: snapshot::WeakOwner,
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    profile: Option<profiles::CatalogueScope>,
}

impl Debug for NativeLifecycleControllerV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeLifecycleControllerV1([redacted])")
    }
}

impl Drop for NativeLifecycleControllerV1 {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl NativeLifecycleControllerV1 {
    /// Read a bounded page of retained DM locators with invocation-time fences.
    /// The future does not retain the controller, renew idle time or grant send
    /// authority. A carrier worker is unnecessary for this read-only discovery.
    /// # Errors
    /// Refuses stale owner/source, custody loss, queue pressure and the
    /// original invocation deadline, including before buffered publication.
    pub fn scan_outbox_dm_v1(
        &self,
        request: crate::integration_evidence::OutboxDmScanV1,
    ) -> impl std::future::Future<
        Output = Result<crate::integration_evidence::OutboxDmPageV1, NativeLifecycleErrorV1>,
    > + use<> {
        let captured = CatalogueRead::new(self);
        async move {
            match captured?
                .execute_snapshot(SnapshotQuery::OutboxDm(Box::new(request)))
                .await?
            {
                Response::OutboxDmPage(page) => Ok(*page),
                _ => Err(NativeLifecycleErrorV1::Interrupted),
            }
        }
    }

    /// Starts locked/unknown without OS or filesystem access. A running Tokio
    /// time driver and continued polling of `local` are required for progress.
    ///
    /// # Errors
    /// Rejects zero or greater-than-24-hour timeouts before spawning any task.
    pub fn start_in(
        local: &LocalSet,
        idle_timeout: Duration,
    ) -> Result<(Self, NativeLifecycleObserverV1), NativeLifecycleErrorV1> {
        Self::start_with_session(local, idle_timeout, Session::first())
    }

    fn start_with_session(
        local: &LocalSet,
        idle_timeout: Duration,
        session: Session,
    ) -> Result<(Self, NativeLifecycleObserverV1), NativeLifecycleErrorV1> {
        Self::start_owner(
            local,
            idle_timeout,
            session,
            #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
            None,
        )
    }

    fn start_owner(
        local: &LocalSet,
        idle_timeout: Duration,
        session: Session,
        #[cfg(feature = "native-linux-profile-lifecycle-evidence")] profile: Option<
            std::rc::Rc<profiles::Binding>,
        >,
    ) -> Result<(Self, NativeLifecycleObserverV1), NativeLifecycleErrorV1> {
        if idle_timeout.is_zero() || idle_timeout > MAX_IDLE_TIMEOUT {
            return Err(NativeLifecycleErrorV1::InvalidIdleTimeout);
        }
        let initial = Observation {
            revision: 0,
            value: NativeLifecycleObservationV1::Unknown,
        };
        let (sender, observations) = watch::channel(initial);
        let sender = Arc::new(sender);
        let (requests, receiver) = mpsc::channel(1);
        let (status_sender, status) = watch::channel(Status {
            revision: 0,
            epoch: 0,
            state: FirstDeviceUnlockStateV1::Locked,
            idle_deadline: None,
        });
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let snapshot_owner = snapshot::Owner::new();
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let snapshot = snapshot_owner.weak();
        let owner = RetiringOwner::new(
            run_owner(
                session,
                receiver,
                observations.clone(),
                status_sender.clone(),
                idle_timeout,
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                snapshot_owner,
            ),
            status_sender,
        );
        #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
        let (owner, profile) = {
            let scope = profile.as_ref().map(profiles::CatalogueScope::new);
            (profiles::RetainedTask::new(owner, profile), scope)
        };
        let task = local.spawn_local(owner);
        Ok((
            Self {
                requests,
                reply_budget: reply_admission::Budget::default(),
                #[cfg(feature = "native-linux-supervised-carrier-evidence")]
                outbox_coordinator: std::rc::Rc::new(std::cell::Cell::new(false)),
                observations,
                lock_source: Arc::downgrade(&sender),
                status,
                task: Some(task),
                views: views::Subscriptions::new(),
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                snapshot,
                #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
                profile,
            },
            NativeLifecycleObserverV1 { sender },
        ))
    }

    /// Bounded last projection, not proof of OS state or immediate memory erasure.
    #[must_use]
    pub fn state(&self) -> FirstDeviceUnlockStateV1 {
        let observation = *self.observations.borrow();
        let status = *self.status.borrow();
        views::project_state(
            observation,
            status,
            self.status.has_changed().is_err() || self.observations.has_changed().is_err(),
        )
    }

    /// Request priority cooperative revocation and wait for the actual owner to
    /// publish Locked for this exact revision, after dropping in-flight work and
    /// local custody. Does not declare the OS active, unlock, renew idle time or
    /// wait behind the ordinary command queue. The fixed 30-second bound starts
    /// on first poll; dropping this future cannot retract an issued revocation.
    ///
    /// Success is a local owner acknowledgement, not a durable receipt, external
    /// service/worker teardown confirmation, secure erasure or GUI acknowledgement.
    /// Source changes or a new unlock can immediately make it historical. Callers
    /// must continue checking lifecycle views and independent cleanup evidence.
    /// # Errors
    /// Lost source/owner, changed revision, non-Locked completion or original
    /// deadline expiry. An undriven owner cannot be acknowledged as cleaned up.
    pub async fn lock(&self) -> Result<(), NativeLifecycleErrorV1> {
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        let revision = self.request_manual_lock()?;
        let mut observations = self.observations.clone();
        let mut status = self.status.clone();
        loop {
            let observation = *observations.borrow_and_update();
            let completed = *status.borrow_and_update();
            if Instant::now() >= deadline
                || observation.revision != revision
                || observation.value == NativeLifecycleObservationV1::SourceLost
                || observations.has_changed().is_err()
                || status.has_changed().is_err()
                || self.task.as_ref().is_none_or(JoinHandle::is_finished)
            {
                return Err(NativeLifecycleErrorV1::Interrupted);
            }
            if completed.revision == revision {
                return if completed.state == FirstDeviceUnlockStateV1::Locked
                    && completed.idle_deadline.is_none()
                {
                    Ok(())
                } else {
                    Err(NativeLifecycleErrorV1::Interrupted)
                };
            }
            tokio::select! {
                biased;
                () = sleep_until(deadline) => return Err(NativeLifecycleErrorV1::Interrupted),
                _ = observations.changed() => (),
                _ = status.changed() => (),
            }
        }
    }

    fn request_manual_lock(&self) -> Result<u64, NativeLifecycleErrorV1> {
        // This temporary strong reference is dropped before awaiting anything.
        // Keeping it in the receipt future would hide actual source loss.
        let source = self
            .lock_source
            .upgrade()
            .ok_or(NativeLifecycleErrorV1::Stopped)?;
        if self.observations.has_changed().is_err()
            || self.status.has_changed().is_err()
            || self.task.as_ref().is_none_or(JoinHandle::is_finished)
        {
            return Err(NativeLifecycleErrorV1::Stopped);
        }
        let mut requested = None;
        source.send_modify(|current| {
            if current.value != NativeLifecycleObservationV1::SourceLost {
                current.advance();
                if current.value != NativeLifecycleObservationV1::SourceLost {
                    requested = Some(current.revision);
                }
            }
        });
        requested.ok_or(NativeLifecycleErrorV1::Interrupted)
    }

    async fn request(&self, command: Command) -> Result<Response, NativeLifecycleErrorV1> {
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        let observation = *self.observations.borrow();
        if observation.value != NativeLifecycleObservationV1::Active {
            return Err(NativeLifecycleErrorV1::NotReady);
        }
        let epoch = self.status.borrow().epoch;
        self.request_bound(command, observation.revision, epoch, deadline)
            .await
    }

    async fn request_bound(
        &self,
        command: Command,
        revision: u64,
        epoch: u64,
        request_deadline: Instant,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        let observation = *self.observations.borrow();
        if observation.revision != revision
            || observation.value != NativeLifecycleObservationV1::Active
            || self.status.borrow().epoch != epoch
            || Instant::now() >= request_deadline
        {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        let (reply, receive) = reply_channel(&self.requests, &self.reply_budget)?;
        self.requests
            .try_send(Request {
                // Preserve admission context even if a source changes between
                // this check and send. The owner independently rejects it.
                revision,
                epoch,
                deadline: request_deadline,
                command,
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => NativeLifecycleErrorV1::Busy,
                mpsc::error::TrySendError::Closed(_) => NativeLifecycleErrorV1::Stopped,
            })?;
        let response = timeout_at(request_deadline, receive)
            .await
            .map_err(|_| NativeLifecycleErrorV1::Interrupted)?
            .map_err(|_| NativeLifecycleErrorV1::Stopped)??;
        // Owner-side send cannot retract a buffered reply. Recheck here without
        // awaiting, invoking a callback, renewing activity or publishing content.
        self.check_response(revision, epoch, request_deadline)?;
        Ok(response)
    }

    fn check_response(
        &self,
        revision: u64,
        epoch: u64,
        request_deadline: Instant,
    ) -> Result<(), NativeLifecycleErrorV1> {
        check_response_state(
            &self.observations,
            &self.status,
            revision,
            epoch,
            request_deadline,
        )
    }

    /// Rediscover persisted pinned DMs under current source/epoch/idle and
    /// invocation-time deadline fences, including buffered-result publication.
    /// No new verification token, human activity or GUI/private-output grant.
    ///
    /// The returned future borrows neither controller nor observation source.
    /// It retains only a weak queue sender, so supervision and actual shutdown
    /// can continue while it is pending. Invocation captures the current source
    /// revision, epoch and original 30-second limit; delaying the first poll
    /// cannot refresh them. Every poll rechecks ownership and current idle limits.
    /// Dropping an unpolled read enqueues nothing. Dropping an in-flight receiver
    /// cancels that request under the native owner's existing rules, not a
    /// synchronous cleanup receipt. A controller internally bound to a selected
    /// profile additionally rechecks that exact facade and selection revision,
    /// including while its worker is undriven. This adds no completed-unlock,
    /// human or output authority. A returned page is inert data; its caller
    /// still owes current profile/attachment and private-output admission.
    ///
    /// # Errors
    /// Refuses invalid native snapshots, pins, cursors, stopped owners, original
    /// expiry or stale publication. Queue limits and role restrictions remain.
    pub fn list_client_conversations_v1(
        &self,
        request: crate::integration_evidence::ClientConversationListRequestV1,
    ) -> impl Future<
        Output = Result<
            crate::integration_evidence::ClientConversationListV1,
            NativeLifecycleErrorV1,
        >,
    > + use<> {
        let read = CatalogueRead::new(self);
        async move { read?.execute(request).await }
    }

    // The fixed core-request adapter may shorten, never renew, native admission.
    // Capture now even if the returned future is not polled until much later.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    fn list_client_conversations_before(
        &self,
        request: crate::integration_evidence::ClientConversationListRequestV1,
        deadline: Instant,
    ) -> Result<
        (
            CatalogueRead,
            impl Future<
                Output = Result<
                    crate::integration_evidence::ClientConversationListV1,
                    NativeLifecycleErrorV1,
                >,
            > + use<>,
        ),
        NativeLifecycleErrorV1,
    > {
        let mut read = CatalogueRead::new(self)?;
        read.deadline = read.deadline.min(deadline);
        let fence = read.clone();
        Ok((fence, async move { read.execute(request).await }))
    }

    // Fixed selected adapter only: the peer comes from its retained committed
    // contact, never GUI bytes. Capture before the first poll; only shorten.
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    fn resolve_client_conversation_before(
        &self,
        peer: VerifiedContact,
        deadline: Instant,
    ) -> Result<
        (
            CatalogueRead,
            impl Future<
                Output = Result<
                    crate::integration_evidence::ClientConversationV1,
                    NativeLifecycleErrorV1,
                >,
            > + use<>,
        ),
        NativeLifecycleErrorV1,
    > {
        let mut read = CatalogueRead::new(self)?;
        read.deadline = read.deadline.min(deadline);
        read.check_response()?;
        let fence = read.clone();
        Ok((fence, async move { read.execute_conversation(peer).await }))
    }

    /// Resolve a pinned single-DM context under current source/epoch/idle and
    /// original request-deadline fences, including buffered-result publication.
    /// Does not count as human activity or grant GUI/private-output admission.
    ///
    /// # Errors
    /// Refuses missing pins, invalid custody and stale or cancelled publication.
    pub async fn resolve_client_conversation_v1(
        &self,
        peer: VerifiedContact,
    ) -> Result<crate::integration_evidence::ClientConversationV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::ResolveClientConversation(peer))
            .await?
        {
            Response::ClientConversation(conversation) => Ok(*conversation),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }

    /// Read a bounded private snapshot under current source, epoch, idle and
    /// original-operation deadline checks, including after buffered delivery.
    /// Does not renew user activity or grant GUI/private-output admission.
    /// Captures source/epoch/deadline at invocation, before the first poll. The
    /// future borrows neither controller nor source and cannot keep custody alive;
    /// supervision and shutdown remain possible while it waits.
    ///
    /// # Errors
    /// Refuses locked/stale custody or invalid page/authorship, and suppresses
    /// completed plaintext on cancellation, source loss or late publication.
    pub fn read_message_page_v1(
        &self,
        request: crate::integration_evidence::MessagePageRequestV1,
    ) -> impl Future<
        Output = Result<crate::integration_evidence::MessagePageV1, NativeLifecycleErrorV1>,
    > + use<> {
        let read = CatalogueRead::new(self);
        async move { read?.execute_messages(request).await }
    }

    /// Prepare a bounded immutable draft under invocation-time source, epoch,
    /// idle and original deadline fences, including buffered result delivery.
    /// Owns its text; borrows neither controller nor source across the await.
    /// Does not renew activity, persist/send or grant GUI/output admission.
    /// # Errors
    /// Invalid conversation/history, custody loss, cancellation, stale source
    /// or late publication suppresses the result and clears its owned text.
    pub fn prepare_client_message_draft_v1(
        &self,
        request: crate::integration_evidence::ClientMessageDraftRequestV1,
    ) -> impl Future<
        Output = Result<crate::integration_evidence::ClientMessageDraftV1, NativeLifecycleErrorV1>,
    > + use<> {
        let read = CatalogueRead::new(self);
        async move { read?.execute_draft(request).await }
    }

    /// Explicit fresh initialization; interrupted results require reconciliation.
    /// # Errors
    /// Refuses stale/blocked/busy/stopped requests and native custody failures.
    pub async fn create(
        &self,
        config: NativeRepositoryConfig,
    ) -> Result<FirstDeviceInitializationV1, NativeLifecycleErrorV1> {
        match self.request(Command::Create(config)).await? {
            Response::Initialized(receipt) => Ok(receipt),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Explicit ready/pristine continuation; never an automatic crash retry.
    /// # Errors
    /// Refuses stale/blocked/busy/stopped requests and native custody failures.
    pub async fn resume_initialization(
        &self,
        config: NativeRepositoryConfig,
    ) -> Result<FirstDeviceInitializationV1, NativeLifecycleErrorV1> {
        match self.request(Command::Resume(config)).await? {
            Response::Initialized(receipt) => Ok(receipt),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Explicitly restores existing identity after a current active observation.
    /// No resume or active event invokes this operation automatically.
    /// # Errors
    /// Refuses stale/blocked/busy/stopped requests and native custody failures.
    pub async fn unlock(
        &self,
        config: NativeRepositoryConfig,
    ) -> Result<(), NativeLifecycleErrorV1> {
        self.request(Command::Unlock(config)).await.map(|_| ())
    }

    /// Reauthenticates custody before returning the public manifest. Does not
    /// count as user activity or extend the idle deadline.
    /// # Errors
    /// Refuses locked, stale, blocked, expired or failed custody.
    pub async fn manifest(&self) -> Result<DeviceManifest, NativeLifecycleErrorV1> {
        match self.request(Command::Manifest).await? {
            Response::Manifest(manifest) => Ok(manifest),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Prepares one sealed DM through the same bounded native owner queue.
    ///
    /// Copies the bounded text intent into a private zeroizing queue owner;
    /// rejected/dequeued/dropped commands release that copy. Caller copies are
    /// not erased, and cancelling a queued caller does not synchronously remove
    /// its command from the channel. No key or arbitrary signer is accepted.
    /// This never unlocks, extends idle time or submits to a carrier.
    ///
    /// # Errors
    /// The existing revision/epoch/deadline/receiver checks suppress a result
    /// after lock or cancellation, even if committed. Reconcile through fresh
    /// explicit unlock and the exact same immutable request.
    pub async fn prepare_and_commit_dm_v1(
        &self,
        request: &OwnedDmRequestV1<'_>,
    ) -> Result<AtomicDmEvidenceCommit, NativeLifecycleErrorV1> {
        match self
            .request(Command::PrepareDm(Box::new(QueuedOwnedDm::copy_request(
                request,
            ))))
            .await?
        {
            Response::PreparedDm(result) => Ok(*result),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Receives a bounded sealed DM through native custody and the fixed queue.
    /// No plaintext, private key, signer or arbitrary repository is accepted.
    /// One owned ciphertext copy is cleared on drop; cancellation of a waiting
    /// caller does not synchronously remove its queued command. This operation
    /// never unlocks, renews idle time, submits an ACK or claims `LocalDurable`.
    ///
    /// # Errors
    /// Admission and final publication require unchanged lifecycle authority.
    /// Revocation/cancellation can suppress an already committed result; fresh
    /// explicit unlock and exact inner-ciphertext retry reconcile retained state.
    pub async fn receive_and_commit_dm_v1(
        &self,
        request: &OwnedIncomingRequestV1<'_>,
    ) -> Result<OwnedIncomingOutcomeV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::ReceiveDm(Box::new(
                QueuedOwnedIncoming::copy_request(request),
            )))
            .await?
        {
            Response::ReceivedDm(result) => Ok(*result),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Applies a received signed ACK through current native custody and the fixed
    /// queue. One bounded sealed-input copy is cleared on drop; cancelling a
    /// waiting caller does not synchronously remove its queued command. No key,
    /// plaintext, implicit unlock, idle renewal, ACK loop or dispatch is accepted.
    ///
    /// # Errors
    /// Admission and final publication require unchanged lifecycle authority.
    /// Cancellation/revocation may hide an existing commit; explicitly unlock and
    /// reconcile the exact inner ciphertext instead of assuming rollback.
    pub async fn receive_and_commit_ack_v1(
        &self,
        request: &OwnedReceivedAckRequestV1<'_>,
    ) -> Result<OwnedReceivedAckOutcomeV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::ReceiveAck(Box::new(
                QueuedOwnedReceivedAck::copy_request(request),
            )))
            .await?
        {
            Response::ReceivedAck(result) => Ok(*result),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Queues a retained signed ACK through current native custody and lifecycle
    /// publication checks. Copies only fixed-size private metadata into the
    /// existing bounded command queue; no carrier bytes, body or key is accepted.
    /// Does not unlock, renew idle time, dispatch or request another ACK.
    /// # Errors
    /// Refuses locked, stale, expired, cancelled or failed-custody work. A queue
    /// commit may survive interruption; explicitly unlock and reconcile the
    /// original receipt/route, not a fresh operation or assumed rollback.
    pub async fn prepare_and_commit_incoming_ack_v1(
        &self,
        request: &OwnedIncomingAckRequestV1<'_>,
    ) -> Result<OwnedIncomingAckOutcomeV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::QueueIncomingAck(Box::new(
                QueuedOwnedIncomingAck::copy_request(request),
            )))
            .await?
        {
            Response::QueuedIncomingAck(result) => Ok(*result),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Restore exact queued ACK bytes without retaining the original request.
    /// Captures source revision, epoch and the operation deadline at invocation;
    /// the returned future borrows no controller and retains only a weak queue.
    /// Every poll and final publication use the existing snapshot fences. Time
    /// remains caller-observed evidence for the original route expiry check.
    /// Does not unlock, renew idle time, commit, dispatch or grant private output.
    /// # Errors
    /// Refuses stale, locked, expired, cancelled or invalid native state. Missing
    /// or legacy queued sources retain the direct owner's original refusal.
    pub fn restore_queued_ack_v1(
        &self,
        claim: crate::integration_evidence::OpaqueStateHandle,
        at: crate::ExpiryBucket,
    ) -> impl Future<Output = Result<OwnedIncomingAckOutcomeV1, NativeLifecycleErrorV1>> + use<>
    {
        let read = CatalogueRead::new(self);
        async move {
            match read?
                .execute_snapshot(SnapshotQuery::QueuedAck(claim, at))
                .await?
            {
                Response::QueuedIncomingAck(outcome) => Ok(*outcome),
                _ => Err(NativeLifecycleErrorV1::Interrupted),
            }
        }
    }

    /// Prepare a candidate and exact authenticated predecessor without pinning.
    ///
    /// Captures source, selection, epoch and the original deadline at invocation;
    /// no immutable controller borrow or strong queue owner survives in the future.
    /// Native custody and the same read fences bracket execution and consumption.
    /// Core-selected direction/time cannot replace a trusted human comparison.
    /// The returned snapshot is data, not a live native lease or GUI output permit.
    /// # Errors
    /// Lost/stale/locked/expired owner or candidate, invalid local/pinned history,
    /// self contact, rollback/fork, cancellation or bounded queue exhaustion.
    pub fn prepare_client_contact_comparison_v1(
        &self,
        candidate: crate::integration_evidence::ClientContactCandidateV1,
        direction: wobbegong_secure_identity::InviteDirectionV1,
        current_bucket: u64,
    ) -> impl Future<
        Output = Result<
            crate::integration_evidence::ClientContactComparisonV1,
            NativeLifecycleErrorV1,
        >,
    > + use<> {
        let read = CatalogueRead::new(self);
        let query = ContactComparisonQuery {
            candidate,
            direction,
            current_bucket,
        };
        async move { read?.execute_contact(Box::new(query)).await }
    }

    /// Pins a verified public peer history through the current native owner.
    /// Copies only bounded signed metadata into the existing fixed-command queue.
    /// Requires explicit unlock; does not renew idle time or enable sending.
    /// # Errors
    /// Refuses failed custody, invalid history/CAS or stale lifecycle authority.
    /// Cancellation can hide an existing commit: use fresh unlock and exact
    /// read/retry. An unchanged outcome never fabricates the original receipt.
    pub async fn pin_contact_history_v2(
        &self,
        request: &OwnedContactPinRequestV1<'_>,
    ) -> Result<OwnedContactPinOutcomeV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::PinContact(Box::new(
                QueuedContactPin::copy_request(request),
            )))
            .await?
        {
            Response::PinnedContact(result) => Ok(result),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Reads authenticated peer history under current custody/publication checks.
    /// Genuine absence is `None`; malformed or legacy state is never absence.
    /// Does not unlock or renew idle time. This is not network freshness proof.
    /// # Errors
    /// Refuses self, stale/locked/expired/cancelled work or failed custody.
    pub async fn pinned_contact_history_v2(
        &self,
        contact: VerifiedContact,
    ) -> Result<Option<CanonicalIdentityHistoryV2>, NativeLifecycleErrorV1> {
        match self.request(Command::ReadContact(contact)).await? {
            Response::ContactHistory(history) => Ok(*history),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Issues committed public bootstrap keys through the fixed native queue.
    ///
    /// Copies only bounded public intent; no private key or signer is accepted.
    /// Does not unlock, renew idle time or publish to a carrier. Exact latest
    /// retries return retained bundles without inventing an original receipt.
    /// # Errors
    /// Admission and final publication require unchanged current lifecycle
    /// authority. Cancellation or revocation can hide an existing commit;
    /// explicitly unlock and reconcile the exact request before trying a new one.
    pub async fn issue_prekeys_v1(
        &self,
        request: &OwnedPrekeyIssueRequestV1,
    ) -> Result<OwnedPrekeyIssueOutcomeV1, NativeLifecycleErrorV1> {
        match self.request(Command::IssuePrekeys(*request)).await? {
            Response::IssuedPrekeys(result) => Ok(result),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Issues a first-device contact invite through the lifecycle-owned queue.
    ///
    /// Native custody generates fresh material and signs only the fixed invite
    /// statement. This neither unlocks nor renews idle time, pins a contact,
    /// grants membership or sends bytes. Recovered owners have no such method.
    /// Results are checked at owner completion and caller consumption; a GUI must
    /// still clear retained/rendered results on every lifecycle invalidation.
    /// # Errors
    /// Refuses locked, stale, expired, cancelled or failed-custody work. Issuance
    /// does not change persistent state; retries require explicit fresh authority.
    pub async fn issue_contact_invite_v1(
        &self,
        request: &ContactInviteRequestV1,
    ) -> Result<ExpiringContactInviteV1, NativeLifecycleErrorV1> {
        match self.request(Command::IssueContactInvite(*request)).await? {
            Response::ContactInvite(invite) => Ok(*invite),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Issue a fixed native-Linux invite using fresh OS time, never caller time.
    ///
    /// Signed expiry uses exclusive five-minute Unix buckets and is twelve
    /// buckets after current time (55–60 minutes). Captures original native,
    /// process, time-namespace and BOOTTIME ceilings before returning the future.
    /// Detected wall-clock rollback or excessive drift refuses; correct initial
    /// OS time remains a trust assumption, not authenticated network time.
    /// No strong controller/queue owner, idle renewal, contact pin or send occurs.
    /// Recovered-device facades do not expose root invite issuance.
    /// Returned public data still requires the caller's ordinary output/clearing
    /// discipline; this method grants no GUI publication authority.
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::NativeRecoveredLifecycleControllerV1;
    /// use wobbegong_secure_identity::InviteDirectionV1;
    /// fn root_invite(owner: &NativeRecoveredLifecycleControllerV1) {
    ///     let _ = owner.issue_fresh_contact_invite_v1(InviteDirectionV1::Offer);
    /// }
    /// ```
    /// # Errors
    /// Original owner/source/epoch/clock loss, failed custody, expired or mismatched
    /// signed result, queue exhaustion or cancellation. Never restarts a deadline.
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub fn issue_fresh_contact_invite_v1(
        &self,
        direction: wobbegong_secure_identity::InviteDirectionV1,
    ) -> impl Future<Output = Result<ExpiringContactInviteV1, NativeLifecycleErrorV1>> + use<> {
        use crate::integration_evidence::native_contact_prompt::invite_time::ContactTime;
        let preparation = (|| {
            let read = CatalogueRead::new(self)?;
            read.check_invite_owner()?;
            let time = ContactTime::new(read.deadline.into_std())
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            Ok::<_, NativeLifecycleErrorV1>((read, time))
        })();
        async move {
            let (read, mut time) = preparation?;
            let request = time
                .invitation(direction)
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            read.execute_fresh_invite(request, time).await
        }
    }

    /// Reads authenticated local key counts with custody/publication fencing.
    /// Includes expired keys and neither retires keys nor renews idle time.
    /// # Errors
    /// Refuses locked, stale, expired, cancelled or failed-custody operations.
    pub async fn prekey_inventory_v1(
        &self,
    ) -> Result<OwnedPrekeyInventoryV1, NativeLifecycleErrorV1> {
        match self.request(Command::PrekeyInventory).await? {
            Response::PrekeyInventory(result) => Ok(result),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Exports an explicit selected history through the already-unlocked native
    /// endpoint. Keys and signers never leave that endpoint. Cancellation or a
    /// changed lifecycle observation suppresses output even if a commit occurred;
    /// inspect retained state and use the exact offer/selection for reconciliation.
    /// This operation does not extend the idle deadline or unlock a session.
    /// # Errors
    /// Refuses stale, locked, expired, failed-custody or unauthorized recovery.
    pub async fn export_selected_history_v2(
        &self,
        current_bucket: u64,
        offer: CanonicalRecoveryOfferV1,
        selection: CanonicalRecoverySelectionV1,
    ) -> Result<RegisteredRecoveryExportCommitV2, NativeLifecycleErrorV1> {
        self.export_recovery_v2(current_bucket, offer, Some(selection))
            .await
    }

    /// Authorizes account recovery for a fresh device without sending history.
    /// Uses the current unlocked owner, deadline, and publication fence.
    /// # Errors
    /// Refuses stale, locked, expired, failed-custody or unauthorized recovery.
    pub async fn export_account_only_v2(
        &self,
        current_bucket: u64,
        offer: CanonicalRecoveryOfferV1,
    ) -> Result<RegisteredRecoveryExportCommitV2, NativeLifecycleErrorV1> {
        self.export_recovery_v2(current_bucket, offer, None).await
    }

    async fn export_recovery_v2(
        &self,
        current_bucket: u64,
        offer: CanonicalRecoveryOfferV1,
        selection: Option<CanonicalRecoverySelectionV1>,
    ) -> Result<RegisteredRecoveryExportCommitV2, NativeLifecycleErrorV1> {
        match self
            .request(Command::ExportRecovery {
                current_bucket,
                offer: Box::new(offer),
                selection,
            })
            .await?
        {
            Response::RecoveryExport(export) => Ok(*export),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Returns a read-only account-only recovery preview under current native custody.
    /// # Errors
    /// Refuses stale, locked, expired or unauthorized offers and lost custody.
    pub async fn review_account_only_recovery_v2(
        &self,
        current_bucket: u64,
        offer: CanonicalRecoveryOfferV1,
    ) -> Result<crate::RegisteredRecoveryCandidateV2, NativeLifecycleErrorV1> {
        match self
            .request(Command::ReviewAccountRecovery {
                current_bucket,
                offer: Box::new(offer),
            })
            .await?
        {
            Response::RecoveryAccountReview(review) => Ok(review),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Rechecks a selected registered offer against current source-device
    /// custody and returns a display-only review. It does not approve or export.
    /// The operation uses the controller's original lifecycle deadline and
    /// cancellation fence; it never unlocks the source session.
    /// # Errors
    /// Refuses stale, locked, expired, invalid, cancelled or failed-custody review.
    #[cfg(feature = "native-device-recovery-operations")]
    pub async fn review_registered_recovery_v2(
        &self,
        current_bucket: u64,
        offer: CanonicalRecoveryOfferV1,
        selection: CanonicalRecoverySelectionV1,
    ) -> Result<
        crate::native_device_recovery_operations::RegisteredRecoveryReviewV2,
        NativeLifecycleErrorV1,
    > {
        match self
            .request(Command::ReviewRecovery {
                current_bucket,
                offer: Box::new(offer),
                selection,
            })
            .await?
        {
            Response::RecoveryReview(review) => Ok(*review),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Explicit trusted user activity while already unlocked; bots, message
    /// arrival, background polling and resume must not call this method.
    /// # Errors
    /// Activity cannot unlock or revive an expired/stale/blocked session.
    pub async fn user_activity(&self) -> Result<(), NativeLifecycleErrorV1> {
        self.request(Command::Activity).await.map(|_| ())
    }

    /// Cancels pending work and waits for owned session destruction. No remote
    /// store is deleted and an uncertain commit is not rolled back.
    /// Attached worker cleanup remains owned by its separate local task; retain
    /// its cleanup observer and keep driving the LocalSet/runtime afterward.
    pub async fn shutdown(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

async fn until_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(value) => sleep_until(value).await,
        None => pending().await,
    }
}

fn before_deadlines(now: Instant, operation: Instant, idle: Option<Instant>) -> bool {
    now < operation && idle.is_none_or(|at| now < at)
}

// Timer readiness alone is insufficient: a ready operation must not be polled
// at expiry even if the timer's wakeup is delayed/rounded. This guard runs before
// every operation poll, not just before construction or after completion.
// It cannot preempt a poll already running; the owner still checks its result.
async fn guard_operation_deadlines<F>(
    operation: F,
    operation_deadline: Instant,
    idle_deadline: Option<Instant>,
) -> Result<Response, NativeLifecycleErrorV1>
where
    F: Future<Output = Result<Response, NativeLifecycleErrorV1>>,
{
    let mut operation = std::pin::pin!(operation);
    poll_fn(|context| {
        if before_deadlines(Instant::now(), operation_deadline, idle_deadline) {
            operation.as_mut().poll(context)
        } else {
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        }
    })
    .await
}

async fn execute(
    command: Command,
    session: &mut Session,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")] carrier: &mut carrier::Binding,
    #[cfg(feature = "native-linux-file-io-evidence")] files: &mut file_io::Binding,
) -> Result<Response, NativeLifecycleErrorV1> {
    match command {
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        Command::LiveRevocation(request) => live_revocation::execute(session, *request).await,
        #[cfg(all(
            feature = "native-linux-file-io-evidence",
            feature = "native-linux-supervised-carrier-evidence"
        ))]
        Command::PreparedFileIo(request) => files.prepared(session, request).await,
        #[cfg(feature = "native-linux-supervised-carrier-evidence")]
        Command::InspectPreparedFilePackage(operation) => {
            package::inspect(session, operation).await
        }
        #[cfg(feature = "native-linux-file-io-evidence")]
        Command::AttachFileIo(owner) => files.attach(session, owner).await,
        #[cfg(feature = "native-linux-file-io-evidence")]
        Command::FileIo(request) => files.call(session, request).await,
        #[cfg(feature = "native-linux-file-io-evidence")]
        Command::OpenFileOnDisk(request) => files.open(session, request).await,
        Command::OpenFilePackage(request) => package::open(session, request).await,
        #[cfg(feature = "native-linux-supervised-carrier-evidence")]
        Command::AttachCarrier(proxy) => carrier.attach(session, proxy).await,
        #[cfg(feature = "native-linux-supervised-carrier-evidence")]
        Command::DispatchCarrier(request) => carrier.dispatch(session, request).await,
        #[cfg(feature = "native-linux-supervised-carrier-evidence")]
        Command::ImportFile(request) => carrier.import_file(session, request).await,
        #[cfg(all(test, feature = "native-linux-supervised-carrier-evidence"))]
        Command::InstallCarrierFixture(proxy) => {
            if carrier.attempted {
                return Err(NativeLifecycleErrorV1::NotReady);
            }
            carrier.attempted = true;
            carrier.install(proxy).await
        }
        Command::Activity => {
            if session.state() == FirstDeviceUnlockStateV1::Unlocked {
                Ok(Response::Done)
            } else {
                Err(NativeLifecycleErrorV1::NotReady)
            }
        }
        #[cfg(test)]
        Command::Pending(started, flag) => {
            let _flag = flag;
            let _ = started.send(());
            pending().await
        }
        #[cfg(test)]
        Command::Touch(count) | Command::SnapshotTouch(count) => {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Response::Done)
        }
        #[cfg(test)]
        Command::WaitForRelease {
            started,
            release,
            dropped,
            touches,
        } => {
            let _dropped = dropped;
            let _ = started.send(());
            release
                .await
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            touches.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Response::Done)
        }
        #[cfg(test)]
        Command::AssertCleared => {
            session.assert_cleared();
            Ok(Response::Done)
        }
        #[cfg(test)]
        Command::RevokeOnComplete(observer) => {
            observer.lock();
            Ok(Response::Done)
        }
        command => session.execute(command).await,
    }
}

fn publish(
    status: &watch::Sender<Status>,
    revision: u64,
    epoch: u64,
    session: &Session,
    idle_deadline: Option<Instant>,
) {
    status.send_replace(Status {
        revision,
        epoch,
        state: session.state(),
        idle_deadline,
    });
}

fn publish_snapshot(
    status: &watch::Sender<Status>,
    revision: u64,
    epoch: u64,
    session: &Session,
    idle_deadline: Option<Instant>,
) {
    let next = Status {
        revision,
        epoch,
        state: session.state(),
        idle_deadline,
    };
    // A passive read does not change lifecycle authority. Republishing the
    // identical complete snapshot would invalidate the read's own core view.
    // Compare all authoritative fields, not merely the projected unlock state:
    // every real change (including a coalesced round trip) must still notify.
    status.send_if_modified(|current| {
        if *current == next {
            return false;
        }
        *current = next;
        true
    });
}

fn revoke_owned_work(
    session: &mut Session,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")] carrier: &mut carrier::Binding,
    #[cfg(feature = "native-linux-file-io-evidence")] files: &mut file_io::Binding,
) {
    session.lock();
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    carrier.revoke();
    #[cfg(feature = "native-linux-file-io-evidence")]
    files.revoke();
}

// Keep cancellation, invalidation and publication ordering in one owner loop;
// feature-gated retained cleanup adds repeated arguments, not another path.
#[allow(clippy::too_many_lines)]
async fn run_owner(
    mut session: Session,
    mut requests: mpsc::Receiver<Request>,
    mut observations: watch::Receiver<Observation>,
    status: watch::Sender<Status>,
    idle_timeout: Duration,
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")] snapshot: snapshot::Owner,
) {
    let mut deadline = None;
    let mut epoch = 0_u64;
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    let mut carrier = carrier::Binding::new();
    #[cfg(feature = "native-linux-file-io-evidence")]
    let mut files = file_io::Binding::new();
    loop {
        let mut request = tokio::select! {
            biased;
            changed = observations.changed() => {
                revoke_owned_work(&mut session, #[cfg(feature = "native-linux-supervised-carrier-evidence")] &mut carrier, #[cfg(feature = "native-linux-file-io-evidence")] &mut files);
                deadline = None;
                let observed = *observations.borrow_and_update();
                publish(&status, observed.revision, epoch, &session, deadline);
                if changed.is_err() || observed.value == NativeLifecycleObservationV1::SourceLost { break; }
                continue;
            }
            () = until_deadline(deadline) => {
                revoke_owned_work(&mut session, #[cfg(feature = "native-linux-supervised-carrier-evidence")] &mut carrier, #[cfg(feature = "native-linux-file-io-evidence")] &mut files);
                deadline = None;
                let Some(next) = epoch.checked_add(1) else { break; };
                epoch = next;
                publish(&status, observations.borrow().revision, epoch, &session, deadline);
                continue;
            }
            request = requests.recv() => {
                let Some(request) = request else { break; };
                request
            }
        };
        let observed = *observations.borrow();
        if observed.revision != request.revision
            || request.epoch != epoch
            || observed.value != NativeLifecycleObservationV1::Active
            || !before_deadlines(Instant::now(), request.deadline, deadline)
        {
            // Never-started expired work has no effect to cancel. Dropping this
            // command must not revoke a different successfully completed scope.
            let _ = request.reply.send(Err(NativeLifecycleErrorV1::Interrupted));
            continue;
        }
        if request.reply.is_closed() {
            continue;
        }
        #[cfg(feature = "native-linux-selected-unlock-evidence")]
        if matches!(&request.command, Command::UnlockSelected(_))
            && session.state() != FirstDeviceUnlockStateV1::Locked
        {
            // A selected restoration admitted while locked cannot replace a
            // different request's completed scope after waiting in the queue.
            // Never-started refusal must not revoke that valid existing scope.
            let _ = request.reply.send(Err(NativeLifecycleErrorV1::NotReady));
            continue;
        }
        let renews_idle = match &request.command {
            Command::Create(_) | Command::Resume(_) | Command::Unlock(_) | Command::Activity => {
                true
            }
            #[cfg(feature = "native-linux-selected-unlock-evidence")]
            Command::UnlockSelected(_) => true,
            _ => false,
        };
        let passive_snapshot = match &request.command {
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            Command::PrepareChargedClientDraft(_) => true,
            Command::ScanOutboxDm(_)
            | Command::ListClientConversations(_)
            | Command::ReadMessagePage(_)
            | Command::ReadDeliveryReceipt(_)
            | Command::PrepareClientMessageDraft(_)
            | Command::InspectContact(_) => true,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Command::ListContactJournal(_) | Command::CheckContactAbandonment(_) => true,
            #[cfg(test)]
            Command::SnapshotTouch(_) => true,
            _ => false,
        };
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        let retain_status =
            passive_snapshot || matches!(&request.command, Command::LiveRevocation(_));
        #[cfg(not(feature = "native-linux-live-private-revocation-evidence"))]
        let retain_status = passive_snapshot;
        // Narrow retained preflight data before any potentially writing command
        // starts. Pure snapshots and activity cannot renew this separate fence.
        // Unknown future command families conservatively invalidate by default.
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let snapshot_transition = match &request.command {
            #[cfg(feature = "native-linux-authentication-host-evidence")]
            Command::AbandonConfirmedContact(confirmed) => {
                if confirmed.begin_snapshot(&snapshot).is_err() {
                    let _ = request.reply.send(Err(NativeLifecycleErrorV1::Interrupted));
                    continue;
                }
                Ok(())
            }
            _ if !passive_snapshot
                && !matches!(
                    &request.command,
                    Command::Activity
                        | Command::Manifest
                        | Command::History
                        | Command::LocalDevice
                        | Command::PrekeyInventory
                ) =>
            {
                snapshot.invalidate()
            }
            _ => Ok(()),
        };
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        if snapshot_transition.is_err() {
            break;
        }
        let operation_deadline = request.deadline;
        let result = {
            let operation = execute(
                request.command,
                &mut session,
                #[cfg(feature = "native-linux-supervised-carrier-evidence")]
                &mut carrier,
                #[cfg(feature = "native-linux-file-io-evidence")]
                &mut files,
            );
            tokio::select! {
                biased;
                _ = observations.changed() => Err(NativeLifecycleErrorV1::Interrupted),
                () = until_deadline(deadline) => Err(NativeLifecycleErrorV1::Interrupted),
                () = request.reply.closed() => Err(NativeLifecycleErrorV1::Interrupted),
                () = sleep_until(operation_deadline) => Err(NativeLifecycleErrorV1::Interrupted),
                result = guard_operation_deadlines(operation, operation_deadline, deadline) => result,
            }
        }; // The operation future and its staged native state drop before lock.
        let observed = observations.borrow();
        let valid = observed.revision == request.revision
            && observed.value == NativeLifecycleObservationV1::Active
            && observations.has_changed().is_ok()
            && before_deadlines(Instant::now(), operation_deadline, deadline)
            && !request.reply.is_closed();
        if !valid || result.is_err() {
            revoke_owned_work(
                &mut session,
                #[cfg(feature = "native-linux-supervised-carrier-evidence")]
                &mut carrier,
                #[cfg(feature = "native-linux-file-io-evidence")]
                &mut files,
            );
            deadline = None;
            let Some(next) = epoch.checked_add(1) else {
                break;
            };
            epoch = next;
        } else if renews_idle {
            deadline = Some(Instant::now() + idle_timeout);
        }
        let result = if valid {
            result
        } else {
            Err(NativeLifecycleErrorV1::Interrupted)
        };
        // Publish the matching deadline/generation before waking a successful
        // receiver, including a receiver being polled on another executor.
        // Revocation outbox operations affect durable retry state, without
        // renewing or republishing an identical unlock. Their write fence
        // above still invalidates older pending operations.
        if retain_status {
            publish_snapshot(&status, observed.revision, epoch, &session, deadline);
        } else {
            publish(&status, observed.revision, epoch, &session, deadline);
        }
        if request.reply.send(result).is_err() {
            revoke_owned_work(
                &mut session,
                #[cfg(feature = "native-linux-supervised-carrier-evidence")]
                &mut carrier,
                #[cfg(feature = "native-linux-file-io-evidence")]
                &mut files,
            );
            deadline = None;
            let Some(next) = epoch.checked_add(1) else {
                break;
            };
            epoch = next;
            publish(&status, observed.revision, epoch, &session, deadline);
        }
        if observed.value == NativeLifecycleObservationV1::SourceLost
            || observations.has_changed().is_err()
        {
            break;
        }
    }
    revoke_owned_work(
        &mut session,
        #[cfg(feature = "native-linux-supervised-carrier-evidence")]
        &mut carrier,
        #[cfg(feature = "native-linux-file-io-evidence")]
        &mut files,
    );
    publish(
        &status,
        observations.borrow().revision,
        epoch,
        &session,
        None,
    );
}

#[cfg(all(test, feature = "native-device-recovery-operations"))]
pub(in crate::integration_evidence) async fn review_recovery_for_test(
    config: NativeRepositoryConfig,
    current_bucket: u64,
    offer: &CanonicalRecoveryOfferV1,
    selection: &CanonicalRecoverySelectionV1,
) -> Result<
    crate::native_device_recovery_operations::RegisteredRecoveryReviewV2,
    NativeLifecycleErrorV1,
> {
    let local = LocalSet::new();
    let offer = offer.clone();
    let selection = selection.clone();
    local
        .run_until(async {
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(15))?;
            observer.observe(NativeLifecycleObservationV1::Active);
            let result = async {
                controller.unlock(config).await?;
                controller
                    .review_registered_recovery_v2(current_bucket, offer, selection)
                    .await
            }
            .await;
            controller.shutdown().await;
            result
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integration_evidence::initialize_first_device_v1;
    use crate::integration_evidence::tests::{repository, storage_keys};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    pub(super) struct DropFlag(pub(super) Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct RetirementProbe {
        status: watch::Receiver<Status>,
        dropped: Arc<AtomicBool>,
        ready: bool,
        panic_on_drop: bool,
    }
    impl Future for RetirementProbe {
        type Output = ();
        fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> Poll<()> {
            if self.ready {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }
    impl Drop for RetirementProbe {
        fn drop(&mut self) {
            assert!(self.status.has_changed().is_ok());
            assert_eq!(
                self.status.borrow().state,
                FirstDeviceUnlockStateV1::Unlocked
            );
            self.dropped.store(true, Ordering::SeqCst);
            assert!(!self.panic_on_drop, "owned destructor failed");
        }
    }

    fn retirement_probe(
        ready: bool,
        panic_on_drop: bool,
    ) -> (
        RetiringOwner<RetirementProbe>,
        watch::Receiver<Status>,
        Arc<AtomicBool>,
    ) {
        let (sender, receiver) = watch::channel(Status {
            revision: 3,
            epoch: 7,
            state: FirstDeviceUnlockStateV1::Unlocked,
            idle_deadline: Some(Instant::now() + Duration::from_secs(5)),
        });
        let dropped = Arc::new(AtomicBool::new(false));
        let probe = RetirementProbe {
            status: receiver.clone(),
            dropped: dropped.clone(),
            ready,
            panic_on_drop,
        };
        (RetiringOwner::new(probe, sender), receiver, dropped)
    }

    #[test]
    fn retirement_publishes_only_after_unpolled_pending_or_completed_owner_destruction() {
        for (poll, ready) in [(false, false), (true, false), (true, true)] {
            let (owner, status, dropped) = retirement_probe(ready, false);
            let mut owner = Box::pin(owner);
            if poll {
                assert_eq!(
                    owner
                        .as_mut()
                        .poll(&mut std::task::Context::from_waker(
                            std::task::Waker::noop(),
                        ))
                        .is_ready(),
                    ready
                );
            }
            assert_eq!(dropped.load(Ordering::SeqCst), ready);
            if !ready {
                assert_eq!(status.borrow().state, FirstDeviceUnlockStateV1::Unlocked);
            }
            drop(owner);
            assert!(dropped.load(Ordering::SeqCst));
            assert!(status.has_changed().is_err());
            let terminal = *status.borrow();
            assert_eq!(terminal.state, FirstDeviceUnlockStateV1::Unavailable);
            assert!(terminal.idle_deadline.is_none());
            assert_eq!((terminal.revision, terminal.epoch), (3, 7));
        }
    }

    #[test]
    fn retirement_destructor_failure_cannot_be_reclassified_by_wrapper_drop() {
        let (owner, status, dropped) = retirement_probe(true, true);
        let mut owner = Box::pin(owner);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = owner
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
            }))
            .is_err()
        );
        assert!(dropped.load(Ordering::SeqCst));
        drop(owner);
        assert!(status.has_changed().is_err());
        assert_eq!(status.borrow().state, FirstDeviceUnlockStateV1::Unlocked);
    }

    #[test]
    fn retirement_preserves_existing_safe_state_and_sticky_fence() {
        for (initial, expected) in [
            (
                FirstDeviceUnlockStateV1::Locked,
                FirstDeviceUnlockStateV1::Locked,
            ),
            (
                FirstDeviceUnlockStateV1::Fenced,
                FirstDeviceUnlockStateV1::Fenced,
            ),
            (
                FirstDeviceUnlockStateV1::Unavailable,
                FirstDeviceUnlockStateV1::Unavailable,
            ),
            (
                FirstDeviceUnlockStateV1::Unlocking,
                FirstDeviceUnlockStateV1::Unavailable,
            ),
        ] {
            let (sender, status) = watch::channel(Status {
                revision: 3,
                epoch: 7,
                state: initial,
                idle_deadline: Some(Instant::now() + Duration::from_secs(5)),
            });
            drop(RetiringOwner::new(std::future::ready(()), sender));
            assert!(status.has_changed().is_err());
            assert_eq!(status.borrow().state, expected);
            assert!(status.borrow().idle_deadline.is_none());
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn native_owner_abort_keeps_unsafe_status_until_actual_task_destruction() {
        for in_flight in [false, true] {
            let local = LocalSet::new();
            local
                .run_until(async {
                    let (mut controller, _observer) = seeded(&local, Duration::from_secs(10));
                    let status = controller.status.clone();
                    let pending = if in_flight {
                        Some(begin_pending(&controller).await)
                    } else {
                        None
                    };
                    let task = controller.task.take().unwrap();
                    task.abort();
                    drop(controller);
                    assert_eq!(status.borrow().state, FirstDeviceUnlockStateV1::Unlocked);
                    assert!(task.await.unwrap_err().is_cancelled());
                    if let Some((reply, dropped)) = pending {
                        assert!(reply.await.is_err());
                        assert!(dropped.load(Ordering::SeqCst));
                    }
                    assert!(status.has_changed().is_err());
                    assert_eq!(status.borrow().state, FirstDeviceUnlockStateV1::Unavailable);
                    assert!(status.borrow().idle_deadline.is_none());
                })
                .await;
        }
    }

    pub(super) fn seeded(
        local: &LocalSet,
        idle: Duration,
    ) -> (NativeLifecycleControllerV1, NativeLifecycleObserverV1) {
        // Real private-role fixture in memory, NOT a native keyring or a product permit.
        let mut model = repository();
        let expected = model.anchor();
        let keys = storage_keys();
        initialize_first_device_v1(&mut model, expected, &keys).unwrap();
        let mut session = NativeFirstDeviceSessionV1::locked();
        session
            .roles
            .unlock(&model, model.anchor(), Some(&keys))
            .unwrap();
        assert!(session.roles.manifest().is_some());
        seeded_with_session(local, idle, Session::First(Box::new(session)))
    }

    pub(super) fn seeded_with_session(
        local: &LocalSet,
        idle: Duration,
        session: Session,
    ) -> (NativeLifecycleControllerV1, NativeLifecycleObserverV1) {
        assert_eq!(session.state(), FirstDeviceUnlockStateV1::Unlocked);
        let initial = Observation {
            revision: 0,
            value: NativeLifecycleObservationV1::Active,
        };
        let (sender, observations) = watch::channel(initial);
        let sender = Arc::new(sender);
        let (requests, receiver) = mpsc::channel(1);
        let (status_sender, status) = watch::channel(Status {
            revision: 0,
            epoch: 0,
            state: FirstDeviceUnlockStateV1::Unlocked,
            idle_deadline: None,
        });
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let snapshot_owner = snapshot::Owner::new();
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let snapshot = snapshot_owner.weak();
        let task = local.spawn_local(RetiringOwner::new(
            run_owner(
                session,
                receiver,
                observations.clone(),
                status_sender.clone(),
                idle,
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                snapshot_owner,
            ),
            status_sender,
        ));
        (
            NativeLifecycleControllerV1 {
                requests,
                reply_budget: reply_admission::Budget::default(),
                #[cfg(feature = "native-linux-supervised-carrier-evidence")]
                outbox_coordinator: std::rc::Rc::new(std::cell::Cell::new(false)),
                observations,
                lock_source: Arc::downgrade(&sender),
                status,
                task: Some(task),
                views: views::Subscriptions::new(),
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                snapshot,
                #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
                profile: None,
            },
            NativeLifecycleObserverV1 { sender },
        )
    }

    pub(super) fn enqueue(
        controller: &NativeLifecycleControllerV1,
        command: Command,
    ) -> ReplyReceiver {
        let (reply, receive) =
            reply_channel(&controller.requests, &controller.reply_budget).unwrap();
        assert!(
            controller
                .requests
                .try_send(Request {
                    revision: controller.observations.borrow().revision,
                    epoch: controller.status.borrow().epoch,
                    deadline: Instant::now() + OPERATION_TIMEOUT,
                    command,
                    reply,
                })
                .is_ok()
        );
        receive
    }

    pub(super) async fn begin_pending(
        controller: &NativeLifecycleControllerV1,
    ) -> (ReplyReceiver, Arc<AtomicBool>) {
        let (started, ready) = oneshot::channel();
        let dropped = Arc::new(AtomicBool::new(false));
        let receive = enqueue(
            controller,
            Command::Pending(started, DropFlag(dropped.clone())),
        );
        ready.await.unwrap();
        (receive, dropped)
    }

    async fn assert_cleared(controller: &NativeLifecycleControllerV1) {
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
        assert!(controller.request(Command::AssertCleared).await.is_ok());
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn lock_active_coalescing_cancels_pending_work_and_drops_real_fixture_roles() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, observer) = seeded(&local, Duration::from_secs(10));
                let (response, dropped) = begin_pending(&controller).await;
                observer.observe(NativeLifecycleObservationV1::SessionLocked);
                observer.observe(NativeLifecycleObservationV1::Active);
                assert!(matches!(
                    response.await.unwrap(),
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert!(dropped.load(Ordering::SeqCst));
                assert_cleared(&controller).await;
                controller.shutdown().await;
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn every_deny_observation_revokes_held_roles_and_active_does_not_restore_them() {
        let local = LocalSet::new();
        local
            .run_until(async {
                for value in [
                    NativeLifecycleObservationV1::Unknown,
                    NativeLifecycleObservationV1::SessionLocked,
                    NativeLifecycleObservationV1::SessionInactive,
                    NativeLifecycleObservationV1::Idle,
                    NativeLifecycleObservationV1::Suspending,
                    NativeLifecycleObservationV1::Resumed,
                ] {
                    let (controller, observer) = seeded(&local, Duration::from_secs(10));
                    observer.observe(value);
                    tokio::task::yield_now().await;
                    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                    observer.observe(NativeLifecycleObservationV1::Active);
                    tokio::task::yield_now().await;
                    assert_cleared(&controller).await;
                    controller.shutdown().await;
                }
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn idle_expiry_cancels_pending_and_rejects_preexpiry_queued_work() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, _observer) = seeded(&local, Duration::from_secs(10));
                controller.user_activity().await.unwrap();
                let (response, dropped) = begin_pending(&controller).await;
                let touches = Arc::new(AtomicUsize::new(0));
                let queued = enqueue(&controller, Command::Touch(touches.clone()));
                tokio::time::advance(Duration::from_secs(10)).await;
                assert!(matches!(
                    response.await.unwrap(),
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert!(matches!(
                    queued.await.unwrap(),
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert!(dropped.load(Ordering::SeqCst));
                assert_eq!(touches.load(Ordering::SeqCst), 0);
                assert_cleared(&controller).await;
                assert!(matches!(
                    controller.user_activity().await,
                    Err(NativeLifecycleErrorV1::NotReady)
                ));
                controller.shutdown().await;
            })
            .await;
    }

    #[test]
    fn status_publication_preserves_every_authoritative_field_change() {
        let session = Session::First(Box::new(NativeFirstDeviceSessionV1::locked()));
        let deadline = Instant::now() + Duration::from_secs(10);
        let expected = Status {
            revision: 3,
            epoch: 7,
            state: FirstDeviceUnlockStateV1::Locked,
            idle_deadline: Some(deadline),
        };
        for previous in [
            Status {
                revision: 4,
                ..expected
            },
            Status {
                epoch: 8,
                ..expected
            },
            Status {
                state: FirstDeviceUnlockStateV1::Unlocked,
                ..expected
            },
            Status {
                idle_deadline: Some(deadline + Duration::from_secs(1)),
                ..expected
            },
            Status {
                idle_deadline: None,
                ..expected
            },
        ] {
            let (sender, mut receiver) = watch::channel(previous);
            publish_snapshot(&sender, 3, 7, &session, Some(deadline));
            assert!(receiver.has_changed().unwrap());
            assert!(*receiver.borrow_and_update() == expected);
            publish_snapshot(&sender, 3, 7, &session, Some(deadline));
            assert!(!receiver.has_changed().unwrap());
            publish(&sender, 3, 7, &session, Some(deadline));
            assert!(
                receiver.has_changed().unwrap(),
                "non-read completion still invalidates"
            );
        }
    }

    #[test]
    fn status_publication_retains_coalesced_round_trip_invalidation() {
        let session = Session::First(Box::new(NativeFirstDeviceSessionV1::locked()));
        let initial = Status {
            revision: 3,
            epoch: 7,
            state: FirstDeviceUnlockStateV1::Locked,
            idle_deadline: None,
        };
        let (sender, mut receiver) = watch::channel(initial);
        publish_snapshot(&sender, 4, 7, &session, None);
        publish_snapshot(&sender, 3, 7, &session, None);
        assert!(receiver.has_changed().unwrap());
        assert!(*receiver.borrow_and_update() == initial);
        publish_snapshot(&sender, 3, 7, &session, None);
        assert!(!receiver.has_changed().unwrap());
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn passive_completion_preserves_subscription_and_original_idle_deadline() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, _observer) = seeded(&local, Duration::from_secs(10));
                controller.user_activity().await.unwrap();
                let deadline = controller.status.borrow().idle_deadline;
                let mut subscription = controller.subscribe_state().unwrap();
                assert_eq!(
                    subscription.next().await.unwrap().state(),
                    FirstDeviceUnlockStateV1::Unlocked
                );
                tokio::time::advance(Duration::from_secs(9)).await;
                let touches = Arc::new(AtomicUsize::new(0));
                controller
                    .request(Command::SnapshotTouch(touches.clone()))
                    .await
                    .unwrap();
                assert_eq!(touches.load(Ordering::SeqCst), 1);
                assert_eq!(controller.status.borrow().idle_deadline, deadline);
                {
                    let mut next = std::pin::pin!(subscription.next());
                    assert!(
                        next.as_mut()
                            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                            .is_pending(),
                        "passive completion must not invalidate its own content"
                    );
                }
                tokio::time::advance(Duration::from_secs(1)).await;
                tokio::task::yield_now().await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                assert_eq!(
                    subscription.next().await.unwrap().state(),
                    FirstDeviceUnlockStateV1::Locked
                );
                controller.shutdown().await;
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn activity_renews_idle_but_duplicate_active_observations_do_not() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, observer) = seeded(&local, Duration::from_secs(10));
                controller.user_activity().await.unwrap();
                tokio::time::advance(Duration::from_secs(9)).await;
                controller.user_activity().await.unwrap();
                tokio::time::advance(Duration::from_secs(9)).await;
                observer.observe(NativeLifecycleObservationV1::Active);
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
                tokio::time::advance(Duration::from_secs(1)).await;
                tokio::task::yield_now().await;
                assert_cleared(&controller).await;
                controller.shutdown().await;
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn caller_cancellation_revokes_active_and_queued_work_without_waiting_for_timeout() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let before = Instant::now();
                let (controller, _observer) = seeded(&local, Duration::from_secs(10));
                let (response, dropped) = begin_pending(&controller).await;
                let touches = Arc::new(AtomicUsize::new(0));
                let queued = enqueue(&controller, Command::Touch(touches.clone()));
                drop(response);
                assert!(matches!(
                    queued.await.unwrap(),
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert!(dropped.load(Ordering::SeqCst));
                assert_eq!(touches.load(Ordering::SeqCst), 0);
                assert_eq!(Instant::now(), before);
                assert_cleared(&controller).await;
                controller.shutdown().await;
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn observation_arriving_during_success_poll_cannot_publish_success() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, observer) = seeded(&local, Duration::from_secs(10));
                assert!(matches!(
                    controller
                        .request(Command::RevokeOnComplete(observer.clone()))
                        .await,
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert_cleared(&controller).await;
                controller.shutdown().await;
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn bounded_queue_refuses_overflow_and_stale_revision_never_executes() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, observer) = seeded(&local, Duration::from_secs(10));
                let (response, _) = begin_pending(&controller).await;
                let touches = Arc::new(AtomicUsize::new(0));
                let queued = enqueue(&controller, Command::Touch(touches.clone()));
                assert!(matches!(
                    controller.request(Command::Activity).await,
                    Err(NativeLifecycleErrorV1::Busy)
                ));
                observer.lock();
                assert!(matches!(
                    response.await.unwrap(),
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert!(matches!(
                    queued.await.unwrap(),
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert_eq!(touches.load(Ordering::SeqCst), 0);
                assert_cleared(&controller).await;
                controller.shutdown().await;
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn operation_timeout_cancels_without_an_idle_deadline() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, _observer) = seeded(&local, Duration::from_secs(10));
                let (response, dropped) = begin_pending(&controller).await;
                tokio::time::advance(OPERATION_TIMEOUT).await;
                assert!(matches!(
                    response.await.unwrap(),
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert!(dropped.load(Ordering::SeqCst));
                assert_cleared(&controller).await;
                controller.shutdown().await;
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn source_loss_drop_and_shutdown_cancel_held_work() {
        let local = LocalSet::new();
        local
            .run_until(async {
                for mode in 0..4 {
                    let (controller, observer) = seeded(&local, Duration::from_secs(10));
                    let (response, dropped) = begin_pending(&controller).await;
                    let started = Instant::now();
                    match mode {
                        0 => {
                            observer.observe(NativeLifecycleObservationV1::SourceLost);
                            assert!(matches!(
                                response.await.unwrap(),
                                Err(NativeLifecycleErrorV1::Interrupted)
                            ));
                            assert!(dropped.load(Ordering::SeqCst));
                            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
                            controller.shutdown().await;
                        }
                        1 => {
                            drop(observer);
                            assert!(matches!(
                                response.await.unwrap(),
                                Err(NativeLifecycleErrorV1::Interrupted)
                            ));
                            assert!(dropped.load(Ordering::SeqCst));
                            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
                            controller.shutdown().await;
                        }
                        2 => {
                            drop(controller);
                            assert!(response.await.is_err());
                        }
                        _ => {
                            controller.shutdown().await;
                            assert!(response.await.is_err());
                        }
                    }
                    assert_eq!(Instant::now(), started, "must not wait for a timer");
                    assert!(dropped.load(Ordering::SeqCst));
                }
            })
            .await;
    }

    #[test]
    fn a_completed_poll_at_or_after_either_deadline_is_not_success() {
        let start = Instant::now();
        let end = start + OPERATION_TIMEOUT;
        assert!(before_deadlines(start, end, None));
        assert!(!before_deadlines(end, end, None));
        assert!(!before_deadlines(end + Duration::from_nanos(1), end, None));
        assert!(!before_deadlines(start, end, Some(start)));
        assert!(!before_deadlines(
            start + Duration::from_nanos(1),
            end,
            Some(start)
        ));
    }

    #[test]
    fn observer_revision_exhaustion_is_terminal_and_cannot_be_reset_active() {
        let (sender, _receiver) = watch::channel(Observation {
            revision: u64::MAX,
            value: NativeLifecycleObservationV1::Active,
        });
        let observer = NativeLifecycleObserverV1 {
            sender: Arc::new(sender),
        };
        observer.lock();
        observer.observe(NativeLifecycleObservationV1::Active);
        assert_eq!(
            observer.sender.borrow().value,
            NativeLifecycleObservationV1::SourceLost
        );
    }
}
