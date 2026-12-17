//! Owned experimental encrypted protocol composition, not native GUI admission.
//!
//! Defaults expose no protocol or transport API. The explicit Linux feature
//! joins existing canonical syntax and TLS pipe ownership; it grants no fresh
//! human authentication, profile/resource authority or permission to dispatch.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc = include_str!("../README.md")]

/// Protocol-qualified syntax cannot enable a native or production client.
pub const SECURE_CLIENT_SESSION_RUNTIME_ENABLED: bool = false;

/// Bounded memory ownership cannot enable semantic resources or native dispatch.
pub const SECURE_CLIENT_RESOURCE_RUNTIME_ENABLED: bool = false;

/// Immutable executable bytes cannot authorize execution or native admission.
pub const SECURE_CLIENT_ARTIFACT_RUNTIME_ENABLED: bool = false;

/// Owned child lifetime cannot admit a desktop session or native client.
pub const SECURE_CLIENT_CHILD_RUNTIME_ENABLED: bool = false;

#[cfg(all(target_os = "linux", feature = "linux-display-transcript-v2-evidence"))]
mod display_transcript;
#[cfg(all(target_os = "linux", feature = "linux-display-transcript-v2-evidence"))]
pub use display_transcript::{
    DisplayTranscriptErrorV2, hash_display_offer_v2, hash_display_transcript_v2,
    verify_display_ready_bytes_v2,
};

#[cfg(all(target_os = "linux", feature = "linux-display-exchange-v2-evidence"))]
pub use display_transcript::exchange::{
    DisplayExchangeErrorV2, DisplayExchangeProgressV2, LinuxDisplayExchangeV2,
};

#[cfg(all(
    target_os = "linux",
    any(
        feature = "linux-protocol-owner-evidence",
        feature = "linux-client-artifact-evidence"
    )
))]
extern crate std;

// Fixed labels only, emitted exclusively by the explicit process-test profile.
// Keep the original error and never turn diagnostics into an authority source.
#[cfg(all(target_os = "linux", feature = "linux-core-session-evidence"))]
macro_rules! fixture_guard {
    ($result:expr, $label:literal) => {
        $result.inspect_err(|_| {
            #[cfg(feature = "linux-process-tests")]
            std::eprintln!($label);
        })
    };
}

#[cfg(all(target_os = "linux", feature = "linux-client-artifact-evidence"))]
mod artifact;
#[cfg(all(target_os = "linux", feature = "linux-client-artifact-evidence"))]
pub use artifact::{
    ClientArtifactErrorV1, LinuxClientExecutableV1, MAX_CLIENT_EXECUTABLE_BYTES_V1,
};

#[cfg(all(target_os = "linux", feature = "linux-child-owner-evidence"))]
mod child;
#[cfg(all(target_os = "linux", feature = "linux-child-owner-evidence"))]
pub use child::{ClientChildErrorV1, ClientChildStopV1, LinuxClientChildV1};

#[cfg(all(target_os = "linux", feature = "linux-child-owner-evidence"))]
mod trusted_desktop;
#[cfg(all(target_os = "linux", feature = "linux-child-owner-evidence"))]
pub use trusted_desktop::{TrustedDesktopErrorV1, TrustedDesktopWaylandV1};

#[cfg(all(target_os = "linux", feature = "linux-client-attachment-evidence"))]
mod attachment;
#[cfg(all(
    target_os = "linux",
    feature = "linux-client-attachment-evidence",
    feature = "linux-core-profile-evidence"
))]
pub use attachment::ClientProfileExitV1;
#[cfg(all(target_os = "linux", feature = "linux-client-attachment-evidence"))]
pub use attachment::{
    ClientAttachmentErrorV1, ClientAttachmentProgressV1, LinuxClientAttachmentV1,
};

#[cfg(all(target_os = "linux", feature = "linux-gui-peer-evidence"))]
mod gui_peer;
#[cfg(all(target_os = "linux", feature = "linux-gui-peer-evidence"))]
pub use gui_peer::GuiContentBackingV1;
#[cfg(all(target_os = "linux", feature = "linux-gui-peer-evidence"))]
pub use gui_peer::{
    GuiCommandQueuedV1, GuiPeerErrorV1, GuiPeerProgressV1, GuiPeerSourceBindingV1, LinuxGuiPeerV1,
};
#[cfg(all(target_os = "linux", feature = "linux-gui-peer-evidence"))]
pub use gui_peer::{HistoricalClosureNoticeV1, LinuxClosureNoticeInputV1};

#[cfg(all(target_os = "linux", feature = "linux-protocol-owner-evidence"))]
mod clock;
#[cfg(all(target_os = "linux", feature = "linux-protocol-owner-evidence"))]
mod linux;
#[cfg(all(target_os = "linux", feature = "linux-protocol-owner-evidence"))]
pub use linux::{IncomingProtocolV1, LinuxProtocolOwnerV1, ProtocolErrorV1, ProtocolQueueResultV1};

#[cfg(all(target_os = "linux", feature = "linux-retained-storage-evidence"))]
mod retained;
#[cfg(all(
    target_os = "linux",
    feature = "linux-core-unlock-intent-evidence",
    feature = "linux-client-attachment-evidence"
))]
pub use retained::CoreAuthenticationHostBackingV1;
#[cfg(all(target_os = "linux", feature = "linux-core-unlock-intent-evidence"))]
pub use retained::CoreAuthenticationWorkerLeaseV1;
#[cfg(all(target_os = "linux", feature = "linux-retained-storage-evidence"))]
pub use retained::{
    AttachmentStorageV1, BufferClassV1, RetainedBytesV1, StorageErrorV1, StoragePoolV1,
};

#[cfg(all(target_os = "linux", feature = "linux-request-client-evidence"))]
mod request_client;
#[cfg(all(target_os = "linux", feature = "linux-request-client-evidence"))]
pub use request_client::{
    LinuxRequestClientV1, PeerRequestEventV1, RequestClientCountsV1, RequestClientErrorV1,
    TerminalRetirementV1,
};

#[cfg(all(target_os = "linux", feature = "linux-client-view-evidence"))]
pub use request_client::views::{PeerViewEventV1, ViewControlResultV1};

#[cfg(all(target_os = "linux", feature = "linux-client-view-evidence"))]
pub use request_client::observations::PeerObservationEventV1;

#[cfg(all(target_os = "linux", feature = "linux-core-session-evidence"))]
mod core_session;
#[cfg(all(target_os = "linux", feature = "linux-core-session-evidence"))]
pub use core_session::{CoreClosureNoticeV1, CoreSessionErrorV1, LinuxCoreSessionV1};

#[cfg(all(target_os = "linux", feature = "linux-core-profile-evidence"))]
pub use core_session::{
    CoreLifecycleCaptureV1, CoreLifecycleObservationV1, CoreProfileDetachWorkV1,
    CoreProfileSelectionWorkV1,
};

#[cfg(all(target_os = "linux", feature = "linux-core-unlock-intent-evidence"))]
pub use core_session::CoreUnlockIntentV1;
#[cfg(all(target_os = "linux", feature = "linux-core-unlock-intent-evidence"))]
pub use core_session::{
    CoreDeliveryObservationBindingV1, CoreDeliveryObservationHandoffV1,
    CoreDeliveryObservationWorkV1, CoreDeliverySourceBackingV1,
};

#[cfg(all(target_os = "linux", feature = "linux-core-unlock-intent-evidence"))]
pub use core_session::CoreCompletedUnlockV1;

#[cfg(all(target_os = "linux", feature = "linux-core-unlock-intent-evidence"))]
pub use core_session::{
    CoreRecoveryHandoffV1, CoreRecoveryInputV1, CoreRecoveryOutcomeV1, CoreRecoveryPreviewV1,
    CoreRecoveryWorkV1,
};

#[cfg(all(target_os = "linux", feature = "linux-core-unlock-intent-evidence"))]
pub use core_session::{
    CoreContactAbandonmentConfirmationHandoffV1, CoreContactAbandonmentConfirmationWorkV1,
    CoreContactAbandonmentDataChargeV1, CoreContactAbandonmentOutcomeOutputFenceV1,
    CoreContactAbandonmentOutcomeResourcesV1, CoreContactAbandonmentOutputFenceV1,
    CoreContactAbandonmentPreviewHandoffV1, CoreContactAbandonmentPreviewWorkV1,
    CoreContactAbandonmentResourcesV1, CoreContactAuthenticationBackingV1,
    CoreContactComparisonDataChargeV1, CoreContactComparisonHandoffV1,
    CoreContactComparisonOutputFenceV1, CoreContactComparisonReservationV1,
    CoreContactComparisonWorkV1, CoreContactConfirmationHandoffV1, CoreContactConfirmationWorkV1,
    CoreContactInvitationHandoffV1, CoreContactInvitationWorkV1, CoreContactJournalDataChargeV1,
    CoreContactJournalHandoffV1, CoreContactJournalOutputFenceV1, CoreContactJournalReservationV1,
    CoreContactJournalWorkV1, CoreContactOutcomeOutputFenceV1, CoreContactOutcomeResourcesV1,
    CoreContactPromptBackingV1, CoreConversationListHandoffV1, CoreConversationListOutputFenceV1,
    CoreConversationListReservationV1, CoreConversationListWorkV1, CoreConversationOutputFenceV1,
    CoreConversationResourcesV1, CoreConversationSelectionHandoffV1,
    CoreConversationSelectionWorkV1, CoreMessageDraftDataChargeV1, CoreMessageDraftHandoffV1,
    CoreMessageDraftOutputFenceV1, CoreMessageDraftResourcesV1, CoreMessageDraftWorkV1,
    CoreMessagePageDataChargeV1, CoreMessagePageHandoffV1, CoreMessagePageOutputFenceV1,
    CoreMessagePageReservationV1, CoreMessagePageWorkV1, CoreMessageSendDataChargeV1,
    CoreMessageSendHandoffV1, CoreMessageSendOutcomeOutputFenceV1,
    CoreMessageSendOutcomeResourcesV1, CoreMessageSendPreparationBackingV1, CoreMessageSendWorkV1,
};
