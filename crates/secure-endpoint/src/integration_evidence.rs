//! Evidence-only endpoint/repository integration for the atomic DM boundary.
//!
//! This module is absent from default builds. It compiles only when the
//! `integration-evidence` feature is explicitly enabled and cannot report
//! `LocalDurable` or enable a product endpoint. The explicit native evidence
//! bridge can invoke a trusted asynchronous proxy with sealed bytes; it supplies
//! no carrier worker, network implementation or production enablement.
//! Its DM/ACK/delete and path/Olm frames have registered canonical codecs. Registration
//! does not establish independent interoperability, cryptographic review, native
//! durability, or production readiness; endpoint lifecycle gates remain closed.

#[cfg(all(
    test,
    target_os = "linux",
    any(
        feature = "native-linux-profile-lifecycle-evidence",
        all(
            feature = "native-linux-profile-initialization-evidence",
            feature = "native-linux-client-launcher-evidence"
        )
    )
))]
static NATIVE_PROFILE_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

mod ack_wire;
mod bootstrap_wire;
mod cbor;
mod client_contact;
#[cfg(test)]
mod contact_capacity_fixture;
#[cfg(any(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
mod contact_confirmation_intent;
mod owned_failover;
mod owned_outbox;
pub use owned_outbox::{OutboxDmPageV1, OutboxDmScanV1, OwnedOutboxDmSourceV1};
mod owned_route_issuance;
mod owned_route_issuance_codec;
mod owned_routes;
pub use owned_failover::{OwnedRouteFailoverOutcomeV1, OwnedRouteFailoverRequestV1};
pub use owned_route_issuance::{
    OwnedRouteIssueOutcomeV1, OwnedRouteIssueQueryV1, OwnedRouteIssueRequestV1,
    OwnedRouteIssueStatusV1, PRODUCTION_ROUTE_ISSUANCE_ENABLED, RouteBootstrapV1,
};
mod route_bundle;
mod route_bundle_wire;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub use contact_confirmation_intent::recovery::{
    CONTACT_JOURNAL_PAGE_ENTRIES_V1, ContactAbandonmentCheckV1, ContactJournalCursorV1,
    ContactJournalEntryV1, ContactJournalPageV1, ContactJournalRequestV1,
};
pub use owned_routes::{
    OwnedRouteAcceptRequestV1, OwnedRouteOutcomeV1, OwnedRouteQueryV1,
    PRODUCTION_STORED_ROUTES_ENABLED,
};
mod delete_wire;
pub(crate) mod device_bound_history;
mod dm_wire;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
mod file_export_intent;
#[cfg(all(target_os = "linux", feature = "linux-file-io-evidence"))]
mod file_io_linux;
mod file_package;
mod file_wire;
mod first_device;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod native_ack_admission;
#[cfg(all(
    target_os = "linux",
    any(
        feature = "native-linux-authentication-attempt-evidence",
        feature = "native-linux-authentication-attempt-client-evidence"
    )
))]
mod native_authentication_attempt_common;
#[cfg(all(
    target_os = "linux",
    any(
        feature = "native-linux-authentication-attempt-channel-evidence",
        feature = "native-linux-authentication-attempt-client-evidence"
    )
))]
mod native_authentication_attempt_protocol;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod native_carrier_admission;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod native_contact_admission;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod native_dm_admission;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod native_incoming_admission;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod native_incoming_preparation;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod native_prekey_admission;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod native_projection_admission;
#[cfg(feature = "native-linux-integration-evidence")]
mod native_recovery_target_session;
#[cfg(feature = "native-linux-integration-evidence")]
mod native_role_admission;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod native_route_admission;
mod restored_roles;
#[cfg(all(
    target_os = "linux",
    any(
        feature = "native-linux-authentication-attempt-evidence",
        feature = "native-linux-authentication-attempt-client-evidence"
    )
))]
pub use native_authentication_attempt_common::NativeAuthenticationAttemptErrorV1;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-attempt-client-evidence"
))]
mod native_authentication_attempt_client;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-attempt-client-evidence"
))]
pub use native_authentication_attempt_client::{
    NativeAuthenticationAttemptClientV1, NativeAuthenticationAttemptDebitV1,
    NativeAuthenticationAttemptServiceV1,
};
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-attempt-evidence"
))]
mod native_authentication_attempts;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-attempt-channel-evidence"
))]
pub use native_authentication_attempts::NativeAuthenticationAttemptChannelV1;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-attempt-evidence"
))]
pub use native_authentication_attempts::{
    NativeAuthenticationAttemptLedgerV1, NativeAuthenticationAttemptPeerV1,
};
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-worker-evidence"
))]
mod native_authentication;
#[cfg(all(target_os = "linux", feature = "native-linux-contact-prompt-evidence"))]
mod native_contact_prompt;
#[cfg(all(
    target_os = "linux",
    any(
        feature = "native-linux-authentication-worker-evidence",
        feature = "native-linux-contact-prompt-evidence"
    )
))]
#[path = "integration_evidence/native_authentication/process.rs"]
mod native_prompt_process;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-prompt-evidence"
))]
pub use native_authentication::abandonment::NativeAbandonmentConsentViewV1;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-host-evidence"
))]
pub use native_authentication::ceremony_host::{
    NativeAuthenticationHostEntryV1, NativeAuthenticationHostOutcomeV1,
    NativeAuthenticationHostProgressV1, NativeAuthenticationHostV1,
};
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-creation-ceremony-evidence"
))]
pub use native_authentication::prompt::NativePromptCreationConsentV1;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-prompt-evidence"
))]
pub use native_authentication::prompt::{
    NativeAuthenticationPromptEntryV1, NativeAuthenticationPromptProcessV1,
    NativePromptAbandonmentConsentV1, NativePromptAccountCheckV1,
};
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-host-tests"
))]
pub use native_authentication::prompt::{run_abandonment_peer_fixture, run_host_peer_fixture};
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-authentication-worker-evidence"
))]
pub use native_authentication::{
    NativeAuthenticationBrokerV1, NativeAuthenticationErrorV1, NativeAuthenticationProgressV1,
    NativePasswordAccountCheckV1, run_native_authentication_worker_v1,
};
#[cfg(all(target_os = "linux", feature = "native-linux-contact-prompt-evidence"))]
pub use native_contact_prompt::{
    NativeContactComparisonCheckV1, NativeContactPromptEntryV1, NativeContactPromptErrorV1,
    NativeContactPromptProcessV1, NativeContactPromptProgressV1, NativeContactPromptViewV1,
};
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-creation-ceremony-evidence"
))]
pub use native_profile_configuration::NativeProfileCreationAdmissionV1;
#[cfg(all(target_os = "linux", feature = "native-linux-pam-transaction-evidence"))]
mod native_pam;
#[cfg(all(target_os = "linux", feature = "native-linux-pam-transaction-evidence"))]
pub use native_pam::{NativePamCancellationV1, NativePamTransactionErrorV1, NativePamWorkerV1};
#[cfg(all(target_os = "linux", feature = "native-linux-pam-policy-evidence"))]
mod native_pam_policy;
#[cfg(all(target_os = "linux", feature = "native-linux-pam-policy-evidence"))]
pub use native_pam_policy::{NativePamPolicyErrorV1, NativePamPolicySnapshotV1};
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-initialization-evidence",
    feature = "native-linux-client-launcher-evidence"
))]
mod native_profile_configuration;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-initialization-evidence",
    feature = "native-linux-client-launcher-evidence"
))]
pub use native_profile_configuration::{
    NativeProfileConfigurationErrorV1, NativeProfileConfigurationOperationV1,
    NativeProfileConfigurationV1, NativeProfileCreationConsentViewV1,
    NativeProfileCreationIntentV1,
};
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
mod client_conversation;
#[cfg(all(
    target_os = "linux",
    any(test, feature = "native-linux-client-session-evidence")
))]
mod client_conversation_view;
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
mod client_message_draft;
#[cfg(all(
    target_os = "linux",
    any(test, feature = "native-linux-client-session-evidence")
))]
mod client_message_view;
#[cfg(feature = "native-linux-integration-evidence")]
mod contact_revocation;
#[cfg(test)]
mod hpke_interop;
mod incoming_ack_context;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
mod managed_carrier;
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
mod message_page;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
mod native_file_import;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod native_file_package;
#[cfg(test)]
mod olm_interop;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
mod owned_carrier_dispatch;
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
mod owned_contact;
#[cfg(feature = "native-linux-integration-evidence")]
pub use contact_revocation::{
    CONTACT_REVOCATION_RECEIPT_BYTES_V1, MAX_CONTACT_REVOCATION_NOTICE_BYTES_V1,
    MAX_CONTACT_REVOCATION_NOTICE_BYTES_V2,
};
mod owned_dm;
mod owned_incoming_ack;
mod owned_prekeys;
mod owned_receive;
mod owned_received_ack;
#[cfg(feature = "native-linux-integration-evidence")]
mod owned_revocation_outbox;
#[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
mod owned_revocation_path;
#[cfg(feature = "native-linux-integration-evidence")]
pub use owned_revocation_outbox::PendingRevocationV1;
#[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
pub use owned_revocation_path::{
    ContactRevocationPathRequestV1, ContactRevocationPathResultV1, ContactRevocationPathV1,
    MAX_REVOCATION_PATHS_PER_DEVICE, MAX_REVOCATION_RETRY_PATHS, REVOCATION_PATH_NOTICE_FRAMES,
};
#[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
mod native_private_revocation_transport;
#[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
pub use native_private_revocation_transport::NativePrivateRevocationPathV1;
mod recovery_delete;
#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
mod recovery_faults;
mod retained_inner;
mod sent_ack_context;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
mod supervised_carrier;
mod transport_wire;

pub use ack_wire::*;
pub use bootstrap_wire::*;
pub use cbor::{EndpointWireError, EndpointWireErrorCode};
pub use client_contact::{ClientContactCandidateV1, ClientContactComparisonV1};
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
pub use client_conversation::{
    ClientConversationListCursorV1, ClientConversationListRequestV1, ClientConversationListV1,
    ClientConversationV1, MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1,
    MAX_CLIENT_CONVERSATION_ITEMS_V1,
};
#[cfg(all(
    target_os = "linux",
    any(test, feature = "native-linux-client-session-evidence")
))]
pub use client_conversation_view::ClientConversationViewV1;
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
pub use client_message_draft::{ClientMessageDraftRequestV1, ClientMessageDraftV1};
mod client_dm_commit_evidence;
pub use client_dm_commit_evidence::ClientDmCommitEvidenceV1;
pub use route_bundle::*;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-core-unlock-composition-evidence"
))]
mod client_catalogue_resources;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-core-unlock-composition-evidence"
))]
pub use client_catalogue_resources::{ClientCatalogueReservationV1, ClientCatalogueResourcesV1};
#[cfg(all(
    target_os = "linux",
    any(test, feature = "native-linux-client-session-evidence")
))]
pub use client_message_view::ClientMessageViewV1;
pub use delete_wire::*;
pub use device_bound_history::{read_pinned_contact_history_v2, retain_pinned_contact_history_v2};
pub use dm_wire::{
    CanonicalDmTextV1, DmTextDecodeLimits, DmTextWireError, DmTextWireErrorCode, EncodedDmTextV1,
    MAX_DM_TEXT_EVENT_BYTES_V1, decode_canonical_dm_text_v1, encode_canonical_dm_text_v1,
};
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
pub use file_export_intent::{PRODUCTION_PERSISTENT_FILE_EXPORT_ENABLED, PreparedFileExportV1};
#[cfg(all(target_os = "linux", feature = "native-linux-file-io-evidence"))]
pub use file_io_linux::asynchronous::{
    FilePackageIoCleanupStateV1, FilePackageIoCleanupV1, FilePackageIoOutcomeV1,
    FilePackageIoRequestV1, ManagedFilePackageIoV1, PRODUCTION_MANAGED_FILE_IO_ENABLED,
};
#[cfg(all(target_os = "linux", feature = "linux-file-io-evidence"))]
pub use file_io_linux::*;
pub use file_package::*;
pub use file_wire::*;
#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
use first_device::ConfirmedAbandonment;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
use first_device::ConfirmedContact;
pub use first_device::*;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
use first_device::{PreparedSend, SendOrigin, SendSource};
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
pub use managed_carrier::{
    ManagedCarrierCleanupStateV1, ManagedCarrierCleanupV1, ManagedCarrierProxyV1,
};
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
pub use message_page::{
    MAX_MESSAGE_PAGE_BYTES_V1, MAX_MESSAGE_PAGE_ITEMS_V1, MAX_MESSAGE_PAGE_SCAN_V1,
    MessagePageCursorV1, MessagePageRequestV1, MessagePageV1, StoredMessageV1,
};
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub use native_file_package::{
    NativeFilePackageOpenRequestV1, PRODUCTION_NATIVE_FILE_PACKAGE_ENABLED,
};
#[cfg(feature = "native-linux-integration-evidence")]
pub use native_recovery_target_session::NativeRecoveryTargetSessionV2;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub use owned_carrier_dispatch::{
    OwnedCarrierIntentV1, OwnedCarrierStateV1, TrustedCarrierCallV1, TrustedCarrierProxyV1,
};
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
pub use owned_contact::{OwnedContactPinOutcomeV1, OwnedContactPinRequestV1};
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
pub use owned_dm::{CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1, ClientStoredDraftSendV1};
pub use owned_dm::{OwnedDmRequestV1, PRODUCTION_OWNED_DM_ENABLED};
pub use owned_incoming_ack::{
    OwnedIncomingAckOutcomeV1, OwnedIncomingAckRequestV1, PRODUCTION_OWNED_INCOMING_ACK_ENABLED,
};
pub use owned_prekeys::{
    MAX_OUTSTANDING_OWNED_PREKEYS_V1, OwnedPrekeyInventoryV1, OwnedPrekeyIssueOutcomeV1,
    OwnedPrekeyIssueRequestV1, PRODUCTION_OWNED_PREKEY_ISSUANCE_ENABLED,
};
pub use owned_receive::{
    OwnedIncomingOutcomeV1, OwnedIncomingRequestV1, PRODUCTION_OWNED_INCOMING_ENABLED,
};
pub use owned_received_ack::{
    OwnedReceivedAckOutcomeV1, OwnedReceivedAckRequestV1, PRODUCTION_OWNED_RECEIVED_ACK_ENABLED,
};
pub use recovery_delete::*;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
pub use supervised_carrier::SupervisedCarrierProxyV1;
pub use transport_wire::*;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};

use aes_gcm_siv::{
    Aes256GcmSiv,
    aead::{Aead, KeyInit, Payload, array::Array},
};
use hpke::{Deserializable, OpModeS, Serializable, kem::Kem as KemTrait, single_shot_seal};
use sha2::{Digest, Sha256};
use vodozemac::{
    Curve25519PublicKey,
    olm::{Account, Session, SessionConfig, SessionPickle},
};
use wobbegong_carrier_api::{
    DurableOperationId as CarrierOperationId, ExactCiphertext, Expiry,
    OpaqueRouteHandle as CarrierRouteHandle, SealedSubmission,
};
use wobbegong_secure_identity::{
    AuthorizedDeviceBinding, DeviceId, DeviceManifest, IdentityRoot, ManifestHash,
    authorize_recipient_device, verify_device_authorization,
};
use wobbegong_secure_repository::{
    AttemptNonce, ContractCommit, DeliveryAttempt, EncryptedContentRecord, EventCommitIntent,
    EventCommitRecord, OpaqueStateHandle, OutboxIntent, RatchetAdvance, RepositoryContractModel,
    RepositoryError, RepositoryMutation, RepositoryTransaction, SealedState, StateAeadNonce,
    StoreAnchor,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};
use zeroize::Zeroizing;

use crate::{
    ConversationId, DmTextEventV1, EndpointError, EventId, ExpiryBucket, MAX_RECIPIENT_DEVICES,
    MAX_SEALED_DELIVERY_BYTES, MAX_TEXT_BODY_BYTES, RecipientRoute, RouteDirection,
};

/// The atomic integration fixture is available only under an explicit feature.
pub const ATOMIC_DM_INTEGRATION_EVIDENCE_AVAILABLE: bool = true;
/// Evidence preparation is not a promoted product endpoint.
pub const PRODUCTION_ATOMIC_DM_PREPARE_ENABLED: bool = false;
/// A reference-model commit must never be reported as `LocalDurable`.
pub const LOCAL_DURABILITY_REPORTING_ENABLED: bool = false;
/// Production sending remains closed, including when native proxy evidence is built.
pub const PRODUCTION_REMOTE_SEND_ENABLED: bool = false;

/// Applies registered schema-23 path framing and the canonical carrier
/// envelope solely for cross-layer byte-bound testing.
///
/// The input is opaque and is not parsed as a recovery object. This helper does
/// not establish HPKE interoperability, enable a carrier, or authorize a send.
///
/// # Errors
///
/// Returns a bounded route/envelope error when the opaque inner bytes cannot fit.
pub fn prepare_path_envelope_for_bounds_evidence(
    opaque_route_inner: &[u8],
) -> Result<Vec<u8>, EndpointError> {
    let (_private, public) = RouteKem::gen_keypair();
    let recipient_prekey = public
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| EndpointError::InvalidRoute)?;
    let route = RecipientRoute::from_parts(
        DeviceId::from_bytes([0x31; 32]),
        recipient_prekey,
        u64::MAX,
        RouteDirection::Outbound,
        crate::OpaqueRouteHandle::from_bytes([0x32; 32]),
        crate::Lane::Standard,
        ExpiryBucket::new(u64::MAX)?,
    )?;
    let operation_id = CarrierOperationId::from_opaque_bytes([0x33; 32])
        .map_err(|_| EndpointError::CanonicalEnvelopeFailure)?;
    let path_ciphertext = wrap_route(operation_id, &route, opaque_route_inner)?;
    let envelope = CarrierEnvelopeV1::new(
        WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
        route.lane,
        route.expiry.get(),
        route.route_handle.to_bytes(),
        path_ciphertext,
    )
    .map_err(|_| EndpointError::EnvelopeBounds)?;
    encode_v1(&envelope)
        .map(wobbegong_secure_wire::CanonicalEnvelope::into_bytes)
        .map_err(|_| EndpointError::EnvelopeBounds)
}

const DM_TEXT_SCHEMA_ID: u64 = 10;
const OLM_ENDPOINT_PROFILE_ID: u64 = 2;
const DM_AUTHORIZATION_DOMAIN: &[u8] = b"wobbegong.secure-v1.dm-text-authorization\0";
const ROUTE_INFO_DOMAIN: &[u8] = b"wobbegong.secure-v1.route-info\0";
const ROUTE_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.route-aad\0";
const CONTENT_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.content-aes256-gcm-siv\0";
const CONTENT_KEY_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.content-key-aes256-gcm-siv\0";
const RATCHET_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.ratchet-state-aes256-gcm-siv\0";
const RATCHET_PLAINTEXT_MAGIC: &[u8; 8] = b"WBGDMR01";
const CONTENT_MATERIAL_MAGIC: &[u8; 8] = b"WBGCMK01";
const PREKEY_CLAIM_DOMAIN: &[u8] = b"wobbegong.secure-v1.prekey-claim\0";
const PREKEY_AUTHORIZATION_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.olm-one-time-prekey-authorization\0";
const EVENT_REPLAY_DOMAIN: &[u8] = b"wobbegong.secure-v1.dm-event-replay\0";
const EVENT_REQUEST_DOMAIN: &[u8] = b"wobbegong.secure-v1.dm-event-request\0";
const ROUTE_PROFILE_ID: u16 = 1;
const ROUTE_KEM_ID_X25519_HKDF_SHA256: u16 = 0x0020;
const ROUTE_KDF_ID_HKDF_SHA256: u16 = 0x0001;
const ROUTE_AEAD_ID_AES_128_GCM: u16 = 0x0001;
const SEALED_VALUE_VERSION: u8 = 1;
const AEAD_NONCE_BYTES: usize = 12;
const AEAD_TAG_BYTES: usize = 16;

type RouteKem = hpke::kem::X25519HkdfSha256;
type RouteKdf = hpke::kdf::HkdfSha256;
type RouteAead = hpke::aead::AesGcm128;

/// Three independent storage-protection keys supplied by the secure-storage boundary.
///
/// This borrowing type deliberately implements neither `Debug` nor `Clone`.
pub struct EvidenceStorageKeys<'a> {
    pickle: &'a [u8; 32],
    ratchet: &'a [u8; 32],
    content_wrap: &'a [u8; 32],
}

impl<'a> EvidenceStorageKeys<'a> {
    /// Binds three role-separated nonzero keys for one evidence operation.
    ///
    /// # Errors
    ///
    /// Rejects any all-zero key or reuse of one key across roles.
    pub fn new(
        olm_pickle_key: &'a [u8; 32],
        ratchet_state_key: &'a [u8; 32],
        content_key_wrapping_key: &'a [u8; 32],
    ) -> Result<Self, EndpointError> {
        if *olm_pickle_key == [0; 32]
            || *ratchet_state_key == [0; 32]
            || *content_key_wrapping_key == [0; 32]
            || olm_pickle_key == ratchet_state_key
            || olm_pickle_key == content_key_wrapping_key
            || ratchet_state_key == content_key_wrapping_key
        {
            return Err(EndpointError::InvalidStorageKey);
        }
        Ok(Self {
            pickle: olm_pickle_key,
            ratchet: ratchet_state_key,
            content_wrap: content_key_wrapping_key,
        })
    }
}

/// Borrowed local Olm account and its current authenticated device manifest.
///
/// This type deliberately implements neither `Debug` nor `Clone`.
pub struct EvidenceSenderAccount<'a> {
    account: &'a Account,
    manifest: &'a DeviceManifest,
    device: DeviceId,
}

impl<'a> EvidenceSenderAccount<'a> {
    /// Groups the three sender-account binding inputs without validating them.
    #[must_use]
    pub const fn new(account: &'a Account, manifest: &'a DeviceManifest, device: DeviceId) -> Self {
        Self {
            account,
            manifest,
            device,
        }
    }
}

/// Borrowed active recipient device and its route-key binding.
///
/// This type contains public authenticated material but omits `Debug` to keep
/// route keys out of generic diagnostics.
pub struct EvidenceRecipientBinding<'a> {
    manifest: &'a DeviceManifest,
    device: DeviceId,
    route_prekey: [u8; 32],
}

impl<'a> EvidenceRecipientBinding<'a> {
    /// Groups recipient binding inputs; endpoint operations authenticate them.
    #[must_use]
    pub const fn new(
        manifest: &'a DeviceManifest,
        device: DeviceId,
        route_prekey: [u8; 32],
    ) -> Self {
        Self {
            manifest,
            device,
            route_prekey,
        }
    }
}

/// Borrowed inputs for one atomic DM evidence transaction.
///
/// The request deliberately implements neither `Debug` nor `Clone` because it
/// borrows plaintext and storage-key material.
pub struct AtomicDmEvidenceRequest<'a> {
    expected_anchor: StoreAnchor,
    current_expiry_bucket: ExpiryBucket,
    author_manifest: &'a DeviceManifest,
    recipient_manifest: &'a DeviceManifest,
    event: &'a DmTextEventV1,
    recipients: &'a [RecipientRoute],
    keys: &'a EvidenceStorageKeys<'a>,
    recovery_retention_bucket: Option<u64>,
}

impl<'a> AtomicDmEvidenceRequest<'a> {
    /// Binds every authorization, current expiry bucket, and CAS input used by
    /// one preparation.
    #[must_use]
    pub const fn new(
        expected_anchor: StoreAnchor,
        current_expiry_bucket: ExpiryBucket,
        author_manifest: &'a DeviceManifest,
        recipient_manifest: &'a DeviceManifest,
        event: &'a DmTextEventV1,
        recipients: &'a [RecipientRoute],
        keys: &'a EvidenceStorageKeys<'a>,
    ) -> Self {
        Self {
            expected_anchor,
            current_expiry_bucket,
            author_manifest,
            recipient_manifest,
            event,
            recipients,
            keys,
            recovery_retention_bucket: None,
        }
    }

    /// Binds a nonzero retained-receipt bucket so encrypted content and its
    /// recovery-catalog entry enter the same generation-CAS transaction.
    ///
    /// # Errors
    ///
    /// Rejects the reserved zero bucket.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_recovery_retention(
        expected_anchor: StoreAnchor,
        current_expiry_bucket: ExpiryBucket,
        author_manifest: &'a DeviceManifest,
        recipient_manifest: &'a DeviceManifest,
        event: &'a DmTextEventV1,
        recipients: &'a [RecipientRoute],
        keys: &'a EvidenceStorageKeys<'a>,
        retained_receipt_bucket: u64,
    ) -> Result<Self, EndpointError> {
        if retained_receipt_bucket == 0 {
            return Err(EndpointError::RecoveryBounds);
        }
        Ok(Self {
            expected_anchor,
            current_expiry_bucket,
            author_manifest,
            recipient_manifest,
            event,
            recipients,
            keys,
            recovery_retention_bucket: Some(retained_receipt_bucket),
        })
    }
}

/// A device-authorized Olm one-time prekey bundle for evidence session setup.
///
/// The constructor validates bounds only. Session setup re-verifies the
/// signature and every manifest binding before using the key.
#[derive(Clone, PartialEq, Eq)]
pub struct OlmOneTimePrekeyBundleV1 {
    recipient_identity: IdentityRoot,
    recipient_device: DeviceId,
    manifest_generation: u64,
    manifest_hash: ManifestHash,
    olm_identity_key: [u8; 32],
    one_time_key: [u8; 32],
    expiry: ExpiryBucket,
    authorization_signature: [u8; 64],
}

impl OlmOneTimePrekeyBundleV1 {
    /// Constructs a signed but not yet authenticated one-time prekey bundle.
    ///
    /// # Errors
    ///
    /// Rejects a zero generation, key, manifest hash, or signature.
    #[allow(clippy::too_many_arguments)]
    pub fn from_signed_parts(
        recipient_identity: IdentityRoot,
        recipient_device: DeviceId,
        manifest_generation: u64,
        manifest_hash: ManifestHash,
        olm_identity_key: [u8; 32],
        one_time_key: [u8; 32],
        expiry: ExpiryBucket,
        authorization_signature: [u8; 64],
    ) -> Result<Self, EndpointError> {
        if manifest_generation == 0
            || manifest_hash.to_bytes() == [0; 32]
            || olm_identity_key == [0; 32]
            || one_time_key == [0; 32]
            || authorization_signature == [0; 64]
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(Self {
            recipient_identity,
            recipient_device,
            manifest_generation,
            manifest_hash,
            olm_identity_key,
            one_time_key,
            expiry,
            authorization_signature,
        })
    }
}

impl Debug for OlmOneTimePrekeyBundleV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OlmOneTimePrekeyBundleV1")
            .field("recipient_identity", &self.recipient_identity)
            .field("recipient_device", &self.recipient_device)
            .field("manifest_generation", &self.manifest_generation)
            .field("manifest_hash", &self.manifest_hash)
            .field("olm_identity_key", &"[REDACTED]")
            .field("one_time_key", &"[REDACTED]")
            .field("expiry", &self.expiry)
            .field("authorization_signature", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy)]
struct SenderBinding {
    identity_root: IdentityRoot,
    device_id: DeviceId,
    olm_identity_key: [u8; 32],
    olm_fingerprint_key: [u8; 32],
    manifest_generation: u64,
    manifest_hash: ManifestHash,
}

struct PairwiseSessionRecord {
    recipient_identity: IdentityRoot,
    recipient_device: DeviceId,
    recipient_olm_identity_key: [u8; 32],
    prekey_expiry: ExpiryBucket,
    ratchet_handle: OpaqueStateHandle,
    prekey_claim: OpaqueStateHandle,
    version: u64,
    manifest_generation: u64,
    manifest_hash: ManifestHash,
    session: Session,
}

// Fixed internal lifetime policy. Owned-role callers restore from the committed
// sealed store and never install these temporary sessions into a live endpoint.
#[derive(Clone, Copy)]
enum SessionRetention {
    InstallAfterCommit,
    SealedOnly,
}

/// An evidence-only endpoint whose session state can advance only after CAS commit.
///
/// It has no carrier, receive loop, product constructor, or `Debug`/`Clone`
/// implementation.
#[derive(Default)]
pub struct AtomicDmEvidenceEndpoint {
    sender: Option<SenderBinding>,
    sessions: BTreeMap<DeviceId, PairwiseSessionRecord>,
}

impl AtomicDmEvidenceEndpoint {
    /// Creates an empty evidence endpoint. This does not enable a product endpoint.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates and binds one outbound Olm session to an active recipient credential.
    ///
    /// The device-signed recipient one-time key is consumed in the same
    /// repository transaction as the session's first ratchet advance, never at
    /// carrier handoff.
    ///
    /// # Errors
    ///
    /// Fails closed for an unauthorized or expired sender/prekey binding,
    /// duplicate device, entropy failure, or Vodozemac session-creation
    /// failure.
    pub fn insert_new_outbound_session(
        &mut self,
        sender: &EvidenceSenderAccount<'_>,
        recipient: &EvidenceRecipientBinding<'_>,
        prekey_bundle: &OlmOneTimePrekeyBundleV1,
        current_expiry_bucket: ExpiryBucket,
    ) -> Result<OpaqueStateHandle, EndpointError> {
        let recipient_device = recipient.device;
        if self.sessions.contains_key(&recipient_device) {
            return Err(EndpointError::InvalidSessionState);
        }
        let sender_binding =
            validate_sender_account(sender.account, sender.manifest, sender.device)?;
        if let Some(retained) = self.sender {
            require_same_sender(retained, sender_binding)?;
            if retained.manifest_generation != sender_binding.manifest_generation
                || retained.manifest_hash != sender_binding.manifest_hash
            {
                return Err(EndpointError::AuthorizationRollback);
            }
        }
        let record = recipient
            .manifest
            .device(recipient_device)
            .ok_or(EndpointError::AuthorizationRejected)?;
        let recipient_olm_identity_key = record.credential().keys().olm_curve25519();
        let binding = authorize_recipient_device(
            recipient.manifest,
            recipient_device,
            recipient_olm_identity_key,
            recipient.route_prekey,
        )
        .map_err(|_| EndpointError::AuthorizationRejected)?;
        validate_prekey_bundle(recipient.manifest, prekey_bundle, binding)?;
        if prekey_bundle.expiry <= current_expiry_bucket {
            return Err(EndpointError::InvalidExpiry);
        }
        let session = sender
            .account
            .create_outbound_session(
                SessionConfig::version_1(),
                Curve25519PublicKey::from_bytes(recipient_olm_identity_key),
                Curve25519PublicKey::from_bytes(prekey_bundle.one_time_key),
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
        let ratchet_handle = opaque_state_handle()?;
        let prekey_claim = prekey_claim(
            binding.identity_root(),
            recipient_device,
            recipient_olm_identity_key,
            prekey_bundle.one_time_key,
        )?;
        self.sender = Some(sender_binding);
        self.sessions.insert(
            recipient_device,
            PairwiseSessionRecord {
                recipient_identity: binding.identity_root(),
                recipient_device,
                recipient_olm_identity_key,
                prekey_expiry: prekey_bundle.expiry,
                ratchet_handle,
                prekey_claim,
                version: 0,
                manifest_generation: binding.manifest_generation(),
                manifest_hash: binding.manifest_hash(),
                session,
            },
        );
        Ok(ratchet_handle)
    }

    /// Restores one exact committed ratchet snapshot into a fresh evidence endpoint.
    ///
    /// # Errors
    ///
    /// Rejects malformed or unauthentic state, version mismatch, duplicate
    /// device, manifest rollback/fork, revocation, or role-key mismatch.
    pub fn restore_committed_session(
        &mut self,
        repository: &RepositoryContractModel,
        authenticated_anchor: StoreAnchor,
        sender: &EvidenceSenderAccount<'_>,
        recipient: &EvidenceRecipientBinding<'_>,
        ratchet_handle: OpaqueStateHandle,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<DeviceId, EndpointError> {
        repository
            .verify_anchor(authenticated_anchor)
            .map_err(|_| EndpointError::RepositoryCommitFailure)?;
        let expected_version = repository
            .ratchet_version(ratchet_handle)
            .ok_or(EndpointError::InvalidSessionState)?;
        let sealed_state = repository
            .ratchet_state(ratchet_handle)
            .ok_or(EndpointError::InvalidSessionState)?;
        let ratchet_nonce = sealed_value_nonce(sealed_state)?;
        let restored = open_ratchet_state(ratchet_handle, sealed_state, keys)?;
        if restored.version != expected_version || self.sessions.contains_key(&restored.device_id) {
            return Err(EndpointError::InvalidSessionState);
        }
        if !repository.ratchet_claims_coupled(ratchet_handle, restored.prekey_claim, ratchet_nonce)
        {
            return Err(EndpointError::InvalidSessionState);
        }
        let current_sender =
            validate_sender_account(sender.account, sender.manifest, sender.device)?;
        if restored.sender_identity != current_sender.identity_root
            || restored.sender_device != current_sender.device_id
            || restored.sender_olm_identity_key != current_sender.olm_identity_key
            || restored.sender_olm_fingerprint_key != current_sender.olm_fingerprint_key
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        check_manifest_progress(
            restored.sender_manifest_generation,
            restored.sender_manifest_hash,
            current_sender.manifest_generation,
            current_sender.manifest_hash,
            sender.manifest.predecessor(),
        )?;
        if let Some(retained) = self.sender {
            require_same_sender(retained, current_sender)?;
        }
        let binding = authorize_recipient_device(
            recipient.manifest,
            restored.device_id,
            restored.recipient_olm_identity_key,
            recipient.route_prekey,
        )
        .map_err(|_| EndpointError::AuthorizationRejected)?;
        if restored.device_id != recipient.device
            || restored.recipient_identity != binding.identity_root()
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        check_manifest_progress(
            restored.manifest_generation,
            restored.manifest_hash,
            binding.manifest_generation(),
            binding.manifest_hash(),
            recipient.manifest.predecessor(),
        )?;
        let device_id = restored.device_id;
        self.sender = Some(current_sender);
        self.sessions.insert(
            device_id,
            PairwiseSessionRecord {
                recipient_identity: restored.recipient_identity,
                recipient_device: device_id,
                recipient_olm_identity_key: restored.recipient_olm_identity_key,
                prekey_expiry: restored.prekey_expiry,
                ratchet_handle,
                prekey_claim: restored.prekey_claim,
                version: restored.version,
                manifest_generation: restored.manifest_generation,
                manifest_hash: restored.manifest_hash,
                session: restored.session,
            },
        );
        Ok(device_id)
    }

    /// Prepares and atomically commits one DM fanout into the reference repository.
    ///
    /// The logical event is encoded once. A staged clone of each Olm session is
    /// advanced independently. Event content, wrapped content key, ratchet
    /// snapshots, prekey claims, exact outer bytes, operation IDs, nonces,
    /// outbox intents, and the ambiguity-recovery result index enter one
    /// generation-CAS transaction. Live sessions are swapped only after that
    /// transaction succeeds. An exact repeated request returns its retained
    /// result without creating ciphertext or advancing a ratchet.
    ///
    /// # Errors
    ///
    /// Any authorization, bounds, crypto, canonical-wire, entropy, or
    /// repository failure leaves every live endpoint session unchanged.
    pub fn prepare_and_commit_dm(
        &mut self,
        repository: &mut RepositoryContractModel,
        request: &AtomicDmEvidenceRequest<'_>,
    ) -> Result<AtomicDmEvidenceCommit, EndpointError> {
        let prepared = match self.prepare_atomic_dm(repository, request)? {
            PreparedDmOutcome::Retained(commit) => return Ok(commit),
            PreparedDmOutcome::New(prepared) => *prepared,
        };
        let PreparedAtomicDm {
            current_sender,
            content_handle,
            canonical_event_digest,
            staged_sessions,
            submissions,
            transaction,
            ..
        } = prepared;
        let commit = repository
            .transact(transaction)
            .map_err(map_repository_error)?;
        self.install_prepared_sessions(current_sender, staged_sessions);
        Ok(AtomicDmEvidenceCommit {
            commit,
            content_handle,
            canonical_event_digest,
            submissions,
        })
    }

    /// Prepares and commits one DM through the Linux SQLCipher/Secret Service
    /// evidence backend while preserving its bounded native error code.
    ///
    /// The method exists only behind the nondefault native evidence feature.
    /// It still cannot report `LocalDurable`, open a carrier, or enable product
    /// unlock. Live sessions change only after the external anchor is finalized.
    ///
    /// # Errors
    ///
    /// Endpoint failures and native storage failures remain separately typed;
    /// an ambiguous native commit fences the repository and leaves live sessions
    /// unchanged until the caller drops and reopens it.
    #[cfg(feature = "native-linux-integration-evidence")]
    pub async fn prepare_and_commit_dm_native(
        &mut self,
        repository: &mut wobbegong_secure_repository_linux::LinuxEncryptedRepository,
        request: &AtomicDmEvidenceRequest<'_>,
    ) -> Result<AtomicDmEvidenceCommit, NativeAtomicDmEvidenceError> {
        let expected = repository.anchor();
        if expected.as_store_anchor() != request.expected_anchor {
            return Err(NativeAtomicDmEvidenceError::Endpoint(
                EndpointError::RepositoryCommitFailure,
            ));
        }
        let outcome = {
            let model = repository
                .contract_model()
                .map_err(NativeAtomicDmEvidenceError::Storage)?;
            self.prepare_atomic_dm(model, request)
                .map_err(NativeAtomicDmEvidenceError::Endpoint)?
        };
        let prepared = match outcome {
            PreparedDmOutcome::Retained(commit) => return Ok(commit),
            PreparedDmOutcome::New(prepared) => *prepared,
        };
        let PreparedAtomicDm {
            current_sender,
            content_handle,
            canonical_event_digest,
            staged_sessions,
            submissions,
            transaction,
        } = prepared;
        let evidence = repository
            .commit_transaction(expected, transaction)
            .await
            .map_err(NativeAtomicDmEvidenceError::Storage)?;
        self.install_prepared_sessions(current_sender, staged_sessions);
        Ok(AtomicDmEvidenceCommit {
            commit: evidence.contract_commit(),
            content_handle,
            canonical_event_digest,
            submissions,
        })
    }

    fn prepare_atomic_dm(
        &self,
        repository: &RepositoryContractModel,
        request: &AtomicDmEvidenceRequest<'_>,
    ) -> Result<PreparedDmOutcome, EndpointError> {
        self.prepare_atomic_dm_retaining(repository, request, SessionRetention::InstallAfterCommit)
    }

    fn prepare_sealed_atomic_dm(
        &self,
        repository: &RepositoryContractModel,
        request: &AtomicDmEvidenceRequest<'_>,
    ) -> Result<PreparedDmOutcome, EndpointError> {
        self.prepare_atomic_dm_retaining(repository, request, SessionRetention::SealedOnly)
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_atomic_dm_retaining(
        &self,
        repository: &RepositoryContractModel,
        request: &AtomicDmEvidenceRequest<'_>,
        retention: SessionRetention,
    ) -> Result<PreparedDmOutcome, EndpointError> {
        repository
            .verify_anchor(request.expected_anchor)
            .map_err(|_| EndpointError::RepositoryCommitFailure)?;
        let retained_sender = self.sender.ok_or(EndpointError::InvalidSessionState)?;
        let current_sender =
            validate_author_event(retained_sender, request.author_manifest, request.event)?;
        validate_recipient_set(request.recipient_manifest, request.recipients)?;
        let canonical_event = Zeroizing::new(encode_dm_text_event(request.event));
        if canonical_event.len() > MAX_TEXT_BODY_BYTES + 512 {
            return Err(EndpointError::EnvelopeBounds);
        }
        let replay_claim = event_replay_claim(request.event)?;
        let canonical_event_digest: [u8; 32] = Sha256::digest(canonical_event.as_slice()).into();
        let request_digest = event_request_digest(
            canonical_event.as_slice(),
            request.recipients,
            request.recovery_retention_bucket,
        );
        if let Some(retained) = repository.event_commit(replay_claim) {
            // Preserve the existing exact-request replay refusal before opening
            // additive recipient authority. Neither check may release a retry.
            let outcome = retained_event_commit(
                repository,
                retained,
                request_digest,
                canonical_event_digest,
            )?;
            sent_ack_context::verify_retry(
                repository,
                request,
                replay_claim,
                canonical_event_digest,
            )?;
            return Ok(PreparedDmOutcome::Retained(outcome));
        }

        let prepared_content = prepare_content(
            replay_claim,
            canonical_event.as_slice(),
            request.recovery_retention_bucket.is_some(),
            request.keys,
        )?;
        let content_handle = prepared_content.handle;
        let mut mutations = prepared_content.mutations;
        // One bounded allocation before fanout. Vec growth otherwise retains
        // spare slots for the large mutation enum, independent of ciphertext.
        let slots = request.recipients.len() * 7 + 16;
        mutations
            .try_reserve_exact(slots - mutations.len())
            .map_err(|_| EndpointError::EnvelopeBounds)?;
        if let Some(retained_receipt_bucket) = request.recovery_retention_bucket {
            mutations.extend(recovery_delete::registered_live_catalog_mutations(
                content_handle,
                retained_receipt_bucket,
                canonical_event.as_slice(),
                request.keys,
            )?);
        }
        let mut staged_sessions = match retention {
            SessionRetention::InstallAfterCommit => Vec::with_capacity(request.recipients.len()),
            SessionRetention::SealedOnly => Vec::new(),
        };
        let mut ack_sessions = Vec::with_capacity(request.recipients.len());
        let mut submissions = Vec::with_capacity(request.recipients.len());
        let mut collisions = CollisionSets::default();

        for route in request.recipients {
            let current = self
                .sessions
                .get(&route.recipient_device)
                .ok_or(EndpointError::MissingPairwiseSession)?;
            let prepared = prepare_recipient(
                current,
                request.recipient_manifest,
                route,
                canonical_event.as_slice(),
                request.keys,
                RecipientPreparePolicy {
                    sender: current_sender,
                    current_expiry_bucket: request.current_expiry_bucket,
                    expected_acknowledgements: 1,
                },
                &mut collisions,
            )?;
            mutations.extend(prepared.mutations);
            mutations.extend(retained_inner::mutations(
                repository,
                request,
                content_handle,
                canonical_event_digest,
                &prepared.session,
                &prepared.submission,
                &prepared.inner,
            )?);
            ack_sessions.push((
                route.recipient_device,
                sent_ack_context::SessionCommitment::from_session(&prepared.session),
            ));
            match retention {
                SessionRetention::InstallAfterCommit => {
                    staged_sessions.push((route.recipient_device, prepared.session));
                }
                // The original encrypted advance is already in mutations. ACK
                // authentication needs fixed commitments, not secret ratchets.
                SessionRetention::SealedOnly => drop(prepared.session),
            }
            submissions.push(prepared.submission);
        }
        mutations.push(event_commit_mutation(
            replay_claim,
            content_handle,
            request_digest,
            &submissions,
        )?);
        mutations.extend(sent_ack_context::mutations(
            repository,
            request,
            content_handle,
            request_digest,
            canonical_event_digest,
            &ack_sessions,
            &submissions,
        )?);

        let transaction = RepositoryTransaction::new_canonical(
            repository.profile(),
            request.expected_anchor,
            mutations,
        )
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
        Ok(PreparedDmOutcome::New(Box::new(PreparedAtomicDm {
            current_sender,
            content_handle,
            canonical_event_digest,
            staged_sessions,
            submissions,
            transaction,
        })))
    }

    fn install_prepared_sessions(
        &mut self,
        current_sender: SenderBinding,
        staged_sessions: Vec<(DeviceId, PairwiseSessionRecord)>,
    ) {
        for (device_id, session) in staged_sessions {
            self.sessions.insert(device_id, session);
        }
        self.sender = Some(current_sender);
    }
}

enum PreparedDmOutcome {
    Retained(AtomicDmEvidenceCommit),
    New(Box<PreparedAtomicDm>),
}

struct PreparedAtomicDm {
    current_sender: SenderBinding,
    content_handle: OpaqueStateHandle,
    canonical_event_digest: [u8; 32],
    staged_sessions: Vec<(DeviceId, PairwiseSessionRecord)>,
    submissions: Vec<SealedSubmission>,
    transaction: RepositoryTransaction,
}

#[derive(Default)]
struct CollisionSets {
    operation_ids: BTreeSet<CarrierOperationId>,
    attempt_nonces: BTreeSet<AttemptNonce>,
}

struct PreparedRecipient {
    inner: Zeroizing<Vec<u8>>,
    session: PairwiseSessionRecord,
    submission: SealedSubmission,
    mutations: Vec<RepositoryMutation>,
}

struct PreparedContent {
    handle: OpaqueStateHandle,
    mutations: Vec<RepositoryMutation>,
}

fn prepare_content(
    replay_claim: OpaqueStateHandle,
    canonical_event: &[u8],
    recoverable: bool,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedContent, EndpointError> {
    let handle = opaque_state_handle()?;
    let (sealed_content, wrapped_content_key, nonces) =
        seal_content(handle, canonical_event, keys)?;
    let record = EncryptedContentRecord::new(handle, sealed_content, wrapped_content_key);
    let put_content = if recoverable {
        RepositoryMutation::PutRecoverableEncryptedContent {
            record,
            wrapping_nonce: nonces[1],
        }
    } else {
        RepositoryMutation::PutEncryptedContent(record)
    };
    Ok(PreparedContent {
        handle,
        mutations: vec![
            RepositoryMutation::ClaimReplay(replay_claim),
            RepositoryMutation::ClaimStateAeadNonce(nonces[0]),
            RepositoryMutation::ClaimStateAeadNonce(nonces[1]),
            put_content,
        ],
    })
}

#[derive(Clone, Copy)]
struct RecipientPreparePolicy {
    sender: SenderBinding,
    current_expiry_bucket: ExpiryBucket,
    expected_acknowledgements: u16,
}

fn prepare_recipient(
    current: &PairwiseSessionRecord,
    recipient_manifest: &DeviceManifest,
    route: &RecipientRoute,
    canonical_event: &[u8],
    keys: &EvidenceStorageKeys<'_>,
    policy: RecipientPreparePolicy,
    collisions: &mut CollisionSets,
) -> Result<PreparedRecipient, EndpointError> {
    let binding = authorize_recipient_device(
        recipient_manifest,
        route.recipient_device,
        current.recipient_olm_identity_key,
        route.recipient_prekey,
    )
    .map_err(|_| EndpointError::AuthorizationRejected)?;
    if current.recipient_identity != binding.identity_root() {
        return Err(EndpointError::AuthorizationRejected);
    }
    if route.expiry <= policy.current_expiry_bucket
        || route.expiry > current.prekey_expiry
        || (current.version == 0 && current.prekey_expiry <= policy.current_expiry_bucket)
    {
        return Err(EndpointError::InvalidExpiry);
    }
    check_manifest_progress(
        current.manifest_generation,
        current.manifest_hash,
        binding.manifest_generation(),
        binding.manifest_hash(),
        recipient_manifest.predecessor(),
    )?;

    let mut session = clone_session(&current.session, keys.pickle)?;
    let message = session
        .encrypt(canonical_event)
        .map_err(|_| EndpointError::RatchetFailure)?;
    let (message_type, native_bytes) = message.to_parts();
    let inner = Zeroizing::new(encode_native_olm(message_type, &native_bytes)?);
    let operation_id = unique_operation_id(&mut collisions.operation_ids)?;
    let submission = prepare_submission(operation_id, route, &inner)?;
    let attempt_nonce = unique_attempt_nonce(&mut collisions.attempt_nonces)?;
    let new_version = current
        .version
        .checked_add(1)
        .ok_or(EndpointError::InvalidSessionState)?;
    let (sealed_ratchet, ratchet_nonce) = seal_ratchet_state(
        current.ratchet_handle,
        current.prekey_claim,
        new_version,
        binding.manifest_generation(),
        binding.manifest_hash(),
        binding.identity_root(),
        current.recipient_device,
        current.recipient_olm_identity_key,
        current.prekey_expiry,
        policy.sender,
        &session,
        keys,
    )?;
    let advance = RatchetAdvance::new_coupled(
        current.ratchet_handle,
        current.version,
        new_version,
        sealed_ratchet,
        ratchet_nonce,
        (current.version == 0).then_some(current.prekey_claim),
    )
    .map_err(|_| EndpointError::InvalidSessionState)?;
    let mut mutations = vec![RepositoryMutation::AdvanceRatchet(advance)];
    mutations.push(RepositoryMutation::ClaimStateAeadNonce(ratchet_nonce));
    if current.version == 0 {
        mutations.push(RepositoryMutation::ConsumePrekey(current.prekey_claim));
    }
    mutations.push(RepositoryMutation::PutOutboxIntent(OutboxIntent::new(
        submission.clone(),
        policy.expected_acknowledgements,
    )));
    mutations.push(RepositoryMutation::PutDeliveryAttempt(
        DeliveryAttempt::new(operation_id, 1, attempt_nonce, submission.clone())
            .map_err(|_| EndpointError::RepositoryCommitFailure)?,
    ));
    Ok(PreparedRecipient {
        inner,
        session: PairwiseSessionRecord {
            recipient_identity: binding.identity_root(),
            recipient_device: current.recipient_device,
            recipient_olm_identity_key: current.recipient_olm_identity_key,
            prekey_expiry: current.prekey_expiry,
            ratchet_handle: current.ratchet_handle,
            prekey_claim: current.prekey_claim,
            version: new_version,
            manifest_generation: binding.manifest_generation(),
            manifest_hash: binding.manifest_hash(),
            session,
        },
        submission,
        mutations,
    })
}

fn event_commit_mutation(
    replay_claim: OpaqueStateHandle,
    content_handle: OpaqueStateHandle,
    request_digest: [u8; 32],
    submissions: &[SealedSubmission],
) -> Result<RepositoryMutation, EndpointError> {
    let operation_ids = submissions
        .iter()
        .map(SealedSubmission::durable_operation_id)
        .collect();
    EventCommitIntent::new(replay_claim, content_handle, request_digest, operation_ids)
        .map(RepositoryMutation::RecordEventCommit)
        .map_err(|_| EndpointError::RepositoryCommitFailure)
}

fn prepare_submission(
    operation_id: CarrierOperationId,
    route: &RecipientRoute,
    inner: &[u8],
) -> Result<SealedSubmission, EndpointError> {
    let path_ciphertext = wrap_route(operation_id, route, inner)?;
    let envelope = CarrierEnvelopeV1::new(
        WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
        route.lane,
        route.expiry.get(),
        route.route_handle.to_bytes(),
        path_ciphertext,
    )
    .map_err(|_| EndpointError::CanonicalEnvelopeFailure)?;
    let canonical = encode_v1(&envelope)
        .map_err(|_| EndpointError::CanonicalEnvelopeFailure)?
        .into_bytes();
    if canonical.len() > MAX_SEALED_DELIVERY_BYTES {
        return Err(EndpointError::EnvelopeBounds);
    }
    carrier_submission(operation_id, route, &canonical)
}

/// Bounded native integration failure preserving whether endpoint validation or
/// Linux encrypted persistence failed.
#[cfg(feature = "native-linux-integration-evidence")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeAtomicDmEvidenceError {
    /// Endpoint authorization, cryptography, canonicalization, or model failure.
    Endpoint(EndpointError),
    /// `SQLCipher`, Secret Service, writer-fence, or anchor-recovery failure.
    Storage(wobbegong_secure_repository_linux::LinuxStorageError),
}

#[cfg(feature = "native-linux-integration-evidence")]
impl NativeAtomicDmEvidenceError {
    /// Returns the original bounded endpoint or Linux storage support code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Endpoint(error) => error.code(),
            Self::Storage(error) => error.code(),
        }
    }
}

#[cfg(feature = "native-linux-integration-evidence")]
impl std::fmt::Display for NativeAtomicDmEvidenceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "native DM evidence failed ({})", self.code())
    }
}

#[cfg(feature = "native-linux-integration-evidence")]
impl std::error::Error for NativeAtomicDmEvidenceError {}

/// Non-durable evidence that all DM mutations passed one reference-model CAS.
pub struct AtomicDmEvidenceCommit {
    commit: ContractCommit,
    content_handle: OpaqueStateHandle,
    canonical_event_digest: [u8; 32],
    submissions: Vec<SealedSubmission>,
}

impl AtomicDmEvidenceCommit {
    /// Returns the explicitly non-durable reference-model commit result.
    #[must_use]
    pub const fn contract_commit(&self) -> ContractCommit {
        self.commit
    }

    /// Returns the opaque independently encrypted event-version handle.
    #[must_use]
    pub const fn content_handle(&self) -> OpaqueStateHandle {
        self.content_handle
    }

    /// Returns the digest of the one canonical logical encoding.
    #[must_use]
    pub const fn canonical_event_digest(&self) -> [u8; 32] {
        self.canonical_event_digest
    }

    /// Borrows exact submissions retained by the repository for later retry.
    #[must_use]
    pub fn submissions(&self) -> &[SealedSubmission] {
        &self.submissions
    }

    /// Remains false until native durability and independent review are promoted.
    #[must_use]
    pub const fn may_report_local_durable(&self) -> bool {
        false
    }
}

impl Debug for AtomicDmEvidenceCommit {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AtomicDmEvidenceCommit")
            .field("commit", &self.commit)
            .field("content_handle", &"[REDACTED]")
            .field("canonical_event_digest", &"[REDACTED]")
            .field("submission_count", &self.submissions.len())
            .field("may_report_local_durable", &false)
            .finish()
    }
}

fn retained_event_commit(
    repository: &RepositoryContractModel,
    retained: &EventCommitRecord,
    request_digest: [u8; 32],
    canonical_event_digest: [u8; 32],
) -> Result<AtomicDmEvidenceCommit, EndpointError> {
    if !retained.matches_request_digest(request_digest)
        || !repository.has_content_material(retained.content_handle())
    {
        return Err(EndpointError::EventReplay);
    }
    let submissions = retained
        .operation_ids()
        .iter()
        .map(|operation_id| {
            let submission = repository
                .outbox_intent(*operation_id)
                .map(|intent| intent.submission().clone())
                .ok_or(EndpointError::RepositoryCommitFailure)?;
            if repository.exact_attempt(*operation_id, 1) != Some(&submission) {
                return Err(EndpointError::RepositoryCommitFailure);
            }
            Ok(submission)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(AtomicDmEvidenceCommit {
        commit: retained.contract_commit(),
        content_handle: retained.content_handle(),
        canonical_event_digest,
        submissions,
    })
}

/// Creates the exact domain-separated statement authorizing an Olm one-time key.
///
/// # Errors
///
/// Rejects zero generations, hashes, or Olm keys.
#[allow(clippy::too_many_arguments)]
pub fn olm_one_time_prekey_authorization_statement(
    recipient_identity: IdentityRoot,
    recipient_device: DeviceId,
    manifest_generation: u64,
    manifest_hash: ManifestHash,
    olm_identity_key: [u8; 32],
    one_time_key: [u8; 32],
    expiry: ExpiryBucket,
) -> Result<Vec<u8>, EndpointError> {
    if manifest_generation == 0
        || manifest_hash.to_bytes() == [0; 32]
        || olm_identity_key == [0; 32]
        || one_time_key == [0; 32]
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    let mut statement = Vec::with_capacity(PREKEY_AUTHORIZATION_DOMAIN.len() + 32 * 5 + 16);
    statement.extend_from_slice(PREKEY_AUTHORIZATION_DOMAIN);
    statement.extend_from_slice(&recipient_identity.to_bytes());
    statement.extend_from_slice(&recipient_device.to_bytes());
    statement.extend_from_slice(&manifest_generation.to_be_bytes());
    statement.extend_from_slice(&manifest_hash.to_bytes());
    statement.extend_from_slice(&olm_identity_key);
    statement.extend_from_slice(&one_time_key);
    statement.extend_from_slice(&expiry.get().to_be_bytes());
    Ok(statement)
}

/// Creates the exact domain-separated statement a device must sign for a DM.
/// Owns temporary plaintext in a zeroizing, preallocated buffer. Caller copies
/// and copies made inside cryptographic dependencies are separate lifetimes.
///
/// # Errors
///
/// Rejects a zero manifest generation or text outside the v1 bounds.
pub fn dm_text_authorization_statement(
    conversation_id: ConversationId,
    event_id: EventId,
    author_identity: wobbegong_secure_identity::IdentityRoot,
    author_device: DeviceId,
    author_manifest_generation: u64,
    body: &str,
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    if author_manifest_generation == 0 || body.is_empty() || body.len() > MAX_TEXT_BODY_BYTES {
        return Err(if body.is_empty() || body.len() > MAX_TEXT_BODY_BYTES {
            EndpointError::TextBounds
        } else {
            EndpointError::AuthorizationRejected
        });
    }
    // The fixed CBOR fields fit within 256 bytes, including maximum-width
    // integers. Allocate before copying text so growth cannot abandon it.
    let mut statement = Zeroizing::new(Vec::with_capacity(
        DM_AUTHORIZATION_DOMAIN.len() + body.len() + 256,
    ));
    statement.extend_from_slice(DM_AUTHORIZATION_DOMAIN);
    encode_dm_fields(
        &mut statement,
        conversation_id,
        event_id,
        author_identity,
        author_device,
        author_manifest_generation,
        body,
        None,
    );
    Ok(statement)
}

fn validate_author_event(
    retained: SenderBinding,
    author_manifest: &DeviceManifest,
    event: &DmTextEventV1,
) -> Result<SenderBinding, EndpointError> {
    if author_manifest.identity_root() != event.author_identity
        || author_manifest.generation() != event.author_manifest_generation
        || retained.identity_root != event.author_identity
        || retained.device_id != event.author_device
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    let statement = dm_text_authorization_statement(
        event.conversation_id,
        event.event_id,
        event.author_identity,
        event.author_device,
        event.author_manifest_generation,
        &event.body,
    )?;
    let binding = verify_device_authorization(
        author_manifest,
        event.author_device,
        &statement,
        event.authorization_signature,
    )
    .map_err(|_| EndpointError::AuthorizationRejected)?;
    let record = author_manifest
        .device(event.author_device)
        .ok_or(EndpointError::AuthorizationRejected)?;
    let keys = record.credential().keys();
    let current = SenderBinding {
        identity_root: binding.identity_root(),
        device_id: binding.device_id(),
        olm_identity_key: keys.olm_curve25519(),
        olm_fingerprint_key: keys.olm_ed25519(),
        manifest_generation: binding.manifest_generation(),
        manifest_hash: binding.manifest_hash(),
    };
    require_same_sender(retained, current)?;
    check_manifest_progress(
        retained.manifest_generation,
        retained.manifest_hash,
        current.manifest_generation,
        current.manifest_hash,
        author_manifest.predecessor(),
    )?;
    Ok(current)
}

fn validate_sender_account(
    sender: &Account,
    manifest: &DeviceManifest,
    sender_device: DeviceId,
) -> Result<SenderBinding, EndpointError> {
    let record = manifest
        .device(sender_device)
        .ok_or(EndpointError::AuthorizationRejected)?;
    let keys = record.credential().keys();
    let olm_identity_key = sender.curve25519_key().to_bytes();
    let binding = authorize_recipient_device(
        manifest,
        sender_device,
        olm_identity_key,
        keys.route_prekey_x25519(),
    )
    .map_err(|_| EndpointError::AuthorizationRejected)?;
    let olm_fingerprint_key = *sender.ed25519_key().as_bytes();
    if keys.olm_ed25519() != olm_fingerprint_key {
        return Err(EndpointError::AuthorizationRejected);
    }
    Ok(SenderBinding {
        identity_root: binding.identity_root(),
        device_id: binding.device_id(),
        olm_identity_key,
        olm_fingerprint_key,
        manifest_generation: binding.manifest_generation(),
        manifest_hash: binding.manifest_hash(),
    })
}

fn require_same_sender(
    retained: SenderBinding,
    current: SenderBinding,
) -> Result<(), EndpointError> {
    if retained.identity_root != current.identity_root
        || retained.device_id != current.device_id
        || retained.olm_identity_key != current.olm_identity_key
        || retained.olm_fingerprint_key != current.olm_fingerprint_key
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    Ok(())
}

fn validate_prekey_bundle(
    manifest: &DeviceManifest,
    bundle: &OlmOneTimePrekeyBundleV1,
    binding: AuthorizedDeviceBinding,
) -> Result<(), EndpointError> {
    if bundle.recipient_identity != binding.identity_root()
        || bundle.recipient_device != binding.device_id()
        || bundle.manifest_generation != binding.manifest_generation()
        || bundle.manifest_hash != binding.manifest_hash()
        || bundle.olm_identity_key
            != manifest
                .device(binding.device_id())
                .ok_or(EndpointError::AuthorizationRejected)?
                .credential()
                .keys()
                .olm_curve25519()
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    let statement = olm_one_time_prekey_authorization_statement(
        bundle.recipient_identity,
        bundle.recipient_device,
        bundle.manifest_generation,
        bundle.manifest_hash,
        bundle.olm_identity_key,
        bundle.one_time_key,
        bundle.expiry,
    )?;
    verify_device_authorization(
        manifest,
        bundle.recipient_device,
        &statement,
        bundle.authorization_signature,
    )
    .map_err(|_| EndpointError::AuthorizationRejected)?;
    Ok(())
}

fn validate_recipient_set(
    manifest: &DeviceManifest,
    recipients: &[RecipientRoute],
) -> Result<(), EndpointError> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENT_DEVICES {
        return Err(EndpointError::RecipientBounds);
    }
    let requested = recipients
        .iter()
        .map(RecipientRoute::recipient_device)
        .collect::<BTreeSet<_>>();
    let active = manifest
        .devices()
        .filter_map(|(device_id, record)| (!record.is_revoked()).then_some(*device_id))
        .collect::<BTreeSet<_>>();
    if requested.len() != recipients.len() || requested != active {
        return Err(EndpointError::RecipientBounds);
    }
    if recipients
        .iter()
        .any(|route| route.direction != RouteDirection::Outbound)
    {
        return Err(EndpointError::InvalidRoute);
    }
    Ok(())
}

fn check_manifest_progress(
    retained_generation: u64,
    retained_hash: ManifestHash,
    current_generation: u64,
    current_hash: ManifestHash,
    current_predecessor: Option<ManifestHash>,
) -> Result<(), EndpointError> {
    if current_generation == retained_generation {
        return if current_hash == retained_hash {
            Ok(())
        } else {
            Err(EndpointError::AuthorizationRollback)
        };
    }
    if retained_generation.checked_add(1) == Some(current_generation)
        && current_predecessor == Some(retained_hash)
    {
        return Ok(());
    }
    Err(EndpointError::AuthorizationRollback)
}

fn encode_dm_text_event(event: &DmTextEventV1) -> Vec<u8> {
    let mut output = Vec::with_capacity(event.body.len() + 256);
    encode_dm_fields(
        &mut output,
        event.conversation_id,
        event.event_id,
        event.author_identity,
        event.author_device,
        event.author_manifest_generation,
        &event.body,
        Some(event.authorization_signature),
    );
    output
}

#[allow(clippy::too_many_arguments)]
fn encode_dm_fields(
    output: &mut Vec<u8>,
    conversation_id: ConversationId,
    event_id: EventId,
    author_identity: wobbegong_secure_identity::IdentityRoot,
    author_device: DeviceId,
    author_manifest_generation: u64,
    body: &str,
    signature: Option<[u8; 64]>,
) {
    encode_head(5, if signature.is_some() { 9 } else { 8 }, output);
    encode_unsigned(0, output);
    encode_unsigned(DM_TEXT_SCHEMA_ID, output);
    encode_unsigned(1, output);
    encode_unsigned(OLM_ENDPOINT_PROFILE_ID, output);
    encode_unsigned(2, output);
    encode_bytes(&event_id.to_bytes(), output);
    encode_unsigned(3, output);
    encode_bytes(&author_identity.to_bytes(), output);
    encode_unsigned(4, output);
    encode_bytes(&author_device.to_bytes(), output);
    encode_unsigned(5, output);
    encode_bytes(&conversation_id.to_bytes(), output);
    encode_unsigned(6, output);
    encode_unsigned(author_manifest_generation, output);
    encode_unsigned(7, output);
    encode_text(body, output);
    if let Some(signature) = signature {
        encode_unsigned(8, output);
        encode_bytes(&signature, output);
    }
}

fn clone_session(session: &Session, pickle_key: &[u8; 32]) -> Result<Session, EndpointError> {
    let encrypted = session.pickle().encrypt(pickle_key);
    let pickle = SessionPickle::from_encrypted(&encrypted, pickle_key)
        .map_err(|_| EndpointError::InvalidSessionState)?;
    Ok(Session::from_pickle(pickle))
}

fn encode_native_olm(message_type: usize, native_bytes: &[u8]) -> Result<Vec<u8>, EndpointError> {
    encode_olm_message_frame_v1(message_type, native_bytes)
        .map(|frame| frame.as_bytes().to_vec())
        .map_err(|_| EndpointError::EnvelopeBounds)
}

fn carrier_submission(
    operation_id: CarrierOperationId,
    route: &RecipientRoute,
    canonical: &[u8],
) -> Result<SealedSubmission, EndpointError> {
    let route_handle = CarrierRouteHandle::from_opaque_bytes(route.route_handle.to_bytes())
        .map_err(|_| EndpointError::CanonicalEnvelopeFailure)?;
    let expiry = Expiry::from_unix_ms_bucket(route.expiry.get())
        .map_err(|_| EndpointError::InvalidExpiry)?;
    let exact = ExactCiphertext::from_canonical_bytes(canonical)
        .map_err(|_| EndpointError::CanonicalEnvelopeFailure)?;
    SealedSubmission::new(operation_id, route_handle, route.lane, expiry, exact)
        .map_err(|_| EndpointError::CanonicalEnvelopeFailure)
}

fn wrap_route(
    operation_id: CarrierOperationId,
    route: &RecipientRoute,
    inner: &[u8],
) -> Result<Vec<u8>, EndpointError> {
    if inner.is_empty() || inner.len() > MAX_PATH_INNER_BYTES_V1 {
        return Err(EndpointError::EnvelopeBounds);
    }
    let public_key = <RouteKem as KemTrait>::PublicKey::from_bytes(&route.recipient_prekey)
        .map_err(|_| EndpointError::InvalidRoute)?;
    let info = route_info(route);
    let aad = route_aad(operation_id, route);
    let (encapped, ciphertext) = single_shot_seal::<RouteAead, RouteKdf, RouteKem>(
        &OpModeS::Base,
        &public_key,
        &info,
        inner,
        &aad,
    )
    .map_err(|_| EndpointError::RouteWrapFailure)?;
    let encapped = encapped
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| EndpointError::RouteWrapFailure)?;
    encode_path_hpke_frame_v1(encapped, &ciphertext)
        .map(|frame| frame.as_bytes().to_vec())
        .map_err(|_| EndpointError::EnvelopeBounds)
}

fn route_info(route: &RecipientRoute) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(ROUTE_INFO_DOMAIN);
    info.extend_from_slice(&PATH_HPKE_FRAME_SCHEMA_ID_V1.to_be_bytes());
    info.extend_from_slice(&ROUTE_PROFILE_ID.to_be_bytes());
    info.extend_from_slice(&ROUTE_KEM_ID_X25519_HKDF_SHA256.to_be_bytes());
    info.extend_from_slice(&ROUTE_KDF_ID_HKDF_SHA256.to_be_bytes());
    info.extend_from_slice(&ROUTE_AEAD_ID_AES_128_GCM.to_be_bytes());
    info.extend_from_slice(&route.recipient_prekey);
    info.extend_from_slice(&route.route_epoch.to_be_bytes());
    info.push(route.direction as u8);
    info.extend_from_slice(&route.expiry.get().to_be_bytes());
    info
}

fn route_aad(operation_id: CarrierOperationId, route: &RecipientRoute) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(ROUTE_AAD_DOMAIN);
    aad.extend_from_slice(&PATH_HPKE_FRAME_SCHEMA_ID_V1.to_be_bytes());
    aad.extend_from_slice(&ROUTE_PROFILE_ID.to_be_bytes());
    aad.extend_from_slice(&wobbegong_secure_wire::CARRIER_ENVELOPE_SCHEMA_ID_V1.to_be_bytes());
    aad.extend_from_slice(&operation_id.as_bytes());
    aad.extend_from_slice(&route.route_handle.to_bytes());
    aad.push(route.lane as u8);
    aad.extend_from_slice(&route.expiry.get().to_be_bytes());
    aad
}

fn seal_content(
    handle: OpaqueStateHandle,
    canonical_event: &[u8],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(SealedState, SealedState, [StateAeadNonce; 2]), EndpointError> {
    let deletion_capability = Zeroizing::new(random_nonzero::<32>()?);
    seal_content_with_capability(handle, canonical_event, &deletion_capability, keys)
}

fn seal_content_with_capability(
    handle: OpaqueStateHandle,
    canonical_event: &[u8],
    deletion_capability: &[u8; 32],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(SealedState, SealedState, [StateAeadNonce; 2]), EndpointError> {
    if *deletion_capability == [0; 32] {
        return Err(EndpointError::InvalidStorageKey);
    }
    let content_key = Zeroizing::new(random_nonzero::<32>()?);
    let content_nonce = state_aead_nonce()?;
    let wrapping_nonce = state_aead_nonce()?;
    let event_digest: [u8; 32] = Sha256::digest(canonical_event).into();

    let mut content_aad = Vec::new();
    content_aad.extend_from_slice(CONTENT_AAD_DOMAIN);
    content_aad.extend_from_slice(&handle.as_bytes());
    content_aad.extend_from_slice(&event_digest);
    let encrypted_content = aead_seal(
        &content_key,
        content_nonce.as_bytes(),
        canonical_event,
        &content_aad,
    )?;

    let mut key_aad = Vec::new();
    key_aad.extend_from_slice(CONTENT_KEY_AAD_DOMAIN);
    key_aad.extend_from_slice(&handle.as_bytes());
    key_aad.extend_from_slice(&event_digest);
    let mut content_material = Zeroizing::new(Vec::with_capacity(72));
    content_material.extend_from_slice(CONTENT_MATERIAL_MAGIC);
    content_material.extend_from_slice(&content_key[..]);
    content_material.extend_from_slice(deletion_capability);
    let wrapped_key = aead_seal(
        keys.content_wrap,
        wrapping_nonce.as_bytes(),
        content_material.as_slice(),
        &key_aad,
    )?;
    Ok((
        sealed_state(&encrypted_content)?,
        sealed_state(&wrapped_key)?,
        [content_nonce, wrapping_nonce],
    ))
}

fn open_content_for_transfer(
    handle: OpaqueStateHandle,
    record: &EncryptedContentRecord,
    expected_canonical_event: &[u8],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Zeroizing<[u8; 32]>, EndpointError> {
    let event_digest: [u8; 32] = Sha256::digest(expected_canonical_event).into();
    let (plaintext, deletion_capability) =
        open_content_for_recovery_digest(handle, record, event_digest, keys)?;
    if plaintext.as_slice() != expected_canonical_event {
        return Err(EndpointError::InvalidSessionState);
    }
    Ok(deletion_capability)
}

type OpenedRecoveryContent = (Zeroizing<Vec<u8>>, Zeroizing<[u8; 32]>);

pub(super) fn open_content_for_recovery_digest(
    handle: OpaqueStateHandle,
    record: &EncryptedContentRecord,
    event_digest: [u8; 32],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<OpenedRecoveryContent, EndpointError> {
    if record.handle() != handle {
        return Err(EndpointError::InvalidSessionState);
    }
    let mut key_aad = Vec::new();
    key_aad.extend_from_slice(CONTENT_KEY_AAD_DOMAIN);
    key_aad.extend_from_slice(&handle.as_bytes());
    key_aad.extend_from_slice(&event_digest);
    let material = Zeroizing::new(aead_open(
        keys.content_wrap,
        record.wrapped_content_key().as_bytes(),
        &key_aad,
    )?);
    if material.len() != CONTENT_MATERIAL_MAGIC.len() + 64
        || &material[..CONTENT_MATERIAL_MAGIC.len()] != CONTENT_MATERIAL_MAGIC
    {
        return Err(EndpointError::InvalidSessionState);
    }
    let content_key = Zeroizing::new(
        material[8..40]
            .try_into()
            .map_err(|_| EndpointError::InvalidSessionState)?,
    );
    let deletion_capability = Zeroizing::new(
        material[40..72]
            .try_into()
            .map_err(|_| EndpointError::InvalidSessionState)?,
    );
    if *deletion_capability == [0; 32] {
        return Err(EndpointError::InvalidSessionState);
    }
    let mut content_aad = Vec::new();
    content_aad.extend_from_slice(CONTENT_AAD_DOMAIN);
    content_aad.extend_from_slice(&handle.as_bytes());
    content_aad.extend_from_slice(&event_digest);
    let plaintext = Zeroizing::new(aead_open(
        &content_key,
        record.sealed_content().as_bytes(),
        &content_aad,
    )?);
    let opened_digest: [u8; 32] = Sha256::digest(plaintext.as_slice()).into();
    if opened_digest != event_digest {
        return Err(EndpointError::InvalidSessionState);
    }
    Ok((plaintext, deletion_capability))
}

#[allow(clippy::too_many_arguments)]
fn seal_ratchet_state(
    handle: OpaqueStateHandle,
    prekey_claim: OpaqueStateHandle,
    version: u64,
    manifest_generation: u64,
    manifest_hash: ManifestHash,
    recipient_identity: IdentityRoot,
    device_id: DeviceId,
    recipient_olm_identity_key: [u8; 32],
    prekey_expiry: ExpiryBucket,
    sender: SenderBinding,
    session: &Session,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(SealedState, StateAeadNonce), EndpointError> {
    let encrypted_pickle = session.pickle().encrypt(keys.pickle);
    let pickle_len =
        u32::try_from(encrypted_pickle.len()).map_err(|_| EndpointError::InvalidSessionState)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(356 + encrypted_pickle.len()));
    plaintext.extend_from_slice(RATCHET_PLAINTEXT_MAGIC);
    plaintext.extend_from_slice(&version.to_be_bytes());
    plaintext.extend_from_slice(&sender.identity_root.to_bytes());
    plaintext.extend_from_slice(&sender.device_id.to_bytes());
    plaintext.extend_from_slice(&sender.olm_identity_key);
    plaintext.extend_from_slice(&sender.olm_fingerprint_key);
    plaintext.extend_from_slice(&sender.manifest_generation.to_be_bytes());
    plaintext.extend_from_slice(&sender.manifest_hash.to_bytes());
    plaintext.extend_from_slice(&recipient_identity.to_bytes());
    plaintext.extend_from_slice(&device_id.to_bytes());
    plaintext.extend_from_slice(&recipient_olm_identity_key);
    plaintext.extend_from_slice(&manifest_generation.to_be_bytes());
    plaintext.extend_from_slice(&manifest_hash.to_bytes());
    plaintext.extend_from_slice(&prekey_expiry.get().to_be_bytes());
    plaintext.extend_from_slice(&prekey_claim.as_bytes());
    plaintext.extend_from_slice(&pickle_len.to_be_bytes());
    plaintext.extend_from_slice(encrypted_pickle.as_bytes());
    let nonce = state_aead_nonce()?;
    let mut aad = Vec::new();
    aad.extend_from_slice(RATCHET_AAD_DOMAIN);
    aad.extend_from_slice(&handle.as_bytes());
    Ok((
        sealed_state(&aead_seal(
            keys.ratchet,
            nonce.as_bytes(),
            plaintext.as_slice(),
            &aad,
        )?)?,
        nonce,
    ))
}

struct RestoredRatchet<S = Session> {
    sender_identity: IdentityRoot,
    sender_device: DeviceId,
    sender_olm_identity_key: [u8; 32],
    sender_olm_fingerprint_key: [u8; 32],
    sender_manifest_generation: u64,
    sender_manifest_hash: ManifestHash,
    recipient_identity: IdentityRoot,
    device_id: DeviceId,
    recipient_olm_identity_key: [u8; 32],
    prekey_expiry: ExpiryBucket,
    prekey_claim: OpaqueStateHandle,
    version: u64,
    manifest_generation: u64,
    manifest_hash: ManifestHash,
    session: S,
}

impl RestoredRatchet<()> {
    fn with_session(self, session: Session) -> RestoredRatchet {
        RestoredRatchet {
            sender_identity: self.sender_identity,
            sender_device: self.sender_device,
            sender_olm_identity_key: self.sender_olm_identity_key,
            sender_olm_fingerprint_key: self.sender_olm_fingerprint_key,
            sender_manifest_generation: self.sender_manifest_generation,
            sender_manifest_hash: self.sender_manifest_hash,
            recipient_identity: self.recipient_identity,
            device_id: self.device_id,
            recipient_olm_identity_key: self.recipient_olm_identity_key,
            prekey_expiry: self.prekey_expiry,
            prekey_claim: self.prekey_claim,
            version: self.version,
            manifest_generation: self.manifest_generation,
            manifest_hash: self.manifest_hash,
            session,
        }
    }
}

fn open_ratchet_state(
    handle: OpaqueStateHandle,
    sealed: &SealedState,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RestoredRatchet, EndpointError> {
    read_ratchet_state(handle, sealed, keys, |header, encrypted_pickle| {
        let pickle = SessionPickle::from_encrypted(encrypted_pickle, keys.pickle)
            .map_err(|_| EndpointError::InvalidSessionState)?;
        Ok(header.with_session(Session::from_pickle(pickle)))
    })
}

// Authenticate and parse the exact same header for preflight and restoration.
// The callback cannot retain a borrow into the erased plaintext. A successful
// header read is not session, membership, nonce or sender authorization.
fn read_ratchet_state<T>(
    handle: OpaqueStateHandle,
    sealed: &SealedState,
    keys: &EvidenceStorageKeys<'_>,
    read: impl FnOnce(RestoredRatchet<()>, &str) -> Result<T, EndpointError>,
) -> Result<T, EndpointError> {
    let mut aad = Vec::new();
    aad.extend_from_slice(RATCHET_AAD_DOMAIN);
    aad.extend_from_slice(&handle.as_bytes());
    let plaintext = Zeroizing::new(aead_open(keys.ratchet, sealed.as_bytes(), &aad)?);
    let mut decoder = StateDecoder::new(plaintext.as_slice());
    if decoder.take(8)? != RATCHET_PLAINTEXT_MAGIC {
        return Err(EndpointError::InvalidSessionState);
    }
    let version = decoder.u64()?;
    let sender_identity = IdentityRoot::from_bytes(decoder.array::<32>()?)
        .map_err(|_| EndpointError::InvalidSessionState)?;
    let sender_device = DeviceId::from_bytes(decoder.array::<32>()?);
    let sender_olm_identity_key = decoder.array::<32>()?;
    let sender_olm_fingerprint_key = decoder.array::<32>()?;
    let sender_manifest_generation = decoder.u64()?;
    let sender_manifest_hash = ManifestHash::from_bytes(decoder.array::<32>()?);
    let recipient_identity = IdentityRoot::from_bytes(decoder.array::<32>()?)
        .map_err(|_| EndpointError::InvalidSessionState)?;
    let device_id = DeviceId::from_bytes(decoder.array::<32>()?);
    let recipient_olm_identity_key = decoder.array::<32>()?;
    let manifest_generation = decoder.u64()?;
    if version == 0 || sender_manifest_generation == 0 || manifest_generation == 0 {
        return Err(EndpointError::InvalidSessionState);
    }
    let manifest_hash = ManifestHash::from_bytes(decoder.array::<32>()?);
    let prekey_expiry = ExpiryBucket::new(decoder.u64()?)?;
    let prekey_claim = OpaqueStateHandle::from_opaque_bytes(decoder.array::<32>()?)
        .map_err(|_| EndpointError::InvalidSessionState)?;
    let pickle_len =
        usize::try_from(decoder.u32()?).map_err(|_| EndpointError::InvalidSessionState)?;
    let encrypted_pickle = std::str::from_utf8(decoder.take(pickle_len)?)
        .map_err(|_| EndpointError::InvalidSessionState)?;
    if !decoder.finished() {
        return Err(EndpointError::InvalidSessionState);
    }
    let header = RestoredRatchet {
        sender_identity,
        sender_device,
        sender_olm_identity_key,
        sender_olm_fingerprint_key,
        sender_manifest_generation,
        sender_manifest_hash,
        recipient_identity,
        device_id,
        recipient_olm_identity_key,
        prekey_expiry,
        prekey_claim,
        version,
        manifest_generation,
        manifest_hash,
        session: (),
    };
    read(header, encrypted_pickle)
}

fn aead_seal(
    key: &[u8; 32],
    nonce: [u8; AEAD_NONCE_BYTES],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, EndpointError> {
    let cipher = Aes256GcmSiv::new(&Array(*key));
    let ciphertext = cipher
        .encrypt(
            &Array(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| EndpointError::StateSealFailure)?;
    let mut output = Vec::with_capacity(1 + AEAD_NONCE_BYTES + ciphertext.len());
    output.push(SEALED_VALUE_VERSION);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn aead_open(key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, EndpointError> {
    if sealed.len() < 1 + AEAD_NONCE_BYTES + AEAD_TAG_BYTES || sealed[0] != SEALED_VALUE_VERSION {
        return Err(EndpointError::InvalidSessionState);
    }
    let nonce: [u8; AEAD_NONCE_BYTES] = sealed[1..=AEAD_NONCE_BYTES]
        .try_into()
        .map_err(|_| EndpointError::InvalidSessionState)?;
    Aes256GcmSiv::new(&Array(*key))
        .decrypt(
            &Array(nonce),
            Payload {
                msg: &sealed[1 + AEAD_NONCE_BYTES..],
                aad,
            },
        )
        .map_err(|_| EndpointError::InvalidSessionState)
}

fn sealed_value_nonce(sealed: &SealedState) -> Result<StateAeadNonce, EndpointError> {
    let bytes = sealed.as_bytes();
    if bytes.len() < 1 + AEAD_NONCE_BYTES + AEAD_TAG_BYTES || bytes[0] != SEALED_VALUE_VERSION {
        return Err(EndpointError::InvalidSessionState);
    }
    let nonce = bytes[1..=AEAD_NONCE_BYTES]
        .try_into()
        .map_err(|_| EndpointError::InvalidSessionState)?;
    StateAeadNonce::from_opaque_bytes(nonce).map_err(|_| EndpointError::InvalidSessionState)
}

fn sealed_state(bytes: &[u8]) -> Result<SealedState, EndpointError> {
    SealedState::from_sealed_bytes(bytes).map_err(|_| EndpointError::StateSealFailure)
}

fn opaque_state_handle() -> Result<OpaqueStateHandle, EndpointError> {
    OpaqueStateHandle::from_opaque_bytes(random_nonzero::<32>()?)
        .map_err(|_| EndpointError::EntropyUnavailable)
}

fn prekey_claim(
    recipient_identity: IdentityRoot,
    recipient_device: DeviceId,
    recipient_olm_identity_key: [u8; 32],
    recipient_one_time_key: [u8; 32],
) -> Result<OpaqueStateHandle, EndpointError> {
    let mut hash = Sha256::new();
    hash.update(PREKEY_CLAIM_DOMAIN);
    hash.update(recipient_identity.to_bytes());
    hash.update(recipient_device.to_bytes());
    hash.update(recipient_olm_identity_key);
    hash.update(recipient_one_time_key);
    OpaqueStateHandle::from_opaque_bytes(hash.finalize().into())
        .map_err(|_| EndpointError::InvalidSessionState)
}

fn event_replay_claim(event: &DmTextEventV1) -> Result<OpaqueStateHandle, EndpointError> {
    let mut hash = Sha256::new();
    hash.update(EVENT_REPLAY_DOMAIN);
    hash.update(event.author_identity.to_bytes());
    hash.update(event.event_id.to_bytes());
    OpaqueStateHandle::from_opaque_bytes(hash.finalize().into())
        .map_err(|_| EndpointError::InvalidSessionState)
}

fn event_request_digest(
    canonical_event: &[u8],
    recipients: &[RecipientRoute],
    recovery_retention_bucket: Option<u64>,
) -> [u8; 32] {
    let mut ordered = recipients.iter().collect::<Vec<_>>();
    ordered.sort_unstable_by_key(|route| route.recipient_device.to_bytes());
    let mut hash = Sha256::new();
    hash.update(EVENT_REQUEST_DOMAIN);
    hash.update(Sha256::digest(canonical_event));
    match recovery_retention_bucket {
        None => hash.update([0]),
        Some(bucket) => {
            hash.update([1]);
            hash.update(bucket.to_be_bytes());
        }
    }
    hash.update((ordered.len() as u64).to_be_bytes());
    for route in ordered {
        hash.update(route.recipient_device.to_bytes());
        hash.update(route.recipient_prekey);
        hash.update(route.route_epoch.to_be_bytes());
        hash.update([route.direction as u8]);
        hash.update(route.route_handle.to_bytes());
        hash.update([route.lane as u8]);
        hash.update(route.expiry.get().to_be_bytes());
    }
    hash.finalize().into()
}

fn unique_operation_id(
    seen: &mut BTreeSet<CarrierOperationId>,
) -> Result<CarrierOperationId, EndpointError> {
    for _ in 0..2 {
        let candidate = CarrierOperationId::from_opaque_bytes(random_nonzero::<32>()?)
            .map_err(|_| EndpointError::EntropyUnavailable)?;
        if seen.insert(candidate) {
            return Ok(candidate);
        }
    }
    Err(EndpointError::EntropyUnavailable)
}

fn unique_attempt_nonce(seen: &mut BTreeSet<AttemptNonce>) -> Result<AttemptNonce, EndpointError> {
    for _ in 0..2 {
        let candidate = AttemptNonce::from_opaque_bytes(random_nonzero::<12>()?)
            .map_err(|_| EndpointError::EntropyUnavailable)?;
        if seen.insert(candidate) {
            return Ok(candidate);
        }
    }
    Err(EndpointError::EntropyUnavailable)
}

fn random_nonzero<const N: usize>() -> Result<[u8; N], EndpointError> {
    let mut bytes = [0_u8; N];
    for _ in 0..2 {
        getrandom::fill(&mut bytes).map_err(|_| EndpointError::EntropyUnavailable)?;
        if bytes != [0; N] {
            return Ok(bytes);
        }
    }
    Err(EndpointError::EntropyUnavailable)
}

fn state_aead_nonce() -> Result<StateAeadNonce, EndpointError> {
    StateAeadNonce::from_opaque_bytes(random_nonzero::<AEAD_NONCE_BYTES>()?)
        .map_err(|_| EndpointError::EntropyUnavailable)
}

const fn map_repository_error(error: RepositoryError) -> EndpointError {
    match error {
        RepositoryError::ReplayDetected => EndpointError::EventReplay,
        RepositoryError::PrekeyAlreadyConsumed => EndpointError::PrekeyAlreadyConsumed,
        RepositoryError::StateAeadNonceReuse => EndpointError::StateNonceReuse,
        _ => EndpointError::RepositoryCommitFailure,
    }
}

fn encode_unsigned(value: u64, output: &mut Vec<u8>) {
    encode_head(0, value, output);
}

fn encode_bytes(value: &[u8], output: &mut Vec<u8>) {
    encode_head(2, value.len() as u64, output);
    output.extend_from_slice(value);
}

fn encode_text(value: &str, output: &mut Vec<u8>) {
    encode_head(3, value.len() as u64, output);
    output.extend_from_slice(value.as_bytes());
}

fn encode_head(major: u8, value: u64, output: &mut Vec<u8>) {
    let prefix = major << 5;
    let bytes = value.to_be_bytes();
    match value {
        0..=23 => output.push(prefix | bytes[7]),
        24..=0xff => {
            output.push(prefix | 0x18);
            output.push(bytes[7]);
        }
        0x100..=0xffff => {
            output.push(prefix | 0x19);
            output.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            output.push(prefix | 0x1a);
            output.extend_from_slice(&bytes[4..]);
        }
        _ => {
            output.push(prefix | 0x1b);
            output.extend_from_slice(&bytes);
        }
    }
}

struct StateDecoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> StateDecoder<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], EndpointError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(EndpointError::InvalidSessionState)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(EndpointError::InvalidSessionState)?;
        self.position = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], EndpointError> {
        self.take(N)?
            .try_into()
            .map_err(|_| EndpointError::InvalidSessionState)
    }

    fn u32(&mut self) -> Result<u32, EndpointError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, EndpointError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    const fn finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    mod preparation_memory;

    use super::*;
    use crate::{ExpiryBucket, Lane};
    use ed25519_dalek::{Signer, SigningKey};
    use vodozemac::olm::OlmMessage;
    use wobbegong_secure_identity::{
        DeviceCredential, DevicePublicKeys, DeviceTransition, IdentityRoot, RecoveryAuthority,
        TransitionAction, apply_transition,
    };
    use wobbegong_secure_repository::{
        AttemptState, AuthenticatedStoreTip, RepositoryProfile, StoreGeneration, WriterEpoch,
    };
    #[cfg(feature = "native-linux-integration-evidence")]
    use wobbegong_secure_repository_linux::{
        LinuxEncryptedRepository, NativeRepositoryConfig, RecoveryStatus, SecretStoreHandle,
    };
    use wobbegong_secure_wire::{DecodeLimits, decode_canonical_v1};

    pub(super) struct IdentityFixture {
        pub(super) manifest: DeviceManifest,
        pub(super) authorization: SigningKey,
        pub(super) recovery: SigningKey,
        pub(super) device_id: DeviceId,
        pub(super) olm_account: Account,
    }

    pub(super) fn signing(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    pub(super) fn identity_fixture(
        identity_seed: u8,
        recovery_seed: u8,
        authorization_seed: u8,
        device_byte: u8,
        route_prekey: [u8; 32],
    ) -> IdentityFixture {
        let identity = signing(identity_seed);
        let recovery = signing(recovery_seed);
        let authorization = signing(authorization_seed);
        let olm_account = Account::new();
        let device_id = DeviceId::from_bytes([device_byte; 32]);
        let keys = DevicePublicKeys::from_bytes(
            authorization.verifying_key().to_bytes(),
            olm_account.curve25519_key().to_bytes(),
            *olm_account.ed25519_key().as_bytes(),
            signing(authorization_seed.wrapping_add(2))
                .verifying_key()
                .to_bytes(),
            route_prekey,
        )
        .expect("fixture role keys are distinct");
        let mut credential_statement = Vec::new();
        credential_statement.extend_from_slice(b"wobbegong.secure-v1.device-credential\0");
        credential_statement.extend_from_slice(&device_id.to_bytes());
        append_public_keys(&mut credential_statement, &keys);
        let proof = authorization.sign(&credential_statement).to_bytes();
        let credential = DeviceCredential::from_signed_parts(device_id, keys.clone(), proof)
            .expect("valid self-signed credential");
        let root = IdentityRoot::from_bytes(identity.verifying_key().to_bytes()).unwrap();
        let recovery_authority =
            RecoveryAuthority::from_bytes(recovery.verifying_key().to_bytes()).unwrap();
        let mut genesis_statement = Vec::new();
        genesis_statement.extend_from_slice(b"wobbegong.secure-v1.identity-genesis\0");
        genesis_statement.extend_from_slice(&recovery_authority.to_bytes());
        genesis_statement.extend_from_slice(&device_id.to_bytes());
        append_public_keys(&mut genesis_statement, &keys);
        genesis_statement.extend_from_slice(&proof);
        genesis_statement.push(1);
        let genesis_signature = identity.sign(&genesis_statement).to_bytes();
        let manifest = DeviceManifest::from_genesis_parts(
            root,
            recovery_authority,
            credential,
            genesis_signature,
        )
        .expect("valid fixture manifest");
        IdentityFixture {
            manifest,
            authorization,
            recovery,
            device_id,
            olm_account,
        }
    }

    pub(super) fn enroll_fixture_device(
        fixture: &mut IdentityFixture,
        authorization_seed: u8,
        device_byte: u8,
        olm_account: &Account,
        route_prekey: [u8; 32],
    ) -> (DeviceId, SigningKey) {
        let authorization = signing(authorization_seed);
        let device_id = DeviceId::from_bytes([device_byte; 32]);
        let keys = DevicePublicKeys::from_bytes(
            authorization.verifying_key().to_bytes(),
            olm_account.curve25519_key().to_bytes(),
            *olm_account.ed25519_key().as_bytes(),
            signing(authorization_seed.wrapping_add(2))
                .verifying_key()
                .to_bytes(),
            route_prekey,
        )
        .unwrap();
        let mut credential_statement = Vec::new();
        credential_statement.extend_from_slice(b"wobbegong.secure-v1.device-credential\0");
        credential_statement.extend_from_slice(&device_id.to_bytes());
        append_public_keys(&mut credential_statement, &keys);
        let proof = authorization.sign(&credential_statement).to_bytes();
        let credential = DeviceCredential::from_signed_parts(device_id, keys.clone(), proof)
            .expect("valid second credential");
        let generation = fixture.manifest.generation() + 1;
        let predecessor = fixture.manifest.manifest_hash();
        let action = TransitionAction::Enroll(Box::new(credential));
        let mut transition_statement = Vec::new();
        transition_statement.extend_from_slice(b"wobbegong.secure-v1.device-transition\0");
        transition_statement.extend_from_slice(&fixture.manifest.identity_root().to_bytes());
        transition_statement.extend_from_slice(&generation.to_be_bytes());
        transition_statement.extend_from_slice(&predecessor.to_bytes());
        transition_statement.extend_from_slice(&fixture.device_id.to_bytes());
        transition_statement.push(1);
        transition_statement.extend_from_slice(&device_id.to_bytes());
        append_public_keys(&mut transition_statement, &keys);
        transition_statement.extend_from_slice(&proof);
        let signature = fixture.recovery.sign(&transition_statement).to_bytes();
        let transition = DeviceTransition::from_signed_parts(
            fixture.manifest.identity_root(),
            generation,
            predecessor,
            fixture.device_id,
            action,
            signature,
        );
        fixture.manifest = apply_transition(&fixture.manifest, &transition)
            .expect("valid predecessor-bound enrollment");
        (device_id, authorization)
    }

    pub(super) fn append_public_keys(output: &mut Vec<u8>, keys: &DevicePublicKeys) {
        output.extend_from_slice(&keys.authorization_ed25519());
        output.extend_from_slice(&keys.olm_curve25519());
        output.extend_from_slice(&keys.olm_ed25519());
        output.extend_from_slice(&keys.mls_ed25519());
        output.extend_from_slice(&keys.route_prekey_x25519());
    }

    pub(super) fn event(fixture: &IdentityFixture, event_byte: u8, body: &str) -> DmTextEventV1 {
        let conversation = ConversationId::from_bytes([41; 32]);
        let event_id = EventId::from_bytes([event_byte; 32]);
        let statement = dm_text_authorization_statement(
            conversation,
            event_id,
            fixture.manifest.identity_root(),
            fixture.device_id,
            fixture.manifest.generation(),
            body,
        )
        .unwrap();
        let signature = fixture.authorization.sign(&statement).to_bytes();
        DmTextEventV1::from_signed_parts(
            conversation,
            event_id,
            fixture.manifest.identity_root(),
            fixture.device_id,
            fixture.manifest.generation(),
            body.to_owned(),
            signature,
        )
        .unwrap()
    }

    pub(super) fn repository() -> RepositoryContractModel {
        RepositoryContractModel::new(
            RepositoryProfile::new(1, 1).unwrap(),
            StoreGeneration::new(1).unwrap(),
            WriterEpoch::from_opaque_bytes([31; 16]).unwrap(),
            AuthenticatedStoreTip::from_opaque_bytes([32; 32]).unwrap(),
        )
    }

    pub(super) fn storage_keys() -> EvidenceStorageKeys<'static> {
        static PICKLE: [u8; 32] = [51; 32];
        static RATCHET: [u8; 32] = [52; 32];
        static CONTENT: [u8; 32] = [53; 32];
        EvidenceStorageKeys::new(&PICKLE, &RATCHET, &CONTENT).unwrap()
    }

    struct RecipientFixture {
        identity: IdentityFixture,
        route: RecipientRoute,
        prekey_bundle: OlmOneTimePrekeyBundleV1,
    }

    fn recipient_fixture() -> RecipientFixture {
        let (_route_private, route_public) = RouteKem::gen_keypair();
        let route_prekey: [u8; 32] = route_public
            .to_bytes()
            .as_slice()
            .try_into()
            .expect("X25519 public key width");
        let mut identity = identity_fixture(61, 62, 63, 64, route_prekey);
        identity.olm_account.generate_one_time_keys(1);
        let one_time_key = identity
            .olm_account
            .one_time_keys()
            .values()
            .next()
            .expect("one-time key")
            .to_bytes();
        let route = RecipientRoute::from_parts(
            identity.device_id,
            route_prekey,
            1,
            RouteDirection::Outbound,
            crate::OpaqueRouteHandle::from_bytes([71; 32]),
            Lane::Standard,
            ExpiryBucket::new(900).unwrap(),
        )
        .unwrap();
        let prekey_bundle = signed_prekey_bundle(
            &identity,
            identity.device_id,
            &identity.authorization,
            one_time_key,
            ExpiryBucket::new(1_000).unwrap(),
        );
        RecipientFixture {
            identity,
            route,
            prekey_bundle,
        }
    }

    fn author_fixture() -> IdentityFixture {
        let (_route_private, route_public) = RouteKem::gen_keypair();
        let route_prekey: [u8; 32] = route_public.to_bytes().as_slice().try_into().unwrap();
        identity_fixture(81, 82, 83, 84, route_prekey)
    }

    fn signed_prekey_bundle(
        fixture: &IdentityFixture,
        device_id: DeviceId,
        authorization: &SigningKey,
        one_time_key: [u8; 32],
        expiry: ExpiryBucket,
    ) -> OlmOneTimePrekeyBundleV1 {
        let olm_identity_key = fixture
            .manifest
            .device(device_id)
            .unwrap()
            .credential()
            .keys()
            .olm_curve25519();
        let statement = olm_one_time_prekey_authorization_statement(
            fixture.manifest.identity_root(),
            device_id,
            fixture.manifest.generation(),
            fixture.manifest.manifest_hash(),
            olm_identity_key,
            one_time_key,
            expiry,
        )
        .unwrap();
        OlmOneTimePrekeyBundleV1::from_signed_parts(
            fixture.manifest.identity_root(),
            device_id,
            fixture.manifest.generation(),
            fixture.manifest.manifest_hash(),
            olm_identity_key,
            one_time_key,
            expiry,
            authorization.sign(&statement).to_bytes(),
        )
        .unwrap()
    }

    fn probe_next(
        endpoint: &AtomicDmEvidenceEndpoint,
        device_id: DeviceId,
        event: &DmTextEventV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Vec<u8> {
        let current = endpoint.sessions.get(&device_id).unwrap();
        let mut session = clone_session(&current.session, keys.pickle).unwrap();
        let message = session.encrypt(encode_dm_text_event(event)).unwrap();
        let (message_type, bytes) = message.to_parts();
        encode_native_olm(message_type, &bytes).unwrap()
    }

    fn insert_recipient_session(
        endpoint: &mut AtomicDmEvidenceEndpoint,
        author: &IdentityFixture,
        recipient: &RecipientFixture,
    ) -> OpaqueStateHandle {
        endpoint
            .insert_new_outbound_session(
                &EvidenceSenderAccount::new(
                    &author.olm_account,
                    &author.manifest,
                    author.device_id,
                ),
                &EvidenceRecipientBinding::new(
                    &recipient.identity.manifest,
                    recipient.identity.device_id,
                    recipient.route.recipient_prekey(),
                ),
                &recipient.prekey_bundle,
                ExpiryBucket::new(800).unwrap(),
            )
            .unwrap()
    }

    #[cfg(feature = "native-linux-integration-evidence")]
    #[tokio::test]
    async fn native_structured_dm_survives_restart_and_exact_duplicate_recovery() {
        if std::env::var_os("WOBBEGONG_RUN_LINUX_STRUCTURED_ENDPOINT_TEST").is_none() {
            return;
        }
        let root = std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT")
            .expect("native structured endpoint test root must be explicit");
        let database_path = std::path::PathBuf::from(root).join("native-atomic-dm.db");
        let config = NativeRepositoryConfig::new(
            &database_path,
            SecretStoreHandle::generate().unwrap(),
            RepositoryProfile::new(1, 1).unwrap(),
        )
        .unwrap();
        let mut repository = LinuxEncryptedRepository::create(config.clone())
            .await
            .unwrap();
        let recipient = recipient_fixture();
        let author = author_fixture();
        let keys = storage_keys();
        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        let ratchet_handle = insert_recipient_session(&mut endpoint, &author, &recipient);
        let event = event(&author, 119, "native structured restart evidence");
        let routes = [recipient.route.clone()];
        let first_anchor = repository.anchor().as_store_anchor();
        let first = endpoint
            .prepare_and_commit_dm_native(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    first_anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &event,
                    &routes,
                    &keys,
                ),
            )
            .await
            .unwrap();
        assert_eq!(first.contract_commit().generation().get(), 2);
        assert!(!first.may_report_local_durable());
        let exact_submission = first.submissions()[0].clone();
        let content_handle = first.content_handle();
        let anchored = repository.anchor();
        assert!(
            repository
                .contract_model()
                .unwrap()
                .has_content_material(content_handle)
        );
        drop(repository);

        let mut repository = LinuxEncryptedRepository::open(config).await.unwrap();
        assert_eq!(repository.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(repository.anchor(), anchored);
        assert_eq!(
            repository
                .contract_model()
                .unwrap()
                .exact_attempt(exact_submission.durable_operation_id(), 1),
            Some(&exact_submission)
        );
        let mut restarted = AtomicDmEvidenceEndpoint::new();
        restarted
            .restore_committed_session(
                repository.contract_model().unwrap(),
                repository.anchor().as_store_anchor(),
                &EvidenceSenderAccount::new(
                    &author.olm_account,
                    &author.manifest,
                    author.device_id,
                ),
                &EvidenceRecipientBinding::new(
                    &recipient.identity.manifest,
                    recipient.identity.device_id,
                    recipient.route.recipient_prekey(),
                ),
                ratchet_handle,
                &keys,
            )
            .unwrap();
        let duplicate_anchor = repository.anchor().as_store_anchor();
        let duplicate = restarted
            .prepare_and_commit_dm_native(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    duplicate_anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &event,
                    &routes,
                    &keys,
                ),
            )
            .await
            .unwrap();
        assert_eq!(repository.anchor(), anchored);
        assert_eq!(duplicate.content_handle(), content_handle);
        assert_eq!(duplicate.submissions(), &[exact_submission]);
        assert!(!duplicate.may_report_local_durable());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn one_cas_contains_content_ratchet_exact_attempt_and_restart_state() {
        let recipient = recipient_fixture();
        let author = author_fixture();
        let keys = storage_keys();
        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        let handle = insert_recipient_session(&mut endpoint, &author, &recipient);
        let mut repository = repository();
        let anchor = repository.anchor();
        let first_event = event(&author, 91, "atomic and exact");
        let first_routes = [recipient.route.clone()];
        let committed = endpoint
            .prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new_with_recovery_retention(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &first_event,
                    &first_routes,
                    &keys,
                    700,
                )
                .unwrap(),
            )
            .unwrap();

        assert_eq!(committed.contract_commit().generation().get(), 2);
        assert!(!committed.may_report_local_durable());
        assert!(repository.has_content_material(committed.content_handle()));
        assert!(
            repository
                .recovery_catalog_record(committed.content_handle())
                .is_some()
        );
        let retained_content = repository
            .encrypted_content(committed.content_handle())
            .unwrap();
        assert_eq!(
            repository.recovered_object_state_nonce(committed.content_handle()),
            Some(sealed_value_nonce(retained_content.wrapped_content_key()).unwrap())
        );
        assert_eq!(repository.ratchet_version(handle), Some(1));
        assert_eq!(committed.submissions().len(), 1);
        let submission = &committed.submissions()[0];
        let operation_id = submission.durable_operation_id();
        assert_eq!(repository.exact_attempt(operation_id, 1), Some(submission));
        assert_eq!(
            repository.attempt_state(operation_id, 1),
            Some(AttemptState::IntentPersisted)
        );
        assert_eq!(
            repository
                .outbox_intent(operation_id)
                .unwrap()
                .expected_device_acknowledgements(),
            1
        );
        let decoded =
            decode_canonical_v1(submission.ciphertext().as_bytes(), DecodeLimits::default())
                .expect("repository retains a strict canonical envelope");
        assert_eq!(decoded.envelope().lane(), Lane::Standard);
        assert!(!format!("{committed:?}").contains("atomic and exact"));

        let mut restarted = AtomicDmEvidenceEndpoint::new();
        assert_eq!(
            restarted
                .restore_committed_session(
                    &repository,
                    repository.anchor(),
                    &EvidenceSenderAccount::new(
                        &author.olm_account,
                        &author.manifest,
                        author.device_id,
                    ),
                    &EvidenceRecipientBinding::new(
                        &recipient.identity.manifest,
                        recipient.identity.device_id,
                        recipient.route.recipient_prekey(),
                    ),
                    handle,
                    &keys,
                )
                .unwrap(),
            recipient.identity.device_id
        );
        let mut second_route = recipient.route;
        second_route.route_epoch = 2;
        second_route.route_handle = crate::OpaqueRouteHandle::from_bytes([72; 32]);
        let anchor = repository.anchor();
        let second_event = event(&author, 92, "restart advances once");
        let second_routes = [second_route];
        let second = restarted
            .prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &second_event,
                    &second_routes,
                    &keys,
                ),
            )
            .unwrap();
        assert_eq!(second.contract_commit().generation().get(), 3);
        assert_eq!(repository.ratchet_version(handle), Some(2));
    }

    #[test]
    fn failed_repository_cas_does_not_advance_live_olm_session() {
        let recipient = recipient_fixture();
        let author = author_fixture();
        let keys = storage_keys();
        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        let handle = insert_recipient_session(&mut endpoint, &author, &recipient);
        let mut repository = repository();
        let dm = event(&author, 93, "CAS failure must be inert");
        let before = probe_next(&endpoint, recipient.identity.device_id, &dm, &keys);
        let current = repository.anchor();
        let stale = StoreAnchor::new(
            current.generation(),
            current.writer_epoch(),
            AuthenticatedStoreTip::from_opaque_bytes([99; 32]).unwrap(),
        );
        let stale_routes = [recipient.route.clone()];
        assert!(matches!(
            endpoint.prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new_with_recovery_retention(
                    stale,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &dm,
                    &stale_routes,
                    &keys,
                    700,
                )
                .unwrap(),
            ),
            Err(EndpointError::RepositoryCommitFailure)
        ));
        assert_eq!(repository.generation().get(), 1);
        assert_eq!(repository.ratchet_version(handle), None);
        assert_eq!(repository.recovery_catalog_records().count(), 0);
        assert_eq!(
            probe_next(&endpoint, recipient.identity.device_id, &dm, &keys),
            before
        );

        let anchor = repository.anchor();
        let valid_routes = [recipient.route];
        let committed = endpoint
            .prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new_with_recovery_retention(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &dm,
                    &valid_routes,
                    &keys,
                    700,
                )
                .unwrap(),
            )
            .unwrap();
        assert!(repository.has_content_material(committed.content_handle()));
        assert!(
            repository
                .recovery_catalog_record(committed.content_handle())
                .is_some()
        );
        let retained_content = repository
            .encrypted_content(committed.content_handle())
            .unwrap();
        assert_eq!(
            repository.recovered_object_state_nonce(committed.content_handle()),
            Some(sealed_value_nonce(retained_content.wrapped_content_key()).unwrap())
        );
        assert_ne!(
            probe_next(&endpoint, recipient.identity.device_id, &dm, &keys),
            before
        );
    }

    #[test]
    fn authorization_key_route_and_storage_failures_are_bounded_and_inert() {
        let recipient = recipient_fixture();
        let author = author_fixture();
        let keys = storage_keys();
        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        insert_recipient_session(&mut endpoint, &author, &recipient);
        let mut repository = repository();

        let mut invalid_event = event(&author, 94, "signature must bind text");
        invalid_event.body.push('!');
        let anchor = repository.anchor();
        let invalid_routes = [recipient.route.clone()];
        assert!(matches!(
            endpoint.prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &invalid_event,
                    &invalid_routes,
                    &keys,
                ),
            ),
            Err(EndpointError::AuthorizationRejected)
        ));

        let (_wrong_private, wrong_public) = RouteKem::gen_keypair();
        let wrong_prekey: [u8; 32] = wrong_public.to_bytes().as_slice().try_into().unwrap();
        let wrong_route = RecipientRoute::from_parts(
            recipient.identity.device_id,
            wrong_prekey,
            1,
            RouteDirection::Outbound,
            crate::OpaqueRouteHandle::from_bytes([73; 32]),
            Lane::Standard,
            ExpiryBucket::new(900).unwrap(),
        )
        .unwrap();
        let anchor = repository.anchor();
        let wrong_event = event(&author, 95, "route is credential-bound");
        let wrong_routes = [wrong_route];
        assert!(matches!(
            endpoint.prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &wrong_event,
                    &wrong_routes,
                    &keys,
                ),
            ),
            Err(EndpointError::AuthorizationRejected)
        ));
        assert_eq!(repository.generation().get(), 1);

        assert!(matches!(
            EvidenceStorageKeys::new(&[0; 32], &[2; 32], &[3; 32]),
            Err(EndpointError::InvalidStorageKey)
        ));
        let rendered = EndpointError::AuthorizationRejected.to_string();
        assert_eq!(rendered, "secure endpoint failed (WB-END-013)");
        assert!(!rendered.contains("route is credential-bound"));
    }

    #[test]
    fn expired_prekeys_and_routes_fail_before_commit() {
        let recipient = recipient_fixture();
        let author = author_fixture();
        let keys = storage_keys();
        let mut expired = AtomicDmEvidenceEndpoint::new();
        assert_eq!(
            expired.insert_new_outbound_session(
                &EvidenceSenderAccount::new(
                    &author.olm_account,
                    &author.manifest,
                    author.device_id,
                ),
                &EvidenceRecipientBinding::new(
                    &recipient.identity.manifest,
                    recipient.identity.device_id,
                    recipient.route.recipient_prekey(),
                ),
                &recipient.prekey_bundle,
                ExpiryBucket::new(1_000).unwrap(),
            ),
            Err(EndpointError::InvalidExpiry)
        );
        assert!(expired.sessions.is_empty());

        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        insert_recipient_session(&mut endpoint, &author, &recipient);
        let mut repository = repository();
        let dm = event(&author, 106, "expired route is never committed");
        let routes = [recipient.route];
        let anchor = repository.anchor();
        assert!(matches!(
            endpoint.prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(900).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &dm,
                    &routes,
                    &keys,
                ),
            ),
            Err(EndpointError::InvalidExpiry)
        ));
        assert_eq!(repository.anchor(), anchor);
    }

    #[test]
    fn repeated_event_recovers_exact_result_without_a_second_ratchet_advance() {
        let recipient = recipient_fixture();
        let author = author_fixture();
        let keys = storage_keys();
        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        let handle = insert_recipient_session(&mut endpoint, &author, &recipient);
        let mut repository = repository();
        let dm = event(&author, 105, "one event has one application effect");
        let routes = [recipient.route.clone()];
        let anchor = repository.anchor();
        let first = endpoint
            .prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &dm,
                    &routes,
                    &keys,
                ),
            )
            .unwrap();
        let before = probe_next(&endpoint, recipient.identity.device_id, &dm, &keys);
        let generation = repository.generation();
        let anchor = repository.anchor();
        let retained = endpoint
            .prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &dm,
                    &routes,
                    &keys,
                ),
            )
            .unwrap();
        assert_eq!(retained.contract_commit(), first.contract_commit());
        assert_eq!(retained.content_handle(), first.content_handle());
        assert_eq!(
            retained.canonical_event_digest(),
            first.canonical_event_digest()
        );
        assert_eq!(retained.submissions(), first.submissions());
        assert_eq!(repository.generation(), generation);
        assert_eq!(repository.ratchet_version(handle), Some(1));
        assert_eq!(
            probe_next(&endpoint, recipient.identity.device_id, &dm, &keys),
            before
        );

        let changed = event(&author, 105, "same identifier cannot change content");
        let anchor = repository.anchor();
        assert!(matches!(
            endpoint.prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &changed,
                    &routes,
                    &keys,
                ),
            ),
            Err(EndpointError::EventReplay)
        ));
    }

    #[test]
    fn recipient_prekey_is_authenticated_and_consumed_across_senders() {
        let recipient = recipient_fixture();
        let first_author = author_fixture();
        let second_author = identity_fixture(111, 112, 113, 114, [115; 32]);
        let keys = storage_keys();
        let mut first_endpoint = AtomicDmEvidenceEndpoint::new();
        let mut second_endpoint = AtomicDmEvidenceEndpoint::new();
        insert_recipient_session(&mut first_endpoint, &first_author, &recipient);
        insert_recipient_session(&mut second_endpoint, &second_author, &recipient);
        let mut repository = repository();
        let first_event = event(&first_author, 116, "first authenticated prekey use");
        let routes = [recipient.route.clone()];
        let anchor = repository.anchor();
        first_endpoint
            .prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &first_author.manifest,
                    &recipient.identity.manifest,
                    &first_event,
                    &routes,
                    &keys,
                ),
            )
            .unwrap();
        let second_event = event(&second_author, 117, "second sender must not reuse it");
        let anchor = repository.anchor();
        assert!(matches!(
            second_endpoint.prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &second_author.manifest,
                    &recipient.identity.manifest,
                    &second_event,
                    &routes,
                    &keys,
                ),
            ),
            Err(EndpointError::PrekeyAlreadyConsumed)
        ));

        let mut tampered = recipient.prekey_bundle.clone();
        tampered.one_time_key[0] ^= 1;
        let mut rejected = AtomicDmEvidenceEndpoint::new();
        assert_eq!(
            rejected.insert_new_outbound_session(
                &EvidenceSenderAccount::new(
                    &first_author.olm_account,
                    &first_author.manifest,
                    first_author.device_id,
                ),
                &EvidenceRecipientBinding::new(
                    &recipient.identity.manifest,
                    recipient.identity.device_id,
                    recipient.route.recipient_prekey(),
                ),
                &tampered,
                ExpiryBucket::new(800).unwrap(),
            ),
            Err(EndpointError::AuthorizationRejected)
        );
    }

    #[test]
    fn sender_identity_restore_anchor_and_manifest_progress_fail_closed() {
        let recipient = recipient_fixture();
        let author = author_fixture();
        let impostor = author_fixture();
        let keys = storage_keys();
        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        assert_eq!(
            endpoint.insert_new_outbound_session(
                &EvidenceSenderAccount::new(
                    &impostor.olm_account,
                    &author.manifest,
                    author.device_id,
                ),
                &EvidenceRecipientBinding::new(
                    &recipient.identity.manifest,
                    recipient.identity.device_id,
                    recipient.route.recipient_prekey(),
                ),
                &recipient.prekey_bundle,
                ExpiryBucket::new(800).unwrap(),
            ),
            Err(EndpointError::AuthorizationRejected)
        );
        let handle = insert_recipient_session(&mut endpoint, &author, &recipient);
        let mut repository = repository();
        let dm = event(&author, 118, "restore is repository anchored");
        let routes = [recipient.route.clone()];
        let anchor = repository.anchor();
        endpoint
            .prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &dm,
                    &routes,
                    &keys,
                ),
            )
            .unwrap();
        let anchor = repository.anchor();
        let wrong_anchor = StoreAnchor::new(
            anchor.generation(),
            anchor.writer_epoch(),
            AuthenticatedStoreTip::from_opaque_bytes([119; 32]).unwrap(),
        );
        let mut restarted = AtomicDmEvidenceEndpoint::new();
        assert_eq!(
            restarted.restore_committed_session(
                &repository,
                wrong_anchor,
                &EvidenceSenderAccount::new(
                    &author.olm_account,
                    &author.manifest,
                    author.device_id,
                ),
                &EvidenceRecipientBinding::new(
                    &recipient.identity.manifest,
                    recipient.identity.device_id,
                    recipient.route.recipient_prekey(),
                ),
                handle,
                &keys,
            ),
            Err(EndpointError::RepositoryCommitFailure)
        );

        let retained = ManifestHash::from_bytes([1; 32]);
        assert_eq!(
            check_manifest_progress(1, retained, 3, ManifestHash::from_bytes([2; 32]), None),
            Err(EndpointError::AuthorizationRollback)
        );
        assert_eq!(
            check_manifest_progress(
                1,
                retained,
                2,
                ManifestHash::from_bytes([2; 32]),
                Some(ManifestHash::from_bytes([3; 32])),
            ),
            Err(EndpointError::AuthorizationRollback)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn restore_requires_coupled_prekey_and_state_nonce_claims() {
        let recipient = recipient_fixture();
        let author = author_fixture();
        let keys = storage_keys();
        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        let handle = insert_recipient_session(&mut endpoint, &author, &recipient);
        let mut committed_repository = repository();
        let dm = event(&author, 120, "ratchet claims are coupled");
        let routes = [recipient.route.clone()];
        let anchor = committed_repository.anchor();
        endpoint
            .prepare_and_commit_dm(
                &mut committed_repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &dm,
                    &routes,
                    &keys,
                ),
            )
            .unwrap();
        let sealed = committed_repository.ratchet_state(handle).unwrap().clone();
        let decoded = open_ratchet_state(handle, &sealed, &keys).unwrap();
        let nonce = sealed_value_nonce(&sealed).unwrap();

        let mut missing_prekey = repository();
        let anchor = missing_prekey.anchor();
        missing_prekey
            .transact(
                RepositoryTransaction::new(
                    anchor.generation(),
                    anchor.writer_epoch(),
                    anchor.tip(),
                    AuthenticatedStoreTip::from_opaque_bytes([121; 32]).unwrap(),
                    vec![
                        RepositoryMutation::AdvanceRatchet(
                            RatchetAdvance::new(handle, 0, 1, sealed.clone()).unwrap(),
                        ),
                        RepositoryMutation::ClaimStateAeadNonce(nonce),
                    ],
                )
                .unwrap(),
            )
            .unwrap();
        let mut restored = AtomicDmEvidenceEndpoint::new();
        assert_eq!(
            restored.restore_committed_session(
                &missing_prekey,
                missing_prekey.anchor(),
                &EvidenceSenderAccount::new(
                    &author.olm_account,
                    &author.manifest,
                    author.device_id,
                ),
                &EvidenceRecipientBinding::new(
                    &recipient.identity.manifest,
                    recipient.identity.device_id,
                    recipient.route.recipient_prekey(),
                ),
                handle,
                &keys,
            ),
            Err(EndpointError::InvalidSessionState)
        );

        let mut missing_nonce = repository();
        let anchor = missing_nonce.anchor();
        missing_nonce
            .transact(
                RepositoryTransaction::new(
                    anchor.generation(),
                    anchor.writer_epoch(),
                    anchor.tip(),
                    AuthenticatedStoreTip::from_opaque_bytes([122; 32]).unwrap(),
                    vec![
                        RepositoryMutation::AdvanceRatchet(
                            RatchetAdvance::new(handle, 0, 1, sealed).unwrap(),
                        ),
                        RepositoryMutation::ConsumePrekey(decoded.prekey_claim),
                    ],
                )
                .unwrap(),
            )
            .unwrap();
        let mut restored = AtomicDmEvidenceEndpoint::new();
        assert_eq!(
            restored.restore_committed_session(
                &missing_nonce,
                missing_nonce.anchor(),
                &EvidenceSenderAccount::new(
                    &author.olm_account,
                    &author.manifest,
                    author.device_id,
                ),
                &EvidenceRecipientBinding::new(
                    &recipient.identity.manifest,
                    recipient.identity.device_id,
                    recipient.route.recipient_prekey(),
                ),
                handle,
                &keys,
            ),
            Err(EndpointError::InvalidSessionState)
        );
    }

    #[test]
    fn registered_ack_signature_binds_every_declared_field() {
        let author = author_fixture();
        let mut ack = crate::DeviceAckEventV1::from_signed_parts(
            EventId::from_bytes([1; 32]),
            EventId::from_bytes([2; 32]),
            author.manifest.identity_root(),
            author.device_id,
            author.manifest.generation(),
            [1; 64],
        )
        .unwrap();
        ack.authorization_signature = author
            .authorization
            .sign(&device_ack_authorization_statement(&ack))
            .to_bytes();
        let encoded = encode_canonical_device_ack_v1(&ack);
        let decoded =
            decode_canonical_device_ack_v1(encoded.as_bytes(), MAX_DEVICE_ACK_EVENT_BYTES_V1)
                .unwrap()
                .to_event();
        verify_device_authorization(
            &author.manifest,
            decoded.acknowledging_device(),
            &device_ack_authorization_statement(&decoded),
            decoded.authorization_signature(),
        )
        .unwrap();
        for field in 0..6 {
            let mut changed = decoded.clone();
            match field {
                0 => changed.ack_event_id = EventId::from_bytes([3; 32]),
                1 => changed.acknowledged_event_id = EventId::from_bytes([4; 32]),
                2 => {
                    changed.acknowledging_identity =
                        IdentityRoot::from_bytes(signing(91).verifying_key().to_bytes()).unwrap();
                }
                3 => changed.acknowledging_device = DeviceId::from_bytes([5; 32]),
                4 => changed.acknowledging_manifest_generation += 1,
                _ => changed.authorization_signature[0] ^= 1,
            }
            assert!(
                verify_device_authorization(
                    &author.manifest,
                    author.device_id,
                    &device_ack_authorization_statement(&changed),
                    changed.authorization_signature()
                )
                .is_err()
            );
        }
        assert_ne!(
            &device_ack_authorization_statement(&decoded)[..],
            encode_canonical_device_ack_v1(&decoded).as_bytes()
        );
    }

    #[test]
    fn registered_path_context_rejects_every_changed_info_or_aad_byte() {
        use hpke::{OpModeR, single_shot_open};
        let (private, public) = RouteKem::gen_keypair();
        let route = RecipientRoute::from_parts(
            DeviceId::from_bytes([11; 32]),
            public.to_bytes().as_slice().try_into().unwrap(),
            1,
            RouteDirection::Outbound,
            crate::OpaqueRouteHandle::from_bytes([12; 32]),
            crate::Lane::Standard,
            ExpiryBucket::new(u64::MAX).unwrap(),
        )
        .unwrap();
        let operation = CarrierOperationId::from_opaque_bytes([13; 32]).unwrap();
        let wrapped = wrap_route(operation, &route, b"synthetic context fixture").unwrap();
        let frame =
            decode_canonical_path_hpke_frame_v1(&wrapped, MAX_PATH_HPKE_FRAME_BYTES_V1).unwrap();
        let encapped =
            <RouteKem as KemTrait>::EncappedKey::from_bytes(&frame.encapsulated_key()).unwrap();
        let info = route_info(&route);
        let aad = route_aad(operation, &route);
        let open = |info: &[u8], aad: &[u8]| {
            single_shot_open::<RouteAead, RouteKdf, RouteKem>(
                &OpModeR::Base,
                &private,
                &encapped,
                info,
                frame.ciphertext(),
                aad,
            )
        };
        assert_eq!(open(&info, &aad).unwrap(), b"synthetic context fixture");
        assert_eq!(
            &info[ROUTE_INFO_DOMAIN.len()..ROUTE_INFO_DOMAIN.len() + 10],
            &[0, 23, 0, 1, 0, 32, 0, 1, 0, 1]
        );
        assert_eq!(
            &aad[ROUTE_AAD_DOMAIN.len()..ROUTE_AAD_DOMAIN.len() + 6],
            &[0, 23, 0, 1, 0, 1]
        );
        for offset in 0..info.len() {
            let mut changed = info.clone();
            changed[offset] ^= 1;
            assert!(open(&changed, &aad).is_err());
        }
        for offset in 0..aad.len() {
            let mut changed = aad.clone();
            changed[offset] ^= 1;
            assert!(open(&info, &changed).is_err());
        }
        let mut legacy_info = info.clone();
        legacy_info.drain(ROUTE_INFO_DOMAIN.len()..ROUTE_INFO_DOMAIN.len() + 2);
        assert!(open(&legacy_info, &aad).is_err());
        assert!(wrap_route(operation, &route, &[]).is_err());
        assert!(wrap_route(operation, &route, &vec![0; MAX_PATH_INNER_BYTES_V1 + 1]).is_err());
    }

    #[test]
    fn canonical_dm_decoding_never_substitutes_for_authorization() {
        let source = identity_fixture(1, 2, 20, 7, [0x30; 32]);
        let retained =
            validate_sender_account(&source.olm_account, &source.manifest, source.device_id)
                .unwrap();
        let signed = event(&source, 12, "signed synthetic DM");
        let encoded = encode_canonical_dm_text_v1(&signed);
        let decoded =
            decode_canonical_dm_text_v1(encoded.as_bytes(), DmTextDecodeLimits::default()).unwrap();
        assert_eq!(decoded.to_event(), signed);
        assert!(validate_author_event(retained, &source.manifest, &decoded.to_event()).is_ok());

        // Every case is well-formed canonical CBOR. It must remain possible to
        // parse a forgery, but it must never pass the separate authorization gate.
        let other = identity_fixture(3, 4, 30, 8, [0x31; 32]);
        for field in 0..7 {
            let mut forged = signed.clone();
            match field {
                0 => forged.body.push('!'),
                1 => forged.conversation_id = ConversationId::from_bytes([77; 32]),
                2 => forged.event_id = EventId::from_bytes([78; 32]),
                3 => forged.author_identity = other.manifest.identity_root(),
                4 => forged.author_device = other.device_id,
                5 => forged.author_manifest_generation += 1,
                _ => forged.authorization_signature[0] ^= 1,
            }
            let encoded = encode_canonical_dm_text_v1(&forged);
            let parsed =
                decode_canonical_dm_text_v1(encoded.as_bytes(), DmTextDecodeLimits::default())
                    .unwrap();
            assert!(matches!(
                validate_author_event(retained, &source.manifest, &parsed.to_event()),
                Err(EndpointError::AuthorizationRejected)
            ));
        }
    }

    #[test]
    fn canonical_dm_vector_is_crypto_valid_against_authenticated_source_history() {
        fn fixed_hex<const N: usize>(encoded: &str) -> [u8; N] {
            assert_eq!(encoded.len(), N * 2);
            let mut decoded = [0_u8; N];
            for (index, byte) in decoded.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&encoded[index * 2..index * 2 + 2], 16).unwrap();
            }
            decoded
        }

        fn published_segment(source: &str) -> Option<&str> {
            source
                .lines()
                .skip_while(|line| *line != "vector=DM-TEXT-POSITIVE-001")
                .skip(1)
                .take_while(|line| !line.is_empty())
                .find(|line| line.starts_with("segments="))
        }

        let published = include_str!("../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
        let normalized = published.replace("\r\n", "\n");
        assert_eq!(
            published_segment(published),
            published_segment(&normalized.replace('\n', "\r\n"))
        );

        let source = identity_fixture(1, 2, 20, 7, [0x30; 32]);
        let history =
            wobbegong_secure_identity_wire::encode_identity_history_v1(&source.manifest, &[])
                .unwrap();
        let expected_root =
            fixed_hex::<32>("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c");
        assert_eq!(
            history.current_manifest().identity_root().to_bytes(),
            expected_root
        );
        let conversation = ConversationId::from_bytes([0x09; 32]);
        let event_id = EventId::from_bytes([0x0c; 32]);
        let statement = dm_text_authorization_statement(
            conversation,
            event_id,
            history.current_manifest().identity_root(),
            source.device_id,
            history.current_manifest().generation(),
            "hi",
        )
        .unwrap();
        let signature = source.authorization.sign(&statement).to_bytes();
        let expected_signature = fixed_hex::<64>(
            "a80f947d8b30c6fa882553db94dc2dde486339d135ddec147a5c32138ec4aa6437d3170c0d38b7c80acb25d1696504fba55d7401623a9b4aa0c9ec277f610f0c",
        );
        assert_eq!(signature, expected_signature);
        verify_device_authorization(
            history.current_manifest(),
            source.device_id,
            &statement,
            signature,
        )
        .unwrap();
        let dm = DmTextEventV1::from_signed_parts(
            conversation,
            event_id,
            history.current_manifest().identity_root(),
            source.device_id,
            history.current_manifest().generation(),
            "hi".to_owned(),
            signature,
        )
        .unwrap();
        let encoded = encode_dm_text_event(&dm);
        let mut expected = vec![0xa9, 0x00, 0x0a, 0x01, 0x02, 0x02, 0x58, 0x20];
        expected.extend_from_slice(&[0x0c; 32]);
        expected.extend_from_slice(&[0x03, 0x58, 0x20]);
        expected.extend_from_slice(&expected_root);
        expected.extend_from_slice(&[0x04, 0x58, 0x20]);
        expected.extend_from_slice(&[0x07; 32]);
        expected.extend_from_slice(&[0x05, 0x58, 0x20]);
        expected.extend_from_slice(&[0x09; 32]);
        expected.extend_from_slice(&[0x06, 0x01, 0x07, 0x62, b'h', b'i', 0x08, 0x58, 0x40]);
        expected.extend_from_slice(&expected_signature);
        assert_eq!(encoded, expected, "must match DM-TEXT-POSITIVE-001 exactly");
        let mut expected_hex = String::with_capacity(expected.len() * 2);
        for byte in &expected {
            std::fmt::Write::write_fmt(&mut expected_hex, format_args!("{byte:02x}")).unwrap();
        }
        let expected_segment = format!("segments=HEX({expected_hex})");
        assert_eq!(
            published_segment(published),
            Some(expected_segment.as_str())
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn every_active_recipient_device_gets_one_distinct_atomic_ratchet() {
        let mut recipient = recipient_fixture();
        let mut second_account = Account::new();
        second_account.generate_one_time_keys(1);
        let second_one_time_key = second_account
            .one_time_keys()
            .values()
            .next()
            .unwrap()
            .to_bytes();
        let (_second_route_private, second_route_public) = RouteKem::gen_keypair();
        let second_route_prekey: [u8; 32] = second_route_public
            .to_bytes()
            .as_slice()
            .try_into()
            .unwrap();
        let (second_device, second_authorization) = enroll_fixture_device(
            &mut recipient.identity,
            101,
            102,
            &second_account,
            second_route_prekey,
        );
        let second_route = RecipientRoute::from_parts(
            second_device,
            second_route_prekey,
            1,
            RouteDirection::Outbound,
            crate::OpaqueRouteHandle::from_bytes([103; 32]),
            Lane::Standard,
            ExpiryBucket::new(900).unwrap(),
        )
        .unwrap();
        let author = author_fixture();
        let keys = storage_keys();
        recipient.prekey_bundle = signed_prekey_bundle(
            &recipient.identity,
            recipient.identity.device_id,
            &recipient.identity.authorization,
            recipient.prekey_bundle.one_time_key,
            ExpiryBucket::new(1_000).unwrap(),
        );
        let second_prekey_bundle = signed_prekey_bundle(
            &recipient.identity,
            second_device,
            &second_authorization,
            second_one_time_key,
            ExpiryBucket::new(1_000).unwrap(),
        );
        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        let first_handle = insert_recipient_session(&mut endpoint, &author, &recipient);
        let second_handle = endpoint
            .insert_new_outbound_session(
                &EvidenceSenderAccount::new(
                    &author.olm_account,
                    &author.manifest,
                    author.device_id,
                ),
                &EvidenceRecipientBinding::new(
                    &recipient.identity.manifest,
                    second_device,
                    second_route_prekey,
                ),
                &second_prekey_bundle,
                ExpiryBucket::new(800).unwrap(),
            )
            .unwrap();
        let dm = event(&author, 104, "fanout is one logical event");
        let mut repository = repository();

        let incomplete = [recipient.route.clone()];
        let anchor = repository.anchor();
        assert!(matches!(
            endpoint.prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &dm,
                    &incomplete,
                    &keys,
                ),
            ),
            Err(EndpointError::RecipientBounds)
        ));
        assert_eq!(repository.generation().get(), 1);

        let complete = [recipient.route, second_route];
        let anchor = repository.anchor();
        let committed = endpoint
            .prepare_and_commit_dm(
                &mut repository,
                &AtomicDmEvidenceRequest::new(
                    anchor,
                    ExpiryBucket::new(800).unwrap(),
                    &author.manifest,
                    &recipient.identity.manifest,
                    &dm,
                    &complete,
                    &keys,
                ),
            )
            .unwrap();
        assert_eq!(committed.submissions().len(), 2);
        assert_ne!(
            committed.submissions()[0].durable_operation_id(),
            committed.submissions()[1].durable_operation_id()
        );
        assert_ne!(
            committed.submissions()[0].ciphertext().as_bytes(),
            committed.submissions()[1].ciphertext().as_bytes()
        );
        assert_eq!(repository.ratchet_version(first_handle), Some(1));
        assert_eq!(repository.ratchet_version(second_handle), Some(1));
    }

    #[test]
    fn production_gates_remain_closed_with_evidence_feature() {
        const _: [(); 1] = [(); ATOMIC_DM_INTEGRATION_EVIDENCE_AVAILABLE as usize];
        const _: [(); 0] = [(); PRODUCTION_ATOMIC_DM_PREPARE_ENABLED as usize];
        const _: [(); 0] = [(); LOCAL_DURABILITY_REPORTING_ENABLED as usize];
        const _: [(); 0] = [(); PRODUCTION_REMOTE_SEND_ENABLED as usize];
    }

    #[test]
    fn first_native_olm_message_remains_a_prekey_message() {
        let mut recipient = recipient_fixture();
        let author = author_fixture();
        let keys = storage_keys();
        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        insert_recipient_session(&mut endpoint, &author, &recipient);
        let dm = event(&author, 97, "independent Olm encoding");
        let expected_plaintext = encode_dm_text_event(&dm);
        let inner = probe_next(&endpoint, recipient.identity.device_id, &dm, &keys);
        let frame =
            decode_canonical_olm_message_frame_v1(&inner, MAX_OLM_MESSAGE_FRAME_BYTES_V1).unwrap();
        let message = OlmMessage::from_parts(frame.message_type(), frame.native_bytes()).unwrap();
        let OlmMessage::PreKey(prekey) = message else {
            panic!("first outbound message must establish an Olm prekey session");
        };
        let inbound = recipient
            .identity
            .olm_account
            .create_inbound_session(
                SessionConfig::version_1(),
                author.olm_account.curve25519_key(),
                &prekey,
            )
            .expect("independent recipient accepts native Vodozemac bytes");
        assert_eq!(inbound.plaintext, expected_plaintext);
        let incoming =
            decode_canonical_dm_text_v1(&inbound.plaintext, DmTextDecodeLimits::default()).unwrap();
        let retained =
            validate_sender_account(&author.olm_account, &author.manifest, author.device_id)
                .unwrap();
        assert!(validate_author_event(retained, &author.manifest, &incoming.to_event()).is_ok());
        assert_eq!(incoming.to_event(), dm);
    }
}

#[cfg(test)]
mod private_parser_campaign;
