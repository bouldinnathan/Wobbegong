//! Evidence-only selected-history recovery and cooperative owned deletion.
//!
//! The older binary recovery frames retained here are deliberately unregistered
//! test evidence. The separately named registered path consumes secure-v1
//! schemas 19--22 through `wobbegong-secure-recovery-wire`. Both paths remain
//! evidence-only, and every product recovery/delete gate stays closed.

use std::collections::BTreeSet;
use std::fmt::{Debug, Formatter};

use ed25519_dalek::{Signer, SigningKey};
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, kem::Kem as KemTrait, single_shot_open,
    single_shot_seal,
};
use sha2::{Digest, Sha256};
use wobbegong_carrier_api::OpaqueDeleteCapability;
use wobbegong_secure_identity::{
    DeviceCredential, DeviceId, DeviceManifest, DevicePublicKeys, DeviceTransition, IdentityRoot,
    ManifestHash, TransitionAction, apply_transition, decode_device_manifest_v1,
    encode_device_manifest_v1, verify_device_authorization, verify_pending_device_authorization,
};
use wobbegong_secure_identity_wire::{
    CanonicalIdentityHistoryV1, DecodeLimits as IdentityHistoryDecodeLimits,
    decode_canonical_identity_history_v1, encode_identity_history_v1,
};
use wobbegong_secure_recovery_wire::{
    CanonicalRecoveryOfferV1 as CanonicalRegisteredRecoveryOfferV1,
    CanonicalRecoveryPayloadV1 as CanonicalRegisteredRecoveryPayloadV1,
    CanonicalRecoverySelectionV1 as CanonicalRegisteredRecoverySelectionV1,
    CanonicalRecoveryTransferChunkV1 as CanonicalRegisteredRecoveryTransferChunkV1,
    DecodeLimits as RecoveryWireDecodeLimits, MAX_RECOVERY_CONTACT_HISTORIES_V1,
    RecoveryLiveItemV1 as RegisteredRecoveryLiveItemV1,
    RecoveryOfferV1 as RegisteredRecoveryOfferV1,
    RecoveryPayloadItemV1 as RegisteredRecoveryPayloadItemV1,
    RecoveryPayloadV1 as RegisteredRecoveryPayloadV1,
    RecoveryTombstoneItemV1 as RegisteredRecoveryTombstoneItemV1, RecoveryTransferChunkHeaderV1,
    RecoveryTransferChunkV1, chunk_range_v1 as registered_recovery_chunk_range_v1,
    decode_canonical_recovery_payload_v1, decode_canonical_recovery_transfer_chunk_v1,
    encode_recovery_offer_v1, encode_recovery_payload_v1, encode_recovery_transfer_chunk_v1,
    recovery_chunk_count_v1, recovery_claim_v1, recovery_hpke_aad_v1, recovery_hpke_info_v1,
    recovery_offer_authorization_statement_v1, recovery_payload_authorization_statement_v1,
};
use wobbegong_secure_repository::{
    ContractCommit, DeletionState, IdentityHistoryStateRecord, IdentityStateRecord,
    OpaqueStateHandle, PendingRecoveryOfferRecord, PinnedContactHistoryRecord,
    RecoveryCatalogRecord, RecoveryExportHistoryAdvance, RecoveryExportHistoryRecord,
    RecoveryExportIdentityAdvance, RecoveryImportBatch, RecoveryImportHistoryInstall,
    RecoveryImportIdentityInstall, RepositoryContractModel, RepositoryError, RepositoryMutation,
    RepositoryTransaction, SealedState, StateAeadNonce, StoreAnchor, TombstoneRecord,
};
use zeroize::Zeroizing;

use super::{
    AEAD_TAG_BYTES, CONTENT_MATERIAL_MAGIC, DmTextEventV1, EndpointError, EvidenceStorageKeys,
    ExpiryBucket, RouteAead, RouteKdf, RouteKem, SEALED_VALUE_VERSION, aead_open, aead_seal,
    encode_dm_text_event, open_content_for_recovery_digest, open_content_for_transfer,
    random_nonzero, seal_content_with_capability, sealed_state, sealed_value_nonce,
    state_aead_nonce,
};
use crate::{ConversationId, DeleteOwnedEventV1, EventId, MAX_TEXT_BODY_BYTES};

#[cfg(feature = "native-linux-integration-evidence")]
#[path = "native_recovery_offer_admission.rs"]
mod native_offer_admission;

/// Recovery/deletion integration exists only behind the nondefault evidence feature.
pub const RECOVERY_DELETE_INTEGRATION_EVIDENCE_AVAILABLE: bool = true;
/// Evidence recovery cannot unlock or enroll a production client.
pub const PRODUCTION_RECOVERY_ENABLED: bool = false;
/// Evidence deletion cannot enable a product receive/delete path.
pub const PRODUCTION_OWNED_DELETE_ENABLED: bool = false;
/// Recovery imports never install source Olm or MLS state.
pub const RECOVERY_SESSION_STATE_IMPORT_ENABLED: bool = false;
/// Maximum selected conversations in one evidence transfer.
pub const MAX_RECOVERY_CONVERSATIONS: usize = 32;
/// Maximum live objects plus tombstones in one evidence transfer.
pub const MAX_RECOVERY_ITEMS: usize = 128;
/// Maximum complete evidence-local sealed recovery transfer.
pub const MAX_RECOVERY_TRANSFER_BYTES: usize = 1024 * 1024;

const RECOVERY_OFFER_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-offer-evidence\0";
const RECOVERY_CLAIM_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-claim-evidence\0";
const RECOVERY_TRANSFER_AUTH_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.recovery-transfer-authorization-evidence\0";
const RECOVERY_HPKE_INFO_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-hpke-info-evidence\0";
const RECOVERY_HPKE_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-hpke-aad-evidence\0";
const DELETE_AUTH_DOMAIN: &[u8] = b"wobbegong.secure-v1.delete-owned-authorization\0";
const DELETE_REPLAY_DOMAIN: &[u8] = b"wobbegong.secure-v1.delete-owned-replay\0";
const TOMBSTONE_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.tombstone-aes256-gcm-siv\0";
const IDENTITY_COMMITMENT_DOMAIN: &[u8] = b"wobbegong.secure-v1.identity-state-root\0";
const DEVICE_COMMITMENT_DOMAIN: &[u8] = b"wobbegong.secure-v1.identity-state-device\0";
const MANIFEST_STATE_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.identity-state-aes256-gcm-siv\0";
const DEVICE_SECRETS_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-secrets-aes256-gcm-siv\0";
const TARGET_INSTALL_AUTH_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.recovery-target-install-authorization\0";
const RECOVERY_TRANSFER_MAGIC: &[u8; 8] = b"WBGRT001";
const RECOVERY_PAYLOAD_MAGIC: &[u8; 8] = b"WBGRP001";
const TOMBSTONE_MAGIC: &[u8; 8] = b"WBGTS001";
const DEVICE_SECRETS_MAGIC: &[u8; 8] = b"WBGKEY01";
const RECOVERY_TRANSFER_VERSION: u8 = 1;
const RECOVERY_EVIDENCE_OBJECT_ID: u16 = 0xff01;
const RECOVERY_HPKE_PROFILE_ID: u16 = 1;
const RECOVERY_KEM_ID_X25519_HKDF_SHA256: u16 = 0x0020;
const RECOVERY_KDF_ID_HKDF_SHA256: u16 = 0x0001;
const RECOVERY_AEAD_ID_AES_128_GCM: u16 = 0x0001;

const REGISTERED_RECOVERY_TARGET_SECRETS_MAGIC: &[u8; 8] = b"WBGRSK01";
const REGISTERED_RECOVERY_TRANSFER_SET_MAGIC: &[u8; 8] = b"WBGRS001";
const REGISTERED_RECOVERY_CATALOG_MAGIC: &[u8; 8] = b"WBGRC001";
const REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.recovery-pending-target-secrets\0";
const REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.recovery-pending-target-key\0";
const REGISTERED_RECOVERY_TRANSFER_SET_AAD_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.recovery-transfer-set\0";
const REGISTERED_RECOVERY_HISTORY_AAD_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.recovery-identity-history\0";
const REGISTERED_RECOVERY_CONTACT_AAD_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.recovery-contact-history\0";
const REGISTERED_RECOVERY_CATALOG_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-catalog\0";
const REGISTERED_RECOVERY_INSTALLED_DEVICE_MAGIC: &[u8; 8] = b"WBGKEY02";
const REGISTERED_RECOVERY_INSTALL_AUTH_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.recovery-installed-target-v1\0";

/// A target-only HPKE private key and one-use random QR challenge.
///
/// This evidence type deliberately implements neither `Debug` nor `Clone`.
pub struct RecoveryRecipientSecretV1 {
    private_key: <RouteKem as KemTrait>::PrivateKey,
    public_key: [u8; 32],
    challenge: [u8; 32],
}

impl RecoveryRecipientSecretV1 {
    /// Generates evidence-only recipient material from operating-system entropy.
    ///
    /// # Errors
    ///
    /// Returns a bounded entropy error when the challenge cannot be generated.
    pub fn generate() -> Result<Self, EndpointError> {
        let (private_key, public_key) = RouteKem::gen_keypair();
        let encoded = public_key.to_bytes();
        let mut public = [0_u8; 32];
        public.copy_from_slice(encoded.as_slice());
        Ok(Self {
            private_key,
            public_key: public,
            challenge: random_nonzero::<32>()?,
        })
    }

    /// Returns the one-use X25519 recipient public key rendered in the QR offer.
    #[must_use]
    pub const fn recipient_public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Returns the complete 256-bit one-use challenge rendered in the QR offer.
    #[must_use]
    pub const fn challenge(&self) -> [u8; 32] {
        self.challenge
    }
}

/// Fresh target device role secrets bound to one recovery recipient.
///
/// This evidence type owns private Ed25519, Olm, MLS, route, and one-use HPKE
/// material. It deliberately implements neither `Debug` nor `Clone`.
pub struct RecoveryTargetDeviceSecretsV1 {
    recipient: RecoveryRecipientSecretV1,
    authorization: SigningKey,
    olm_account: vodozemac::olm::Account,
    mls_signing: SigningKey,
    route_private: <RouteKem as KemTrait>::PrivateKey,
}

impl RecoveryTargetDeviceSecretsV1 {
    /// Validates every private role against the pending public credential.
    ///
    /// # Errors
    ///
    /// Any key mismatch fails closed before an offer can be installed.
    pub fn new(
        pending_credential: &DeviceCredential,
        recipient: RecoveryRecipientSecretV1,
        authorization: SigningKey,
        olm_account: vodozemac::olm::Account,
        mls_signing: SigningKey,
        route_private: <RouteKem as KemTrait>::PrivateKey,
    ) -> Result<Self, EndpointError> {
        let keys = pending_credential.keys();
        let route_public = RouteKem::sk_to_pk(&route_private).to_bytes();
        if keys.authorization_ed25519() != authorization.verifying_key().to_bytes()
            || keys.olm_curve25519() != olm_account.curve25519_key().to_bytes()
            || keys.olm_ed25519() != *olm_account.ed25519_key().as_bytes()
            || keys.mls_ed25519() != mls_signing.verifying_key().to_bytes()
            || keys.route_prekey_x25519() != route_public.as_slice()
        {
            return Err(EndpointError::RecoveryOfferRejected);
        }
        Ok(Self {
            recipient,
            authorization,
            olm_account,
            mls_signing,
            route_private,
        })
    }

    /// Returns the one-use HPKE public key rendered in the QR offer.
    #[must_use]
    pub const fn recipient_public_key(&self) -> [u8; 32] {
        self.recipient.recipient_public_key()
    }

    /// Returns the one-use random QR challenge.
    #[must_use]
    pub const fn challenge(&self) -> [u8; 32] {
        self.recipient.challenge()
    }
}

/// A pending-device-signed recovery QR offer.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryOfferV1 {
    identity_root: IdentityRoot,
    manifest_generation: u64,
    manifest_hash: ManifestHash,
    pending_credential: DeviceCredential,
    recipient_public_key: [u8; 32],
    challenge: [u8; 32],
    expiry: ExpiryBucket,
    pending_device_signature: [u8; 64],
}

impl RecoveryOfferV1 {
    /// Constructs a signed but not yet authenticated recovery offer.
    ///
    /// Source preparation re-verifies the pending-device signature, exact
    /// manifest binding, X25519 key, challenge, and expiry.
    ///
    /// # Errors
    ///
    /// Rejects reserved keys/challenges/signatures and invalid X25519 material.
    #[allow(clippy::too_many_arguments)]
    pub fn from_signed_parts(
        identity_root: IdentityRoot,
        manifest_generation: u64,
        manifest_hash: ManifestHash,
        pending_credential: DeviceCredential,
        recipient_public_key: [u8; 32],
        challenge: [u8; 32],
        expiry: ExpiryBucket,
        pending_device_signature: [u8; 64],
    ) -> Result<Self, EndpointError> {
        if manifest_generation == 0
            || manifest_hash.to_bytes() == [0; 32]
            || recipient_public_key == [0; 32]
            || challenge == [0; 32]
            || pending_device_signature == [0; 64]
            || <RouteKem as KemTrait>::PublicKey::from_bytes(&recipient_public_key).is_err()
        {
            return Err(EndpointError::RecoveryOfferRejected);
        }
        Ok(Self {
            identity_root,
            manifest_generation,
            manifest_hash,
            pending_credential,
            recipient_public_key,
            challenge,
            expiry,
            pending_device_signature,
        })
    }

    /// Returns the pending device identifier.
    #[must_use]
    pub const fn pending_device(&self) -> DeviceId {
        self.pending_credential.device_id()
    }

    /// Returns the coarse one-use offer expiry bucket.
    #[must_use]
    pub const fn expiry(&self) -> ExpiryBucket {
        self.expiry
    }
}

impl Debug for RecoveryOfferV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryOfferV1")
            .field("identity_root", &self.identity_root)
            .field("manifest_generation", &self.manifest_generation)
            .field("manifest_hash", &self.manifest_hash)
            .field("pending_device", &self.pending_credential.device_id())
            .field("recipient_public_key", &"[REDACTED]")
            .field("challenge", &"[REDACTED]")
            .field("expiry", &self.expiry)
            .field("pending_device_signature", &"[REDACTED]")
            .finish()
    }
}

/// Exact pending-device statement bound to the one-use recovery offer.
///
/// # Errors
///
/// Rejects reserved generations, hashes, keys, or challenges.
#[allow(clippy::too_many_arguments)]
pub fn recovery_offer_authorization_statement(
    identity_root: IdentityRoot,
    manifest_generation: u64,
    manifest_hash: ManifestHash,
    pending_credential: &DeviceCredential,
    recipient_public_key: [u8; 32],
    challenge: [u8; 32],
    expiry: ExpiryBucket,
) -> Result<Vec<u8>, EndpointError> {
    if manifest_generation == 0
        || manifest_hash.to_bytes() == [0; 32]
        || recipient_public_key == [0; 32]
        || challenge == [0; 32]
        || <RouteKem as KemTrait>::PublicKey::from_bytes(&recipient_public_key).is_err()
    {
        return Err(EndpointError::RecoveryOfferRejected);
    }
    let mut output = Vec::new();
    output.extend_from_slice(RECOVERY_OFFER_DOMAIN);
    output.extend_from_slice(&identity_root.to_bytes());
    output.extend_from_slice(&manifest_generation.to_be_bytes());
    output.extend_from_slice(&manifest_hash.to_bytes());
    append_credential(&mut output, pending_credential);
    output.extend_from_slice(&recipient_public_key);
    output.extend_from_slice(&challenge);
    output.extend_from_slice(&expiry.get().to_be_bytes());
    Ok(output)
}

/// A bounded user-selected set of conversations and inclusive time buckets.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoverySelectionV1 {
    conversations: BTreeSet<ConversationId>,
    first_bucket: u64,
    last_bucket: u64,
}

impl RecoverySelectionV1 {
    /// Constructs a nonempty, duplicate-free bounded selection.
    ///
    /// # Errors
    ///
    /// Rejects zero/inverted ranges, duplicates, empty selections, and more
    /// than [`MAX_RECOVERY_CONVERSATIONS`] conversations.
    pub fn new(
        conversations: &[ConversationId],
        first_bucket: u64,
        last_bucket: u64,
    ) -> Result<Self, EndpointError> {
        let unique = conversations.iter().copied().collect::<BTreeSet<_>>();
        if conversations.is_empty()
            || conversations.len() > MAX_RECOVERY_CONVERSATIONS
            || unique.len() != conversations.len()
            || first_bucket == 0
            || first_bucket > last_bucket
        {
            return Err(EndpointError::RecoveryBounds);
        }
        Ok(Self {
            conversations: unique,
            first_bucket,
            last_bucket,
        })
    }

    fn includes(&self, conversation: ConversationId, bucket: u64) -> bool {
        self.conversations.contains(&conversation)
            && (self.first_bucket..=self.last_bucket).contains(&bucket)
    }
}

impl Debug for RecoverySelectionV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoverySelectionV1")
            .field("conversation_count", &self.conversations.len())
            .field("first_bucket", &self.first_bucket)
            .field("last_bucket", &self.last_bucket)
            .finish_non_exhaustive()
    }
}

/// One decrypted history projection matched to its encrypted repository record.
pub struct RecoveryHistoryItemV1<'a> {
    event: &'a DmTextEventV1,
    author_manifest: &'a DeviceManifest,
    content_handle: OpaqueStateHandle,
    timestamp_bucket: u64,
}

impl<'a> RecoveryHistoryItemV1<'a> {
    /// Binds an endpoint event projection to its source content handle.
    ///
    /// # Errors
    ///
    /// Rejects the reserved zero time bucket.
    pub fn new(
        event: &'a DmTextEventV1,
        author_manifest: &'a DeviceManifest,
        content_handle: OpaqueStateHandle,
        timestamp_bucket: u64,
    ) -> Result<Self, EndpointError> {
        if timestamp_bucket == 0 {
            return Err(EndpointError::RecoveryBounds);
        }
        Ok(Self {
            event,
            author_manifest,
            content_handle,
            timestamp_bucket,
        })
    }
}

/// Endpoint metadata needed to select and authenticate a retained tombstone.
#[derive(Clone, Copy)]
pub struct RecoveryTombstoneItemV1 {
    conversation_id: ConversationId,
    target_event_id: EventId,
    target: OpaqueStateHandle,
    timestamp_bucket: u64,
}

impl RecoveryTombstoneItemV1 {
    /// Constructs a bounded tombstone selection projection.
    ///
    /// # Errors
    ///
    /// Rejects the reserved zero time bucket.
    pub fn new(
        conversation_id: ConversationId,
        target_event_id: EventId,
        target: OpaqueStateHandle,
        timestamp_bucket: u64,
    ) -> Result<Self, EndpointError> {
        if timestamp_bucket == 0 {
            return Err(EndpointError::RecoveryBounds);
        }
        Ok(Self {
            conversation_id,
            target_event_id,
            target,
            timestamp_bucket,
        })
    }
}

impl Debug for RecoveryTombstoneItemV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryTombstoneItemV1")
            .field("conversation_id", &self.conversation_id)
            .field("target_event_id", &self.target_event_id)
            .field("target", &"[REDACTED]")
            .field("timestamp_bucket", &self.timestamp_bucket)
            .finish()
    }
}

/// Borrowed source inputs for one selected-history recovery export.
pub struct RecoveryExportRequestV1<'a> {
    expected_anchor: StoreAnchor,
    current_expiry_bucket: ExpiryBucket,
    source_manifest: &'a DeviceManifest,
    enrollment_transition: &'a DeviceTransition,
    offer: &'a RecoveryOfferV1,
    selection: &'a RecoverySelectionV1,
    history: &'a [RecoveryHistoryItemV1<'a>],
    tombstones: &'a [RecoveryTombstoneItemV1],
    keys: &'a EvidenceStorageKeys<'a>,
}

impl<'a> RecoveryExportRequestV1<'a> {
    /// Groups the authenticated source, user selection, and storage inputs.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new(
        expected_anchor: StoreAnchor,
        current_expiry_bucket: ExpiryBucket,
        source_manifest: &'a DeviceManifest,
        enrollment_transition: &'a DeviceTransition,
        offer: &'a RecoveryOfferV1,
        selection: &'a RecoverySelectionV1,
        history: &'a [RecoveryHistoryItemV1<'a>],
        tombstones: &'a [RecoveryTombstoneItemV1],
        keys: &'a EvidenceStorageKeys<'a>,
    ) -> Self {
        Self {
            expected_anchor,
            current_expiry_bucket,
            source_manifest,
            enrollment_transition,
            offer,
            selection,
            history,
            tombstones,
            keys,
        }
    }
}

/// Exact HPKE-sealed recovery bytes retained before handoff.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedRecoveryTransferV1 {
    bytes: Vec<u8>,
    claim: OpaqueStateHandle,
    source_identity: IdentityRoot,
    source_manifest_generation: u64,
    source_manifest_hash: ManifestHash,
    successor_manifest_generation: u64,
    successor_manifest_hash: ManifestHash,
    authorizing_device: DeviceId,
    target_device: DeviceId,
    recipient_public_key: [u8; 32],
    challenge: [u8; 32],
    expiry: ExpiryBucket,
    payload_digest: [u8; 32],
    source_signature: [u8; 64],
    encapsulated_key: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl SealedRecoveryTransferV1 {
    /// Borrows the exact immutable transfer bytes persisted for retry.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the one-use recovery claim.
    #[must_use]
    pub const fn claim(&self) -> OpaqueStateHandle {
        self.claim
    }

    /// Returns the enrolled target device.
    #[must_use]
    pub const fn target_device(&self) -> DeviceId {
        self.target_device
    }
}

impl Debug for SealedRecoveryTransferV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedRecoveryTransferV1")
            .field("bytes", &"[REDACTED]")
            .field("len", &self.bytes.len())
            .field("claim", &"[REDACTED]")
            .field("source_identity", &self.source_identity)
            .field(
                "source_manifest_generation",
                &self.source_manifest_generation,
            )
            .field(
                "successor_manifest_generation",
                &self.successor_manifest_generation,
            )
            .field("authorizing_device", &self.authorizing_device)
            .field("target_device", &self.target_device)
            .field("recipient_public_key", &"[REDACTED]")
            .field("challenge", &"[REDACTED]")
            .field("expiry", &self.expiry)
            .field("payload_digest", &"[REDACTED]")
            .field("source_signature", &"[REDACTED]")
            .field("ciphertext", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Whether a recovery/delete effect was newly committed or already retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceEffectDisposition {
    /// This call committed the one effect.
    Applied,
    /// The authenticated exact effect was already present.
    Duplicate,
}

/// Evidence result for one source recovery export.
pub struct RecoveryExportEvidenceCommit {
    contract_commit: Option<ContractCommit>,
    disposition: EvidenceEffectDisposition,
    transfer: SealedRecoveryTransferV1,
    successor_manifest: DeviceManifest,
}

impl RecoveryExportEvidenceCommit {
    /// Returns a non-durable model commit only for a newly applied export.
    #[must_use]
    pub const fn contract_commit(&self) -> Option<ContractCommit> {
        self.contract_commit
    }

    /// Returns whether the exact export was newly applied or retained.
    #[must_use]
    pub const fn disposition(&self) -> EvidenceEffectDisposition {
        self.disposition
    }

    /// Borrows the exact sealed transfer.
    #[must_use]
    pub const fn transfer(&self) -> &SealedRecoveryTransferV1 {
        &self.transfer
    }

    /// Borrows the exact predecessor-bound manifest after enrollment.
    #[must_use]
    pub const fn successor_manifest(&self) -> &DeviceManifest {
        &self.successor_manifest
    }

    /// Evidence results cannot report product durability.
    #[must_use]
    pub const fn may_report_local_durable(&self) -> bool {
        false
    }
}

impl Debug for RecoveryExportEvidenceCommit {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryExportEvidenceCommit")
            .field("contract_commit", &self.contract_commit)
            .field("disposition", &self.disposition)
            .field("transfer", &self.transfer)
            .field(
                "successor_generation",
                &self.successor_manifest.generation(),
            )
            .field("may_report_local_durable", &false)
            .finish()
    }
}

/// Prepares, device-signs, HPKE-seals, and atomically records one recovery export.
///
/// The signing callback keeps the source authorization key outside this
/// evidence module. It receives one deterministic statement and must return an
/// Ed25519 signature. Exact duplicate requests return retained bytes.
///
/// # Errors
///
/// Any offer, authorization, manifest, selection, content, crypto, or CAS
/// failure leaves the repository unchanged.
pub fn prepare_recovery_export<F>(
    repository: &mut RepositoryContractModel,
    request: &RecoveryExportRequestV1<'_>,
    authorize: F,
) -> Result<RecoveryExportEvidenceCommit, EndpointError>
where
    F: FnOnce(&[u8]) -> [u8; 64],
{
    let mut prepared = prepare_recovery_export_transaction(repository, request, authorize)?;
    if prepared.disposition == EvidenceEffectDisposition::Duplicate {
        return Ok(prepared.into_commit(None));
    }
    let transaction = prepared
        .transaction
        .take()
        .ok_or(EndpointError::RepositoryCommitFailure)?;
    let commit = repository
        .transact(transaction)
        .map_err(map_repository_error)?;
    Ok(prepared.into_commit(Some(commit)))
}

/// Imports selected history as freshly encrypted content and transferred tombstones.
///
/// No source session, skipped key, MLS epoch, nonce, replay window, operation
/// identifier, or writer epoch is present in the recovery payload.
///
/// # Errors
///
/// Rejects expiry, HPKE/authentication failures, manifest mismatch, malformed
/// payloads, duplicate handles, stale-content resurrection, and CAS failures.
#[allow(clippy::too_many_arguments)]
pub fn import_recovery_transfer(
    repository: &mut RepositoryContractModel,
    expected_anchor: StoreAnchor,
    current_expiry_bucket: ExpiryBucket,
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    offer: &RecoveryOfferV1,
    target_secrets: &RecoveryTargetDeviceSecretsV1,
    transfer: &SealedRecoveryTransferV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RecoveryImportEvidenceCommit, EndpointError> {
    let prepared = prepare_recovery_import(
        repository,
        expected_anchor,
        current_expiry_bucket,
        source_manifest,
        successor_manifest,
        offer,
        target_secrets,
        transfer,
        keys,
    )?;
    if prepared.disposition == EvidenceEffectDisposition::Duplicate {
        return Ok(RecoveryImportEvidenceCommit {
            contract_commit: None,
            disposition: prepared.disposition,
            imported_live_items: prepared.imported_live_items,
            imported_tombstones: prepared.imported_tombstones,
        });
    }
    let transaction = prepared
        .transaction
        .ok_or(EndpointError::RepositoryCommitFailure)?;
    let commit = repository
        .transact(transaction)
        .map_err(map_repository_error)?;
    Ok(RecoveryImportEvidenceCommit {
        contract_commit: Some(commit),
        disposition: prepared.disposition,
        imported_live_items: prepared.imported_live_items,
        imported_tombstones: prepared.imported_tombstones,
    })
}

/// Evidence result for one target recovery import.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryImportEvidenceCommit {
    contract_commit: Option<ContractCommit>,
    disposition: EvidenceEffectDisposition,
    imported_live_items: usize,
    imported_tombstones: usize,
}

impl RecoveryImportEvidenceCommit {
    /// Returns a non-durable model commit only for a newly applied import.
    #[must_use]
    pub const fn contract_commit(self) -> Option<ContractCommit> {
        self.contract_commit
    }

    /// Returns whether the exact import was newly applied or retained.
    #[must_use]
    pub const fn disposition(self) -> EvidenceEffectDisposition {
        self.disposition
    }

    /// Returns the number of freshly encrypted live history objects.
    #[must_use]
    pub const fn imported_live_items(self) -> usize {
        self.imported_live_items
    }

    /// Returns the number of re-encrypted anti-resurrection tombstones.
    #[must_use]
    pub const fn imported_tombstones(self) -> usize {
        self.imported_tombstones
    }

    /// Evidence results cannot report product durability.
    #[must_use]
    pub const fn may_report_local_durable(self) -> bool {
        false
    }
}

/// Store-authenticated current manifest projection restored from sealed state.
///
/// This evidence type exposes no private role keys and deliberately omits
/// `Debug`; it is not a product unlock result.
pub struct RestoredIdentityManifestV1 {
    manifest: DeviceManifest,
    local_device: DeviceId,
}

impl RestoredIdentityManifestV1 {
    /// Borrows the decoded and reauthenticated current manifest.
    #[must_use]
    pub const fn manifest(&self) -> &DeviceManifest {
        &self.manifest
    }

    /// Returns the local device bound to the sealed repository record.
    #[must_use]
    pub const fn local_device(&self) -> DeviceId {
        self.local_device
    }
}

/// Restores the current canonical manifest from sealed repository state.
///
/// The function authenticates the repository anchor before decrypting, checks
/// nonce metadata, canonical bytes, the manifest hash, and identity/local-device
/// commitments, and returns no private keys. It does not replay the omitted
/// transition chain. Production unlock and continuity restoration remain
/// closed.
///
/// # Errors
///
/// Missing, tampered, ambiguous, or key-mismatched state fails closed.
pub fn restore_identity_manifest(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RestoredIdentityManifestV1, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let state = repository
        .identity_state()
        .ok_or(EndpointError::RepositoryCommitFailure)?;
    if state.sealed_manifest().as_bytes().len()
        > wobbegong_secure_identity::MAX_CANONICAL_DEVICE_MANIFEST_BYTES + 29
        || sealed_value_nonce(state.sealed_manifest())? != state.manifest_nonce()
        || sealed_value_nonce(state.sealed_device_secrets())? != state.device_secrets_nonce()
    {
        return Err(EndpointError::RepositoryCommitFailure);
    }
    let aad = identity_state_aad(
        state.identity_commitment(),
        state.local_device_commitment(),
        state.manifest_generation(),
        state.manifest_digest(),
        state.predecessor_digest(),
    );
    let plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        state.sealed_manifest().as_bytes(),
        &aad,
    )?);
    let manifest = decode_device_manifest_v1(plaintext.as_slice())
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let canonical =
        encode_device_manifest_v1(&manifest).map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let predecessor_digest = manifest
        .predecessor()
        .map(|predecessor| manifest_hash_handle(predecessor.to_bytes()))
        .transpose()?;
    if plaintext.as_slice() != canonical.as_bytes()
        || state.manifest_generation() != manifest.generation()
        || state.manifest_digest() != authenticated_manifest_digest(&manifest)?
        || state.predecessor_digest() != predecessor_digest
        || state.identity_commitment() != identity_commitment(manifest.identity_root())?
    {
        return Err(EndpointError::RepositoryCommitFailure);
    }
    let local_device = {
        let mut matching_devices = manifest.devices().filter_map(|(device, _)| {
            (device_commitment(*device).ok()? == state.local_device_commitment()).then_some(*device)
        });
        let local_device = matching_devices
            .next()
            .ok_or(EndpointError::RepositoryCommitFailure)?;
        if matching_devices.next().is_some() {
            return Err(EndpointError::RepositoryCommitFailure);
        }
        local_device
    };
    Ok(RestoredIdentityManifestV1 {
        manifest,
        local_device,
    })
}

/// A pinned, nonzero account deletion-capability commitment.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeleteOwnedContentCapabilityCommitment([u8; 32]);

impl DeleteOwnedContentCapabilityCommitment {
    /// Constructs a commitment authenticated with account/contact state.
    ///
    /// # Errors
    ///
    /// Rejects the all-zero sentinel.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, EndpointError> {
        if bytes == [0; 32] {
            return Err(EndpointError::DeletionCapabilityRejected);
        }
        Ok(Self(bytes))
    }

    /// Returns bytes for the signed logical delete event only.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl Debug for DeleteOwnedContentCapabilityCommitment {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DeleteOwnedContentCapabilityCommitment([REDACTED])")
    }
}

/// Exact device-authorization statement for the normative delete event fields.
///
/// Preserves the raw domain-separated projection: delete ID, target ID, author
/// root, requesting device, fixed-width big-endian generation, and commitment.
/// Schema-12 CBOR framing is not itself the signing statement. Its decoder must
/// first require the exact registered schema and supported profile.
///
/// # Errors
///
/// Rejects a zero generation or capability commitment.
pub fn delete_owned_authorization_statement(
    delete_event_id: EventId,
    target_event_id: EventId,
    author_identity: IdentityRoot,
    requesting_device: DeviceId,
    author_manifest_generation: u64,
    commitment: DeleteOwnedContentCapabilityCommitment,
) -> Result<Vec<u8>, EndpointError> {
    if author_manifest_generation == 0 {
        return Err(EndpointError::AuthorizationRejected);
    }
    let mut output = Vec::new();
    output.extend_from_slice(DELETE_AUTH_DOMAIN);
    output.extend_from_slice(&delete_event_id.to_bytes());
    output.extend_from_slice(&target_event_id.to_bytes());
    output.extend_from_slice(&author_identity.to_bytes());
    output.extend_from_slice(&requesting_device.to_bytes());
    output.extend_from_slice(&author_manifest_generation.to_be_bytes());
    output.extend_from_slice(&commitment.0);
    Ok(output)
}

/// Borrowed inputs for one authorized owned-content crypto-erasure.
pub struct OwnedDeleteEvidenceRequestV1<'a> {
    expected_anchor: StoreAnchor,
    current_manifest: &'a DeviceManifest,
    target_manifest: &'a DeviceManifest,
    target_event: &'a DmTextEventV1,
    target: OpaqueStateHandle,
    target_timestamp_bucket: u64,
    delete_event: &'a DeleteOwnedEventV1,
    expected_capability_commitment: DeleteOwnedContentCapabilityCommitment,
    keys: &'a EvidenceStorageKeys<'a>,
}

impl<'a> OwnedDeleteEvidenceRequestV1<'a> {
    /// Groups every authorization, target, key, and CAS input for deletion.
    #[allow(clippy::too_many_arguments)]
    ///
    /// # Errors
    ///
    /// Rejects the reserved zero target timestamp bucket.
    pub fn new(
        expected_anchor: StoreAnchor,
        current_manifest: &'a DeviceManifest,
        target_manifest: &'a DeviceManifest,
        target_event: &'a DmTextEventV1,
        target: OpaqueStateHandle,
        target_timestamp_bucket: u64,
        delete_event: &'a DeleteOwnedEventV1,
        expected_capability_commitment: DeleteOwnedContentCapabilityCommitment,
        keys: &'a EvidenceStorageKeys<'a>,
    ) -> Result<Self, EndpointError> {
        if target_timestamp_bucket == 0 {
            return Err(EndpointError::DeleteTargetRejected);
        }
        Ok(Self {
            expected_anchor,
            current_manifest,
            target_manifest,
            target_event,
            target,
            target_timestamp_bucket,
            delete_event,
            expected_capability_commitment,
            keys,
        })
    }
}

/// Result of one authorized local crypto-erasure.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct OwnedDeleteEvidenceCommit {
    contract_commit: Option<ContractCommit>,
    disposition: EvidenceEffectDisposition,
    target: OpaqueStateHandle,
    carrier_delete_capability: OpaqueDeleteCapability,
    deletion_state: DeletionState,
}

impl OwnedDeleteEvidenceCommit {
    /// Returns a non-durable model commit only for a newly applied erasure.
    #[must_use]
    pub const fn contract_commit(self) -> Option<ContractCommit> {
        self.contract_commit
    }

    /// Returns whether the authenticated effect was new or already retained.
    #[must_use]
    pub const fn disposition(self) -> EvidenceEffectDisposition {
        self.disposition
    }

    /// Returns the random per-object capability suitable for carrier deletion only.
    #[must_use]
    pub const fn carrier_delete_capability(self) -> OpaqueDeleteCapability {
        self.carrier_delete_capability
    }

    /// Returns the honest current cooperative deletion state.
    #[must_use]
    pub const fn deletion_state(self) -> DeletionState {
        self.deletion_state
    }

    /// Evidence results cannot report product durability.
    #[must_use]
    pub const fn may_report_local_durable(self) -> bool {
        false
    }
}

impl Debug for OwnedDeleteEvidenceCommit {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OwnedDeleteEvidenceCommit")
            .field("contract_commit", &self.contract_commit)
            .field("disposition", &self.disposition)
            .field("target", &"[REDACTED]")
            .field("carrier_delete_capability", &"[REDACTED]")
            .field("deletion_state", &self.deletion_state)
            .field("may_report_local_durable", &false)
            .finish()
    }
}

/// Verifies author ownership/current-device authority and atomically crypto-erases content.
///
/// No event-age check exists. Exact duplicate effects recover the retained
/// tombstone and random carrier deletion capability.
///
/// # Errors
///
/// Rejects foreign targets, stale/revoked requesters, capability mismatch,
/// malformed content/tombstones, nonce reuse, and CAS failures.
pub fn apply_owned_delete(
    repository: &mut RepositoryContractModel,
    request: &OwnedDeleteEvidenceRequestV1<'_>,
) -> Result<OwnedDeleteEvidenceCommit, EndpointError> {
    let mut prepared = prepare_owned_delete(repository, request)?;
    if prepared.disposition == EvidenceEffectDisposition::Duplicate {
        return Ok(prepared.into_commit(None));
    }
    let transaction = prepared
        .transaction
        .take()
        .ok_or(EndpointError::RepositoryCommitFailure)?;
    let commit = repository
        .transact(transaction)
        .map_err(map_repository_error)?;
    Ok(prepared.into_commit(Some(commit)))
}

/// Bounded native recovery/deletion evidence failure.
#[cfg(feature = "native-linux-integration-evidence")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeRecoveryDeleteEvidenceError {
    /// Endpoint authorization, selection, cryptography, or model failure.
    Endpoint(EndpointError),
    /// `SQLCipher`, Secret Service, writer-fence, or anchor-recovery failure.
    Storage(wobbegong_secure_repository_linux::LinuxStorageError),
}

#[cfg(feature = "native-linux-integration-evidence")]
impl NativeRecoveryDeleteEvidenceError {
    /// Returns the original bounded endpoint or Linux support code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Endpoint(error) => error.code(),
            Self::Storage(error) => error.code(),
        }
    }
}

#[cfg(feature = "native-linux-integration-evidence")]
impl std::fmt::Display for NativeRecoveryDeleteEvidenceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "native recovery/delete evidence failed ({})",
            self.code()
        )
    }
}

#[cfg(feature = "native-linux-integration-evidence")]
impl std::error::Error for NativeRecoveryDeleteEvidenceError {}

/// Native SQLCipher/Secret Service variant of [`prepare_recovery_export`].
///
/// # Errors
///
/// Returns only bounded endpoint or native-storage errors and leaves an
/// unsuccessful repository operation unreported as durable.
#[cfg(feature = "native-linux-integration-evidence")]
pub async fn prepare_recovery_export_native<F>(
    repository: &mut wobbegong_secure_repository_linux::LinuxEncryptedRepository,
    request: &RecoveryExportRequestV1<'_>,
    authorize: F,
) -> Result<RecoveryExportEvidenceCommit, NativeRecoveryDeleteEvidenceError>
where
    F: FnOnce(&[u8]) -> [u8; 64],
{
    if repository.anchor().as_store_anchor() != request.expected_anchor {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }
    let mut prepared = {
        let model = repository
            .contract_model()
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        prepare_recovery_export_transaction(model, request, authorize)
            .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?
    };
    if prepared.disposition == EvidenceEffectDisposition::Duplicate {
        return Ok(prepared.into_commit(None));
    }
    let expected = repository.anchor();
    let transaction =
        prepared
            .transaction
            .take()
            .ok_or(NativeRecoveryDeleteEvidenceError::Endpoint(
                EndpointError::RepositoryCommitFailure,
            ))?;
    let evidence = repository
        .commit_transaction(expected, transaction)
        .await
        .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
    Ok(prepared.into_commit(Some(evidence.contract_commit())))
}

/// Native SQLCipher/Secret Service variant of [`import_recovery_transfer`].
///
/// # Errors
///
/// Returns only bounded endpoint or native-storage errors and leaves an
/// unsuccessful repository operation unreported as durable.
#[cfg(feature = "native-linux-integration-evidence")]
#[allow(clippy::too_many_arguments)]
pub async fn import_recovery_transfer_native(
    repository: &mut wobbegong_secure_repository_linux::LinuxEncryptedRepository,
    expected_anchor: StoreAnchor,
    current_expiry_bucket: ExpiryBucket,
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    offer: &RecoveryOfferV1,
    target_secrets: &RecoveryTargetDeviceSecretsV1,
    transfer: &SealedRecoveryTransferV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RecoveryImportEvidenceCommit, NativeRecoveryDeleteEvidenceError> {
    if repository.anchor().as_store_anchor() != expected_anchor {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }
    let mut prepared = {
        let model = repository
            .contract_model()
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        prepare_recovery_import(
            model,
            expected_anchor,
            current_expiry_bucket,
            source_manifest,
            successor_manifest,
            offer,
            target_secrets,
            transfer,
            keys,
        )
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?
    };
    if prepared.disposition == EvidenceEffectDisposition::Duplicate {
        return Ok(RecoveryImportEvidenceCommit {
            contract_commit: None,
            disposition: prepared.disposition,
            imported_live_items: prepared.imported_live_items,
            imported_tombstones: prepared.imported_tombstones,
        });
    }
    let transaction =
        prepared
            .transaction
            .take()
            .ok_or(NativeRecoveryDeleteEvidenceError::Endpoint(
                EndpointError::RepositoryCommitFailure,
            ))?;
    let evidence = repository
        .commit_transaction(repository.anchor(), transaction)
        .await
        .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
    Ok(RecoveryImportEvidenceCommit {
        contract_commit: Some(evidence.contract_commit()),
        disposition: prepared.disposition,
        imported_live_items: prepared.imported_live_items,
        imported_tombstones: prepared.imported_tombstones,
    })
}

/// Native SQLCipher/Secret Service variant of [`apply_owned_delete`].
///
/// # Errors
///
/// Returns only bounded endpoint or native-storage errors and leaves an
/// unsuccessful repository operation unreported as durable.
#[cfg(feature = "native-linux-integration-evidence")]
pub async fn apply_owned_delete_native(
    repository: &mut wobbegong_secure_repository_linux::LinuxEncryptedRepository,
    request: &OwnedDeleteEvidenceRequestV1<'_>,
) -> Result<OwnedDeleteEvidenceCommit, NativeRecoveryDeleteEvidenceError> {
    if repository.anchor().as_store_anchor() != request.expected_anchor {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }
    let mut prepared = {
        let model = repository
            .contract_model()
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        prepare_owned_delete(model, request).map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?
    };
    if prepared.disposition == EvidenceEffectDisposition::Duplicate {
        return Ok(prepared.into_commit(None));
    }
    let transaction =
        prepared
            .transaction
            .take()
            .ok_or(NativeRecoveryDeleteEvidenceError::Endpoint(
                EndpointError::RepositoryCommitFailure,
            ))?;
    let evidence = repository
        .commit_transaction(repository.anchor(), transaction)
        .await
        .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
    Ok(prepared.into_commit(Some(evidence.contract_commit())))
}

struct PreparedRecoveryExport {
    disposition: EvidenceEffectDisposition,
    transfer: SealedRecoveryTransferV1,
    successor_manifest: DeviceManifest,
    transaction: Option<RepositoryTransaction>,
}

impl PreparedRecoveryExport {
    fn into_commit(self, contract_commit: Option<ContractCommit>) -> RecoveryExportEvidenceCommit {
        RecoveryExportEvidenceCommit {
            contract_commit,
            disposition: self.disposition,
            transfer: self.transfer,
            successor_manifest: self.successor_manifest,
        }
    }
}

struct PreparedRecoveryImport {
    disposition: EvidenceEffectDisposition,
    imported_live_items: usize,
    imported_tombstones: usize,
    transaction: Option<RepositoryTransaction>,
}

struct PreparedOwnedDelete {
    disposition: EvidenceEffectDisposition,
    target: OpaqueStateHandle,
    capability: OpaqueDeleteCapability,
    deletion_state: DeletionState,
    transaction: Option<RepositoryTransaction>,
}

impl PreparedOwnedDelete {
    fn into_commit(self, contract_commit: Option<ContractCommit>) -> OwnedDeleteEvidenceCommit {
        OwnedDeleteEvidenceCommit {
            contract_commit,
            disposition: self.disposition,
            target: self.target,
            carrier_delete_capability: self.capability,
            deletion_state: self.deletion_state,
        }
    }
}

#[derive(Clone)]
enum RecoveryPayloadItem {
    Live {
        target: OpaqueStateHandle,
        timestamp_bucket: u64,
        conversation_id: ConversationId,
        event_id: EventId,
        canonical_event: Vec<u8>,
        owned_capability: Option<[u8; 32]>,
    },
    Tombstone {
        target: OpaqueStateHandle,
        timestamp_bucket: u64,
        conversation_id: ConversationId,
        event_id: EventId,
        author_identity: IdentityRoot,
        delete_event_id: EventId,
        account_capability_commitment: [u8; 32],
        owned_capability: Option<[u8; 32]>,
    },
}

struct OpenedTombstone {
    conversation_id: ConversationId,
    target_event_id: EventId,
    timestamp_bucket: u64,
    author_identity: IdentityRoot,
    delete_event_id: EventId,
    account_capability_commitment: [u8; 32],
    object_capability: Zeroizing<[u8; 32]>,
}

#[allow(clippy::too_many_lines)]
fn prepare_recovery_export_transaction<F>(
    repository: &RepositoryContractModel,
    request: &RecoveryExportRequestV1<'_>,
    authorize: F,
) -> Result<PreparedRecoveryExport, EndpointError>
where
    F: FnOnce(&[u8]) -> [u8; 64],
{
    repository
        .verify_anchor(request.expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    validate_recovery_offer(
        request.source_manifest,
        request.offer,
        request.current_expiry_bucket,
    )?;
    validate_recovery_authorizer(
        request.source_manifest,
        request.enrollment_transition.authorizing_device(),
    )?;
    let successor_manifest =
        apply_transition(request.source_manifest, request.enrollment_transition)
            .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    match request.enrollment_transition.action() {
        TransitionAction::Enroll(credential)
            if credential.as_ref() == &request.offer.pending_credential => {}
        _ => return Err(EndpointError::RecoveryOfferRejected),
    }
    validate_recovery_successor(
        request.source_manifest,
        &successor_manifest,
        request.enrollment_transition.authorizing_device(),
        request.offer,
    )?;
    let payload_items = select_recovery_items(repository, request)?;
    let payload = Zeroizing::new(encode_recovery_payload(&payload_items)?);
    let payload_digest: [u8; 32] = Sha256::digest(payload.as_slice()).into();
    let claim = recovery_claim(request.offer)?;
    let auth_statement = recovery_transfer_authorization_statement(
        claim,
        request.source_manifest,
        &successor_manifest,
        request.enrollment_transition.authorizing_device(),
        request.offer,
        payload_digest,
    );
    let source_signature = authorize(&auth_statement);
    verify_device_authorization(
        request.source_manifest,
        request.enrollment_transition.authorizing_device(),
        &auth_statement,
        source_signature,
    )
    .map_err(|_| EndpointError::RecoveryOfferRejected)?;

    if let Some(retained) = repository.recovery_export(claim) {
        let transfer = decode_recovery_transfer(retained.as_bytes())?;
        if transfer.payload_digest != payload_digest
            || !transfer_matches_request(
                &transfer,
                request.source_manifest,
                &successor_manifest,
                request.enrollment_transition.authorizing_device(),
                request.offer,
            )
        {
            return Err(EndpointError::RecoveryChallengeUsed);
        }
        validate_installed_identity_state(
            repository,
            &successor_manifest,
            Some(request.source_manifest),
            request.enrollment_transition.authorizing_device(),
            request.keys,
        )?;
        return Ok(PreparedRecoveryExport {
            disposition: EvidenceEffectDisposition::Duplicate,
            transfer,
            successor_manifest,
            transaction: None,
        });
    }

    let transfer = seal_recovery_transfer(
        claim,
        request.source_manifest,
        &successor_manifest,
        request.enrollment_transition.authorizing_device(),
        request.offer,
        payload_digest,
        source_signature,
        payload.as_slice(),
    )?;
    let sealed_transfer = SealedState::from_sealed_bytes(transfer.as_bytes())
        .map_err(|_| EndpointError::RecoveryBounds)?;
    let (successor_identity, manifest_nonce, device_secrets_nonce, expected_manifest_digest) =
        prepare_successor_identity_state(
            repository,
            request.source_manifest,
            &successor_manifest,
            request.enrollment_transition.authorizing_device(),
            request.keys,
        )?;
    let advance = RecoveryExportIdentityAdvance::new(
        claim,
        sealed_transfer,
        expected_manifest_digest,
        successor_identity,
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        request.expected_anchor,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(manifest_nonce),
            RepositoryMutation::ClaimStateAeadNonce(device_secrets_nonce),
            RepositoryMutation::CommitRecoveryExportIdentity(advance),
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    Ok(PreparedRecoveryExport {
        disposition: EvidenceEffectDisposition::Applied,
        transfer,
        successor_manifest,
        transaction: Some(transaction),
    })
}

fn validate_recovery_offer(
    source_manifest: &DeviceManifest,
    offer: &RecoveryOfferV1,
    current_expiry_bucket: ExpiryBucket,
) -> Result<(), EndpointError> {
    if offer.identity_root != source_manifest.identity_root()
        || offer.manifest_generation != source_manifest.generation()
        || offer.manifest_hash != source_manifest.manifest_hash()
        || offer.expiry <= current_expiry_bucket
        || source_manifest.device(offer.pending_device()).is_some()
    {
        return Err(EndpointError::RecoveryOfferRejected);
    }
    let statement = recovery_offer_authorization_statement(
        offer.identity_root,
        offer.manifest_generation,
        offer.manifest_hash,
        &offer.pending_credential,
        offer.recipient_public_key,
        offer.challenge,
        offer.expiry,
    )?;
    verify_pending_device_authorization(
        &offer.pending_credential,
        &statement,
        offer.pending_device_signature,
    )
    .map_err(|_| EndpointError::RecoveryOfferRejected)
}

fn validate_recovery_authorizer(
    source_manifest: &DeviceManifest,
    authorizing_device: DeviceId,
) -> Result<(), EndpointError> {
    let record = source_manifest
        .device(authorizing_device)
        .ok_or(EndpointError::RecoveryUnavailable)?;
    if record.is_revoked() || !record.is_recovery_capable() {
        return Err(EndpointError::RecoveryUnavailable);
    }
    Ok(())
}

fn validate_recovery_successor(
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    authorizing_device: DeviceId,
    offer: &RecoveryOfferV1,
) -> Result<(), EndpointError> {
    validate_recovery_authorizer(source_manifest, authorizing_device)?;
    let next_generation = source_manifest
        .generation()
        .checked_add(1)
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    let target_record = successor_manifest
        .device(offer.pending_device())
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    if successor_manifest.identity_root() != source_manifest.identity_root()
        || successor_manifest.generation() != next_generation
        || successor_manifest.predecessor() != Some(source_manifest.manifest_hash())
        || target_record.credential() != &offer.pending_credential
        || target_record.is_revoked()
        || target_record.is_recovery_capable()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(())
}

pub(super) fn prepare_successor_identity_state(
    repository: &RepositoryContractModel,
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    local_device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<
    (
        IdentityStateRecord,
        StateAeadNonce,
        StateAeadNonce,
        OpaqueStateHandle,
    ),
    EndpointError,
> {
    prepare_successor_identity_state_with_secrets(
        repository,
        source_manifest,
        successor_manifest,
        local_device,
        keys,
        |_| Ok(()),
    )
}

pub(super) fn prepare_successor_identity_state_with_secrets(
    repository: &RepositoryContractModel,
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    local_device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
    prepare_secrets: impl FnOnce(&mut Zeroizing<Vec<u8>>) -> Result<(), EndpointError>,
) -> Result<
    (
        IdentityStateRecord,
        StateAeadNonce,
        StateAeadNonce,
        OpaqueStateHandle,
    ),
    EndpointError,
> {
    validate_installed_identity_state(repository, source_manifest, None, local_device, keys)?;
    let current = repository
        .identity_state()
        .ok_or(EndpointError::RepositoryCommitFailure)?;
    let expected_manifest_digest = authenticated_manifest_digest(source_manifest)?;
    if current.manifest_digest() != expected_manifest_digest {
        return Err(EndpointError::RepositoryCommitFailure);
    }
    let (sealed_manifest, manifest_nonce, manifest_digest) = seal_identity_manifest(
        successor_manifest,
        Some(expected_manifest_digest),
        local_device,
        keys,
    )?;
    let (sealed_device_secrets, device_secrets_nonce) = reseal_source_device_secrets(
        current,
        successor_manifest.generation(),
        manifest_digest,
        Some(expected_manifest_digest),
        keys,
        prepare_secrets,
    )?;
    let successor = IdentityStateRecord::new(
        identity_commitment(successor_manifest.identity_root())?,
        device_commitment(local_device)?,
        successor_manifest.generation(),
        manifest_digest,
        Some(expected_manifest_digest),
        sealed_manifest,
        sealed_device_secrets,
        manifest_nonce,
        device_secrets_nonce,
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    Ok((
        successor,
        manifest_nonce,
        device_secrets_nonce,
        expected_manifest_digest,
    ))
}

fn reseal_source_device_secrets(
    current: &IdentityStateRecord,
    successor_generation: u64,
    successor_manifest_digest: OpaqueStateHandle,
    successor_predecessor_digest: Option<OpaqueStateHandle>,
    keys: &EvidenceStorageKeys<'_>,
    prepare_secrets: impl FnOnce(&mut Zeroizing<Vec<u8>>) -> Result<(), EndpointError>,
) -> Result<(SealedState, StateAeadNonce), EndpointError> {
    if sealed_value_nonce(current.sealed_device_secrets())
        .map_err(|_| EndpointError::RepositoryCommitFailure)?
        != current.device_secrets_nonce()
    {
        return Err(EndpointError::RepositoryCommitFailure);
    }
    let current_aad = device_secrets_aad(
        current.identity_commitment(),
        current.local_device_commitment(),
        current.manifest_generation(),
        current.manifest_digest(),
        current.predecessor_digest(),
    );
    let mut plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        current.sealed_device_secrets().as_bytes(),
        &current_aad,
    )?);
    prepare_secrets(&mut plaintext)?;
    let nonce = state_aead_nonce()?;
    let successor_aad = device_secrets_aad(
        current.identity_commitment(),
        current.local_device_commitment(),
        successor_generation,
        successor_manifest_digest,
        successor_predecessor_digest,
    );
    let sealed = sealed_state(&aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        plaintext.as_slice(),
        &successor_aad,
    )?)?;
    Ok((sealed, nonce))
}

#[allow(clippy::too_many_arguments)]
fn prepare_target_identity_state(
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    offer: &RecoveryOfferV1,
    target_secrets: &RecoveryTargetDeviceSecretsV1,
    claim: OpaqueStateHandle,
    transfer_digest: OpaqueStateHandle,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(IdentityStateRecord, StateAeadNonce, StateAeadNonce), EndpointError> {
    validate_target_secret_binding(offer, target_secrets)?;
    let predecessor_digest = authenticated_manifest_digest(source_manifest)?;
    let (sealed_manifest, manifest_nonce, manifest_digest) = seal_identity_manifest(
        successor_manifest,
        Some(predecessor_digest),
        offer.pending_device(),
        keys,
    )?;
    let identity = identity_commitment(successor_manifest.identity_root())?;
    let device = device_commitment(offer.pending_device())?;
    let (sealed_device_secrets, device_secrets_nonce) = seal_target_device_secrets(
        successor_manifest,
        offer,
        target_secrets,
        claim,
        transfer_digest,
        identity,
        device,
        manifest_digest,
        Some(predecessor_digest),
        keys,
    )?;
    let installed = IdentityStateRecord::new(
        identity,
        device,
        successor_manifest.generation(),
        manifest_digest,
        Some(predecessor_digest),
        sealed_manifest,
        sealed_device_secrets,
        manifest_nonce,
        device_secrets_nonce,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    Ok((installed, manifest_nonce, device_secrets_nonce))
}

fn validate_installed_identity_state(
    repository: &RepositoryContractModel,
    manifest: &DeviceManifest,
    predecessor_manifest: Option<&DeviceManifest>,
    local_device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    let state = repository
        .identity_state()
        .ok_or(EndpointError::RepositoryCommitFailure)?;
    let canonical =
        encode_device_manifest_v1(manifest).map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let manifest_digest = authenticated_manifest_digest(manifest)?;
    let predecessor_digest = manifest
        .predecessor()
        .map(|predecessor| manifest_hash_handle(predecessor.to_bytes()))
        .transpose()?;
    let supplied_predecessor_digest = predecessor_manifest
        .map(authenticated_manifest_digest)
        .transpose()?;
    if state.identity_commitment() != identity_commitment(manifest.identity_root())?
        || state.local_device_commitment() != device_commitment(local_device)?
        || state.manifest_generation() != manifest.generation()
        || state.manifest_digest() != manifest_digest
        || state.predecessor_digest() != predecessor_digest
        || supplied_predecessor_digest.is_some()
            && supplied_predecessor_digest != predecessor_digest
    {
        return Err(EndpointError::RepositoryCommitFailure);
    }
    if sealed_value_nonce(state.sealed_manifest())? != state.manifest_nonce()
        || sealed_value_nonce(state.sealed_device_secrets())? != state.device_secrets_nonce()
    {
        return Err(EndpointError::RepositoryCommitFailure);
    }
    let aad = identity_state_aad(
        state.identity_commitment(),
        state.local_device_commitment(),
        state.manifest_generation(),
        state.manifest_digest(),
        state.predecessor_digest(),
    );
    let plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        state.sealed_manifest().as_bytes(),
        &aad,
    )?);
    let decoded = decode_device_manifest_v1(plaintext.as_slice())
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    if decoded != *manifest || plaintext.as_slice() != canonical.as_bytes() {
        return Err(EndpointError::RepositoryCommitFailure);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_installed_target_identity_state(
    repository: &RepositoryContractModel,
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    offer: &RecoveryOfferV1,
    target_secrets: &RecoveryTargetDeviceSecretsV1,
    claim: OpaqueStateHandle,
    transfer_digest: OpaqueStateHandle,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    validate_target_secret_binding(offer, target_secrets)?;
    validate_installed_identity_state(
        repository,
        successor_manifest,
        Some(source_manifest),
        offer.pending_device(),
        keys,
    )?;
    let state = repository
        .identity_state()
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    open_and_validate_target_device_secrets(
        state,
        successor_manifest,
        offer,
        claim,
        transfer_digest,
        keys,
    )
}

pub(super) fn seal_identity_manifest(
    manifest: &DeviceManifest,
    predecessor_digest: Option<OpaqueStateHandle>,
    local_device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(SealedState, StateAeadNonce, OpaqueStateHandle), EndpointError> {
    let canonical =
        encode_device_manifest_v1(manifest).map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let identity = identity_commitment(manifest.identity_root())?;
    let device = device_commitment(local_device)?;
    let digest = authenticated_manifest_digest(manifest)?;
    let nonce = state_aead_nonce()?;
    let aad = identity_state_aad(
        identity,
        device,
        manifest.generation(),
        digest,
        predecessor_digest,
    );
    let sealed = sealed_state(&aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        canonical.as_bytes(),
        &aad,
    )?)?;
    Ok((sealed, nonce, digest))
}

#[allow(clippy::too_many_arguments)]
fn seal_target_device_secrets(
    successor_manifest: &DeviceManifest,
    offer: &RecoveryOfferV1,
    target_secrets: &RecoveryTargetDeviceSecretsV1,
    claim: OpaqueStateHandle,
    transfer_digest: OpaqueStateHandle,
    identity: OpaqueStateHandle,
    device: OpaqueStateHandle,
    manifest_digest: OpaqueStateHandle,
    predecessor_digest: Option<OpaqueStateHandle>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(SealedState, StateAeadNonce), EndpointError> {
    let statement =
        target_install_authorization_statement(successor_manifest, offer, claim, transfer_digest);
    let signature = target_secrets.authorization.sign(&statement).to_bytes();
    verify_pending_device_authorization(&offer.pending_credential, &statement, signature)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let encrypted_olm = target_secrets.olm_account.pickle().encrypt(keys.pickle);
    let encrypted_olm_len =
        u32::try_from(encrypted_olm.len()).map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let authorization_bytes = Zeroizing::new(target_secrets.authorization.to_bytes());
    let mls_signing_bytes = Zeroizing::new(target_secrets.mls_signing.to_bytes());
    let route_private_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(
        target_secrets
            .route_private
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
    );
    let mut plaintext = Zeroizing::new(Vec::with_capacity(252 + encrypted_olm.len()));
    plaintext.extend_from_slice(DEVICE_SECRETS_MAGIC);
    plaintext.extend_from_slice(&offer.pending_device().to_bytes());
    plaintext.extend_from_slice(authorization_bytes.as_slice());
    plaintext.extend_from_slice(&encrypted_olm_len.to_be_bytes());
    plaintext.extend_from_slice(encrypted_olm.as_bytes());
    plaintext.extend_from_slice(mls_signing_bytes.as_slice());
    plaintext.extend_from_slice(route_private_bytes.as_slice());
    plaintext.extend_from_slice(&claim.as_bytes());
    plaintext.extend_from_slice(&transfer_digest.as_bytes());
    plaintext.extend_from_slice(&signature);
    let nonce = state_aead_nonce()?;
    let aad = device_secrets_aad(
        identity,
        device,
        successor_manifest.generation(),
        manifest_digest,
        predecessor_digest,
    );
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

#[allow(clippy::too_many_arguments)]
fn open_and_validate_target_device_secrets(
    state: &IdentityStateRecord,
    successor_manifest: &DeviceManifest,
    offer: &RecoveryOfferV1,
    claim: OpaqueStateHandle,
    transfer_digest: OpaqueStateHandle,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    if sealed_value_nonce(state.sealed_device_secrets())
        .map_err(|_| EndpointError::RecoveryTransferRejected)?
        != state.device_secrets_nonce()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let aad = device_secrets_aad(
        state.identity_commitment(),
        state.local_device_commitment(),
        state.manifest_generation(),
        state.manifest_digest(),
        state.predecessor_digest(),
    );
    let plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        state.sealed_device_secrets().as_bytes(),
        &aad,
    )?);
    let mut decoder = EvidenceDecoder::new(plaintext.as_slice());
    if decoder.take(DEVICE_SECRETS_MAGIC.len())? != DEVICE_SECRETS_MAGIC
        || DeviceId::from_bytes(decoder.array()?) != offer.pending_device()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let authorization_bytes = Zeroizing::new(decoder.array()?);
    let authorization = SigningKey::from_bytes(&authorization_bytes);
    let olm_len =
        usize::try_from(decoder.u32()?).map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let encrypted_olm = std::str::from_utf8(decoder.take(olm_len)?)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let pickle = vodozemac::olm::AccountPickle::from_encrypted(encrypted_olm, keys.pickle)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let olm = vodozemac::olm::Account::from_pickle(pickle);
    let mls_signing_bytes = Zeroizing::new(decoder.array()?);
    let mls_signing = SigningKey::from_bytes(&mls_signing_bytes);
    let route_private_bytes = Zeroizing::new(decoder.array::<32>()?);
    let route_private =
        <RouteKem as KemTrait>::PrivateKey::from_bytes(route_private_bytes.as_slice())
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let retained_claim = OpaqueStateHandle::from_opaque_bytes(decoder.array()?)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let retained_digest = OpaqueStateHandle::from_opaque_bytes(decoder.array()?)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let signature = decoder.array()?;
    let credential = successor_manifest
        .device(offer.pending_device())
        .ok_or(EndpointError::RecoveryTransferRejected)?
        .credential();
    let public_keys = credential.keys();
    let route_public = RouteKem::sk_to_pk(&route_private).to_bytes();
    if !decoder.finished()
        || retained_claim != claim
        || retained_digest != transfer_digest
        || public_keys.authorization_ed25519() != authorization.verifying_key().to_bytes()
        || public_keys.olm_curve25519() != olm.curve25519_key().to_bytes()
        || public_keys.olm_ed25519() != *olm.ed25519_key().as_bytes()
        || public_keys.mls_ed25519() != mls_signing.verifying_key().to_bytes()
        || public_keys.route_prekey_x25519() != route_public.as_slice()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let statement =
        target_install_authorization_statement(successor_manifest, offer, claim, transfer_digest);
    verify_pending_device_authorization(&offer.pending_credential, &statement, signature)
        .map_err(|_| EndpointError::RecoveryTransferRejected)
}

fn validate_target_secret_binding(
    offer: &RecoveryOfferV1,
    target_secrets: &RecoveryTargetDeviceSecretsV1,
) -> Result<(), EndpointError> {
    if target_secrets.recipient_public_key() != offer.recipient_public_key
        || target_secrets.challenge() != offer.challenge
        || offer.pending_credential.keys().authorization_ed25519()
            != target_secrets.authorization.verifying_key().to_bytes()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(())
}

fn authenticated_manifest_digest(
    manifest: &DeviceManifest,
) -> Result<OpaqueStateHandle, EndpointError> {
    manifest_hash_handle(manifest.manifest_hash().to_bytes())
}

fn manifest_hash_handle(bytes: [u8; 32]) -> Result<OpaqueStateHandle, EndpointError> {
    OpaqueStateHandle::from_opaque_bytes(bytes).map_err(|_| EndpointError::RepositoryCommitFailure)
}

pub(super) fn identity_commitment(
    identity: IdentityRoot,
) -> Result<OpaqueStateHandle, EndpointError> {
    opaque_digest(IDENTITY_COMMITMENT_DOMAIN, &identity.to_bytes())
}

pub(super) fn device_commitment(device: DeviceId) -> Result<OpaqueStateHandle, EndpointError> {
    opaque_digest(DEVICE_COMMITMENT_DOMAIN, &device.to_bytes())
}

fn opaque_digest(domain: &[u8], bytes: &[u8]) -> Result<OpaqueStateHandle, EndpointError> {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    OpaqueStateHandle::from_opaque_bytes(hash.finalize().into())
        .map_err(|_| EndpointError::RepositoryCommitFailure)
}

fn identity_state_aad(
    identity: OpaqueStateHandle,
    device: OpaqueStateHandle,
    generation: u64,
    manifest_digest: OpaqueStateHandle,
    predecessor_digest: Option<OpaqueStateHandle>,
) -> Vec<u8> {
    state_binding_bytes(
        MANIFEST_STATE_AAD_DOMAIN,
        identity,
        device,
        generation,
        manifest_digest,
        predecessor_digest,
    )
}

pub(super) fn device_secrets_aad(
    identity: OpaqueStateHandle,
    device: OpaqueStateHandle,
    generation: u64,
    manifest_digest: OpaqueStateHandle,
    predecessor_digest: Option<OpaqueStateHandle>,
) -> Vec<u8> {
    state_binding_bytes(
        DEVICE_SECRETS_AAD_DOMAIN,
        identity,
        device,
        generation,
        manifest_digest,
        predecessor_digest,
    )
}

fn state_binding_bytes(
    domain: &[u8],
    identity: OpaqueStateHandle,
    device: OpaqueStateHandle,
    generation: u64,
    manifest_digest: OpaqueStateHandle,
    predecessor_digest: Option<OpaqueStateHandle>,
) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(domain);
    output.extend_from_slice(&identity.as_bytes());
    output.extend_from_slice(&device.as_bytes());
    output.extend_from_slice(&generation.to_be_bytes());
    output.extend_from_slice(&manifest_digest.as_bytes());
    match predecessor_digest {
        None => output.push(0),
        Some(predecessor) => {
            output.push(1);
            output.extend_from_slice(&predecessor.as_bytes());
        }
    }
    output
}

fn target_install_authorization_statement(
    successor_manifest: &DeviceManifest,
    offer: &RecoveryOfferV1,
    claim: OpaqueStateHandle,
    transfer_digest: OpaqueStateHandle,
) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(TARGET_INSTALL_AUTH_DOMAIN);
    output.extend_from_slice(&successor_manifest.identity_root().to_bytes());
    output.extend_from_slice(&successor_manifest.generation().to_be_bytes());
    output.extend_from_slice(&successor_manifest.manifest_hash().to_bytes());
    output.extend_from_slice(&offer.pending_device().to_bytes());
    output.extend_from_slice(&claim.as_bytes());
    output.extend_from_slice(&transfer_digest.as_bytes());
    output.extend_from_slice(&offer.recipient_public_key);
    output.extend_from_slice(&offer.challenge);
    output
}

fn select_recovery_items(
    repository: &RepositoryContractModel,
    request: &RecoveryExportRequestV1<'_>,
) -> Result<Vec<RecoveryPayloadItem>, EndpointError> {
    let mut selected = Vec::new();
    let mut handles = BTreeSet::new();
    let mut events = BTreeSet::new();
    for item in request.history {
        if !request
            .selection
            .includes(item.event.conversation_id, item.timestamp_bucket)
        {
            continue;
        }
        validate_historical_dm(item.author_manifest, item.event)?;
        if !handles.insert(item.content_handle) || !events.insert(item.event.event_id) {
            return Err(EndpointError::RecoveryBounds);
        }
        let canonical = encode_dm_text_event(item.event);
        let record = repository
            .encrypted_content(item.content_handle)
            .ok_or(EndpointError::RecoveryTransferRejected)?;
        let capability =
            open_content_for_transfer(item.content_handle, record, &canonical, request.keys)?;
        selected.push(RecoveryPayloadItem::Live {
            target: item.content_handle,
            timestamp_bucket: item.timestamp_bucket,
            conversation_id: item.event.conversation_id,
            event_id: item.event.event_id,
            canonical_event: canonical,
            owned_capability: (item.event.author_identity
                == request.source_manifest.identity_root())
            .then_some(*capability),
        });
    }
    for item in request.tombstones {
        if !request
            .selection
            .includes(item.conversation_id, item.timestamp_bucket)
        {
            continue;
        }
        if !handles.insert(item.target) || !events.insert(item.target_event_id) {
            return Err(EndpointError::RecoveryBounds);
        }
        let retained = repository
            .tombstone(item.target)
            .ok_or(EndpointError::RecoveryTransferRejected)?;
        let opened = open_tombstone(item.target, retained, request.keys)?;
        if opened.conversation_id != item.conversation_id
            || opened.target_event_id != item.target_event_id
            || opened.timestamp_bucket != item.timestamp_bucket
        {
            return Err(EndpointError::RecoveryTransferRejected);
        }
        selected.push(RecoveryPayloadItem::Tombstone {
            target: item.target,
            timestamp_bucket: item.timestamp_bucket,
            conversation_id: item.conversation_id,
            event_id: item.target_event_id,
            author_identity: opened.author_identity,
            delete_event_id: opened.delete_event_id,
            account_capability_commitment: opened.account_capability_commitment,
            owned_capability: (opened.author_identity == request.source_manifest.identity_root())
                .then_some(*opened.object_capability),
        });
    }
    if selected.is_empty() || selected.len() > MAX_RECOVERY_ITEMS {
        return Err(EndpointError::RecoveryBounds);
    }
    Ok(selected)
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn prepare_recovery_import(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    current_expiry_bucket: ExpiryBucket,
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    offer: &RecoveryOfferV1,
    target_secrets: &RecoveryTargetDeviceSecretsV1,
    transfer: &SealedRecoveryTransferV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedRecoveryImport, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    validate_recovery_offer(source_manifest, offer, current_expiry_bucket)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    validate_recovery_successor(
        source_manifest,
        successor_manifest,
        transfer.authorizing_device,
        offer,
    )?;
    if offer.expiry <= current_expiry_bucket
        || target_secrets.recipient.public_key != offer.recipient_public_key
        || target_secrets.recipient.challenge != offer.challenge
        || !transfer_matches_request(
            transfer,
            source_manifest,
            successor_manifest,
            transfer.authorizing_device,
            offer,
        )
        || successor_manifest
            .device(offer.pending_device())
            .is_none_or(wobbegong_secure_identity::DeviceRecord::is_revoked)
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let statement = recovery_transfer_authorization_statement(
        transfer.claim,
        source_manifest,
        successor_manifest,
        transfer.authorizing_device,
        offer,
        transfer.payload_digest,
    );
    verify_device_authorization(
        source_manifest,
        transfer.authorizing_device,
        &statement,
        transfer.source_signature,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let plaintext = open_recovery_transfer(&target_secrets.recipient, transfer)?;
    if <[u8; 32]>::from(Sha256::digest(plaintext.as_slice())) != transfer.payload_digest {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let items = decode_recovery_payload(plaintext.as_slice())?;
    let transfer_digest =
        OpaqueStateHandle::from_opaque_bytes(<[u8; 32]>::from(Sha256::digest(transfer.as_bytes())))
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let live_count = items
        .iter()
        .filter(|item| matches!(item, RecoveryPayloadItem::Live { .. }))
        .count();
    let tombstone_count = items.len() - live_count;
    if repository.has_recovery_import(transfer.claim) {
        if repository.recovery_import_digest(transfer.claim) != Some(transfer_digest)
            || items.iter().any(|item| match item {
                RecoveryPayloadItem::Live { target, .. } => {
                    !repository.has_content_material(*target) && !repository.has_tombstone(*target)
                }
                RecoveryPayloadItem::Tombstone { target, .. } => !repository.has_tombstone(*target),
            })
        {
            return Err(EndpointError::RecoveryTransferRejected);
        }
        validate_installed_target_identity_state(
            repository,
            source_manifest,
            successor_manifest,
            offer,
            target_secrets,
            transfer.claim,
            transfer_digest,
            keys,
        )?;
        return Ok(PreparedRecoveryImport {
            disposition: EvidenceEffectDisposition::Duplicate,
            imported_live_items: live_count,
            imported_tombstones: tombstone_count,
            transaction: None,
        });
    }

    let (installed_identity, manifest_nonce, device_secrets_nonce) = prepare_target_identity_state(
        source_manifest,
        successor_manifest,
        offer,
        target_secrets,
        transfer.claim,
        transfer_digest,
        keys,
    )?;
    let mut mutations = Vec::with_capacity(3 + items.len() * 3);
    mutations.push(RepositoryMutation::ClaimStateAeadNonce(manifest_nonce));
    mutations.push(RepositoryMutation::ClaimStateAeadNonce(
        device_secrets_nonce,
    ));
    mutations.push(RepositoryMutation::CommitRecoveryImportIdentity(
        RecoveryImportIdentityInstall::new(transfer.claim, transfer_digest, installed_identity)
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
    ));
    for item in items {
        match item {
            RecoveryPayloadItem::Live {
                target,
                conversation_id,
                event_id,
                canonical_event,
                owned_capability,
                ..
            } => {
                let decoded = decode_dm_text_event(&canonical_event)?;
                if decoded.conversation_id != conversation_id || decoded.event_id != event_id {
                    return Err(EndpointError::RecoveryTransferRejected);
                }
                let capability = Zeroizing::new(match owned_capability {
                    Some(capability) => capability,
                    None => random_nonzero::<32>()?,
                });
                let (content, wrapped, nonces) =
                    seal_content_with_capability(target, &canonical_event, &capability, keys)?;
                mutations.push(RepositoryMutation::ClaimStateAeadNonce(nonces[0]));
                mutations.push(RepositoryMutation::ClaimStateAeadNonce(nonces[1]));
                mutations.push(RepositoryMutation::PutEncryptedContent(
                    wobbegong_secure_repository::EncryptedContentRecord::new(
                        target, content, wrapped,
                    ),
                ));
            }
            RecoveryPayloadItem::Tombstone {
                target,
                timestamp_bucket,
                conversation_id,
                event_id,
                author_identity,
                delete_event_id,
                account_capability_commitment,
                owned_capability,
                ..
            } => {
                let capability = Zeroizing::new(match owned_capability {
                    Some(capability) => capability,
                    None => random_nonzero::<32>()?,
                });
                let (tombstone, nonce) = seal_tombstone(
                    target,
                    timestamp_bucket,
                    conversation_id,
                    event_id,
                    author_identity,
                    delete_event_id,
                    account_capability_commitment,
                    &capability,
                    keys,
                )?;
                mutations.push(RepositoryMutation::ClaimStateAeadNonce(nonce));
                mutations.push(RepositoryMutation::ImportTombstone(tombstone));
            }
        }
    }
    let transaction =
        RepositoryTransaction::new_canonical(repository.profile(), expected_anchor, mutations)
            .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    Ok(PreparedRecoveryImport {
        disposition: EvidenceEffectDisposition::Applied,
        imported_live_items: live_count,
        imported_tombstones: tombstone_count,
        transaction: Some(transaction),
    })
}

#[allow(clippy::too_many_lines)]
fn prepare_owned_delete(
    repository: &RepositoryContractModel,
    request: &OwnedDeleteEvidenceRequestV1<'_>,
) -> Result<PreparedOwnedDelete, EndpointError> {
    repository
        .verify_anchor(request.expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    validate_historical_dm(request.target_manifest, request.target_event)?;
    let event = request.delete_event;
    if request.target_event.author_identity != event.author_identity
        || request.target_event.event_id != event.target_event_id
        || request.current_manifest.identity_root() != event.author_identity
        || request.current_manifest.generation() != event.author_manifest_generation
        || event.delete_owned_content_capability_commitment
            != request.expected_capability_commitment.0
    {
        return Err(EndpointError::DeleteTargetRejected);
    }
    let statement = delete_owned_authorization_statement(
        event.delete_event_id,
        event.target_event_id,
        event.author_identity,
        event.requesting_device,
        event.author_manifest_generation,
        request.expected_capability_commitment,
    )?;
    verify_device_authorization(
        request.current_manifest,
        event.requesting_device,
        &statement,
        event.authorization_signature,
    )
    .map_err(|_| EndpointError::DeleteTargetRejected)?;

    if let Some(retained) = repository.tombstone(request.target) {
        let opened = open_tombstone(request.target, retained, request.keys)?;
        let catalog = repository
            .recovery_catalog_record(request.target)
            .ok_or(EndpointError::DeleteTargetRejected)?;
        if !matches!(
            open_registered_catalog_record(catalog, request.keys)?,
            OpenedRegisteredCatalog::Tombstone { target } if target == request.target
        ) {
            return Err(EndpointError::DeleteTargetRejected);
        }
        if opened.conversation_id != request.target_event.conversation_id
            || opened.target_event_id != request.target_event.event_id
            || opened.timestamp_bucket != request.target_timestamp_bucket
            || opened.author_identity != request.target_event.author_identity
            || opened.delete_event_id != event.delete_event_id
            || opened.account_capability_commitment != request.expected_capability_commitment.0
        {
            return Err(EndpointError::DeleteTargetRejected);
        }
        let capability = OpaqueDeleteCapability::from_opaque_bytes(*opened.object_capability)
            .map_err(|_| EndpointError::DeletionCapabilityRejected)?;
        return Ok(PreparedOwnedDelete {
            disposition: EvidenceEffectDisposition::Duplicate,
            target: request.target,
            capability,
            deletion_state: retained.deletion_state(),
            transaction: None,
        });
    }

    let canonical = encode_dm_text_event(request.target_event);
    let record = repository
        .encrypted_content(request.target)
        .ok_or(EndpointError::DeleteTargetRejected)?;
    let object_capability =
        open_content_for_transfer(request.target, record, &canonical, request.keys)?;
    let (tombstone, tombstone_nonce) = seal_tombstone(
        request.target,
        request.target_timestamp_bucket,
        request.target_event.conversation_id,
        request.target_event.event_id,
        request.target_event.author_identity,
        event.delete_event_id,
        request.expected_capability_commitment.0,
        &object_capability,
        request.keys,
    )?;
    let catalog_metadata = encode_registered_catalog_tombstone(request.target);
    let (catalog_record, catalog_nonce) =
        seal_registered_catalog_record_for_batch(request.target, &catalog_metadata, request.keys)?;
    let replay_claim = delete_replay_claim(event)?;
    let erase = match repository.recovered_object_state_nonce(request.target) {
        Some(expected_wrapping_nonce) => {
            if sealed_value_nonce(record.wrapped_content_key())? != expected_wrapping_nonce {
                return Err(EndpointError::DeleteTargetRejected);
            }
            RepositoryMutation::CryptoEraseRecoveredOwned {
                target: request.target,
                expected_wrapping_nonce,
                tombstone,
                tombstone_nonce,
            }
        }
        None => RepositoryMutation::CryptoEraseOwned {
            target: request.target,
            tombstone,
        },
    };
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        request.expected_anchor,
        vec![
            RepositoryMutation::ClaimReplay(replay_claim),
            RepositoryMutation::ClaimStateAeadNonce(tombstone_nonce),
            RepositoryMutation::ClaimStateAeadNonce(catalog_nonce),
            erase,
            RepositoryMutation::PutRecoveryCatalogRecord(catalog_record),
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let capability = OpaqueDeleteCapability::from_opaque_bytes(*object_capability)
        .map_err(|_| EndpointError::DeletionCapabilityRejected)?;
    Ok(PreparedOwnedDelete {
        disposition: EvidenceEffectDisposition::Applied,
        target: request.target,
        capability,
        deletion_state: DeletionState::LocalErased,
        transaction: Some(transaction),
    })
}

fn validate_historical_dm(
    manifest: &DeviceManifest,
    event: &DmTextEventV1,
) -> Result<(), EndpointError> {
    if manifest.identity_root() != event.author_identity
        || manifest.generation() != event.author_manifest_generation
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    let statement = super::dm_text_authorization_statement(
        event.conversation_id,
        event.event_id,
        event.author_identity,
        event.author_device,
        event.author_manifest_generation,
        &event.body,
    )?;
    verify_device_authorization(
        manifest,
        event.author_device,
        &statement,
        event.authorization_signature,
    )
    .map(|_| ())
    .map_err(|_| EndpointError::AuthorizationRejected)
}

fn recovery_claim(offer: &RecoveryOfferV1) -> Result<OpaqueStateHandle, EndpointError> {
    let mut hash = Sha256::new();
    hash.update(RECOVERY_CLAIM_DOMAIN);
    hash.update(offer.identity_root.to_bytes());
    hash.update(offer.manifest_generation.to_be_bytes());
    hash.update(offer.manifest_hash.to_bytes());
    hash.update(offer.pending_device().to_bytes());
    hash.update(offer.recipient_public_key);
    hash.update(offer.challenge);
    hash.update(offer.expiry.get().to_be_bytes());
    OpaqueStateHandle::from_opaque_bytes(hash.finalize().into())
        .map_err(|_| EndpointError::RecoveryOfferRejected)
}

fn recovery_transfer_authorization_statement(
    claim: OpaqueStateHandle,
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    authorizing_device: DeviceId,
    offer: &RecoveryOfferV1,
    payload_digest: [u8; 32],
) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(RECOVERY_TRANSFER_AUTH_DOMAIN);
    output.extend_from_slice(&claim.as_bytes());
    output.extend_from_slice(&source_manifest.identity_root().to_bytes());
    output.extend_from_slice(&source_manifest.generation().to_be_bytes());
    output.extend_from_slice(&source_manifest.manifest_hash().to_bytes());
    output.extend_from_slice(&successor_manifest.generation().to_be_bytes());
    output.extend_from_slice(&successor_manifest.manifest_hash().to_bytes());
    output.extend_from_slice(&authorizing_device.to_bytes());
    output.extend_from_slice(&offer.pending_device().to_bytes());
    output.extend_from_slice(&offer.recipient_public_key);
    output.extend_from_slice(&offer.challenge);
    output.extend_from_slice(&offer.expiry.get().to_be_bytes());
    output.extend_from_slice(&payload_digest);
    output
}

#[allow(clippy::too_many_arguments)]
fn seal_recovery_transfer(
    claim: OpaqueStateHandle,
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    authorizing_device: DeviceId,
    offer: &RecoveryOfferV1,
    payload_digest: [u8; 32],
    source_signature: [u8; 64],
    payload: &[u8],
) -> Result<SealedRecoveryTransferV1, EndpointError> {
    let public_key = <RouteKem as KemTrait>::PublicKey::from_bytes(&offer.recipient_public_key)
        .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let header = RecoveryHeader {
        claim,
        source_identity: source_manifest.identity_root(),
        source_manifest_generation: source_manifest.generation(),
        source_manifest_hash: source_manifest.manifest_hash(),
        successor_manifest_generation: successor_manifest.generation(),
        successor_manifest_hash: successor_manifest.manifest_hash(),
        authorizing_device,
        target_device: offer.pending_device(),
        recipient_public_key: offer.recipient_public_key,
        challenge: offer.challenge,
        expiry: offer.expiry,
        payload_digest,
        source_signature,
    };
    let info = recovery_hpke_info(&header);
    let aad = recovery_hpke_aad(&header);
    let (encapsulated, ciphertext) = single_shot_seal::<RouteAead, RouteKdf, RouteKem>(
        &OpModeS::Base,
        &public_key,
        &info,
        payload,
        &aad,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let encapsulated_key = encapsulated.to_bytes().to_vec();
    encode_recovery_transfer(&header, encapsulated_key, ciphertext)
}

fn open_recovery_transfer(
    recipient: &RecoveryRecipientSecretV1,
    transfer: &SealedRecoveryTransferV1,
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    let encapsulated = <RouteKem as KemTrait>::EncappedKey::from_bytes(&transfer.encapsulated_key)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let header = transfer.header();
    single_shot_open::<RouteAead, RouteKdf, RouteKem>(
        &OpModeR::Base,
        &recipient.private_key,
        &encapsulated,
        &recovery_hpke_info(&header),
        &transfer.ciphertext,
        &recovery_hpke_aad(&header),
    )
    .map(Zeroizing::new)
    .map_err(|_| EndpointError::RecoveryTransferRejected)
}

#[derive(Clone, Copy)]
struct RecoveryHeader {
    claim: OpaqueStateHandle,
    source_identity: IdentityRoot,
    source_manifest_generation: u64,
    source_manifest_hash: ManifestHash,
    successor_manifest_generation: u64,
    successor_manifest_hash: ManifestHash,
    authorizing_device: DeviceId,
    target_device: DeviceId,
    recipient_public_key: [u8; 32],
    challenge: [u8; 32],
    expiry: ExpiryBucket,
    payload_digest: [u8; 32],
    source_signature: [u8; 64],
}

impl SealedRecoveryTransferV1 {
    fn header(&self) -> RecoveryHeader {
        RecoveryHeader {
            claim: self.claim,
            source_identity: self.source_identity,
            source_manifest_generation: self.source_manifest_generation,
            source_manifest_hash: self.source_manifest_hash,
            successor_manifest_generation: self.successor_manifest_generation,
            successor_manifest_hash: self.successor_manifest_hash,
            authorizing_device: self.authorizing_device,
            target_device: self.target_device,
            recipient_public_key: self.recipient_public_key,
            challenge: self.challenge,
            expiry: self.expiry,
            payload_digest: self.payload_digest,
            source_signature: self.source_signature,
        }
    }
}

fn recovery_hpke_info(header: &RecoveryHeader) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(RECOVERY_HPKE_INFO_DOMAIN);
    output.extend_from_slice(&RECOVERY_EVIDENCE_OBJECT_ID.to_be_bytes());
    output.extend_from_slice(&RECOVERY_HPKE_PROFILE_ID.to_be_bytes());
    output.extend_from_slice(&RECOVERY_KEM_ID_X25519_HKDF_SHA256.to_be_bytes());
    output.extend_from_slice(&RECOVERY_KDF_ID_HKDF_SHA256.to_be_bytes());
    output.extend_from_slice(&RECOVERY_AEAD_ID_AES_128_GCM.to_be_bytes());
    output.extend_from_slice(&header.recipient_public_key);
    output.extend_from_slice(&header.challenge);
    output.extend_from_slice(&header.target_device.to_bytes());
    output
}

fn recovery_hpke_aad(header: &RecoveryHeader) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(RECOVERY_HPKE_AAD_DOMAIN);
    output.extend_from_slice(&header.claim.as_bytes());
    output.extend_from_slice(&header.source_identity.to_bytes());
    output.extend_from_slice(&header.source_manifest_generation.to_be_bytes());
    output.extend_from_slice(&header.source_manifest_hash.to_bytes());
    output.extend_from_slice(&header.successor_manifest_generation.to_be_bytes());
    output.extend_from_slice(&header.successor_manifest_hash.to_bytes());
    output.extend_from_slice(&header.authorizing_device.to_bytes());
    output.extend_from_slice(&header.target_device.to_bytes());
    output.extend_from_slice(&header.expiry.get().to_be_bytes());
    output.extend_from_slice(&header.payload_digest);
    output.extend_from_slice(&header.source_signature);
    output
}

fn encode_recovery_transfer(
    header: &RecoveryHeader,
    encapsulated_key: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<SealedRecoveryTransferV1, EndpointError> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(RECOVERY_TRANSFER_MAGIC);
    bytes.push(RECOVERY_TRANSFER_VERSION);
    append_header(&mut bytes, header);
    push_u16_len(&mut bytes, encapsulated_key.len())?;
    bytes.extend_from_slice(&encapsulated_key);
    push_u32_len(&mut bytes, ciphertext.len())?;
    bytes.extend_from_slice(&ciphertext);
    if bytes.len() > MAX_RECOVERY_TRANSFER_BYTES {
        return Err(EndpointError::RecoveryBounds);
    }
    Ok(SealedRecoveryTransferV1 {
        bytes,
        claim: header.claim,
        source_identity: header.source_identity,
        source_manifest_generation: header.source_manifest_generation,
        source_manifest_hash: header.source_manifest_hash,
        successor_manifest_generation: header.successor_manifest_generation,
        successor_manifest_hash: header.successor_manifest_hash,
        authorizing_device: header.authorizing_device,
        target_device: header.target_device,
        recipient_public_key: header.recipient_public_key,
        challenge: header.challenge,
        expiry: header.expiry,
        payload_digest: header.payload_digest,
        source_signature: header.source_signature,
        encapsulated_key,
        ciphertext,
    })
}

fn decode_recovery_transfer(bytes: &[u8]) -> Result<SealedRecoveryTransferV1, EndpointError> {
    if bytes.len() > MAX_RECOVERY_TRANSFER_BYTES {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let mut decoder = EvidenceDecoder::new(bytes);
    if decoder.take(8)? != RECOVERY_TRANSFER_MAGIC || decoder.u8()? != RECOVERY_TRANSFER_VERSION {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let header = decode_header(&mut decoder)?;
    let encapsulated_len = usize::from(decoder.u16()?);
    let encapsulated_key = decoder.take(encapsulated_len)?.to_vec();
    let ciphertext_len =
        usize::try_from(decoder.u32()?).map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let ciphertext = decoder.take(ciphertext_len)?.to_vec();
    if !decoder.finished()
        || <RouteKem as KemTrait>::EncappedKey::from_bytes(&encapsulated_key).is_err()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let canonical_transfer = encode_recovery_transfer(&header, encapsulated_key, ciphertext)?;
    if canonical_transfer.as_bytes() != bytes {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(canonical_transfer)
}

fn append_header(output: &mut Vec<u8>, header: &RecoveryHeader) {
    output.extend_from_slice(&header.claim.as_bytes());
    output.extend_from_slice(&header.source_identity.to_bytes());
    output.extend_from_slice(&header.source_manifest_generation.to_be_bytes());
    output.extend_from_slice(&header.source_manifest_hash.to_bytes());
    output.extend_from_slice(&header.successor_manifest_generation.to_be_bytes());
    output.extend_from_slice(&header.successor_manifest_hash.to_bytes());
    output.extend_from_slice(&header.authorizing_device.to_bytes());
    output.extend_from_slice(&header.target_device.to_bytes());
    output.extend_from_slice(&header.recipient_public_key);
    output.extend_from_slice(&header.challenge);
    output.extend_from_slice(&header.expiry.get().to_be_bytes());
    output.extend_from_slice(&header.payload_digest);
    output.extend_from_slice(&header.source_signature);
}

fn decode_header(decoder: &mut EvidenceDecoder<'_>) -> Result<RecoveryHeader, EndpointError> {
    Ok(RecoveryHeader {
        claim: OpaqueStateHandle::from_opaque_bytes(decoder.array()?)
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
        source_identity: IdentityRoot::from_bytes(decoder.array()?)
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
        source_manifest_generation: nonzero_u64(decoder.u64()?)?,
        source_manifest_hash: nonzero_manifest_hash(decoder.array()?)?,
        successor_manifest_generation: nonzero_u64(decoder.u64()?)?,
        successor_manifest_hash: nonzero_manifest_hash(decoder.array()?)?,
        authorizing_device: DeviceId::from_bytes(decoder.array()?),
        target_device: DeviceId::from_bytes(decoder.array()?),
        recipient_public_key: decoder.array()?,
        challenge: decoder.array()?,
        expiry: ExpiryBucket::new(decoder.u64()?)?,
        payload_digest: decoder.array()?,
        source_signature: decoder.array()?,
    })
}

fn transfer_matches_request(
    transfer: &SealedRecoveryTransferV1,
    source_manifest: &DeviceManifest,
    successor_manifest: &DeviceManifest,
    authorizing_device: DeviceId,
    offer: &RecoveryOfferV1,
) -> bool {
    recovery_claim(offer).is_ok_and(|claim| transfer.claim == claim)
        && transfer.source_identity == source_manifest.identity_root()
        && transfer.source_manifest_generation == source_manifest.generation()
        && transfer.source_manifest_hash == source_manifest.manifest_hash()
        && transfer.successor_manifest_generation == successor_manifest.generation()
        && transfer.successor_manifest_hash == successor_manifest.manifest_hash()
        && transfer.authorizing_device == authorizing_device
        && transfer.target_device == offer.pending_device()
        && transfer.recipient_public_key == offer.recipient_public_key
        && transfer.challenge == offer.challenge
        && transfer.expiry == offer.expiry
}

fn encode_recovery_payload(items: &[RecoveryPayloadItem]) -> Result<Vec<u8>, EndpointError> {
    if items.is_empty() || items.len() > MAX_RECOVERY_ITEMS {
        return Err(EndpointError::RecoveryBounds);
    }
    let mut output = Vec::new();
    output.extend_from_slice(RECOVERY_PAYLOAD_MAGIC);
    push_u16_len(&mut output, items.len())?;
    for item in items {
        match item {
            RecoveryPayloadItem::Live {
                target,
                timestamp_bucket,
                conversation_id,
                event_id,
                canonical_event,
                owned_capability,
            } => {
                output.push(0);
                append_payload_common(
                    &mut output,
                    *target,
                    *timestamp_bucket,
                    *conversation_id,
                    *event_id,
                    *owned_capability,
                );
                push_u32_len(&mut output, canonical_event.len())?;
                output.extend_from_slice(canonical_event);
            }
            RecoveryPayloadItem::Tombstone {
                target,
                timestamp_bucket,
                conversation_id,
                event_id,
                author_identity,
                delete_event_id,
                account_capability_commitment,
                owned_capability,
            } => {
                output.push(1);
                append_payload_common(
                    &mut output,
                    *target,
                    *timestamp_bucket,
                    *conversation_id,
                    *event_id,
                    *owned_capability,
                );
                output.extend_from_slice(&author_identity.to_bytes());
                output.extend_from_slice(&delete_event_id.to_bytes());
                output.extend_from_slice(account_capability_commitment);
            }
        }
    }
    if output.len() > MAX_RECOVERY_TRANSFER_BYTES - 1024 {
        return Err(EndpointError::RecoveryBounds);
    }
    Ok(output)
}

fn decode_recovery_payload(bytes: &[u8]) -> Result<Vec<RecoveryPayloadItem>, EndpointError> {
    let mut decoder = EvidenceDecoder::new(bytes);
    if decoder.take(8)? != RECOVERY_PAYLOAD_MAGIC {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let count = usize::from(decoder.u16()?);
    if count == 0 || count > MAX_RECOVERY_ITEMS {
        return Err(EndpointError::RecoveryBounds);
    }
    let mut items = Vec::with_capacity(count);
    let mut handles = BTreeSet::new();
    let mut events = BTreeSet::new();
    for _ in 0..count {
        let tag = decoder.u8()?;
        let target = OpaqueStateHandle::from_opaque_bytes(decoder.array()?)
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let timestamp_bucket = nonzero_u64(decoder.u64()?)?;
        let conversation_id = ConversationId::from_bytes(decoder.array()?);
        let event_id = EventId::from_bytes(decoder.array()?);
        let owned = decoder.u8()?;
        let encoded_capability: [u8; 32] = decoder.array()?;
        let owned_capability = match (owned, encoded_capability) {
            (0, capability) if capability == [0; 32] => None,
            (1, capability) if capability != [0; 32] => Some(capability),
            _ => return Err(EndpointError::RecoveryTransferRejected),
        };
        if !handles.insert(target) || !events.insert(event_id) {
            return Err(EndpointError::RecoveryBounds);
        }
        let item = match tag {
            0 => {
                let len = usize::try_from(decoder.u32()?)
                    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
                if len == 0 || len > MAX_TEXT_BODY_BYTES + 512 {
                    return Err(EndpointError::RecoveryBounds);
                }
                RecoveryPayloadItem::Live {
                    target,
                    timestamp_bucket,
                    conversation_id,
                    event_id,
                    canonical_event: decoder.take(len)?.to_vec(),
                    owned_capability,
                }
            }
            1 => RecoveryPayloadItem::Tombstone {
                target,
                timestamp_bucket,
                conversation_id,
                event_id,
                author_identity: IdentityRoot::from_bytes(decoder.array()?)
                    .map_err(|_| EndpointError::RecoveryTransferRejected)?,
                delete_event_id: EventId::from_bytes(decoder.array()?),
                account_capability_commitment: nonzero_array(decoder.array()?)?,
                owned_capability,
            },
            _ => return Err(EndpointError::RecoveryTransferRejected),
        };
        items.push(item);
    }
    if !decoder.finished() || encode_recovery_payload(&items)? != bytes {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(items)
}

#[path = "device_bound_recovery.rs"]
pub(super) mod device_bound_recovery;
pub use device_bound_recovery::*;

// The registered schema-19--22 recovery path lives beside the older evidence
// format while downstream callers migrate.  It deliberately has distinct
// names: accepting the old transfer never aliases a registered wire object.

/// Result returned only after a target-first schema-19 offer enters one atomic
/// reference-model transaction. This is not a `LocalDurable` claim.
pub struct RegisteredRecoveryOfferCommit {
    contract_commit: ContractCommit,
    offer: CanonicalRegisteredRecoveryOfferV1,
}

impl RegisteredRecoveryOfferCommit {
    /// Returns the reference-model commit that made the QR offer usable.
    #[must_use]
    pub const fn contract_commit(&self) -> ContractCommit {
        self.contract_commit
    }

    /// Borrows the exact canonical schema-19 bytes safe to render as a QR code.
    #[must_use]
    pub const fn offer(&self) -> &CanonicalRegisteredRecoveryOfferV1 {
        &self.offer
    }

    /// Evidence results never make a product durability claim.
    #[must_use]
    pub const fn may_report_local_durable(&self) -> bool {
        false
    }
}

impl Debug for RegisteredRecoveryOfferCommit {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegisteredRecoveryOfferCommit")
            .field("contract_commit", &self.contract_commit)
            .field("offer", &"[REDACTED]")
            .field("may_report_local_durable", &false)
            .finish()
    }
}

/// Exact registered transfer chunks retained by one source-side export.
pub struct RegisteredRecoveryExportCommit {
    contract_commit: Option<ContractCommit>,
    disposition: EvidenceEffectDisposition,
    chunks: Vec<CanonicalRegisteredRecoveryTransferChunkV1>,
    successor_history: CanonicalIdentityHistoryV1,
}

impl RegisteredRecoveryExportCommit {
    /// Returns a commit only when a new export and successor were installed.
    #[must_use]
    pub const fn contract_commit(&self) -> Option<ContractCommit> {
        self.contract_commit
    }

    /// Reports exact retry versus a newly applied source transition.
    #[must_use]
    pub const fn disposition(&self) -> EvidenceEffectDisposition {
        self.disposition
    }

    /// Borrows the exact immutable canonical schema-21 chunk set.
    #[must_use]
    pub fn chunks(&self) -> &[CanonicalRegisteredRecoveryTransferChunkV1] {
        &self.chunks
    }

    /// Borrows the full authenticated history including target enrollment.
    #[must_use]
    pub const fn successor_history(&self) -> &CanonicalIdentityHistoryV1 {
        &self.successor_history
    }

    /// Evidence results never make a product durability claim.
    #[must_use]
    pub const fn may_report_local_durable(&self) -> bool {
        false
    }
}

impl Debug for RegisteredRecoveryExportCommit {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegisteredRecoveryExportCommit")
            .field("contract_commit", &self.contract_commit)
            .field("disposition", &self.disposition)
            .field("chunk_count", &self.chunks.len())
            .field("successor_history", &"[REDACTED]")
            .field("may_report_local_durable", &false)
            .finish()
    }
}

/// Result of one complete registered target import transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisteredRecoveryImportCommit {
    contract_commit: Option<ContractCommit>,
    disposition: EvidenceEffectDisposition,
    imported_live_items: u32,
    imported_tombstones: u32,
}

impl RegisteredRecoveryImportCommit {
    /// Returns a commit only for the first complete import.
    #[must_use]
    pub const fn contract_commit(self) -> Option<ContractCommit> {
        self.contract_commit
    }

    /// Reports exact retry versus a newly applied import.
    #[must_use]
    pub const fn disposition(self) -> EvidenceEffectDisposition {
        self.disposition
    }

    /// Returns the number of newly encrypted live items.
    #[must_use]
    pub const fn imported_live_items(self) -> u32 {
        self.imported_live_items
    }

    /// Returns the number of installed encrypted tombstones.
    #[must_use]
    pub const fn imported_tombstones(self) -> u32 {
        self.imported_tombstones
    }

    /// Evidence results never make a product durability claim.
    #[must_use]
    pub const fn may_report_local_durable(self) -> bool {
        false
    }
}

/// Initializes an empty source repository with coupled identity and schema-18 history.
///
/// The caller supplies the already sealed local identity record; this function
/// replays and binds the complete history before atomically installing both.
/// It is evidence-only account initialization, not a product unlock path.
///
/// # Errors
///
/// Rejects a mismatched identity/history projection, nonce reuse, or CAS failure.
pub fn initialize_authenticated_identity_history_v1(
    repository: &mut RepositoryContractModel,
    expected_anchor: StoreAnchor,
    identity_state: IdentityStateRecord,
    history: &CanonicalIdentityHistoryV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ContractCommit, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let history_record = seal_identity_history_record_v1(history, keys)?;
    if identity_state.identity_commitment() != history_record.identity_commitment()
        || identity_state.manifest_generation() != history_record.current_generation()
        || identity_state.manifest_digest() != history_record.current_manifest_digest()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        expected_anchor,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(identity_state.manifest_nonce()),
            RepositoryMutation::ClaimStateAeadNonce(identity_state.device_secrets_nonce()),
            RepositoryMutation::ClaimStateAeadNonce(history_record.history_nonce()),
            RepositoryMutation::InitializeIdentityWithHistory {
                identity: identity_state,
                history: history_record,
            },
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    repository
        .transact(transaction)
        .map_err(map_repository_error)
}

/// Persists one validated remote contact's complete authenticated history.
///
/// # Errors
///
/// Rejects self-pins, rollback/forks, nonce reuse, or repository failure.
pub fn retain_pinned_contact_history_v1(
    repository: &mut RepositoryContractModel,
    expected_anchor: StoreAnchor,
    history: &CanonicalIdentityHistoryV1,
    expected_history_digest: Option<OpaqueStateHandle>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ContractCommit, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let own = open_identity_history_record_v1(repository, keys)?;
    if own.current_manifest().identity_root() == history.current_manifest().identity_root() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let contact_commitment = identity_commitment(history.current_manifest().identity_root())?;
    match repository.pinned_contact_history(contact_commitment) {
        None if expected_history_digest.is_some() => {
            return Err(EndpointError::AuthorizationRollback);
        }
        None => {}
        Some(current) => {
            if expected_history_digest != Some(current.history_digest()) {
                return Err(EndpointError::AuthorizationRollback);
            }
            let current_history = open_pinned_history_record_v1(current, keys)?;
            let current_len = current_history.transitions().len();
            if history.genesis_manifest() != current_history.genesis_manifest()
                || history.transitions().len() <= current_len
                || history.transitions().get(..current_len) != Some(current_history.transitions())
            {
                return Err(EndpointError::AuthorizationRollback);
            }
        }
    }
    let record = seal_pinned_history_record_v1(history, keys)?;
    let nonce = record.history_nonce();
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        expected_anchor,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce),
            RepositoryMutation::PutPinnedContactHistory {
                expected_history_digest,
                record,
            },
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    repository
        .transact(transaction)
        .map_err(map_repository_error)
}

/// Adds one already committed live DM to the authenticated recovery catalog.
///
/// Selection metadata is derived and sealed now. Future export enumerates the
/// repository catalog and has no caller-provided history slice to omit.
///
/// # Errors
///
/// Rejects missing/tampered content, an unauthenticated author history, bounds,
/// nonce reuse, or CAS failure.
pub fn retain_recovery_live_item_v1(
    repository: &mut RepositoryContractModel,
    expected_anchor: StoreAnchor,
    target: OpaqueStateHandle,
    timestamp_bucket: u64,
    canonical_dm_bytes: &[u8],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ContractCommit, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    if timestamp_bucket == 0 {
        return Err(EndpointError::RecoveryBounds);
    }
    let event = decode_dm_text_event(canonical_dm_bytes)?;
    validate_recovery_dm_from_repository_histories(repository, &event, keys)?;
    let content = repository
        .encrypted_content(target)
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    let _capability = open_content_for_transfer(target, content, canonical_dm_bytes, keys)?;
    let metadata = encode_registered_catalog_live(target, timestamp_bucket, canonical_dm_bytes)?;
    put_registered_catalog_record(repository, expected_anchor, target, &metadata, keys)
}

/// Adds one retained tombstone to the authenticated recovery catalog.
///
/// # Errors
///
/// Rejects missing/tampered tombstone material, nonce reuse, or CAS failure.
pub fn retain_recovery_tombstone_item_v1(
    repository: &mut RepositoryContractModel,
    expected_anchor: StoreAnchor,
    target: OpaqueStateHandle,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ContractCommit, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let tombstone = repository
        .tombstone(target)
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    let opened = open_tombstone(target, tombstone, keys)?;
    let own_history = open_identity_history_record_v1(repository, keys)?;
    if opened.author_identity != own_history.current_manifest().identity_root() {
        let commitment = identity_commitment(opened.author_identity)?;
        let record = repository
            .pinned_contact_history(commitment)
            .ok_or(EndpointError::AuthorizationRejected)?;
        let contact_history = open_pinned_history_record_v1(record, keys)?;
        validate_recovery_author_history_membership(
            &own_history,
            &[contact_history],
            opened.author_identity,
        )?;
    }
    let metadata = encode_registered_catalog_tombstone(target);
    put_registered_catalog_record(repository, expected_anchor, target, &metadata, keys)
}

/// Generates role-separated target secrets and atomically registers schema 19.
///
/// No offer bytes are returned until the one-use recipient secret and target
/// roles are independently sealed under a random per-offer key, that key is
/// separately wrapped, and the repository transaction commits.
///
/// # Errors
///
/// Rejects expired/zero input, entropy/crypto failure, a nonempty identity
/// store, pending-offer reuse, or CAS failure.
pub fn register_recovery_offer_v1(
    repository: &mut RepositoryContractModel,
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    expiry_bucket: u64,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RegisteredRecoveryOfferCommit, EndpointError> {
    let prepared = prepare_registered_recovery_offer_v1(
        repository,
        expected_anchor,
        current_bucket,
        expiry_bucket,
        keys,
    )?;
    let contract_commit = repository
        .transact(prepared.transaction)
        .map_err(map_repository_error)?;
    Ok(RegisteredRecoveryOfferCommit {
        contract_commit,
        offer: prepared.offer,
    })
}

struct PreparedRegisteredRecoveryOffer {
    transaction: RepositoryTransaction,
    offer: CanonicalRegisteredRecoveryOfferV1,
}

fn prepare_registered_recovery_offer_v1(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    expiry_bucket: u64,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedRegisteredRecoveryOffer, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    if current_bucket == 0 || expiry_bucket <= current_bucket {
        return Err(EndpointError::InvalidExpiry);
    }
    super::restored_roles::check_recovery_offer().map_err(|()| EndpointError::RecoveryBounds)?;
    let target_secrets = generate_registered_target_secrets()?;
    let target_store_commitment = wobbegong_secure_repository::recovery_target_store_commitment(
        expected_anchor,
        target_secrets.recipient.recipient_public_key(),
        target_secrets.recipient.challenge(),
    )
    .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let statement = recovery_offer_authorization_statement_v1(
        &target_secrets.credential,
        target_secrets.recipient.recipient_public_key(),
        target_secrets.recipient.challenge(),
        target_store_commitment.as_bytes(),
        expiry_bucket,
    )
    .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let offer = RegisteredRecoveryOfferV1::from_signed_parts(
        target_secrets.credential.clone(),
        target_secrets.recipient.recipient_public_key(),
        target_secrets.recipient.challenge(),
        target_store_commitment.as_bytes(),
        expiry_bucket,
        target_secrets.authorization.sign(&statement).to_bytes(),
    )
    .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let canonical_offer =
        encode_recovery_offer_v1(&offer).map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let claim = registered_claim_handle(&canonical_offer)?;
    let content_key = Zeroizing::new(random_nonzero::<32>()?);
    let target_secrets_nonce = state_aead_nonce()?;
    let wrapped_key_nonce = state_aead_nonce()?;
    if target_secrets_nonce == wrapped_key_nonce {
        return Err(EndpointError::StateNonceReuse);
    }
    let secret_aad = registered_pending_aad(
        REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN,
        claim,
        target_store_commitment,
        expiry_bucket,
    );
    let key_aad = registered_pending_aad(
        REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN,
        claim,
        target_store_commitment,
        expiry_bucket,
    );
    let secret_plaintext = Zeroizing::new(encode_registered_target_secrets(&target_secrets, keys)?);
    let sealed_target_secrets = sealed_state(&aead_seal(
        &content_key,
        target_secrets_nonce.as_bytes(),
        secret_plaintext.as_slice(),
        &secret_aad,
    )?)?;
    let wrapped_target_secret_key = sealed_state(&aead_seal(
        keys.ratchet,
        wrapped_key_nonce.as_bytes(),
        content_key.as_slice(),
        &key_aad,
    )?)?;
    let pending = PendingRecoveryOfferRecord::new(
        claim,
        canonical_offer.offer().recipient_x25519(),
        canonical_offer.offer().challenge(),
        target_store_commitment,
        expiry_bucket,
        sealed_target_secrets,
        wrapped_target_secret_key,
        target_secrets_nonce,
        wrapped_key_nonce,
    )
    .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        expected_anchor,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(target_secrets_nonce),
            RepositoryMutation::ClaimStateAeadNonce(wrapped_key_nonce),
            RepositoryMutation::RegisterPendingRecoveryOffer(pending),
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    Ok(PreparedRegisteredRecoveryOffer {
        transaction,
        offer: canonical_offer,
    })
}

/// Native SQLCipher/Secret Service registration of one schema-19 recovery offer.
///
/// The exact endpoint-prepared transaction is committed once through the
/// authenticated native repository. The result remains evidence-only and can
/// never be reported as `LocalDurable`.
///
/// # Errors
///
/// Returns bounded endpoint or native-storage errors. A stale expected anchor,
/// failed secure-store update, or ambiguous commit fails closed.
#[cfg(feature = "native-linux-integration-evidence")]
pub async fn register_recovery_offer_v1_native(
    repository: &mut wobbegong_secure_repository_linux::LinuxEncryptedRepository,
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    expiry_bucket: u64,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RegisteredRecoveryOfferCommit, NativeRecoveryDeleteEvidenceError> {
    let native_expected = repository.anchor();
    if native_expected.as_store_anchor() != expected_anchor {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }
    let prepared = {
        let model = repository
            .contract_model()
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        native_offer_admission::prepare(model, expected_anchor, current_bucket, expiry_bucket, keys)
            .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?
    };
    prepared.commit(repository, native_expected).await?.finish()
}

struct RegisteredTargetSecrets {
    credential: DeviceCredential,
    recipient: RecoveryRecipientSecretV1,
    authorization: SigningKey,
    olm_account: vodozemac::olm::Account,
    mls_signing: SigningKey,
    route_private: <RouteKem as KemTrait>::PrivateKey,
}

fn generate_registered_target_secrets() -> Result<RegisteredTargetSecrets, EndpointError> {
    let recipient = RecoveryRecipientSecretV1::generate()?;
    let authorization = SigningKey::from_bytes(&random_nonzero::<32>()?);
    let olm_account = vodozemac::olm::Account::new();
    let mls_signing = SigningKey::from_bytes(&random_nonzero::<32>()?);
    let (route_private, route_public) = RouteKem::gen_keypair();
    let route_prekey: [u8; 32] = route_public
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let device_id = DeviceId::from_bytes(random_nonzero::<32>()?);
    let public_keys = DevicePublicKeys::from_bytes(
        authorization.verifying_key().to_bytes(),
        olm_account.curve25519_key().to_bytes(),
        *olm_account.ed25519_key().as_bytes(),
        mls_signing.verifying_key().to_bytes(),
        route_prekey,
    )
    .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let mut proof_statement = Vec::with_capacity(224);
    proof_statement.extend_from_slice(b"wobbegong.secure-v1.device-credential\0");
    proof_statement.extend_from_slice(&device_id.to_bytes());
    append_public_role_keys(&mut proof_statement, &public_keys);
    let credential = DeviceCredential::from_signed_parts(
        device_id,
        public_keys,
        authorization.sign(&proof_statement).to_bytes(),
    )
    .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    Ok(RegisteredTargetSecrets {
        credential,
        recipient,
        authorization,
        olm_account,
        mls_signing,
        route_private,
    })
}

fn append_public_role_keys(output: &mut Vec<u8>, keys: &DevicePublicKeys) {
    output.extend_from_slice(&keys.authorization_ed25519());
    output.extend_from_slice(&keys.olm_curve25519());
    output.extend_from_slice(&keys.olm_ed25519());
    output.extend_from_slice(&keys.mls_ed25519());
    output.extend_from_slice(&keys.route_prekey_x25519());
}

fn encode_registered_target_secrets(
    secrets: &RegisteredTargetSecrets,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Vec<u8>, EndpointError> {
    let recipient_private: Zeroizing<[u8; 32]> = Zeroizing::new(
        secrets
            .recipient
            .private_key
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| EndpointError::RecoveryOfferRejected)?,
    );
    let route_private: Zeroizing<[u8; 32]> = Zeroizing::new(
        secrets
            .route_private
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| EndpointError::RecoveryOfferRejected)?,
    );
    let authorization = Zeroizing::new(secrets.authorization.to_bytes());
    let mls = Zeroizing::new(secrets.mls_signing.to_bytes());
    let olm = secrets.olm_account.pickle().encrypt(keys.pickle);
    let mut output = Vec::with_capacity(300 + olm.len());
    output.extend_from_slice(REGISTERED_RECOVERY_TARGET_SECRETS_MAGIC);
    output.extend_from_slice(&secrets.credential.device_id().to_bytes());
    output.extend_from_slice(recipient_private.as_slice());
    output.extend_from_slice(&secrets.recipient.recipient_public_key());
    output.extend_from_slice(&secrets.recipient.challenge());
    output.extend_from_slice(authorization.as_slice());
    push_u32_len(&mut output, olm.len())?;
    output.extend_from_slice(olm.as_bytes());
    output.extend_from_slice(mls.as_slice());
    output.extend_from_slice(route_private.as_slice());
    Ok(output)
}

fn check_pending_offer_backing(pending: &PendingRecoveryOfferRecord) -> Result<(), EndpointError> {
    super::restored_roles::check_pending_offer(
        pending.sealed_target_secrets().as_bytes().len(),
        pending.wrapped_target_secret_key().as_bytes().len(),
    )
    .map_err(|()| EndpointError::RecoveryTransferRejected)
}

fn open_registered_target_secrets(
    pending: &PendingRecoveryOfferRecord,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RegisteredTargetSecrets, EndpointError> {
    let claim = registered_claim_handle(offer)?;
    if pending.claim() != claim
        || pending.recipient_key() != offer.offer().recipient_x25519()
        || pending.challenge() != offer.offer().challenge()
        || pending.target_store_commitment().as_bytes() != offer.offer().target_store_commitment()
        || pending.expiry_bucket() != offer.offer().expiry()
        || sealed_value_nonce(pending.sealed_target_secrets())? != pending.target_secrets_nonce()
        || sealed_value_nonce(pending.wrapped_target_secret_key())? != pending.wrapped_key_nonce()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    check_pending_offer_backing(pending)?;
    let key_aad = registered_pending_aad(
        REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN,
        claim,
        pending.target_store_commitment(),
        pending.expiry_bucket(),
    );
    let content_key_bytes = Zeroizing::new(aead_open(
        keys.ratchet,
        pending.wrapped_target_secret_key().as_bytes(),
        &key_aad,
    )?);
    let content_key: Zeroizing<[u8; 32]> = Zeroizing::new(
        content_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
    );
    let secret_aad = registered_pending_aad(
        REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN,
        claim,
        pending.target_store_commitment(),
        pending.expiry_bucket(),
    );
    let plaintext = Zeroizing::new(aead_open(
        &content_key,
        pending.sealed_target_secrets().as_bytes(),
        &secret_aad,
    )?);
    let mut decoder = EvidenceDecoder::new(plaintext.as_slice());
    if decoder.take(REGISTERED_RECOVERY_TARGET_SECRETS_MAGIC.len())?
        != REGISTERED_RECOVERY_TARGET_SECRETS_MAGIC
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let device_id = DeviceId::from_bytes(decoder.array()?);
    let recipient_private_bytes = Zeroizing::new(decoder.array::<32>()?);
    let recipient_private =
        <RouteKem as KemTrait>::PrivateKey::from_bytes(recipient_private_bytes.as_slice())
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let recipient_public_key = decoder.array()?;
    let challenge = decoder.array()?;
    let authorization_bytes = Zeroizing::new(decoder.array::<32>()?);
    let authorization = SigningKey::from_bytes(&authorization_bytes);
    let olm_len =
        usize::try_from(decoder.u32()?).map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let encrypted_olm = std::str::from_utf8(decoder.take(olm_len)?)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let olm_pickle = vodozemac::olm::AccountPickle::from_encrypted(encrypted_olm, keys.pickle)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let olm_account = vodozemac::olm::Account::from_pickle(olm_pickle);
    let mls_bytes = Zeroizing::new(decoder.array::<32>()?);
    let mls_signing = SigningKey::from_bytes(&mls_bytes);
    let route_private_bytes = Zeroizing::new(decoder.array::<32>()?);
    let route_private =
        <RouteKem as KemTrait>::PrivateKey::from_bytes(route_private_bytes.as_slice())
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    if !decoder.finished()
        || device_id != offer.offer().pending_device()
        || recipient_public_key != offer.offer().recipient_x25519()
        || challenge != offer.offer().challenge()
        || RouteKem::sk_to_pk(&recipient_private).to_bytes().as_slice() != recipient_public_key
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let credential = offer.offer().pending_credential().clone();
    let public_keys = credential.keys();
    let route_public = RouteKem::sk_to_pk(&route_private).to_bytes();
    if public_keys.authorization_ed25519() != authorization.verifying_key().to_bytes()
        || public_keys.olm_curve25519() != olm_account.curve25519_key().to_bytes()
        || public_keys.olm_ed25519() != *olm_account.ed25519_key().as_bytes()
        || public_keys.mls_ed25519() != mls_signing.verifying_key().to_bytes()
        || public_keys.route_prekey_x25519() != route_public.as_slice()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(RegisteredTargetSecrets {
        credential,
        recipient: RecoveryRecipientSecretV1 {
            private_key: recipient_private,
            public_key: recipient_public_key,
            challenge,
        },
        authorization,
        olm_account,
        mls_signing,
        route_private,
    })
}

fn registered_pending_aad(
    domain: &[u8],
    claim: OpaqueStateHandle,
    target_store_commitment: OpaqueStateHandle,
    expiry_bucket: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.len() + 72);
    aad.extend_from_slice(domain);
    aad.extend_from_slice(&claim.as_bytes());
    aad.extend_from_slice(&target_store_commitment.as_bytes());
    aad.extend_from_slice(&expiry_bucket.to_be_bytes());
    aad
}

fn registered_claim_handle(
    offer: &CanonicalRegisteredRecoveryOfferV1,
) -> Result<OpaqueStateHandle, EndpointError> {
    OpaqueStateHandle::from_opaque_bytes(
        recovery_claim_v1(offer).map_err(|_| EndpointError::RecoveryOfferRejected)?,
    )
    .map_err(|_| EndpointError::RecoveryOfferRejected)
}

fn history_digest_handle(bytes: &[u8]) -> Result<OpaqueStateHandle, EndpointError> {
    OpaqueStateHandle::from_opaque_bytes(Sha256::digest(bytes).into())
        .map_err(|_| EndpointError::RecoveryTransferRejected)
}

fn registered_history_aad(
    domain: &[u8],
    identity: OpaqueStateHandle,
    generation: u64,
    manifest_digest: OpaqueStateHandle,
    history_digest: OpaqueStateHandle,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.len() + 104);
    aad.extend_from_slice(domain);
    aad.extend_from_slice(&identity.as_bytes());
    aad.extend_from_slice(&generation.to_be_bytes());
    aad.extend_from_slice(&manifest_digest.as_bytes());
    aad.extend_from_slice(&history_digest.as_bytes());
    aad
}

pub(super) fn seal_identity_history_record_v1(
    history: &CanonicalIdentityHistoryV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<IdentityHistoryStateRecord, EndpointError> {
    let manifest = history.current_manifest();
    let identity = identity_commitment(manifest.identity_root())?;
    let manifest_digest = authenticated_manifest_digest(manifest)?;
    let history_digest = history_digest_handle(history.as_bytes())?;
    let nonce = state_aead_nonce()?;
    let aad = registered_history_aad(
        REGISTERED_RECOVERY_HISTORY_AAD_DOMAIN,
        identity,
        manifest.generation(),
        manifest_digest,
        history_digest,
    );
    let sealed = sealed_state(&aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        history.as_bytes(),
        &aad,
    )?)?;
    IdentityHistoryStateRecord::new(
        identity,
        manifest.generation(),
        manifest_digest,
        history_digest,
        sealed,
        nonce,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)
}

pub(super) fn open_identity_history_record_v1(
    repository: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CanonicalIdentityHistoryV1, EndpointError> {
    let record = repository
        .identity_history_state()
        .ok_or(EndpointError::RecoveryUnavailable)?;
    let aad = registered_history_aad(
        REGISTERED_RECOVERY_HISTORY_AAD_DOMAIN,
        record.identity_commitment(),
        record.current_generation(),
        record.current_manifest_digest(),
        record.history_digest(),
    );
    let plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        record.sealed_history().as_bytes(),
        &aad,
    )?);
    let history = decode_canonical_identity_history_v1(
        plaintext.as_slice(),
        IdentityHistoryDecodeLimits::default(),
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    if history_digest_handle(history.as_bytes())? != record.history_digest()
        || identity_commitment(history.current_manifest().identity_root())?
            != record.identity_commitment()
        || history.current_manifest().generation() != record.current_generation()
        || authenticated_manifest_digest(history.current_manifest())?
            != record.current_manifest_digest()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(history)
}

fn seal_pinned_history_record_v1(
    history: &CanonicalIdentityHistoryV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PinnedContactHistoryRecord, EndpointError> {
    let manifest = history.current_manifest();
    let identity = identity_commitment(manifest.identity_root())?;
    let manifest_digest = authenticated_manifest_digest(manifest)?;
    let history_digest = history_digest_handle(history.as_bytes())?;
    let nonce = state_aead_nonce()?;
    let aad = registered_history_aad(
        REGISTERED_RECOVERY_CONTACT_AAD_DOMAIN,
        identity,
        manifest.generation(),
        manifest_digest,
        history_digest,
    );
    let sealed = sealed_state(&aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        history.as_bytes(),
        &aad,
    )?)?;
    PinnedContactHistoryRecord::new(
        identity,
        manifest.generation(),
        manifest_digest,
        history_digest,
        sealed,
        nonce,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)
}

fn open_pinned_history_record_v1(
    record: &PinnedContactHistoryRecord,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CanonicalIdentityHistoryV1, EndpointError> {
    let aad = registered_history_aad(
        REGISTERED_RECOVERY_CONTACT_AAD_DOMAIN,
        record.contact_identity_commitment(),
        record.current_generation(),
        record.current_manifest_digest(),
        record.history_digest(),
    );
    let plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        record.sealed_history().as_bytes(),
        &aad,
    )?);
    let history = decode_canonical_identity_history_v1(
        plaintext.as_slice(),
        IdentityHistoryDecodeLimits::default(),
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    if identity_commitment(history.current_manifest().identity_root())?
        != record.contact_identity_commitment()
        || history.current_manifest().generation() != record.current_generation()
        || authenticated_manifest_digest(history.current_manifest())?
            != record.current_manifest_digest()
        || history_digest_handle(history.as_bytes())? != record.history_digest()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(history)
}

fn encode_registered_catalog_live(
    target: OpaqueStateHandle,
    timestamp_bucket: u64,
    canonical_dm_bytes: &[u8],
) -> Result<Vec<u8>, EndpointError> {
    if timestamp_bucket == 0 || canonical_dm_bytes.is_empty() {
        return Err(EndpointError::RecoveryBounds);
    }
    let event_digest: [u8; 32] = Sha256::digest(canonical_dm_bytes).into();
    Ok(encode_registered_catalog_live_digest(
        target,
        timestamp_bucket,
        event_digest,
    ))
}

fn encode_registered_catalog_live_digest(
    target: OpaqueStateHandle,
    timestamp_bucket: u64,
    event_digest: [u8; 32],
) -> Vec<u8> {
    let mut output = Vec::with_capacity(81);
    output.extend_from_slice(REGISTERED_RECOVERY_CATALOG_MAGIC);
    output.push(1);
    output.extend_from_slice(&target.as_bytes());
    output.extend_from_slice(&timestamp_bucket.to_be_bytes());
    output.extend_from_slice(&event_digest);
    output
}

fn encode_registered_catalog_tombstone(target: OpaqueStateHandle) -> Vec<u8> {
    let mut output = Vec::with_capacity(41);
    output.extend_from_slice(REGISTERED_RECOVERY_CATALOG_MAGIC);
    output.push(2);
    output.extend_from_slice(&target.as_bytes());
    output
}

fn registered_catalog_aad(target: OpaqueStateHandle) -> Vec<u8> {
    let mut aad = Vec::with_capacity(REGISTERED_RECOVERY_CATALOG_AAD_DOMAIN.len() + 32);
    aad.extend_from_slice(REGISTERED_RECOVERY_CATALOG_AAD_DOMAIN);
    aad.extend_from_slice(&target.as_bytes());
    aad
}

fn put_registered_catalog_record(
    repository: &mut RepositoryContractModel,
    expected_anchor: StoreAnchor,
    target: OpaqueStateHandle,
    metadata: &[u8],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ContractCommit, EndpointError> {
    let nonce = state_aead_nonce()?;
    let sealed = sealed_state(&aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        metadata,
        &registered_catalog_aad(target),
    )?)?;
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        expected_anchor,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce),
            RepositoryMutation::PutRecoveryCatalogRecord(RecoveryCatalogRecord::new(
                target, sealed, nonce,
            )),
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    repository
        .transact(transaction)
        .map_err(map_repository_error)
}

pub(super) fn registered_live_catalog_mutations(
    target: OpaqueStateHandle,
    timestamp_bucket: u64,
    canonical_dm_bytes: &[u8],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Vec<RepositoryMutation>, EndpointError> {
    let metadata = encode_registered_catalog_live(target, timestamp_bucket, canonical_dm_bytes)?;
    let (record, nonce) = seal_registered_catalog_record_for_batch(target, &metadata, keys)?;
    Ok(vec![
        RepositoryMutation::ClaimStateAeadNonce(nonce),
        RepositoryMutation::PutRecoveryCatalogRecord(record),
    ])
}

pub(super) enum OpenedRegisteredCatalog {
    Live {
        target: OpaqueStateHandle,
        timestamp_bucket: u64,
        event_digest: [u8; 32],
    },
    Tombstone {
        target: OpaqueStateHandle,
    },
}

pub(super) fn open_registered_catalog_record(
    record: &RecoveryCatalogRecord,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<OpenedRegisteredCatalog, EndpointError> {
    if sealed_value_nonce(record.sealed_metadata())? != record.metadata_nonce() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        record.sealed_metadata().as_bytes(),
        &registered_catalog_aad(record.handle()),
    )?);
    let mut decoder = EvidenceDecoder::new(plaintext.as_slice());
    if decoder.take(REGISTERED_RECOVERY_CATALOG_MAGIC.len())? != REGISTERED_RECOVERY_CATALOG_MAGIC {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let kind = decoder.take(1)?[0];
    let target = OpaqueStateHandle::from_opaque_bytes(decoder.array()?)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    if target != record.handle() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    match kind {
        1 => {
            let timestamp_bucket = nonzero_u64(decoder.u64()?)?;
            let event_digest = decoder.array()?;
            if !decoder.finished() {
                return Err(EndpointError::RecoveryTransferRejected);
            }
            Ok(OpenedRegisteredCatalog::Live {
                target,
                timestamp_bucket,
                event_digest,
            })
        }
        2 if decoder.finished() => Ok(OpenedRegisteredCatalog::Tombstone { target }),
        _ => Err(EndpointError::RecoveryTransferRejected),
    }
}

fn manifest_at_generation(
    history: &CanonicalIdentityHistoryV1,
    generation: u64,
) -> Result<DeviceManifest, EndpointError> {
    if generation == 0 || generation > history.current_manifest().generation() {
        return Err(EndpointError::AuthorizationRejected);
    }
    let mut manifest = history.genesis_manifest().clone();
    if generation == 1 {
        return Ok(manifest);
    }
    for transition in history.transitions() {
        manifest = apply_transition(&manifest, transition)
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        if manifest.generation() == generation {
            return Ok(manifest);
        }
    }
    Err(EndpointError::AuthorizationRejected)
}

fn validate_recovery_dm_against_histories(
    own_history: &CanonicalIdentityHistoryV1,
    contact_histories: &[CanonicalIdentityHistoryV1],
    event: &DmTextEventV1,
) -> Result<(), EndpointError> {
    let history = if event.author_identity == own_history.current_manifest().identity_root() {
        own_history
    } else {
        contact_histories
            .iter()
            .find(|history| history.current_manifest().identity_root() == event.author_identity)
            .ok_or(EndpointError::AuthorizationRejected)?
    };
    let manifest = manifest_at_generation(history, event.author_manifest_generation)?;
    validate_historical_dm(&manifest, event)
}

fn validate_recovery_author_history_membership(
    own_history: &CanonicalIdentityHistoryV1,
    contact_histories: &[CanonicalIdentityHistoryV1],
    author_identity: IdentityRoot,
) -> Result<(), EndpointError> {
    if author_identity == own_history.current_manifest().identity_root()
        || contact_histories
            .iter()
            .any(|history| history.current_manifest().identity_root() == author_identity)
    {
        Ok(())
    } else {
        Err(EndpointError::AuthorizationRejected)
    }
}

fn validate_recovery_dm_from_repository_histories(
    repository: &RepositoryContractModel,
    event: &DmTextEventV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    let own = open_identity_history_record_v1(repository, keys)?;
    let contacts = repository
        .pinned_contact_histories()
        .map(|record| open_pinned_history_record_v1(record, keys))
        .collect::<Result<Vec<_>, _>>()?;
    validate_recovery_dm_against_histories(&own, &contacts, event)
}

/// Borrowed source inputs for registered selected-history recovery.
pub struct RegisteredRecoveryExportRequestV1<'a> {
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    enrollment_transition: &'a DeviceTransition,
    source_authorizing_device: DeviceId,
    offer: &'a CanonicalRegisteredRecoveryOfferV1,
    selection: &'a CanonicalRegisteredRecoverySelectionV1,
    keys: &'a EvidenceStorageKeys<'a>,
}

impl<'a> RegisteredRecoveryExportRequestV1<'a> {
    /// Groups the target offer, explicit user selection, authority, and store CAS.
    #[must_use]
    pub const fn new(
        expected_anchor: StoreAnchor,
        current_bucket: u64,
        enrollment_transition: &'a DeviceTransition,
        source_authorizing_device: DeviceId,
        offer: &'a CanonicalRegisteredRecoveryOfferV1,
        selection: &'a CanonicalRegisteredRecoverySelectionV1,
        keys: &'a EvidenceStorageKeys<'a>,
    ) -> Self {
        Self {
            expected_anchor,
            current_bucket,
            enrollment_transition,
            source_authorizing_device,
            offer,
            selection,
            keys,
        }
    }
}

/// Produces and atomically retains a registered schema-21 transfer set.
///
/// Exact-retry lookup happens immediately after anchor/claim validation and
/// before expiry checks, history/catalog decryption, enrollment, randomness,
/// or the signing callback. A first export enumerates only authenticated
/// repository catalog state; the caller cannot provide a history-item slice.
///
/// # Errors
///
/// Rejects changed selection for a consumed claim, expiry, incomplete/tampered
/// histories or catalog, unauthorized recovery devices, wire/HPKE failure, or CAS.
#[allow(clippy::too_many_lines)]
pub fn prepare_registered_recovery_export_v1<F>(
    repository: &mut RepositoryContractModel,
    request: &RegisteredRecoveryExportRequestV1<'_>,
    authorize_source: F,
) -> Result<RegisteredRecoveryExportCommit, EndpointError>
where
    F: FnOnce(&[u8]) -> [u8; 64],
{
    let mut prepared =
        prepare_registered_recovery_export_transaction_v1(repository, request, authorize_source)?;
    if prepared.disposition == EvidenceEffectDisposition::Duplicate {
        return Ok(prepared.into_commit(None));
    }
    let transaction = prepared
        .transaction
        .take()
        .ok_or(EndpointError::RepositoryCommitFailure)?;
    let contract_commit = repository
        .transact(transaction)
        .map_err(map_repository_error)?;
    Ok(prepared.into_commit(Some(contract_commit)))
}

struct PreparedRegisteredRecoveryExport {
    disposition: EvidenceEffectDisposition,
    chunks: Vec<CanonicalRegisteredRecoveryTransferChunkV1>,
    successor_history: CanonicalIdentityHistoryV1,
    transaction: Option<RepositoryTransaction>,
}

impl PreparedRegisteredRecoveryExport {
    fn into_commit(
        self,
        contract_commit: Option<ContractCommit>,
    ) -> RegisteredRecoveryExportCommit {
        RegisteredRecoveryExportCommit {
            contract_commit,
            disposition: self.disposition,
            chunks: self.chunks,
            successor_history: self.successor_history,
        }
    }
}

#[allow(clippy::too_many_lines)]
fn prepare_registered_recovery_export_transaction_v1<F>(
    repository: &RepositoryContractModel,
    request: &RegisteredRecoveryExportRequestV1<'_>,
    authorize_source: F,
) -> Result<PreparedRegisteredRecoveryExport, EndpointError>
where
    F: FnOnce(&[u8]) -> [u8; 64],
{
    repository
        .verify_anchor(request.expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let claim = registered_claim_handle(request.offer)?;

    // This block intentionally precedes every freshness check and all work
    // that could consume randomness or invoke a private signing operation.
    if let Some(retained) = repository.recovery_export_history(claim) {
        let selection_digest = history_digest_handle(request.selection.as_bytes())?;
        if retained.selection_digest() != selection_digest {
            return Err(EndpointError::RecoveryChallengeUsed);
        }
        if sealed_value_nonce(retained.sealed_transfer_set())? != retained.transfer_nonce() {
            return Err(EndpointError::RecoveryTransferRejected);
        }
        let chunks = open_registered_transfer_set(
            retained.sealed_transfer_set(),
            request.offer,
            claim,
            request.keys,
        )?;
        validate_registered_recovery_chunk_set(&chunks)?;
        let exact = encode_registered_transfer_set(&chunks)?;
        if history_digest_handle(&exact)? != retained.transfer_set_digest() {
            return Err(EndpointError::RecoveryTransferRejected);
        }
        let current_history = open_identity_history_record_v1(repository, request.keys)?;
        let successor_history = retained_successor_history_prefix(
            &current_history,
            retained.successor_generation(),
            retained.successor_manifest_digest(),
            retained.successor_history_digest(),
        )?;
        return Ok(PreparedRegisteredRecoveryExport {
            disposition: EvidenceEffectDisposition::Duplicate,
            chunks,
            successor_history,
            transaction: None,
        });
    }

    if request.current_bucket == 0 || request.offer.offer().expiry() <= request.current_bucket {
        return Err(EndpointError::InvalidExpiry);
    }
    if request.selection.selection().offer_claim()
        != recovery_claim_v1(request.offer).map_err(|_| EndpointError::RecoveryOfferRejected)?
    {
        return Err(EndpointError::RecoveryOfferRejected);
    }
    let source_history = open_identity_history_record_v1(repository, request.keys)?;
    let source_manifest = source_history.current_manifest();
    validate_recovery_authorizer(source_manifest, request.source_authorizing_device)?;
    if request.enrollment_transition.authorizing_device() != request.source_authorizing_device {
        return Err(EndpointError::RecoveryOfferRejected);
    }
    match request.enrollment_transition.action() {
        TransitionAction::Enroll(credential)
            if credential.as_ref() == request.offer.offer().pending_credential() => {}
        _ => return Err(EndpointError::RecoveryOfferRejected),
    }
    let enrollment = request.enrollment_transition.clone();
    let mut successor_transitions = source_history.transitions().to_vec();
    successor_transitions.push(enrollment);
    let successor_history =
        encode_identity_history_v1(source_history.genesis_manifest(), &successor_transitions)
            .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    if !repository.recovery_catalog_is_complete() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let (items, contact_histories) = select_registered_recovery_items(
        repository,
        &source_history,
        request.selection,
        request.keys,
    )?;
    let statement = recovery_payload_authorization_statement_v1(
        request.offer,
        request.selection,
        &successor_history,
        &contact_histories,
        request.source_authorizing_device,
        &items,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let source_signature = authorize_source(&statement);
    let payload = RegisteredRecoveryPayloadV1::from_signed_parts(
        request.offer,
        request.selection.clone(),
        successor_history.clone(),
        contact_histories,
        request.source_authorizing_device,
        items,
        source_signature,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let canonical_payload = encode_recovery_payload_v1(request.offer, &payload)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let chunks = seal_registered_recovery_chunks(request.offer, &canonical_payload)?;
    validate_registered_recovery_chunk_set(&chunks)?;
    let exact_transfer_set = encode_registered_transfer_set(&chunks)?;
    let transfer_set_digest = history_digest_handle(&exact_transfer_set)?;
    let selection_digest = history_digest_handle(request.selection.as_bytes())?;
    let transfer_nonce = state_aead_nonce()?;
    let sealed_transfer_set = sealed_state(&aead_seal(
        request.keys.ratchet,
        transfer_nonce.as_bytes(),
        &exact_transfer_set,
        &registered_transfer_set_aad(claim),
    )?)?;

    let successor_manifest = successor_history.current_manifest();
    let (successor_identity, manifest_nonce, device_secrets_nonce, expected_manifest_digest) =
        prepare_successor_identity_state(
            repository,
            source_manifest,
            successor_manifest,
            request.source_authorizing_device,
            request.keys,
        )?;
    let current_history_record = repository
        .identity_history_state()
        .ok_or(EndpointError::RecoveryUnavailable)?;
    let expected_history_digest = current_history_record.history_digest();
    let successor_history_record =
        seal_identity_history_record_v1(&successor_history, request.keys)?;
    let history_nonce = successor_history_record.history_nonce();
    let export_record = RecoveryExportHistoryRecord::new(
        sealed_transfer_set,
        transfer_nonce,
        transfer_set_digest,
        selection_digest,
        successor_manifest.generation(),
        authenticated_manifest_digest(successor_manifest)?,
        successor_history_record.history_digest(),
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let advance = RecoveryExportHistoryAdvance::new(
        claim,
        export_record,
        expected_manifest_digest,
        expected_history_digest,
        successor_identity,
        successor_history_record,
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        request.expected_anchor,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(transfer_nonce),
            RepositoryMutation::ClaimStateAeadNonce(manifest_nonce),
            RepositoryMutation::ClaimStateAeadNonce(device_secrets_nonce),
            RepositoryMutation::ClaimStateAeadNonce(history_nonce),
            RepositoryMutation::CommitRecoveryExportHistory(advance),
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    Ok(PreparedRegisteredRecoveryExport {
        disposition: EvidenceEffectDisposition::Applied,
        chunks,
        successor_history,
        transaction: Some(transaction),
    })
}

/// Native SQLCipher/Secret Service export of one registered schema-21 set.
///
/// The endpoint prepares the exact immutable chunks and coupled successor
/// identity/history transaction before the native repository commits it. An
/// exact retry returns the retained bytes without another storage mutation.
/// This evidence-only result never authorizes `LocalDurable` reporting.
///
/// # Errors
///
/// Returns bounded endpoint or native-storage errors and fails closed on stale
/// anchors or ambiguous native commits.
#[cfg(feature = "native-linux-integration-evidence")]
pub async fn prepare_registered_recovery_export_v1_native<F>(
    repository: &mut wobbegong_secure_repository_linux::LinuxEncryptedRepository,
    request: &RegisteredRecoveryExportRequestV1<'_>,
    authorize_source: F,
) -> Result<RegisteredRecoveryExportCommit, NativeRecoveryDeleteEvidenceError>
where
    F: FnOnce(&[u8]) -> [u8; 64],
{
    let native_expected = repository.anchor();
    if native_expected.as_store_anchor() != request.expected_anchor {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }
    let mut prepared = {
        let model = repository
            .contract_model()
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        prepare_registered_recovery_export_transaction_v1(model, request, authorize_source)
            .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?
    };
    if prepared.disposition == EvidenceEffectDisposition::Duplicate {
        return Ok(prepared.into_commit(None));
    }
    let transaction =
        prepared
            .transaction
            .take()
            .ok_or(NativeRecoveryDeleteEvidenceError::Endpoint(
                EndpointError::RepositoryCommitFailure,
            ))?;
    let evidence = repository
        .commit_transaction(native_expected, transaction)
        .await
        .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
    Ok(prepared.into_commit(Some(evidence.contract_commit())))
}

fn retained_successor_history_prefix(
    current_history: &CanonicalIdentityHistoryV1,
    successor_generation: u64,
    successor_manifest_digest: OpaqueStateHandle,
    successor_history_digest: OpaqueStateHandle,
) -> Result<CanonicalIdentityHistoryV1, EndpointError> {
    let transition_count = successor_generation
        .checked_sub(current_history.genesis_manifest().generation())
        .and_then(|count| usize::try_from(count).ok())
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    let transitions = current_history
        .transitions()
        .get(..transition_count)
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    let prefix = encode_identity_history_v1(current_history.genesis_manifest(), transitions)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    if prefix.current_manifest().generation() != successor_generation
        || authenticated_manifest_digest(prefix.current_manifest())? != successor_manifest_digest
        || history_digest_handle(prefix.as_bytes())? != successor_history_digest
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(prefix)
}

#[allow(clippy::too_many_lines)]
fn select_registered_recovery_items(
    repository: &RepositoryContractModel,
    own_history: &CanonicalIdentityHistoryV1,
    selection: &CanonicalRegisteredRecoverySelectionV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<
    (
        Vec<RegisteredRecoveryPayloadItemV1>,
        Vec<CanonicalIdentityHistoryV1>,
    ),
    EndpointError,
> {
    let selection = selection.selection();
    let mut items = Vec::new();
    let mut remote_author_roots = BTreeSet::new();
    for catalog in repository.recovery_catalog_records() {
        match open_registered_catalog_record(catalog, keys)? {
            OpenedRegisteredCatalog::Live {
                target,
                timestamp_bucket,
                event_digest,
            } => {
                if !(selection.first_bucket()..=selection.last_bucket()).contains(&timestamp_bucket)
                {
                    continue;
                }
                let record = repository
                    .encrypted_content(target)
                    .ok_or(EndpointError::RecoveryTransferRejected)?;
                let (canonical_dm_bytes, capability) =
                    open_content_for_recovery_digest(target, record, event_digest, keys)
                        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
                let event = decode_dm_text_event(&canonical_dm_bytes)?;
                if !registered_selection_includes(
                    selection,
                    event.conversation_id.to_bytes(),
                    timestamp_bucket,
                ) {
                    continue;
                }
                if event.author_identity != own_history.current_manifest().identity_root() {
                    remote_author_roots.insert(event.author_identity.to_bytes());
                }
                let owned_capability = Zeroizing::new(
                    (event.author_identity == own_history.current_manifest().identity_root())
                        .then(|| *capability),
                );
                items.push(RegisteredRecoveryPayloadItemV1::Live(
                    RegisteredRecoveryLiveItemV1::new(
                        target.as_bytes(),
                        timestamp_bucket,
                        event.conversation_id.to_bytes(),
                        event.event_id.to_bytes(),
                        canonical_dm_bytes.to_vec(),
                        *owned_capability,
                    )
                    .map_err(|_| EndpointError::RecoveryTransferRejected)?,
                ));
            }
            OpenedRegisteredCatalog::Tombstone { target } => {
                let record = repository
                    .tombstone(target)
                    .ok_or(EndpointError::RecoveryTransferRejected)?;
                let tombstone = open_tombstone(target, record, keys)?;
                if !registered_selection_includes(
                    selection,
                    tombstone.conversation_id.to_bytes(),
                    tombstone.timestamp_bucket,
                ) {
                    continue;
                }
                if tombstone.author_identity != own_history.current_manifest().identity_root() {
                    remote_author_roots.insert(tombstone.author_identity.to_bytes());
                }
                let owned_capability = Zeroizing::new(
                    (tombstone.author_identity == own_history.current_manifest().identity_root())
                        .then(|| *tombstone.object_capability),
                );
                items.push(RegisteredRecoveryPayloadItemV1::Tombstone(
                    RegisteredRecoveryTombstoneItemV1::new(
                        target.as_bytes(),
                        tombstone.timestamp_bucket,
                        tombstone.conversation_id.to_bytes(),
                        tombstone.target_event_id.to_bytes(),
                        tombstone.author_identity,
                        tombstone.delete_event_id.to_bytes(),
                        tombstone.account_capability_commitment,
                        *owned_capability,
                    )
                    .map_err(|_| EndpointError::RecoveryTransferRejected)?,
                ));
            }
        }
    }
    if items.is_empty() {
        return Err(EndpointError::RecoveryBounds);
    }
    if remote_author_roots.len() > MAX_RECOVERY_CONTACT_HISTORIES_V1 {
        return Err(EndpointError::RecoveryBounds);
    }
    let mut contact_histories = Vec::with_capacity(remote_author_roots.len());
    for root_bytes in remote_author_roots {
        let root = IdentityRoot::from_bytes(root_bytes)
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        let commitment = identity_commitment(root)?;
        let record = repository
            .pinned_contact_history(commitment)
            .ok_or(EndpointError::AuthorizationRejected)?;
        let history = open_pinned_history_record_v1(record, keys)?;
        if history.current_manifest().identity_root() != root {
            return Err(EndpointError::AuthorizationRejected);
        }
        contact_histories.push(history);
    }
    for item in &items {
        match item {
            RegisteredRecoveryPayloadItemV1::Live(item) => {
                validate_registered_live_item_against_histories(
                    own_history,
                    &contact_histories,
                    item,
                )?;
            }
            RegisteredRecoveryPayloadItemV1::Tombstone(item) => {
                validate_recovery_author_history_membership(
                    own_history,
                    &contact_histories,
                    item.author_identity(),
                )?;
                let owned =
                    item.author_identity() == own_history.current_manifest().identity_root();
                if owned != item.owned_deletion_capability().is_some() {
                    return Err(EndpointError::RecoveryTransferRejected);
                }
            }
        }
    }
    Ok((items, contact_histories))
}

fn registered_selection_includes(
    selection: &wobbegong_secure_recovery_wire::RecoverySelectionV1,
    conversation: [u8; 32],
    bucket: u64,
) -> bool {
    selection
        .conversations()
        .binary_search(&conversation)
        .is_ok()
        && (selection.first_bucket()..=selection.last_bucket()).contains(&bucket)
}

fn seal_registered_recovery_chunks(
    offer: &CanonicalRegisteredRecoveryOfferV1,
    payload: &CanonicalRegisteredRecoveryPayloadV1,
) -> Result<Vec<CanonicalRegisteredRecoveryTransferChunkV1>, EndpointError> {
    let payload_len =
        u32::try_from(payload.as_bytes().len()).map_err(|_| EndpointError::RecoveryBounds)?;
    let payload_digest: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
    let chunk_count =
        recovery_chunk_count_v1(payload_len).map_err(|_| EndpointError::RecoveryBounds)?;
    let recipient =
        <RouteKem as KemTrait>::PublicKey::from_bytes(&offer.offer().recipient_x25519())
            .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let mut chunks = Vec::with_capacity(usize::from(chunk_count));
    for chunk_index in 0..chunk_count {
        let header = RecoveryTransferChunkHeaderV1::new(
            offer,
            chunk_index,
            chunk_count,
            payload_len,
            payload_digest,
        )
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let range = registered_recovery_chunk_range_v1(payload_len, chunk_index, chunk_count)
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let (encapsulated, ciphertext) = single_shot_seal::<RouteAead, RouteKdf, RouteKem>(
            &OpModeS::Base,
            &recipient,
            &recovery_hpke_info_v1(&header),
            &payload.as_bytes()[range],
            &recovery_hpke_aad_v1(&header),
        )
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let encapsulated_x25519 = encapsulated
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let chunk = RecoveryTransferChunkV1::new(header, encapsulated_x25519, ciphertext)
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        chunks.push(
            encode_recovery_transfer_chunk_v1(offer, &chunk)
                .map_err(|_| EndpointError::RecoveryTransferRejected)?,
        );
    }
    Ok(chunks)
}

fn encode_registered_transfer_set(
    chunks: &[CanonicalRegisteredRecoveryTransferChunkV1],
) -> Result<Vec<u8>, EndpointError> {
    if chunks.is_empty() || chunks.len() > wobbegong_secure_recovery_wire::MAX_RECOVERY_CHUNKS_V1 {
        return Err(EndpointError::RecoveryBounds);
    }
    let mut output = Vec::new();
    output.extend_from_slice(REGISTERED_RECOVERY_TRANSFER_SET_MAGIC);
    output.push(u8::try_from(chunks.len()).map_err(|_| EndpointError::RecoveryBounds)?);
    for chunk in chunks {
        push_u32_len(&mut output, chunk.as_bytes().len())?;
        output.extend_from_slice(chunk.as_bytes());
    }
    Ok(output)
}

fn registered_transfer_set_aad(claim: OpaqueStateHandle) -> Vec<u8> {
    let mut aad = Vec::with_capacity(REGISTERED_RECOVERY_TRANSFER_SET_AAD_DOMAIN.len() + 32);
    aad.extend_from_slice(REGISTERED_RECOVERY_TRANSFER_SET_AAD_DOMAIN);
    aad.extend_from_slice(&claim.as_bytes());
    aad
}

fn open_registered_transfer_set(
    sealed: &SealedState,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    claim: OpaqueStateHandle,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Vec<CanonicalRegisteredRecoveryTransferChunkV1>, EndpointError> {
    let plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        sealed.as_bytes(),
        &registered_transfer_set_aad(claim),
    )?);
    decode_registered_transfer_set(plaintext.as_slice(), offer)
}

fn decode_registered_transfer_set(
    bytes: &[u8],
    offer: &CanonicalRegisteredRecoveryOfferV1,
) -> Result<Vec<CanonicalRegisteredRecoveryTransferChunkV1>, EndpointError> {
    let mut decoder = EvidenceDecoder::new(bytes);
    if decoder.take(REGISTERED_RECOVERY_TRANSFER_SET_MAGIC.len())?
        != REGISTERED_RECOVERY_TRANSFER_SET_MAGIC
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let count = usize::from(decoder.take(1)?[0]);
    if count == 0 || count > wobbegong_secure_recovery_wire::MAX_RECOVERY_CHUNKS_V1 {
        return Err(EndpointError::RecoveryBounds);
    }
    let mut chunks = Vec::with_capacity(count);
    for index in 0..count {
        let len = usize::try_from(decoder.u32()?).map_err(|_| EndpointError::RecoveryBounds)?;
        let canonical = decode_canonical_recovery_transfer_chunk_v1(
            decoder.take(len)?,
            offer,
            RecoveryWireDecodeLimits::default(),
        )
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        if canonical.chunk().header().chunk_index()
            != u8::try_from(index).map_err(|_| EndpointError::RecoveryBounds)?
            || usize::from(canonical.chunk().header().chunk_count()) != count
        {
            return Err(EndpointError::RecoveryTransferRejected);
        }
        chunks.push(canonical);
    }
    if !decoder.finished() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(chunks)
}

/// Imports one exact schema-21 set after explicit user account confirmation.
///
/// A committed exact duplicate is reconciled before expiry or pending-secret
/// lookup, so restart/ambiguity recovery works after the one-use key has been
/// cryptographically erased. First use requires a future expiry and `true`
/// account confirmation, validates/reassembles every chunk, authenticates full
/// self/contact histories, re-verifies remote-authored DMs at their generation,
/// and installs the complete item/catalog/pin batch in one transaction.
///
/// # Errors
///
/// Rejects missing, duplicate, reordered, mixed, noncanonical, oversized, or
/// corrupt chunks; absent confirmation; invalid history/author signatures;
/// partial/duplicate items; pending-offer reuse; or repository failure.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn import_registered_recovery_transfer_v1(
    repository: &mut RepositoryContractModel,
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    account_confirmed: bool,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    exact_chunk_bytes: &[Vec<u8>],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RegisteredRecoveryImportCommit, EndpointError> {
    let mut prepared = prepare_registered_recovery_import_transaction_v1(
        repository,
        expected_anchor,
        current_bucket,
        account_confirmed,
        offer,
        exact_chunk_bytes,
        keys,
    )?;
    if prepared.disposition == EvidenceEffectDisposition::Duplicate {
        return Ok(prepared.into_commit(None));
    }
    let transaction = prepared
        .transaction
        .take()
        .ok_or(EndpointError::RepositoryCommitFailure)?;
    let contract_commit = repository
        .transact(transaction)
        .map_err(map_repository_error)?;
    Ok(prepared.into_commit(Some(contract_commit)))
}

struct PreparedRegisteredRecoveryImport {
    disposition: EvidenceEffectDisposition,
    imported_live_items: u32,
    imported_tombstones: u32,
    transaction: Option<RepositoryTransaction>,
}

impl PreparedRegisteredRecoveryImport {
    fn into_commit(
        self,
        contract_commit: Option<ContractCommit>,
    ) -> RegisteredRecoveryImportCommit {
        RegisteredRecoveryImportCommit {
            contract_commit,
            disposition: self.disposition,
            imported_live_items: self.imported_live_items,
            imported_tombstones: self.imported_tombstones,
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn prepare_registered_recovery_import_transaction_v1(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    account_confirmed: bool,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    exact_chunk_bytes: &[Vec<u8>],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedRegisteredRecoveryImport, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let claim = registered_claim_handle(offer)?;
    let exact_transfer_set = encode_registered_raw_transfer_set(exact_chunk_bytes)?;
    let transfer_set_digest = history_digest_handle(&exact_transfer_set)?;

    // Reconciliation is intentionally independent of expiry and erased keys.
    if let Some(retained) = repository.recovery_import_history_result(claim) {
        if retained.transfer_set_digest() != transfer_set_digest {
            return Err(EndpointError::RecoveryChallengeUsed);
        }
        return Ok(PreparedRegisteredRecoveryImport {
            disposition: EvidenceEffectDisposition::Duplicate,
            imported_live_items: retained.imported_live_items(),
            imported_tombstones: retained.imported_tombstones(),
            transaction: None,
        });
    }

    if !account_confirmed {
        return Err(EndpointError::RecoveryUnavailable);
    }
    if current_bucket == 0 || offer.offer().expiry() <= current_bucket {
        return Err(EndpointError::InvalidExpiry);
    }
    let pending = repository
        .pending_recovery_offer()
        .ok_or(EndpointError::RecoveryChallengeUsed)?;
    let target_store_commitment = pending.target_store_commitment();
    let target_secrets = open_registered_target_secrets(pending, offer, keys)?;
    let chunks = decode_registered_transfer_set(&exact_transfer_set, offer)?;
    let payload_bytes = open_registered_recovery_chunks(&target_secrets.recipient, &chunks)?;
    let payload = decode_canonical_recovery_payload_v1(
        &payload_bytes,
        offer,
        RecoveryWireDecodeLimits::default(),
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    validate_registered_payload_events(&payload)?;

    let successor_history = payload.payload().successor_identity_history();
    let successor_manifest = successor_history.current_manifest();
    let (installed_identity, manifest_nonce, device_secrets_nonce) =
        prepare_registered_target_identity_state(
            successor_manifest,
            offer,
            &target_secrets,
            claim,
            transfer_set_digest,
            keys,
        )?;
    let installed_history = seal_identity_history_record_v1(successor_history, keys)?;
    let history_nonce = installed_history.history_nonce();

    let mut live_content = Vec::new();
    let mut tombstones = Vec::new();
    let mut catalog = Vec::new();
    let mut contacts = Vec::new();
    let mut nonce_claims = vec![manifest_nonce, device_secrets_nonce, history_nonce];
    let mut live_object_nonces = Vec::new();
    let mut tombstone_object_nonces = Vec::new();

    for history in payload.payload().contact_histories() {
        let record = seal_pinned_history_record_v1(history, keys)?;
        nonce_claims.push(record.history_nonce());
        contacts.push(record);
    }
    for item in payload.payload().items() {
        match item {
            RegisteredRecoveryPayloadItemV1::Live(item) => {
                let target = OpaqueStateHandle::from_opaque_bytes(item.target_handle())
                    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
                let event = decode_dm_text_event(item.canonical_dm_bytes())?;
                let owned_by_recovering_account =
                    event.author_identity == successor_manifest.identity_root();
                if event.conversation_id.to_bytes() != item.conversation_id()
                    || event.event_id.to_bytes() != item.event_id()
                    || owned_by_recovering_account != item.owned_deletion_capability().is_some()
                {
                    return Err(EndpointError::RecoveryTransferRejected);
                }
                let capability = Zeroizing::new(match item.owned_deletion_capability() {
                    Some(capability) => *capability,
                    None => random_nonzero::<32>()?,
                });
                let (content, wrapped, nonces) = seal_content_with_capability(
                    target,
                    item.canonical_dm_bytes(),
                    &capability,
                    keys,
                )?;
                // The content nonce is used under this item's fresh random
                // content key. The wrapping nonce is the retained nonce used
                // under the target store's shared content-wrap key.
                live_object_nonces.push(nonces[1]);
                live_content.push(wobbegong_secure_repository::EncryptedContentRecord::new(
                    target, content, wrapped,
                ));
                let metadata = encode_registered_catalog_live(
                    target,
                    item.timestamp_bucket(),
                    item.canonical_dm_bytes(),
                )?;
                let (record, nonce) =
                    seal_registered_catalog_record_for_batch(target, &metadata, keys)?;
                nonce_claims.push(nonce);
                catalog.push(record);
            }
            RegisteredRecoveryPayloadItemV1::Tombstone(item) => {
                let target = OpaqueStateHandle::from_opaque_bytes(item.target_handle())
                    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
                let owned_by_recovering_account =
                    item.author_identity() == successor_manifest.identity_root();
                if owned_by_recovering_account != item.owned_deletion_capability().is_some() {
                    return Err(EndpointError::RecoveryTransferRejected);
                }
                let capability = Zeroizing::new(match item.owned_deletion_capability() {
                    Some(capability) => *capability,
                    None => random_nonzero::<32>()?,
                });
                let (record, nonce) = seal_tombstone(
                    target,
                    item.timestamp_bucket(),
                    ConversationId::from_bytes(item.conversation_id()),
                    EventId::from_bytes(item.target_event_id()),
                    item.author_identity(),
                    EventId::from_bytes(item.delete_event_id()),
                    item.deletion_capability_commitment(),
                    &capability,
                    keys,
                )?;
                tombstone_object_nonces.push(nonce);
                tombstones.push(record);
                let metadata = encode_registered_catalog_tombstone(target);
                let (record, nonce) =
                    seal_registered_catalog_record_for_batch(target, &metadata, keys)?;
                nonce_claims.push(nonce);
                catalog.push(record);
            }
        }
    }
    let mut object_state_nonces = live_object_nonces;
    object_state_nonces.extend(tombstone_object_nonces);
    nonce_claims.extend(object_state_nonces.iter().copied());
    let batch = RecoveryImportBatch::new(
        live_content,
        tombstones,
        catalog,
        contacts,
        object_state_nonces,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let imported_live_items =
        u32::try_from(batch.live_content().len()).map_err(|_| EndpointError::RecoveryBounds)?;
    let imported_tombstones =
        u32::try_from(batch.tombstones().len()).map_err(|_| EndpointError::RecoveryBounds)?;
    let install = RecoveryImportHistoryInstall::new(
        claim,
        transfer_set_digest,
        target_store_commitment,
        installed_identity,
        installed_history,
        batch,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let mut mutations = Vec::with_capacity(nonce_claims.len() + 1);
    mutations.extend(
        nonce_claims
            .into_iter()
            .map(RepositoryMutation::ClaimStateAeadNonce),
    );
    mutations.push(RepositoryMutation::CommitRecoveryImportHistory(install));
    let transaction =
        RepositoryTransaction::new_canonical(repository.profile(), expected_anchor, mutations)
            .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    Ok(PreparedRegisteredRecoveryImport {
        disposition: EvidenceEffectDisposition::Applied,
        imported_live_items,
        imported_tombstones,
        transaction: Some(transaction),
    })
}

/// Native SQLCipher/Secret Service import of one exact registered transfer set.
///
/// First use commits identity/history, selected live objects, tombstones,
/// catalog, contact pins, nonce claims, and retirement of the one-use target
/// secret in one native transaction. Exact duplicates reconcile without a new
/// commit, even after expiry and secret erasure. The result never authorizes a
/// `LocalDurable` claim.
///
/// # Errors
///
/// Returns bounded endpoint or native-storage errors and fails closed on stale
/// anchors, malformed transfer sets, or ambiguous native commits.
#[cfg(feature = "native-linux-integration-evidence")]
#[allow(clippy::too_many_arguments)]
pub async fn import_registered_recovery_transfer_v1_native(
    repository: &mut wobbegong_secure_repository_linux::LinuxEncryptedRepository,
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    account_confirmed: bool,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    exact_chunk_bytes: &[Vec<u8>],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RegisteredRecoveryImportCommit, NativeRecoveryDeleteEvidenceError> {
    let native_expected = repository.anchor();
    if native_expected.as_store_anchor() != expected_anchor {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }
    let mut prepared = {
        let model = repository
            .contract_model()
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        prepare_registered_recovery_import_transaction_v1(
            model,
            expected_anchor,
            current_bucket,
            account_confirmed,
            offer,
            exact_chunk_bytes,
            keys,
        )
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?
    };
    if prepared.disposition == EvidenceEffectDisposition::Duplicate {
        return Ok(prepared.into_commit(None));
    }
    let transaction =
        prepared
            .transaction
            .take()
            .ok_or(NativeRecoveryDeleteEvidenceError::Endpoint(
                EndpointError::RepositoryCommitFailure,
            ))?;
    let evidence = repository
        .commit_transaction(native_expected, transaction)
        .await
        .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
    Ok(prepared.into_commit(Some(evidence.contract_commit())))
}

fn encode_registered_raw_transfer_set(exact_chunks: &[Vec<u8>]) -> Result<Vec<u8>, EndpointError> {
    if exact_chunks.is_empty()
        || exact_chunks.len() > wobbegong_secure_recovery_wire::MAX_RECOVERY_CHUNKS_V1
    {
        return Err(EndpointError::RecoveryBounds);
    }
    let mut output = Vec::new();
    output.extend_from_slice(REGISTERED_RECOVERY_TRANSFER_SET_MAGIC);
    output.push(u8::try_from(exact_chunks.len()).map_err(|_| EndpointError::RecoveryBounds)?);
    for chunk in exact_chunks {
        if chunk.is_empty()
            || chunk.len() > wobbegong_secure_recovery_wire::MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1
        {
            return Err(EndpointError::RecoveryBounds);
        }
        push_u32_len(&mut output, chunk.len())?;
        output.extend_from_slice(chunk);
    }
    Ok(output)
}

fn open_registered_recovery_chunks(
    recipient: &RecoveryRecipientSecretV1,
    chunks: &[CanonicalRegisteredRecoveryTransferChunkV1],
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    let (expected_len, expected_digest) = validate_registered_recovery_chunk_set(chunks)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(expected_len));
    for canonical in chunks {
        let chunk = canonical.chunk();
        let header = chunk.header();
        let encapsulated =
            <RouteKem as KemTrait>::EncappedKey::from_bytes(&chunk.encapsulated_x25519())
                .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let opened = single_shot_open::<RouteAead, RouteKdf, RouteKem>(
            &OpModeR::Base,
            &recipient.private_key,
            &encapsulated,
            &recovery_hpke_info_v1(header),
            chunk.ciphertext(),
            &recovery_hpke_aad_v1(header),
        )
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let expected_range = registered_recovery_chunk_range_v1(
            header.complete_payload_len(),
            header.chunk_index(),
            header.chunk_count(),
        )
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        if opened.len() != expected_range.len() {
            return Err(EndpointError::RecoveryTransferRejected);
        }
        plaintext.extend_from_slice(&opened);
    }
    if plaintext.len() != expected_len
        || <[u8; 32]>::from(Sha256::digest(plaintext.as_slice())) != expected_digest
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(plaintext)
}

fn validate_registered_recovery_chunk_set(
    chunks: &[CanonicalRegisteredRecoveryTransferChunkV1],
) -> Result<(usize, [u8; 32]), EndpointError> {
    let first = chunks
        .first()
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    let expected_len = usize::try_from(first.chunk().header().complete_payload_len())
        .map_err(|_| EndpointError::RecoveryBounds)?;
    let expected_digest = first.chunk().header().complete_payload_sha256();
    let expected_count = first.chunk().header().chunk_count();
    if usize::from(expected_count) != chunks.len() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let mut encapsulations = BTreeSet::new();
    for (index, canonical) in chunks.iter().enumerate() {
        let chunk = canonical.chunk();
        let header = chunk.header();
        if header.chunk_index() != u8::try_from(index).map_err(|_| EndpointError::RecoveryBounds)?
            || header.chunk_count() != expected_count
            || header.complete_payload_len() != first.chunk().header().complete_payload_len()
            || header.complete_payload_sha256() != expected_digest
            || !encapsulations.insert(chunk.encapsulated_x25519())
        {
            return Err(EndpointError::RecoveryTransferRejected);
        }
    }
    Ok((expected_len, expected_digest))
}

fn validate_registered_payload_events(
    payload: &CanonicalRegisteredRecoveryPayloadV1,
) -> Result<(), EndpointError> {
    let own = payload.payload().successor_identity_history();
    let contacts = payload.payload().contact_histories();
    for item in payload.payload().items() {
        match item {
            RegisteredRecoveryPayloadItemV1::Live(item) => {
                validate_registered_live_item_against_histories(own, contacts, item)
                    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
            }
            RegisteredRecoveryPayloadItemV1::Tombstone(item) => {
                validate_recovery_author_history_membership(own, contacts, item.author_identity())
                    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
                let owned = item.author_identity() == own.current_manifest().identity_root();
                if owned != item.owned_deletion_capability().is_some() {
                    return Err(EndpointError::RecoveryTransferRejected);
                }
            }
        }
    }
    Ok(())
}

fn validate_registered_live_item_against_histories(
    own: &CanonicalIdentityHistoryV1,
    contacts: &[CanonicalIdentityHistoryV1],
    item: &RegisteredRecoveryLiveItemV1,
) -> Result<(), EndpointError> {
    let event = decode_dm_text_event(item.canonical_dm_bytes())?;
    if event.event_id.to_bytes() != item.event_id()
        || event.conversation_id.to_bytes() != item.conversation_id()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    validate_recovery_dm_against_histories(own, contacts, &event)?;
    let owned = event.author_identity == own.current_manifest().identity_root();
    if owned != item.owned_deletion_capability().is_some() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(())
}

fn seal_registered_catalog_record_for_batch(
    target: OpaqueStateHandle,
    metadata: &[u8],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(RecoveryCatalogRecord, StateAeadNonce), EndpointError> {
    let nonce = state_aead_nonce()?;
    let sealed = sealed_state(&aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        metadata,
        &registered_catalog_aad(target),
    )?)?;
    Ok((RecoveryCatalogRecord::new(target, sealed, nonce), nonce))
}

#[allow(clippy::too_many_arguments)]
fn prepare_registered_target_identity_state(
    successor_manifest: &DeviceManifest,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    target_secrets: &RegisteredTargetSecrets,
    claim: OpaqueStateHandle,
    transfer_set_digest: OpaqueStateHandle,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(IdentityStateRecord, StateAeadNonce, StateAeadNonce), EndpointError> {
    let target_device = offer.offer().pending_device();
    let target_record = successor_manifest
        .device(target_device)
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    if target_record.credential() != offer.offer().pending_credential()
        || target_record.is_revoked()
        || target_record.is_recovery_capable()
        || target_secrets.credential != *offer.offer().pending_credential()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let predecessor = successor_manifest
        .predecessor()
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    let predecessor_digest = Some(manifest_hash_handle(predecessor.to_bytes())?);
    let (sealed_manifest, manifest_nonce, manifest_digest) =
        seal_identity_manifest(successor_manifest, predecessor_digest, target_device, keys)?;
    let identity = identity_commitment(successor_manifest.identity_root())?;
    let device = device_commitment(target_device)?;
    let (sealed_device_secrets, device_secrets_nonce) = seal_registered_installed_device_secrets(
        successor_manifest,
        offer,
        target_secrets,
        claim,
        transfer_set_digest,
        identity,
        device,
        manifest_digest,
        predecessor_digest,
        keys,
    )?;
    let state = IdentityStateRecord::new(
        identity,
        device,
        successor_manifest.generation(),
        manifest_digest,
        predecessor_digest,
        sealed_manifest,
        sealed_device_secrets,
        manifest_nonce,
        device_secrets_nonce,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    Ok((state, manifest_nonce, device_secrets_nonce))
}

#[allow(clippy::too_many_arguments)]
fn seal_registered_installed_device_secrets(
    successor_manifest: &DeviceManifest,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    target_secrets: &RegisteredTargetSecrets,
    claim: OpaqueStateHandle,
    transfer_set_digest: OpaqueStateHandle,
    identity: OpaqueStateHandle,
    device: OpaqueStateHandle,
    manifest_digest: OpaqueStateHandle,
    predecessor_digest: Option<OpaqueStateHandle>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(SealedState, StateAeadNonce), EndpointError> {
    let mut statement = Vec::new();
    statement.extend_from_slice(REGISTERED_RECOVERY_INSTALL_AUTH_DOMAIN);
    statement.extend_from_slice(&claim.as_bytes());
    statement.extend_from_slice(&transfer_set_digest.as_bytes());
    statement.extend_from_slice(&successor_manifest.identity_root().to_bytes());
    statement.extend_from_slice(&successor_manifest.generation().to_be_bytes());
    statement.extend_from_slice(&successor_manifest.manifest_hash().to_bytes());
    statement.extend_from_slice(&offer.offer().pending_device().to_bytes());
    let signature = target_secrets.authorization.sign(&statement).to_bytes();
    verify_pending_device_authorization(offer.offer().pending_credential(), &statement, signature)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let olm = target_secrets.olm_account.pickle().encrypt(keys.pickle);
    let authorization = Zeroizing::new(target_secrets.authorization.to_bytes());
    let mls = Zeroizing::new(target_secrets.mls_signing.to_bytes());
    let route_private: Zeroizing<[u8; 32]> = Zeroizing::new(
        target_secrets
            .route_private
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
    );
    let mut plaintext = Zeroizing::new(Vec::with_capacity(260 + olm.len()));
    plaintext.extend_from_slice(REGISTERED_RECOVERY_INSTALLED_DEVICE_MAGIC);
    plaintext.extend_from_slice(&offer.offer().pending_device().to_bytes());
    plaintext.extend_from_slice(authorization.as_slice());
    push_u32_len(&mut plaintext, olm.len())?;
    plaintext.extend_from_slice(olm.as_bytes());
    plaintext.extend_from_slice(mls.as_slice());
    plaintext.extend_from_slice(route_private.as_slice());
    plaintext.extend_from_slice(&claim.as_bytes());
    plaintext.extend_from_slice(&transfer_set_digest.as_bytes());
    plaintext.extend_from_slice(&signature);
    let nonce = state_aead_nonce()?;
    let aad = device_secrets_aad(
        identity,
        device,
        successor_manifest.generation(),
        manifest_digest,
        predecessor_digest,
    );
    let sealed = sealed_state(&aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        plaintext.as_slice(),
        &aad,
    )?)?;
    Ok((sealed, nonce))
}

fn append_payload_common(
    output: &mut Vec<u8>,
    target: OpaqueStateHandle,
    timestamp_bucket: u64,
    conversation_id: ConversationId,
    event_id: EventId,
    owned_capability: Option<[u8; 32]>,
) {
    output.extend_from_slice(&target.as_bytes());
    output.extend_from_slice(&timestamp_bucket.to_be_bytes());
    output.extend_from_slice(&conversation_id.to_bytes());
    output.extend_from_slice(&event_id.to_bytes());
    output.push(u8::from(owned_capability.is_some()));
    output.extend_from_slice(&owned_capability.unwrap_or([0; 32]));
}

#[allow(clippy::too_many_arguments)]
fn seal_tombstone(
    target: OpaqueStateHandle,
    timestamp_bucket: u64,
    conversation_id: ConversationId,
    target_event_id: EventId,
    author_identity: IdentityRoot,
    delete_event_id: EventId,
    account_capability_commitment: [u8; 32],
    object_capability: &[u8; 32],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(TombstoneRecord, StateAeadNonce), EndpointError> {
    if timestamp_bucket == 0
        || account_capability_commitment == [0; 32]
        || *object_capability == [0; 32]
    {
        return Err(EndpointError::DeletionCapabilityRejected);
    }
    let mut plaintext = Zeroizing::new(Vec::with_capacity(200));
    plaintext.extend_from_slice(TOMBSTONE_MAGIC);
    plaintext.extend_from_slice(&timestamp_bucket.to_be_bytes());
    plaintext.extend_from_slice(&conversation_id.to_bytes());
    plaintext.extend_from_slice(&target_event_id.to_bytes());
    plaintext.extend_from_slice(&author_identity.to_bytes());
    plaintext.extend_from_slice(&delete_event_id.to_bytes());
    plaintext.extend_from_slice(&account_capability_commitment);
    plaintext.extend_from_slice(object_capability);
    let nonce = state_aead_nonce()?;
    let aad = tombstone_aad(target);
    let sealed = sealed_state(&aead_seal(
        keys.content_wrap,
        nonce.as_bytes(),
        plaintext.as_slice(),
        &aad,
    )?)?;
    Ok((TombstoneRecord::new(target, sealed), nonce))
}

fn open_tombstone(
    target: OpaqueStateHandle,
    tombstone: &TombstoneRecord,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<OpenedTombstone, EndpointError> {
    if tombstone.target() != target {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let plaintext = Zeroizing::new(aead_open(
        keys.content_wrap,
        tombstone.sealed_tombstone().as_bytes(),
        &tombstone_aad(target),
    )?);
    let mut decoder = EvidenceDecoder::new(plaintext.as_slice());
    if decoder.take(8)? != TOMBSTONE_MAGIC {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let opened = OpenedTombstone {
        timestamp_bucket: nonzero_u64(decoder.u64()?)?,
        conversation_id: ConversationId::from_bytes(decoder.array()?),
        target_event_id: EventId::from_bytes(decoder.array()?),
        author_identity: IdentityRoot::from_bytes(decoder.array()?)
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
        delete_event_id: EventId::from_bytes(decoder.array()?),
        account_capability_commitment: nonzero_array(decoder.array()?)?,
        object_capability: Zeroizing::new(nonzero_array(decoder.array()?)?),
    };
    if !decoder.finished() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(opened)
}

fn tombstone_aad(target: OpaqueStateHandle) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(TOMBSTONE_AAD_DOMAIN);
    aad.extend_from_slice(&target.as_bytes());
    aad
}

fn delete_replay_claim(event: &DeleteOwnedEventV1) -> Result<OpaqueStateHandle, EndpointError> {
    let mut hash = Sha256::new();
    hash.update(DELETE_REPLAY_DOMAIN);
    hash.update(event.delete_event_id.to_bytes());
    hash.update(event.target_event_id.to_bytes());
    hash.update(event.author_identity.to_bytes());
    hash.update(event.requesting_device.to_bytes());
    hash.update(event.author_manifest_generation.to_be_bytes());
    hash.update(event.delete_owned_content_capability_commitment);
    OpaqueStateHandle::from_opaque_bytes(hash.finalize().into())
        .map_err(|_| EndpointError::DeleteTargetRejected)
}

fn decode_dm_text_event(bytes: &[u8]) -> Result<DmTextEventV1, EndpointError> {
    // Recovery deliberately exposes one content-free rejection for canonical
    // event ingress. Parsing is not authorization: each caller still verifies
    // its retained author/history and selection bindings before committing.
    super::decode_canonical_dm_text_v1(bytes, super::DmTextDecodeLimits::default())
        .map(|canonical| canonical.to_event())
        .map_err(|_| EndpointError::RecoveryTransferRejected)
}

fn append_credential(output: &mut Vec<u8>, credential: &DeviceCredential) {
    output.extend_from_slice(&credential.device_id().to_bytes());
    let keys = credential.keys();
    output.extend_from_slice(&keys.authorization_ed25519());
    output.extend_from_slice(&keys.olm_curve25519());
    output.extend_from_slice(&keys.olm_ed25519());
    output.extend_from_slice(&keys.mls_ed25519());
    output.extend_from_slice(&keys.route_prekey_x25519());
    output.extend_from_slice(&credential.proof_of_possession());
}

fn push_u16_len(output: &mut Vec<u8>, len: usize) -> Result<(), EndpointError> {
    output.extend_from_slice(
        &u16::try_from(len)
            .map_err(|_| EndpointError::RecoveryBounds)?
            .to_be_bytes(),
    );
    Ok(())
}

fn push_u32_len(output: &mut Vec<u8>, len: usize) -> Result<(), EndpointError> {
    output.extend_from_slice(
        &u32::try_from(len)
            .map_err(|_| EndpointError::RecoveryBounds)?
            .to_be_bytes(),
    );
    Ok(())
}

fn nonzero_u64(value: u64) -> Result<u64, EndpointError> {
    if value == 0 {
        Err(EndpointError::RecoveryTransferRejected)
    } else {
        Ok(value)
    }
}

fn nonzero_manifest_hash(bytes: [u8; 32]) -> Result<ManifestHash, EndpointError> {
    Ok(ManifestHash::from_bytes(nonzero_array(bytes)?))
}

fn nonzero_array(bytes: [u8; 32]) -> Result<[u8; 32], EndpointError> {
    if bytes == [0; 32] {
        Err(EndpointError::RecoveryTransferRejected)
    } else {
        Ok(bytes)
    }
}

fn map_repository_error(error: RepositoryError) -> EndpointError {
    match error {
        RepositoryError::RecoveryImportReplay | RepositoryError::RecoveryExportReplay => {
            EndpointError::RecoveryChallengeUsed
        }
        RepositoryError::ResurrectionRejected => EndpointError::DeleteTargetRejected,
        RepositoryError::StateAeadNonceReuse => EndpointError::StateNonceReuse,
        _ => EndpointError::RepositoryCommitFailure,
    }
}

struct EvidenceDecoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> EvidenceDecoder<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], EndpointError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(EndpointError::RecoveryTransferRejected)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(EndpointError::RecoveryTransferRejected)?;
        self.position = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], EndpointError> {
        self.take(N)?
            .try_into()
            .map_err(|_| EndpointError::RecoveryTransferRejected)
    }

    fn u8(&mut self) -> Result<u8, EndpointError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, EndpointError> {
        Ok(u16::from_be_bytes(self.array()?))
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

const _: () = {
    assert!(CONTENT_MATERIAL_MAGIC.len() == 8);
    assert!(AEAD_TAG_BYTES == 16);
    assert!(SEALED_VALUE_VERSION == 1);
};

#[cfg(test)]
mod tests {
    use super::super::tests::{
        IdentityFixture, append_public_keys, event, identity_fixture, repository, signing,
        storage_keys,
    };
    use super::*;
    use ed25519_dalek::Signer;
    use vodozemac::olm::Account;
    use wobbegong_secure_identity::{
        DeviceCredential, DevicePublicKeys, DeviceTransition, TransitionAction,
    };
    use wobbegong_secure_repository::{
        AuthenticatedStoreTip, EncryptedContentRecord, RatchetAdvance, RepositoryProfile,
        StoreGeneration, WriterEpoch,
    };
    #[cfg(feature = "native-linux-integration-evidence")]
    use wobbegong_secure_repository_linux::{
        LinuxEncryptedRepository, NativeRepositoryConfig, RecoveryStatus, SecretStoreHandle,
    };

    struct PendingRecoveryFixture {
        target_secrets: RecoveryTargetDeviceSecretsV1,
        offer: RecoveryOfferV1,
        transition: DeviceTransition,
    }

    fn source_fixture() -> IdentityFixture {
        let (_route_private, route_public) = RouteKem::gen_keypair();
        let route_prekey: [u8; 32] = route_public.to_bytes().as_slice().try_into().unwrap();
        identity_fixture(101, 102, 103, 104, route_prekey)
    }

    fn target_storage_keys() -> EvidenceStorageKeys<'static> {
        static PICKLE: [u8; 32] = [151; 32];
        static RATCHET: [u8; 32] = [152; 32];
        static CONTENT: [u8; 32] = [153; 32];
        EvidenceStorageKeys::new(&PICKLE, &RATCHET, &CONTENT).unwrap()
    }

    fn second_target_storage_keys() -> EvidenceStorageKeys<'static> {
        static PICKLE: [u8; 32] = [161; 32];
        static RATCHET: [u8; 32] = [162; 32];
        static CONTENT: [u8; 32] = [163; 32];
        EvidenceStorageKeys::new(&PICKLE, &RATCHET, &CONTENT).unwrap()
    }

    fn pending_recovery_fixture(
        source: &IdentityFixture,
        source_manifest: &DeviceManifest,
        authorization_seed: u8,
        device_byte: u8,
        expiry: ExpiryBucket,
    ) -> PendingRecoveryFixture {
        let recipient = RecoveryRecipientSecretV1::generate().unwrap();
        let authorization = signing(authorization_seed);
        let olm = Account::new();
        let mls_signing = signing(authorization_seed.wrapping_add(2));
        let (route_private, route_public) = RouteKem::gen_keypair();
        let route_prekey: [u8; 32] = route_public.to_bytes().as_slice().try_into().unwrap();
        let device_id = DeviceId::from_bytes([device_byte; 32]);
        let keys = DevicePublicKeys::from_bytes(
            authorization.verifying_key().to_bytes(),
            olm.curve25519_key().to_bytes(),
            *olm.ed25519_key().as_bytes(),
            mls_signing.verifying_key().to_bytes(),
            route_prekey,
        )
        .unwrap();
        let mut credential_statement = Vec::new();
        credential_statement.extend_from_slice(b"wobbegong.secure-v1.device-credential\0");
        credential_statement.extend_from_slice(&device_id.to_bytes());
        append_public_keys(&mut credential_statement, &keys);
        let proof = authorization.sign(&credential_statement).to_bytes();
        let credential = DeviceCredential::from_signed_parts(device_id, keys, proof).unwrap();

        let generation = source_manifest.generation() + 1;
        let predecessor = source_manifest.manifest_hash();
        let action = TransitionAction::Enroll(Box::new(credential.clone()));
        let mut transition_statement = Vec::new();
        transition_statement.extend_from_slice(b"wobbegong.secure-v1.device-transition\0");
        transition_statement.extend_from_slice(&source_manifest.identity_root().to_bytes());
        transition_statement.extend_from_slice(&generation.to_be_bytes());
        transition_statement.extend_from_slice(&predecessor.to_bytes());
        transition_statement.extend_from_slice(&source.device_id.to_bytes());
        transition_statement.push(1);
        append_credential(&mut transition_statement, &credential);
        let transition = DeviceTransition::from_signed_parts(
            source_manifest.identity_root(),
            generation,
            predecessor,
            source.device_id,
            action,
            source.recovery.sign(&transition_statement).to_bytes(),
        );

        let offer_statement = recovery_offer_authorization_statement(
            source_manifest.identity_root(),
            source_manifest.generation(),
            source_manifest.manifest_hash(),
            &credential,
            recipient.recipient_public_key(),
            recipient.challenge(),
            expiry,
        )
        .unwrap();
        let target_secrets = RecoveryTargetDeviceSecretsV1::new(
            &credential,
            recipient,
            authorization,
            olm,
            mls_signing,
            route_private,
        )
        .unwrap();
        let offer = RecoveryOfferV1::from_signed_parts(
            source_manifest.identity_root(),
            source_manifest.generation(),
            source_manifest.manifest_hash(),
            credential,
            target_secrets.recipient_public_key(),
            target_secrets.challenge(),
            expiry,
            target_secrets
                .authorization
                .sign(&offer_statement)
                .to_bytes(),
        )
        .unwrap();
        PendingRecoveryFixture {
            target_secrets,
            offer,
            transition,
        }
    }

    fn commit_event_content(
        repository: &mut RepositoryContractModel,
        event: &DmTextEventV1,
        handle: OpaqueStateHandle,
        keys: &EvidenceStorageKeys<'_>,
    ) {
        let canonical = encode_dm_text_event(event);
        let (content, wrapped, nonces) =
            super::super::seal_content(handle, &canonical, keys).unwrap();
        let transaction = RepositoryTransaction::new_canonical(
            repository.profile(),
            repository.anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(nonces[0]),
                RepositoryMutation::ClaimStateAeadNonce(nonces[1]),
                RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                    handle, content, wrapped,
                )),
            ],
        )
        .unwrap();
        repository.transact(transaction).unwrap();
    }

    fn source_identity_initialization_transaction(
        repository: &RepositoryContractModel,
        source: &IdentityFixture,
        keys: &EvidenceStorageKeys<'_>,
    ) -> RepositoryTransaction {
        let (sealed_manifest, manifest_nonce, manifest_digest) =
            seal_identity_manifest(&source.manifest, None, source.device_id, keys).unwrap();
        let identity = identity_commitment(source.manifest.identity_root()).unwrap();
        let device = device_commitment(source.device_id).unwrap();
        let device_secrets_nonce = state_aead_nonce().unwrap();
        let aad = device_secrets_aad(
            identity,
            device,
            source.manifest.generation(),
            manifest_digest,
            None,
        );
        let sealed_device_secrets = sealed_state(
            &aead_seal(
                keys.ratchet,
                device_secrets_nonce.as_bytes(),
                b"source-device-secret-bundle-installed-before-recovery",
                &aad,
            )
            .unwrap(),
        )
        .unwrap();
        let state = IdentityStateRecord::new(
            identity,
            device,
            source.manifest.generation(),
            manifest_digest,
            None,
            sealed_manifest,
            sealed_device_secrets,
            manifest_nonce,
            device_secrets_nonce,
        )
        .unwrap();
        RepositoryTransaction::new_canonical(
            repository.profile(),
            repository.anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(manifest_nonce),
                RepositoryMutation::ClaimStateAeadNonce(device_secrets_nonce),
                RepositoryMutation::InitializeIdentityState(state),
            ],
        )
        .unwrap()
    }

    fn initialize_source_identity(
        repository: &mut RepositoryContractModel,
        source: &IdentityFixture,
        keys: &EvidenceStorageKeys<'_>,
    ) {
        let transaction = source_identity_initialization_transaction(repository, source, keys);
        repository.transact(transaction).unwrap();
    }

    fn source_identity_state(
        source: &IdentityFixture,
        keys: &EvidenceStorageKeys<'_>,
    ) -> IdentityStateRecord {
        let (sealed_manifest, manifest_nonce, manifest_digest) =
            seal_identity_manifest(&source.manifest, None, source.device_id, keys).unwrap();
        let identity = identity_commitment(source.manifest.identity_root()).unwrap();
        let device = device_commitment(source.device_id).unwrap();
        let device_secrets_nonce = state_aead_nonce().unwrap();
        let aad = device_secrets_aad(
            identity,
            device,
            source.manifest.generation(),
            manifest_digest,
            None,
        );
        let sealed_device_secrets = sealed_state(
            &aead_seal(
                keys.ratchet,
                device_secrets_nonce.as_bytes(),
                b"registered-recovery-source-device-secrets",
                &aad,
            )
            .unwrap(),
        )
        .unwrap();
        IdentityStateRecord::new(
            identity,
            device,
            source.manifest.generation(),
            manifest_digest,
            None,
            sealed_manifest,
            sealed_device_secrets,
            manifest_nonce,
            device_secrets_nonce,
        )
        .unwrap()
    }

    fn registered_enrollment_transition(
        source: &IdentityFixture,
        source_manifest: &DeviceManifest,
        offer: &CanonicalRegisteredRecoveryOfferV1,
    ) -> DeviceTransition {
        let credential = offer.offer().pending_credential().clone();
        let generation = source_manifest.generation() + 1;
        let predecessor = source_manifest.manifest_hash();
        let action = TransitionAction::Enroll(Box::new(credential.clone()));
        let mut statement = Vec::new();
        statement.extend_from_slice(b"wobbegong.secure-v1.device-transition\0");
        statement.extend_from_slice(&source_manifest.identity_root().to_bytes());
        statement.extend_from_slice(&generation.to_be_bytes());
        statement.extend_from_slice(&predecessor.to_bytes());
        statement.extend_from_slice(&source.device_id.to_bytes());
        statement.push(1);
        append_credential(&mut statement, &credential);
        DeviceTransition::from_signed_parts(
            source_manifest.identity_root(),
            generation,
            predecessor,
            source.device_id,
            action,
            source.recovery.sign(&statement).to_bytes(),
        )
    }

    fn commit_recoverable_event_content(
        repository: &mut RepositoryContractModel,
        event: &DmTextEventV1,
        handle: OpaqueStateHandle,
        timestamp_bucket: u64,
        keys: &EvidenceStorageKeys<'_>,
    ) {
        let canonical = encode_dm_text_event(event);
        let (content, wrapped, nonces) =
            super::super::seal_content(handle, &canonical, keys).unwrap();
        let mut mutations = vec![
            RepositoryMutation::ClaimStateAeadNonce(nonces[0]),
            RepositoryMutation::ClaimStateAeadNonce(nonces[1]),
            RepositoryMutation::PutRecoverableEncryptedContent {
                record: EncryptedContentRecord::new(handle, content, wrapped),
                wrapping_nonce: nonces[1],
            },
        ];
        mutations.extend(
            registered_live_catalog_mutations(handle, timestamp_bucket, &canonical, keys).unwrap(),
        );
        let transaction = RepositoryTransaction::new_canonical(
            repository.profile(),
            repository.anchor(),
            mutations,
        )
        .unwrap();
        repository.transact(transaction).unwrap();
    }

    fn assert_incomplete_catalog_export_rejected(
        source_repository: &mut RepositoryContractModel,
        source: &IdentityFixture,
        selected_event: &DmTextEventV1,
        keys: &EvidenceStorageKeys<'_>,
    ) {
        use wobbegong_secure_recovery_wire::{
            RecoverySelectionV1 as RegisteredSelection,
            encode_recovery_selection_v1 as encode_registered_selection,
        };

        let mut target_repository = repository();
        let target_anchor = target_repository.anchor();
        let offer = register_recovery_offer_v1(
            &mut target_repository,
            target_anchor,
            500,
            1_000,
            &target_storage_keys(),
        )
        .unwrap();
        let claim = recovery_claim_v1(offer.offer()).unwrap();
        let selection = encode_registered_selection(
            &RegisteredSelection::new(
                claim,
                vec![selected_event.conversation_id.to_bytes()],
                300,
                500,
            )
            .unwrap(),
        )
        .unwrap();
        let enrollment = registered_enrollment_transition(source, &source.manifest, offer.offer());
        let before = source_repository.anchor();
        let request = RegisteredRecoveryExportRequestV1::new(
            before,
            500,
            &enrollment,
            source.device_id,
            offer.offer(),
            &selection,
            keys,
        );
        assert_eq!(
            prepare_registered_recovery_export_v1(source_repository, &request, |_| {
                panic!("incomplete catalog must reject before signing")
            })
            .unwrap_err(),
            EndpointError::RecoveryTransferRejected
        );
        assert_eq!(source_repository.anchor(), before);
        assert!(
            source_repository
                .recovery_export_history(registered_claim_handle(offer.offer()).unwrap())
                .is_none()
        );
    }

    fn signed_delete(
        source: &IdentityFixture,
        current_manifest: &DeviceManifest,
        target_event: &DmTextEventV1,
        delete_byte: u8,
        commitment: DeleteOwnedContentCapabilityCommitment,
    ) -> DeleteOwnedEventV1 {
        let delete_event_id = EventId::from_bytes([delete_byte; 32]);
        let statement = delete_owned_authorization_statement(
            delete_event_id,
            target_event.event_id,
            current_manifest.identity_root(),
            source.device_id,
            current_manifest.generation(),
            commitment,
        )
        .unwrap();
        let signed = DeleteOwnedEventV1::from_signed_parts(
            delete_event_id,
            target_event.event_id,
            current_manifest.identity_root(),
            source.device_id,
            current_manifest.generation(),
            commitment.to_bytes(),
            source.authorization.sign(&statement).to_bytes(),
        )
        .unwrap();
        // Every deletion fixture, including native restart/idempotency evidence,
        // now crosses the registered ingress without changing the signed bytes.
        let encoded = super::super::encode_canonical_delete_owned_v1(&signed);
        let decoded = super::super::decode_canonical_delete_owned_v1(
            encoded.as_bytes(),
            super::super::MAX_DELETE_OWNED_EVENT_BYTES_V1,
        )
        .unwrap()
        .to_event();
        assert_eq!(decoded, signed);
        decoded
    }

    #[test]
    fn delete_wire_preserves_authorization_projection() {
        let source = source_fixture();
        let target = event(&source, 191, "synthetic delete projection");
        let commitment = DeleteOwnedContentCapabilityCommitment::from_bytes([193; 32]).unwrap();
        let deletion = signed_delete(&source, &source.manifest, &target, 194, commitment);
        let statement = delete_owned_authorization_statement(
            deletion.delete_event_id,
            deletion.target_event_id,
            deletion.author_identity,
            deletion.requesting_device,
            deletion.author_manifest_generation,
            commitment,
        )
        .unwrap();
        // Build the legacy projection independently of the codec and helper.
        let mut expected = b"wobbegong.secure-v1.delete-owned-authorization\0".to_vec();
        expected.extend_from_slice(&[194; 32]);
        expected.extend_from_slice(&target.event_id.to_bytes());
        expected.extend_from_slice(&source.manifest.identity_root().to_bytes());
        expected.extend_from_slice(&source.device_id.to_bytes());
        expected.extend_from_slice(&source.manifest.generation().to_be_bytes());
        expected.extend_from_slice(&[193; 32]);
        assert_eq!(statement, expected);
        verify_device_authorization(
            &source.manifest,
            source.device_id,
            &statement,
            deletion.authorization_signature,
        )
        .unwrap();
        // All context and field octets are authenticated, not just the payload.
        for offset in 0..statement.len() {
            let mut changed = statement.clone();
            changed[offset] ^= 1;
            assert!(
                verify_device_authorization(
                    &source.manifest,
                    source.device_id,
                    &changed,
                    deletion.authorization_signature,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn canonical_delete_field_substitution_never_mutates_repository() {
        let source = source_fixture();
        let keys = storage_keys();
        let target = event(&source, 191, "synthetic owned content");
        let handle = OpaqueStateHandle::from_opaque_bytes([192; 32]).unwrap();
        let commitment = DeleteOwnedContentCapabilityCommitment::from_bytes([193; 32]).unwrap();
        let deletion = signed_delete(&source, &source.manifest, &target, 194, commitment);
        let mut repository = repository();
        initialize_source_identity(&mut repository, &source, &keys);
        commit_recoverable_event_content(&mut repository, &target, handle, 1_500, &keys);
        let anchor = repository.anchor();
        let catalog = repository.recovery_catalog_record(handle).unwrap().clone();
        let nonce = repository.recovered_object_state_nonce(handle);
        for field in 0..7 {
            let mut changed = deletion.clone();
            match field {
                0 => changed.delete_event_id = EventId::from_bytes([201; 32]),
                1 => changed.target_event_id = EventId::from_bytes([202; 32]),
                2 => {
                    changed.author_identity =
                        IdentityRoot::from_bytes(signing(203).verifying_key().to_bytes()).unwrap();
                }
                3 => changed.requesting_device = DeviceId::from_bytes([204; 32]),
                4 => changed.author_manifest_generation += 1,
                5 => changed.delete_owned_content_capability_commitment[0] ^= 1,
                6 => changed.authorization_signature[0] ^= 1,
                _ => unreachable!(),
            }
            let encoded = super::super::encode_canonical_delete_owned_v1(&changed);
            let decoded = super::super::decode_canonical_delete_owned_v1(
                encoded.as_bytes(),
                super::super::MAX_DELETE_OWNED_EVENT_BYTES_V1,
            )
            .unwrap()
            .to_event();
            let request = OwnedDeleteEvidenceRequestV1::new(
                anchor,
                &source.manifest,
                &source.manifest,
                &target,
                handle,
                1_500,
                &decoded,
                commitment,
                &keys,
            )
            .unwrap();
            assert_eq!(
                apply_owned_delete(&mut repository, &request),
                Err(EndpointError::DeleteTargetRejected),
            );
            assert_eq!(repository.anchor(), anchor);
            assert!(repository.has_content_material(handle));
            assert!(!repository.has_tombstone(handle));
            assert_eq!(repository.recovery_catalog_record(handle), Some(&catalog));
            assert_eq!(repository.recovered_object_state_nonce(handle), nonce);
        }
        // Rejected substitutions must not consume the real event's replay claim.
        let request = OwnedDeleteEvidenceRequestV1::new(
            anchor,
            &source.manifest,
            &source.manifest,
            &target,
            handle,
            1_500,
            &deletion,
            commitment,
            &keys,
        )
        .unwrap();
        let applied = apply_owned_delete(&mut repository, &request).unwrap();
        assert_eq!(applied.disposition(), EvidenceEffectDisposition::Applied);
        assert!(!applied.may_report_local_durable());
    }

    #[cfg(feature = "native-linux-integration-evidence")]
    async fn initialize_authenticated_history_native(
        repository: &mut LinuxEncryptedRepository,
        source: &IdentityFixture,
        history: &CanonicalIdentityHistoryV1,
        keys: &EvidenceStorageKeys<'_>,
    ) {
        let identity = source_identity_state(source, keys);
        let history_record = seal_identity_history_record_v1(history, keys).unwrap();
        let expected = repository.anchor();
        let transaction = RepositoryTransaction::new_canonical(
            repository.contract_model().unwrap().profile(),
            expected.as_store_anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(identity.manifest_nonce()),
                RepositoryMutation::ClaimStateAeadNonce(identity.device_secrets_nonce()),
                RepositoryMutation::ClaimStateAeadNonce(history_record.history_nonce()),
                RepositoryMutation::InitializeIdentityWithHistory {
                    identity,
                    history: history_record,
                },
            ],
        )
        .unwrap();
        let committed = repository
            .commit_transaction(expected, transaction)
            .await
            .unwrap();
        assert!(!committed.may_report_local_durable());
    }

    #[cfg(feature = "native-linux-integration-evidence")]
    async fn retain_pinned_history_native(
        repository: &mut LinuxEncryptedRepository,
        history: &CanonicalIdentityHistoryV1,
        keys: &EvidenceStorageKeys<'_>,
    ) {
        let record = seal_pinned_history_record_v1(history, keys).unwrap();
        let nonce = record.history_nonce();
        let expected = repository.anchor();
        let transaction = RepositoryTransaction::new_canonical(
            repository.contract_model().unwrap().profile(),
            expected.as_store_anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(nonce),
                RepositoryMutation::PutPinnedContactHistory {
                    expected_history_digest: None,
                    record,
                },
            ],
        )
        .unwrap();
        let committed = repository
            .commit_transaction(expected, transaction)
            .await
            .unwrap();
        assert!(!committed.may_report_local_durable());
    }

    #[cfg(feature = "native-linux-integration-evidence")]
    async fn retain_recoverable_event_native(
        repository: &mut LinuxEncryptedRepository,
        event: &DmTextEventV1,
        handle: OpaqueStateHandle,
        timestamp_bucket: u64,
        keys: &EvidenceStorageKeys<'_>,
    ) {
        let canonical = encode_dm_text_event(event);
        let (content, wrapped, nonces) =
            super::super::seal_content(handle, &canonical, keys).unwrap();
        let mut mutations = vec![
            RepositoryMutation::ClaimStateAeadNonce(nonces[0]),
            RepositoryMutation::ClaimStateAeadNonce(nonces[1]),
            RepositoryMutation::PutRecoverableEncryptedContent {
                record: EncryptedContentRecord::new(handle, content, wrapped),
                wrapping_nonce: nonces[1],
            },
        ];
        mutations.extend(
            registered_live_catalog_mutations(handle, timestamp_bucket, &canonical, keys).unwrap(),
        );
        let expected = repository.anchor();
        let transaction = RepositoryTransaction::new_canonical(
            repository.contract_model().unwrap().profile(),
            expected.as_store_anchor(),
            mutations,
        )
        .unwrap();
        let committed = repository
            .commit_transaction(expected, transaction)
            .await
            .unwrap();
        assert!(!committed.may_report_local_durable());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn registered_recovery_is_history_backed_atomic_and_exactly_reconcilable() {
        use wobbegong_secure_recovery_wire::{
            RecoverySelectionV1 as RegisteredSelection,
            encode_recovery_selection_v1 as encode_registered_selection,
        };

        let source = source_fixture();
        let source_keys = storage_keys();
        let target_keys = target_storage_keys();
        let mut source_repository = repository();
        let mut target_repository = repository();
        let source_history =
            encode_identity_history_v1(&source.manifest, &[]).expect("canonical genesis history");
        let source_state = source_identity_state(&source, &source_keys);
        let source_anchor = source_repository.anchor();
        initialize_authenticated_identity_history_v1(
            &mut source_repository,
            source_anchor,
            source_state,
            &source_history,
            &source_keys,
        )
        .unwrap();

        // Unrelated authenticated pins do not consume the schema-22 contact
        // history budget for a selection containing only self-authored DMs.
        for index in 0_u8..33 {
            let remote = identity_fixture(
                index + 1,
                index + 41,
                index + 81,
                index + 131,
                [index + 191; 32],
            );
            let remote_history = encode_identity_history_v1(&remote.manifest, &[]).unwrap();
            let anchor = source_repository.anchor();
            retain_pinned_contact_history_v1(
                &mut source_repository,
                anchor,
                &remote_history,
                None,
                &source_keys,
            )
            .unwrap();
        }
        assert_eq!(source_repository.pinned_contact_histories().count(), 33);

        let live_event = event(&source, 211, "registered selected history");
        let live_handle = OpaqueStateHandle::from_opaque_bytes([212; 32]).unwrap();
        commit_recoverable_event_content(
            &mut source_repository,
            &live_event,
            live_handle,
            400,
            &source_keys,
        );
        assert!(source_repository.has_content_material(live_handle));
        assert!(
            source_repository
                .recovery_catalog_record(live_handle)
                .is_some()
        );

        let target_anchor = target_repository.anchor();
        let registered = register_recovery_offer_v1(
            &mut target_repository,
            target_anchor,
            500,
            1_000,
            &target_keys,
        )
        .unwrap();
        assert!(!registered.may_report_local_durable());
        assert!(target_repository.pending_recovery_offer().is_some());
        let claim = recovery_claim_v1(registered.offer()).unwrap();
        let selection = encode_registered_selection(
            &RegisteredSelection::new(claim, vec![live_event.conversation_id.to_bytes()], 300, 500)
                .unwrap(),
        )
        .unwrap();
        let enrollment =
            registered_enrollment_transition(&source, &source.manifest, registered.offer());
        let source_anchor = source_repository.anchor();
        let request = RegisteredRecoveryExportRequestV1::new(
            source_anchor,
            500,
            &enrollment,
            source.device_id,
            registered.offer(),
            &selection,
            &source_keys,
        );
        let exported =
            prepare_registered_recovery_export_v1(&mut source_repository, &request, |statement| {
                source.authorization.sign(statement).to_bytes()
            })
            .unwrap();
        assert_eq!(exported.disposition(), EvidenceEffectDisposition::Applied);
        assert_eq!(
            exported.successor_history().current_manifest().generation(),
            2
        );
        assert!(!exported.may_report_local_durable());
        let exact_chunks = exported
            .chunks()
            .iter()
            .map(|chunk| chunk.as_bytes().to_vec())
            .collect::<Vec<_>>();

        let before_rejection = target_repository.anchor();
        assert_eq!(
            import_registered_recovery_transfer_v1(
                &mut target_repository,
                before_rejection,
                500,
                false,
                registered.offer(),
                &exact_chunks,
                &target_keys,
            ),
            Err(EndpointError::RecoveryUnavailable)
        );
        assert_eq!(target_repository.anchor(), before_rejection);
        assert!(target_repository.pending_recovery_offer().is_some());
        assert!(target_repository.identity_state().is_none());

        let mut corrupt_chunks = exact_chunks.clone();
        let last = corrupt_chunks[0].len() - 1;
        corrupt_chunks[0][last] ^= 1;
        let before_corruption = target_repository.anchor();
        assert_eq!(
            import_registered_recovery_transfer_v1(
                &mut target_repository,
                before_corruption,
                500,
                true,
                registered.offer(),
                &corrupt_chunks,
                &target_keys,
            ),
            Err(EndpointError::RecoveryTransferRejected)
        );
        assert_eq!(target_repository.anchor(), before_corruption);
        assert!(target_repository.pending_recovery_offer().is_some());
        assert!(target_repository.identity_state().is_none());

        let import_anchor = target_repository.anchor();
        let imported = import_registered_recovery_transfer_v1(
            &mut target_repository,
            import_anchor,
            500,
            true,
            registered.offer(),
            &exact_chunks,
            &target_keys,
        )
        .unwrap();
        assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
        assert_eq!(imported.imported_live_items(), 1);
        assert_eq!(imported.imported_tombstones(), 0);
        assert!(target_repository.identity_history_state().is_some());
        assert!(target_repository.pending_recovery_offer().is_none());
        assert!(target_repository.has_content_material(live_handle));
        assert!(
            target_repository
                .recovery_catalog_record(live_handle)
                .is_some()
        );
        assert_eq!(target_repository.pinned_contact_histories().count(), 0);

        let duplicate_anchor = target_repository.anchor();
        let duplicate = import_registered_recovery_transfer_v1(
            &mut target_repository,
            duplicate_anchor,
            2_000,
            false,
            registered.offer(),
            &exact_chunks,
            &target_keys,
        )
        .unwrap();
        assert_eq!(
            duplicate.disposition(),
            EvidenceEffectDisposition::Duplicate
        );
        assert!(duplicate.contract_commit().is_none());
        let mut changed_after_commit = exact_chunks.clone();
        let last = changed_after_commit[0].len() - 1;
        changed_after_commit[0][last] ^= 1;
        let before_changed_duplicate = target_repository.anchor();
        assert_eq!(
            import_registered_recovery_transfer_v1(
                &mut target_repository,
                before_changed_duplicate,
                2_000,
                false,
                registered.offer(),
                &changed_after_commit,
                &target_keys,
            )
            .unwrap_err(),
            EndpointError::RecoveryChallengeUsed
        );
        assert_eq!(target_repository.anchor(), before_changed_duplicate);

        let imported_wrapping_nonce = target_repository
            .recovered_object_state_nonce(live_handle)
            .expect("imported live content retains its wrapping nonce");
        let delete_commitment =
            DeleteOwnedContentCapabilityCommitment::from_bytes([0xd1; 32]).unwrap();
        let recovered_delete = signed_delete(
            &source,
            exported.successor_history().current_manifest(),
            &live_event,
            0xd2,
            delete_commitment,
        );
        let recovered_delete_request = OwnedDeleteEvidenceRequestV1::new(
            target_repository.anchor(),
            exported.successor_history().current_manifest(),
            &source.manifest,
            &live_event,
            live_handle,
            400,
            &recovered_delete,
            delete_commitment,
            &target_keys,
        )
        .unwrap();
        let recovered_erasure =
            apply_owned_delete(&mut target_repository, &recovered_delete_request).unwrap();
        assert_eq!(
            recovered_erasure.disposition(),
            EvidenceEffectDisposition::Applied
        );
        assert!(!target_repository.has_content_material(live_handle));
        assert!(target_repository.has_tombstone(live_handle));
        assert_ne!(
            target_repository
                .recovered_object_state_nonce(live_handle)
                .expect("replacement tombstone retains its fresh nonce"),
            imported_wrapping_nonce
        );
        assert!(target_repository.recovery_catalog_is_complete());

        // The source performs the same authorized erasure before any later
        // export. Exact reconciliation below must therefore use only the
        // retained sealed transfer set, not reconstruct selected content.
        let source_wrapping_nonce = source_repository
            .recovered_object_state_nonce(live_handle)
            .expect("source live content retains its wrapping nonce");
        let source_delete_request = OwnedDeleteEvidenceRequestV1::new(
            source_repository.anchor(),
            exported.successor_history().current_manifest(),
            &source.manifest,
            &live_event,
            live_handle,
            400,
            &recovered_delete,
            delete_commitment,
            &source_keys,
        )
        .unwrap();
        let source_erasure =
            apply_owned_delete(&mut source_repository, &source_delete_request).unwrap();
        assert_eq!(
            source_erasure.disposition(),
            EvidenceEffectDisposition::Applied
        );
        assert!(!source_repository.has_content_material(live_handle));
        assert!(source_repository.has_tombstone(live_handle));
        assert!(matches!(
            open_registered_catalog_record(
                source_repository
                    .recovery_catalog_record(live_handle)
                    .unwrap(),
                &source_keys,
            )
            .unwrap(),
            OpenedRegisteredCatalog::Tombstone { target } if target == live_handle
        ));
        assert_ne!(
            source_repository
                .recovered_object_state_nonce(live_handle)
                .expect("source tombstone retains its fresh nonce"),
            source_wrapping_nonce
        );
        assert!(source_repository.recovery_catalog_is_complete());

        // Advance the source again under a different target-first offer. The
        // old claim must reconcile to its retained generation-two prefix,
        // even though the authenticated current history is now generation 3
        // and the selected live object has been cryptographically erased.
        let mut later_target_repository = repository();
        let later_target_anchor = later_target_repository.anchor();
        let later_offer = register_recovery_offer_v1(
            &mut later_target_repository,
            later_target_anchor,
            600,
            3_000,
            &second_target_storage_keys(),
        )
        .unwrap();
        let later_claim = recovery_claim_v1(later_offer.offer()).unwrap();
        let later_selection = encode_registered_selection(
            &RegisteredSelection::new(
                later_claim,
                vec![live_event.conversation_id.to_bytes()],
                300,
                500,
            )
            .unwrap(),
        )
        .unwrap();

        let retained = source_repository
            .recovery_export_history(registered_claim_handle(registered.offer()).unwrap())
            .unwrap();
        let retained_generation = retained.successor_generation();
        let retained_manifest_digest = retained.successor_manifest_digest();
        let retained_history_digest = retained.successor_history_digest();
        let fork_transition =
            registered_enrollment_transition(&source, &source.manifest, later_offer.offer());
        let fork_history =
            encode_identity_history_v1(&source.manifest, &[fork_transition]).unwrap();
        assert_eq!(
            retained_successor_history_prefix(
                &fork_history,
                retained_generation,
                retained_manifest_digest,
                retained_history_digest,
            ),
            Err(EndpointError::RecoveryTransferRejected)
        );

        let old_successor_bytes = exported.successor_history().as_bytes().to_vec();
        let later_enrollment = registered_enrollment_transition(
            &source,
            exported.successor_history().current_manifest(),
            later_offer.offer(),
        );
        let later_request = RegisteredRecoveryExportRequestV1::new(
            source_repository.anchor(),
            600,
            &later_enrollment,
            source.device_id,
            later_offer.offer(),
            &later_selection,
            &source_keys,
        );
        let later_export = prepare_registered_recovery_export_v1(
            &mut source_repository,
            &later_request,
            |statement| source.authorization.sign(statement).to_bytes(),
        )
        .unwrap();
        assert_eq!(
            later_export
                .successor_history()
                .current_manifest()
                .generation(),
            3
        );

        let retry_request = RegisteredRecoveryExportRequestV1::new(
            source_repository.anchor(),
            2_000,
            &enrollment,
            source.device_id,
            registered.offer(),
            &selection,
            &source_keys,
        );
        let retried =
            prepare_registered_recovery_export_v1(&mut source_repository, &retry_request, |_| {
                panic!("exact retry must not invoke signing")
            })
            .unwrap();
        assert_eq!(retried.disposition(), EvidenceEffectDisposition::Duplicate);
        assert_eq!(retried.successor_history().as_bytes(), old_successor_bytes);
        assert_eq!(
            retried
                .chunks()
                .iter()
                .map(CanonicalRegisteredRecoveryTransferChunkV1::as_bytes)
                .collect::<Vec<_>>(),
            exact_chunks.iter().map(Vec::as_slice).collect::<Vec<_>>()
        );

        let changed_selection = encode_registered_selection(
            &RegisteredSelection::new(claim, vec![live_event.conversation_id.to_bytes()], 300, 501)
                .unwrap(),
        )
        .unwrap();
        let changed_request = RegisteredRecoveryExportRequestV1::new(
            source_repository.anchor(),
            2_000,
            &enrollment,
            source.device_id,
            registered.offer(),
            &changed_selection,
            &source_keys,
        );
        assert_eq!(
            prepare_registered_recovery_export_v1(
                &mut source_repository,
                &changed_request,
                |_| panic!("changed-selection retry must not sign"),
            )
            .unwrap_err(),
            EndpointError::RecoveryChallengeUsed
        );
    }

    #[test]
    fn remote_recovery_events_require_the_exact_pinned_contact_history() {
        let own = source_fixture();
        let remote = identity_fixture(0x41, 0x42, 0x43, 0x44, [0x45; 32]);
        let wrong = identity_fixture(0x51, 0x52, 0x53, 0x54, [0x55; 32]);
        let own_history = encode_identity_history_v1(&own.manifest, &[]).unwrap();
        let remote_history = encode_identity_history_v1(&remote.manifest, &[]).unwrap();
        let wrong_history = encode_identity_history_v1(&wrong.manifest, &[]).unwrap();
        let remote_event = event(&remote, 0x46, "remote author needs its pinned history");

        assert_eq!(
            validate_recovery_dm_against_histories(&own_history, &[], &remote_event),
            Err(EndpointError::AuthorizationRejected)
        );
        assert_eq!(
            validate_recovery_dm_against_histories(&own_history, &[wrong_history], &remote_event,),
            Err(EndpointError::AuthorizationRejected)
        );
        validate_recovery_dm_against_histories(
            &own_history,
            std::slice::from_ref(&remote_history),
            &remote_event,
        )
        .unwrap();

        let remote_bytes = encode_dm_text_event(&remote_event);
        let remote_item = RegisteredRecoveryLiveItemV1::new(
            [0x47; 32],
            400,
            remote_event.conversation_id.to_bytes(),
            remote_event.event_id.to_bytes(),
            remote_bytes.clone(),
            None,
        )
        .unwrap();
        validate_registered_live_item_against_histories(
            &own_history,
            std::slice::from_ref(&remote_history),
            &remote_item,
        )
        .unwrap();
        let forged_remote_ownership = RegisteredRecoveryLiveItemV1::new(
            [0x47; 32],
            400,
            remote_event.conversation_id.to_bytes(),
            remote_event.event_id.to_bytes(),
            remote_bytes,
            Some([0x48; 32]),
        )
        .unwrap();
        assert_eq!(
            validate_registered_live_item_against_histories(
                &own_history,
                std::slice::from_ref(&remote_history),
                &forged_remote_ownership,
            ),
            Err(EndpointError::RecoveryTransferRejected)
        );

        let own_event = event(&own, 0x49, "owned recovery capability must be present");
        let omitted_own_capability = RegisteredRecoveryLiveItemV1::new(
            [0x4a; 32],
            400,
            own_event.conversation_id.to_bytes(),
            own_event.event_id.to_bytes(),
            encode_dm_text_event(&own_event),
            None,
        )
        .unwrap();
        assert_eq!(
            validate_registered_live_item_against_histories(
                &own_history,
                std::slice::from_ref(&remote_history),
                &omitted_own_capability,
            ),
            Err(EndpointError::RecoveryTransferRejected)
        );
    }

    #[test]
    fn registered_export_rejects_orphan_live_content_and_orphan_tombstones() {
        let source = source_fixture();
        let keys = storage_keys();
        let selected_event = event(&source, 0x61, "orphaned recovery state is rejected");
        let source_history = encode_identity_history_v1(&source.manifest, &[]).unwrap();

        let mut orphan_live = repository();
        let anchor = orphan_live.anchor();
        initialize_authenticated_identity_history_v1(
            &mut orphan_live,
            anchor,
            source_identity_state(&source, &keys),
            &source_history,
            &keys,
        )
        .unwrap();
        commit_event_content(
            &mut orphan_live,
            &selected_event,
            OpaqueStateHandle::from_opaque_bytes([0x62; 32]).unwrap(),
            &keys,
        );
        assert!(!orphan_live.recovery_catalog_is_complete());
        assert_incomplete_catalog_export_rejected(
            &mut orphan_live,
            &source,
            &selected_event,
            &keys,
        );

        let mut orphan_tombstone = repository();
        let anchor = orphan_tombstone.anchor();
        initialize_authenticated_identity_history_v1(
            &mut orphan_tombstone,
            anchor,
            source_identity_state(&source, &keys),
            &source_history,
            &keys,
        )
        .unwrap();
        let tombstone_handle = OpaqueStateHandle::from_opaque_bytes([0x63; 32]).unwrap();
        let (tombstone, tombstone_nonce) = seal_tombstone(
            tombstone_handle,
            400,
            selected_event.conversation_id,
            selected_event.event_id,
            selected_event.author_identity,
            EventId::from_bytes([0x64; 32]),
            [0x65; 32],
            &[0x66; 32],
            &keys,
        )
        .unwrap();
        let transaction = RepositoryTransaction::new_canonical(
            orphan_tombstone.profile(),
            orphan_tombstone.anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(tombstone_nonce),
                RepositoryMutation::ImportTombstone(tombstone),
            ],
        )
        .unwrap();
        orphan_tombstone.transact(transaction).unwrap();
        assert!(!orphan_tombstone.recovery_catalog_is_complete());
        assert_incomplete_catalog_export_rejected(
            &mut orphan_tombstone,
            &source,
            &selected_event,
            &keys,
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn registered_catalog_rejects_digest_mismatch_swapped_content_and_legacy_shape() {
        use wobbegong_secure_recovery_wire::{
            RecoverySelectionV1 as RegisteredSelection,
            encode_recovery_selection_v1 as encode_registered_selection,
        };

        let source = source_fixture();
        let keys = storage_keys();
        let own_history = encode_identity_history_v1(&source.manifest, &[]).unwrap();
        let first_event = event(&source, 0x81, "catalog digest must bind exact content");
        let second_event = event(&source, 0x82, "swapped object ciphertext is rejected");
        let first_canonical = encode_dm_text_event(&first_event);
        let second_canonical = encode_dm_text_event(&second_event);
        let first_handle = OpaqueStateHandle::from_opaque_bytes([0x83; 32]).unwrap();
        let second_handle = OpaqueStateHandle::from_opaque_bytes([0x84; 32]).unwrap();

        let mut target_repository = repository();
        let target_anchor = target_repository.anchor();
        let offer = register_recovery_offer_v1(
            &mut target_repository,
            target_anchor,
            500,
            1_000,
            &target_storage_keys(),
        )
        .unwrap();
        let selection = encode_registered_selection(
            &RegisteredSelection::new(
                recovery_claim_v1(offer.offer()).unwrap(),
                vec![first_event.conversation_id.to_bytes()],
                300,
                500,
            )
            .unwrap(),
        )
        .unwrap();

        let mut digest_mismatch = repository();
        commit_event_content(&mut digest_mismatch, &first_event, first_handle, &keys);
        let mut wrong_digest: [u8; 32] = Sha256::digest(&first_canonical).into();
        wrong_digest[0] ^= 1;
        let anchor = digest_mismatch.anchor();
        put_registered_catalog_record(
            &mut digest_mismatch,
            anchor,
            first_handle,
            &encode_registered_catalog_live_digest(first_handle, 400, wrong_digest),
            &keys,
        )
        .unwrap();
        assert!(digest_mismatch.recovery_catalog_is_complete());
        assert_eq!(
            select_registered_recovery_items(&digest_mismatch, &own_history, &selection, &keys,),
            Err(EndpointError::RecoveryTransferRejected)
        );

        let mut swapped = repository();
        let (first_content, first_wrapped, first_nonces) =
            super::super::seal_content(first_handle, &first_canonical, &keys).unwrap();
        let (second_content, second_wrapped, second_nonces) =
            super::super::seal_content(second_handle, &second_canonical, &keys).unwrap();
        let mut swapped_mutations = vec![
            RepositoryMutation::ClaimStateAeadNonce(first_nonces[0]),
            RepositoryMutation::ClaimStateAeadNonce(first_nonces[1]),
            RepositoryMutation::ClaimStateAeadNonce(second_nonces[0]),
            RepositoryMutation::ClaimStateAeadNonce(second_nonces[1]),
            RepositoryMutation::PutRecoverableEncryptedContent {
                record: EncryptedContentRecord::new(first_handle, second_content, second_wrapped),
                wrapping_nonce: second_nonces[1],
            },
            RepositoryMutation::PutRecoverableEncryptedContent {
                record: EncryptedContentRecord::new(second_handle, first_content, first_wrapped),
                wrapping_nonce: first_nonces[1],
            },
        ];
        swapped_mutations.extend(
            registered_live_catalog_mutations(first_handle, 400, &second_canonical, &keys).unwrap(),
        );
        swapped_mutations.extend(
            registered_live_catalog_mutations(second_handle, 400, &first_canonical, &keys).unwrap(),
        );
        let transaction = RepositoryTransaction::new_canonical(
            swapped.profile(),
            swapped.anchor(),
            swapped_mutations,
        )
        .unwrap();
        swapped.transact(transaction).unwrap();
        assert!(swapped.recovery_catalog_is_complete());
        assert_eq!(
            select_registered_recovery_items(&swapped, &own_history, &selection, &keys),
            Err(EndpointError::RecoveryTransferRejected)
        );

        let mut legacy_shape = repository();
        commit_event_content(&mut legacy_shape, &first_event, first_handle, &keys);
        let mut legacy_metadata = Vec::new();
        legacy_metadata.extend_from_slice(REGISTERED_RECOVERY_CATALOG_MAGIC);
        legacy_metadata.push(1);
        legacy_metadata.extend_from_slice(&first_handle.as_bytes());
        legacy_metadata.extend_from_slice(&400_u64.to_be_bytes());
        push_u32_len(&mut legacy_metadata, first_canonical.len()).unwrap();
        legacy_metadata.extend_from_slice(&first_canonical);
        let anchor = legacy_shape.anchor();
        put_registered_catalog_record(
            &mut legacy_shape,
            anchor,
            first_handle,
            &legacy_metadata,
            &keys,
        )
        .unwrap();
        assert!(legacy_shape.recovery_catalog_is_complete());
        assert_eq!(
            select_registered_recovery_items(&legacy_shape, &own_history, &selection, &keys),
            Err(EndpointError::RecoveryTransferRejected)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn remote_tombstone_requires_only_its_exact_pinned_contact_history() {
        use wobbegong_secure_recovery_wire::{
            RecoverySelectionV1 as RegisteredSelection,
            encode_recovery_selection_v1 as encode_registered_selection,
        };

        let own = source_fixture();
        let remote = identity_fixture(0x31, 0x32, 0x33, 0x34, [0x35; 32]);
        let unrelated = identity_fixture(0x41, 0x42, 0x43, 0x44, [0x45; 32]);
        let keys = storage_keys();
        let own_history = encode_identity_history_v1(&own.manifest, &[]).unwrap();
        let remote_history = encode_identity_history_v1(&remote.manifest, &[]).unwrap();
        let unrelated_history = encode_identity_history_v1(&unrelated.manifest, &[]).unwrap();
        let mut source_repository = repository();
        let anchor = source_repository.anchor();
        initialize_authenticated_identity_history_v1(
            &mut source_repository,
            anchor,
            source_identity_state(&own, &keys),
            &own_history,
            &keys,
        )
        .unwrap();

        let target = OpaqueStateHandle::from_opaque_bytes([0x71; 32]).unwrap();
        let conversation = ConversationId::from_bytes([41; 32]);
        let (tombstone, tombstone_nonce) = seal_tombstone(
            target,
            400,
            conversation,
            EventId::from_bytes([0x72; 32]),
            remote.manifest.identity_root(),
            EventId::from_bytes([0x73; 32]),
            [0x74; 32],
            &[0x75; 32],
            &keys,
        )
        .unwrap();
        let transaction = RepositoryTransaction::new_canonical(
            source_repository.profile(),
            source_repository.anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(tombstone_nonce),
                RepositoryMutation::ImportTombstone(tombstone),
            ],
        )
        .unwrap();
        source_repository.transact(transaction).unwrap();
        let anchor = source_repository.anchor();
        put_registered_catalog_record(
            &mut source_repository,
            anchor,
            target,
            &encode_registered_catalog_tombstone(target),
            &keys,
        )
        .unwrap();
        assert!(source_repository.recovery_catalog_is_complete());

        let mut target_repository = repository();
        let target_anchor = target_repository.anchor();
        let offer = register_recovery_offer_v1(
            &mut target_repository,
            target_anchor,
            500,
            1_000,
            &target_storage_keys(),
        )
        .unwrap();
        let selection = encode_registered_selection(
            &RegisteredSelection::new(
                recovery_claim_v1(offer.offer()).unwrap(),
                vec![conversation.to_bytes()],
                300,
                500,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            select_registered_recovery_items(&source_repository, &own_history, &selection, &keys,),
            Err(EndpointError::AuthorizationRejected)
        );

        let anchor = source_repository.anchor();
        retain_pinned_contact_history_v1(
            &mut source_repository,
            anchor,
            &unrelated_history,
            None,
            &keys,
        )
        .unwrap();
        assert_eq!(
            select_registered_recovery_items(&source_repository, &own_history, &selection, &keys,),
            Err(EndpointError::AuthorizationRejected)
        );

        let anchor = source_repository.anchor();
        retain_pinned_contact_history_v1(
            &mut source_repository,
            anchor,
            &remote_history,
            None,
            &keys,
        )
        .unwrap();
        let (items, selected_histories) =
            select_registered_recovery_items(&source_repository, &own_history, &selection, &keys)
                .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(selected_histories, vec![remote_history]);
        assert!(matches!(
            items.as_slice(),
            [RegisteredRecoveryPayloadItemV1::Tombstone(item)]
                if item.author_identity() == remote.manifest.identity_root()
                    && item.owned_deletion_capability().is_none()
        ));
    }

    #[test]
    fn registered_selection_rejects_more_than_32_remote_authors_before_signing() {
        use wobbegong_secure_recovery_wire::{
            RecoverySelectionV1 as RegisteredSelection,
            encode_recovery_selection_v1 as encode_registered_selection,
        };

        let source = source_fixture();
        let source_keys = storage_keys();
        let mut source_repository = repository();
        let source_history = encode_identity_history_v1(&source.manifest, &[]).unwrap();
        let source_state = source_identity_state(&source, &source_keys);
        let anchor = source_repository.anchor();
        initialize_authenticated_identity_history_v1(
            &mut source_repository,
            anchor,
            source_state,
            &source_history,
            &source_keys,
        )
        .unwrap();

        for index in 0_u8..=32 {
            let remote = identity_fixture(
                index + 1,
                index + 51,
                index + 101,
                index + 151,
                [index + 191; 32],
            );
            let remote_history = encode_identity_history_v1(&remote.manifest, &[]).unwrap();
            let anchor = source_repository.anchor();
            retain_pinned_contact_history_v1(
                &mut source_repository,
                anchor,
                &remote_history,
                None,
                &source_keys,
            )
            .unwrap();
            let remote_event = event(&remote, index + 1, "one of thirty-three remote authors");
            commit_recoverable_event_content(
                &mut source_repository,
                &remote_event,
                OpaqueStateHandle::from_opaque_bytes([index + 1; 32]).unwrap(),
                400,
                &source_keys,
            );
        }
        assert!(source_repository.recovery_catalog_is_complete());

        let mut target_repository = repository();
        let target_anchor = target_repository.anchor();
        let offer = register_recovery_offer_v1(
            &mut target_repository,
            target_anchor,
            500,
            1_000,
            &target_storage_keys(),
        )
        .unwrap();
        let claim = recovery_claim_v1(offer.offer()).unwrap();
        let selection = encode_registered_selection(
            &RegisteredSelection::new(claim, vec![[41; 32]], 300, 500).unwrap(),
        )
        .unwrap();
        let enrollment = registered_enrollment_transition(&source, &source.manifest, offer.offer());
        let before = source_repository.anchor();
        let request = RegisteredRecoveryExportRequestV1::new(
            before,
            500,
            &enrollment,
            source.device_id,
            offer.offer(),
            &selection,
            &source_keys,
        );
        assert_eq!(
            prepare_registered_recovery_export_v1(&mut source_repository, &request, |_| {
                panic!("contact-history bounds must reject before signing")
            })
            .unwrap_err(),
            EndpointError::RecoveryBounds
        );
        assert_eq!(source_repository.anchor(), before);
        assert!(
            source_repository
                .recovery_export_history(registered_claim_handle(offer.offer()).unwrap())
                .is_none()
        );
    }

    #[test]
    fn registered_chunk_set_rejects_missing_duplicate_reordered_mixed_and_cross_profile() {
        fn dummy_chunks(
            offer: &CanonicalRegisteredRecoveryOfferV1,
            duplicate_encapsulation: bool,
        ) -> Vec<CanonicalRegisteredRecoveryTransferChunkV1> {
            let payload_len = 65_536_u32;
            let digest = [0xb1; 32];
            (0_u8..2)
                .map(|index| {
                    let header =
                        RecoveryTransferChunkHeaderV1::new(offer, index, 2, payload_len, digest)
                            .unwrap();
                    let range = registered_recovery_chunk_range_v1(payload_len, index, 2).unwrap();
                    let chunk = RecoveryTransferChunkV1::new(
                        header,
                        [if duplicate_encapsulation {
                            0xb2
                        } else {
                            0xb2_u8.wrapping_add(index)
                        }; 32],
                        vec![0xb4; range.len() + 16],
                    )
                    .unwrap();
                    encode_recovery_transfer_chunk_v1(offer, &chunk).unwrap()
                })
                .collect()
        }

        let keys = target_storage_keys();
        let mut first_repository = repository();
        let first_anchor = first_repository.anchor();
        let first =
            register_recovery_offer_v1(&mut first_repository, first_anchor, 500, 900, &keys)
                .unwrap();
        let mut second_repository = repository();
        let second_anchor = second_repository.anchor();
        let second =
            register_recovery_offer_v1(&mut second_repository, second_anchor, 500, 900, &keys)
                .unwrap();
        let chunks = dummy_chunks(first.offer(), false);
        let second_chunks = dummy_chunks(second.offer(), false);
        let exact = chunks
            .iter()
            .map(|chunk| chunk.as_bytes().to_vec())
            .collect::<Vec<_>>();
        let encoded = encode_registered_raw_transfer_set(&exact).unwrap();
        assert_eq!(
            decode_registered_transfer_set(&encoded, first.offer())
                .unwrap()
                .len(),
            2
        );

        for rejected in [
            vec![exact[0].clone()],
            vec![exact[0].clone(), exact[0].clone()],
            vec![exact[1].clone(), exact[0].clone()],
            vec![exact[0].clone(), second_chunks[1].as_bytes().to_vec()],
        ] {
            let bytes = encode_registered_raw_transfer_set(&rejected).unwrap();
            assert!(decode_registered_transfer_set(&bytes, first.offer()).is_err());
        }

        let mut cross_profile = exact.clone();
        assert_eq!(&cross_profile[0][..5], &[0xad, 0, 0x15, 1, 5]);
        cross_profile[0][4] = 4;
        let bytes = encode_registered_raw_transfer_set(&cross_profile).unwrap();
        assert!(decode_registered_transfer_set(&bytes, first.offer()).is_err());

        let duplicate_encapsulation = dummy_chunks(first.offer(), true);
        assert_eq!(
            validate_registered_recovery_chunk_set(&duplicate_encapsulation),
            Err(EndpointError::RecoveryTransferRejected)
        );

        assert!(
            encode_registered_raw_transfer_set(&[vec![
                0;
                wobbegong_secure_recovery_wire::MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1
                    + 1
            ]])
            .is_err()
        );
    }

    #[cfg(feature = "native-linux-integration-evidence")]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn native_registered_recovery_schemas_19_to_22_survive_restart_and_owned_delete() {
        use wobbegong_secure_recovery_wire::{
            RecoverySelectionV1 as RegisteredSelection,
            encode_recovery_selection_v1 as encode_registered_selection,
        };

        if std::env::var_os("WOBBEGONG_RUN_LINUX_REGISTERED_RECOVERY_TEST").is_none() {
            return;
        }
        let root = std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT")
            .expect("native registered-recovery test root must be explicit");
        let root = std::path::PathBuf::from(root);
        let profile = RepositoryProfile::new(1, 1).unwrap();
        let source_config = NativeRepositoryConfig::new(
            root.join("native-registered-recovery-source.db"),
            SecretStoreHandle::generate().unwrap(),
            profile,
        )
        .unwrap();
        let target_config = NativeRepositoryConfig::new(
            root.join("native-registered-recovery-target.db"),
            SecretStoreHandle::generate().unwrap(),
            profile,
        )
        .unwrap();
        let source = source_fixture();
        let remote = identity_fixture(0x51, 0x52, 0x53, 0x54, [0x55; 32]);
        let source_keys = storage_keys();
        let target_keys = target_storage_keys();
        let source_history = encode_identity_history_v1(&source.manifest, &[]).unwrap();
        let remote_history = encode_identity_history_v1(&remote.manifest, &[]).unwrap();
        let remote_commitment = identity_commitment(remote.manifest.identity_root()).unwrap();
        let live_event = event(&source, 0xc1, "registered native selected live history");
        let live_handle = OpaqueStateHandle::from_opaque_bytes([0xd1; 32]).unwrap();
        let tombstone_handle = OpaqueStateHandle::from_opaque_bytes([0xd2; 32]).unwrap();

        // The target commits schema 19 before QR material can leave the endpoint.
        let mut target_repository = LinuxEncryptedRepository::create(target_config.clone())
            .await
            .unwrap();
        let registration_anchor = target_repository.anchor().as_store_anchor();
        let registered = register_recovery_offer_v1_native(
            &mut target_repository,
            registration_anchor,
            500,
            1_000,
            &target_keys,
        )
        .await
        .unwrap();
        assert!(!registered.may_report_local_durable());
        let claim = registered_claim_handle(registered.offer()).unwrap();
        let registered_anchor = target_repository.anchor();
        drop(target_repository);
        let mut target_repository = LinuxEncryptedRepository::open(target_config.clone())
            .await
            .unwrap();
        assert_eq!(target_repository.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(target_repository.anchor(), registered_anchor);
        assert_eq!(
            target_repository
                .contract_model()
                .unwrap()
                .pending_recovery_offer()
                .unwrap()
                .claim(),
            claim
        );

        let mut source_repository = LinuxEncryptedRepository::create(source_config.clone())
            .await
            .unwrap();
        initialize_authenticated_history_native(
            &mut source_repository,
            &source,
            &source_history,
            &source_keys,
        )
        .await;
        retain_pinned_history_native(&mut source_repository, &remote_history, &source_keys).await;
        retain_recoverable_event_native(
            &mut source_repository,
            &live_event,
            live_handle,
            410,
            &source_keys,
        )
        .await;

        // A remote-authored encrypted tombstone forces schema 22 to carry and
        // the target to persist the exact authenticated contact-history pin.
        let (remote_tombstone, tombstone_nonce) = seal_tombstone(
            tombstone_handle,
            420,
            live_event.conversation_id,
            EventId::from_bytes([0xc2; 32]),
            remote.manifest.identity_root(),
            EventId::from_bytes([0xc3; 32]),
            [0xc4; 32],
            &[0xc5; 32],
            &source_keys,
        )
        .unwrap();
        let tombstone_metadata = encode_registered_catalog_tombstone(tombstone_handle);
        let (tombstone_catalog, catalog_nonce) = seal_registered_catalog_record_for_batch(
            tombstone_handle,
            &tombstone_metadata,
            &source_keys,
        )
        .unwrap();
        let expected = source_repository.anchor();
        let transaction = RepositoryTransaction::new_canonical(
            profile,
            expected.as_store_anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(tombstone_nonce),
                RepositoryMutation::ClaimStateAeadNonce(catalog_nonce),
                RepositoryMutation::ImportTombstone(remote_tombstone),
                RepositoryMutation::PutRecoveryCatalogRecord(tombstone_catalog),
            ],
        )
        .unwrap();
        let committed = source_repository
            .commit_transaction(expected, transaction)
            .await
            .unwrap();
        assert!(!committed.may_report_local_durable());
        assert!(
            source_repository
                .contract_model()
                .unwrap()
                .recovery_catalog_is_complete()
        );

        // Restart before schema-21 export so every selected input comes from
        // the authenticated SQLCipher reconstruction, not setup memory.
        let source_ready_anchor = source_repository.anchor();
        drop(source_repository);
        let mut source_repository = LinuxEncryptedRepository::open(source_config.clone())
            .await
            .unwrap();
        assert_eq!(source_repository.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(source_repository.anchor(), source_ready_anchor);

        let selection = encode_registered_selection(
            &RegisteredSelection::new(
                recovery_claim_v1(registered.offer()).unwrap(),
                vec![live_event.conversation_id.to_bytes()],
                400,
                500,
            )
            .unwrap(),
        )
        .unwrap();
        let enrollment =
            registered_enrollment_transition(&source, &source.manifest, registered.offer());
        let export_request = RegisteredRecoveryExportRequestV1::new(
            source_repository.anchor().as_store_anchor(),
            500,
            &enrollment,
            source.device_id,
            registered.offer(),
            &selection,
            &source_keys,
        );
        let exported = prepare_registered_recovery_export_v1_native(
            &mut source_repository,
            &export_request,
            |statement| source.authorization.sign(statement).to_bytes(),
        )
        .await
        .unwrap();
        assert_eq!(exported.disposition(), EvidenceEffectDisposition::Applied);
        assert!(exported.contract_commit().is_some());
        assert!(!exported.may_report_local_durable());
        assert_eq!(
            exported.successor_history().current_manifest().generation(),
            2
        );
        let exact_chunks = exported
            .chunks()
            .iter()
            .map(|chunk| chunk.as_bytes().to_vec())
            .collect::<Vec<_>>();
        let successor_history_bytes = exported.successor_history().as_bytes().to_vec();
        let source_export_anchor = source_repository.anchor();
        drop(source_repository);

        let mut source_repository = LinuxEncryptedRepository::open(source_config).await.unwrap();
        assert_eq!(source_repository.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(source_repository.anchor(), source_export_anchor);
        let source_model = source_repository.contract_model().unwrap();
        assert_eq!(
            source_model.identity_state().unwrap().manifest_generation(),
            2
        );
        assert_eq!(
            open_identity_history_record_v1(source_model, &source_keys)
                .unwrap()
                .as_bytes(),
            successor_history_bytes
        );
        assert!(source_model.recovery_export_history(claim).is_some());

        // An exact source retry reconciles after restart and expiry without
        // invoking the signing key or generating a second transfer.
        let source_retry_anchor = source_repository.anchor();
        let retry_request = RegisteredRecoveryExportRequestV1::new(
            source_retry_anchor.as_store_anchor(),
            2_000,
            &enrollment,
            source.device_id,
            registered.offer(),
            &selection,
            &source_keys,
        );
        let export_retry = prepare_registered_recovery_export_v1_native(
            &mut source_repository,
            &retry_request,
            |_| panic!("exact registered export retry must not sign"),
        )
        .await
        .unwrap();
        assert_eq!(
            export_retry.disposition(),
            EvidenceEffectDisposition::Duplicate
        );
        assert!(export_retry.contract_commit().is_none());
        assert!(!export_retry.may_report_local_durable());
        assert_eq!(source_repository.anchor(), source_retry_anchor);
        assert_eq!(
            export_retry
                .chunks()
                .iter()
                .map(CanonicalRegisteredRecoveryTransferChunkV1::as_bytes)
                .collect::<Vec<_>>(),
            exact_chunks.iter().map(Vec::as_slice).collect::<Vec<_>>()
        );

        let import_anchor = target_repository.anchor().as_store_anchor();
        let imported = import_registered_recovery_transfer_v1_native(
            &mut target_repository,
            import_anchor,
            500,
            true,
            registered.offer(),
            &exact_chunks,
            &target_keys,
        )
        .await
        .unwrap();
        assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
        assert_eq!(imported.imported_live_items(), 1);
        assert_eq!(imported.imported_tombstones(), 1);
        assert!(imported.contract_commit().is_some());
        assert!(!imported.may_report_local_durable());
        let target_import_anchor = target_repository.anchor();
        drop(target_repository);

        let mut target_repository = LinuxEncryptedRepository::open(target_config.clone())
            .await
            .unwrap();
        assert_eq!(target_repository.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(target_repository.anchor(), target_import_anchor);
        let target_model = target_repository.contract_model().unwrap();
        assert!(target_model.pending_recovery_offer().is_none());
        assert!(target_model.has_retired_recovery_offer(claim));
        assert_eq!(
            open_identity_history_record_v1(target_model, &target_keys)
                .unwrap()
                .as_bytes(),
            successor_history_bytes
        );
        assert_eq!(
            open_pinned_history_record_v1(
                target_model
                    .pinned_contact_history(remote_commitment)
                    .unwrap(),
                &target_keys,
            )
            .unwrap()
            .as_bytes(),
            remote_history.as_bytes()
        );
        assert_eq!(target_model.pinned_contact_histories().count(), 1);
        assert!(target_model.has_content_material(live_handle));
        assert!(target_model.has_tombstone(tombstone_handle));
        assert!(target_model.recovery_catalog_is_complete());
        assert_eq!(target_model.recovery_catalog_records().count(), 2);

        let live_nonce = target_model
            .recovered_object_state_nonce(live_handle)
            .unwrap();
        let tombstone_nonce = target_model
            .recovered_object_state_nonce(tombstone_handle)
            .unwrap();
        assert_ne!(live_nonce, tombstone_nonce);
        assert_eq!(
            sealed_value_nonce(
                target_model
                    .encrypted_content(live_handle)
                    .unwrap()
                    .wrapped_content_key(),
            )
            .unwrap(),
            live_nonce
        );
        assert_eq!(
            sealed_value_nonce(
                target_model
                    .tombstone(tombstone_handle)
                    .unwrap()
                    .sealed_tombstone(),
            )
            .unwrap(),
            tombstone_nonce
        );
        for handle in [live_handle, tombstone_handle] {
            let catalog = target_model.recovery_catalog_record(handle).unwrap();
            assert_eq!(
                sealed_value_nonce(catalog.sealed_metadata()).unwrap(),
                catalog.metadata_nonce()
            );
        }

        // Target duplicate reconciliation happens before confirmation, expiry,
        // or erased one-use secret lookup and performs no second native commit.
        let duplicate_anchor = target_repository.anchor();
        let duplicate = import_registered_recovery_transfer_v1_native(
            &mut target_repository,
            duplicate_anchor.as_store_anchor(),
            2_000,
            false,
            registered.offer(),
            &exact_chunks,
            &target_keys,
        )
        .await
        .unwrap();
        assert_eq!(
            duplicate.disposition(),
            EvidenceEffectDisposition::Duplicate
        );
        assert!(duplicate.contract_commit().is_none());
        assert!(!duplicate.may_report_local_durable());
        assert_eq!(target_repository.anchor(), duplicate_anchor);

        let delete_commitment =
            DeleteOwnedContentCapabilityCommitment::from_bytes([0xe1; 32]).unwrap();
        let delete_event = signed_delete(
            &source,
            exported.successor_history().current_manifest(),
            &live_event,
            0xe2,
            delete_commitment,
        );
        let delete_request = OwnedDeleteEvidenceRequestV1::new(
            target_repository.anchor().as_store_anchor(),
            exported.successor_history().current_manifest(),
            &source.manifest,
            &live_event,
            live_handle,
            410,
            &delete_event,
            delete_commitment,
            &target_keys,
        )
        .unwrap();
        let erased = apply_owned_delete_native(&mut target_repository, &delete_request)
            .await
            .unwrap();
        assert_eq!(erased.deletion_state(), DeletionState::LocalErased);
        assert!(!erased.may_report_local_durable());
        let imported_live_nonce = live_nonce;
        let delete_capability = erased.carrier_delete_capability();
        let target_delete_anchor = target_repository.anchor();
        drop(target_repository);

        let mut target_repository = LinuxEncryptedRepository::open(target_config).await.unwrap();
        assert_eq!(target_repository.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(target_repository.anchor(), target_delete_anchor);
        let target_model = target_repository.contract_model().unwrap();
        assert!(!target_model.has_content_material(live_handle));
        assert!(target_model.has_tombstone(live_handle));
        assert!(target_model.has_tombstone(tombstone_handle));
        assert!(target_model.recovery_catalog_is_complete());
        assert_eq!(target_model.pinned_contact_histories().count(), 1);
        assert_ne!(
            target_model
                .recovered_object_state_nonce(live_handle)
                .unwrap(),
            imported_live_nonce
        );

        let delete_retry_anchor = target_repository.anchor();
        let duplicate_delete_request = OwnedDeleteEvidenceRequestV1::new(
            delete_retry_anchor.as_store_anchor(),
            exported.successor_history().current_manifest(),
            &source.manifest,
            &live_event,
            live_handle,
            410,
            &delete_event,
            delete_commitment,
            &target_keys,
        )
        .unwrap();
        let duplicate_delete =
            apply_owned_delete_native(&mut target_repository, &duplicate_delete_request)
                .await
                .unwrap();
        assert_eq!(
            duplicate_delete.disposition(),
            EvidenceEffectDisposition::Duplicate
        );
        assert_eq!(
            duplicate_delete.carrier_delete_capability(),
            delete_capability
        );
        assert!(!duplicate_delete.may_report_local_durable());
        assert_eq!(target_repository.anchor(), delete_retry_anchor);
    }

    #[cfg(feature = "native-linux-integration-evidence")]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn native_recovery_and_owned_delete_survive_restart() {
        if std::env::var_os("WOBBEGONG_RUN_LINUX_RECOVERY_DELETE_TEST").is_none() {
            return;
        }
        let root = std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT")
            .expect("native recovery/delete test root must be explicit");
        let root = std::path::PathBuf::from(root);
        let profile = RepositoryProfile::new(1, 1).unwrap();
        let source_config = NativeRepositoryConfig::new(
            root.join("native-recovery-delete-source.db"),
            SecretStoreHandle::generate().unwrap(),
            profile,
        )
        .unwrap();
        let target_config = NativeRepositoryConfig::new(
            root.join("native-recovery-delete-target.db"),
            SecretStoreHandle::generate().unwrap(),
            profile,
        )
        .unwrap();
        let source = source_fixture();
        let source_keys = storage_keys();
        let target_keys = target_storage_keys();
        let history_event = event(
            &source,
            231,
            "native recovery and deletion restart evidence",
        );
        let content_handle = OpaqueStateHandle::from_opaque_bytes([232; 32]).unwrap();

        let mut source_repository = LinuxEncryptedRepository::create(source_config.clone())
            .await
            .unwrap();
        let identity_transaction = source_identity_initialization_transaction(
            source_repository.contract_model().unwrap(),
            &source,
            &source_keys,
        );
        let expected = source_repository.anchor();
        source_repository
            .commit_transaction(expected, identity_transaction)
            .await
            .unwrap();
        let canonical = encode_dm_text_event(&history_event);
        let (content, wrapped, nonces) =
            super::super::seal_content(content_handle, &canonical, &source_keys).unwrap();
        let source_record = EncryptedContentRecord::new(content_handle, content, wrapped);
        let transaction = RepositoryTransaction::new_canonical(
            profile,
            source_repository.anchor().as_store_anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(nonces[0]),
                RepositoryMutation::ClaimStateAeadNonce(nonces[1]),
                RepositoryMutation::PutEncryptedContent(source_record.clone()),
            ],
        )
        .unwrap();
        let expected = source_repository.anchor();
        source_repository
            .commit_transaction(expected, transaction)
            .await
            .unwrap();

        let pending = pending_recovery_fixture(
            &source,
            &source.manifest,
            233,
            234,
            ExpiryBucket::new(2_000).unwrap(),
        );
        let selection =
            RecoverySelectionV1::new(&[history_event.conversation_id], 1_000, 1_100).unwrap();
        let history =
            [
                RecoveryHistoryItemV1::new(&history_event, &source.manifest, content_handle, 1_050)
                    .unwrap(),
            ];
        let export_request = RecoveryExportRequestV1::new(
            source_repository.anchor().as_store_anchor(),
            ExpiryBucket::new(1_500).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &selection,
            &history,
            &[],
            &source_keys,
        );
        let exported =
            prepare_recovery_export_native(&mut source_repository, &export_request, |statement| {
                source.authorization.sign(statement).to_bytes()
            })
            .await
            .unwrap();
        assert_eq!(exported.disposition(), EvidenceEffectDisposition::Applied);
        assert!(!exported.may_report_local_durable());
        let exact_transfer = exported.transfer().as_bytes().to_vec();
        let successor_manifest = exported.successor_manifest().clone();
        let source_anchor = source_repository.anchor();
        drop(source_repository);

        let mut source_repository = LinuxEncryptedRepository::open(source_config.clone())
            .await
            .unwrap();
        assert_eq!(source_repository.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(source_repository.anchor(), source_anchor);
        assert_eq!(
            source_repository
                .contract_model()
                .unwrap()
                .identity_state()
                .unwrap()
                .manifest_generation(),
            successor_manifest.generation()
        );
        let restored_source = restore_identity_manifest(
            source_repository.contract_model().unwrap(),
            source_repository.anchor().as_store_anchor(),
            &source_keys,
        )
        .unwrap();
        assert_eq!(restored_source.manifest(), &successor_manifest);
        let source_identity = source_repository
            .contract_model()
            .unwrap()
            .identity_state()
            .unwrap();
        assert_eq!(
            sealed_value_nonce(source_identity.sealed_device_secrets()).unwrap(),
            source_identity.device_secrets_nonce()
        );
        let source_device_aad = device_secrets_aad(
            source_identity.identity_commitment(),
            source_identity.local_device_commitment(),
            source_identity.manifest_generation(),
            source_identity.manifest_digest(),
            source_identity.predecessor_digest(),
        );
        assert_eq!(
            aead_open(
                source_keys.ratchet,
                source_identity.sealed_device_secrets().as_bytes(),
                &source_device_aad,
            )
            .unwrap(),
            b"source-device-secret-bundle-installed-before-recovery"
        );
        let retry_request = RecoveryExportRequestV1::new(
            source_repository.anchor().as_store_anchor(),
            ExpiryBucket::new(1_500).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &selection,
            &history,
            &[],
            &source_keys,
        );
        let retry =
            prepare_recovery_export_native(&mut source_repository, &retry_request, |statement| {
                source.authorization.sign(statement).to_bytes()
            })
            .await
            .unwrap();
        assert_eq!(retry.disposition(), EvidenceEffectDisposition::Duplicate);
        assert_eq!(retry.transfer().as_bytes(), exact_transfer);

        let mut target_repository = LinuxEncryptedRepository::create(target_config.clone())
            .await
            .unwrap();
        let target_anchor = target_repository.anchor().as_store_anchor();
        let imported = import_recovery_transfer_native(
            &mut target_repository,
            target_anchor,
            ExpiryBucket::new(1_500).unwrap(),
            &source.manifest,
            &successor_manifest,
            &pending.offer,
            &pending.target_secrets,
            exported.transfer(),
            &target_keys,
        )
        .await
        .unwrap();
        assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
        assert!(!imported.may_report_local_durable());
        let target_anchor = target_repository.anchor();
        drop(target_repository);

        let target_repository = LinuxEncryptedRepository::open(target_config).await.unwrap();
        assert_eq!(target_repository.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(target_repository.anchor(), target_anchor);
        assert_eq!(
            target_repository
                .contract_model()
                .unwrap()
                .identity_state()
                .unwrap()
                .manifest_generation(),
            successor_manifest.generation()
        );
        let restored_target = restore_identity_manifest(
            target_repository.contract_model().unwrap(),
            target_repository.anchor().as_store_anchor(),
            &target_keys,
        )
        .unwrap();
        assert_eq!(restored_target.manifest(), &successor_manifest);
        let target_record = target_repository
            .contract_model()
            .unwrap()
            .encrypted_content(content_handle)
            .unwrap();
        assert_ne!(
            target_record.sealed_content(),
            source_record.sealed_content()
        );
        assert_ne!(
            target_record.wrapped_content_key(),
            source_record.wrapped_content_key()
        );

        let commitment = DeleteOwnedContentCapabilityCommitment::from_bytes([235; 32]).unwrap();
        let delete_event =
            signed_delete(&source, &source.manifest, &history_event, 236, commitment);
        let delete_request = OwnedDeleteEvidenceRequestV1::new(
            source_repository.anchor().as_store_anchor(),
            &source.manifest,
            &source.manifest,
            &history_event,
            content_handle,
            1_050,
            &delete_event,
            commitment,
            &source_keys,
        )
        .unwrap();
        let erased = apply_owned_delete_native(&mut source_repository, &delete_request)
            .await
            .unwrap();
        assert_eq!(erased.deletion_state(), DeletionState::LocalErased);
        assert!(!erased.may_report_local_durable());
        let delete_capability = erased.carrier_delete_capability();
        let erased_anchor = source_repository.anchor();
        drop(source_repository);

        let mut source_repository = LinuxEncryptedRepository::open(source_config).await.unwrap();
        assert_eq!(source_repository.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(source_repository.anchor(), erased_anchor);
        assert!(
            !source_repository
                .contract_model()
                .unwrap()
                .has_content_material(content_handle)
        );
        assert!(
            source_repository
                .contract_model()
                .unwrap()
                .has_tombstone(content_handle)
        );
        let duplicate_request = OwnedDeleteEvidenceRequestV1::new(
            source_repository.anchor().as_store_anchor(),
            &source.manifest,
            &source.manifest,
            &history_event,
            content_handle,
            1_050,
            &delete_event,
            commitment,
            &source_keys,
        )
        .unwrap();
        let duplicate = apply_owned_delete_native(&mut source_repository, &duplicate_request)
            .await
            .unwrap();
        assert_eq!(
            duplicate.disposition(),
            EvidenceEffectDisposition::Duplicate
        );
        assert_eq!(duplicate.carrier_delete_capability(), delete_capability);
        assert_eq!(duplicate.deletion_state(), DeletionState::LocalErased);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn selected_history_is_one_use_freshly_encrypted_and_exactly_recoverable() {
        let source = source_fixture();
        let source_keys = storage_keys();
        let target_keys = target_storage_keys();
        let history_event = event(&source, 171, "selected recovery history");
        let content_handle = OpaqueStateHandle::from_opaque_bytes([172; 32]).unwrap();
        let mut source_repository = repository();
        initialize_source_identity(&mut source_repository, &source, &source_keys);
        commit_event_content(
            &mut source_repository,
            &history_event,
            content_handle,
            &source_keys,
        );
        let source_ratchet_handle = OpaqueStateHandle::from_opaque_bytes([175; 32]).unwrap();
        let ratchet_canary = [176; 32];
        let ratchet_transaction = RepositoryTransaction::new_canonical(
            source_repository.profile(),
            source_repository.anchor(),
            vec![RepositoryMutation::AdvanceRatchet(
                RatchetAdvance::new(
                    source_ratchet_handle,
                    0,
                    1,
                    SealedState::from_sealed_bytes(&ratchet_canary).unwrap(),
                )
                .unwrap(),
            )],
        )
        .unwrap();
        source_repository.transact(ratchet_transaction).unwrap();
        let source_record = source_repository
            .encrypted_content(content_handle)
            .unwrap()
            .clone();
        let pending = pending_recovery_fixture(
            &source,
            &source.manifest,
            173,
            174,
            ExpiryBucket::new(1_000).unwrap(),
        );
        let (mismatched_route, _) = RouteKem::gen_keypair();
        assert!(matches!(
            RecoveryTargetDeviceSecretsV1::new(
                &pending.offer.pending_credential,
                RecoveryRecipientSecretV1::generate().unwrap(),
                signing(173),
                Account::new(),
                signing(175),
                mismatched_route,
            ),
            Err(EndpointError::RecoveryOfferRejected)
        ));
        let selection =
            RecoverySelectionV1::new(&[history_event.conversation_id], 500, 600).unwrap();
        let history =
            [
                RecoveryHistoryItemV1::new(&history_event, &source.manifest, content_handle, 550)
                    .unwrap(),
            ];
        let request = RecoveryExportRequestV1::new(
            source_repository.anchor(),
            ExpiryBucket::new(900).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &selection,
            &history,
            &[],
            &source_keys,
        );
        let mut forked_source_repository = source_repository.clone();
        let first = prepare_recovery_export(&mut source_repository, &request, |statement| {
            source.authorization.sign(statement).to_bytes()
        })
        .unwrap();
        let conflicting_transfer =
            prepare_recovery_export(&mut forked_source_repository, &request, |statement| {
                source.authorization.sign(statement).to_bytes()
            })
            .unwrap();
        assert_ne!(
            conflicting_transfer.transfer().as_bytes(),
            first.transfer().as_bytes()
        );
        assert_eq!(first.disposition(), EvidenceEffectDisposition::Applied);
        assert!(!first.may_report_local_durable());
        assert_eq!(
            source_repository
                .identity_state()
                .unwrap()
                .manifest_generation(),
            first.successor_manifest().generation()
        );
        validate_installed_identity_state(
            &source_repository,
            first.successor_manifest(),
            Some(&source.manifest),
            source.device_id,
            &source_keys,
        )
        .unwrap();
        let source_identity = source_repository.identity_state().unwrap();
        assert_eq!(
            sealed_value_nonce(source_identity.sealed_device_secrets()).unwrap(),
            source_identity.device_secrets_nonce()
        );
        let source_device_aad = device_secrets_aad(
            source_identity.identity_commitment(),
            source_identity.local_device_commitment(),
            source_identity.manifest_generation(),
            source_identity.manifest_digest(),
            source_identity.predecessor_digest(),
        );
        assert_eq!(
            aead_open(
                source_keys.ratchet,
                source_identity.sealed_device_secrets().as_bytes(),
                &source_device_aad,
            )
            .unwrap(),
            b"source-device-secret-bundle-installed-before-recovery"
        );
        let restored_source =
            restore_identity_manifest(&source_repository, source_repository.anchor(), &source_keys)
                .unwrap();
        assert_eq!(restored_source.manifest(), first.successor_manifest());
        assert_eq!(restored_source.local_device(), source.device_id);
        assert!(
            !first
                .successor_manifest()
                .device(pending.offer.pending_device())
                .unwrap()
                .is_recovery_capable()
        );
        let exact = first.transfer().as_bytes().to_vec();
        let retry_request = RecoveryExportRequestV1::new(
            source_repository.anchor(),
            ExpiryBucket::new(900).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &selection,
            &history,
            &[],
            &source_keys,
        );
        let retry = prepare_recovery_export(&mut source_repository, &retry_request, |statement| {
            source.authorization.sign(statement).to_bytes()
        })
        .unwrap();
        assert_eq!(retry.disposition(), EvidenceEffectDisposition::Duplicate);
        assert_eq!(retry.transfer().as_bytes(), exact);

        let plaintext =
            open_recovery_transfer(&pending.target_secrets.recipient, first.transfer()).unwrap();
        assert!(plaintext.starts_with(RECOVERY_PAYLOAD_MAGIC));
        assert!(!plaintext.windows(16).any(|window| window == [31; 16]));
        assert!(
            !plaintext
                .windows(ratchet_canary.len())
                .any(|window| window == ratchet_canary)
        );

        let mut target_repository = RepositoryContractModel::new(
            RepositoryProfile::new(1, 1).unwrap(),
            StoreGeneration::new(1).unwrap(),
            WriterEpoch::from_opaque_bytes([181; 16]).unwrap(),
            AuthenticatedStoreTip::from_opaque_bytes([182; 32]).unwrap(),
        );
        let target_anchor = target_repository.anchor();
        let imported = import_recovery_transfer(
            &mut target_repository,
            target_anchor,
            ExpiryBucket::new(900).unwrap(),
            &source.manifest,
            first.successor_manifest(),
            &pending.offer,
            &pending.target_secrets,
            first.transfer(),
            &target_keys,
        )
        .unwrap();
        assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
        assert_eq!(imported.imported_live_items(), 1);
        assert_eq!(imported.imported_tombstones(), 0);
        assert_eq!(
            target_repository
                .identity_state()
                .unwrap()
                .manifest_generation(),
            first.successor_manifest().generation()
        );
        validate_installed_target_identity_state(
            &target_repository,
            &source.manifest,
            first.successor_manifest(),
            &pending.offer,
            &pending.target_secrets,
            first.transfer().claim(),
            target_repository
                .recovery_import_digest(first.transfer().claim())
                .unwrap(),
            &target_keys,
        )
        .unwrap();
        let restored_target =
            restore_identity_manifest(&target_repository, target_repository.anchor(), &target_keys)
                .unwrap();
        assert_eq!(restored_target.manifest(), first.successor_manifest());
        assert_eq!(
            restored_target.local_device(),
            pending.offer.pending_device()
        );
        assert!(matches!(
            restore_identity_manifest(&target_repository, target_repository.anchor(), &source_keys,),
            Err(EndpointError::InvalidSessionState)
        ));
        assert_eq!(
            target_repository.ratchet_version(source_ratchet_handle),
            None
        );
        let target_record = target_repository.encrypted_content(content_handle).unwrap();
        assert_ne!(
            target_record.sealed_content(),
            source_record.sealed_content()
        );
        assert_ne!(
            target_record.wrapped_content_key(),
            source_record.wrapped_content_key()
        );
        let duplicate_anchor = target_repository.anchor();
        let duplicate = import_recovery_transfer(
            &mut target_repository,
            duplicate_anchor,
            ExpiryBucket::new(900).unwrap(),
            &source.manifest,
            first.successor_manifest(),
            &pending.offer,
            &pending.target_secrets,
            first.transfer(),
            &target_keys,
        )
        .unwrap();
        assert_eq!(
            duplicate.disposition(),
            EvidenceEffectDisposition::Duplicate
        );
        let conflicting_anchor = target_repository.anchor();
        assert!(matches!(
            import_recovery_transfer(
                &mut target_repository,
                conflicting_anchor,
                ExpiryBucket::new(900).unwrap(),
                &source.manifest,
                conflicting_transfer.successor_manifest(),
                &pending.offer,
                &pending.target_secrets,
                conflicting_transfer.transfer(),
                &target_keys,
            ),
            Err(EndpointError::RecoveryTransferRejected)
        ));

        let second_event = event(&source, 177, "different selection cannot reuse challenge");
        let second_handle = OpaqueStateHandle::from_opaque_bytes([178; 32]).unwrap();
        commit_event_content(
            &mut source_repository,
            &second_event,
            second_handle,
            &source_keys,
        );
        let changed_history = [
            RecoveryHistoryItemV1::new(&history_event, &source.manifest, content_handle, 550)
                .unwrap(),
            RecoveryHistoryItemV1::new(&second_event, &source.manifest, second_handle, 551)
                .unwrap(),
        ];
        let reused_offer = RecoveryExportRequestV1::new(
            source_repository.anchor(),
            ExpiryBucket::new(900).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &selection,
            &changed_history,
            &[],
            &source_keys,
        );
        assert!(matches!(
            prepare_recovery_export(&mut source_repository, &reused_offer, |statement| {
                source.authorization.sign(statement).to_bytes()
            }),
            Err(EndpointError::RecoveryChallengeUsed)
        ));

        let mut tampered = first.transfer().clone();
        tampered.ciphertext[0] ^= 1;
        assert_eq!(
            import_recovery_transfer(
                &mut RepositoryContractModel::new(
                    RepositoryProfile::new(1, 1).unwrap(),
                    StoreGeneration::new(1).unwrap(),
                    WriterEpoch::from_opaque_bytes([183; 16]).unwrap(),
                    AuthenticatedStoreTip::from_opaque_bytes([184; 32]).unwrap(),
                ),
                StoreAnchor::new(
                    StoreGeneration::new(1).unwrap(),
                    WriterEpoch::from_opaque_bytes([183; 16]).unwrap(),
                    AuthenticatedStoreTip::from_opaque_bytes([184; 32]).unwrap(),
                ),
                ExpiryBucket::new(900).unwrap(),
                &source.manifest,
                first.successor_manifest(),
                &pending.offer,
                &pending.target_secrets,
                &tampered,
                &target_keys,
            ),
            Err(EndpointError::RecoveryTransferRejected)
        );
    }

    #[test]
    fn recovery_export_requires_preinstalled_durable_identity_state() {
        let source = source_fixture();
        let source_keys = storage_keys();
        let history_event = event(&source, 225, "identity state must precede recovery");
        let content_handle = OpaqueStateHandle::from_opaque_bytes([226; 32]).unwrap();
        let mut source_repository = repository();
        commit_event_content(
            &mut source_repository,
            &history_event,
            content_handle,
            &source_keys,
        );
        let pending = pending_recovery_fixture(
            &source,
            &source.manifest,
            227,
            228,
            ExpiryBucket::new(1_000).unwrap(),
        );
        let selection =
            RecoverySelectionV1::new(&[history_event.conversation_id], 500, 600).unwrap();
        let history =
            [
                RecoveryHistoryItemV1::new(&history_event, &source.manifest, content_handle, 550)
                    .unwrap(),
            ];
        let retained_anchor = source_repository.anchor();
        let request = RecoveryExportRequestV1::new(
            retained_anchor,
            ExpiryBucket::new(900).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &selection,
            &history,
            &[],
            &source_keys,
        );
        assert!(matches!(
            prepare_recovery_export(&mut source_repository, &request, |statement| {
                source.authorization.sign(statement).to_bytes()
            }),
            Err(EndpointError::RepositoryCommitFailure)
        ));
        assert_eq!(source_repository.anchor(), retained_anchor);
        assert!(source_repository.identity_state().is_none());
        assert!(!source_repository.has_recovery_export(recovery_claim(&pending.offer).unwrap()));
    }

    #[test]
    fn restored_identity_rejects_nonce_metadata_that_differs_from_ciphertext() {
        let source = source_fixture();
        let keys = storage_keys();
        let mut repository = repository();
        let (sealed_manifest, actual_manifest_nonce, manifest_digest) =
            seal_identity_manifest(&source.manifest, None, source.device_id, &keys).unwrap();
        let identity = identity_commitment(source.manifest.identity_root()).unwrap();
        let device = device_commitment(source.device_id).unwrap();
        let device_secrets_nonce = state_aead_nonce().unwrap();
        let device_aad = device_secrets_aad(
            identity,
            device,
            source.manifest.generation(),
            manifest_digest,
            None,
        );
        let sealed_device_secrets = sealed_state(
            &aead_seal(
                keys.ratchet,
                device_secrets_nonce.as_bytes(),
                b"nonce-metadata-regression",
                &device_aad,
            )
            .unwrap(),
        )
        .unwrap();
        let mut reported_manifest_nonce = StateAeadNonce::from_opaque_bytes([0xe1; 12]).unwrap();
        if reported_manifest_nonce == actual_manifest_nonce
            || reported_manifest_nonce == device_secrets_nonce
        {
            reported_manifest_nonce = StateAeadNonce::from_opaque_bytes([0xe2; 12]).unwrap();
        }
        let identity_state = IdentityStateRecord::new(
            identity,
            device,
            source.manifest.generation(),
            manifest_digest,
            None,
            sealed_manifest,
            sealed_device_secrets,
            reported_manifest_nonce,
            device_secrets_nonce,
        )
        .unwrap();
        repository
            .transact(
                RepositoryTransaction::new_canonical(
                    repository.profile(),
                    repository.anchor(),
                    vec![
                        RepositoryMutation::ClaimStateAeadNonce(reported_manifest_nonce),
                        RepositoryMutation::ClaimStateAeadNonce(device_secrets_nonce),
                        RepositoryMutation::InitializeIdentityState(identity_state),
                    ],
                )
                .unwrap(),
            )
            .unwrap();
        assert!(matches!(
            restore_identity_manifest(&repository, repository.anchor(), &keys),
            Err(EndpointError::RepositoryCommitFailure)
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn owned_delete_is_authorized_idempotent_and_tombstones_transfer() {
        let source = source_fixture();
        let source_keys = storage_keys();
        let target_keys = second_target_storage_keys();
        let history_event = event(&source, 191, "delete without an arbitrary age limit");
        let content_handle = OpaqueStateHandle::from_opaque_bytes([192; 32]).unwrap();
        let mut source_repository = repository();
        initialize_source_identity(&mut source_repository, &source, &source_keys);
        commit_recoverable_event_content(
            &mut source_repository,
            &history_event,
            content_handle,
            1_500,
            &source_keys,
        );
        let canonical_history_event = encode_dm_text_event(&history_event);
        let history_event_digest: [u8; 32] = Sha256::digest(&canonical_history_event).into();
        let live_catalog = source_repository
            .recovery_catalog_record(content_handle)
            .expect("recoverable content and catalog commit atomically")
            .clone();
        assert!(matches!(
            open_registered_catalog_record(&live_catalog, &source_keys).unwrap(),
            OpenedRegisteredCatalog::Live {
                target,
                timestamp_bucket: 1_500,
                event_digest,
            } if target == content_handle && event_digest == history_event_digest
        ));
        let live_wrapping_nonce = source_repository
            .recovered_object_state_nonce(content_handle)
            .expect("recoverable content retains its wrapping nonce");
        let commitment = DeleteOwnedContentCapabilityCommitment::from_bytes([193; 32]).unwrap();
        let delete_event =
            signed_delete(&source, &source.manifest, &history_event, 194, commitment);
        let current = source_repository.anchor();
        let stale = StoreAnchor::new(
            current.generation(),
            current.writer_epoch(),
            AuthenticatedStoreTip::from_opaque_bytes([0xd1; 32]).unwrap(),
        );
        let stale_request = OwnedDeleteEvidenceRequestV1::new(
            stale,
            &source.manifest,
            &source.manifest,
            &history_event,
            content_handle,
            1_500,
            &delete_event,
            commitment,
            &source_keys,
        )
        .unwrap();
        assert_eq!(
            apply_owned_delete(&mut source_repository, &stale_request),
            Err(EndpointError::RepositoryCommitFailure)
        );
        assert_eq!(source_repository.anchor(), current);
        assert!(source_repository.has_content_material(content_handle));
        assert!(!source_repository.has_tombstone(content_handle));
        assert_eq!(
            source_repository.recovery_catalog_record(content_handle),
            Some(&live_catalog)
        );
        let request = OwnedDeleteEvidenceRequestV1::new(
            source_repository.anchor(),
            &source.manifest,
            &source.manifest,
            &history_event,
            content_handle,
            1_500,
            &delete_event,
            commitment,
            &source_keys,
        )
        .unwrap();
        let erased = apply_owned_delete(&mut source_repository, &request).unwrap();
        assert_eq!(erased.disposition(), EvidenceEffectDisposition::Applied);
        assert!(!erased.may_report_local_durable());
        assert!(!source_repository.has_content_material(content_handle));
        assert!(source_repository.has_tombstone(content_handle));
        let tombstone_catalog = source_repository
            .recovery_catalog_record(content_handle)
            .expect("delete atomically replaces the live catalog projection");
        assert_ne!(tombstone_catalog, &live_catalog);
        assert!(matches!(
            open_registered_catalog_record(tombstone_catalog, &source_keys).unwrap(),
            OpenedRegisteredCatalog::Tombstone { target } if target == content_handle
        ));
        let catalog_plaintext = aead_open(
            source_keys.ratchet,
            tombstone_catalog.sealed_metadata().as_bytes(),
            &registered_catalog_aad(content_handle),
        )
        .unwrap();
        assert_eq!(
            catalog_plaintext,
            encode_registered_catalog_tombstone(content_handle)
        );
        assert_ne!(
            source_repository
                .recovered_object_state_nonce(content_handle)
                .expect("replacement tombstone retains a fresh object-state nonce"),
            live_wrapping_nonce
        );
        assert!(source_repository.recovery_catalog_is_complete());
        let exact_capability = erased.carrier_delete_capability();
        let duplicate_request = OwnedDeleteEvidenceRequestV1::new(
            source_repository.anchor(),
            &source.manifest,
            &source.manifest,
            &history_event,
            content_handle,
            1_500,
            &delete_event,
            commitment,
            &source_keys,
        )
        .unwrap();
        let duplicate = apply_owned_delete(&mut source_repository, &duplicate_request).unwrap();
        assert_eq!(
            duplicate.disposition(),
            EvidenceEffectDisposition::Duplicate
        );
        assert_eq!(duplicate.carrier_delete_capability(), exact_capability);

        let conflicting_delete =
            signed_delete(&source, &source.manifest, &history_event, 201, commitment);
        let conflicting_request = OwnedDeleteEvidenceRequestV1::new(
            source_repository.anchor(),
            &source.manifest,
            &source.manifest,
            &history_event,
            content_handle,
            1_500,
            &conflicting_delete,
            commitment,
            &source_keys,
        )
        .unwrap();
        assert!(matches!(
            apply_owned_delete(&mut source_repository, &conflicting_request),
            Err(EndpointError::DeleteTargetRejected)
        ));

        let pending = pending_recovery_fixture(
            &source,
            &source.manifest,
            195,
            196,
            ExpiryBucket::new(2_000).unwrap(),
        );
        let selection =
            RecoverySelectionV1::new(&[history_event.conversation_id], 1, u64::MAX).unwrap();
        let wrong_timestamp = [RecoveryTombstoneItemV1::new(
            history_event.conversation_id,
            history_event.event_id,
            content_handle,
            1_499,
        )
        .unwrap()];
        let wrong_timestamp_request = RecoveryExportRequestV1::new(
            source_repository.anchor(),
            ExpiryBucket::new(1_000).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &selection,
            &[],
            &wrong_timestamp,
            &source_keys,
        );
        assert!(matches!(
            prepare_recovery_export(
                &mut source_repository,
                &wrong_timestamp_request,
                |statement| source.authorization.sign(statement).to_bytes(),
            ),
            Err(EndpointError::RecoveryTransferRejected)
        ));
        let tombstones = [RecoveryTombstoneItemV1::new(
            history_event.conversation_id,
            history_event.event_id,
            content_handle,
            1_500,
        )
        .unwrap()];
        let export_request = RecoveryExportRequestV1::new(
            source_repository.anchor(),
            ExpiryBucket::new(1_000).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &selection,
            &[],
            &tombstones,
            &source_keys,
        );
        let transfer =
            prepare_recovery_export(&mut source_repository, &export_request, |statement| {
                source.authorization.sign(statement).to_bytes()
            })
            .unwrap();
        let mut target_repository = RepositoryContractModel::new(
            RepositoryProfile::new(1, 1).unwrap(),
            StoreGeneration::new(1).unwrap(),
            WriterEpoch::from_opaque_bytes([197; 16]).unwrap(),
            AuthenticatedStoreTip::from_opaque_bytes([198; 32]).unwrap(),
        );
        let target_anchor = target_repository.anchor();
        let imported = import_recovery_transfer(
            &mut target_repository,
            target_anchor,
            ExpiryBucket::new(1_000).unwrap(),
            &source.manifest,
            transfer.successor_manifest(),
            &pending.offer,
            &pending.target_secrets,
            transfer.transfer(),
            &target_keys,
        )
        .unwrap();
        assert_eq!(imported.imported_live_items(), 0);
        assert_eq!(imported.imported_tombstones(), 1);
        assert!(target_repository.has_tombstone(content_handle));
        let resurrection = RepositoryTransaction::new_canonical(
            target_repository.profile(),
            target_repository.anchor(),
            vec![RepositoryMutation::PutEncryptedContent(
                EncryptedContentRecord::new(
                    content_handle,
                    SealedState::from_sealed_bytes(&[199; 32]).unwrap(),
                    SealedState::from_sealed_bytes(&[200; 32]).unwrap(),
                ),
            )],
        )
        .unwrap();
        assert_eq!(
            target_repository.transact(resurrection),
            Err(RepositoryError::ResurrectionRejected)
        );
    }

    #[test]
    fn recovery_offer_expiry_selection_and_authorization_fail_closed() {
        let source = source_fixture();
        let source_keys = storage_keys();
        let history_event = event(&source, 211, "bounded recovery");
        let content_handle = OpaqueStateHandle::from_opaque_bytes([212; 32]).unwrap();
        let mut source_repository = repository();
        initialize_source_identity(&mut source_repository, &source, &source_keys);
        commit_event_content(
            &mut source_repository,
            &history_event,
            content_handle,
            &source_keys,
        );
        let pending = pending_recovery_fixture(
            &source,
            &source.manifest,
            213,
            214,
            ExpiryBucket::new(1_000).unwrap(),
        );
        let selection =
            RecoverySelectionV1::new(&[history_event.conversation_id], 500, 600).unwrap();
        let history =
            [
                RecoveryHistoryItemV1::new(&history_event, &source.manifest, content_handle, 550)
                    .unwrap(),
            ];
        let expired = RecoveryExportRequestV1::new(
            source_repository.anchor(),
            ExpiryBucket::new(1_000).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &selection,
            &history,
            &[],
            &source_keys,
        );
        assert!(matches!(
            prepare_recovery_export(&mut source_repository, &expired, |statement| {
                source.authorization.sign(statement).to_bytes()
            }),
            Err(EndpointError::RecoveryOfferRejected)
        ));

        let out_of_range =
            RecoverySelectionV1::new(&[history_event.conversation_id], 700, 800).unwrap();
        let empty = RecoveryExportRequestV1::new(
            source_repository.anchor(),
            ExpiryBucket::new(900).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &out_of_range,
            &history,
            &[],
            &source_keys,
        );
        assert!(matches!(
            prepare_recovery_export(&mut source_repository, &empty, |statement| {
                source.authorization.sign(statement).to_bytes()
            }),
            Err(EndpointError::RecoveryBounds)
        ));

        let valid = RecoveryExportRequestV1::new(
            source_repository.anchor(),
            ExpiryBucket::new(900).unwrap(),
            &source.manifest,
            &pending.transition,
            &pending.offer,
            &selection,
            &history,
            &[],
            &source_keys,
        );
        assert!(matches!(
            prepare_recovery_export(&mut source_repository, &valid, |_| [1; 64]),
            Err(EndpointError::RecoveryOfferRejected)
        ));
        assert!(!source_repository.has_recovery_export(recovery_claim(&pending.offer).unwrap()));
    }
}

#[cfg(test)]
#[path = "recovery_legacy_hpke_interop.rs"]
mod recovery_legacy_hpke_interop;
