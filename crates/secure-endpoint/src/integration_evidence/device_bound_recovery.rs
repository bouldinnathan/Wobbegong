//! Separate strong-history recovery engine. No legacy history/HPKE fallback.
//! Public evidence APIs do not enable production, product unlock or `LocalDurable`.

use super::super::device_bound_history::{
    open_identity_history_record_v2, open_pinned_history_record_v2,
    seal_identity_history_record_v2, seal_pinned_history_record_v2_for_import,
};
use super::{
    BTreeSet, CanonicalRegisteredRecoveryOfferV1, CanonicalRegisteredRecoverySelectionV1,
    ContractCommit, ConversationId, Debug, Deserializable, DeviceId, DeviceManifest, Digest,
    DmTextEventV1, EndpointError, EventId, EvidenceDecoder, EvidenceEffectDisposition,
    EvidenceStorageKeys, Formatter, IdentityRoot, IdentityStateRecord, KemTrait, OpModeR, OpModeS,
    OpaqueStateHandle, OpenedRegisteredCatalog, PreparedRegisteredRecoveryImport,
    RecoveryExportHistoryAdvance, RecoveryExportHistoryRecord, RecoveryImportBatch,
    RecoveryImportHistoryInstall, RecoveryRecipientSecretV1, RecoveryWireDecodeLimits,
    RegisteredRecoveryImportCommit, RegisteredRecoveryLiveItemV1, RegisteredRecoveryPayloadItemV1,
    RegisteredRecoveryTombstoneItemV1, RegisteredTargetSecrets, RepositoryContractModel,
    RepositoryMutation, RepositoryTransaction, RouteAead, RouteKdf, RouteKem, SealedState,
    Serializable, Sha256, Signer, StateAeadNonce, StoreAnchor, TransitionAction, Zeroizing,
    aead_open, aead_seal, authenticated_manifest_digest, decode_dm_text_event, device_commitment,
    device_secrets_aad, encode_registered_catalog_live, encode_registered_catalog_tombstone,
    history_digest_handle, identity_commitment, manifest_hash_handle, map_repository_error,
    open_content_for_recovery_digest, open_content_for_transfer, open_registered_catalog_record,
    open_registered_target_secrets, open_tombstone, prepare_successor_identity_state, push_u32_len,
    put_registered_catalog_record, random_nonzero, recovery_claim_v1, registered_claim_handle,
    registered_selection_includes, seal_content_with_capability, seal_identity_manifest,
    seal_registered_catalog_record_for_batch, seal_tombstone, sealed_state, sealed_value_nonce,
    single_shot_open, single_shot_seal, state_aead_nonce, validate_historical_dm,
    validate_recovery_authorizer, verify_pending_device_authorization,
};
pub use crate::device_recovery_review::{
    RegisteredRecoveryReviewV2, review_registered_recovery_v2,
};
#[cfg(feature = "native-linux-integration-evidence")]
use wobbegong_secure_identity::SafetyCode;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceTransitionV3, VerifiedContact, apply_device_transition_v3,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, encode_identity_history_v2,
};
use wobbegong_secure_recovery_wire::device_bound::{
    CanonicalRecoveryPayloadV2 as CanonicalRegisteredRecoveryPayloadV2,
    CanonicalRecoveryTransferChunkV2 as CanonicalRegisteredRecoveryTransferChunkV2,
    MAX_RECOVERY_CHUNKS_V2, MAX_RECOVERY_CONTACT_HISTORIES_V2, MAX_RECOVERY_PAYLOAD_ITEMS_V2,
    MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2, RecoveryPayloadV2 as RegisteredRecoveryPayloadV2,
    RecoveryTransferChunkHeaderV2, RecoveryTransferChunkV2, chunk_range_v2,
    decode_canonical_recovery_payload_v2, decode_canonical_recovery_transfer_chunk_v2,
    encode_recovery_payload_v2, encode_recovery_transfer_chunk_v2, recovery_chunk_count_v2,
    recovery_hpke_aad_v2, recovery_hpke_info_v2, recovery_payload_authorization_statement_v2,
};

const REGISTERED_RECOVERY_TRANSFER_SET_MAGIC: &[u8; 8] = b"WBGRS002";
/// Maximum size of one file containing a sealed V2 transfer.
pub const MAX_RECOVERY_TRANSFER_FILE_BYTES_V2: usize = REGISTERED_RECOVERY_TRANSFER_SET_MAGIC.len()
    + 1
    + MAX_RECOVERY_CHUNKS_V2 * (4 + MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2);
const REGISTERED_RECOVERY_TRANSFER_SET_AAD_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.recovery-v2.transfer-set\0";
const REGISTERED_RECOVERY_INSTALLED_DEVICE_MAGIC: &[u8; 8] = b"WBGKEY03";
const REGISTERED_RECOVERY_INSTALL_AUTH_DOMAIN: &[u8] =
    b"wobbegong.secure-v1.recovery-v2.install-authorization\0";

/// Information the replacement device can display before confirming an account.
///
/// The offered account authenticated the transfer. The user still needs to
/// verify that this is the account they intend to recover through a trusted
/// channel. This value grants no import or unlock authority.
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
pub struct RegisteredRecoveryTargetReviewV2 {
    identity_root: IdentityRoot,
    source_device: DeviceId,
    target_device: DeviceId,
    live_items: usize,
    transfer_set_digest: OpaqueStateHandle,
}

#[cfg(any(test, feature = "native-linux-integration-evidence"))]
impl RegisteredRecoveryTargetReviewV2 {
    /// Candidate account root for comparison with the trusted source.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.identity_root
    }

    /// Device that signed the offered transfer.
    #[must_use]
    pub const fn source_device(&self) -> DeviceId {
        self.source_device
    }

    /// Replacement device identified in the pending local offer.
    #[must_use]
    pub const fn target_device(&self) -> DeviceId {
        self.target_device
    }

    /// Count of live messages in the authenticated transfer.
    #[must_use]
    pub const fn live_items(&self) -> usize {
        self.live_items
    }

    pub(in crate::integration_evidence) fn verify_confirmation(
        &self,
        account: VerifiedContact,
        exact_chunks: &[Vec<u8>],
    ) -> Result<(), EndpointError> {
        if account.identity_root() != self.identity_root {
            return Err(EndpointError::AuthorizationRejected);
        }
        self.verify_exact_transfer(exact_chunks)
    }

    #[cfg(feature = "native-linux-integration-evidence")]
    pub(in crate::integration_evidence) fn verify_compared_account_code(
        &self,
        code: SafetyCode,
        exact_chunks: &[Vec<u8>],
    ) -> Result<IdentityRoot, EndpointError> {
        if self.identity_root.safety_code() != code {
            return Err(EndpointError::AuthorizationRejected);
        }
        self.verify_exact_transfer(exact_chunks)?;
        Ok(self.identity_root)
    }

    fn verify_exact_transfer(&self, exact_chunks: &[Vec<u8>]) -> Result<(), EndpointError> {
        let transfer_set = encode_registered_raw_transfer_set(exact_chunks)?;
        if history_digest_handle(&transfer_set)? != self.transfer_set_digest {
            return Err(EndpointError::RecoveryTransferRejected);
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "native-linux-integration-evidence"))]
impl Debug for RegisteredRecoveryTargetReviewV2 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegisteredRecoveryTargetReviewV2")
            .field("live_items", &self.live_items)
            .finish_non_exhaustive()
    }
}

#[path = "recovered_device.rs"]
mod recovered_device;
pub use recovered_device::*;
#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) use recovered_device::{
    install_native_ack_for_test, install_native_carrier_for_test, install_native_contact_for_test,
    install_native_incoming_for_test, install_native_prekey_for_test,
    install_native_route_for_test, prepare_native_carrier_for_test,
    prepare_native_contact_for_test, prepare_native_incoming_ack_for_test,
    prepare_native_incoming_for_test, prepare_native_prekey_for_test,
    prepare_native_received_ack_for_test, prepare_native_restored_ack_for_test,
    prepare_native_route_for_test, prepare_native_route_issuance_for_test,
};

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) use recovered_device::install_native_projection_for_test;

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
pub(in crate::integration_evidence) use recovered_device::prepare_native_carrier_file_for_test;

#[cfg(feature = "native-linux-integration-evidence")]
#[path = "native_recovery.rs"]
mod native_recovery;
#[cfg(feature = "native-linux-integration-evidence")]
pub use native_recovery::*;

#[cfg(feature = "native-linux-integration-evidence")]
#[path = "native_recovery_import_admission.rs"]
pub(in crate::integration_evidence) mod native_import_admission;

fn append_recovery_versions(output: &mut Vec<u8>) {
    for value in [28_u16, 7, 27, 7, 26, 6] {
        output.extend_from_slice(&value.to_be_bytes());
    }
}

fn encode_strong_history(
    genesis: &DeviceManifest,
    transitions: &[DeviceTransitionV3],
) -> Result<CanonicalIdentityHistoryV2, EndpointError> {
    let genesis = DeviceBoundManifestV1::from_genesis(genesis)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    encode_identity_history_v2(&genesis, transitions)
        .map_err(|_| EndpointError::RecoveryTransferRejected)
}

/// Exact schema-28 chunks and strong successor after an atomic evidence export.
pub struct RegisteredRecoveryExportCommitV2 {
    contract_commit: Option<ContractCommit>,
    disposition: EvidenceEffectDisposition,
    chunks: Vec<CanonicalRegisteredRecoveryTransferChunkV2>,
    successor_history: CanonicalIdentityHistoryV2,
}

impl RegisteredRecoveryExportCommitV2 {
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

    /// Borrows the exact immutable canonical schema-28 chunk set.
    #[must_use]
    pub fn chunks(&self) -> &[CanonicalRegisteredRecoveryTransferChunkV2] {
        &self.chunks
    }

    /// Encodes the exact sealed chunks as a single transfer file.
    ///
    /// # Errors
    /// Rejects a chunk set outside the V2 bounds.
    pub fn encode_transfer_file(&self) -> Result<Vec<u8>, EndpointError> {
        encode_registered_transfer_set(&self.chunks)
    }

    /// Borrows the full authenticated history including target enrollment.
    #[must_use]
    pub const fn successor_history(&self) -> &CanonicalIdentityHistoryV2 {
        &self.successor_history
    }

    /// Evidence results never make a product durability claim.
    #[must_use]
    pub const fn may_report_local_durable(&self) -> bool {
        false
    }
}

impl Debug for RegisteredRecoveryExportCommitV2 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegisteredRecoveryExportCommitV2")
            .field("contract_commit", &self.contract_commit)
            .field("disposition", &self.disposition)
            .field("chunk_count", &self.chunks.len())
            .field("successor_history", &"[REDACTED]")
            .field("may_report_local_durable", &false)
            .finish()
    }
}

/// Catalogs existing content after verifying its DM against strong author history.
///
/// # Errors
/// Rejects stale anchors, legacy/absent histories, invalid DM/content or commit failure.
pub fn retain_recovery_live_item_v2(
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

/// Catalogs an existing tombstone under the recovering account's strong history.
///
/// # Errors
/// Rejects stale anchors, legacy/absent author history, altered tombstones or commit failure.
pub fn retain_recovery_tombstone_item_v2(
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
    let own_history = open_identity_history_record_v2(repository, keys)?;
    if opened.author_identity != own_history.current_manifest().manifest().identity_root() {
        let commitment = identity_commitment(opened.author_identity)?;
        let record = repository
            .pinned_contact_history(commitment)
            .ok_or(EndpointError::AuthorizationRejected)?;
        let contact_history = open_pinned_history_record_v2(repository, record, keys)?;
        validate_recovery_author_history_membership(
            &own_history,
            &[contact_history],
            opened.author_identity,
        )?;
    }
    let metadata = encode_registered_catalog_tombstone(target);
    put_registered_catalog_record(repository, expected_anchor, target, &metadata, keys)
}

fn manifest_at_generation(
    history: &CanonicalIdentityHistoryV2,
    generation: u64,
) -> Result<DeviceManifest, EndpointError> {
    if generation == 0 || generation > history.current_manifest().manifest().generation() {
        return Err(EndpointError::AuthorizationRejected);
    }
    let mut current = DeviceBoundManifestV1::from_genesis(history.genesis_manifest())
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    for transition in history.transitions() {
        if current.manifest().generation() == generation {
            break;
        }
        current = apply_device_transition_v3(&current, transition)
            .map_err(|_| EndpointError::AuthorizationRejected)?;
    }
    if current.manifest().generation() != generation {
        return Err(EndpointError::AuthorizationRejected);
    }
    Ok(current.manifest().clone())
}

fn validate_recovery_dm_against_histories(
    own_history: &CanonicalIdentityHistoryV2,
    contact_histories: &[CanonicalIdentityHistoryV2],
    event: &DmTextEventV1,
) -> Result<(), EndpointError> {
    let history =
        if event.author_identity == own_history.current_manifest().manifest().identity_root() {
            own_history
        } else {
            contact_histories
                .iter()
                .find(|history| {
                    history.current_manifest().manifest().identity_root() == event.author_identity
                })
                .ok_or(EndpointError::AuthorizationRejected)?
        };
    let manifest = manifest_at_generation(history, event.author_manifest_generation)?;
    validate_historical_dm(&manifest, event)
}

fn validate_recovery_author_history_membership(
    own_history: &CanonicalIdentityHistoryV2,
    contact_histories: &[CanonicalIdentityHistoryV2],
    author_identity: IdentityRoot,
) -> Result<(), EndpointError> {
    if author_identity == own_history.current_manifest().manifest().identity_root()
        || contact_histories
            .iter()
            .any(|history| history.current_manifest().manifest().identity_root() == author_identity)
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
    let own = open_identity_history_record_v2(repository, keys)?;
    let contacts = repository
        .pinned_contact_histories()
        .map(|record| open_pinned_history_record_v2(repository, record, keys))
        .collect::<Result<Vec<_>, _>>()?;
    validate_recovery_dm_against_histories(&own, &contacts, event)
}

/// Explicit selection, target offer, source device and anchored evidence storage.
pub struct RegisteredRecoveryExportRequestV2<'a> {
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    source_authorizing_device: DeviceId,
    offer: &'a CanonicalRegisteredRecoveryOfferV1,
    selection: Option<&'a CanonicalRegisteredRecoverySelectionV1>,
    keys: &'a EvidenceStorageKeys<'a>,
}

impl<'a> RegisteredRecoveryExportRequestV2<'a> {
    /// Groups the target offer, explicit user selection, authority, and store CAS.
    #[must_use]
    pub const fn new(
        expected_anchor: StoreAnchor,
        current_bucket: u64,
        source_authorizing_device: DeviceId,
        offer: &'a CanonicalRegisteredRecoveryOfferV1,
        selection: &'a CanonicalRegisteredRecoverySelectionV1,
        keys: &'a EvidenceStorageKeys<'a>,
    ) -> Self {
        Self::with_scope(
            expected_anchor,
            current_bucket,
            source_authorizing_device,
            offer,
            Some(selection),
            keys,
        )
    }

    pub(in crate::integration_evidence) const fn with_scope(
        expected_anchor: StoreAnchor,
        current_bucket: u64,
        source_authorizing_device: DeviceId,
        offer: &'a CanonicalRegisteredRecoveryOfferV1,
        selection: Option<&'a CanonicalRegisteredRecoverySelectionV1>,
        keys: &'a EvidenceStorageKeys<'a>,
    ) -> Self {
        Self {
            expected_anchor,
            current_bucket,
            source_authorizing_device,
            offer,
            selection,
            keys,
        }
    }
}

/// Prepares endpoint-chosen enrollment and payload statements, then commits once.
///
/// Callbacks supply proofs for the exact statements; they cannot replace the
/// offered credential or history. Both are skipped for exact retained retries.
/// This low-level evidence seam does not prove caller custody of installed roles;
/// use the unlocked first-device selected-history workflow for that evidence.
///
/// # Errors
/// Rejects stale anchors, expiry, changed claims/selections, old or forked history,
/// incomplete catalog, unauthorized proofs, malformed state or failed commit.
pub fn prepare_registered_recovery_export_v2<G, F>(
    repository: &mut RepositoryContractModel,
    request: &RegisteredRecoveryExportRequestV2<'_>,
    authorize_enrollment: G,
    authorize_source: F,
) -> Result<RegisteredRecoveryExportCommitV2, EndpointError>
where
    G: FnOnce(&DeviceTransitionV3) -> ([u8; 64], [u8; 64]),
    F: FnOnce(&[u8]) -> [u8; 64],
{
    let prepared = prepare_registered_recovery_export_transaction_v2(
        repository,
        request,
        authorize_enrollment,
        authorize_source,
    )?;
    prepared.apply_to_model(repository)
}

pub(in crate::integration_evidence) struct PreparedRegisteredRecoveryExportV2 {
    disposition: EvidenceEffectDisposition,
    chunks: Vec<CanonicalRegisteredRecoveryTransferChunkV2>,
    successor_history: CanonicalIdentityHistoryV2,
    transaction: Option<RepositoryTransaction>,
}

impl PreparedRegisteredRecoveryExportV2 {
    #[cfg(feature = "native-linux-integration-evidence")]
    pub(in crate::integration_evidence) fn check_native_preparation(
        &self,
    ) -> Result<(), EndpointError> {
        match (self.disposition, &self.transaction) {
            (EvidenceEffectDisposition::Applied, Some(transaction)) => transaction
                .check_backing_limit_v1(crate::integration_evidence::restored_roles::WORKING_BYTES)
                .map_err(|_| EndpointError::RecoveryBounds),
            (EvidenceEffectDisposition::Duplicate, None) => Ok(()),
            _ => Err(EndpointError::RepositoryCommitFailure),
        }
    }

    #[cfg(feature = "native-linux-integration-evidence")]
    pub(in crate::integration_evidence) fn into_native_commit(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<RegisteredRecoveryExportCommitV2, EndpointError> {
        if self.transaction.is_some()
            || !matches!(
                (self.disposition, commit),
                (EvidenceEffectDisposition::Applied, Some(_))
                    | (EvidenceEffectDisposition::Duplicate, None)
            )
        {
            return Err(EndpointError::RepositoryCommitFailure);
        }
        Ok(self.into_commit(commit))
    }

    pub(in crate::integration_evidence) fn take_transaction(
        &mut self,
    ) -> Result<Option<RepositoryTransaction>, EndpointError> {
        match (self.disposition, self.transaction.take()) {
            (EvidenceEffectDisposition::Applied, Some(transaction)) => Ok(Some(transaction)),
            (EvidenceEffectDisposition::Duplicate, None) => Ok(None),
            _ => Err(EndpointError::RepositoryCommitFailure),
        }
    }

    pub(in crate::integration_evidence) fn apply_to_model(
        mut self,
        repository: &mut RepositoryContractModel,
    ) -> Result<RegisteredRecoveryExportCommitV2, EndpointError> {
        let commit = self
            .take_transaction()?
            .map(|transaction| {
                repository
                    .transact(transaction)
                    .map_err(map_repository_error)
            })
            .transpose()?;
        Ok(self.into_commit(commit))
    }

    pub(in crate::integration_evidence) fn into_commit(
        self,
        contract_commit: Option<ContractCommit>,
    ) -> RegisteredRecoveryExportCommitV2 {
        RegisteredRecoveryExportCommitV2 {
            contract_commit,
            disposition: self.disposition,
            chunks: self.chunks,
            successor_history: self.successor_history,
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(in crate::integration_evidence) fn prepare_registered_recovery_export_transaction_v2<G, F>(
    repository: &RepositoryContractModel,
    request: &RegisteredRecoveryExportRequestV2<'_>,
    authorize_enrollment: G,
    authorize_source: F,
) -> Result<PreparedRegisteredRecoveryExportV2, EndpointError>
where
    G: FnOnce(&DeviceTransitionV3) -> ([u8; 64], [u8; 64]),
    F: FnOnce(&[u8]) -> [u8; 64],
{
    repository
        .verify_anchor(request.expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let claim = registered_claim_handle(request.offer)?;
    let selection_bytes = request
        .selection
        .map_or(&[][..], CanonicalRegisteredRecoverySelectionV1::as_bytes);
    let selection_digest = history_digest_handle(selection_bytes)?;

    // This block intentionally precedes every freshness check and all work
    // that could consume randomness or invoke a private signing operation.
    if let Some(retained) = repository.recovery_export_history(claim) {
        if retained.selection_digest() != selection_digest {
            return Err(EndpointError::RecoveryChallengeUsed);
        }
        let current_history = open_identity_history_record_v2(repository, request.keys)?;
        if current_history
            .current_manifest()
            .manifest()
            .device(request.offer.offer().pending_device())
            .is_none_or(wobbegong_secure_identity::DeviceRecord::is_revoked)
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        if sealed_value_nonce(retained.sealed_transfer_set())? != retained.transfer_nonce()
            || !repository.has_state_aead_nonce(retained.transfer_nonce())
        {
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
        let successor_history = retained_successor_history_prefix(
            &current_history,
            retained.successor_generation(),
            retained.successor_manifest_digest(),
            retained.successor_history_digest(),
        )?;
        return Ok(PreparedRegisteredRecoveryExportV2 {
            disposition: EvidenceEffectDisposition::Duplicate,
            chunks,
            successor_history,
            transaction: None,
        });
    }

    if request.current_bucket == 0 || request.offer.offer().expiry() <= request.current_bucket {
        return Err(EndpointError::InvalidExpiry);
    }
    let source_history = open_identity_history_record_v2(repository, request.keys)?;
    let source_manifest = source_history.current_manifest().manifest();
    validate_recovery_authorizer(source_manifest, request.source_authorizing_device)?;
    let (items, contact_histories) = match request.selection {
        Some(selection) => {
            if selection.selection().offer_claim()
                != recovery_claim_v1(request.offer)
                    .map_err(|_| EndpointError::RecoveryOfferRejected)?
            {
                return Err(EndpointError::RecoveryOfferRejected);
            }
            if !repository.recovery_catalog_is_complete() {
                return Err(EndpointError::RecoveryTransferRejected);
            }
            select_registered_recovery_items(repository, &source_history, selection, request.keys)?
        }
        None => (Vec::new(), Vec::new()),
    };
    let generation = source_manifest
        .generation()
        .checked_add(1)
        .ok_or(EndpointError::RecoveryBounds)?;
    let enrollment_parts = |recovery, author| {
        DeviceTransitionV3::from_signed_parts(
            source_manifest.identity_root(),
            generation,
            source_manifest.manifest_hash(),
            request.source_authorizing_device,
            TransitionAction::Enroll(Box::new(request.offer.offer().pending_credential().clone())),
            recovery,
            author,
        )
    };
    let (recovery_signature, author_signature) =
        authorize_enrollment(&enrollment_parts([0; 64], [0; 64]));
    let enrollment = enrollment_parts(recovery_signature, author_signature);
    let mut successor_transitions = source_history.transitions().to_vec();
    successor_transitions.push(enrollment);
    let successor_history =
        encode_strong_history(source_history.genesis_manifest(), &successor_transitions)
            .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let statement = recovery_payload_authorization_statement_v2(
        request.offer,
        request.selection,
        &successor_history,
        &contact_histories,
        request.source_authorizing_device,
        &items,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let source_signature = authorize_source(&statement);
    let payload = RegisteredRecoveryPayloadV2::from_signed_parts(
        request.offer,
        request.selection.cloned(),
        successor_history.clone(),
        contact_histories,
        request.source_authorizing_device,
        items,
        source_signature,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let canonical_payload = encode_recovery_payload_v2(request.offer, &payload)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    // The canonical owner now contains the validated semantic copy. Retire the
    // original before chunk sealing, then retire plaintext before state sealing.
    drop(payload);
    let chunks = seal_registered_recovery_chunks(request.offer, &canonical_payload)?;
    drop(canonical_payload);
    validate_registered_recovery_chunk_set(&chunks)?;
    let exact_transfer_set = encode_registered_transfer_set(&chunks)?;
    let transfer_set_digest = history_digest_handle(&exact_transfer_set)?;
    let transfer_nonce = state_aead_nonce()?;
    let sealed_transfer_set = sealed_state(&aead_seal(
        request.keys.ratchet,
        transfer_nonce.as_bytes(),
        &exact_transfer_set,
        &registered_transfer_set_aad(claim),
    )?)?;

    let successor_manifest = successor_history.current_manifest().manifest();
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
        seal_identity_history_record_v2(&successor_history, request.keys)?;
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
    Ok(PreparedRegisteredRecoveryExportV2 {
        disposition: EvidenceEffectDisposition::Applied,
        chunks,
        successor_history,
        transaction: Some(transaction),
    })
}

fn retained_successor_history_prefix(
    current_history: &CanonicalIdentityHistoryV2,
    successor_generation: u64,
    successor_manifest_digest: OpaqueStateHandle,
    successor_history_digest: OpaqueStateHandle,
) -> Result<CanonicalIdentityHistoryV2, EndpointError> {
    let transition_count = successor_generation
        .checked_sub(current_history.genesis_manifest().generation())
        .and_then(|count| usize::try_from(count).ok())
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    let transitions = current_history
        .transitions()
        .get(..transition_count)
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    let prefix = encode_strong_history(current_history.genesis_manifest(), transitions)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    if prefix.current_manifest().manifest().generation() != successor_generation
        || authenticated_manifest_digest(prefix.current_manifest().manifest())?
            != successor_manifest_digest
        || history_digest_handle(prefix.as_bytes())? != successor_history_digest
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(prefix)
}

#[allow(clippy::too_many_lines)]
fn select_registered_recovery_items(
    repository: &RepositoryContractModel,
    own_history: &CanonicalIdentityHistoryV2,
    selection: &CanonicalRegisteredRecoverySelectionV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<
    (
        Vec<RegisteredRecoveryPayloadItemV1>,
        Vec<CanonicalIdentityHistoryV2>,
    ),
    EndpointError,
> {
    let selection = selection.selection();
    let mut items = Vec::with_capacity(MAX_RECOVERY_PAYLOAD_ITEMS_V2 + 1);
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
                if event.author_identity
                    != own_history.current_manifest().manifest().identity_root()
                {
                    remote_author_roots.insert(event.author_identity.to_bytes());
                }
                let owned_capability = Zeroizing::new(
                    (event.author_identity
                        == own_history.current_manifest().manifest().identity_root())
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
                if tombstone.author_identity
                    != own_history.current_manifest().manifest().identity_root()
                {
                    remote_author_roots.insert(tombstone.author_identity.to_bytes());
                }
                let owned_capability = Zeroizing::new(
                    (tombstone.author_identity
                        == own_history.current_manifest().manifest().identity_root())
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
        if items.len() > MAX_RECOVERY_PAYLOAD_ITEMS_V2 {
            return Err(EndpointError::RecoveryBounds);
        }
    }
    if items.is_empty() || items.len() > MAX_RECOVERY_PAYLOAD_ITEMS_V2 {
        return Err(EndpointError::RecoveryBounds);
    }
    if remote_author_roots.len() > MAX_RECOVERY_CONTACT_HISTORIES_V2 {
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
        let history = open_pinned_history_record_v2(repository, record, keys)?;
        if history.current_manifest().manifest().identity_root() != root {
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
                let owned = item.author_identity()
                    == own_history.current_manifest().manifest().identity_root();
                if owned != item.owned_deletion_capability().is_some() {
                    return Err(EndpointError::RecoveryTransferRejected);
                }
            }
        }
    }
    Ok((items, contact_histories))
}

fn seal_registered_recovery_chunks(
    offer: &CanonicalRegisteredRecoveryOfferV1,
    payload: &CanonicalRegisteredRecoveryPayloadV2,
) -> Result<Vec<CanonicalRegisteredRecoveryTransferChunkV2>, EndpointError> {
    let payload_len =
        u32::try_from(payload.as_bytes().len()).map_err(|_| EndpointError::RecoveryBounds)?;
    let payload_digest: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
    let chunk_count =
        recovery_chunk_count_v2(payload_len).map_err(|_| EndpointError::RecoveryBounds)?;
    let recipient =
        <RouteKem as KemTrait>::PublicKey::from_bytes(&offer.offer().recipient_x25519())
            .map_err(|_| EndpointError::RecoveryOfferRejected)?;
    let mut chunks = Vec::with_capacity(usize::from(chunk_count));
    for chunk_index in 0..chunk_count {
        let header = RecoveryTransferChunkHeaderV2::new(
            offer,
            chunk_index,
            chunk_count,
            payload_len,
            payload_digest,
        )
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let range = chunk_range_v2(payload_len, chunk_index, chunk_count)
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let (encapsulated, ciphertext) = single_shot_seal::<RouteAead, RouteKdf, RouteKem>(
            &OpModeS::Base,
            &recipient,
            &recovery_hpke_info_v2(&header),
            &payload.as_bytes()[range],
            &recovery_hpke_aad_v2(&header),
        )
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let encapsulated_x25519 = encapsulated
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let chunk = RecoveryTransferChunkV2::new(header, encapsulated_x25519, ciphertext)
            .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        chunks.push(
            encode_recovery_transfer_chunk_v2(offer, &chunk)
                .map_err(|_| EndpointError::RecoveryTransferRejected)?,
        );
    }
    Ok(chunks)
}

fn encode_registered_transfer_set(
    chunks: &[CanonicalRegisteredRecoveryTransferChunkV2],
) -> Result<Vec<u8>, EndpointError> {
    if chunks.is_empty() || chunks.len() > MAX_RECOVERY_CHUNKS_V2 {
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
    append_recovery_versions(&mut aad);
    aad.extend_from_slice(&claim.as_bytes());
    aad
}

fn open_registered_transfer_set(
    sealed: &SealedState,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    claim: OpaqueStateHandle,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Vec<CanonicalRegisteredRecoveryTransferChunkV2>, EndpointError> {
    const MAX_SEALED_SET: usize = MAX_RECOVERY_TRANSFER_FILE_BYTES_V2 + 1 + 12 + 16;
    if sealed.as_bytes().len() > MAX_SEALED_SET {
        return Err(EndpointError::RecoveryBounds);
    }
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
) -> Result<Vec<CanonicalRegisteredRecoveryTransferChunkV2>, EndpointError> {
    if bytes.len() > MAX_RECOVERY_TRANSFER_FILE_BYTES_V2 {
        return Err(EndpointError::RecoveryBounds);
    }
    let mut decoder = EvidenceDecoder::new(bytes);
    if decoder.take(REGISTERED_RECOVERY_TRANSFER_SET_MAGIC.len())?
        != REGISTERED_RECOVERY_TRANSFER_SET_MAGIC
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let count = usize::from(decoder.take(1)?[0]);
    if count == 0 || count > MAX_RECOVERY_CHUNKS_V2 {
        return Err(EndpointError::RecoveryBounds);
    }
    let mut chunks = Vec::with_capacity(count);
    for index in 0..count {
        let len = usize::try_from(decoder.u32()?).map_err(|_| EndpointError::RecoveryBounds)?;
        let canonical = decode_canonical_recovery_transfer_chunk_v2(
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

/// Decodes a sealed transfer file into the original canonical chunk bytes.
///
/// # Errors
/// Refuses excessive, malformed, out-of-order, or differently addressed chunks.
/// The native target must still authenticate and review the transfer before import.
pub fn decode_recovery_transfer_file_v2(
    bytes: &[u8],
    offer: &CanonicalRegisteredRecoveryOfferV1,
) -> Result<Vec<Vec<u8>>, EndpointError> {
    Ok(decode_registered_transfer_set(bytes, offer)?
        .iter()
        .map(|chunk| chunk.as_bytes().to_vec())
        .collect())
}

/// Atomically imports a complete schema-28 set for an out-of-band verified root.
///
/// Contact pins inherit this verified account's signed recovery snapshot; they
/// are not new independent contact ceremonies. Exact duplicates are historical
/// reconciliation, not new trust admission. Installed private format `WBGKEY03`
/// is distinct from first-device unlock and is not usable through that decoder.
///
/// # Errors
/// Rejects wrong verified roots, stale anchors, expiry, legacy/malformed/mixed
/// chunks, invalid history or DM proofs, replay conflicts and failed commits.
pub fn import_registered_recovery_transfer_v2(
    repository: &mut RepositoryContractModel,
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    verified_account: VerifiedContact,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    exact_chunk_bytes: &[Vec<u8>],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RegisteredRecoveryImportCommit, EndpointError> {
    let mut prepared = prepare_registered_recovery_import_transaction_v2(
        repository,
        expected_anchor,
        current_bucket,
        verified_account.identity_root(),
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

#[allow(clippy::too_many_lines)]
fn prepare_registered_recovery_import_transaction_v2(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    verified_root: IdentityRoot,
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
        let installed = repository
            .identity_state()
            .ok_or(EndpointError::RecoveryUnavailable)?;
        if installed.identity_commitment() != identity_commitment(verified_root)? {
            return Err(EndpointError::AuthorizationRejected);
        }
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

    if current_bucket == 0 || offer.offer().expiry() <= current_bucket {
        return Err(EndpointError::InvalidExpiry);
    }
    let pending = repository
        .pending_recovery_offer()
        .ok_or(EndpointError::RecoveryChallengeUsed)?;
    let target_store_commitment = pending.target_store_commitment();
    let target_secrets = open_registered_target_secrets(pending, offer, keys)?;
    let payload = open_registered_target_payload(&target_secrets, offer, &exact_transfer_set)?;

    let successor_history = payload.payload().successor_identity_history();
    let successor_manifest = successor_history.current_manifest().manifest();
    if successor_manifest.identity_root() != verified_root {
        return Err(EndpointError::AuthorizationRejected);
    }
    let (installed_identity, manifest_nonce, device_secrets_nonce) =
        prepare_registered_target_identity_state(
            successor_manifest,
            offer,
            &target_secrets,
            claim,
            transfer_set_digest,
            keys,
        )?;
    let installed_history = seal_identity_history_record_v2(successor_history, keys)?;
    let history_nonce = installed_history.history_nonce();

    let mut live_content = Vec::new();
    let mut tombstones = Vec::new();
    let mut catalog = Vec::new();
    let mut contacts = Vec::new();
    let mut nonce_claims = vec![manifest_nonce, device_secrets_nonce, history_nonce];
    let mut live_object_nonces = Vec::new();
    let mut tombstone_object_nonces = Vec::new();

    for history in payload.payload().contact_histories() {
        let record = seal_pinned_history_record_v2_for_import(history, keys)?;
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

#[cfg(any(test, feature = "native-linux-integration-evidence"))]
pub(in crate::integration_evidence) fn review_registered_target_transfer(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    current_bucket: u64,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    exact_chunks: &[Vec<u8>],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RegisteredRecoveryTargetReviewV2, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    if current_bucket == 0 || offer.offer().expiry() <= current_bucket {
        return Err(EndpointError::InvalidExpiry);
    }
    let pending = repository
        .pending_recovery_offer()
        .ok_or(EndpointError::RecoveryChallengeUsed)?;
    let target_secrets = open_registered_target_secrets(pending, offer, keys)?;
    let exact_transfer_set = encode_registered_raw_transfer_set(exact_chunks)?;
    let canonical = open_registered_target_payload(&target_secrets, offer, &exact_transfer_set)?;
    let payload = canonical.payload();
    Ok(RegisteredRecoveryTargetReviewV2 {
        transfer_set_digest: history_digest_handle(&exact_transfer_set)?,
        identity_root: payload
            .successor_identity_history()
            .current_manifest()
            .manifest()
            .identity_root(),
        source_device: payload.source_authorizing_device(),
        target_device: offer.offer().pending_device(),
        live_items: payload
            .items()
            .iter()
            .filter(|item| matches!(item, RegisteredRecoveryPayloadItemV1::Live(_)))
            .count(),
    })
}

fn open_registered_target_payload(
    target_secrets: &RegisteredTargetSecrets,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    exact_transfer_set: &[u8],
) -> Result<CanonicalRegisteredRecoveryPayloadV2, EndpointError> {
    let chunks = decode_registered_transfer_set(exact_transfer_set, offer)?;
    let plaintext = open_registered_recovery_chunks(&target_secrets.recipient, &chunks)?;
    let payload = decode_canonical_recovery_payload_v2(
        &plaintext,
        offer,
        RecoveryWireDecodeLimits::default(),
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    validate_registered_payload_events(&payload)?;
    Ok(payload)
}

fn encode_registered_raw_transfer_set(exact_chunks: &[Vec<u8>]) -> Result<Vec<u8>, EndpointError> {
    if exact_chunks.is_empty() || exact_chunks.len() > MAX_RECOVERY_CHUNKS_V2 {
        return Err(EndpointError::RecoveryBounds);
    }
    let mut length = REGISTERED_RECOVERY_TRANSFER_SET_MAGIC.len() + 1;
    for chunk in exact_chunks {
        if chunk.is_empty() || chunk.len() > MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2 {
            return Err(EndpointError::RecoveryBounds);
        }
        length = length
            .checked_add(4 + chunk.len())
            .ok_or(EndpointError::RecoveryBounds)?;
    }
    let mut output = Vec::with_capacity(length);
    output.extend_from_slice(REGISTERED_RECOVERY_TRANSFER_SET_MAGIC);
    output.push(u8::try_from(exact_chunks.len()).map_err(|_| EndpointError::RecoveryBounds)?);
    for chunk in exact_chunks {
        push_u32_len(&mut output, chunk.len())?;
        output.extend_from_slice(chunk);
    }
    debug_assert_eq!(output.len(), length);
    Ok(output)
}

fn open_registered_recovery_chunks(
    recipient: &RecoveryRecipientSecretV1,
    chunks: &[CanonicalRegisteredRecoveryTransferChunkV2],
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    let (expected_len, expected_digest) = validate_registered_recovery_chunk_set(chunks)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(expected_len));
    for canonical in chunks {
        let chunk = canonical.chunk();
        let header = chunk.header();
        let encapsulated =
            <RouteKem as KemTrait>::EncappedKey::from_bytes(&chunk.encapsulated_x25519())
                .map_err(|_| EndpointError::RecoveryTransferRejected)?;
        let opened = Zeroizing::new(
            single_shot_open::<RouteAead, RouteKdf, RouteKem>(
                &OpModeR::Base,
                &recipient.private_key,
                &encapsulated,
                &recovery_hpke_info_v2(header),
                chunk.ciphertext(),
                &recovery_hpke_aad_v2(header),
            )
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
        );
        let expected_range = chunk_range_v2(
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
    chunks: &[CanonicalRegisteredRecoveryTransferChunkV2],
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
            || header.claim() != first.chunk().header().claim()
            || header.recipient_x25519() != first.chunk().header().recipient_x25519()
            || header.challenge() != first.chunk().header().challenge()
            || header.target_store_commitment() != first.chunk().header().target_store_commitment()
            || header.expiry() != first.chunk().header().expiry()
            || !encapsulations.insert(chunk.encapsulated_x25519())
        {
            return Err(EndpointError::RecoveryTransferRejected);
        }
    }
    Ok((expected_len, expected_digest))
}

fn validate_registered_payload_events(
    payload: &CanonicalRegisteredRecoveryPayloadV2,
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
                let owned =
                    item.author_identity() == own.current_manifest().manifest().identity_root();
                if owned != item.owned_deletion_capability().is_some() {
                    return Err(EndpointError::RecoveryTransferRejected);
                }
            }
        }
    }
    Ok(())
}

fn validate_registered_live_item_against_histories(
    own: &CanonicalIdentityHistoryV2,
    contacts: &[CanonicalIdentityHistoryV2],
    item: &RegisteredRecoveryLiveItemV1,
) -> Result<(), EndpointError> {
    let event = decode_dm_text_event(item.canonical_dm_bytes())?;
    if event.event_id.to_bytes() != item.event_id()
        || event.conversation_id.to_bytes() != item.conversation_id()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    validate_recovery_dm_against_histories(own, contacts, &event)?;
    let owned = event.author_identity == own.current_manifest().manifest().identity_root();
    if owned != item.owned_deletion_capability().is_some() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(())
}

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

fn installed_device_authorization_statement(
    successor_manifest: &DeviceManifest,
    target_device: DeviceId,
    claim: OpaqueStateHandle,
    transfer_set_digest: OpaqueStateHandle,
) -> Vec<u8> {
    let mut statement = Vec::new();
    statement.extend_from_slice(REGISTERED_RECOVERY_INSTALL_AUTH_DOMAIN);
    append_recovery_versions(&mut statement);
    statement.extend_from_slice(&claim.as_bytes());
    statement.extend_from_slice(&transfer_set_digest.as_bytes());
    statement.extend_from_slice(&successor_manifest.identity_root().to_bytes());
    statement.extend_from_slice(&successor_manifest.generation().to_be_bytes());
    statement.extend_from_slice(&successor_manifest.manifest_hash().to_bytes());
    statement.extend_from_slice(&target_device.to_bytes());
    statement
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
    let statement = installed_device_authorization_statement(
        successor_manifest,
        offer.offer().pending_device(),
        claim,
        transfer_set_digest,
    );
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
    // Reserve the complete frame before the first private byte is appended:
    // growing a Zeroizing<Vec> does not wipe its relinquished allocation.
    let encoded_len = 268 + olm.len();
    let mut plaintext = Zeroizing::new(Vec::with_capacity(encoded_len));
    let capacity = plaintext.capacity();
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
    debug_assert_eq!(plaintext.len(), encoded_len);
    debug_assert_eq!(plaintext.capacity(), capacity);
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

#[cfg(test)]
#[path = "recovery_hpke_interop.rs"]
mod recovery_hpke_interop;

#[cfg(test)]
mod raw_transfer_backing_tests {
    use super::*;

    #[test]
    fn raw_transfer_frame_preserves_bytes_and_reserves_the_complete_bound() {
        for count in [1, MAX_RECOVERY_CHUNKS_V2] {
            for length in [1, MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2] {
                let chunks = vec![vec![0x51; length]; count];
                let frame = encode_registered_raw_transfer_set(&chunks).unwrap();
                assert_eq!(frame.len(), 9 + count * (4 + length));
                assert_eq!(frame.capacity(), frame.len());
                let mut decoder = EvidenceDecoder::new(&frame);
                assert_eq!(
                    decoder.take(8).unwrap(),
                    REGISTERED_RECOVERY_TRANSFER_SET_MAGIC
                );
                assert_eq!(usize::from(decoder.take(1).unwrap()[0]), count);
                for chunk in &chunks {
                    assert_eq!(usize::try_from(decoder.u32().unwrap()).unwrap(), length);
                    assert_eq!(decoder.take(length).unwrap(), chunk);
                }
                assert!(decoder.finished());
            }
        }
        for chunks in [
            Vec::new(),
            vec![vec![1]; MAX_RECOVERY_CHUNKS_V2 + 1],
            vec![vec![1], Vec::new()],
            vec![vec![1], vec![1; MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2 + 1]],
        ] {
            assert!(matches!(
                encode_registered_raw_transfer_set(&chunks),
                Err(EndpointError::RecoveryBounds)
            ));
        }
    }
}
