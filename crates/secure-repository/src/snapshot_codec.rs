use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};

use wobbegong_carrier_api::DurableOperationId;

use super::transaction_codec::{
    Decoder, Encoder, decode_attempt_state, decode_handle, decode_identity_history_state,
    decode_identity_state, decode_local_olm_account, decode_operation, decode_pending_incoming_ack,
    decode_pending_recovery_offer, decode_pinned_contact_history, decode_recovery_catalog_record,
    decode_recovery_export_history_record, decode_recovery_import_history_result,
    decode_submission, decode_tombstone, encode_attempt_state, encode_identity_history_state,
    encode_identity_state, encode_local_olm_account, encode_option_array,
    encode_pending_incoming_ack, encode_pending_recovery_offer, encode_pinned_contact_history,
    encode_recovery_catalog_record, encode_recovery_export_history_record,
    encode_recovery_import_history_result, encode_submission, encode_tombstone,
};
use super::{
    AttemptRecord, AttemptState, AuthenticatedStoreTip, ContractCommit, DeliveryAttempt,
    EncryptedContentRecord, EventCommitIntent, EventCommitRecord, IdentityHistoryStateRecord,
    IncomingCommitRecord, MAX_ACK_CLAIMS, MAX_ATTEMPTS_PER_OPERATION, MAX_CONTENT_RECORDS,
    MAX_EVENT_COMMITS, MAX_INCOMING_ACK_RESULT_BYTES, MAX_INCOMING_COMMITS,
    MAX_LOCAL_OLM_ACCOUNT_BYTES, MAX_OUTBOX_OPERATIONS, MAX_PINNED_CONTACT_HISTORIES,
    MAX_PREKEY_CLAIMS, MAX_RATCHET_RECORDS, MAX_REASSEMBLY_RECORDS, MAX_RECOVERY_CATALOG_RECORDS,
    MAX_RECOVERY_EXPORTS, MAX_RECOVERY_IMPORT_BATCH_BYTES, MAX_RECOVERY_IMPORTS, MAX_REPLAY_CLAIMS,
    MAX_STATE_AEAD_NONCES, MAX_TOMBSTONES, OpaqueAckClaim, OpaqueStateHandle, OutboxIntent,
    PendingRecoveryOfferRecord, PinnedContactHistoryRecord, QueuedIncomingAck, RatchetRecord,
    RecoveryCatalogRecord, RecoveryExportHistoryRecord, RecoveryImportHistoryResult,
    RepositoryContractModel, RepositoryError, RepositoryProfile, StateAeadNonce, StoreAnchor,
    StoreGeneration, WriterEpoch, identity_history_records_coupled,
    recovery_target_store_commitment,
};
#[cfg(test)]
use super::{SealedState, TombstoneRecord};

const MAGIC: &[u8; 8] = b"WBGRSP01";

/// Maximum canonical current-state snapshot retained by the native evidence backend.
pub const MAX_ENCODED_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum per-call snapshot decoding backing, excluding borrowed input and
/// other retained state. Includes construction, derived indexes and validation
/// scratch; it is not native SQL/custody, allocator/RSS or shared admission.
pub const MAX_SNAPSHOT_DECODE_BACKING_BYTES: usize = 256 * 1024 * 1024;

const _: () = assert!(MAX_RECOVERY_IMPORT_BATCH_BYTES < MAX_ENCODED_SNAPSHOT_BYTES);

/// Exact canonical current-state bytes with redacted diagnostics.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalRepositorySnapshot(Vec<u8>);

impl CanonicalRepositorySnapshot {
    /// Borrows the exact canonical snapshot bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the exact encoded length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// A valid snapshot is never empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

impl Debug for CanonicalRepositorySnapshot {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CanonicalRepositorySnapshot")
            .field("bytes", &"[REDACTED]")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Encodes the complete current repository model without retaining superseded values.
///
/// # Errors
///
/// Rejects an internally inconsistent model or a snapshot above the native bound.
pub fn encode_snapshot_v1(
    model: &RepositoryContractModel,
) -> Result<CanonicalRepositorySnapshot, RepositoryError> {
    encode_snapshot_inner(model, None)
}

/// Encodes only after retained model, validation scratch and output backing fit.
///
/// The allocation-free preflight counts the original canonical field stream.
/// No model validation rule or encoding limit is relaxed. Other retained models,
/// decoder/SQL/custody work and concurrency must be admitted separately by callers.
///
/// # Errors
/// Refuses malformed field encoding, an overflowing/excessive backing bound,
/// inconsistent model state or the existing encoded-size limit. Capacity may
/// refuse before semantic validation; passing preflight grants no authority.
pub fn encode_snapshot_v1_with_backing_limit(
    model: &RepositoryContractModel,
    max_working_bytes: usize,
) -> Result<CanonicalRepositorySnapshot, RepositoryError> {
    encode_snapshot_inner(model, Some(max_working_bytes))
}

fn encode_snapshot_inner(
    model: &RepositoryContractModel,
    max_working_bytes: Option<usize>,
) -> Result<CanonicalRepositorySnapshot, RepositoryError> {
    let preflight_length = if let Some(limit) = max_working_bytes {
        let length = snapshot_length(model)?;
        if super::snapshot_backing::encoding_bound(model, length)? > limit {
            return Err(RepositoryError::CapacityExceeded);
        }
        Some(length)
    } else {
        None
    };
    validate_model(model)?;
    let length = match preflight_length {
        Some(length) => length,
        None => snapshot_length(model)?,
    };
    let mut output = Encoder::exact(length);
    write_snapshot(&mut output, model)?;
    if output.length() != length {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    Ok(CanonicalRepositorySnapshot(output.finish()))
}

// Count the identical field stream without collecting payload bytes. Model
// validation has its own scratch; the bounded path preflights before allocating it.
pub(super) fn snapshot_length(model: &RepositoryContractModel) -> Result<usize, RepositoryError> {
    let mut output = Encoder::counting_with_limit(MAX_ENCODED_SNAPSHOT_BYTES);
    write_snapshot(&mut output, model)?;
    let length = output.length();
    if length == 0 || length > MAX_ENCODED_SNAPSHOT_BYTES {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    Ok(length)
}

#[allow(clippy::too_many_lines)] // Preserve the complete canonical field order in one writer.
fn write_snapshot(
    output: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    output.bytes(MAGIC)?;
    output.u16(model.profile.schema_version())?;
    output.u16(model.profile.wire_profile())?;
    encode_anchor(output, model.anchor())?;

    output.u32_len(model.content.len())?;
    for (handle, record) in &model.content {
        output.bytes(&handle.as_bytes())?;
        output.sealed(&record.sealed_content)?;
        output.sealed(&record.wrapped_content_key)?;
    }

    output.u32_len(model.ratchets.len())?;
    for (handle, record) in &model.ratchets {
        output.bytes(&handle.as_bytes())?;
        output.u64(record.version)?;
        output.sealed(&record.sealed_state)?;
        encode_option_array(
            output,
            record.state_aead_nonce.map(StateAeadNonce::as_bytes),
        )?;
        encode_option_array(
            output,
            record
                .first_use_prekey_claim
                .map(OpaqueStateHandle::as_bytes),
        )?;
    }

    encode_handle_set(output, &model.replay_claims)?;
    output.u32_len(model.event_commits.len())?;
    for (claim, record) in &model.event_commits {
        output.bytes(&claim.as_bytes())?;
        output.bytes(&record.intent.content_handle.as_bytes())?;
        output.bytes(&record.intent.request_digest)?;
        output.u32_len(record.intent.operation_ids.len())?;
        for operation_id in &record.intent.operation_ids {
            output.bytes(&operation_id.as_bytes())?;
        }
        encode_anchor(output, record.commit.anchor())?;
    }

    encode_handle_set(output, &model.prekey_claims)?;
    output.u32_len(model.state_aead_nonces.len())?;
    for nonce in &model.state_aead_nonces {
        output.bytes(&nonce.as_bytes())?;
    }

    output.u32_len(model.outbox.len())?;
    for (operation_id, intent) in &model.outbox {
        output.bytes(&operation_id.as_bytes())?;
        encode_submission(output, &intent.submission)?;
        output.u16(intent.expected_device_acknowledgements)?;
    }

    output.u32_len(model.attempts.len())?;
    for ((operation_id, sequence), record) in &model.attempts {
        output.bytes(&operation_id.as_bytes())?;
        output.u32(*sequence)?;
        output.bytes(&record.attempt.nonce.as_bytes())?;
        encode_submission(output, &record.attempt.exact_outer)?;
        encode_attempt_state(output, record.state)?;
    }

    output.u32_len(model.ack_claims.len())?;
    for (operation_id, claims) in &model.ack_claims {
        output.bytes(&operation_id.as_bytes())?;
        output.u32_len(claims.len())?;
        for claim in claims {
            output.bytes(&claim.as_bytes())?;
        }
    }

    output.u32_len(model.reassembly.len())?;
    for (handle, state) in &model.reassembly {
        output.bytes(&handle.as_bytes())?;
        output.sealed(state)?;
    }
    encode_handle_set(output, &model.recovery_imports)?;
    output.u32_len(model.recovery_import_digests.len())?;
    for (claim, transfer_digest) in &model.recovery_import_digests {
        output.bytes(&claim.as_bytes())?;
        output.bytes(&transfer_digest.as_bytes())?;
    }
    output.u32_len(model.recovery_exports.len())?;
    for (claim, sealed_transfer) in &model.recovery_exports {
        output.bytes(&claim.as_bytes())?;
        output.sealed(sealed_transfer)?;
    }

    output.u32_len(model.tombstones.len())?;
    for (target, tombstone) in &model.tombstones {
        output.bytes(&target.as_bytes())?;
        encode_tombstone(output, tombstone)?;
    }
    if let Some(identity_state) = &model.identity_state {
        output.u8(1)?;
        encode_identity_state(output, identity_state)?;
    }
    if has_v2_extension_state(model) {
        output.u8(2)?;
        encode_v2_extension(output, model)?;
    }
    if let Some(record) = &model.local_olm_account {
        output.u8(3)?;
        encode_local_olm_account(output, record)?;
    }
    if !model.incoming_commits.is_empty() {
        output.u8(4)?;
        output.u32_len(model.incoming_commits.len())?;
        for record in model.incoming_commits.values() {
            encode_incoming_record(output, record)?;
        }
    }
    if !model.queued_incoming_acks.is_empty() {
        output.u8(5)?;
        output.u32_len(model.queued_incoming_acks.len())?;
        for record in model.queued_incoming_acks.values() {
            output.bytes(&record.incoming_claim.as_bytes())?;
            output.bytes(&record.pending_ack_nonce.as_bytes())?;
            output.u64(record.ratchet_version)?;
            output.bytes(&record.operation.as_bytes())?;
            output.sealed(&record.sealed_result)?;
            output.bytes(&record.result_nonce.as_bytes())?;
            encode_anchor(output, record.commit.anchor())?;
        }
    }
    if !model.sent_event_ack_contexts.is_empty() || !model.received_device_acks.is_empty() {
        output.u8(6)?;
        super::ack_receive_codec::encode_extension(output, model)?;
    }
    if !model.carrier_calls.is_empty() {
        output.u8(7)?;
        super::carrier_journal_codec::encode_extension(output, model)?;
    }
    if !model.file_export_intents.is_empty() {
        output.u8(8)?;
        super::file_export_codec::encode_extension(output, model)?;
    }
    if !model.contact_confirmations.is_empty() {
        output.u8(9)?;
        super::contact_intent_codec::encode_extension(output, model)?;
    }
    if !model.stored_routes.is_empty() {
        output.u8(10)?;
        super::route_state_codec::encode_extension(output, model)?;
    }
    if !model.contact_invite_commitments.is_empty() {
        output.u8(11)?;
        super::contact_intent_codec::encode_invite_commitments(output, model)?;
    }
    if !model.retained_inner.is_empty() {
        output.u8(12)?;
        super::retained_inner_codec::encode_extension(output, model)?;
    }
    if !model.route_failovers.is_empty() {
        output.u8(13)?;
        super::route_failover_codec::encode_extension(output, model)?;
    }
    if !model.carrier_retries.is_empty() {
        output.u8(14)?;
        super::carrier_retry_codec::encode_extension(output, model)?;
    }
    if !model.pending_contact_revocations.is_empty() {
        output.u8(15)?;
        super::contact_revocation_outbox::encode_extension(output, model)?;
    }

    Ok(())
}

fn has_v2_extension_state(model: &RepositoryContractModel) -> bool {
    model.identity_history_state.is_some()
        || model.pending_recovery_offer.is_some()
        || !model.retired_recovery_offers.is_empty()
        || !model.recovery_catalog.is_empty()
        || !model.recovery_export_history.is_empty()
        || !model.recovery_import_history.is_empty()
        || !model.pinned_contact_histories.is_empty()
        || !model.recovery_object_nonces.is_empty()
}

fn encode_v2_extension(
    output: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    match &model.identity_history_state {
        None => output.u8(0)?,
        Some(history) => {
            output.u8(1)?;
            encode_identity_history_state(output, history)?;
        }
    }
    match &model.pending_recovery_offer {
        None => output.u8(0)?,
        Some(record) => {
            output.u8(1)?;
            encode_pending_recovery_offer(output, record)?;
        }
    }
    encode_handle_set(output, &model.retired_recovery_offers)?;

    output.u32_len(model.recovery_catalog.len())?;
    for record in model.recovery_catalog.values() {
        encode_recovery_catalog_record(output, record)?;
    }

    output.u32_len(model.recovery_export_history.len())?;
    for (claim, record) in &model.recovery_export_history {
        output.bytes(&claim.as_bytes())?;
        encode_recovery_export_history_record(output, record)?;
    }

    output.u32_len(model.recovery_import_history.len())?;
    for (claim, result) in &model.recovery_import_history {
        output.bytes(&claim.as_bytes())?;
        encode_recovery_import_history_result(output, result)?;
    }

    output.u32_len(model.pinned_contact_histories.len())?;
    for record in model.pinned_contact_histories.values() {
        encode_pinned_contact_history(output, record)?;
    }

    output.u32_len(model.recovery_object_nonces.len())?;
    for (handle, nonce) in &model.recovery_object_nonces {
        output.bytes(&handle.as_bytes())?;
        output.bytes(&nonce.as_bytes())?;
    }
    Ok(())
}

/// Strictly decodes and revalidates one canonical current-state snapshot.
///
/// # Errors
///
/// Rejects wrong profiles, malformed values, inconsistent state, noncanonical
/// ordering, trailing bytes, and snapshots above the native bound.
pub fn decode_snapshot_v1(
    bytes: &[u8],
    expected_profile: RepositoryProfile,
) -> Result<RepositoryContractModel, RepositoryError> {
    decode_snapshot_v1_with_backing_limit(
        bytes,
        expected_profile,
        MAX_SNAPSHOT_DECODE_BACKING_BYTES,
    )
}

/// Decodes within a caller backing limit no greater than the fixed ceiling.
///
/// Charges typed tree construction, payload/carrier copies, vectors, account
/// box, derived indexes and validation scratch before their allocation. Shared
/// nested charges are monotonic: dropped storage earns no credit. Caller input,
/// other retained models, SQL/custody, stack and allocator/RSS remain separate.
/// Original semantic validation and canonical byte comparison remain mandatory.
///
/// # Errors
/// Returns [`RepositoryError::CapacityExceeded`] for exhausted backing or checked
/// accounting overflow, and the ordinary snapshot errors for malformed input.
pub fn decode_snapshot_v1_with_backing_limit(
    bytes: &[u8],
    expected_profile: RepositoryProfile,
    limit: usize,
) -> Result<RepositoryContractModel, RepositoryError> {
    let budget = super::decode_budget::Budget::new(limit.min(MAX_SNAPSHOT_DECODE_BACKING_BYTES));
    budget.finish(decode_snapshot_inner(bytes, expected_profile, &budget))
}

#[allow(clippy::too_many_lines)]
fn decode_snapshot_inner(
    bytes: &[u8],
    expected_profile: RepositoryProfile,
    budget: &super::decode_budget::Budget,
) -> Result<RepositoryContractModel, RepositoryError> {
    if bytes.is_empty() || bytes.len() > MAX_ENCODED_SNAPSHOT_BYTES {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    budget.charge(Ok(std::mem::size_of::<RepositoryContractModel>()))?;
    let mut input = Decoder::budgeted(bytes, budget);
    if input.take(MAGIC.len()).map_err(snapshot_error)? != MAGIC {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    let profile = RepositoryProfile::new(
        input.u16().map_err(snapshot_error)?,
        input.u16().map_err(snapshot_error)?,
    )
    .map_err(snapshot_error)?;
    if profile != expected_profile {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    let anchor = decode_anchor(&mut input)?;

    let mut content = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, EncryptedContentRecord>(MAX_CONTENT_RECORDS)
        .map_err(snapshot_error)?
    {
        let handle = decode_handle(&mut input).map_err(snapshot_error)?;
        let record = EncryptedContentRecord::new(
            handle,
            input.sealed().map_err(snapshot_error)?,
            input.sealed().map_err(snapshot_error)?,
        );
        insert_canonical(&mut content, handle, record)?;
    }

    let mut ratchets = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, RatchetRecord>(MAX_RATCHET_RECORDS)
        .map_err(snapshot_error)?
    {
        let handle = decode_handle(&mut input).map_err(snapshot_error)?;
        let record = RatchetRecord {
            version: input.u64().map_err(snapshot_error)?,
            sealed_state: input.sealed().map_err(snapshot_error)?,
            state_aead_nonce: decode_optional_nonce(&mut input)?,
            first_use_prekey_claim: decode_optional_handle(&mut input)?,
        };
        insert_canonical(&mut ratchets, handle, record)?;
    }

    let replay_claims = decode_handle_set(&mut input, MAX_REPLAY_CLAIMS)?;
    let mut event_commits = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, EventCommitRecord>(MAX_EVENT_COMMITS)
        .map_err(snapshot_error)?
    {
        let replay_claim = decode_handle(&mut input).map_err(snapshot_error)?;
        let content_handle = decode_handle(&mut input).map_err(snapshot_error)?;
        let request_digest = input.array().map_err(snapshot_error)?;
        let operation_count = input.count(MAX_OUTBOX_OPERATIONS).map_err(snapshot_error)?;
        let mut operation_ids = input.vector(operation_count).map_err(snapshot_error)?;
        for _ in 0..operation_count {
            operation_ids.push(decode_operation(&mut input).map_err(snapshot_error)?);
        }
        input.charge(super::snapshot_backing::collection(operation_count))?;
        let intent =
            EventCommitIntent::new(replay_claim, content_handle, request_digest, operation_ids)
                .map_err(snapshot_error)?;
        let commit_anchor = decode_anchor(&mut input)?;
        let record = EventCommitRecord {
            intent,
            commit: ContractCommit {
                generation: commit_anchor.generation(),
                anchor: commit_anchor,
            },
        };
        insert_canonical(&mut event_commits, replay_claim, record)?;
    }

    let prekey_claims = decode_handle_set(&mut input, MAX_PREKEY_CLAIMS)?;
    let mut state_aead_nonces = BTreeSet::new();
    for _ in 0..input
        .tree_count::<StateAeadNonce, ()>(MAX_STATE_AEAD_NONCES)
        .map_err(snapshot_error)?
    {
        let nonce = StateAeadNonce::from_opaque_bytes(input.array().map_err(snapshot_error)?)
            .map_err(snapshot_error)?;
        insert_canonical_set(&mut state_aead_nonces, nonce)?;
    }

    let mut outbox = BTreeMap::new();
    for _ in 0..input
        .tree_count::<DurableOperationId, OutboxIntent>(MAX_OUTBOX_OPERATIONS)
        .map_err(snapshot_error)?
    {
        let operation_id = decode_operation(&mut input).map_err(snapshot_error)?;
        let submission = decode_submission(&mut input).map_err(snapshot_error)?;
        let expected_device_acknowledgements = input.u16().map_err(snapshot_error)?;
        insert_canonical(
            &mut outbox,
            operation_id,
            OutboxIntent::new(submission, expected_device_acknowledgements),
        )?;
    }

    let maximum_attempts = MAX_OUTBOX_OPERATIONS
        .checked_mul(usize::try_from(MAX_ATTEMPTS_PER_OPERATION).map_err(snapshot_error)?)
        .ok_or(RepositoryError::InvalidSnapshotEncoding)?;
    let mut attempts = BTreeMap::new();
    for _ in 0..input
        .tree_count::<(DurableOperationId, u32), AttemptRecord>(maximum_attempts)
        .map_err(snapshot_error)?
    {
        let operation_id = decode_operation(&mut input).map_err(snapshot_error)?;
        let sequence = input.u32().map_err(snapshot_error)?;
        let nonce = super::AttemptNonce::from_opaque_bytes(input.array().map_err(snapshot_error)?)
            .map_err(snapshot_error)?;
        let exact_outer = decode_submission(&mut input).map_err(snapshot_error)?;
        let attempt = DeliveryAttempt::new(operation_id, sequence, nonce, exact_outer)
            .map_err(snapshot_error)?;
        let state = decode_attempt_state(&mut input).map_err(snapshot_error)?;
        insert_canonical(
            &mut attempts,
            (operation_id, sequence),
            AttemptRecord { attempt, state },
        )?;
    }

    let mut ack_claims = BTreeMap::new();
    let ack_operation_count = input
        .tree_count::<DurableOperationId, BTreeSet<OpaqueAckClaim>>(MAX_OUTBOX_OPERATIONS)
        .map_err(snapshot_error)?;
    let mut total_ack_claims = 0_usize;
    for _ in 0..ack_operation_count {
        let operation_id = decode_operation(&mut input).map_err(snapshot_error)?;
        let count = input
            .tree_count::<OpaqueAckClaim, ()>(MAX_ACK_CLAIMS)
            .map_err(snapshot_error)?;
        total_ack_claims = total_ack_claims
            .checked_add(count)
            .filter(|total| *total <= MAX_ACK_CLAIMS)
            .ok_or(RepositoryError::InvalidSnapshotEncoding)?;
        let mut claims = BTreeSet::new();
        for _ in 0..count {
            let claim = OpaqueAckClaim::from_opaque_bytes(input.array().map_err(snapshot_error)?)
                .map_err(snapshot_error)?;
            insert_canonical_set(&mut claims, claim)?;
        }
        if claims.is_empty() {
            return Err(RepositoryError::InvalidSnapshotEncoding);
        }
        insert_canonical(&mut ack_claims, operation_id, claims)?;
    }

    let mut reassembly = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, super::SealedState>(MAX_REASSEMBLY_RECORDS)
        .map_err(snapshot_error)?
    {
        let handle = decode_handle(&mut input).map_err(snapshot_error)?;
        let sealed = input.sealed().map_err(snapshot_error)?;
        insert_canonical(&mut reassembly, handle, sealed)?;
    }
    let recovery_imports = decode_handle_set(&mut input, MAX_RECOVERY_IMPORTS)?;
    let mut recovery_import_digests = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, OpaqueStateHandle>(MAX_RECOVERY_IMPORTS)
        .map_err(snapshot_error)?
    {
        let claim = decode_handle(&mut input).map_err(snapshot_error)?;
        let transfer_digest = decode_handle(&mut input).map_err(snapshot_error)?;
        insert_canonical(&mut recovery_import_digests, claim, transfer_digest)?;
    }
    let mut recovery_exports = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, super::SealedState>(MAX_RECOVERY_EXPORTS)
        .map_err(snapshot_error)?
    {
        let claim = decode_handle(&mut input).map_err(snapshot_error)?;
        let sealed_transfer = input.sealed().map_err(snapshot_error)?;
        insert_canonical(&mut recovery_exports, claim, sealed_transfer)?;
    }

    let mut tombstones = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, super::TombstoneRecord>(MAX_TOMBSTONES)
        .map_err(snapshot_error)?
    {
        let target = decode_handle(&mut input).map_err(snapshot_error)?;
        let tombstone = decode_tombstone(&mut input).map_err(snapshot_error)?;
        insert_canonical(&mut tombstones, target, tombstone)?;
    }
    let mut identity_state = None;
    let mut extension = V2ExtensionState::default();
    let mut local_olm_account = None;
    let mut incoming_commits = BTreeMap::new();
    let mut queued_incoming_acks = BTreeMap::new();
    let mut sent_event_ack_contexts = BTreeMap::new();
    let mut received_device_acks = BTreeMap::new();
    let mut carrier_calls = BTreeMap::new();
    let mut carrier_retries = BTreeMap::new();
    let mut file_export_intents = BTreeMap::new();
    let mut contact_confirmations = BTreeMap::new();
    let mut contact_invite_commitments = BTreeMap::new();
    let mut route_failovers = BTreeMap::new();
    let mut retained_inner = BTreeMap::new();
    let mut stored_routes = BTreeMap::new();
    let mut pending_contact_revocations = BTreeMap::new();
    let mut previous_tag = 0;
    let mut has_history_extension = false;
    while !input.finished() {
        let tag = input.u8().map_err(snapshot_error)?;
        if tag <= previous_tag {
            return Err(RepositoryError::InvalidSnapshotEncoding);
        }
        previous_tag = tag;
        match tag {
            1 => identity_state = Some(decode_identity_state(&mut input).map_err(snapshot_error)?),
            2 => {
                extension = decode_v2_extension(&mut input)?;
                has_history_extension = true;
            }
            3 if identity_state.is_some() && has_history_extension => {
                local_olm_account =
                    Some(decode_local_olm_account(&mut input).map_err(snapshot_error)?);
            }
            4 if identity_state.is_some() && has_history_extension => {
                incoming_commits = decode_incoming_records(&mut input)?;
            }
            5 if !incoming_commits.is_empty() => {
                queued_incoming_acks = decode_queued_incoming_acks(&mut input)?;
            }
            6 => {
                (sent_event_ack_contexts, received_device_acks) =
                    super::ack_receive_codec::decode_extension(&mut input)
                        .map_err(snapshot_error)?;
            }
            7 => {
                carrier_calls = super::carrier_journal_codec::decode_extension(&mut input)
                    .map_err(snapshot_error)?;
            }
            8 => {
                file_export_intents = super::file_export_codec::decode_extension(&mut input)
                    .map_err(snapshot_error)?;
            }
            9 => {
                contact_confirmations = super::contact_intent_codec::decode_extension(&mut input)
                    .map_err(snapshot_error)?;
            }
            10 => {
                stored_routes = super::route_state_codec::decode_extension(&mut input)
                    .map_err(snapshot_error)?;
            }
            11 => {
                contact_invite_commitments =
                    super::contact_intent_codec::decode_invite_commitments(&mut input)
                        .map_err(snapshot_error)?;
            }
            14 => {
                carrier_retries = super::carrier_retry_codec::decode_extension(&mut input)
                    .map_err(snapshot_error)?;
            }
            15 => {
                pending_contact_revocations =
                    super::contact_revocation_outbox::decode_extension(&mut input)
                        .map_err(snapshot_error)?;
            }
            13 => {
                route_failovers = super::route_failover_codec::decode_extension(&mut input)
                    .map_err(snapshot_error)?;
            }
            12 => {
                retained_inner = super::retained_inner_codec::decode_extension(&mut input)
                    .map_err(snapshot_error)?;
            }
            _ => return Err(RepositoryError::InvalidSnapshotEncoding),
        }
    }

    charge_derived_indexes(&input, &event_commits, &incoming_commits, &attempts)?;
    let mut event_content_claims = BTreeMap::new();
    let mut event_operation_claims = BTreeMap::new();
    for (replay_claim, record) in &event_commits {
        if event_content_claims
            .insert(record.intent.content_handle, *replay_claim)
            .is_some()
        {
            return Err(RepositoryError::InvalidSnapshotEncoding);
        }
        for operation_id in &record.intent.operation_ids {
            if event_operation_claims
                .insert(*operation_id, *replay_claim)
                .is_some()
            {
                return Err(RepositoryError::InvalidSnapshotEncoding);
            }
        }
    }
    let mut incoming_content_claims = BTreeMap::new();
    for (claim, record) in &incoming_commits {
        if incoming_content_claims
            .insert(record.content_handle, *claim)
            .is_some()
        {
            return Err(RepositoryError::InvalidSnapshotEncoding);
        }
    }
    let mut used_nonces = BTreeSet::new();
    for record in attempts.values() {
        if !used_nonces.insert(record.attempt.nonce) {
            return Err(RepositoryError::InvalidSnapshotEncoding);
        }
    }

    let model = RepositoryContractModel {
        profile,
        generation: anchor.generation(),
        writer_epoch: anchor.writer_epoch(),
        store_tip: anchor.tip(),
        content,
        ratchets,
        replay_claims,
        event_commits,
        event_content_claims,
        event_operation_claims,
        incoming_commits,
        incoming_content_claims,
        queued_incoming_acks,
        sent_event_ack_contexts,
        received_device_acks,
        prekey_claims,
        state_aead_nonces,
        outbox,
        attempts,
        carrier_calls,
        carrier_retries,
        file_export_intents,
        contact_confirmations,
        contact_invite_commitments,
        pending_contact_revocations,
        used_nonces,
        ack_claims,
        reassembly,
        recovery_imports,
        recovery_import_digests,
        recovery_exports,
        tombstones,
        identity_state,
        local_olm_account: local_olm_account
            .map(|record| input.boxed(record))
            .transpose()
            .map_err(snapshot_error)?,
        identity_history_state: extension.identity_history_state,
        pending_recovery_offer: extension.pending_recovery_offer,
        retired_recovery_offers: extension.retired_recovery_offers,
        recovery_catalog: extension.recovery_catalog,
        recovery_export_history: extension.recovery_export_history,
        recovery_import_history: extension.recovery_import_history,
        pinned_contact_histories: extension.pinned_contact_histories,
        recovery_object_nonces: extension.recovery_object_nonces,
        route_failovers,
        retained_inner,
        stored_routes,
    };
    input.charge(super::snapshot_backing::validation_backing(&model))?;
    validate_model(&model)?;
    let mut comparison =
        Encoder::comparing(bytes, MAX_ENCODED_SNAPSHOT_BYTES).map_err(snapshot_error)?;
    write_snapshot(&mut comparison, &model).map_err(snapshot_error)?;
    comparison.finish_comparison().map_err(snapshot_error)?;
    Ok(model)
}

fn charge_derived_indexes(
    input: &Decoder<'_>,
    events: &BTreeMap<OpaqueStateHandle, EventCommitRecord>,
    incoming: &BTreeMap<OpaqueStateHandle, IncomingCommitRecord>,
    attempts: &BTreeMap<(DurableOperationId, u32), AttemptRecord>,
) -> Result<(), RepositoryError> {
    let operations = events.values().try_fold(0, |sum, record| {
        super::model_clone_backing::add(sum, record.intent.operation_ids.len())
    })?;
    input.charge_tree::<OpaqueStateHandle, OpaqueStateHandle>(events.len())?;
    input.charge_tree::<DurableOperationId, OpaqueStateHandle>(operations)?;
    input.charge_tree::<OpaqueStateHandle, OpaqueStateHandle>(incoming.len())?;
    input.charge_tree::<super::AttemptNonce, ()>(attempts.len())
}

fn decode_queued_incoming_acks(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<OpaqueStateHandle, QueuedIncomingAck>, RepositoryError> {
    let count = input
        .tree_count::<OpaqueStateHandle, QueuedIncomingAck>(MAX_INCOMING_COMMITS)
        .map_err(snapshot_error)?;
    if count == 0 {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let incoming_claim = decode_handle(input).map_err(snapshot_error)?;
        let pending_ack_nonce =
            StateAeadNonce::from_opaque_bytes(input.array().map_err(snapshot_error)?)
                .map_err(snapshot_error)?;
        let ratchet_version = input.u64().map_err(snapshot_error)?;
        let operation = decode_operation(input).map_err(snapshot_error)?;
        let length = input
            .length(MAX_INCOMING_ACK_RESULT_BYTES)
            .map_err(snapshot_error)?;
        let sealed_result = super::SealedState::from_sealed_bytes(
            input.copying_bytes(length, 1).map_err(snapshot_error)?,
        )
        .map_err(snapshot_error)?;
        let result_nonce =
            StateAeadNonce::from_opaque_bytes(input.array().map_err(snapshot_error)?)
                .map_err(snapshot_error)?;
        let anchor = decode_anchor(input)?;
        let record = QueuedIncomingAck {
            incoming_claim,
            pending_ack_nonce,
            ratchet_version,
            operation,
            sealed_result,
            result_nonce,
            commit: ContractCommit {
                generation: anchor.generation(),
                anchor,
            },
        };
        insert_canonical(&mut records, incoming_claim, record)?;
    }
    Ok(records)
}

fn encode_incoming_record(
    output: &mut Encoder,
    record: &IncomingCommitRecord,
) -> Result<(), RepositoryError> {
    output.bytes(&record.replay_claim.as_bytes())?;
    output.bytes(&record.request_digest)?;
    output.bytes(&record.content_handle.as_bytes())?;
    output.bytes(&record.ratchet_handle.as_bytes())?;
    output.u64(record.ratchet_version)?;
    encode_option_array(
        output,
        record
            .first_use_prekey_claim
            .map(OpaqueStateHandle::as_bytes),
    )?;
    match record.local_account_revision {
        None => output.u8(0)?,
        Some(revision) => {
            output.u8(1)?;
            output.u64(revision)?;
        }
    }
    encode_pending_incoming_ack(output, &record.pending_ack)?;
    encode_anchor(output, record.commit.anchor())
}

fn decode_incoming_records(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<OpaqueStateHandle, IncomingCommitRecord>, RepositoryError> {
    let count = input
        .tree_count::<OpaqueStateHandle, IncomingCommitRecord>(MAX_INCOMING_COMMITS)
        .map_err(snapshot_error)?;
    if count == 0 {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let replay_claim = decode_handle(input).map_err(snapshot_error)?;
        let request_digest = input.array().map_err(snapshot_error)?;
        let content_handle = decode_handle(input).map_err(snapshot_error)?;
        let ratchet_handle = decode_handle(input).map_err(snapshot_error)?;
        let ratchet_version = input.u64().map_err(snapshot_error)?;
        let first_use_prekey_claim = decode_optional_handle(input)?;
        let local_account_revision = match input.u8().map_err(snapshot_error)? {
            0 => None,
            1 => Some(input.u64().map_err(snapshot_error)?),
            _ => return Err(RepositoryError::InvalidSnapshotEncoding),
        };
        let pending_ack = decode_pending_incoming_ack(input).map_err(snapshot_error)?;
        let anchor = decode_anchor(input)?;
        let record = IncomingCommitRecord {
            replay_claim,
            request_digest,
            content_handle,
            ratchet_handle,
            ratchet_version,
            first_use_prekey_claim,
            local_account_revision,
            pending_ack,
            commit: ContractCommit {
                generation: anchor.generation(),
                anchor,
            },
        };
        insert_canonical(&mut records, replay_claim, record)?;
    }
    Ok(records)
}

#[derive(Default)]
struct V2ExtensionState {
    identity_history_state: Option<IdentityHistoryStateRecord>,
    pending_recovery_offer: Option<PendingRecoveryOfferRecord>,
    retired_recovery_offers: BTreeSet<OpaqueStateHandle>,
    recovery_catalog: BTreeMap<OpaqueStateHandle, RecoveryCatalogRecord>,
    recovery_export_history: BTreeMap<OpaqueStateHandle, RecoveryExportHistoryRecord>,
    recovery_import_history: BTreeMap<OpaqueStateHandle, RecoveryImportHistoryResult>,
    pinned_contact_histories: BTreeMap<OpaqueStateHandle, PinnedContactHistoryRecord>,
    recovery_object_nonces: BTreeMap<OpaqueStateHandle, StateAeadNonce>,
}

fn decode_v2_extension(input: &mut Decoder<'_>) -> Result<V2ExtensionState, RepositoryError> {
    let identity_history_state = match input.u8().map_err(snapshot_error)? {
        0 => None,
        1 => Some(decode_identity_history_state(input).map_err(snapshot_error)?),
        _ => return Err(RepositoryError::InvalidSnapshotEncoding),
    };
    let pending_recovery_offer = match input.u8().map_err(snapshot_error)? {
        0 => None,
        1 => Some(decode_pending_recovery_offer(input).map_err(snapshot_error)?),
        _ => return Err(RepositoryError::InvalidSnapshotEncoding),
    };
    let retired_recovery_offers = decode_handle_set(input, MAX_RECOVERY_IMPORTS)?;

    let mut recovery_catalog = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, RecoveryCatalogRecord>(MAX_RECOVERY_CATALOG_RECORDS)
        .map_err(snapshot_error)?
    {
        let record = decode_recovery_catalog_record(input).map_err(snapshot_error)?;
        insert_canonical(&mut recovery_catalog, record.handle, record)?;
    }

    let mut recovery_export_history = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, RecoveryExportHistoryRecord>(MAX_RECOVERY_EXPORTS)
        .map_err(snapshot_error)?
    {
        let claim = decode_handle(input).map_err(snapshot_error)?;
        let record = decode_recovery_export_history_record(input).map_err(snapshot_error)?;
        insert_canonical(&mut recovery_export_history, claim, record)?;
    }

    let mut recovery_import_history = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, RecoveryImportHistoryResult>(MAX_RECOVERY_IMPORTS)
        .map_err(snapshot_error)?
    {
        let claim = decode_handle(input).map_err(snapshot_error)?;
        let result = decode_recovery_import_history_result(input).map_err(snapshot_error)?;
        insert_canonical(&mut recovery_import_history, claim, result)?;
    }

    let mut pinned_contact_histories = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, PinnedContactHistoryRecord>(MAX_PINNED_CONTACT_HISTORIES)
        .map_err(snapshot_error)?
    {
        let record = decode_pinned_contact_history(input).map_err(snapshot_error)?;
        insert_canonical(
            &mut pinned_contact_histories,
            record.contact_identity_commitment,
            record,
        )?;
    }

    let mut recovery_object_nonces = BTreeMap::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, StateAeadNonce>(MAX_RECOVERY_CATALOG_RECORDS)
        .map_err(snapshot_error)?
    {
        let handle = decode_handle(input).map_err(snapshot_error)?;
        let nonce = StateAeadNonce::from_opaque_bytes(input.array().map_err(snapshot_error)?)
            .map_err(snapshot_error)?;
        insert_canonical(&mut recovery_object_nonces, handle, nonce)?;
    }

    Ok(V2ExtensionState {
        identity_history_state,
        pending_recovery_offer,
        retired_recovery_offers,
        recovery_catalog,
        recovery_export_history,
        recovery_import_history,
        pinned_contact_histories,
        recovery_object_nonces,
    })
}

#[allow(clippy::too_many_lines)]
fn validate_model(model: &RepositoryContractModel) -> Result<(), RepositoryError> {
    super::carrier_retry::validate_model(model).map_err(snapshot_error)?;
    super::carrier_journal::validate_model(model).map_err(snapshot_error)?;
    super::file_export::validate_model(model).map_err(snapshot_error)?;
    super::contact_intent::validate_model(model).map_err(snapshot_error)?;
    let invalid = || RepositoryError::InvalidSnapshotEncoding;
    if !model.incoming_commits.is_empty()
        && (model.identity_state.is_none() || model.identity_history_state.is_none())
    {
        return Err(invalid());
    }
    if model.content.len() > MAX_CONTENT_RECORDS
        || model.ratchets.len() > MAX_RATCHET_RECORDS
        || model.replay_claims.len() > MAX_REPLAY_CLAIMS
        || model.event_commits.len() > MAX_EVENT_COMMITS
        || model.prekey_claims.len() > MAX_PREKEY_CLAIMS
        || model.state_aead_nonces.len() > MAX_STATE_AEAD_NONCES
        || model.outbox.len() > MAX_OUTBOX_OPERATIONS
        || model.reassembly.len() > MAX_REASSEMBLY_RECORDS
        || model
            .recovery_imports
            .len()
            .checked_add(model.recovery_import_digests.len())
            .is_none_or(|count| count > MAX_RECOVERY_IMPORTS)
        || model
            .recovery_imports
            .iter()
            .any(|claim| model.recovery_import_digests.contains_key(claim))
        || model.recovery_exports.len() > MAX_RECOVERY_EXPORTS
        || model.recovery_export_history.len() > MAX_RECOVERY_EXPORTS
        || model.recovery_import_history.len() > MAX_RECOVERY_IMPORTS
        || model.retired_recovery_offers.len() > MAX_RECOVERY_IMPORTS
        || model.recovery_catalog.len() > MAX_RECOVERY_CATALOG_RECORDS
        || model.pinned_contact_histories.len() > MAX_PINNED_CONTACT_HISTORIES
        || model.recovery_object_nonces.len() > MAX_RECOVERY_CATALOG_RECORDS
        || model
            .recovery_exports
            .keys()
            .any(|claim| model.recovery_export_history.contains_key(claim))
        || model.recovery_imports.iter().any(|claim| {
            model.recovery_import_history.contains_key(claim)
                || model.recovery_import_digests.contains_key(claim)
        })
        || model
            .recovery_import_digests
            .keys()
            .any(|claim| model.recovery_import_history.contains_key(claim))
        || model
            .recovery_import_history
            .keys()
            .any(|claim| !model.retired_recovery_offers.contains(claim))
        || model
            .recovery_export_history
            .values()
            .any(|record| !model.state_aead_nonces.contains(&record.transfer_nonce))
        || model.identity_state.as_ref().is_some_and(|state| {
            !model.state_aead_nonces.contains(&state.manifest_nonce)
                || !model
                    .state_aead_nonces
                    .contains(&state.device_secrets_nonce)
        })
        || model
            .identity_history_state
            .as_ref()
            .is_some_and(|history| {
                model
                    .identity_state
                    .as_ref()
                    .is_none_or(|identity| !identity_history_records_coupled(identity, history))
                    || !model.state_aead_nonces.contains(&history.history_nonce)
            })
        || model.local_olm_account.as_ref().is_some_and(|record| {
            record.revision == 0
                || record.sealed_state.as_bytes().len() > MAX_LOCAL_OLM_ACCOUNT_BYTES
                || model.identity_history_state.is_none()
                || model.identity_state.as_ref().is_none_or(|identity| {
                    identity.identity_commitment != record.identity_commitment
                        || identity.local_device_commitment != record.local_device_commitment
                })
                || !model.state_aead_nonces.contains(&record.nonce)
        })
        || model
            .pending_recovery_offer
            .as_ref()
            .is_some_and(|pending| {
                let expected_nonces =
                    BTreeSet::from([pending.target_secrets_nonce, pending.wrapped_key_nonce]);
                !model.target_state_is_empty_except_offer_and_nonces()
                    || model.state_aead_nonces != expected_nonces
                    || model.retired_recovery_offers.contains(&pending.claim)
                    || model.recovery_imports.contains(&pending.claim)
                    || model.recovery_import_digests.contains_key(&pending.claim)
                    || model.recovery_import_history.contains_key(&pending.claim)
                    || !model
                        .state_aead_nonces
                        .contains(&pending.target_secrets_nonce)
                    || !model.state_aead_nonces.contains(&pending.wrapped_key_nonce)
                    || recovery_target_store_commitment(
                        model.anchor(),
                        pending.recipient_key,
                        pending.challenge,
                    ) != Ok(pending.target_store_commitment)
            })
        || model.recovery_catalog.iter().any(|(handle, record)| {
            handle != &record.handle
                || (!model.content.contains_key(handle) && !model.tombstones.contains_key(handle))
                || !model.state_aead_nonces.contains(&record.metadata_nonce)
        })
        || model
            .pinned_contact_histories
            .iter()
            .any(|(identity, record)| {
                identity != &record.contact_identity_commitment
                    || model.identity_state.as_ref().is_some_and(|local| {
                        local.identity_commitment == record.contact_identity_commitment
                    })
                    || !model.state_aead_nonces.contains(&record.history_nonce)
            })
        || model.recovery_object_nonces.iter().any(|(handle, nonce)| {
            (!model.content.contains_key(handle) && !model.tombstones.contains_key(handle))
                || !model.state_aead_nonces.contains(nonce)
        })
        || model.tombstones.len() > MAX_TOMBSTONES
        || model
            .content
            .keys()
            .any(|key| model.tombstones.contains_key(key))
        || model
            .content
            .iter()
            .any(|(key, record)| key != &record.handle)
        || model
            .tombstones
            .iter()
            .any(|(key, record)| key != &record.target)
    {
        return Err(invalid());
    }
    let mut state_nonce_consumers = BTreeSet::new();
    super::contact_revocation_outbox::validate_model(model, &mut state_nonce_consumers)
        .map_err(snapshot_error)?;
    super::route_failover::validate_model(model, &mut state_nonce_consumers)
        .map_err(snapshot_error)?;
    super::retained_inner::validate_model(model, &mut state_nonce_consumers)
        .map_err(snapshot_error)?;
    super::route_state::validate_model(model, &mut state_nonce_consumers)
        .map_err(snapshot_error)?;
    for record in model.contact_confirmations.values() {
        if !state_nonce_consumers.insert(record.intent().intent_nonce()) {
            return Err(invalid());
        }
    }
    for record in model.ratchets.values() {
        if record.version == 0
            || record.state_aead_nonce.is_some_and(|nonce| {
                !model.state_aead_nonces.contains(&nonce) || !state_nonce_consumers.insert(nonce)
            })
            || record
                .first_use_prekey_claim
                .is_some_and(|claim| !model.prekey_claims.contains(&claim))
        {
            return Err(invalid());
        }
    }
    if model.identity_state.as_ref().is_some_and(|state| {
        !state_nonce_consumers.insert(state.manifest_nonce)
            || !state_nonce_consumers.insert(state.device_secrets_nonce)
    }) {
        return Err(invalid());
    }
    if model
        .identity_history_state
        .as_ref()
        .is_some_and(|history| !state_nonce_consumers.insert(history.history_nonce))
    {
        return Err(invalid());
    }
    if model
        .local_olm_account
        .as_ref()
        .is_some_and(|record| !state_nonce_consumers.insert(record.nonce))
    {
        return Err(invalid());
    }
    if model
        .pending_recovery_offer
        .as_ref()
        .is_some_and(|pending| {
            !state_nonce_consumers.insert(pending.target_secrets_nonce)
                || !state_nonce_consumers.insert(pending.wrapped_key_nonce)
        })
    {
        return Err(invalid());
    }
    for record in model.recovery_catalog.values() {
        if !state_nonce_consumers.insert(record.metadata_nonce) {
            return Err(invalid());
        }
    }
    for record in model.recovery_export_history.values() {
        if !state_nonce_consumers.insert(record.transfer_nonce) {
            return Err(invalid());
        }
    }
    for record in model.pinned_contact_histories.values() {
        if !state_nonce_consumers.insert(record.history_nonce) {
            return Err(invalid());
        }
    }
    for nonce in model.recovery_object_nonces.values() {
        if !state_nonce_consumers.insert(*nonce) {
            return Err(invalid());
        }
    }
    super::incoming::validate_model(model, &mut state_nonce_consumers).map_err(snapshot_error)?;
    super::incoming_ack::validate_model(model, &mut state_nonce_consumers)
        .map_err(snapshot_error)?;
    super::ack_receive::validate_model(model, &mut state_nonce_consumers)
        .map_err(snapshot_error)?;
    let imported_object_count = model
        .recovery_import_history
        .values()
        .try_fold(0_usize, |count, result| {
            let live = usize::try_from(result.imported_live_items).ok()?;
            let tombstones = usize::try_from(result.imported_tombstones).ok()?;
            count.checked_add(live)?.checked_add(tombstones)
        })
        .ok_or_else(invalid)?;
    if imported_object_count > model.recovery_object_nonces.len() {
        return Err(invalid());
    }
    if model.event_content_claims.len() != model.event_commits.len() {
        return Err(invalid());
    }
    let mut expected_operation_claims = 0_usize;
    for (replay_claim, record) in &model.event_commits {
        if record.intent.replay_claim != *replay_claim
            || !model.replay_claims.contains(replay_claim)
            || (!model.content.contains_key(&record.intent.content_handle)
                && !model.tombstones.contains_key(&record.intent.content_handle))
            || model
                .event_content_claims
                .get(&record.intent.content_handle)
                != Some(replay_claim)
            || record.commit.anchor.generation != record.commit.generation
            || record.commit.generation > model.generation
            || record.commit.anchor.writer_epoch != model.writer_epoch
        {
            return Err(invalid());
        }
        expected_operation_claims = expected_operation_claims
            .checked_add(record.intent.operation_ids.len())
            .ok_or_else(invalid)?;
        for operation_id in &record.intent.operation_ids {
            if !model.outbox.contains_key(operation_id)
                || !model.attempts.contains_key(&(*operation_id, 1))
                || model.event_operation_claims.get(operation_id) != Some(replay_claim)
            {
                return Err(invalid());
            }
        }
    }
    if model.event_operation_claims.len() != expected_operation_claims {
        return Err(invalid());
    }
    if model
        .outbox
        .iter()
        .any(|(operation_id, intent)| intent.submission.durable_operation_id() != *operation_id)
    {
        return Err(invalid());
    }
    let mut expected_sequence = BTreeMap::<DurableOperationId, u32>::new();
    let mut observed_nonces = BTreeSet::new();
    for ((operation_id, sequence), record) in &model.attempts {
        let next = expected_sequence.entry(*operation_id).or_insert(1);
        if *sequence != *next
            || record.attempt.operation_id != *operation_id
            || record.attempt.sequence != *sequence
            || record.attempt.exact_outer.durable_operation_id() != *operation_id
            || !model.outbox.contains_key(operation_id)
            || !observed_nonces.insert(record.attempt.nonce)
            || !attempt_state_matches_operation(*operation_id, record.state)
        {
            return Err(invalid());
        }
        *next = next.checked_add(1).ok_or_else(invalid)?;
    }
    if observed_nonces != model.used_nonces {
        return Err(invalid());
    }
    let total_acks = model
        .ack_claims
        .values()
        .try_fold(0_usize, |total, claims| total.checked_add(claims.len()))
        .ok_or_else(invalid)?;
    if total_acks > MAX_ACK_CLAIMS
        || model.ack_claims.iter().any(|(operation_id, claims)| {
            claims.is_empty() || !model.outbox.contains_key(operation_id)
        })
    {
        return Err(invalid());
    }
    Ok(())
}

fn attempt_state_matches_operation(operation_id: DurableOperationId, state: AttemptState) -> bool {
    match state {
        AttemptState::CarrierAccepted(receipt)
        | AttemptState::CarrierStored(receipt)
        | AttemptState::Irreversible(receipt) => receipt.operation_id() == operation_id,
        _ => true,
    }
}

pub(super) fn encode_anchor(
    output: &mut Encoder,
    anchor: StoreAnchor,
) -> Result<(), RepositoryError> {
    output.u64(anchor.generation().get())?;
    output.bytes(&anchor.writer_epoch().as_bytes())?;
    output.bytes(&anchor.tip().as_bytes())
}

pub(super) fn decode_anchor(input: &mut Decoder<'_>) -> Result<StoreAnchor, RepositoryError> {
    let generation =
        StoreGeneration::new(input.u64().map_err(snapshot_error)?).map_err(snapshot_error)?;
    let writer_epoch = WriterEpoch::from_opaque_bytes(input.array().map_err(snapshot_error)?)
        .map_err(snapshot_error)?;
    let tip = AuthenticatedStoreTip::from_opaque_bytes(input.array().map_err(snapshot_error)?)
        .map_err(snapshot_error)?;
    Ok(StoreAnchor::new(generation, writer_epoch, tip))
}

fn encode_handle_set(
    output: &mut Encoder,
    values: &BTreeSet<OpaqueStateHandle>,
) -> Result<(), RepositoryError> {
    output.u32_len(values.len())?;
    for value in values {
        output.bytes(&value.as_bytes())?;
    }
    Ok(())
}

fn decode_handle_set(
    input: &mut Decoder<'_>,
    maximum: usize,
) -> Result<BTreeSet<OpaqueStateHandle>, RepositoryError> {
    let mut values = BTreeSet::new();
    for _ in 0..input
        .tree_count::<OpaqueStateHandle, ()>(maximum)
        .map_err(snapshot_error)?
    {
        let value = decode_handle(input).map_err(snapshot_error)?;
        insert_canonical_set(&mut values, value)?;
    }
    Ok(values)
}

fn decode_optional_nonce(
    input: &mut Decoder<'_>,
) -> Result<Option<StateAeadNonce>, RepositoryError> {
    match input.u8().map_err(snapshot_error)? {
        0 => Ok(None),
        1 => StateAeadNonce::from_opaque_bytes(input.array().map_err(snapshot_error)?)
            .map(Some)
            .map_err(snapshot_error),
        _ => Err(RepositoryError::InvalidSnapshotEncoding),
    }
}

fn decode_optional_handle(
    input: &mut Decoder<'_>,
) -> Result<Option<OpaqueStateHandle>, RepositoryError> {
    match input.u8().map_err(snapshot_error)? {
        0 => Ok(None),
        1 => decode_handle(input).map(Some).map_err(snapshot_error),
        _ => Err(RepositoryError::InvalidSnapshotEncoding),
    }
}

pub(super) fn insert_canonical<K: Ord + Copy, V>(
    values: &mut BTreeMap<K, V>,
    key: K,
    value: V,
) -> Result<(), RepositoryError> {
    if values
        .last_key_value()
        .is_some_and(|(last, _)| *last >= key)
        || values.insert(key, value).is_some()
    {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    Ok(())
}

fn insert_canonical_set<T: Ord + Copy>(
    values: &mut BTreeSet<T>,
    value: T,
) -> Result<(), RepositoryError> {
    if values.last().is_some_and(|last| *last >= value) || !values.insert(value) {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    Ok(())
}

fn snapshot_error(_: impl Sized) -> RepositoryError {
    RepositoryError::InvalidSnapshotEncoding
}

#[cfg(test)]
mod tests {
    mod decode_budget_tests {
        include!("snapshot_decode_budget_tests.rs");
    }
    mod comparison_tests {
        include!("snapshot_compare_tests.rs");
    }
    mod backing_tests {
        include!("snapshot_backing_tests.rs");
    }
    mod streaming_tests {
        include!("snapshot_stream_tests.rs");
    }
    use super::*;
    use crate::{
        AuthenticatedStoreTip, IdentityHistoryStateRecord, IdentityStateRecord,
        IncomingCommitBatch, IncomingPrekeyAdvance, LocalOlmAccountRecord,
        MAX_PENDING_INCOMING_ACK_BYTES, PendingIncomingAck, PendingRecoveryOfferRecord,
        PinnedContactHistoryRecord, RatchetAdvance, RecoveryCatalogRecord,
        RecoveryExportHistoryAdvance, RecoveryExportHistoryRecord, RecoveryImportBatch,
        RecoveryImportHistoryInstall, RepositoryMutation, RepositoryTransaction, StateAeadNonce,
        StoreGeneration, WriterEpoch, recovery_target_store_commitment,
    };

    fn handle(byte: u8) -> OpaqueStateHandle {
        OpaqueStateHandle::from_opaque_bytes([byte; 32]).unwrap()
    }

    fn sealed(byte: u8) -> SealedState {
        SealedState::from_sealed_bytes(&[byte; 32]).unwrap()
    }

    fn model() -> RepositoryContractModel {
        RepositoryContractModel::new(
            RepositoryProfile::new(1, 1).unwrap(),
            StoreGeneration::new(1).unwrap(),
            WriterEpoch::from_opaque_bytes([2; 16]).unwrap(),
            AuthenticatedStoreTip::from_opaque_bytes([3; 32]).unwrap(),
        )
    }

    fn nonce(byte: u8) -> StateAeadNonce {
        StateAeadNonce::from_opaque_bytes([byte; 12]).unwrap()
    }

    fn identity(
        generation: u64,
        manifest_digest: u8,
        predecessor: Option<OpaqueStateHandle>,
        manifest_nonce: u8,
        secrets_nonce: u8,
    ) -> IdentityStateRecord {
        IdentityStateRecord::new(
            handle(170),
            handle(171),
            generation,
            handle(manifest_digest),
            predecessor,
            sealed(manifest_digest.wrapping_add(1)),
            sealed(manifest_digest.wrapping_add(2)),
            nonce(manifest_nonce),
            nonce(secrets_nonce),
        )
        .unwrap()
    }

    fn history(
        identity: &IdentityStateRecord,
        history_digest: u8,
        history_nonce: u8,
    ) -> IdentityHistoryStateRecord {
        IdentityHistoryStateRecord::new(
            identity.identity_commitment(),
            identity.manifest_generation(),
            identity.manifest_digest(),
            handle(history_digest),
            sealed(history_digest.wrapping_add(1)),
            nonce(history_nonce),
        )
        .unwrap()
    }

    fn transaction(
        model: &RepositoryContractModel,
        mutations: Vec<RepositoryMutation>,
    ) -> RepositoryTransaction {
        RepositoryTransaction::new_canonical(model.profile(), model.anchor(), mutations).unwrap()
    }

    fn account_model() -> RepositoryContractModel {
        let mut source = model();
        let identity = identity(1, 172, None, 60, 61);
        let history = history(&identity, 175, 62);
        source
            .transact(transaction(
                &source,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(60)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(61)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(62)),
                    RepositoryMutation::InitializeIdentityWithHistory {
                        identity: identity.clone(),
                        history,
                    },
                ],
            ))
            .unwrap();
        let record = LocalOlmAccountRecord::new(
            identity.identity_commitment(),
            identity.local_device_commitment(),
            1,
            sealed(176),
            nonce(64),
        )
        .unwrap();
        source
            .transact(transaction(
                &source,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(64)),
                    RepositoryMutation::AdvanceLocalOlmAccount {
                        expected_revision: 0,
                        record,
                    },
                ],
            ))
            .unwrap();
        source
    }

    // Private codec fixture projection only: there is deliberately no account
    // removal mutation. Historical unconsumed nonce claims remain valid.
    fn without_account(source: &RepositoryContractModel) -> RepositoryContractModel {
        let mut absent = source.clone();
        absent.local_olm_account = None;
        absent
    }

    fn account_tail(record: &LocalOlmAccountRecord) -> Vec<u8> {
        let mut output = Encoder::new();
        output.u8(3).unwrap();
        encode_local_olm_account(&mut output, record).unwrap();
        output.finish()
    }

    fn apply_incoming(source: &mut RepositoryContractModel, first: bool, base: u8) {
        let account = first.then(|| {
            IncomingPrekeyAdvance::new(
                1,
                LocalOlmAccountRecord::new(
                    handle(170),
                    handle(171),
                    2,
                    sealed(base + 6),
                    nonce(base + 3),
                )
                .unwrap(),
            )
            .unwrap()
        });
        let expected = source.ratchet_version(handle(200)).unwrap_or(0);
        let batch = IncomingCommitBatch::new(
            handle(base + 1),
            [base + 2; 32],
            EncryptedContentRecord::new(handle(base), sealed(base + 4), sealed(base + 5)),
            nonce(base),
            RatchetAdvance::new_coupled(
                handle(200),
                expected,
                expected + 1,
                sealed(base + 3),
                nonce(base + 1),
                first.then(|| handle(202)),
            )
            .unwrap(),
            PendingIncomingAck::new(nonce(base + 2), sealed(base + 7)).unwrap(),
            account,
        )
        .unwrap();
        let mut mutations = batch
            .nonces()
            .into_iter()
            .map(RepositoryMutation::ClaimStateAeadNonce)
            .collect::<Vec<_>>();
        mutations.push(RepositoryMutation::CommitIncoming(Box::new(batch)));
        source.transact(transaction(source, mutations)).unwrap();
    }

    fn incoming_model(first: bool) -> RepositoryContractModel {
        let mut source = account_model();
        if !first {
            source = without_account(&source);
            source
                .transact(transaction(
                    &source,
                    vec![
                        RepositoryMutation::ClaimStateAeadNonce(nonce(90)),
                        RepositoryMutation::ConsumePrekey(handle(201)),
                        RepositoryMutation::AdvanceRatchet(
                            RatchetAdvance::new_coupled(
                                handle(200),
                                0,
                                1,
                                sealed(203),
                                nonce(90),
                                Some(handle(201)),
                            )
                            .unwrap(),
                        ),
                    ],
                ))
                .unwrap();
        }
        apply_incoming(&mut source, first, 100);
        source
    }

    fn without_incoming(source: &RepositoryContractModel) -> RepositoryContractModel {
        let mut prefix = source.clone();
        prefix.incoming_commits.clear();
        prefix.incoming_content_claims.clear();
        prefix
    }

    fn incoming_tail(source: &RepositoryContractModel) -> Vec<u8> {
        let mut output = Encoder::new();
        output.u8(4).unwrap();
        output.u32_len(source.incoming_commits.len()).unwrap();
        for record in source.incoming_commits.values() {
            encode_incoming_record(&mut output, record).unwrap();
        }
        output.finish()
    }

    #[test]
    fn incoming_snapshot_exact_tail_retains_original_receipt_with_or_without_account() {
        for first in [false, true] {
            let source = incoming_model(first);
            let prefix = encode_snapshot_v1(&without_incoming(&source)).unwrap();
            let encoded = encode_snapshot_v1(&source).unwrap();
            let record = source.incoming_commit(handle(101)).unwrap();
            let mut tail = [
                vec![4],
                1_u32.to_be_bytes().to_vec(),
                vec![101; 32],
                vec![102; 32],
                vec![100; 32],
                vec![200; 32],
                (if first { 1_u64 } else { 2 }).to_be_bytes().to_vec(),
                vec![u8::from(first)],
            ]
            .concat();
            if first {
                tail.extend_from_slice(&[202; 32]);
            }
            tail.push(u8::from(first));
            if first {
                tail.extend_from_slice(&2_u64.to_be_bytes());
            }
            tail.extend_from_slice(&[102; 12]);
            tail.extend_from_slice(&32_u32.to_be_bytes());
            tail.extend_from_slice(&[107; 32]);
            let anchor = record.contract_commit().anchor();
            tail.extend_from_slice(&anchor.generation().get().to_be_bytes());
            tail.extend_from_slice(&anchor.writer_epoch().as_bytes());
            tail.extend_from_slice(&anchor.tip().as_bytes());
            assert_eq!(encoded.as_bytes(), [prefix.as_bytes(), &tail].concat());
            let mut restarted = decode_snapshot_v1(encoded.as_bytes(), source.profile()).unwrap();
            assert_eq!(restarted.incoming_commit(handle(101)), Some(record));
            assert_eq!(
                restarted.incoming_content_claims,
                source.incoming_content_claims
            );
            assert_eq!(encode_snapshot_v1(&restarted).unwrap(), encoded);
            assert_eq!(restarted.local_olm_account().is_some(), first);
            apply_incoming(&mut restarted, false, 110);
            let later = encode_snapshot_v1(&restarted).unwrap();
            let again = decode_snapshot_v1(later.as_bytes(), source.profile()).unwrap();
            assert_eq!(again.incoming_commit(handle(101)), Some(record));
            assert_eq!(again.incoming_commits.len(), 2);
        }
    }

    #[test]
    fn incoming_snapshot_rejects_truncated_empty_overbound_and_misordered_extensions() {
        let source = incoming_model(true);
        let prefix = encode_snapshot_v1(&without_incoming(&source)).unwrap();
        let tail = incoming_tail(&source);
        for length in 1..tail.len() {
            let bytes = [prefix.as_bytes(), &tail[..length]].concat();
            assert_eq!(
                decode_snapshot_v1(&bytes, source.profile()).map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
        let empty = encode_snapshot_v1(&model()).unwrap();
        let no_history = {
            let mut absent = without_incoming(&source);
            absent.local_olm_account = None;
            absent.identity_history_state = None;
            encode_snapshot_v1(&absent).unwrap()
        };
        for base in [empty.as_bytes(), no_history.as_bytes()] {
            assert_eq!(
                decode_snapshot_v1(&[base, &tail].concat(), source.profile()).map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
        for count in [
            0_u32,
            u32::try_from(MAX_INCOMING_COMMITS + 1).unwrap(),
            u32::MAX,
        ] {
            let bytes = [prefix.as_bytes(), &[4], count.to_be_bytes().as_slice()].concat();
            assert_eq!(
                decode_snapshot_v1(&bytes, source.profile()).map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
        for suffix in [vec![0], vec![3], tail.clone()] {
            assert_eq!(
                decode_snapshot_v1(
                    &[prefix.as_bytes(), &tail, &suffix].concat(),
                    source.profile()
                )
                .map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
        let mut wrong_tag = tail;
        wrong_tag[0] = 5;
        assert_eq!(
            decode_snapshot_v1(&[prefix.as_bytes(), &wrong_tag].concat(), source.profile())
                .map(|_| ()),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
    }

    #[test]
    fn incoming_snapshot_refuses_invalid_record_fields_options_and_ack_lengths() {
        let source = incoming_model(true);
        let prefix = encode_snapshot_v1(&without_incoming(&source)).unwrap();
        let tail = incoming_tail(&source);
        let mut invalid = Vec::new();
        for range in [
            5..37,
            37..69,
            69..101,
            101..133,
            133..141,
            175..183,
            183..195,
        ] {
            let mut bytes = tail.clone();
            bytes[range].fill(0);
            invalid.push(bytes);
        }
        for offset in [141, 174] {
            let mut bytes = tail.clone();
            bytes[offset] = 2;
            invalid.push(bytes);
        }
        for size in [0_u32, 4097, u32::MAX] {
            let mut bytes = tail.clone();
            bytes[195..199].copy_from_slice(&size.to_be_bytes());
            invalid.push(bytes);
        }
        for byte in [60, 61, 62, 100, 101, 103, 240] {
            let mut bytes = tail.clone();
            bytes[183..195].fill(byte);
            invalid.push(bytes);
        }
        for bytes in invalid {
            assert_eq!(
                decode_snapshot_v1(&[prefix.as_bytes(), &bytes].concat(), source.profile())
                    .map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
    }

    #[test]
    fn incoming_snapshot_rejects_duplicate_receipts_content_and_noncanonical_order() {
        let mut source = incoming_model(true);
        apply_incoming(&mut source, false, 110);
        let prefix = encode_snapshot_v1(&without_incoming(&source)).unwrap();
        let records = source
            .incoming_commits
            .values()
            .map(|record| {
                let mut encoder = Encoder::new();
                encode_incoming_record(&mut encoder, record).unwrap();
                encoder.finish()
            })
            .collect::<Vec<_>>();
        for pair in [[&records[0], &records[0]], [&records[1], &records[0]]] {
            let bytes = [
                prefix.as_bytes(),
                &[4],
                2_u32.to_be_bytes().as_slice(),
                pair[0],
                pair[1],
            ]
            .concat();
            assert_eq!(
                decode_snapshot_v1(&bytes, source.profile()).map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
        let mut same_content = records[1].clone();
        same_content[64..96].copy_from_slice(&records[0][64..96]);
        let bytes = [
            prefix.as_bytes(),
            &[4],
            2_u32.to_be_bytes().as_slice(),
            &records[0],
            &same_content,
        ]
        .concat();
        assert_eq!(
            decode_snapshot_v1(&bytes, source.profile()).map(|_| ()),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
        source.incoming_content_claims.clear();
        assert_eq!(
            encode_snapshot_v1(&source),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
    }

    #[test]
    fn incoming_snapshot_ack_limit_and_deletion_retention_are_checked() {
        let mut source = incoming_model(true);
        source
            .incoming_commits
            .get_mut(&handle(101))
            .unwrap()
            .pending_ack
            .sealed_state =
            SealedState::from_sealed_bytes(&vec![240; MAX_PENDING_INCOMING_ACK_BYTES]).unwrap();
        let encoded = encode_snapshot_v1(&source).unwrap();
        assert!(decode_snapshot_v1(encoded.as_bytes(), source.profile()).is_ok());
        let record = source.incoming_commit(handle(101)).unwrap().clone();
        source
            .transact(transaction(
                &source,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(115)),
                    RepositoryMutation::CryptoEraseRecoveredOwned {
                        target: handle(100),
                        expected_wrapping_nonce: nonce(100),
                        tombstone: TombstoneRecord::new(handle(100), sealed(116)),
                        tombstone_nonce: nonce(115),
                    },
                ],
            ))
            .unwrap();
        let encoded = encode_snapshot_v1(&source).unwrap();
        let reopened = decode_snapshot_v1(encoded.as_bytes(), source.profile()).unwrap();
        assert_eq!(reopened.incoming_commit(handle(101)), Some(&record));
        assert!(reopened.encrypted_content(handle(100)).is_none());
        assert!(reopened.has_tombstone(handle(100)));
        source
            .incoming_commits
            .get_mut(&handle(101))
            .unwrap()
            .pending_ack
            .sealed_state =
            SealedState::from_sealed_bytes(&vec![240; MAX_PENDING_INCOMING_ACK_BYTES + 1]).unwrap();
        assert_eq!(
            encode_snapshot_v1(&source),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
    }

    #[test]
    fn local_olm_snapshot_extension_is_exact_and_restart_retains_revision() {
        let source = account_model();
        let record = source.local_olm_account().unwrap();
        let absent = encode_snapshot_v1(&without_account(&source)).unwrap();
        let encoded = encode_snapshot_v1(&source).unwrap();
        let expected_tail = [
            vec![3],
            vec![170; 32],
            vec![171; 32],
            1_u64.to_be_bytes().to_vec(),
            32_u32.to_be_bytes().to_vec(),
            vec![176; 32],
            vec![64; 12],
        ]
        .concat();
        assert_eq!(
            encoded.as_bytes(),
            [absent.as_bytes(), &expected_tail].concat()
        );
        let mut restarted = decode_snapshot_v1(encoded.as_bytes(), source.profile()).unwrap();
        assert_eq!(restarted.anchor(), source.anchor());
        assert_eq!(restarted.local_olm_account(), Some(record));
        assert_eq!(encode_snapshot_v1(&restarted).unwrap(), encoded);
        assert_eq!(
            encode_snapshot_v1(&without_account(&restarted)).unwrap(),
            absent
        );
        assert!(
            decode_snapshot_v1(absent.as_bytes(), source.profile())
                .unwrap()
                .local_olm_account()
                .is_none()
        );
        assert_eq!(
            format!("{encoded:?}"),
            format!(
                "CanonicalRepositorySnapshot {{ bytes: \"[REDACTED]\", len: {} }}",
                encoded.len()
            )
        );

        let next = LocalOlmAccountRecord::new(
            record.identity_commitment(),
            record.local_device_commitment(),
            2,
            sealed(177),
            nonce(65),
        )
        .unwrap();
        restarted
            .transact(transaction(
                &restarted,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(65)),
                    RepositoryMutation::AdvanceLocalOlmAccount {
                        expected_revision: 1,
                        record: next.clone(),
                    },
                ],
            ))
            .unwrap();
        let bytes = encode_snapshot_v1(&restarted).unwrap();
        let again = decode_snapshot_v1(bytes.as_bytes(), restarted.profile()).unwrap();
        assert_eq!(again.local_olm_account(), Some(&next));
        assert!(again.has_state_aead_nonce(nonce(64)));
        assert!(again.has_state_aead_nonce(nonce(65)));
        assert_eq!(encode_snapshot_v1(&again).unwrap(), bytes);
    }

    #[test]
    fn local_olm_snapshot_requires_identity_then_nonempty_history_extension() {
        let source = account_model();
        let tail = account_tail(source.local_olm_account().unwrap());
        let absent = without_account(&source);
        let mut legacy_identity = absent.clone();
        legacy_identity.identity_history_state = None;
        let mut direct_v2 = model();
        direct_v2.retired_recovery_offers.insert(handle(180));
        for old in [model(), legacy_identity.clone(), direct_v2] {
            let old_bytes = encode_snapshot_v1(&old).unwrap();
            assert!(decode_snapshot_v1(old_bytes.as_bytes(), old.profile()).is_ok());
            let invalid = [old_bytes.as_bytes(), &tail].concat();
            assert_eq!(
                decode_snapshot_v1(&invalid, old.profile()).map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
        let mut empty_v2 = Encoder::new();
        empty_v2.u8(2).unwrap();
        encode_v2_extension(&mut empty_v2, &legacy_identity).unwrap();
        let empty_v2 = empty_v2.finish();
        let legacy_bytes = encode_snapshot_v1(&legacy_identity).unwrap();
        for suffix in [empty_v2.clone(), [empty_v2.as_slice(), &tail].concat()] {
            let invalid = [legacy_bytes.as_bytes(), &suffix].concat();
            assert_eq!(
                decode_snapshot_v1(&invalid, source.profile()).map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
        let record = source.local_olm_account().unwrap().clone();
        for mut invalid in [model(), legacy_identity] {
            invalid.state_aead_nonces.insert(record.nonce());
            invalid.local_olm_account = Some(Box::new(record.clone()));
            assert_eq!(
                encode_snapshot_v1(&invalid),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
    }

    #[test]
    fn local_olm_snapshot_refuses_duplicate_unknown_truncated_or_malformed_tail() {
        let source = account_model();
        let absent = encode_snapshot_v1(&without_account(&source)).unwrap();
        let tail = account_tail(source.local_olm_account().unwrap());
        for end in 1..tail.len() {
            let bytes = [absent.as_bytes(), &tail[..end]].concat();
            assert_eq!(
                decode_snapshot_v1(&bytes, source.profile()).map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
        let mut malformed = vec![
            [tail.as_slice(), &tail].concat(),
            [tail.as_slice(), &[0]].concat(),
            [&[3, 1], &tail[1..]].concat(), // No option tag belongs in extension 3.
        ];
        for tag in [0, 1, 2, 4, 255] {
            let mut bytes = tail.clone();
            bytes[0] = tag;
            malformed.push(bytes);
        }
        for range in [1..33, 33..65, 65..73, tail.len() - 12..tail.len()] {
            let mut bytes = tail.clone();
            bytes[range].fill(0);
            malformed.push(bytes);
        }
        for length in [0_u32, 65_537, u32::MAX] {
            let mut bytes = tail.clone();
            bytes[73..77].copy_from_slice(&length.to_be_bytes());
            malformed.push(bytes);
        }
        for suffix in malformed {
            let bytes = [absent.as_bytes(), &suffix].concat();
            assert_eq!(
                decode_snapshot_v1(&bytes, source.profile()).map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
    }

    #[test]
    fn local_olm_snapshot_rejects_wrong_scope_and_unclaimed_or_reused_nonces() {
        let source = account_model();
        let absent = encode_snapshot_v1(&without_account(&source)).unwrap();
        let original = source.local_olm_account().unwrap();
        let mut wrong_identity = original.clone();
        wrong_identity.identity_commitment = handle(180);
        let mut wrong_device = original.clone();
        wrong_device.local_device_commitment = handle(181);
        let mut invalid_records = vec![wrong_identity, wrong_device];
        for byte in [60, 61, 62, 66] {
            // Three claimed consumers and one unclaimed nonce.
            invalid_records.push(LocalOlmAccountRecord {
                nonce: nonce(byte),
                ..original.clone()
            });
        }
        for record in invalid_records {
            let mut invalid = source.clone();
            invalid.local_olm_account = Some(Box::new(record.clone()));
            assert_eq!(
                encode_snapshot_v1(&invalid),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
            let bytes = [absent.as_bytes(), &account_tail(&record)].concat();
            assert_eq!(
                decode_snapshot_v1(&bytes, source.profile()).map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }

        let mut with_peers = source.clone();
        with_peers
            .transact(transaction(
                &with_peers,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(67)),
                    RepositoryMutation::ConsumePrekey(handle(189)),
                    RepositoryMutation::AdvanceRatchet(
                        RatchetAdvance::new_coupled(
                            handle(182),
                            0,
                            1,
                            sealed(183),
                            nonce(67),
                            Some(handle(189)),
                        )
                        .unwrap(),
                    ),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(68)),
                    RepositoryMutation::PutPinnedContactHistory {
                        expected_history_digest: None,
                        record: PinnedContactHistoryRecord::new(
                            handle(184),
                            1,
                            handle(185),
                            handle(186),
                            sealed(187),
                            nonce(68),
                        )
                        .unwrap(),
                    },
                ],
            ))
            .unwrap();
        let valid = encode_snapshot_v1(&with_peers).unwrap();
        assert!(decode_snapshot_v1(valid.as_bytes(), source.profile()).is_ok());
        let absent = encode_snapshot_v1(&without_account(&with_peers)).unwrap();
        for byte in [67, 68] {
            // Consumers before and after the account in the shared set.
            let record = LocalOlmAccountRecord {
                nonce: nonce(byte),
                ..original.clone()
            };
            let mut invalid = with_peers.clone();
            invalid.local_olm_account = Some(Box::new(record.clone()));
            assert_eq!(
                encode_snapshot_v1(&invalid),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
            let bytes = [absent.as_bytes(), &account_tail(&record)].concat();
            assert_eq!(
                decode_snapshot_v1(&bytes, source.profile()).map(|_| ()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            );
        }
    }

    #[test]
    fn local_olm_snapshot_dedicated_size_and_revision_bounds_are_enforced() {
        let mut source = account_model();
        source.local_olm_account.as_mut().unwrap().sealed_state =
            SealedState::from_sealed_bytes(&vec![188; MAX_LOCAL_OLM_ACCOUNT_BYTES]).unwrap();
        let encoded = encode_snapshot_v1(&source).unwrap();
        let decoded = decode_snapshot_v1(encoded.as_bytes(), source.profile()).unwrap();
        assert_eq!(decoded.local_olm_account(), source.local_olm_account());
        assert_eq!(encode_snapshot_v1(&decoded).unwrap(), encoded);
        let absent = encode_snapshot_v1(&without_account(&source)).unwrap();
        let mut tail = account_tail(source.local_olm_account().unwrap());
        tail[73..77].copy_from_slice(&65_537_u32.to_be_bytes());
        tail.insert(77, 188);
        assert_eq!(
            decode_snapshot_v1(&[absent.as_bytes(), &tail].concat(), source.profile()).map(|_| ()),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
        let mut oversized = source.clone();
        oversized.local_olm_account.as_mut().unwrap().sealed_state =
            SealedState::from_sealed_bytes(&vec![188; MAX_LOCAL_OLM_ACCOUNT_BYTES + 1]).unwrap();
        assert_eq!(
            encode_snapshot_v1(&oversized),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
        source.local_olm_account.as_mut().unwrap().revision = 0;
        assert_eq!(
            encode_snapshot_v1(&source),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
    }

    #[test]
    fn snapshot_round_trip_retains_current_content_and_recovery_state() {
        let mut model = model();
        let manifest_nonce = StateAeadNonce::from_opaque_bytes([13; 12]).unwrap();
        let secrets_nonce = StateAeadNonce::from_opaque_bytes([14; 12]).unwrap();
        let ratchet_nonce = StateAeadNonce::from_opaque_bytes([20; 12]).unwrap();
        let prekey_claim = handle(21);
        let identity_state = IdentityStateRecord::new(
            handle(15),
            handle(16),
            1,
            handle(17),
            None,
            sealed(18),
            sealed(19),
            manifest_nonce,
            secrets_nonce,
        )
        .unwrap();
        let transaction = RepositoryTransaction::new_canonical(
            model.profile(),
            model.anchor(),
            vec![
                RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                    handle(4),
                    sealed(5),
                    sealed(6),
                )),
                RepositoryMutation::RecordRecoveryImportExact {
                    claim: handle(7),
                    transfer_digest: handle(12),
                },
                RepositoryMutation::RecordRecoveryExport {
                    claim: handle(8),
                    sealed_transfer: sealed(11),
                },
                RepositoryMutation::ImportTombstone(TombstoneRecord::new(handle(9), sealed(10))),
                RepositoryMutation::ClaimStateAeadNonce(manifest_nonce),
                RepositoryMutation::ClaimStateAeadNonce(secrets_nonce),
                RepositoryMutation::ConsumePrekey(prekey_claim),
                RepositoryMutation::ClaimStateAeadNonce(ratchet_nonce),
                RepositoryMutation::AdvanceRatchet(
                    RatchetAdvance::new_coupled(
                        handle(22),
                        0,
                        1,
                        sealed(23),
                        ratchet_nonce,
                        Some(prekey_claim),
                    )
                    .unwrap(),
                ),
                RepositoryMutation::InitializeIdentityState(identity_state.clone()),
            ],
        )
        .unwrap();
        model.transact(transaction).unwrap();

        let encoded = encode_snapshot_v1(&model).unwrap();
        let decoded = decode_snapshot_v1(encoded.as_bytes(), model.profile()).unwrap();
        assert_eq!(decoded.anchor(), model.anchor());
        assert!(decoded.has_content_material(handle(4)));
        assert!(decoded.has_recovery_import(handle(7)));
        assert_eq!(decoded.recovery_import_digest(handle(7)), Some(handle(12)));
        assert!(decoded.has_recovery_export(handle(8)));
        assert!(decoded.has_tombstone(handle(9)));
        assert_eq!(decoded.identity_state(), Some(&identity_state));
        assert_eq!(encode_snapshot_v1(&decoded).unwrap(), encoded);
        assert!(!format!("{encoded:?}").contains(&"05".repeat(16)));

        let mut reused_nonce = encoded.as_bytes().to_vec();
        let identity_nonce_offset = reused_nonce
            .windows(12)
            .rposition(|window| window == manifest_nonce.as_bytes())
            .unwrap();
        reused_nonce[identity_nonce_offset..identity_nonce_offset + 12]
            .copy_from_slice(&ratchet_nonce.as_bytes());
        assert!(matches!(
            decode_snapshot_v1(&reused_nonce, model.profile()),
            Err(RepositoryError::InvalidSnapshotEncoding)
        ));
    }

    #[test]
    fn snapshot_rejects_truncation_trailing_bytes_and_wrong_profile() {
        let model = model();
        let encoded = encode_snapshot_v1(&model).unwrap();
        for candidate in [
            &encoded.as_bytes()[..encoded.len() - 1],
            &[encoded.as_bytes(), &[0]].concat(),
        ] {
            assert!(matches!(
                decode_snapshot_v1(candidate, model.profile()),
                Err(RepositoryError::InvalidSnapshotEncoding)
            ));
        }
        assert!(matches!(
            decode_snapshot_v1(encoded.as_bytes(), RepositoryProfile::new(2, 1).unwrap()),
            Err(RepositoryError::InvalidSnapshotEncoding)
        ));
    }

    #[test]
    fn legacy_snapshot_endings_remain_exact_and_v2_marker_is_strict() {
        let empty = model();
        let markerless = encode_snapshot_v1(&empty).unwrap();
        let expected = [
            b"WBGRSP01".to_vec(),
            1_u16.to_be_bytes().to_vec(),
            1_u16.to_be_bytes().to_vec(),
            1_u64.to_be_bytes().to_vec(),
            vec![2; 16],
            vec![3; 32],
            vec![0; 14 * 4],
        ]
        .concat();
        assert_eq!(markerless.as_bytes(), expected);
        let decoded = decode_snapshot_v1(markerless.as_bytes(), empty.profile()).unwrap();
        assert_eq!(encode_snapshot_v1(&decoded).unwrap(), markerless);

        let mut unknown = markerless.as_bytes().to_vec();
        unknown.push(3);
        assert_eq!(
            decode_snapshot_v1(&unknown, empty.profile()).map(|_| ()),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
        let mut truncated = markerless.as_bytes().to_vec();
        truncated.push(2);
        assert_eq!(
            decode_snapshot_v1(&truncated, empty.profile()).map(|_| ()),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );

        let mut legacy_identity = model();
        let identity = identity(1, 172, None, 60, 61);
        legacy_identity
            .transact(transaction(
                &legacy_identity,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(60)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(61)),
                    RepositoryMutation::InitializeIdentityState(identity),
                ],
            ))
            .unwrap();
        let marker_one = encode_snapshot_v1(&legacy_identity).unwrap();
        let decoded = decode_snapshot_v1(marker_one.as_bytes(), legacy_identity.profile()).unwrap();
        assert_eq!(encode_snapshot_v1(&decoded).unwrap(), marker_one);

        let mut truncated_after_identity = marker_one.as_bytes().to_vec();
        truncated_after_identity.push(2);
        assert_eq!(
            decode_snapshot_v1(&truncated_after_identity, legacy_identity.profile()).map(|_| ()),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
    }

    #[test]
    fn pending_offer_uses_direct_v2_extension_and_round_trips_exactly() {
        let mut target = model();
        let recipient_key = [173; 32];
        let challenge = [174; 32];
        let offer = PendingRecoveryOfferRecord::new(
            handle(175),
            recipient_key,
            challenge,
            recovery_target_store_commitment(target.anchor(), recipient_key, challenge).unwrap(),
            10_000,
            sealed(176),
            sealed(177),
            nonce(62),
            nonce(63),
        )
        .unwrap();
        target
            .transact(transaction(
                &target,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(62)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(63)),
                    RepositoryMutation::RegisterPendingRecoveryOffer(offer.clone()),
                ],
            ))
            .unwrap();

        let encoded = encode_snapshot_v1(&target).unwrap();
        let mut legacy_prefix_model = target.clone();
        legacy_prefix_model.pending_recovery_offer = None;
        let legacy_prefix = encode_snapshot_v1(&legacy_prefix_model).unwrap();
        assert_eq!(
            encoded.as_bytes().get(legacy_prefix.len()),
            Some(&2),
            "a store without legacy identity uses marker 2 directly"
        );
        let decoded = decode_snapshot_v1(encoded.as_bytes(), target.profile()).unwrap();
        assert_eq!(decoded.pending_recovery_offer(), Some(&offer));
        assert_eq!(encode_snapshot_v1(&decoded).unwrap(), encoded);

        let mut overlap = target.clone();
        overlap.retired_recovery_offers.insert(offer.claim());
        assert_eq!(
            encode_snapshot_v1(&overlap),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
        let mut wrong_writer_binding = target.clone();
        wrong_writer_binding
            .pending_recovery_offer
            .as_mut()
            .unwrap()
            .target_store_commitment = handle(178);
        assert_eq!(
            encode_snapshot_v1(&wrong_writer_binding),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn complete_recovery_import_survives_snapshot_restart_atomically() {
        let mut target = model();
        let recipient_key = [178; 32];
        let challenge = [179; 32];
        let offer = PendingRecoveryOfferRecord::new(
            handle(180),
            recipient_key,
            challenge,
            recovery_target_store_commitment(target.anchor(), recipient_key, challenge).unwrap(),
            10_001,
            sealed(181),
            sealed(182),
            nonce(64),
            nonce(65),
        )
        .unwrap();
        target
            .transact(transaction(
                &target,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(64)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(65)),
                    RepositoryMutation::RegisterPendingRecoveryOffer(offer.clone()),
                ],
            ))
            .unwrap();

        let installed = identity(2, 183, Some(handle(184)), 66, 67);
        let installed_history = history(&installed, 185, 68);
        let batch = RecoveryImportBatch::new(
            vec![EncryptedContentRecord::new(
                handle(186),
                sealed(187),
                sealed(188),
            )],
            vec![TombstoneRecord::new(handle(189), sealed(190))],
            vec![
                RecoveryCatalogRecord::new(handle(186), sealed(191), nonce(69)),
                RecoveryCatalogRecord::new(handle(189), sealed(192), nonce(70)),
            ],
            vec![
                PinnedContactHistoryRecord::new(
                    handle(193),
                    4,
                    handle(194),
                    handle(195),
                    sealed(196),
                    nonce(71),
                )
                .unwrap(),
            ],
            vec![nonce(72), nonce(73)],
        )
        .unwrap();
        let install = RecoveryImportHistoryInstall::new(
            offer.claim(),
            handle(197),
            offer.target_store_commitment(),
            installed.clone(),
            installed_history.clone(),
            batch,
        )
        .unwrap();
        target
            .transact(transaction(
                &target,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(66)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(67)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(68)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(69)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(70)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(71)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(72)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(73)),
                    RepositoryMutation::CommitRecoveryImportHistory(install),
                ],
            ))
            .unwrap();

        let encoded = encode_snapshot_v1(&target).unwrap();
        let mut decoded = decode_snapshot_v1(encoded.as_bytes(), target.profile()).unwrap();
        assert_eq!(decoded.identity_state(), Some(&installed));
        assert_eq!(decoded.identity_history_state(), Some(&installed_history));
        assert!(decoded.pending_recovery_offer().is_none());
        assert!(decoded.has_retired_recovery_offer(offer.claim()));
        assert_eq!(
            decoded.recovery_import_digest(offer.claim()),
            Some(handle(197))
        );
        assert!(decoded.has_content_material(handle(186)));
        assert!(decoded.has_tombstone(handle(189)));
        assert_eq!(decoded.recovery_catalog_records().count(), 2);
        assert_eq!(decoded.pinned_contact_histories().count(), 1);
        assert_eq!(
            decoded.recovery_object_nonces.get(&handle(186)),
            Some(&nonce(72))
        );
        assert_eq!(
            decoded.recovery_object_nonces.get(&handle(189)),
            Some(&nonce(73))
        );
        assert!(decoded.recovery_catalog_is_complete());
        assert_eq!(encode_snapshot_v1(&decoded).unwrap(), encoded);

        let before_legacy_delete = decoded.anchor();
        assert_eq!(
            decoded.transact(transaction(
                &decoded,
                vec![RepositoryMutation::CryptoEraseOwned {
                    target: handle(186),
                    tombstone: TombstoneRecord::new(handle(186), sealed(198)),
                }],
            )),
            Err(RepositoryError::InvalidDeletionTransition)
        );
        assert_eq!(decoded.anchor(), before_legacy_delete);
        decoded
            .transact(transaction(
                &decoded,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(74)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(75)),
                    RepositoryMutation::CryptoEraseRecoveredOwned {
                        target: handle(186),
                        expected_wrapping_nonce: nonce(72),
                        tombstone: TombstoneRecord::new(handle(186), sealed(198)),
                        tombstone_nonce: nonce(74),
                    },
                    RepositoryMutation::PutRecoveryCatalogRecord(RecoveryCatalogRecord::new(
                        handle(186),
                        sealed(199),
                        nonce(75),
                    )),
                ],
            ))
            .unwrap();
        assert!(!decoded.has_content_material(handle(186)));
        assert!(decoded.has_tombstone(handle(186)));
        assert_eq!(
            decoded.recovered_object_state_nonce(handle(186)),
            Some(nonce(74))
        );
        assert!(decoded.recovery_catalog_is_complete());
        let after_delete = encode_snapshot_v1(&decoded).unwrap();
        let restarted = decode_snapshot_v1(after_delete.as_bytes(), decoded.profile()).unwrap();
        assert_eq!(
            restarted.recovered_object_state_nonce(handle(186)),
            Some(nonce(74))
        );
        assert!(restarted.has_tombstone(handle(186)));
        assert!(restarted.recovery_catalog_is_complete());
        assert_eq!(encode_snapshot_v1(&restarted).unwrap(), after_delete);
        let mut replayed_delete = restarted;
        let before_replayed_delete = replayed_delete.anchor();
        assert_eq!(
            replayed_delete.transact(transaction(
                &replayed_delete,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(76)),
                    RepositoryMutation::CryptoEraseRecoveredOwned {
                        target: handle(186),
                        expected_wrapping_nonce: nonce(74),
                        tombstone: TombstoneRecord::new(handle(186), sealed(198)),
                        tombstone_nonce: nonce(76),
                    },
                ],
            )),
            Err(RepositoryError::InvalidDeletionTransition)
        );
        assert_eq!(replayed_delete.anchor(), before_replayed_delete);
        assert!(!replayed_delete.has_state_aead_nonce(nonce(76)));

        let mut missing_retirement = target.clone();
        missing_retirement
            .retired_recovery_offers
            .remove(&offer.claim());
        assert_eq!(
            encode_snapshot_v1(&missing_retirement),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
    }

    #[test]
    fn source_export_reconciliation_record_survives_snapshot_restart() {
        let mut source = model();
        let genesis = identity(1, 198, None, 72, 73);
        let genesis_history = history(&genesis, 199, 74);
        source
            .transact(transaction(
                &source,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(72)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(73)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(74)),
                    RepositoryMutation::InitializeIdentityWithHistory {
                        identity: genesis.clone(),
                        history: genesis_history.clone(),
                    },
                ],
            ))
            .unwrap();
        let successor = IdentityStateRecord::new(
            genesis.identity_commitment(),
            genesis.local_device_commitment(),
            2,
            handle(200),
            Some(genesis.manifest_digest()),
            sealed(201),
            sealed(202),
            nonce(75),
            nonce(76),
        )
        .unwrap();
        let successor_history = history(&successor, 203, 77);
        let record = RecoveryExportHistoryRecord::new(
            sealed(204),
            nonce(78),
            handle(205),
            handle(206),
            2,
            successor.manifest_digest(),
            successor_history.history_digest(),
        )
        .unwrap();
        source
            .transact(transaction(
                &source,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(75)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(76)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(77)),
                    RepositoryMutation::ClaimStateAeadNonce(nonce(78)),
                    RepositoryMutation::CommitRecoveryExportHistory(
                        RecoveryExportHistoryAdvance::new(
                            handle(207),
                            record.clone(),
                            genesis.manifest_digest(),
                            genesis_history.history_digest(),
                            successor,
                            successor_history,
                        )
                        .unwrap(),
                    ),
                ],
            ))
            .unwrap();
        let encoded = encode_snapshot_v1(&source).unwrap();
        let decoded = decode_snapshot_v1(encoded.as_bytes(), source.profile()).unwrap();
        assert_eq!(decoded.recovery_export_history(handle(207)), Some(&record));
        assert_eq!(encode_snapshot_v1(&decoded).unwrap(), encoded);

        let mut missing_transfer_nonce = source.clone();
        missing_transfer_nonce.state_aead_nonces.remove(&nonce(78));
        assert_eq!(
            encode_snapshot_v1(&missing_transfer_nonce),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
        let mut duplicate_transfer_nonce = source.clone();
        duplicate_transfer_nonce
            .recovery_export_history
            .get_mut(&handle(207))
            .unwrap()
            .transfer_nonce = nonce(75);
        assert_eq!(
            encode_snapshot_v1(&duplicate_transfer_nonce),
            Err(RepositoryError::InvalidSnapshotEncoding)
        );
    }
}
