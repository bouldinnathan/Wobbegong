use std::fmt::{Debug, Formatter};

use sha2::{Digest, Sha256};
use wobbegong_carrier_api::{
    CarrierEvidence, CarrierReceipt, DurableOperationId, ExactCiphertext, Expiry, Lane,
    OpaqueReceiptId, OpaqueRouteHandle, SealedSubmission,
};

use super::{
    AttemptNonce, AttemptState, AuthenticatedStoreTip, DeletionState, DeliveryAttempt,
    EncryptedContentRecord, EventCommitIntent, IdentityHistoryStateRecord, IdentityStateRecord,
    IncomingAckQueueBatch, IncomingCommitBatch, IncomingPrekeyAdvance, LocalIdentityHistoryAdvance,
    LocalOlmAccountRecord, MAX_INCOMING_ACK_RESULT_BYTES, MAX_LOCAL_OLM_ACCOUNT_BYTES,
    MAX_MUTATIONS_PER_TRANSACTION, MAX_OUTBOX_OPERATIONS, MAX_PENDING_INCOMING_ACK_BYTES,
    MAX_RECOVERY_IMPORT_BATCH_BYTES, MAX_RECOVERY_IMPORT_CONTACTS, MAX_RECOVERY_TRANSFER_ITEMS,
    MAX_SEALED_STATE_BYTES, OpaqueAckClaim, OpaqueStateHandle, OutboxIntent, PendingIncomingAck,
    PendingRecoveryOfferRecord, PinnedContactHistoryRecord, RatchetAdvance, RecoveryCatalogRecord,
    RecoveryExportHistoryAdvance, RecoveryExportHistoryRecord, RecoveryExportIdentityAdvance,
    RecoveryImportBatch, RecoveryImportHistoryInstall, RecoveryImportHistoryResult,
    RecoveryImportIdentityInstall, RepositoryError, RepositoryMutation, RepositoryProfile,
    RepositoryTransaction, SealedState, StateAeadNonce, StoreAnchor, StoreGeneration,
    TombstoneRecord, WriterEpoch,
};

const MAGIC: &[u8; 8] = b"WBGRTX01";
const TIP_DOMAIN: &[u8] = b"wobbegong/repository-transaction-tip/v1\0";
const HEADER_BYTES: usize = 8 + 2 + 2 + 8 + 16 + 32 + 32;

/// Maximum complete canonical repository transaction accepted by v1 evidence.
///
/// This is independent of each sealed-value limit and prevents one transaction
/// from approaching the one-gibibyte theoretical mutation maximum.
pub const MAX_ENCODED_TRANSACTION_BYTES: usize = 8 * 1024 * 1024;

/// Maximum per-call transaction decoder backing, excluding the borrowed input.
/// Includes owned values and conservative temporary construction/validation
/// storage. This is not caller, native SQL, allocator/RSS or shared admission.
pub const MAX_TRANSACTION_DECODE_BACKING_BYTES: usize = 64 * 1024 * 1024;

const _: () = assert!(MAX_RECOVERY_IMPORT_BATCH_BYTES < MAX_ENCODED_TRANSACTION_BYTES);

/// Exact bounded canonical bytes with redacted diagnostics.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalRepositoryTransaction(Vec<u8>);

impl CanonicalRepositoryTransaction {
    /// Borrows exact transaction bytes for encrypted persistence.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the exact encoded byte length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Canonical transactions are never empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Consumes the wrapper without altering the exact bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl Debug for CanonicalRepositoryTransaction {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CanonicalRepositoryTransaction")
            .field("bytes", &"[REDACTED]")
            .field("len", &self.0.len())
            .finish()
    }
}

pub(super) fn new_canonical_transaction(
    profile: RepositoryProfile,
    expected_anchor: StoreAnchor,
    mutations: Vec<RepositoryMutation>,
) -> Result<RepositoryTransaction, RepositoryError> {
    validate_mutation_count(mutations.len())?;
    let (new_tip, body_len) = measure_and_hash_mutations(profile, expected_anchor, &mutations)?;
    let transaction = RepositoryTransaction::new(
        expected_anchor.generation(),
        expected_anchor.writer_epoch(),
        expected_anchor.tip(),
        new_tip,
        mutations,
    )?;
    complete_length(body_len)?;
    Ok(transaction)
}

/// Encodes one exact v1 repository transaction and verifies its committed tip.
///
/// # Errors
///
/// Noncanonical tips, invalid nested values, and oversized output are rejected.
pub fn encode_transaction_v1(
    profile: RepositoryProfile,
    transaction: &RepositoryTransaction,
) -> Result<CanonicalRepositoryTransaction, RepositoryError> {
    let length = validate_transaction_v1(profile, transaction)?;
    let mut output = Encoder::exact(length);
    write_transaction(&mut output, profile, transaction)?;
    if output.length != length {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    Ok(CanonicalRepositoryTransaction(output.finish()))
}

fn write_transaction(
    output: &mut Encoder<'_>,
    profile: RepositoryProfile,
    transaction: &RepositoryTransaction,
) -> Result<(), RepositoryError> {
    output.bytes(MAGIC)?;
    output.u16(profile.schema_version())?;
    output.u16(profile.wire_profile())?;
    output.u64(transaction.expected_generation.get())?;
    output.bytes(&transaction.expected_writer_epoch.as_bytes())?;
    output.bytes(&transaction.expected_store_tip.as_bytes())?;
    output.bytes(&transaction.new_store_tip.as_bytes())?;
    write_mutations(output, &transaction.mutations)
}

/// Checks canonical fields, size and the exact transaction tip without collecting
/// payload bytes. Returns the complete encoded length, including its header.
///
/// This is encoding validation, not authentication or permission to mutate a
/// repository. Current-anchor, coupling and mutation checks remain separate.
/// # Errors
/// Rejects exactly the noncanonical tips, invalid nested values and size limits
/// checked by [`encode_transaction_v1`], without allocating its output buffer.
pub fn validate_transaction_v1(
    profile: RepositoryProfile,
    transaction: &RepositoryTransaction,
) -> Result<usize, RepositoryError> {
    validate_mutation_count(transaction.mutations.len())?;
    let (derived, body_len) = measure_and_hash_mutations(
        profile,
        transaction.expected_anchor(),
        &transaction.mutations,
    )?;
    if derived != transaction.new_store_tip {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }

    complete_length(body_len)
}

/// Strictly decodes and revalidates one exact canonical v1 transaction.
///
/// # Errors
///
/// Wrong profile, truncation, unknown tags, invalid nested constructors,
/// noncanonical tips, trailing bytes, and size-limit violations are rejected.
/// Decoded ownership and temporary backing above the fixed ceiling are rejected
/// before the allocation that would exceed it.
pub fn decode_transaction_v1(
    bytes: &[u8],
    expected_profile: RepositoryProfile,
) -> Result<RepositoryTransaction, RepositoryError> {
    decode_transaction_v1_with_backing_limit(
        bytes,
        expected_profile,
        MAX_TRANSACTION_DECODE_BACKING_BYTES,
    )
}

/// Decodes under a caller backing limit no greater than the fixed decoder ceiling.
///
/// Charges typed vectors/boxes, payload copies and conservative constructor and
/// validation scratch before allocation. Nested payloads share the same budget;
/// dropped temporaries earn no credit. Caller-owned input, other retained state,
/// native SQL/custody, stack and allocator/RSS internals remain separate scopes.
/// Canonicality, committed-tip and semantic checks remain mandatory.
///
/// # Errors
/// Returns [`RepositoryError::CapacityExceeded`] on backing exhaustion or checked
/// accounting overflow, and the ordinary decoder's errors for malformed input.
pub fn decode_transaction_v1_with_backing_limit(
    bytes: &[u8],
    expected_profile: RepositoryProfile,
    limit: usize,
) -> Result<RepositoryTransaction, RepositoryError> {
    let budget = super::decode_budget::Budget::new(limit.min(MAX_TRANSACTION_DECODE_BACKING_BYTES));
    budget.finish(decode_transaction_inner(bytes, expected_profile, &budget))
}

fn decode_transaction_inner(
    bytes: &[u8],
    expected_profile: RepositoryProfile,
    budget: &super::decode_budget::Budget,
) -> Result<RepositoryTransaction, RepositoryError> {
    if bytes.is_empty() || bytes.len() > MAX_ENCODED_TRANSACTION_BYTES {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    budget.charge(Ok(std::mem::size_of::<RepositoryTransaction>()))?;
    let mut decoder = Decoder::budgeted(bytes, budget);
    if decoder.take(MAGIC.len())? != MAGIC {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    let profile = RepositoryProfile::new(decoder.u16()?, decoder.u16()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    if profile != expected_profile {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    let generation = StoreGeneration::new(decoder.u64()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let writer_epoch = WriterEpoch::from_opaque_bytes(decoder.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let expected_tip = AuthenticatedStoreTip::from_opaque_bytes(decoder.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let new_tip = AuthenticatedStoreTip::from_opaque_bytes(decoder.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let count = decoder.count(MAX_MUTATIONS_PER_TRANSACTION)?;
    if count == 0 {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    let mut mutations = decoder.vector(count)?;
    for _ in 0..count {
        let tag = decoder.u8()?;
        let payload_len = decoder.length(MAX_ENCODED_TRANSACTION_BYTES)?;
        let mut payload = decoder.payload(payload_len)?;
        let mutation = decode_mutation(tag, &mut payload)?;
        if !payload.finished() {
            return Err(RepositoryError::InvalidTransactionEncoding);
        }
        mutations.push(mutation);
    }
    if !decoder.finished() {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    let transaction =
        RepositoryTransaction::new(generation, writer_epoch, expected_tip, new_tip, mutations)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let length = validate_transaction_v1(profile, &transaction)?;
    if length != bytes.len() {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    let mut comparison = Encoder::comparing(bytes, MAX_ENCODED_TRANSACTION_BYTES)?;
    write_transaction(&mut comparison, profile, &transaction)?;
    comparison.finish_comparison()?;
    Ok(transaction)
}

fn validate_mutation_count(count: usize) -> Result<(), RepositoryError> {
    if count == 0 || count > MAX_MUTATIONS_PER_TRANSACTION {
        return Err(RepositoryError::InvalidTransactionSize);
    }
    Ok(())
}

#[cfg(test)]
fn derive_tip(
    profile: RepositoryProfile,
    expected: StoreAnchor,
    body: &[u8],
) -> Result<AuthenticatedStoreTip, RepositoryError> {
    let mut hash = tip_hasher(profile, expected, body.len())?;
    hash.update(body);
    AuthenticatedStoreTip::from_opaque_bytes(hash.finalize().into())
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

fn tip_hasher(
    profile: RepositoryProfile,
    expected: StoreAnchor,
    body_len: usize,
) -> Result<Sha256, RepositoryError> {
    let mut hash = Sha256::new();
    hash.update(TIP_DOMAIN);
    hash.update(profile.schema_version().to_be_bytes());
    hash.update(profile.wire_profile().to_be_bytes());
    hash.update(expected.generation().get().to_be_bytes());
    hash.update(expected.writer_epoch().as_bytes());
    hash.update(expected.tip().as_bytes());
    hash.update(
        u64::try_from(body_len)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)?
            .to_be_bytes(),
    );
    Ok(hash)
}

#[cfg(test)]
fn encode_mutations(mutations: &[RepositoryMutation]) -> Result<Vec<u8>, RepositoryError> {
    let mut output = Encoder::new();
    output.u32_len(mutations.len())?;
    for mutation in mutations {
        let (tag, payload) = encode_mutation(mutation)?;
        output.u8(tag)?;
        output.u32_len(payload.len())?;
        output.bytes(&payload)?;
    }
    Ok(output.finish())
}

fn complete_length(body: usize) -> Result<usize, RepositoryError> {
    body.checked_add(HEADER_BYTES)
        .filter(|length| *length <= MAX_ENCODED_TRANSACTION_BYTES)
        .ok_or(RepositoryError::InvalidTransactionEncoding)
}

// Counting and hashing use the same field writers as the canonical output. They
// own no growing buffer. The length remains part of the original tip transcript.
fn measure_and_hash_mutations(
    profile: RepositoryProfile,
    anchor: StoreAnchor,
    mutations: &[RepositoryMutation],
) -> Result<(AuthenticatedStoreTip, usize), RepositoryError> {
    let mut measure = Encoder::counting();
    write_mutations(&mut measure, mutations)?;
    let length = measure.length;
    let mut hashed = Encoder::hashing(tip_hasher(profile, anchor, length)?);
    write_mutations(&mut hashed, mutations)?;
    if hashed.length != length {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    let Output::Hash(hash) = hashed.output else {
        unreachable!("fixed hash encoder");
    };
    let tip = AuthenticatedStoreTip::from_opaque_bytes(hash.finalize().into())
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    Ok((tip, length))
}

fn write_mutations(
    output: &mut Encoder,
    mutations: &[RepositoryMutation],
) -> Result<(), RepositoryError> {
    output.u32_len(mutations.len())?;
    for mutation in mutations {
        let mut measure = Encoder::counting();
        let tag = write_mutation(&mut measure, mutation)?;
        output.u8(tag)?;
        output.u32_len(measure.length)?;
        let start = output.length;
        if write_mutation(output, mutation)? != tag
            || output.length.checked_sub(start) != Some(measure.length)
        {
            return Err(RepositoryError::InvalidTransactionEncoding);
        }
    }
    Ok(())
}

#[cfg(test)]
fn encode_mutation(mutation: &RepositoryMutation) -> Result<(u8, Vec<u8>), RepositoryError> {
    let mut output = Encoder::new();
    let tag = write_mutation(&mut output, mutation)?;
    Ok((tag, output.finish()))
}

#[allow(clippy::too_many_lines)]
fn write_mutation(
    output: &mut Encoder,
    mutation: &RepositoryMutation,
) -> Result<u8, RepositoryError> {
    let tag = match mutation {
        RepositoryMutation::StageContactRevocationV1(record) => {
            super::contact_revocation_outbox::encode(output, record)?;
            47
        }
        RepositoryMutation::RemoveContactRevocationV1 { operation, receipt } => {
            output.bytes(&operation.as_bytes())?;
            output.bytes(&receipt.as_bytes())?;
            48
        }
        RepositoryMutation::ReserveContactRevocationRetryV1 {
            expected_nonce,
            record,
        } => {
            output.bytes(&expected_nonce.as_bytes())?;
            super::contact_revocation_outbox::encode(output, record)?;
            49
        }
        RepositoryMutation::RecordRouteFailoverV1(record) => {
            super::route_failover_codec::encode(output, record)?;
            44
        }
        RepositoryMutation::RecordRetainedInnerV1(record) => {
            super::retained_inner_codec::encode(output, record)?;
            43
        }
        RepositoryMutation::PutEncryptedContent(record) => {
            output.bytes(&record.handle.as_bytes())?;
            output.sealed(&record.sealed_content)?;
            output.sealed(&record.wrapped_content_key)?;
            0
        }
        RepositoryMutation::AdvanceRatchet(advance) => {
            encode_ratchet_advance(output, advance)?;
            1
        }
        RepositoryMutation::ClaimReplay(claim) => {
            output.bytes(&claim.as_bytes())?;
            2
        }
        RepositoryMutation::RecordEventCommit(intent) => {
            output.bytes(&intent.replay_claim.as_bytes())?;
            output.bytes(&intent.content_handle.as_bytes())?;
            output.bytes(&intent.request_digest)?;
            output.u32_len(intent.operation_ids.len())?;
            for operation_id in &intent.operation_ids {
                output.bytes(&operation_id.as_bytes())?;
            }
            3
        }
        RepositoryMutation::ConsumePrekey(claim) => {
            output.bytes(&claim.as_bytes())?;
            4
        }
        RepositoryMutation::ClaimStateAeadNonce(nonce) => {
            output.bytes(&nonce.as_bytes())?;
            5
        }
        RepositoryMutation::PutOutboxIntent(intent) => {
            encode_submission(output, intent.submission())?;
            output.u16(intent.expected_device_acknowledgements())?;
            6
        }
        RepositoryMutation::PutDeliveryAttempt(attempt) => {
            output.bytes(&attempt.operation_id.as_bytes())?;
            output.u32(attempt.sequence)?;
            output.bytes(&attempt.nonce.as_bytes())?;
            encode_submission(output, &attempt.exact_outer)?;
            7
        }
        RepositoryMutation::SetAttemptState {
            operation_id,
            sequence,
            state,
        } => {
            output.bytes(&operation_id.as_bytes())?;
            output.u32(*sequence)?;
            encode_attempt_state(output, *state)?;
            8
        }
        RepositoryMutation::RecordVerifiedDeviceAck {
            operation_id,
            claim,
        } => {
            output.bytes(&operation_id.as_bytes())?;
            output.bytes(&claim.as_bytes())?;
            9
        }
        RepositoryMutation::PutReassembly {
            handle,
            sealed_state,
        } => {
            output.bytes(&handle.as_bytes())?;
            output.sealed(sealed_state)?;
            10
        }
        RepositoryMutation::RecordLegacyRecoveryImport(claim) => {
            output.bytes(&claim.as_bytes())?;
            11
        }
        RepositoryMutation::CryptoEraseOwned { target, tombstone } => {
            output.bytes(&target.as_bytes())?;
            encode_tombstone(output, tombstone)?;
            12
        }
        RepositoryMutation::SetDeletionState { target, state } => {
            output.bytes(&target.as_bytes())?;
            output.u8(deletion_tag(*state))?;
            13
        }
        RepositoryMutation::RecordRecoveryExport {
            claim,
            sealed_transfer,
        } => {
            output.bytes(&claim.as_bytes())?;
            output.sealed(sealed_transfer)?;
            14
        }
        RepositoryMutation::ImportTombstone(tombstone) => {
            encode_tombstone(output, tombstone)?;
            15
        }
        RepositoryMutation::RecordRecoveryImportExact {
            claim,
            transfer_digest,
        } => {
            output.bytes(&claim.as_bytes())?;
            output.bytes(&transfer_digest.as_bytes())?;
            16
        }
        RepositoryMutation::InitializeIdentityState(state) => {
            encode_identity_state(output, state)?;
            17
        }
        RepositoryMutation::CommitRecoveryExportIdentity(advance) => {
            output.bytes(&advance.claim.as_bytes())?;
            output.sealed(&advance.sealed_transfer)?;
            output.bytes(&advance.expected_manifest_digest.as_bytes())?;
            encode_identity_state(output, &advance.successor)?;
            18
        }
        RepositoryMutation::CommitRecoveryImportIdentity(install) => {
            output.bytes(&install.claim.as_bytes())?;
            output.bytes(&install.transfer_digest.as_bytes())?;
            encode_identity_state(output, &install.installed)?;
            19
        }
        RepositoryMutation::InitializeIdentityWithHistory { identity, history } => {
            encode_identity_state(output, identity)?;
            encode_identity_history_state(output, history)?;
            20
        }
        RepositoryMutation::CommitRecoveryExportHistory(advance) => {
            output.bytes(&advance.claim.as_bytes())?;
            encode_recovery_export_history_record(output, &advance.record)?;
            output.bytes(&advance.expected_manifest_digest.as_bytes())?;
            output.bytes(&advance.expected_history_digest.as_bytes())?;
            encode_identity_state(output, &advance.successor)?;
            encode_identity_history_state(output, &advance.successor_history)?;
            21
        }
        RepositoryMutation::AdvanceLocalIdentityHistory(advance) => {
            output.bytes(&advance.expected_manifest_digest.as_bytes())?;
            output.bytes(&advance.expected_history_digest.as_bytes())?;
            encode_identity_state(output, &advance.successor)?;
            encode_identity_history_state(output, &advance.successor_history)?;
            46
        }
        RepositoryMutation::RegisterPendingRecoveryOffer(record) => {
            encode_pending_recovery_offer(output, record)?;
            22
        }
        RepositoryMutation::RetirePendingRecoveryOffer { claim } => {
            output.bytes(&claim.as_bytes())?;
            23
        }
        RepositoryMutation::CommitRecoveryImportHistory(install) => {
            output.bytes(&install.claim.as_bytes())?;
            output.bytes(&install.target_store_commitment.as_bytes())?;
            encode_identity_state(output, &install.installed)?;
            encode_identity_history_state(output, &install.installed_history)?;
            encode_recovery_import_history_result(output, &install.result)?;
            encode_recovery_import_batch(output, &install.batch)?;
            24
        }
        RepositoryMutation::PutRecoveryCatalogRecord(record) => {
            encode_recovery_catalog_record(output, record)?;
            25
        }
        RepositoryMutation::PutPinnedContactHistory {
            expected_history_digest,
            record,
        } => {
            encode_option_array(
                output,
                expected_history_digest.map(OpaqueStateHandle::as_bytes),
            )?;
            encode_pinned_contact_history(output, record)?;
            26
        }
        RepositoryMutation::PutRecoverableEncryptedContent {
            record,
            wrapping_nonce,
        } => {
            output.bytes(&record.handle.as_bytes())?;
            output.sealed(&record.sealed_content)?;
            output.sealed(&record.wrapped_content_key)?;
            output.bytes(&wrapping_nonce.as_bytes())?;
            27
        }
        RepositoryMutation::CryptoEraseRecoveredOwned {
            target,
            expected_wrapping_nonce,
            tombstone,
            tombstone_nonce,
        } => {
            output.bytes(&target.as_bytes())?;
            output.bytes(&expected_wrapping_nonce.as_bytes())?;
            encode_tombstone(output, tombstone)?;
            output.bytes(&tombstone_nonce.as_bytes())?;
            28
        }
        RepositoryMutation::AdvanceLocalOlmAccount {
            expected_revision,
            record,
        } => {
            output.u64(*expected_revision)?;
            encode_local_olm_account(output, record)?;
            29
        }
        RepositoryMutation::CommitIncoming(batch) => {
            encode_incoming_batch(output, batch)?;
            30
        }
        RepositoryMutation::CommitIncomingAckQueue(batch) => {
            batch
                .validate()
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            output.bytes(&batch.incoming_claim.as_bytes())?;
            output.bytes(&batch.pending_ack_nonce.as_bytes())?;
            encode_ratchet_advance(output, &batch.ratchet)?;
            encode_submission(output, batch.outbox.submission())?;
            output.u16(batch.outbox.expected_device_acknowledgements())?;
            output.bytes(&batch.attempt.operation_id.as_bytes())?;
            output.u32(batch.attempt.sequence)?;
            output.bytes(&batch.attempt.nonce.as_bytes())?;
            encode_submission(output, &batch.attempt.exact_outer)?;
            output.sealed(&batch.sealed_result)?;
            output.bytes(&batch.result_nonce.as_bytes())?;
            31
        }
        RepositoryMutation::RecordSentEventAckContext(context) => {
            super::ack_receive_codec::encode_context(output, context)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            32
        }
        RepositoryMutation::CommitReceivedDeviceAck(batch) => {
            super::ack_receive_codec::encode_batch(output, batch)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            33
        }
        RepositoryMutation::ReserveCarrierRetryV1(request) => {
            super::carrier_retry_codec::encode(output, request)?;
            45
        }
        RepositoryMutation::BeginCarrierCall(begin) => {
            super::carrier_journal_codec::encode_begin(output, begin)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            34
        }
        RepositoryMutation::CompleteCarrierCall(completion) => {
            super::carrier_journal_codec::encode_completion(output, completion)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            35
        }
        RepositoryMutation::RecordFileExportIntent(intent) => {
            super::file_export_codec::encode_intent(output, intent)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            36
        }
        RepositoryMutation::PublishStoredRouteV1 {
            expected_epoch,
            record,
            prekey_claim,
        } => {
            output.u64(*expected_epoch)?;
            super::route_state_codec::encode(output, record)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            output.u8(u8::from(prekey_claim.is_some()))?;
            if let Some(claim) = prekey_claim {
                output.bytes(&claim.as_bytes())?;
            }
            41
        }
        RepositoryMutation::AdvanceStoredRouteV1 {
            expected_epoch,
            record,
        } => {
            output.u64(*expected_epoch)?;
            super::route_state_codec::encode(output, record)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            40
        }
        RepositoryMutation::BeginContactConfirmation(intent) => {
            super::contact_intent_codec::encode_intent(output, intent)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            37
        }
        RepositoryMutation::BeginContactConfirmationWithInvite {
            intent,
            invite_commitment,
        } => {
            output.bytes(&invite_commitment.as_bytes())?;
            super::contact_intent_codec::encode_intent(output, intent)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            42
        }
        RepositoryMutation::ApplyContactConfirmation(apply) => {
            super::contact_intent_codec::encode_apply(output, apply)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            38
        }
        RepositoryMutation::AbandonContactConfirmation(claim) => {
            super::contact_intent_codec::encode_claim(output, *claim)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            39
        }
    };
    Ok(tag)
}

pub(super) fn encode_ratchet_advance(
    output: &mut Encoder,
    advance: &RatchetAdvance,
) -> Result<(), RepositoryError> {
    output.bytes(&advance.handle.as_bytes())?;
    output.u64(advance.expected_version)?;
    output.u64(advance.new_version)?;
    output.sealed(&advance.sealed_state)?;
    encode_option_array(
        output,
        advance.state_aead_nonce.map(StateAeadNonce::as_bytes),
    )?;
    encode_option_array(
        output,
        advance
            .first_use_prekey_claim
            .map(OpaqueStateHandle::as_bytes),
    )
}

#[allow(clippy::too_many_lines)]
fn decode_mutation(
    tag: u8,
    input: &mut Decoder<'_>,
) -> Result<RepositoryMutation, RepositoryError> {
    match tag {
        0 => Ok(RepositoryMutation::PutEncryptedContent(
            EncryptedContentRecord::new(decode_handle(input)?, input.sealed()?, input.sealed()?),
        )),
        1 => decode_ratchet_advance(input).map(RepositoryMutation::AdvanceRatchet),
        2 => Ok(RepositoryMutation::ClaimReplay(decode_handle(input)?)),
        3 => {
            let replay_claim = decode_handle(input)?;
            let content_handle = decode_handle(input)?;
            let request_digest = input.array()?;
            let count = input.count(MAX_OUTBOX_OPERATIONS)?;
            if count == 0 {
                return Err(RepositoryError::InvalidTransactionEncoding);
            }
            let mut operation_ids = input.vector(count)?;
            for _ in 0..count {
                operation_ids.push(decode_operation(input)?);
            }
            input.charge(super::snapshot_backing::collection(count))?;
            EventCommitIntent::new(replay_claim, content_handle, request_digest, operation_ids)
                .map(RepositoryMutation::RecordEventCommit)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)
        }
        4 => Ok(RepositoryMutation::ConsumePrekey(decode_handle(input)?)),
        5 => StateAeadNonce::from_opaque_bytes(input.array()?)
            .map(RepositoryMutation::ClaimStateAeadNonce)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        6 => {
            let submission = decode_submission(input)?;
            let expected = input.u16()?;
            Ok(RepositoryMutation::PutOutboxIntent(OutboxIntent::new(
                submission, expected,
            )))
        }
        7 => {
            let operation_id = decode_operation(input)?;
            let sequence = input.u32()?;
            let nonce = AttemptNonce::from_opaque_bytes(input.array()?)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            let exact_outer = decode_submission(input)?;
            DeliveryAttempt::new(operation_id, sequence, nonce, exact_outer)
                .map(RepositoryMutation::PutDeliveryAttempt)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)
        }
        8 => Ok(RepositoryMutation::SetAttemptState {
            operation_id: decode_operation(input)?,
            sequence: input.u32()?,
            state: decode_attempt_state(input)?,
        }),
        9 => Ok(RepositoryMutation::RecordVerifiedDeviceAck {
            operation_id: decode_operation(input)?,
            claim: OpaqueAckClaim::from_opaque_bytes(input.array()?)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
        }),
        10 => Ok(RepositoryMutation::PutReassembly {
            handle: decode_handle(input)?,
            sealed_state: input.sealed()?,
        }),
        11 => Ok(RepositoryMutation::RecordLegacyRecoveryImport(
            decode_handle(input)?,
        )),
        12 => Ok(RepositoryMutation::CryptoEraseOwned {
            target: decode_handle(input)?,
            tombstone: decode_tombstone(input)?,
        }),
        13 => Ok(RepositoryMutation::SetDeletionState {
            target: decode_handle(input)?,
            state: decode_deletion(input.u8()?)?,
        }),
        14 => Ok(RepositoryMutation::RecordRecoveryExport {
            claim: decode_handle(input)?,
            sealed_transfer: input.sealed()?,
        }),
        15 => Ok(RepositoryMutation::ImportTombstone(decode_tombstone(
            input,
        )?)),
        16 => Ok(RepositoryMutation::RecordRecoveryImportExact {
            claim: decode_handle(input)?,
            transfer_digest: decode_handle(input)?,
        }),
        17 => decode_identity_state(input).map(RepositoryMutation::InitializeIdentityState),
        18 => {
            let claim = decode_handle(input)?;
            let sealed_transfer = input.sealed()?;
            let expected_manifest_digest = decode_handle(input)?;
            let successor = decode_identity_state(input)?;
            RecoveryExportIdentityAdvance::new(
                claim,
                sealed_transfer,
                expected_manifest_digest,
                successor,
            )
            .map(RepositoryMutation::CommitRecoveryExportIdentity)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)
        }
        19 => RecoveryImportIdentityInstall::new(
            decode_handle(input)?,
            decode_handle(input)?,
            decode_identity_state(input)?,
        )
        .map(RepositoryMutation::CommitRecoveryImportIdentity)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        20 => Ok(RepositoryMutation::InitializeIdentityWithHistory {
            identity: decode_identity_state(input)?,
            history: decode_identity_history_state(input)?,
        }),
        21 => {
            let claim = decode_handle(input)?;
            let record = decode_recovery_export_history_record(input)?;
            let expected_manifest_digest = decode_handle(input)?;
            let expected_history_digest = decode_handle(input)?;
            let successor = decode_identity_state(input)?;
            let successor_history = decode_identity_history_state(input)?;
            RecoveryExportHistoryAdvance::new(
                claim,
                record,
                expected_manifest_digest,
                expected_history_digest,
                successor,
                successor_history,
            )
            .map(RepositoryMutation::CommitRecoveryExportHistory)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)
        }
        22 => decode_pending_recovery_offer(input)
            .map(RepositoryMutation::RegisterPendingRecoveryOffer),
        23 => Ok(RepositoryMutation::RetirePendingRecoveryOffer {
            claim: decode_handle(input)?,
        }),
        24 => {
            let claim = decode_handle(input)?;
            let target_store_commitment = decode_handle(input)?;
            let installed = decode_identity_state(input)?;
            let installed_history = decode_identity_history_state(input)?;
            let result = decode_recovery_import_history_result(input)?;
            let batch = decode_recovery_import_batch(input)?;
            if result.successor_history_digest != installed_history.history_digest {
                return Err(RepositoryError::InvalidTransactionEncoding);
            }
            RecoveryImportHistoryInstall::new(
                claim,
                result.transfer_set_digest,
                target_store_commitment,
                installed,
                installed_history,
                batch,
            )
            .and_then(|install| {
                if install.result == result {
                    Ok(RepositoryMutation::CommitRecoveryImportHistory(install))
                } else {
                    Err(RepositoryError::InvalidRecoveryImport)
                }
            })
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)
        }
        25 => Ok(RepositoryMutation::PutRecoveryCatalogRecord(
            decode_recovery_catalog_record(input)?,
        )),
        26 => {
            let expected_history_digest = decode_option_array::<32>(input)?
                .map(OpaqueStateHandle::from_opaque_bytes)
                .transpose()
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            Ok(RepositoryMutation::PutPinnedContactHistory {
                expected_history_digest,
                record: decode_pinned_contact_history(input)?,
            })
        }
        27 => Ok(RepositoryMutation::PutRecoverableEncryptedContent {
            record: EncryptedContentRecord::new(
                decode_handle(input)?,
                input.sealed()?,
                input.sealed()?,
            ),
            wrapping_nonce: StateAeadNonce::from_opaque_bytes(input.array()?)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
        }),
        28 => Ok(RepositoryMutation::CryptoEraseRecoveredOwned {
            target: decode_handle(input)?,
            expected_wrapping_nonce: StateAeadNonce::from_opaque_bytes(input.array()?)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
            tombstone: decode_tombstone(input)?,
            tombstone_nonce: StateAeadNonce::from_opaque_bytes(input.array()?)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
        }),
        29 => Ok(RepositoryMutation::AdvanceLocalOlmAccount {
            expected_revision: input.u64()?,
            record: decode_local_olm_account(input)?,
        }),
        30 => decode_incoming_batch(input)
            .and_then(|batch| input.boxed(batch).map(RepositoryMutation::CommitIncoming)),
        31 => decode_incoming_ack_queue(input)
            .and_then(|batch| {
                input
                    .boxed(batch)
                    .map(RepositoryMutation::CommitIncomingAckQueue)
            })
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        32 => super::ack_receive_codec::decode_context(input)
            .map(RepositoryMutation::RecordSentEventAckContext)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        33 => super::ack_receive_codec::decode_batch(input)
            .and_then(|batch| {
                input
                    .boxed(batch)
                    .map(RepositoryMutation::CommitReceivedDeviceAck)
            })
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        34 => super::carrier_journal_codec::decode_begin(input)
            .map(RepositoryMutation::BeginCarrierCall)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        35 => super::carrier_journal_codec::decode_completion(input)
            .map(RepositoryMutation::CompleteCarrierCall)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        36 => super::file_export_codec::decode_intent(input)
            .and_then(|intent| {
                input
                    .boxed(intent)
                    .map(RepositoryMutation::RecordFileExportIntent)
            })
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        37 => super::contact_intent_codec::decode_intent(input)
            .and_then(|v| {
                input
                    .boxed(v)
                    .map(RepositoryMutation::BeginContactConfirmation)
            })
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        38 => super::contact_intent_codec::decode_apply(input)
            .and_then(|v| {
                input
                    .boxed(v)
                    .map(RepositoryMutation::ApplyContactConfirmation)
            })
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        39 => super::contact_intent_codec::decode_claim(input)
            .map(RepositoryMutation::AbandonContactConfirmation)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        49 => {
            let expected_nonce = StateAeadNonce::from_opaque_bytes(input.array()?)?;
            let record = super::contact_revocation_outbox::decode(input)?;
            Ok(RepositoryMutation::ReserveContactRevocationRetryV1 {
                expected_nonce,
                record: input.boxed(record)?,
            })
        }
        48 => Ok(RepositoryMutation::RemoveContactRevocationV1 {
            operation: decode_handle(input)?,
            receipt: decode_handle(input)?,
        }),
        47 => {
            let record = super::contact_revocation_outbox::decode(input)?;
            input
                .boxed(record)
                .map(RepositoryMutation::StageContactRevocationV1)
        }
        46 => {
            let advance = LocalIdentityHistoryAdvance::new(
                decode_handle(input)?,
                decode_handle(input)?,
                decode_identity_state(input)?,
                decode_identity_history_state(input)?,
            )
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            input
                .boxed(advance)
                .map(RepositoryMutation::AdvanceLocalIdentityHistory)
        }
        45 => super::carrier_retry_codec::decode(input)
            .map(RepositoryMutation::ReserveCarrierRetryV1)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        44 => super::route_failover_codec::decode(input)
            .map(RepositoryMutation::RecordRouteFailoverV1)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        43 => super::retained_inner_codec::decode(input)
            .map(RepositoryMutation::RecordRetainedInnerV1)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding),
        42 => {
            let invite_commitment = decode_handle(input)?;
            let intent = super::contact_intent_codec::decode_intent(input)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            Ok(RepositoryMutation::BeginContactConfirmationWithInvite {
                intent: input.boxed(intent)?,
                invite_commitment,
            })
        }
        41 => {
            let expected_epoch = input.u64()?;
            let record = super::route_state_codec::decode(input)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            let prekey_claim = match input.u8()? {
                0 => None,
                1 => Some(decode_handle(input)?),
                _ => return Err(RepositoryError::InvalidTransactionEncoding),
            };
            Ok(RepositoryMutation::PublishStoredRouteV1 {
                expected_epoch,
                record: input.boxed(record)?,
                prekey_claim,
            })
        }
        40 => {
            let expected_epoch = input.u64()?;
            let record = super::route_state_codec::decode(input)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
            Ok(RepositoryMutation::AdvanceStoredRouteV1 {
                expected_epoch,
                record: input.boxed(record)?,
            })
        }
        _ => Err(RepositoryError::InvalidTransactionEncoding),
    }
}

fn decode_incoming_ack_queue(
    input: &mut Decoder<'_>,
) -> Result<IncomingAckQueueBatch, RepositoryError> {
    let claim = decode_handle(input)?;
    let pending_nonce = StateAeadNonce::from_opaque_bytes(input.array()?)?;
    let ratchet = decode_ratchet_advance(input)?;
    let outbox = OutboxIntent::new(decode_submission(input)?, input.u16()?);
    let operation = decode_operation(input)?;
    let sequence = input.u32()?;
    let nonce = AttemptNonce::from_opaque_bytes(input.array()?)?;
    let attempt = DeliveryAttempt::new(operation, sequence, nonce, decode_submission(input)?)?;
    let length = input.length(MAX_INCOMING_ACK_RESULT_BYTES)?;
    let result = SealedState::from_sealed_bytes(input.copying_bytes(length, 1)?)?;
    let result_nonce = StateAeadNonce::from_opaque_bytes(input.array()?)?;
    input.charge(
        super::snapshot_backing::collection(2)
            .and_then(|value| super::model_clone_backing::multiply(2, value)),
    )?;
    IncomingAckQueueBatch::new(
        claim,
        pending_nonce,
        ratchet,
        outbox,
        attempt,
        result,
        result_nonce,
    )
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn decode_ratchet_advance(
    input: &mut Decoder<'_>,
) -> Result<RatchetAdvance, RepositoryError> {
    let handle = decode_handle(input)?;
    let expected = input.u64()?;
    let new = input.u64()?;
    let sealed = input.sealed()?;
    let nonce = decode_option_array::<12>(input)?
        .map(StateAeadNonce::from_opaque_bytes)
        .transpose()
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let prekey = decode_option_array::<32>(input)?
        .map(OpaqueStateHandle::from_opaque_bytes)
        .transpose()
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    match nonce {
        Some(nonce) => RatchetAdvance::new_coupled(handle, expected, new, sealed, nonce, prekey),
        None if prekey.is_none() => RatchetAdvance::new(handle, expected, new, sealed),
        None => Err(RepositoryError::InvalidStateAdvance),
    }
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

fn encode_incoming_batch(
    output: &mut Encoder,
    batch: &IncomingCommitBatch,
) -> Result<(), RepositoryError> {
    batch
        .validate()
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    output.bytes(&batch.replay_claim.as_bytes())?;
    output.bytes(&batch.request_digest)?;
    output.bytes(&batch.content.handle.as_bytes())?;
    output.sealed(&batch.content.sealed_content)?;
    output.sealed(&batch.content.wrapped_content_key)?;
    output.bytes(&batch.wrapping_nonce.as_bytes())?;
    encode_ratchet_advance(output, &batch.ratchet)?;
    encode_pending_incoming_ack(output, &batch.pending_ack)?;
    match &batch.account {
        None => output.u8(0),
        Some(advance) => {
            output.u8(1)?;
            output.u64(advance.expected_revision)?;
            encode_local_olm_account(output, &advance.record)
        }
    }
}

fn decode_incoming_batch(input: &mut Decoder<'_>) -> Result<IncomingCommitBatch, RepositoryError> {
    let replay_claim = decode_handle(input)?;
    let request_digest = input.array()?;
    let content =
        EncryptedContentRecord::new(decode_handle(input)?, input.sealed()?, input.sealed()?);
    let wrapping_nonce = StateAeadNonce::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let ratchet = decode_ratchet_advance(input)?;
    let pending_ack = decode_pending_incoming_ack(input)?;
    let account = match input.u8()? {
        0 => None,
        1 => Some(
            IncomingPrekeyAdvance::new(input.u64()?, decode_local_olm_account(input)?)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
        ),
        _ => return Err(RepositoryError::InvalidTransactionEncoding),
    };
    input.charge(super::snapshot_backing::collection(4))?;
    IncomingCommitBatch::new(
        replay_claim,
        request_digest,
        content,
        wrapping_nonce,
        ratchet,
        pending_ack,
        account,
    )
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn encode_pending_incoming_ack(
    output: &mut Encoder,
    ack: &PendingIncomingAck,
) -> Result<(), RepositoryError> {
    if ack.sealed_state.as_bytes().len() > MAX_PENDING_INCOMING_ACK_BYTES {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    output.bytes(&ack.nonce.as_bytes())?;
    output.sealed(&ack.sealed_state)
}

pub(super) fn decode_pending_incoming_ack(
    input: &mut Decoder<'_>,
) -> Result<PendingIncomingAck, RepositoryError> {
    let nonce = StateAeadNonce::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let length = input.length(MAX_PENDING_INCOMING_ACK_BYTES)?;
    let sealed = SealedState::from_sealed_bytes(input.copying_bytes(length, 1)?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    PendingIncomingAck::new(nonce, sealed).map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn encode_local_olm_account(
    output: &mut Encoder,
    record: &LocalOlmAccountRecord,
) -> Result<(), RepositoryError> {
    if record.revision == 0 || record.sealed_state.as_bytes().len() > MAX_LOCAL_OLM_ACCOUNT_BYTES {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    output.bytes(&record.identity_commitment.as_bytes())?;
    output.bytes(&record.local_device_commitment.as_bytes())?;
    output.u64(record.revision)?;
    output.sealed(&record.sealed_state)?;
    output.bytes(&record.nonce.as_bytes())
}

pub(super) fn decode_local_olm_account(
    input: &mut Decoder<'_>,
) -> Result<LocalOlmAccountRecord, RepositoryError> {
    let identity_commitment = decode_handle(input)?;
    let local_device_commitment = decode_handle(input)?;
    let revision = input.u64()?;
    let length = input.length(MAX_LOCAL_OLM_ACCOUNT_BYTES)?;
    let sealed_state = SealedState::from_sealed_bytes(input.copying_bytes(length, 1)?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let nonce = StateAeadNonce::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    LocalOlmAccountRecord::new(
        identity_commitment,
        local_device_commitment,
        revision,
        sealed_state,
        nonce,
    )
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn encode_identity_state(
    output: &mut Encoder,
    state: &IdentityStateRecord,
) -> Result<(), RepositoryError> {
    output.bytes(&state.identity_commitment.as_bytes())?;
    output.bytes(&state.local_device_commitment.as_bytes())?;
    output.u64(state.manifest_generation)?;
    output.bytes(&state.manifest_digest.as_bytes())?;
    encode_option_array(
        output,
        state.predecessor_digest.map(OpaqueStateHandle::as_bytes),
    )?;
    output.sealed(&state.sealed_manifest)?;
    output.sealed(&state.sealed_device_secrets)?;
    output.bytes(&state.manifest_nonce.as_bytes())?;
    output.bytes(&state.device_secrets_nonce.as_bytes())
}

pub(super) fn decode_identity_state(
    input: &mut Decoder<'_>,
) -> Result<IdentityStateRecord, RepositoryError> {
    let identity_commitment = decode_handle(input)?;
    let local_device_commitment = decode_handle(input)?;
    let manifest_generation = input.u64()?;
    let manifest_digest = decode_handle(input)?;
    let predecessor_digest = decode_option_array::<32>(input)?
        .map(OpaqueStateHandle::from_opaque_bytes)
        .transpose()
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let sealed_manifest = input.sealed()?;
    let sealed_device_secrets = input.sealed()?;
    let manifest_nonce = StateAeadNonce::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let device_secrets_nonce = StateAeadNonce::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    IdentityStateRecord::new(
        identity_commitment,
        local_device_commitment,
        manifest_generation,
        manifest_digest,
        predecessor_digest,
        sealed_manifest,
        sealed_device_secrets,
        manifest_nonce,
        device_secrets_nonce,
    )
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn encode_identity_history_state(
    output: &mut Encoder,
    history: &IdentityHistoryStateRecord,
) -> Result<(), RepositoryError> {
    output.bytes(&history.identity_commitment.as_bytes())?;
    output.u64(history.current_generation)?;
    output.bytes(&history.current_manifest_digest.as_bytes())?;
    output.bytes(&history.history_digest.as_bytes())?;
    output.sealed(&history.sealed_history)?;
    output.bytes(&history.history_nonce.as_bytes())
}

pub(super) fn decode_identity_history_state(
    input: &mut Decoder<'_>,
) -> Result<IdentityHistoryStateRecord, RepositoryError> {
    IdentityHistoryStateRecord::new(
        decode_handle(input)?,
        input.u64()?,
        decode_handle(input)?,
        decode_handle(input)?,
        input.sealed()?,
        StateAeadNonce::from_opaque_bytes(input.array()?)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
    )
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn encode_recovery_export_history_record(
    output: &mut Encoder,
    record: &RecoveryExportHistoryRecord,
) -> Result<(), RepositoryError> {
    output.sealed(&record.sealed_transfer_set)?;
    output.bytes(&record.transfer_nonce.as_bytes())?;
    output.bytes(&record.transfer_set_digest.as_bytes())?;
    output.bytes(&record.selection_digest.as_bytes())?;
    output.u64(record.successor_generation)?;
    output.bytes(&record.successor_manifest_digest.as_bytes())?;
    output.bytes(&record.successor_history_digest.as_bytes())
}

pub(super) fn decode_recovery_export_history_record(
    input: &mut Decoder<'_>,
) -> Result<RecoveryExportHistoryRecord, RepositoryError> {
    RecoveryExportHistoryRecord::new(
        input.sealed()?,
        StateAeadNonce::from_opaque_bytes(input.array()?)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
        decode_handle(input)?,
        decode_handle(input)?,
        input.u64()?,
        decode_handle(input)?,
        decode_handle(input)?,
    )
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn encode_pending_recovery_offer(
    output: &mut Encoder,
    record: &PendingRecoveryOfferRecord,
) -> Result<(), RepositoryError> {
    output.bytes(&record.claim.as_bytes())?;
    output.bytes(&record.recipient_key)?;
    output.bytes(&record.challenge)?;
    output.bytes(&record.target_store_commitment.as_bytes())?;
    output.u64(record.expiry_bucket)?;
    output.sealed(&record.sealed_target_secrets)?;
    output.sealed(&record.wrapped_target_secret_key)?;
    output.bytes(&record.target_secrets_nonce.as_bytes())?;
    output.bytes(&record.wrapped_key_nonce.as_bytes())
}

pub(super) fn decode_pending_recovery_offer(
    input: &mut Decoder<'_>,
) -> Result<PendingRecoveryOfferRecord, RepositoryError> {
    PendingRecoveryOfferRecord::new(
        decode_handle(input)?,
        input.array()?,
        input.array()?,
        decode_handle(input)?,
        input.u64()?,
        input.sealed()?,
        input.sealed()?,
        StateAeadNonce::from_opaque_bytes(input.array()?)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
        StateAeadNonce::from_opaque_bytes(input.array()?)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
    )
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn encode_recovery_import_history_result(
    output: &mut Encoder,
    result: &RecoveryImportHistoryResult,
) -> Result<(), RepositoryError> {
    output.bytes(&result.transfer_set_digest.as_bytes())?;
    output.bytes(&result.successor_history_digest.as_bytes())?;
    output.u32(result.imported_live_items)?;
    output.u32(result.imported_tombstones)
}

pub(super) fn decode_recovery_import_history_result(
    input: &mut Decoder<'_>,
) -> Result<RecoveryImportHistoryResult, RepositoryError> {
    RecoveryImportHistoryResult::new(
        decode_handle(input)?,
        decode_handle(input)?,
        input.u32()?,
        input.u32()?,
    )
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

fn encode_recovery_import_batch(
    output: &mut Encoder,
    batch: &RecoveryImportBatch,
) -> Result<(), RepositoryError> {
    output.u32_len(batch.live_content.len())?;
    for record in &batch.live_content {
        output.bytes(&record.handle.as_bytes())?;
        output.sealed(&record.sealed_content)?;
        output.sealed(&record.wrapped_content_key)?;
    }
    output.u32_len(batch.tombstones.len())?;
    for record in &batch.tombstones {
        encode_tombstone(output, record)?;
    }
    output.u32_len(batch.catalog.len())?;
    for record in &batch.catalog {
        encode_recovery_catalog_record(output, record)?;
    }
    output.u32_len(batch.pinned_contact_histories.len())?;
    for record in &batch.pinned_contact_histories {
        encode_pinned_contact_history(output, record)?;
    }
    output.u32_len(batch.object_state_nonces.len())?;
    for nonce in &batch.object_state_nonces {
        output.bytes(&nonce.as_bytes())?;
    }
    Ok(())
}

fn decode_recovery_import_batch(
    input: &mut Decoder<'_>,
) -> Result<RecoveryImportBatch, RepositoryError> {
    let maximum_items = usize::try_from(MAX_RECOVERY_TRANSFER_ITEMS)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let live_count = input.count(maximum_items)?;
    let mut live_content = input.vector(live_count)?;
    for _ in 0..live_count {
        let handle = decode_handle(input)?;
        live_content.push(EncryptedContentRecord::new(
            handle,
            input.sealed()?,
            input.sealed()?,
        ));
    }
    let tombstone_count = input.count(maximum_items)?;
    let mut tombstones = input.vector(tombstone_count)?;
    for _ in 0..tombstone_count {
        tombstones.push(decode_tombstone(input)?);
    }
    let catalog_count = input.count(maximum_items)?;
    let mut catalog = input.vector(catalog_count)?;
    for _ in 0..catalog_count {
        catalog.push(decode_recovery_catalog_record(input)?);
    }
    let contact_count = input.count(MAX_RECOVERY_IMPORT_CONTACTS)?;
    let mut pinned_contact_histories = input.vector(contact_count)?;
    for _ in 0..contact_count {
        pinned_contact_histories.push(decode_pinned_contact_history(input)?);
    }
    let nonce_count = input.count(maximum_items)?;
    let mut object_state_nonces = input.vector(nonce_count)?;
    for _ in 0..nonce_count {
        object_state_nonces.push(
            StateAeadNonce::from_opaque_bytes(input.array()?)
                .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
        );
    }
    input.charge(super::decode_budget::recovery_scratch(
        live_count,
        tombstone_count,
        catalog_count,
        contact_count,
        nonce_count,
    ))?;
    RecoveryImportBatch::new(
        live_content,
        tombstones,
        catalog,
        pinned_contact_histories,
        object_state_nonces,
    )
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn encode_recovery_catalog_record(
    output: &mut Encoder,
    record: &RecoveryCatalogRecord,
) -> Result<(), RepositoryError> {
    output.bytes(&record.handle.as_bytes())?;
    output.sealed(&record.sealed_metadata)?;
    output.bytes(&record.metadata_nonce.as_bytes())
}

pub(super) fn decode_recovery_catalog_record(
    input: &mut Decoder<'_>,
) -> Result<RecoveryCatalogRecord, RepositoryError> {
    Ok(RecoveryCatalogRecord::new(
        decode_handle(input)?,
        input.sealed()?,
        StateAeadNonce::from_opaque_bytes(input.array()?)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
    ))
}

pub(super) fn encode_pinned_contact_history(
    output: &mut Encoder,
    record: &PinnedContactHistoryRecord,
) -> Result<(), RepositoryError> {
    output.bytes(&record.contact_identity_commitment.as_bytes())?;
    output.u64(record.current_generation)?;
    output.bytes(&record.current_manifest_digest.as_bytes())?;
    output.bytes(&record.history_digest.as_bytes())?;
    output.sealed(&record.sealed_history)?;
    output.bytes(&record.history_nonce.as_bytes())
}

pub(super) fn decode_pinned_contact_history(
    input: &mut Decoder<'_>,
) -> Result<PinnedContactHistoryRecord, RepositoryError> {
    PinnedContactHistoryRecord::new(
        decode_handle(input)?,
        input.u64()?,
        decode_handle(input)?,
        decode_handle(input)?,
        input.sealed()?,
        StateAeadNonce::from_opaque_bytes(input.array()?)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)?,
    )
    .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn encode_submission(
    output: &mut Encoder,
    submission: &SealedSubmission,
) -> Result<(), RepositoryError> {
    output.bytes(&submission.durable_operation_id().as_bytes())?;
    output.bytes(&submission.opaque_route_handle().as_bytes())?;
    output.u8(match submission.lane() {
        Lane::Standard => 0,
    })?;
    output.u64(submission.expiry().unix_ms_bucket())?;
    output.length_prefixed(submission.ciphertext().as_bytes())
}

pub(super) fn decode_submission(
    input: &mut Decoder<'_>,
) -> Result<SealedSubmission, RepositoryError> {
    let operation = decode_operation(input)?;
    let route = OpaqueRouteHandle::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let lane = match input.u8()? {
        0 => Lane::Standard,
        _ => return Err(RepositoryError::InvalidTransactionEncoding),
    };
    let expiry = Expiry::from_unix_ms_bucket(input.u64()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let ciphertext_len = input.length(wobbegong_carrier_api::MAX_WHOLE_WIRE_BYTES_V1)?;
    // Carrier decoding copies its payload, clones that payload into its canonical
    // envelope, collects canonical bytes and copies the retained exact bytes.
    let ciphertext = ExactCiphertext::from_canonical_bytes(input.copying_bytes(ciphertext_len, 4)?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    SealedSubmission::new(operation, route, lane, expiry, ciphertext)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn encode_attempt_state(
    output: &mut Encoder,
    state: AttemptState,
) -> Result<(), RepositoryError> {
    match state {
        AttemptState::IntentPersisted => output.u8(0),
        AttemptState::Ambiguous => output.u8(1),
        AttemptState::CarrierAccepted(receipt) => {
            output.u8(2)?;
            encode_receipt(output, receipt)
        }
        AttemptState::CarrierStored(receipt) => {
            output.u8(3)?;
            encode_receipt(output, receipt)
        }
        AttemptState::Irreversible(receipt) => {
            output.u8(4)?;
            encode_receipt(output, receipt)
        }
        AttemptState::Rejected => output.u8(5),
        AttemptState::Expired => output.u8(6),
        AttemptState::Cancelled => output.u8(7),
        AttemptState::CancellationTooLate => output.u8(8),
    }
}

pub(super) fn decode_attempt_state(
    input: &mut Decoder<'_>,
) -> Result<AttemptState, RepositoryError> {
    match input.u8()? {
        0 => Ok(AttemptState::IntentPersisted),
        1 => Ok(AttemptState::Ambiguous),
        2 => Ok(AttemptState::CarrierAccepted(decode_receipt(input)?)),
        3 => Ok(AttemptState::CarrierStored(decode_receipt(input)?)),
        4 => Ok(AttemptState::Irreversible(decode_receipt(input)?)),
        5 => Ok(AttemptState::Rejected),
        6 => Ok(AttemptState::Expired),
        7 => Ok(AttemptState::Cancelled),
        8 => Ok(AttemptState::CancellationTooLate),
        _ => Err(RepositoryError::InvalidTransactionEncoding),
    }
}

fn encode_receipt(output: &mut Encoder, receipt: CarrierReceipt) -> Result<(), RepositoryError> {
    output.bytes(&receipt.operation_id().as_bytes())?;
    output.bytes(&receipt.receipt_id().as_bytes())?;
    output.u8(match receipt.evidence() {
        CarrierEvidence::Accepted => 0,
        CarrierEvidence::Stored => 1,
        CarrierEvidence::Irreversible => 2,
    })
}

fn decode_receipt(input: &mut Decoder<'_>) -> Result<CarrierReceipt, RepositoryError> {
    let operation = decode_operation(input)?;
    let receipt = OpaqueReceiptId::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
    let evidence = match input.u8()? {
        0 => CarrierEvidence::Accepted,
        1 => CarrierEvidence::Stored,
        2 => CarrierEvidence::Irreversible,
        _ => return Err(RepositoryError::InvalidTransactionEncoding),
    };
    Ok(CarrierReceipt::new(operation, receipt, evidence))
}

pub(super) fn encode_tombstone(
    output: &mut Encoder,
    tombstone: &TombstoneRecord,
) -> Result<(), RepositoryError> {
    output.bytes(&tombstone.target.as_bytes())?;
    output.sealed(&tombstone.sealed_tombstone)?;
    output.u8(deletion_tag(tombstone.deletion_state))
}

pub(super) fn decode_tombstone(
    input: &mut Decoder<'_>,
) -> Result<TombstoneRecord, RepositoryError> {
    Ok(TombstoneRecord::from_persisted_parts(
        decode_handle(input)?,
        input.sealed()?,
        decode_deletion(input.u8()?)?,
    ))
}

pub(super) const fn deletion_tag(state: DeletionState) -> u8 {
    match state {
        DeletionState::LocalErased => 0,
        DeletionState::RemoteRequested => 1,
        DeletionState::BackendConfirmed => 2,
        DeletionState::ExpiryPending => 3,
        DeletionState::Irreversible => 4,
    }
}

pub(super) fn decode_deletion(tag: u8) -> Result<DeletionState, RepositoryError> {
    match tag {
        0 => Ok(DeletionState::LocalErased),
        1 => Ok(DeletionState::RemoteRequested),
        2 => Ok(DeletionState::BackendConfirmed),
        3 => Ok(DeletionState::ExpiryPending),
        4 => Ok(DeletionState::Irreversible),
        _ => Err(RepositoryError::InvalidTransactionEncoding),
    }
}

pub(super) fn encode_option_array<const N: usize>(
    output: &mut Encoder,
    value: Option<[u8; N]>,
) -> Result<(), RepositoryError> {
    match value {
        None => output.u8(0),
        Some(bytes) => {
            output.u8(1)?;
            output.bytes(&bytes)
        }
    }
}

pub(super) fn decode_option_array<const N: usize>(
    input: &mut Decoder<'_>,
) -> Result<Option<[u8; N]>, RepositoryError> {
    match input.u8()? {
        0 => Ok(None),
        1 => Ok(Some(input.array()?)),
        _ => Err(RepositoryError::InvalidTransactionEncoding),
    }
}

pub(super) fn decode_handle(input: &mut Decoder<'_>) -> Result<OpaqueStateHandle, RepositoryError> {
    OpaqueStateHandle::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) fn decode_operation(
    input: &mut Decoder<'_>,
) -> Result<DurableOperationId, RepositoryError> {
    DurableOperationId::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidTransactionEncoding)
}

pub(super) struct Encoder<'a> {
    output: Output<'a>,
    length: usize,
    maximum: usize,
}

enum Output<'a> {
    Bytes(Vec<u8>),
    Count,
    Hash(Sha256),
    Compare { expected: &'a [u8], failed: bool },
}

impl<'a> Encoder<'a> {
    // Borrow the exact input. A digest or equal length cannot substitute for
    // canonical byte equality, and a failed comparison can never be recovered.
    pub(super) fn comparing(expected: &'a [u8], maximum: usize) -> Result<Self, RepositoryError> {
        if expected.len() > maximum {
            return Err(RepositoryError::InvalidTransactionEncoding);
        }
        Ok(Self {
            output: Output::Compare {
                expected,
                failed: false,
            },
            length: 0,
            maximum: expected.len(),
        })
    }

    pub(super) fn finish_comparison(self) -> Result<(), RepositoryError> {
        match self.output {
            Output::Compare {
                expected,
                failed: false,
            } if self.length == expected.len() => Ok(()),
            _ => Err(RepositoryError::InvalidTransactionEncoding),
        }
    }

    fn refuse(&mut self) -> RepositoryError {
        if let Output::Compare { failed, .. } = &mut self.output {
            *failed = true;
        }
        RepositoryError::InvalidTransactionEncoding
    }

    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_limit(MAX_ENCODED_TRANSACTION_BYTES)
    }

    #[cfg(test)]
    pub(super) fn with_limit(maximum: usize) -> Self {
        Self {
            output: Output::Bytes(Vec::new()),
            length: 0,
            maximum,
        }
    }

    fn counting() -> Self {
        Self::counting_with_limit(MAX_ENCODED_TRANSACTION_BYTES)
    }

    pub(super) fn counting_with_limit(maximum: usize) -> Self {
        Self {
            output: Output::Count,
            length: 0,
            maximum,
        }
    }

    fn hashing(hash: Sha256) -> Self {
        Self {
            output: Output::Hash(hash),
            length: 0,
            maximum: MAX_ENCODED_TRANSACTION_BYTES,
        }
    }

    pub(super) fn exact(length: usize) -> Self {
        Self {
            output: Output::Bytes(Vec::with_capacity(length)),
            length: 0,
            maximum: length,
        }
    }

    pub(super) const fn length(&self) -> usize {
        self.length
    }

    pub(super) fn finish(self) -> Vec<u8> {
        let Output::Bytes(bytes) = self.output else {
            unreachable!("only collecting encoders can finish bytes");
        };
        bytes
    }

    pub(super) fn bytes(&mut self, value: &[u8]) -> Result<(), RepositoryError> {
        let next = self
            .length
            .checked_add(value.len())
            .ok_or_else(|| self.refuse())?;
        if next > self.maximum {
            return Err(self.refuse());
        }
        match &mut self.output {
            Output::Bytes(bytes) => bytes.extend_from_slice(value),
            Output::Count => (),
            Output::Hash(hash) => hash.update(value),
            Output::Compare { expected, failed } => {
                if *failed || expected.get(self.length..next) != Some(value) {
                    *failed = true;
                    return Err(RepositoryError::InvalidTransactionEncoding);
                }
            }
        }
        self.length = next;
        Ok(())
    }

    pub(super) fn u8(&mut self, value: u8) -> Result<(), RepositoryError> {
        self.bytes(&[value])
    }

    pub(super) fn u16(&mut self, value: u16) -> Result<(), RepositoryError> {
        self.bytes(&value.to_be_bytes())
    }

    pub(super) fn u32(&mut self, value: u32) -> Result<(), RepositoryError> {
        self.bytes(&value.to_be_bytes())
    }

    pub(super) fn u64(&mut self, value: u64) -> Result<(), RepositoryError> {
        self.bytes(&value.to_be_bytes())
    }

    pub(super) fn u32_len(&mut self, value: usize) -> Result<(), RepositoryError> {
        let value = u32::try_from(value).map_err(|_| self.refuse())?;
        self.u32(value)
    }

    pub(super) fn length_prefixed(&mut self, value: &[u8]) -> Result<(), RepositoryError> {
        self.u32_len(value.len())?;
        self.bytes(value)
    }

    pub(super) fn sealed(&mut self, value: &SealedState) -> Result<(), RepositoryError> {
        self.length_prefixed(value.as_bytes())
    }
}

pub(super) struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
    budget: Option<&'a super::decode_budget::Budget>,
}

impl<'a> Decoder<'a> {
    #[cfg(test)]
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            position: 0,
            budget: None,
        }
    }

    pub(super) fn budgeted(bytes: &'a [u8], budget: &'a super::decode_budget::Budget) -> Self {
        Self {
            bytes,
            position: 0,
            budget: Some(budget),
        }
    }

    fn payload(&mut self, length: usize) -> Result<Self, RepositoryError> {
        let bytes = self.take(length)?;
        Ok(Self {
            bytes,
            position: 0,
            budget: self.budget,
        })
    }

    pub(super) fn charge(
        &self,
        amount: super::model_clone_backing::Bound,
    ) -> Result<(), RepositoryError> {
        self.budget.map_or(Ok(()), |budget| budget.charge(amount))
    }

    pub(super) fn vector<T>(&self, count: usize) -> Result<Vec<T>, RepositoryError> {
        self.charge(super::decode_budget::vector_backing::<T>(count))?;
        Ok(Vec::with_capacity(count))
    }

    pub(super) fn boxed<T>(&self, value: T) -> Result<Box<T>, RepositoryError> {
        self.charge(super::model_clone_backing::allocation(
            std::mem::size_of::<T>(),
        ))?;
        Ok(Box::new(value))
    }

    pub(super) fn charge_tree<K, V>(&self, count: usize) -> Result<(), RepositoryError> {
        self.charge(super::decode_budget::tree_backing::<K, V>(count))
    }

    pub(super) fn tree_count<K, V>(&mut self, maximum: usize) -> Result<usize, RepositoryError> {
        let count = self.count(maximum)?;
        self.charge_tree::<K, V>(count)?;
        Ok(count)
    }

    pub(super) fn copying_bytes(
        &mut self,
        length: usize,
        copies: usize,
    ) -> Result<&'a [u8], RepositoryError> {
        let bytes = self.take(length)?;
        self.charge(
            super::model_clone_backing::allocation(length)
                .and_then(|value| super::model_clone_backing::multiply(copies, value)),
        )?;
        Ok(bytes)
    }

    pub(super) fn take(&mut self, length: usize) -> Result<&'a [u8], RepositoryError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(RepositoryError::InvalidTransactionEncoding)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(RepositoryError::InvalidTransactionEncoding)?;
        self.position = end;
        Ok(value)
    }

    pub(super) fn array<const N: usize>(&mut self) -> Result<[u8; N], RepositoryError> {
        self.take(N)?
            .try_into()
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)
    }

    pub(super) fn u8(&mut self) -> Result<u8, RepositoryError> {
        Ok(self.array::<1>()?[0])
    }

    pub(super) fn u16(&mut self) -> Result<u16, RepositoryError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(super) fn u32(&mut self) -> Result<u32, RepositoryError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(super) fn u64(&mut self) -> Result<u64, RepositoryError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub(super) fn length(&mut self, maximum: usize) -> Result<usize, RepositoryError> {
        let length = usize::try_from(self.u32()?)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)?;
        if length > maximum {
            return Err(RepositoryError::InvalidTransactionEncoding);
        }
        Ok(length)
    }

    pub(super) fn count(&mut self, maximum: usize) -> Result<usize, RepositoryError> {
        self.length(maximum)
    }

    pub(super) fn sealed(&mut self) -> Result<SealedState, RepositoryError> {
        let length = self.length(MAX_SEALED_STATE_BYTES)?;
        SealedState::from_sealed_bytes(self.copying_bytes(length, 1)?)
            .map_err(|_| RepositoryError::InvalidTransactionEncoding)
    }

    pub(super) const fn finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    mod decode_budget_tests {
        include!("transaction_decode_budget_tests.rs");
    }
    mod comparison_tests {
        include!("transaction_compare_tests.rs");
    }
    mod staging_tests {
        include!("staging_backing_tests.rs");
    }
    mod backing_tests {
        include!("transaction_backing_tests.rs");
    }
    mod validation_tests {
        include!("transaction_validation_tests.rs");
    }
    mod streaming_tests {
        include!("transaction_stream_tests.rs");
    }
    use super::*;
    use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

    fn profile() -> RepositoryProfile {
        RepositoryProfile::new(1, 1).unwrap()
    }

    fn anchor() -> StoreAnchor {
        StoreAnchor::new(
            StoreGeneration::new(7).unwrap(),
            WriterEpoch::from_opaque_bytes([8; 16]).unwrap(),
            AuthenticatedStoreTip::from_opaque_bytes([9; 32]).unwrap(),
        )
    }

    fn handle(byte: u8) -> OpaqueStateHandle {
        OpaqueStateHandle::from_opaque_bytes([byte; 32]).unwrap()
    }

    fn operation(byte: u8) -> DurableOperationId {
        DurableOperationId::from_opaque_bytes([byte; 32]).unwrap()
    }

    fn sealed(byte: u8) -> SealedState {
        SealedState::from_sealed_bytes(&[byte; 17]).unwrap()
    }

    fn local_olm_account() -> LocalOlmAccountRecord {
        LocalOlmAccountRecord::new(
            handle(110),
            handle(111),
            1,
            sealed(112),
            StateAeadNonce::from_opaque_bytes([58; 12]).unwrap(),
        )
        .unwrap()
    }

    fn incoming_batch(first: bool) -> IncomingCommitBatch {
        let nonce = |byte| StateAeadNonce::from_opaque_bytes([byte; 12]).unwrap();
        let account = first.then(|| {
            IncomingPrekeyAdvance::new(
                1,
                LocalOlmAccountRecord::new(handle(110), handle(111), 2, sealed(112), nonce(123))
                    .unwrap(),
            )
            .unwrap()
        });
        IncomingCommitBatch::new(
            handle(127),
            [128; 32],
            EncryptedContentRecord::new(handle(124), sealed(125), sealed(126)),
            nonce(120),
            RatchetAdvance::new_coupled(
                handle(129),
                u64::from(!first),
                1 + u64::from(!first),
                sealed(131),
                nonce(121),
                first.then(|| handle(130)),
            )
            .unwrap(),
            PendingIncomingAck::new(nonce(122), sealed(132)).unwrap(),
            account,
        )
        .unwrap()
    }

    // Recompute the tip so malformed-payload controls cannot pass merely because
    // their transaction digest is stale.
    fn raw_transaction(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut body = Encoder::new();
        body.u32(1).unwrap();
        body.u8(tag).unwrap();
        body.length_prefixed(payload).unwrap();
        let body = body.finish();
        let tip = derive_tip(profile(), anchor(), &body).unwrap();
        let mut output = Encoder::new();
        output.bytes(MAGIC).unwrap();
        output.u16(1).unwrap();
        output.u16(1).unwrap();
        output.u64(anchor().generation().get()).unwrap();
        output.bytes(&anchor().writer_epoch().as_bytes()).unwrap();
        output.bytes(&anchor().tip().as_bytes()).unwrap();
        output.bytes(&tip.as_bytes()).unwrap();
        output.bytes(&body).unwrap();
        output.finish()
    }

    fn identity_state(
        generation: u64,
        predecessor: Option<OpaqueStateHandle>,
        manifest_nonce: u8,
        secrets_nonce: u8,
        offset: u8,
    ) -> IdentityStateRecord {
        IdentityStateRecord::new(
            handle(offset),
            handle(offset.wrapping_add(1)),
            generation,
            handle(offset.wrapping_add(2)),
            predecessor,
            sealed(offset.wrapping_add(3)),
            sealed(offset.wrapping_add(4)),
            StateAeadNonce::from_opaque_bytes([manifest_nonce; 12]).unwrap(),
            StateAeadNonce::from_opaque_bytes([secrets_nonce; 12]).unwrap(),
        )
        .unwrap()
    }

    fn identity_history(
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
            StateAeadNonce::from_opaque_bytes([history_nonce; 12]).unwrap(),
        )
        .unwrap()
    }

    fn submission(operation_byte: u8, route_byte: u8) -> SealedSubmission {
        let expiry = 10_000;
        let canonical = encode_v1(
            &CarrierEnvelopeV1::new(
                WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                Lane::Standard,
                expiry,
                [route_byte; 32],
                vec![0x41; 32],
            )
            .unwrap(),
        )
        .unwrap();
        SealedSubmission::new(
            operation(operation_byte),
            OpaqueRouteHandle::from_opaque_bytes([route_byte; 32]).unwrap(),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(expiry).unwrap(),
            ExactCiphertext::from_canonical_bytes(canonical.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[allow(clippy::too_many_lines)]
    fn all_mutations() -> Vec<RepositoryMutation> {
        let submission = submission(21, 22);
        let receipt = CarrierReceipt::new(
            operation(21),
            OpaqueReceiptId::from_opaque_bytes([23; 32]).unwrap(),
            CarrierEvidence::Accepted,
        );
        let genesis = identity_state(1, None, 40, 41, 50);
        let successor = IdentityStateRecord::new(
            genesis.identity_commitment(),
            genesis.local_device_commitment(),
            2,
            handle(60),
            Some(genesis.manifest_digest()),
            sealed(61),
            genesis.sealed_device_secrets().clone(),
            StateAeadNonce::from_opaque_bytes([42; 12]).unwrap(),
            genesis.device_secrets_nonce(),
        )
        .unwrap();
        let imported = identity_state(2, Some(handle(61)), 43, 44, 62);
        let genesis_history = identity_history(&genesis, 74, 45);
        let successor_history = identity_history(&successor, 75, 46);
        let imported_history = identity_history(&imported, 76, 47);
        let export_record = RecoveryExportHistoryRecord::new(
            sealed(77),
            StateAeadNonce::from_opaque_bytes([55; 12]).unwrap(),
            handle(78),
            handle(79),
            successor.manifest_generation(),
            successor.manifest_digest(),
            successor_history.history_digest(),
        )
        .unwrap();
        let pending = PendingRecoveryOfferRecord::new(
            handle(80),
            [81; 32],
            [82; 32],
            handle(83),
            84,
            sealed(85),
            sealed(86),
            StateAeadNonce::from_opaque_bytes([48; 12]).unwrap(),
            StateAeadNonce::from_opaque_bytes([49; 12]).unwrap(),
        )
        .unwrap();
        let import_batch = RecoveryImportBatch::new(
            vec![EncryptedContentRecord::new(
                handle(98),
                sealed(99),
                sealed(100),
            )],
            Vec::new(),
            vec![RecoveryCatalogRecord::new(
                handle(98),
                sealed(101),
                StateAeadNonce::from_opaque_bytes([52; 12]).unwrap(),
            )],
            vec![
                PinnedContactHistoryRecord::new(
                    handle(102),
                    1,
                    handle(103),
                    handle(104),
                    sealed(105),
                    StateAeadNonce::from_opaque_bytes([53; 12]).unwrap(),
                )
                .unwrap(),
            ],
            vec![StateAeadNonce::from_opaque_bytes([54; 12]).unwrap()],
        )
        .unwrap();
        vec![
            RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                handle(1),
                sealed(2),
                sealed(3),
            )),
            RepositoryMutation::AdvanceRatchet(
                RatchetAdvance::new_coupled(
                    handle(4),
                    0,
                    1,
                    sealed(5),
                    StateAeadNonce::from_opaque_bytes([6; 12]).unwrap(),
                    Some(handle(7)),
                )
                .unwrap(),
            ),
            RepositoryMutation::ClaimReplay(handle(8)),
            RepositoryMutation::RecordEventCommit(
                EventCommitIntent::new(handle(8), handle(1), [9; 32], vec![operation(21)]).unwrap(),
            ),
            RepositoryMutation::ConsumePrekey(handle(7)),
            RepositoryMutation::ClaimStateAeadNonce(
                StateAeadNonce::from_opaque_bytes([6; 12]).unwrap(),
            ),
            RepositoryMutation::PutOutboxIntent(OutboxIntent::new(submission.clone(), 1)),
            RepositoryMutation::PutDeliveryAttempt(
                DeliveryAttempt::new(
                    operation(21),
                    1,
                    AttemptNonce::from_opaque_bytes([24; 12]).unwrap(),
                    submission,
                )
                .unwrap(),
            ),
            RepositoryMutation::SetAttemptState {
                operation_id: operation(21),
                sequence: 1,
                state: AttemptState::CarrierAccepted(receipt),
            },
            RepositoryMutation::RecordVerifiedDeviceAck {
                operation_id: operation(21),
                claim: OpaqueAckClaim::from_opaque_bytes([25; 32]).unwrap(),
            },
            RepositoryMutation::PutReassembly {
                handle: handle(26),
                sealed_state: sealed(27),
            },
            RepositoryMutation::RecordLegacyRecoveryImport(handle(28)),
            RepositoryMutation::RecordRecoveryImportExact {
                claim: handle(35),
                transfer_digest: handle(36),
            },
            RepositoryMutation::RecordRecoveryExport {
                claim: handle(31),
                sealed_transfer: sealed(34),
            },
            RepositoryMutation::CryptoEraseOwned {
                target: handle(29),
                tombstone: TombstoneRecord::new(handle(29), sealed(30)),
            },
            RepositoryMutation::ImportTombstone(TombstoneRecord::new(handle(32), sealed(33))),
            RepositoryMutation::SetDeletionState {
                target: handle(29),
                state: DeletionState::ExpiryPending,
            },
            RepositoryMutation::ClaimStateAeadNonce(
                StateAeadNonce::from_opaque_bytes([40; 12]).unwrap(),
            ),
            RepositoryMutation::ClaimStateAeadNonce(
                StateAeadNonce::from_opaque_bytes([41; 12]).unwrap(),
            ),
            RepositoryMutation::InitializeIdentityState(genesis.clone()),
            RepositoryMutation::ClaimStateAeadNonce(
                StateAeadNonce::from_opaque_bytes([42; 12]).unwrap(),
            ),
            RepositoryMutation::CommitRecoveryExportIdentity(
                RecoveryExportIdentityAdvance::new(
                    handle(70),
                    sealed(71),
                    genesis.manifest_digest(),
                    successor.clone(),
                )
                .unwrap(),
            ),
            RepositoryMutation::ClaimStateAeadNonce(
                StateAeadNonce::from_opaque_bytes([43; 12]).unwrap(),
            ),
            RepositoryMutation::ClaimStateAeadNonce(
                StateAeadNonce::from_opaque_bytes([44; 12]).unwrap(),
            ),
            RepositoryMutation::CommitRecoveryImportIdentity(
                RecoveryImportIdentityInstall::new(handle(72), handle(73), imported.clone())
                    .unwrap(),
            ),
            RepositoryMutation::InitializeIdentityWithHistory {
                identity: genesis.clone(),
                history: genesis_history,
            },
            RepositoryMutation::CommitRecoveryExportHistory(
                RecoveryExportHistoryAdvance::new(
                    handle(87),
                    export_record,
                    genesis.manifest_digest(),
                    handle(74),
                    successor,
                    successor_history,
                )
                .unwrap(),
            ),
            RepositoryMutation::RegisterPendingRecoveryOffer(pending),
            RepositoryMutation::RetirePendingRecoveryOffer { claim: handle(80) },
            RepositoryMutation::CommitRecoveryImportHistory(
                RecoveryImportHistoryInstall::new(
                    handle(88),
                    handle(89),
                    handle(90),
                    imported.clone(),
                    imported_history,
                    import_batch,
                )
                .unwrap(),
            ),
            RepositoryMutation::PutRecoveryCatalogRecord(RecoveryCatalogRecord::new(
                handle(91),
                sealed(92),
                StateAeadNonce::from_opaque_bytes([50; 12]).unwrap(),
            )),
            RepositoryMutation::PutPinnedContactHistory {
                expected_history_digest: Some(handle(93)),
                record: PinnedContactHistoryRecord::new(
                    handle(94),
                    2,
                    handle(95),
                    handle(96),
                    sealed(97),
                    StateAeadNonce::from_opaque_bytes([51; 12]).unwrap(),
                )
                .unwrap(),
            },
            RepositoryMutation::PutRecoverableEncryptedContent {
                record: EncryptedContentRecord::new(handle(106), sealed(107), sealed(108)),
                wrapping_nonce: StateAeadNonce::from_opaque_bytes([56; 12]).unwrap(),
            },
            RepositoryMutation::CryptoEraseRecoveredOwned {
                target: handle(106),
                expected_wrapping_nonce: StateAeadNonce::from_opaque_bytes([56; 12]).unwrap(),
                tombstone: TombstoneRecord::new(handle(106), sealed(109)),
                tombstone_nonce: StateAeadNonce::from_opaque_bytes([57; 12]).unwrap(),
            },
            RepositoryMutation::AdvanceLocalOlmAccount {
                expected_revision: 0,
                record: local_olm_account(),
            },
            RepositoryMutation::CommitIncoming(Box::new(incoming_batch(true))),
        ]
    }

    #[test]
    fn local_olm_tag_29_has_exact_fields_and_keeps_legacy_tags() {
        let mutation = RepositoryMutation::AdvanceLocalOlmAccount {
            expected_revision: 0,
            record: local_olm_account(),
        };
        let (tag, payload) = encode_mutation(&mutation).unwrap();
        let mut expected = 0_u64.to_be_bytes().to_vec();
        expected.extend_from_slice(&[110; 32]);
        expected.extend_from_slice(&[111; 32]);
        expected.extend_from_slice(&1_u64.to_be_bytes());
        expected.extend_from_slice(&17_u32.to_be_bytes());
        expected.extend_from_slice(&[112; 17]);
        expected.extend_from_slice(&[58; 12]);
        assert_eq!((tag, payload.as_slice()), (29, expected.as_slice()));
        let bytes = raw_transaction(tag, &expected);
        let decoded = decode_transaction_v1(&bytes, profile()).unwrap();
        assert_eq!(decoded.mutations, vec![mutation]);
        assert_eq!(
            encode_transaction_v1(profile(), &decoded)
                .unwrap()
                .as_bytes(),
            bytes
        );

        let tags = all_mutations()
            .iter()
            .map(|mutation| encode_mutation(mutation).unwrap().0)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(tags, (0..=30).collect());
        assert_eq!(
            encode_mutation(&RepositoryMutation::ConsumePrekey(handle(7))).unwrap(),
            (4, vec![7; 32])
        );
        let legacy = RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
            handle(1),
            sealed(2),
            sealed(3),
        ));
        let expected_legacy = [
            vec![1; 32],
            17_u32.to_be_bytes().to_vec(),
            vec![2; 17],
            17_u32.to_be_bytes().to_vec(),
            vec![3; 17],
        ]
        .concat();
        assert_eq!(
            encode_mutation(&legacy).unwrap(),
            (0, expected_legacy.clone())
        );
        let legacy_bytes = raw_transaction(0, &expected_legacy);
        let decoded = decode_transaction_v1(&legacy_bytes, profile()).unwrap();
        assert_eq!(
            encode_transaction_v1(profile(), &decoded)
                .unwrap()
                .as_bytes(),
            legacy_bytes
        );
    }

    #[test]
    fn local_olm_tag_rejects_malformed_records_even_with_matching_tip() {
        let (_, payload) = encode_mutation(&RepositoryMutation::AdvanceLocalOlmAccount {
            expected_revision: 0,
            record: local_olm_account(),
        })
        .unwrap();
        assert!(decode_transaction_v1(&raw_transaction(29, &payload), profile()).is_ok());
        for end in 0..payload.len() {
            assert_eq!(
                decode_transaction_v1(&raw_transaction(29, &payload[..end]), profile()),
                Err(RepositoryError::InvalidTransactionEncoding)
            );
        }
        let mut invalid = Vec::new();
        for range in [8..40, 40..72, 72..80, payload.len() - 12..payload.len()] {
            let mut bytes = payload.clone();
            bytes[range].fill(0);
            invalid.push(bytes);
        }
        for length in [0_u32, 65_537, u32::MAX] {
            let mut bytes = payload.clone();
            bytes[80..84].copy_from_slice(&length.to_be_bytes());
            invalid.push(bytes);
        }
        invalid.push([payload.as_slice(), &[0]].concat());
        for bytes in invalid {
            assert_eq!(
                decode_transaction_v1(&raw_transaction(29, &bytes), profile()),
                Err(RepositoryError::InvalidTransactionEncoding)
            );
        }
        for tag in [31, 255] {
            assert_eq!(
                decode_transaction_v1(&raw_transaction(tag, &payload), profile()),
                Err(RepositoryError::InvalidTransactionEncoding)
            );
        }
    }

    #[test]
    fn incoming_tag_30_exact_fields_and_both_account_forms_round_trip() {
        for first in [false, true] {
            let mutation = RepositoryMutation::CommitIncoming(Box::new(incoming_batch(first)));
            let (tag, payload) = encode_mutation(&mutation).unwrap();
            let mut expected = [
                vec![127; 32],
                vec![128; 32],
                vec![124; 32],
                17_u32.to_be_bytes().to_vec(),
                vec![125; 17],
                17_u32.to_be_bytes().to_vec(),
                vec![126; 17],
                vec![120; 12],
                vec![129; 32],
                u64::from(!first).to_be_bytes().to_vec(),
                (1 + u64::from(!first)).to_be_bytes().to_vec(),
                17_u32.to_be_bytes().to_vec(),
                vec![131; 17],
                vec![1],
                vec![121; 12],
                vec![u8::from(first)],
            ]
            .concat();
            if first {
                expected.extend_from_slice(&[130; 32]);
            }
            expected.extend_from_slice(&[122; 12]);
            expected.extend_from_slice(&17_u32.to_be_bytes());
            expected.extend_from_slice(&[132; 17]);
            expected.push(u8::from(first));
            if first {
                expected.extend_from_slice(&1_u64.to_be_bytes());
                expected.extend_from_slice(&[110; 32]);
                expected.extend_from_slice(&[111; 32]);
                expected.extend_from_slice(&2_u64.to_be_bytes());
                expected.extend_from_slice(&17_u32.to_be_bytes());
                expected.extend_from_slice(&[112; 17]);
                expected.extend_from_slice(&[123; 12]);
            }
            assert_eq!((tag, payload.as_slice()), (30, expected.as_slice()));
            let bytes = raw_transaction(tag, &expected);
            let decoded = decode_transaction_v1(&bytes, profile()).unwrap();
            assert_eq!(decoded.mutations, vec![mutation]);
            assert_eq!(
                encode_transaction_v1(profile(), &decoded)
                    .unwrap()
                    .as_bytes(),
                bytes
            );
        }
    }

    #[test]
    fn incoming_payload_refusals_recompute_tip_and_cover_every_truncation() {
        let (_, payload) = encode_mutation(&RepositoryMutation::CommitIncoming(Box::new(
            incoming_batch(true),
        )))
        .unwrap();
        assert!(decode_transaction_v1(&raw_transaction(30, &payload), profile()).is_ok());
        for end in 0..payload.len() {
            assert_eq!(
                decode_transaction_v1(&raw_transaction(30, &payload[..end]), profile()),
                Err(RepositoryError::InvalidTransactionEncoding)
            );
        }
        let mut invalid = Vec::new();
        for range in [
            0..32,
            32..64,
            64..96,
            138..150,
            265..277,
            299..307,
            371..379,
        ] {
            let mut bytes = payload.clone();
            bytes[range].fill(0);
            invalid.push(bytes);
        }
        for offset in [219, 232, 298] {
            let mut bytes = payload.clone();
            bytes[offset] = 2;
            invalid.push(bytes);
        }
        for size in [0_u32, 4097, u32::MAX] {
            let mut bytes = payload.clone();
            bytes[277..281].copy_from_slice(&size.to_be_bytes());
            invalid.push(bytes);
        }
        let mut reused_nonce = payload.clone();
        reused_nonce[265..277].copy_from_slice(&[120; 12]);
        invalid.push(reused_nonce);
        invalid.push([payload.as_slice(), &[0]].concat());
        for bytes in invalid {
            assert_eq!(
                decode_transaction_v1(&raw_transaction(30, &bytes), profile()),
                Err(RepositoryError::InvalidTransactionEncoding)
            );
        }
    }

    #[test]
    fn incoming_ack_dedicated_bound_is_enforced_by_both_codecs() {
        let mut batch = incoming_batch(true);
        batch.pending_ack.sealed_state =
            SealedState::from_sealed_bytes(&vec![133; MAX_PENDING_INCOMING_ACK_BYTES]).unwrap();
        let mutation = RepositoryMutation::CommitIncoming(Box::new(batch.clone()));
        let (tag, payload) = encode_mutation(&mutation).unwrap();
        assert_eq!(
            decode_transaction_v1(&raw_transaction(tag, &payload), profile())
                .unwrap()
                .mutations,
            vec![mutation]
        );
        batch.pending_ack.sealed_state =
            SealedState::from_sealed_bytes(&vec![133; MAX_PENDING_INCOMING_ACK_BYTES + 1]).unwrap();
        assert_eq!(
            encode_mutation(&RepositoryMutation::CommitIncoming(Box::new(batch.clone()))),
            Err(RepositoryError::InvalidTransactionEncoding)
        );
        let mut encoded_ack = Encoder::new();
        assert_eq!(
            encode_pending_incoming_ack(&mut encoded_ack, &batch.pending_ack),
            Err(RepositoryError::InvalidTransactionEncoding)
        );
        // The declared dedicated length is refused even before payload bytes exist.
        let bytes = [vec![122; 12], 4097_u32.to_be_bytes().to_vec()].concat();
        assert_eq!(
            decode_pending_incoming_ack(&mut Decoder::new(&bytes)),
            Err(RepositoryError::InvalidTransactionEncoding)
        );
    }

    #[test]
    fn local_olm_record_limit_is_independent_of_the_general_sealed_limit() {
        let mut record = local_olm_account();
        record.sealed_state =
            SealedState::from_sealed_bytes(&vec![113; MAX_LOCAL_OLM_ACCOUNT_BYTES]).unwrap();
        let mutation = RepositoryMutation::AdvanceLocalOlmAccount {
            expected_revision: 0,
            record: record.clone(),
        };
        let (tag, payload) = encode_mutation(&mutation).unwrap();
        let decoded = decode_transaction_v1(&raw_transaction(tag, &payload), profile()).unwrap();
        assert_eq!(decoded.mutations, vec![mutation]);

        // The broader sealed-value constructor accepts this, but the dedicated
        // account codec must reject it before copying the declared ciphertext.
        record.sealed_state =
            SealedState::from_sealed_bytes(&vec![113; MAX_LOCAL_OLM_ACCOUNT_BYTES + 1]).unwrap();
        let mut oversized = payload;
        oversized[80..84].copy_from_slice(&65_537_u32.to_be_bytes());
        oversized.insert(84, 113);
        assert_eq!(
            decode_transaction_v1(&raw_transaction(29, &oversized), profile()),
            Err(RepositoryError::InvalidTransactionEncoding)
        );
        for invalid in [
            record,
            LocalOlmAccountRecord {
                revision: 0,
                ..local_olm_account()
            },
        ] {
            assert_eq!(
                encode_mutation(&RepositoryMutation::AdvanceLocalOlmAccount {
                    expected_revision: 0,
                    record: invalid,
                }),
                Err(RepositoryError::InvalidTransactionEncoding)
            );
        }
    }

    #[test]
    fn canonical_round_trip_covers_every_mutation_family() {
        let transaction =
            RepositoryTransaction::new_canonical(profile(), anchor(), all_mutations()).unwrap();
        let encoded = encode_transaction_v1(profile(), &transaction).unwrap();
        let decoded = decode_transaction_v1(encoded.as_bytes(), profile()).unwrap();
        assert_eq!(decoded, transaction);
        assert_eq!(encode_transaction_v1(profile(), &decoded).unwrap(), encoded);
        assert!(encoded.len() < MAX_ENCODED_TRANSACTION_BYTES);
        let rendered = format!("{encoded:?}");
        assert!(!rendered.contains("090909"));
        assert!(!rendered.contains("414141"));
    }

    #[test]
    fn every_attempt_and_deletion_state_has_one_exact_encoding() {
        let receipt = |evidence| {
            CarrierReceipt::new(
                operation(31),
                OpaqueReceiptId::from_opaque_bytes([32; 32]).unwrap(),
                evidence,
            )
        };
        let states = [
            AttemptState::IntentPersisted,
            AttemptState::Ambiguous,
            AttemptState::CarrierAccepted(receipt(CarrierEvidence::Accepted)),
            AttemptState::CarrierStored(receipt(CarrierEvidence::Stored)),
            AttemptState::Irreversible(receipt(CarrierEvidence::Irreversible)),
            AttemptState::Rejected,
            AttemptState::Expired,
            AttemptState::Cancelled,
            AttemptState::CancellationTooLate,
        ];
        let deletions = [
            DeletionState::LocalErased,
            DeletionState::RemoteRequested,
            DeletionState::BackendConfirmed,
            DeletionState::ExpiryPending,
            DeletionState::Irreversible,
        ];
        for state in states {
            let transaction = RepositoryTransaction::new_canonical(
                profile(),
                anchor(),
                vec![RepositoryMutation::SetAttemptState {
                    operation_id: operation(31),
                    sequence: 1,
                    state,
                }],
            )
            .unwrap();
            let encoded = encode_transaction_v1(profile(), &transaction).unwrap();
            assert_eq!(
                decode_transaction_v1(encoded.as_bytes(), profile()).unwrap(),
                transaction
            );
        }
        for state in deletions {
            let transaction = RepositoryTransaction::new_canonical(
                profile(),
                anchor(),
                vec![RepositoryMutation::SetDeletionState {
                    target: handle(33),
                    state,
                }],
            )
            .unwrap();
            let encoded = encode_transaction_v1(profile(), &transaction).unwrap();
            assert_eq!(
                decode_transaction_v1(encoded.as_bytes(), profile()).unwrap(),
                transaction
            );
        }
    }

    #[test]
    fn truncation_trailing_changes_and_wrong_profile_fail_closed() {
        let transaction = RepositoryTransaction::new_canonical(
            profile(),
            anchor(),
            vec![RepositoryMutation::ClaimReplay(handle(41))],
        )
        .unwrap();
        let encoded = encode_transaction_v1(profile(), &transaction)
            .unwrap()
            .into_bytes();
        for length in 0..encoded.len() {
            assert_eq!(
                decode_transaction_v1(&encoded[..length], profile()),
                Err(RepositoryError::InvalidTransactionEncoding)
            );
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            decode_transaction_v1(&trailing, profile()),
            Err(RepositoryError::InvalidTransactionEncoding)
        );
        assert_eq!(
            decode_transaction_v1(&encoded, RepositoryProfile::new(2, 1).unwrap()),
            Err(RepositoryError::InvalidTransactionEncoding)
        );
        for index in 0..encoded.len() {
            let mut altered = encoded.clone();
            altered[index] ^= 1;
            assert_eq!(
                decode_transaction_v1(&altered, profile()),
                Err(RepositoryError::InvalidTransactionEncoding),
                "altered byte {index} was accepted"
            );
        }
    }

    #[test]
    fn aggregate_limit_and_uncommitted_tip_are_rejected() {
        let large = SealedState::from_sealed_bytes(&vec![7; MAX_SEALED_STATE_BYTES]).unwrap();
        let mutations = (1_u8..=9)
            .map(|byte| RepositoryMutation::PutReassembly {
                handle: handle(byte),
                sealed_state: large.clone(),
            })
            .collect();
        assert_eq!(
            RepositoryTransaction::new_canonical(profile(), anchor(), mutations),
            Err(RepositoryError::InvalidTransactionEncoding)
        );

        let noncanonical = RepositoryTransaction::new(
            anchor().generation(),
            anchor().writer_epoch(),
            anchor().tip(),
            AuthenticatedStoreTip::from_opaque_bytes([99; 32]).unwrap(),
            vec![RepositoryMutation::ClaimReplay(handle(44))],
        )
        .unwrap();
        assert_eq!(
            encode_transaction_v1(profile(), &noncanonical),
            Err(RepositoryError::InvalidTransactionEncoding)
        );
    }
}
