//! Owned transaction backing only; never canonicality or mutation authority.
use super::model_clone_backing::{
    Backing, Bound, add, allocation, fixed, multiply, record_backing,
};
use super::{
    CarrierCallBegin, CarrierCallCompletion, ContactConfirmationApplyV1, IncomingAckQueueBatch,
    IncomingCommitBatch, IncomingPrekeyAdvance, LocalIdentityHistoryAdvance, RatchetAdvance,
    ReceivedDeviceAckBatch, RecoveryExportHistoryAdvance, RecoveryExportIdentityAdvance,
    RecoveryImportBatch, RecoveryImportHistoryInstall, RecoveryImportIdentityInstall,
    RepositoryError, RepositoryMutation, RepositoryTransaction,
};
use std::mem::size_of;

#[allow(
    clippy::ptr_arg,
    reason = "The vector capacity is part of the backing bound."
)]
fn owned_vector<T: Backing>(values: &Vec<T>) -> Bound {
    let bytes = allocation(multiply(values.capacity(), size_of::<T>())?)?;
    values
        .iter()
        .try_fold(bytes, |total, value| add(total, value.backing()?))
}

record_backing!(RatchetAdvance,
    fixed [handle, expected_version, new_version, state_aead_nonce, first_use_prekey_claim],
    owned [sealed_state]);
record_backing!(ContactConfirmationApplyV1, fixed[claim], owned[history]);
record_backing!(CarrierCallBegin,
    fixed [operation_id, sequence, expected_revision, kind],
    owned []);
record_backing!(CarrierCallCompletion,
    fixed [claim, outcome],
    owned []);
record_backing!(
    IncomingPrekeyAdvance,
    fixed[expected_revision],
    owned[record]
);
record_backing!(IncomingCommitBatch,
    fixed [replay_claim, request_digest, wrapping_nonce],
    owned [content, ratchet, pending_ack, account]);
record_backing!(IncomingAckQueueBatch,
    fixed [incoming_claim, pending_ack_nonce, result_nonce],
    owned [ratchet, outbox, attempt, sealed_result]);
record_backing!(ReceivedDeviceAckBatch,
    fixed [replay, request_digest, event, operation, device_claim, result_nonce],
    owned [ratchet, result]);
record_backing!(RecoveryExportIdentityAdvance,
    fixed [claim, expected_manifest_digest],
    owned [sealed_transfer, successor]);
record_backing!(RecoveryImportIdentityInstall,
    fixed [claim, transfer_digest],
    owned [installed]);
record_backing!(RecoveryExportHistoryAdvance,
    fixed [claim, expected_manifest_digest, expected_history_digest],
    owned [record, successor, successor_history]);
record_backing!(LocalIdentityHistoryAdvance,
    fixed [expected_manifest_digest, expected_history_digest],
    owned [successor, successor_history]);
record_backing!(RecoveryImportHistoryInstall,
    fixed [claim, target_store_commitment],
    owned [installed, installed_history, result, batch]);

impl Backing for RecoveryImportBatch {
    fn backing(&self) -> Bound {
        let Self {
            live_content,
            tombstones,
            catalog,
            pinned_contact_histories,
            object_state_nonces,
            encoded_len,
        } = self;
        // The cached encoding length cannot stand in for actual owned buffers.
        fixed(encoded_len);
        let bytes = add(owned_vector(live_content)?, owned_vector(tombstones)?)?;
        let bytes = add(bytes, owned_vector(catalog)?)?;
        let bytes = add(bytes, owned_vector(pinned_contact_histories)?)?;
        add(bytes, object_state_nonces.backing()?)
    }
}

impl Backing for RepositoryMutation {
    #[allow(clippy::too_many_lines)]
    fn backing(&self) -> Bound {
        match self {
            Self::PublishStoredRouteV1 {
                expected_epoch,
                record,
                prekey_claim,
            } => {
                fixed(expected_epoch);
                fixed(prekey_claim);
                let bytes = 0;
                let bytes = add(bytes, record.backing()?)?;
                Ok(bytes)
            }
            Self::AdvanceStoredRouteV1 {
                expected_epoch,
                record,
            } => {
                fixed(expected_epoch);
                let bytes = 0;
                let bytes = add(bytes, record.backing()?)?;
                Ok(bytes)
            }
            Self::BeginContactConfirmation(value) => value.backing(),
            Self::BeginContactConfirmationWithInvite {
                intent,
                invite_commitment,
            } => {
                fixed(invite_commitment);
                intent.backing()
            }
            Self::ApplyContactConfirmation(value) => value.backing(),
            Self::AbandonContactConfirmation(value) => {
                fixed(value);
                Ok(0)
            }
            Self::RecordRouteFailoverV1(value) => value.backing(),
            Self::StageContactRevocationV1(record) => record.backing(),
            Self::ReserveContactRevocationRetryV1 {
                expected_nonce,
                record,
            } => {
                fixed(expected_nonce);
                record.backing()
            }
            Self::RemoveContactRevocationV1 { operation, receipt } => {
                fixed(operation);
                fixed(receipt);
                Ok(0)
            }
            Self::RecordRetainedInnerV1(value) => value.backing(),
            Self::RecordFileExportIntent(value) => value.backing(),
            Self::ReserveCarrierRetryV1(value) => {
                fixed(value);
                Ok(0)
            }
            Self::BeginCarrierCall(value) => value.backing(),
            Self::CompleteCarrierCall(value) => value.backing(),
            Self::PutEncryptedContent(value) => value.backing(),
            Self::PutRecoverableEncryptedContent {
                record,
                wrapping_nonce,
            } => {
                fixed(wrapping_nonce);
                let bytes = 0;
                let bytes = add(bytes, record.backing()?)?;
                Ok(bytes)
            }
            Self::AdvanceRatchet(value) => value.backing(),
            Self::ClaimReplay(value)
            | Self::ConsumePrekey(value)
            | Self::RecordLegacyRecoveryImport(value) => {
                fixed(value);
                Ok(0)
            }
            Self::RecordEventCommit(value) => value.backing(),
            Self::RecordSentEventAckContext(value) => value.backing(),
            Self::CommitReceivedDeviceAck(value) => value.backing(),
            Self::CommitIncoming(value) => value.backing(),
            Self::CommitIncomingAckQueue(value) => value.backing(),
            Self::ClaimStateAeadNonce(value) => {
                fixed(value);
                Ok(0)
            }
            Self::PutOutboxIntent(value) => value.backing(),
            Self::PutDeliveryAttempt(value) => value.backing(),
            Self::SetAttemptState {
                operation_id,
                sequence,
                state,
            } => {
                fixed(operation_id);
                fixed(sequence);
                fixed(state);
                let bytes = 0;
                Ok(bytes)
            }
            Self::RecordVerifiedDeviceAck {
                operation_id,
                claim,
            } => {
                fixed(operation_id);
                fixed(claim);
                let bytes = 0;
                Ok(bytes)
            }
            Self::PutReassembly {
                handle,
                sealed_state,
            } => {
                fixed(handle);
                let bytes = 0;
                let bytes = add(bytes, sealed_state.backing()?)?;
                Ok(bytes)
            }
            Self::RecordRecoveryImportExact {
                claim,
                transfer_digest,
            } => {
                fixed(claim);
                fixed(transfer_digest);
                let bytes = 0;
                Ok(bytes)
            }
            Self::RecordRecoveryExport {
                claim,
                sealed_transfer,
            } => {
                fixed(claim);
                let bytes = 0;
                let bytes = add(bytes, sealed_transfer.backing()?)?;
                Ok(bytes)
            }
            Self::CryptoEraseOwned { target, tombstone } => {
                fixed(target);
                let bytes = 0;
                let bytes = add(bytes, tombstone.backing()?)?;
                Ok(bytes)
            }
            Self::CryptoEraseRecoveredOwned {
                target,
                expected_wrapping_nonce,
                tombstone,
                tombstone_nonce,
            } => {
                fixed(target);
                fixed(expected_wrapping_nonce);
                fixed(tombstone_nonce);
                let bytes = 0;
                let bytes = add(bytes, tombstone.backing()?)?;
                Ok(bytes)
            }
            Self::ImportTombstone(value) => value.backing(),
            Self::SetDeletionState { target, state } => {
                fixed(target);
                fixed(state);
                let bytes = 0;
                Ok(bytes)
            }
            Self::InitializeIdentityState(value) => value.backing(),
            Self::CommitRecoveryExportIdentity(value) => value.backing(),
            Self::CommitRecoveryImportIdentity(value) => value.backing(),
            Self::InitializeIdentityWithHistory { identity, history } => {
                let bytes = 0;
                let bytes = add(bytes, identity.backing()?)?;
                let bytes = add(bytes, history.backing()?)?;
                Ok(bytes)
            }
            Self::CommitRecoveryExportHistory(value) => value.backing(),
            Self::AdvanceLocalIdentityHistory(value) => value.backing(),
            Self::RegisterPendingRecoveryOffer(value) => value.backing(),
            Self::RetirePendingRecoveryOffer { claim } => {
                fixed(claim);
                let bytes = 0;
                Ok(bytes)
            }
            Self::CommitRecoveryImportHistory(value) => value.backing(),
            Self::PutRecoveryCatalogRecord(value) => value.backing(),
            Self::PutPinnedContactHistory {
                expected_history_digest,
                record,
            } => {
                fixed(expected_history_digest);
                let bytes = 0;
                let bytes = add(bytes, record.backing()?)?;
                Ok(bytes)
            }
            Self::AdvanceLocalOlmAccount {
                expected_revision,
                record,
            } => {
                fixed(expected_revision);
                let bytes = 0;
                let bytes = add(bytes, record.backing()?)?;
                Ok(bytes)
            }
        }
    }
}

impl RepositoryTransaction {
    /// Accounts for inline transaction storage and all retained input backing.
    ///
    /// Includes spare mutation/payload vector capacity, nested records and boxes,
    /// plus the same fixed allocation allowance used by model accounting. The
    /// traversal allocates nothing and does not inspect each ciphertext byte.
    /// This is independent of encoded size, authenticity and mutation validity.
    /// It excludes caller construction, later work, allocator internals and other
    /// simultaneously retained inputs/models.
    ///
    /// # Errors
    /// Arithmetic overflow returns [`RepositoryError::CapacityExceeded`].
    pub fn backing_bound_v1(&self) -> Result<usize, RepositoryError> {
        let Self {
            expected_generation,
            expected_writer_epoch,
            expected_store_tip,
            new_store_tip,
            mutations,
        } = self;
        fixed(expected_generation);
        fixed(expected_writer_epoch);
        fixed(expected_store_tip);
        fixed(new_store_tip);
        add(size_of::<Self>(), owned_vector(mutations)?)
    }

    /// Checks only retained input backing, without cloning or validating encoding.
    ///
    /// # Errors
    /// Overflow or backing above `max_bytes` returns
    /// [`RepositoryError::CapacityExceeded`]. No input or repository is changed.
    pub fn check_backing_limit_v1(&self, max_bytes: usize) -> Result<(), RepositoryError> {
        if self.backing_bound_v1()? > max_bytes {
            return Err(RepositoryError::CapacityExceeded);
        }
        Ok(())
    }
}
