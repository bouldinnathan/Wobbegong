//! Durable, opaque revocation notices. The endpoint authorizes staging and removal.

use super::snapshot_codec::insert_canonical;
use super::transaction_codec::{Decoder, Encoder, decode_handle};
use super::{
    BTreeMap, BTreeSet, MAX_STATE_AEAD_NONCES, OpaqueStateHandle, RepositoryContractModel,
    RepositoryError, RepositoryMutation, SealedState, StateAeadNonce, insert_unique_bounded,
};

/// Maximum number of notices awaiting application in one local vault.
pub const MAX_PENDING_CONTACT_REVOCATIONS_V1: usize = 32;
/// Sealed record ceiling, including a complete notice and its endpoint metadata.
pub const MAX_PENDING_CONTACT_REVOCATION_SEALED_BYTES_V1: usize = 160 * 1024;

/// One retained pending notice. Both locators are opaque, account-local commitments.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingContactRevocationV1 {
    pub(super) operation: OpaqueStateHandle,
    pub(super) receipt: OpaqueStateHandle,
    pub(super) nonce: StateAeadNonce,
    pub(super) sealed: SealedState,
}

impl PendingContactRevocationV1 {
    /// Wraps the endpoint-encrypted record with the exact notice and receipt locators.
    /// # Errors
    /// Rejects a record above the fixed ciphertext bound.
    pub fn new(
        operation: OpaqueStateHandle,
        receipt: OpaqueStateHandle,
        nonce: StateAeadNonce,
        sealed: SealedState,
    ) -> Result<Self, RepositoryError> {
        if sealed.as_bytes().len() > MAX_PENDING_CONTACT_REVOCATION_SEALED_BYTES_V1 {
            return Err(RepositoryError::InvalidSealedStateSize);
        }
        Ok(Self {
            operation,
            receipt,
            nonce,
            sealed,
        })
    }

    /// Opaque locator for the account-local operation.
    #[must_use]
    pub const fn operation(&self) -> OpaqueStateHandle {
        self.operation
    }

    /// Opaque locator for the exact receipt context.
    #[must_use]
    pub const fn receipt(&self) -> OpaqueStateHandle {
        self.receipt
    }

    /// Reserved state-key nonce for the sealed record.
    #[must_use]
    pub const fn nonce(&self) -> StateAeadNonce {
        self.nonce
    }

    /// Endpoint-sealed metadata and encrypted notice.
    #[must_use]
    pub const fn sealed(&self) -> &SealedState {
        &self.sealed
    }
}

impl RepositoryContractModel {
    /// Reads one retained operation by its authenticated endpoint locator.
    #[must_use]
    pub fn pending_contact_revocation(
        &self,
        operation: OpaqueStateHandle,
    ) -> Option<&PendingContactRevocationV1> {
        self.pending_contact_revocations.get(&operation)
    }

    /// Returns only bounded, sealed records. The caller must authenticate each relevant record.
    pub fn pending_contact_revocations(&self) -> impl Iterator<Item = &PendingContactRevocationV1> {
        self.pending_contact_revocations.values()
    }

    pub(super) fn stage_contact_revocation(
        &mut self,
        record: PendingContactRevocationV1,
    ) -> Result<(), RepositoryError> {
        if self.identity_history_state.is_none() {
            return Err(RepositoryError::InvalidIdentityHistoryState);
        }
        if self.pending_contact_revocations.len() >= MAX_PENDING_CONTACT_REVOCATIONS_V1 {
            return Err(RepositoryError::CapacityExceeded);
        }
        if self
            .pending_contact_revocations
            .contains_key(&record.operation)
            || self
                .pending_contact_revocations()
                .any(|entry| entry.receipt == record.receipt)
        {
            return Err(RepositoryError::OperationCollision);
        }
        insert_unique_bounded(
            &mut self.state_aead_nonces,
            record.nonce,
            MAX_STATE_AEAD_NONCES,
            RepositoryError::StateAeadNonceReuse,
        )?;
        self.pending_contact_revocations
            .insert(record.operation, record);
        Ok(())
    }

    pub(super) fn remove_contact_revocation(
        &mut self,
        operation: OpaqueStateHandle,
        receipt: OpaqueStateHandle,
    ) -> Result<(), RepositoryError> {
        if !self
            .pending_contact_revocation(operation)
            .is_some_and(|record| record.receipt == receipt)
        {
            return Err(RepositoryError::OperationCollision);
        }
        self.pending_contact_revocations.remove(&operation);
        Ok(())
    }

    pub(super) fn replace_contact_revocation_retry(
        &mut self,
        expected_nonce: StateAeadNonce,
        successor: PendingContactRevocationV1,
    ) -> Result<(), RepositoryError> {
        let current = self
            .pending_contact_revocations
            .get_mut(&successor.operation)
            .ok_or(RepositoryError::OperationCollision)?;
        if current.receipt != successor.receipt || current.nonce != expected_nonce {
            return Err(RepositoryError::OperationCollision);
        }
        insert_unique_bounded(
            &mut self.state_aead_nonces,
            successor.nonce,
            MAX_STATE_AEAD_NONCES,
            RepositoryError::StateAeadNonceReuse,
        )?;
        *current = successor;
        Ok(())
    }
}

pub(super) fn validate_coupling(mutations: &[RepositoryMutation]) -> Result<(), RepositoryError> {
    if mutations.len() != 1
        && mutations.iter().any(|mutation| {
            matches!(
                mutation,
                RepositoryMutation::StageContactRevocationV1(_)
                    | RepositoryMutation::ReserveContactRevocationRetryV1 { .. }
                    | RepositoryMutation::RemoveContactRevocationV1 { .. }
            )
        })
    {
        return Err(RepositoryError::InvalidTransactionSize);
    }
    Ok(())
}

pub(super) fn validate_model(
    model: &RepositoryContractModel,
    nonce_consumers: &mut BTreeSet<StateAeadNonce>,
) -> Result<(), RepositoryError> {
    let entries = &model.pending_contact_revocations;
    if entries.len() > MAX_PENDING_CONTACT_REVOCATIONS_V1
        || (!entries.is_empty() && model.identity_history_state.is_none())
    {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    for (operation, entry) in entries {
        if *operation != entry.operation
            || !model.state_aead_nonces.contains(&entry.nonce)
            || !nonce_consumers.insert(entry.nonce)
            || entries
                .range(..*operation)
                .any(|(_, other)| other.receipt == entry.receipt)
        {
            return Err(RepositoryError::InvalidSnapshotEncoding);
        }
    }
    Ok(())
}

pub(super) fn encode(
    output: &mut Encoder,
    record: &PendingContactRevocationV1,
) -> Result<(), RepositoryError> {
    output.bytes(&record.operation.as_bytes())?;
    output.bytes(&record.receipt.as_bytes())?;
    output.bytes(&record.nonce.as_bytes())?;
    output.sealed(&record.sealed)
}

pub(super) fn decode(
    input: &mut Decoder<'_>,
) -> Result<PendingContactRevocationV1, RepositoryError> {
    let operation = decode_handle(input)?;
    let receipt = decode_handle(input)?;
    let nonce = StateAeadNonce::from_opaque_bytes(input.array()?)?;
    let length = input.length(MAX_PENDING_CONTACT_REVOCATION_SEALED_BYTES_V1)?;
    let sealed = SealedState::from_sealed_bytes(input.copying_bytes(length, 1)?)?;
    PendingContactRevocationV1::new(operation, receipt, nonce, sealed)
}

pub(super) fn encode_extension(
    output: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    output.u32_len(model.pending_contact_revocations.len())?;
    for record in model.pending_contact_revocations() {
        encode(output, record)?;
    }
    Ok(())
}

pub(super) fn decode_extension(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<OpaqueStateHandle, PendingContactRevocationV1>, RepositoryError> {
    let count = input.tree_count::<OpaqueStateHandle, PendingContactRevocationV1>(
        MAX_PENDING_CONTACT_REVOCATIONS_V1,
    )?;
    if count == 0 {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let record = decode(input)?;
        insert_canonical(&mut records, record.operation, record)?;
    }
    Ok(records)
}
