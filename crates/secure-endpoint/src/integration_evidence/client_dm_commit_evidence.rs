//! Fixed-size client evidence; encrypted payloads remain in the repository.
use super::{
    AtomicDmEvidenceCommit, ContractCommit, EndpointError, OpaqueStateHandle, SealedSubmission,
};
use crate::MAX_RECIPIENT_DEVICES;
use sha2::{Digest, Sha256};
use std::fmt;
use wobbegong_carrier_api::DurableOperationId;

#[path = "client_delivery_receipt.rs"]
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
mod delivery_receipt;
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
pub use delivery_receipt::ClientDeliveryReceiptScanV1;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub(super) use delivery_receipt::{ReceiptRestriction, guard_receipt_read};

pub(super) fn operation_binding(
    operations: impl ExactSizeIterator<Item = DurableOperationId>,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"wobbegong.client-dm-recipient-operations/v1\0");
    hash.update((operations.len() as u64).to_be_bytes());
    for operation in operations {
        hash.update(operation.as_bytes());
    }
    hash.finalize().into()
}

/// Compact metadata from one actual atomic DM evidence result. It contains no
/// plaintext, ciphertext, route, key, owner, queue, clock or provider. Consuming
/// the full result releases its submission copies, not the encrypted stored
/// event, ratchets, outbox or attempts. Exact reconciliation still authenticates
/// the stored original; this value cannot recreate or authorize submissions.
///
/// This is not a live native lease, core request binding, successful client
/// outcome or proof of native durability/peer delivery. Production gates remain.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientDmCommitEvidenceV1;
/// fn copy(value: &ClientDmCommitEvidenceV1) -> ClientDmCommitEvidenceV1 { value.clone() }
/// ```
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientDmCommitEvidenceV1;
/// let forged = ClientDmCommitEvidenceV1 { recipient_count: 1 };
/// ```
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientDmCommitEvidenceV1;
/// fn payloads(value: &ClientDmCommitEvidenceV1) { let _ = value.submissions(); }
/// ```
pub struct ClientDmCommitEvidenceV1 {
    commit: ContractCommit,
    content_handle: OpaqueStateHandle,
    canonical_event_digest: [u8; 32],
    recipient_count: u8,
    recipient_operations: [u8; 32],
}
impl ClientDmCommitEvidenceV1 {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) const fn recipient_operation_binding(&self) -> [u8; 32] {
        self.recipient_operations
    }
    /// The same reference-model CAS evidence, not a physical-durability receipt.
    #[must_use]
    pub const fn contract_commit(&self) -> ContractCommit {
        self.commit
    }
    /// The original encrypted event-version handle. It grants no content access.
    #[must_use]
    pub const fn content_handle(&self) -> OpaqueStateHandle {
        self.content_handle
    }
    /// The original digest of the canonical logical event.
    #[must_use]
    pub const fn canonical_event_digest(&self) -> [u8; 32] {
        self.canonical_event_digest
    }
    /// Number of retained recipient submissions, in the existing 1..=32 bound.
    /// This counts queue preparation, not network attempts or peer acknowledgments.
    #[must_use]
    pub const fn recipient_count(&self) -> u8 {
        self.recipient_count
    }
    /// Checks the complete ordered recipient operation list from the actual send.
    /// This data-only binding grants no lookup, custody or delivery authority.
    /// The observer must separately authenticate the persisted original fanout
    /// and every recipient acknowledgement. Never log private operation IDs.
    #[must_use]
    pub fn matches_recipient_operations(&self, operations: &[DurableOperationId]) -> bool {
        operations.len() == usize::from(self.recipient_count)
            && operation_binding(operations.iter().copied()) == self.recipient_operations
    }
    /// Remains false until native durability and independent review are promoted.
    #[must_use]
    pub const fn may_report_local_durable(&self) -> bool {
        false
    }
}
impl fmt::Debug for ClientDmCommitEvidenceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientDmCommitEvidenceV1([redacted])")
    }
}
impl AtomicDmEvidenceCommit {
    /// Consume this actual result into bounded client metadata, releasing all
    /// returned submission copies. Stored ciphertext and exact-retry state remain.
    /// This cannot mint a new commit, recover a lost operation, attest native
    /// durability, authorize output or establish that any recipient received it.
    /// # Errors
    /// An empty/oversized recipient set refuses; never truncate, silently omit
    /// recipients or infer rollback of an already committed operation.
    pub fn into_client_commit_evidence_v1(self) -> Result<ClientDmCommitEvidenceV1, EndpointError> {
        let Self {
            commit,
            content_handle,
            canonical_event_digest,
            submissions,
        } = self;
        Ok(
            ClientDmCommitMetadata::consume(content_handle, canonical_event_digest, submissions)?
                .finish(commit),
        )
    }
}

// Only actual prepared/committed submissions enter this internal conversion.
// This metadata has no commit and cannot be returned as a client receipt until
// the original commit state machine and final custody checks have succeeded.
pub(super) struct ClientDmCommitMetadata {
    content_handle: OpaqueStateHandle,
    canonical_event_digest: [u8; 32],
    recipient_count: u8,
    recipient_operations: [u8; 32],
}
impl ClientDmCommitMetadata {
    pub(super) fn consume(
        content_handle: OpaqueStateHandle,
        canonical_event_digest: [u8; 32],
        submissions: Vec<SealedSubmission>,
    ) -> Result<Self, EndpointError> {
        let count = submissions.len();
        if !(1..=MAX_RECIPIENT_DEVICES).contains(&count) {
            return Err(EndpointError::RecipientBounds);
        }
        let recipient_count = u8::try_from(count).map_err(|_| EndpointError::RecipientBounds)?;
        let recipient_operations = operation_binding(
            submissions
                .iter()
                .map(SealedSubmission::durable_operation_id),
        );
        drop(submissions);
        Ok(Self {
            content_handle,
            canonical_event_digest,
            recipient_count,
            recipient_operations,
        })
    }

    pub(super) fn finish(self, commit: ContractCommit) -> ClientDmCommitEvidenceV1 {
        ClientDmCommitEvidenceV1 {
            commit,
            content_handle: self.content_handle,
            canonical_event_digest: self.canonical_event_digest,
            recipient_count: self.recipient_count,
            recipient_operations: self.recipient_operations,
        }
    }
}
