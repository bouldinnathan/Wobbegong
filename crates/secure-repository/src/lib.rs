//! Atomic encrypted-repository contract and fail-closed platform entry point.
//!
//! Values accepted here are already encrypted/sealed. The deterministic
//! [`RepositoryContractModel`] is non-durable and exists for state-machine and
//! crash-boundary testing; it is never a plaintext fallback.

// Keep compile-time size-bound invariants under Rust 1.91 Clippy.
#![allow(clippy::assertions_on_constants)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use sha2::{Digest, Sha256};
use wobbegong_carrier_api::{
    CarrierEvidence, CarrierReceipt, DurableOperationId, MAX_WHOLE_WIRE_BYTES_V1, Reconciliation,
    SealedSubmission,
};

mod ack_receive;
mod ack_receive_codec;
mod carrier_journal;
mod carrier_journal_codec;
#[cfg(test)]
mod carrier_journal_tests;
mod carrier_preflight;
mod carrier_retry;
mod carrier_retry_codec;
mod contact_intent;
mod contact_intent_codec;
mod contact_revocation_outbox;
pub use contact_revocation_outbox::{
    MAX_PENDING_CONTACT_REVOCATION_SEALED_BYTES_V1, MAX_PENDING_CONTACT_REVOCATIONS_V1,
    PendingContactRevocationV1,
};
#[cfg(test)]
mod contact_intent_tests;
mod decode_budget;
mod file_export;
mod file_export_codec;
#[cfg(test)]
mod file_export_tests;
mod incoming;
mod incoming_ack;
#[cfg(test)]
mod incoming_tests;
#[cfg(test)]
mod local_olm_tests;
mod model_clone_backing;
mod outbox_scan;
mod record_absence;
mod retained_inner;
mod retained_inner_codec;
#[cfg(test)]
mod retained_inner_tests;
mod route_failover;
mod route_failover_codec;
#[cfg(test)]
mod route_publication_tests;
mod route_state;
mod route_state_codec;
#[cfg(test)]
mod route_state_tests;
mod snapshot_backing;
mod snapshot_codec;
mod staging_backing;
mod staging_growth;
mod transaction_backing;
mod transaction_codec;

use ack_receive::SentEventAckRecord;
pub use ack_receive::{
    MAX_RECEIVED_ACK_RESULT_BYTES, MAX_SENT_ACK_CONTEXT_BYTES, ReceivedDeviceAckBatch,
    ReceivedDeviceAckRecord, SentEventAckContext,
};
pub use carrier_journal::{
    CarrierCallBegin, CarrierCallClaim, CarrierCallCompletion, CarrierCallKind, CarrierCallOutcome,
    CarrierCallPhase, CarrierCallRecord, MAX_CARRIER_CALL_RECORDS,
};
pub use carrier_retry::{
    CarrierRetryRecordV1, CarrierRetryReservationV1, MAX_AUTOMATIC_CARRIER_RESERVATIONS_V1,
};
pub use contact_intent::{
    ContactConfirmationApplyV1, ContactConfirmationBindingV1, ContactConfirmationClaimV1,
    ContactConfirmationIntentV1, ContactConfirmationPhaseV1, ContactConfirmationRecordV1,
    MAX_CONTACT_CONFIRMATION_INTENT_BYTES, MAX_CONTACT_CONFIRMATION_INTENTS,
};
pub use file_export::{
    FileExportIntentV1, FileExportRecordV1, FileExportSourceV1, MAX_FILE_EXPORT_INTENTS,
    MAX_FILE_EXPORT_PACKAGE_BYTES, MAX_FILE_EXPORT_TOTAL_BYTES,
};
pub use incoming::{
    IncomingCommitBatch, IncomingCommitRecord, IncomingPrekeyAdvance, MAX_INCOMING_COMMITS,
    MAX_PENDING_INCOMING_ACK_BYTES, PendingIncomingAck,
};
pub use incoming_ack::{IncomingAckQueueBatch, MAX_INCOMING_ACK_RESULT_BYTES, QueuedIncomingAck};
pub use outbox_scan::MAX_OUTBOX_SCAN_ROWS_V1;
pub use retained_inner::{MAX_RETAINED_INNER_CAPSULE_BYTES_V1, RetainedInnerCapsuleV1};
pub use route_failover::{MAX_ROUTE_FAILOVER_BINDING_BYTES_V1, RouteFailoverBindingV1};
pub use route_state::{MAX_STORED_ROUTE_BYTES_V1, MAX_STORED_ROUTES_V1, StoredRouteRecordV1};

pub use snapshot_codec::{
    CanonicalRepositorySnapshot, MAX_ENCODED_SNAPSHOT_BYTES, MAX_SNAPSHOT_DECODE_BACKING_BYTES,
    decode_snapshot_v1, decode_snapshot_v1_with_backing_limit, encode_snapshot_v1,
    encode_snapshot_v1_with_backing_limit,
};
pub use transaction_codec::{
    CanonicalRepositoryTransaction, MAX_ENCODED_TRANSACTION_BYTES,
    MAX_TRANSACTION_DECODE_BACKING_BYTES, decode_transaction_v1,
    decode_transaction_v1_with_backing_limit, encode_transaction_v1, validate_transaction_v1,
};

/// Native `SQLCipher` 4 backend has not passed platform evidence.
pub const SQLCIPHER4_BACKEND_AVAILABLE: bool = false;
/// Linux Secret Service backend has not passed platform evidence.
pub const SECRET_SERVICE_BACKEND_AVAILABLE: bool = false;
/// Authenticated secure-store anchor has not passed platform evidence.
pub const AUTHENTICATED_STORE_ANCHOR_AVAILABLE: bool = false;
/// No platform repository may report local durability yet.
pub const LOCAL_DURABILITY_AVAILABLE: bool = false;
/// Production sending remains disabled.
pub const PRODUCTION_REMOTE_SEND_ENABLED: bool = false;

/// Fixed cardinality bounds for the contract model.
pub const MAX_CONTENT_RECORDS: usize = 16_384;
/// Fixed cardinality bound for ratchet snapshots.
pub const MAX_RATCHET_RECORDS: usize = 4_096;
/// Fixed cardinality bound for replay claims.
pub const MAX_REPLAY_CLAIMS: usize = 65_536;
/// Fixed cardinality bound for retained committed-event results.
pub const MAX_EVENT_COMMITS: usize = 65_536;
/// Fixed cardinality bound for consumed prekeys.
pub const MAX_PREKEY_CLAIMS: usize = 16_384;
/// Fixed cardinality bound for state-encryption nonce claims.
pub const MAX_STATE_AEAD_NONCES: usize = 65_536;
/// Fixed cardinality bound for queued operations.
pub const MAX_OUTBOX_OPERATIONS: usize = 4_096;
/// Fixed number of attempts retained per operation.
pub const MAX_ATTEMPTS_PER_OPERATION: u32 = 32;
/// Fixed cardinality bound for reassembly state.
pub const MAX_REASSEMBLY_RECORDS: usize = 1_024;
/// Fixed cardinality bound for acknowledgement claims.
pub const MAX_ACK_CLAIMS: usize = 65_536;
/// Fixed cardinality bound for durable tombstones.
pub const MAX_TOMBSTONES: usize = 65_536;
/// Fixed cardinality bound for recovery-import claims.
pub const MAX_RECOVERY_IMPORTS: usize = 16_384;
/// Fixed cardinality bound for one-use recovery-export challenges.
pub const MAX_RECOVERY_EXPORTS: usize = 16_384;
/// Fixed cardinality bound for opaque recovery-catalog records.
pub const MAX_RECOVERY_CATALOG_RECORDS: usize = 65_536;
/// Fixed cardinality bound for pinned authenticated contact histories.
pub const MAX_PINNED_CONTACT_HISTORIES: usize = 4_096;
/// Maximum selected live objects plus tombstones in one recovery import.
pub const MAX_RECOVERY_TRANSFER_ITEMS: u32 = 96;
/// Maximum pinned contact histories installed by one recovery transfer.
pub const MAX_RECOVERY_IMPORT_CONTACTS: usize = 32;
/// Maximum encoded sealed application-state batch in one recovery transaction.
pub const MAX_RECOVERY_IMPORT_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Maximum one sealed repository value.
pub const MAX_SEALED_STATE_BYTES: usize = 1024 * 1024;

/// Bound for one encrypted local Olm account and its endpoint issuance ledger.
pub const MAX_LOCAL_OLM_ACCOUNT_BYTES: usize = 64 * 1024;
/// Maximum mutations in one atomic transaction.
pub const MAX_MUTATIONS_PER_TRANSACTION: usize = 1_024;

macro_rules! opaque_value {
    ($name:ident, $size:expr, $error:ident) => {
        #[doc = "Opaque nonzero repository value with redacted diagnostics."]
        #[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name([u8; $size]);

        impl $name {
            /// Constructs the opaque value and rejects the all-zero sentinel.
            ///
            /// # Errors
            ///
            /// All zeroes are rejected.
            pub fn from_opaque_bytes(bytes: [u8; $size]) -> Result<Self, RepositoryError> {
                if bytes == [0; $size] {
                    return Err(RepositoryError::$error);
                }
                Ok(Self(bytes))
            }

            /// Returns exact bytes for encrypted repository encoding only.
            #[must_use]
            pub const fn as_bytes(self) -> [u8; $size] {
                self.0
            }
        }

        impl Debug for $name {
            fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

opaque_value!(WriterEpoch, 16, InvalidWriterEpoch);
opaque_value!(AuthenticatedStoreTip, 32, InvalidStoreTip);
opaque_value!(OpaqueStateHandle, 32, InvalidStateHandle);
opaque_value!(AttemptNonce, 12, InvalidAttemptNonce);
opaque_value!(StateAeadNonce, 12, InvalidStateAeadNonce);
opaque_value!(OpaqueAckClaim, 32, InvalidAckClaim);

/// Monotonic store generation used for compare-and-swap commits.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StoreGeneration(u64);

impl StoreGeneration {
    /// Constructs a nonzero generation.
    ///
    /// # Errors
    ///
    /// Generation zero is reserved.
    pub fn new(value: u64) -> Result<Self, RepositoryError> {
        if value == 0 {
            return Err(RepositoryError::InvalidGeneration);
        }
        Ok(Self(value))
    }

    /// Returns the generation number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    fn next(self) -> Result<Self, RepositoryError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(RepositoryError::GenerationExhausted)
    }
}

/// Frozen schema/profile metadata persisted with every store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RepositoryProfile {
    schema_version: u16,
    wire_profile: u16,
}

impl RepositoryProfile {
    /// Constructs nonzero schema and wire profile ids.
    ///
    /// # Errors
    ///
    /// Zero ids are rejected.
    pub fn new(schema_version: u16, wire_profile: u16) -> Result<Self, RepositoryError> {
        if schema_version == 0 || wire_profile == 0 {
            return Err(RepositoryError::InvalidProfile);
        }
        Ok(Self {
            schema_version,
            wire_profile,
        })
    }

    /// Returns the repository schema version.
    #[must_use]
    pub const fn schema_version(self) -> u16 {
        self.schema_version
    }

    /// Returns the canonical wire profile id.
    #[must_use]
    pub const fn wire_profile(self) -> u16 {
        self.wire_profile
    }
}

/// Bounded bytes that must already be encrypted/authenticated by their owner.
#[derive(Clone, Eq, PartialEq)]
pub struct SealedState(Vec<u8>);

impl SealedState {
    /// Copies a nonempty bounded sealed value.
    ///
    /// # Errors
    ///
    /// Empty or oversized inputs are rejected.
    pub fn from_sealed_bytes(bytes: &[u8]) -> Result<Self, RepositoryError> {
        if bytes.is_empty() || bytes.len() > MAX_SEALED_STATE_BYTES {
            return Err(RepositoryError::InvalidSealedStateSize);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Takes an already sealed buffer without copying its contents.
    ///
    /// This validates storage bounds only, not encryption or authorization.
    /// Spare capacity is bounded too; an oversized backing allocation cannot be
    /// hidden behind a shorter value. The caller retains responsibility for AEAD.
    /// # Errors
    /// Empty input, oversized length or oversized buffer capacity is rejected.
    pub fn from_owned_sealed_bytes(bytes: Vec<u8>) -> Result<Self, RepositoryError> {
        if bytes.is_empty()
            || bytes.len() > MAX_SEALED_STATE_BYTES
            || bytes.capacity() > MAX_SEALED_STATE_BYTES
        {
            return Err(RepositoryError::InvalidSealedStateSize);
        }
        Ok(Self(bytes))
    }

    /// Borrows exact sealed bytes for repository serialization.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Debug for SealedState {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedState")
            .field("bytes", &"[REDACTED]")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Independently encrypted retained object version and wrapped content key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedContentRecord {
    handle: OpaqueStateHandle,
    sealed_content: SealedState,
    wrapped_content_key: SealedState,
}

impl EncryptedContentRecord {
    /// Constructs an encrypted object version. No plaintext is accepted.
    #[must_use]
    pub const fn new(
        handle: OpaqueStateHandle,
        sealed_content: SealedState,
        wrapped_content_key: SealedState,
    ) -> Self {
        Self {
            handle,
            sealed_content,
            wrapped_content_key,
        }
    }

    /// Returns the opaque object-version handle.
    #[must_use]
    pub const fn handle(&self) -> OpaqueStateHandle {
        self.handle
    }

    /// Borrows the independently sealed content bytes.
    #[must_use]
    pub const fn sealed_content(&self) -> &SealedState {
        &self.sealed_content
    }

    /// Borrows the sealed wrapped content material.
    #[must_use]
    pub const fn wrapped_content_key(&self) -> &SealedState {
        &self.wrapped_content_key
    }
}

/// Versioned encrypted ratchet/MLS state replacement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RatchetAdvance {
    handle: OpaqueStateHandle,
    expected_version: u64,
    new_version: u64,
    sealed_state: SealedState,
    state_aead_nonce: Option<StateAeadNonce>,
    first_use_prekey_claim: Option<OpaqueStateHandle>,
}

impl RatchetAdvance {
    /// Constructs a strictly sequential state advance.
    ///
    /// # Errors
    ///
    /// Version skips, zero new version, and overflow are rejected.
    pub fn new(
        handle: OpaqueStateHandle,
        expected_version: u64,
        new_version: u64,
        sealed_state: SealedState,
    ) -> Result<Self, RepositoryError> {
        if new_version == 0 || expected_version.checked_add(1) != Some(new_version) {
            return Err(RepositoryError::InvalidStateAdvance);
        }
        Ok(Self {
            handle,
            expected_version,
            new_version,
            sealed_state,
            state_aead_nonce: None,
            first_use_prekey_claim: None,
        })
    }

    /// Constructs a sequential advance coupled to its state nonce and optional
    /// first-use prekey claim in the same transaction.
    ///
    /// # Errors
    ///
    /// In addition to version errors, the first advance requires a prekey claim
    /// and later advances reject one.
    pub fn new_coupled(
        handle: OpaqueStateHandle,
        expected_version: u64,
        new_version: u64,
        sealed_state: SealedState,
        state_aead_nonce: StateAeadNonce,
        first_use_prekey_claim: Option<OpaqueStateHandle>,
    ) -> Result<Self, RepositoryError> {
        if (expected_version == 0) != first_use_prekey_claim.is_some() {
            return Err(RepositoryError::InvalidStateAdvance);
        }
        let mut advance = Self::new(handle, expected_version, new_version, sealed_state)?;
        advance.state_aead_nonce = Some(state_aead_nonce);
        advance.first_use_prekey_claim = first_use_prekey_claim;
        Ok(advance)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RatchetRecord {
    version: u64,
    sealed_state: SealedState,
    state_aead_nonce: Option<StateAeadNonce>,
    first_use_prekey_claim: Option<OpaqueStateHandle>,
}

/// Exact durable outbox intent, including expected endpoint acknowledgement count.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxIntent {
    submission: SealedSubmission,
    expected_device_acknowledgements: u16,
}

impl OutboxIntent {
    /// Constructs an outbox intent. Zero acknowledgements is valid for a
    /// storage-only/delete operation but never implies recipient delivery.
    #[must_use]
    pub const fn new(submission: SealedSubmission, expected_device_acknowledgements: u16) -> Self {
        Self {
            submission,
            expected_device_acknowledgements,
        }
    }

    /// Borrows the exact carrier submission.
    #[must_use]
    pub const fn submission(&self) -> &SealedSubmission {
        &self.submission
    }

    /// Returns the expected E2EE device acknowledgement count.
    #[must_use]
    pub const fn expected_device_acknowledgements(&self) -> u16 {
        self.expected_device_acknowledgements
    }
}

/// One exact outer-wrapper attempt. Retry reuses this exact record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryAttempt {
    operation_id: DurableOperationId,
    sequence: u32,
    nonce: AttemptNonce,
    exact_outer: SealedSubmission,
}

/// Opaque request-to-result binding written with one committed endpoint event.
///
/// The request digest is computed over an endpoint-owned canonical event and
/// its authorized fanout. It is retained only inside the encrypted store and
/// is redacted from diagnostics.
#[derive(Clone, Eq, PartialEq)]
pub struct EventCommitIntent {
    replay_claim: OpaqueStateHandle,
    content_handle: OpaqueStateHandle,
    request_digest: [u8; 32],
    operation_ids: Vec<DurableOperationId>,
}

impl EventCommitIntent {
    /// Constructs a bounded event-result binding.
    ///
    /// # Errors
    ///
    /// Rejects a zero digest, an empty/oversized operation set, or duplicate
    /// operation identifiers.
    pub fn new(
        replay_claim: OpaqueStateHandle,
        content_handle: OpaqueStateHandle,
        request_digest: [u8; 32],
        operation_ids: Vec<DurableOperationId>,
    ) -> Result<Self, RepositoryError> {
        let unique = operation_ids.iter().copied().collect::<BTreeSet<_>>();
        if request_digest == [0; 32]
            || operation_ids.is_empty()
            || operation_ids.len() > MAX_OUTBOX_OPERATIONS
            || unique.len() != operation_ids.len()
        {
            return Err(RepositoryError::InvalidEventCommit);
        }
        Ok(Self {
            replay_claim,
            content_handle,
            request_digest,
            operation_ids,
        })
    }
}

impl Debug for EventCommitIntent {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EventCommitIntent")
            .field("replay_claim", &"[REDACTED]")
            .field("content_handle", &"[REDACTED]")
            .field("request_digest", &"[REDACTED]")
            .field("operation_count", &self.operation_ids.len())
            .finish()
    }
}

/// Retained non-durable result for exact retry/recovery after commit ambiguity.
#[derive(Clone, Eq, PartialEq)]
pub struct EventCommitRecord {
    intent: EventCommitIntent,
    commit: ContractCommit,
}

impl EventCommitRecord {
    /// Returns the opaque independently encrypted content handle.
    #[must_use]
    pub const fn content_handle(&self) -> OpaqueStateHandle {
        self.intent.content_handle
    }

    /// Compares an endpoint request-binding digest without exposing the retained value.
    #[must_use]
    pub fn matches_request_digest(&self, candidate: [u8; 32]) -> bool {
        self.intent
            .request_digest
            .iter()
            .zip(candidate)
            .fold(0_u8, |difference, (retained, supplied)| {
                difference | (*retained ^ supplied)
            })
            == 0
    }

    /// Borrows operation identifiers in the original fanout order.
    #[must_use]
    pub fn operation_ids(&self) -> &[DurableOperationId] {
        &self.intent.operation_ids
    }

    /// Returns the original non-durable contract commit.
    #[must_use]
    pub const fn contract_commit(&self) -> ContractCommit {
        self.commit
    }
}

impl Debug for EventCommitRecord {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EventCommitRecord")
            .field("intent", &self.intent)
            .field("commit", &self.commit)
            .finish()
    }
}

impl DeliveryAttempt {
    /// Constructs a nonzero attempt sequence bound to the same operation id.
    ///
    /// # Errors
    ///
    /// Zero/oversized sequence or mismatched operation id is rejected.
    pub fn new(
        operation_id: DurableOperationId,
        sequence: u32,
        nonce: AttemptNonce,
        exact_outer: SealedSubmission,
    ) -> Result<Self, RepositoryError> {
        if sequence == 0
            || sequence > MAX_ATTEMPTS_PER_OPERATION
            || exact_outer.durable_operation_id() != operation_id
        {
            return Err(RepositoryError::InvalidAttempt);
        }
        Ok(Self {
            operation_id,
            sequence,
            nonce,
            exact_outer,
        })
    }

    /// Returns the durable operation id.
    #[must_use]
    pub const fn operation_id(&self) -> DurableOperationId {
        self.operation_id
    }

    /// Returns the per-route attempt sequence.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Borrows the exact bytes/fields for retry.
    #[must_use]
    pub const fn exact_outer(&self) -> &SealedSubmission {
        &self.exact_outer
    }
}

/// Persisted state for one external carrier attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptState {
    /// Intent and exact bytes are committed; no call is known to have happened.
    IntentPersisted,
    /// Call outcome is uncertain and must be reconciled.
    Ambiguous,
    /// Carrier accepted opaque bytes.
    CarrierAccepted(CarrierReceipt),
    /// Carrier stored opaque bytes.
    CarrierStored(CarrierReceipt),
    /// External handoff is irreversible.
    Irreversible(CarrierReceipt),
    /// Carrier definitively rejected the attempt.
    Rejected,
    /// Attempt expired.
    Expired,
    /// Attempt was cancelled.
    Cancelled,
    /// Cancellation was too late.
    CancellationTooLate,
}

impl AttemptState {
    fn valid_transition_to(self, next: Self) -> bool {
        if self == next {
            return true;
        }
        match self {
            Self::IntentPersisted => true,
            Self::Ambiguous => !matches!(next, Self::IntentPersisted),
            Self::CarrierAccepted(_) => matches!(
                next,
                Self::CarrierStored(_)
                    | Self::Irreversible(_)
                    | Self::Cancelled
                    | Self::CancellationTooLate
            ),
            Self::CarrierStored(_) => matches!(
                next,
                Self::Irreversible(_) | Self::Cancelled | Self::CancellationTooLate
            ),
            Self::Irreversible(_) => matches!(next, Self::CancellationTooLate),
            Self::Rejected | Self::Expired | Self::Cancelled | Self::CancellationTooLate => false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AttemptRecord {
    attempt: DeliveryAttempt,
    state: AttemptState,
}

/// Minimal encrypted authenticated anti-resurrection tombstone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TombstoneRecord {
    target: OpaqueStateHandle,
    sealed_tombstone: SealedState,
    deletion_state: DeletionState,
}

impl TombstoneRecord {
    /// Constructs a newly erased tombstone containing no plaintext target.
    #[must_use]
    pub const fn new(target: OpaqueStateHandle, sealed_tombstone: SealedState) -> Self {
        Self {
            target,
            sealed_tombstone,
            deletion_state: DeletionState::LocalErased,
        }
    }

    pub(crate) const fn from_persisted_parts(
        target: OpaqueStateHandle,
        sealed_tombstone: SealedState,
        deletion_state: DeletionState,
    ) -> Self {
        Self {
            target,
            sealed_tombstone,
            deletion_state,
        }
    }

    /// Returns the opaque anti-resurrection target.
    #[must_use]
    pub const fn target(&self) -> OpaqueStateHandle {
        self.target
    }

    /// Borrows the encrypted authenticated tombstone payload.
    #[must_use]
    pub const fn sealed_tombstone(&self) -> &SealedState {
        &self.sealed_tombstone
    }

    /// Returns the honest cooperative-deletion state.
    #[must_use]
    pub const fn deletion_state(&self) -> DeletionState {
        self.deletion_state
    }
}

/// Honest cooperative deletion progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeletionState {
    /// Local plaintext/material keys are erased.
    LocalErased,
    /// An opaque remote deletion request was submitted.
    RemoteRequested,
    /// Storage backend confirmed its cooperative deletion.
    BackendConfirmed,
    /// Independent carrier expiry is still pending.
    ExpiryPending,
    /// Physical/external copies make further cancellation irreversible.
    Irreversible,
}

/// Mutable encrypted local Olm account, separate from identity-role bootstrap.
///
/// The endpoint authenticates the encrypted account and issuance ledger. The
/// repository enforces exact local identity/device binding, revision-CAS and
/// nonce ownership. This record cannot be removed or imported as peer history.
#[derive(Clone, Eq, PartialEq)]
pub struct LocalOlmAccountRecord {
    pub(crate) identity_commitment: OpaqueStateHandle,
    pub(crate) local_device_commitment: OpaqueStateHandle,
    pub(crate) revision: u64,
    pub(crate) sealed_state: SealedState,
    pub(crate) nonce: StateAeadNonce,
}

impl LocalOlmAccountRecord {
    /// Constructs bounded opaque account state; does not authenticate plaintext.
    ///
    /// # Errors
    /// Refuses revision zero and ciphertext beyond the dedicated account bound.
    pub fn new(
        identity_commitment: OpaqueStateHandle,
        local_device_commitment: OpaqueStateHandle,
        revision: u64,
        sealed_state: SealedState,
        nonce: StateAeadNonce,
    ) -> Result<Self, RepositoryError> {
        if revision == 0 || sealed_state.as_bytes().len() > MAX_LOCAL_OLM_ACCOUNT_BYTES {
            return Err(RepositoryError::InvalidStateAdvance);
        }
        Ok(Self {
            identity_commitment,
            local_device_commitment,
            revision,
            sealed_state,
            nonce,
        })
    }

    /// Returns the opaque account-root commitment.
    #[must_use]
    pub const fn identity_commitment(&self) -> OpaqueStateHandle {
        self.identity_commitment
    }

    /// Returns the opaque local-device commitment.
    #[must_use]
    pub const fn local_device_commitment(&self) -> OpaqueStateHandle {
        self.local_device_commitment
    }

    /// Returns the account-state revision, independent of manifest generation.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Borrows the sealed account and issuance ledger; no plaintext is exposed.
    #[must_use]
    pub const fn sealed_state(&self) -> &SealedState {
        &self.sealed_state
    }

    /// Returns the account-state nonce claimed in its atomic transaction.
    #[must_use]
    pub const fn nonce(&self) -> StateAeadNonce {
        self.nonce
    }
}

impl Debug for LocalOlmAccountRecord {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("LocalOlmAccountRecord([REDACTED])")
    }
}

/// Current encrypted identity continuity installed in one repository.
///
/// Identifiers are domain-separated opaque commitments. The authenticated
/// manifest and all local private role material remain sealed. This type never
/// implements an unredacted diagnostic representation.
#[derive(Clone, Eq, PartialEq)]
pub struct IdentityStateRecord {
    pub(crate) identity_commitment: OpaqueStateHandle,
    pub(crate) local_device_commitment: OpaqueStateHandle,
    pub(crate) manifest_generation: u64,
    pub(crate) manifest_digest: OpaqueStateHandle,
    pub(crate) predecessor_digest: Option<OpaqueStateHandle>,
    pub(crate) sealed_manifest: SealedState,
    pub(crate) sealed_device_secrets: SealedState,
    pub(crate) manifest_nonce: StateAeadNonce,
    pub(crate) device_secrets_nonce: StateAeadNonce,
}

impl IdentityStateRecord {
    /// Constructs a sealed current identity state with strict lineage and
    /// nonce separation.
    ///
    /// # Errors
    ///
    /// Generation zero, inconsistent genesis/predecessor shape, or nonce reuse
    /// is rejected.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identity_commitment: OpaqueStateHandle,
        local_device_commitment: OpaqueStateHandle,
        manifest_generation: u64,
        manifest_digest: OpaqueStateHandle,
        predecessor_digest: Option<OpaqueStateHandle>,
        sealed_manifest: SealedState,
        sealed_device_secrets: SealedState,
        manifest_nonce: StateAeadNonce,
        device_secrets_nonce: StateAeadNonce,
    ) -> Result<Self, RepositoryError> {
        if manifest_generation == 0
            || (manifest_generation == 1) != predecessor_digest.is_none()
            || manifest_nonce == device_secrets_nonce
        {
            return Err(RepositoryError::InvalidIdentityState);
        }
        Ok(Self {
            identity_commitment,
            local_device_commitment,
            manifest_generation,
            manifest_digest,
            predecessor_digest,
            sealed_manifest,
            sealed_device_secrets,
            manifest_nonce,
            device_secrets_nonce,
        })
    }

    /// Returns the retained manifest generation.
    #[must_use]
    pub const fn manifest_generation(&self) -> u64 {
        self.manifest_generation
    }

    /// Returns the opaque account-root commitment.
    #[must_use]
    pub const fn identity_commitment(&self) -> OpaqueStateHandle {
        self.identity_commitment
    }

    /// Returns the opaque local-device commitment.
    #[must_use]
    pub const fn local_device_commitment(&self) -> OpaqueStateHandle {
        self.local_device_commitment
    }

    /// Returns the opaque authenticated hash of the retained manifest.
    #[must_use]
    pub const fn manifest_digest(&self) -> OpaqueStateHandle {
        self.manifest_digest
    }

    /// Returns the opaque predecessor digest, absent only at genesis.
    #[must_use]
    pub const fn predecessor_digest(&self) -> Option<OpaqueStateHandle> {
        self.predecessor_digest
    }

    /// Borrows the sealed canonical manifest.
    #[must_use]
    pub const fn sealed_manifest(&self) -> &SealedState {
        &self.sealed_manifest
    }

    /// Borrows the sealed local private role-key bundle.
    #[must_use]
    pub const fn sealed_device_secrets(&self) -> &SealedState {
        &self.sealed_device_secrets
    }

    /// Returns the nonce committed with the sealed manifest.
    #[must_use]
    pub const fn manifest_nonce(&self) -> StateAeadNonce {
        self.manifest_nonce
    }

    /// Returns the nonce committed with the sealed local private roles.
    #[must_use]
    pub const fn device_secrets_nonce(&self) -> StateAeadNonce {
        self.device_secrets_nonce
    }
}

impl Debug for IdentityStateRecord {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdentityStateRecord")
            .field("identity_commitment", &"[REDACTED]")
            .field("local_device_commitment", &"[REDACTED]")
            .field("manifest_generation", &self.manifest_generation)
            .field("manifest_digest", &"[REDACTED]")
            .field(
                "predecessor_digest",
                &self.predecessor_digest.map(|_| "[REDACTED]"),
            )
            .field("sealed_manifest", &self.sealed_manifest)
            .field("sealed_device_secrets", &self.sealed_device_secrets)
            .field("manifest_nonce", &"[REDACTED]")
            .field("device_secrets_nonce", &"[REDACTED]")
            .finish()
    }
}

/// Sealed authenticated genesis-to-current identity history retained with the
/// current local identity state.
#[derive(Clone, Eq, PartialEq)]
pub struct IdentityHistoryStateRecord {
    pub(crate) identity_commitment: OpaqueStateHandle,
    pub(crate) current_generation: u64,
    pub(crate) current_manifest_digest: OpaqueStateHandle,
    pub(crate) history_digest: OpaqueStateHandle,
    pub(crate) sealed_history: SealedState,
    pub(crate) history_nonce: StateAeadNonce,
}

impl IdentityHistoryStateRecord {
    /// Constructs one bounded sealed authenticated identity history.
    ///
    /// # Errors
    ///
    /// Generation zero is rejected.
    pub fn new(
        identity_commitment: OpaqueStateHandle,
        current_generation: u64,
        current_manifest_digest: OpaqueStateHandle,
        history_digest: OpaqueStateHandle,
        sealed_history: SealedState,
        history_nonce: StateAeadNonce,
    ) -> Result<Self, RepositoryError> {
        if current_generation == 0 {
            return Err(RepositoryError::InvalidIdentityHistoryState);
        }
        Ok(Self {
            identity_commitment,
            current_generation,
            current_manifest_digest,
            history_digest,
            sealed_history,
            history_nonce,
        })
    }

    /// Returns the opaque account-root commitment.
    #[must_use]
    pub const fn identity_commitment(&self) -> OpaqueStateHandle {
        self.identity_commitment
    }

    /// Returns the current authenticated manifest generation.
    #[must_use]
    pub const fn current_generation(&self) -> u64 {
        self.current_generation
    }

    /// Returns the opaque digest of the current manifest.
    #[must_use]
    pub const fn current_manifest_digest(&self) -> OpaqueStateHandle {
        self.current_manifest_digest
    }

    /// Returns the opaque digest of the complete authenticated history.
    #[must_use]
    pub const fn history_digest(&self) -> OpaqueStateHandle {
        self.history_digest
    }

    /// Borrows the exact sealed authenticated history bytes.
    #[must_use]
    pub const fn sealed_history(&self) -> &SealedState {
        &self.sealed_history
    }

    /// Returns the state-encryption nonce for the sealed history.
    #[must_use]
    pub const fn history_nonce(&self) -> StateAeadNonce {
        self.history_nonce
    }
}

impl Debug for IdentityHistoryStateRecord {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdentityHistoryStateRecord")
            .field("identity_commitment", &"[REDACTED]")
            .field("current_generation", &self.current_generation)
            .field("current_manifest_digest", &"[REDACTED]")
            .field("history_digest", &"[REDACTED]")
            .field("sealed_history", &"[REDACTED]")
            .field("history_nonce", &"[REDACTED]")
            .finish()
    }
}

/// Exact source-side recovery result retained for retry and reconciliation.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryExportHistoryRecord {
    pub(crate) sealed_transfer_set: SealedState,
    pub(crate) transfer_nonce: StateAeadNonce,
    pub(crate) transfer_set_digest: OpaqueStateHandle,
    pub(crate) selection_digest: OpaqueStateHandle,
    pub(crate) successor_generation: u64,
    pub(crate) successor_manifest_digest: OpaqueStateHandle,
    pub(crate) successor_history_digest: OpaqueStateHandle,
}

impl RecoveryExportHistoryRecord {
    /// Constructs an exact bounded export result.
    ///
    /// # Errors
    ///
    /// A zero successor generation is rejected.
    pub fn new(
        sealed_transfer_set: SealedState,
        transfer_nonce: StateAeadNonce,
        transfer_set_digest: OpaqueStateHandle,
        selection_digest: OpaqueStateHandle,
        successor_generation: u64,
        successor_manifest_digest: OpaqueStateHandle,
        successor_history_digest: OpaqueStateHandle,
    ) -> Result<Self, RepositoryError> {
        if successor_generation == 0 {
            return Err(RepositoryError::InvalidRecoveryExport);
        }
        Ok(Self {
            sealed_transfer_set,
            transfer_nonce,
            transfer_set_digest,
            selection_digest,
            successor_generation,
            successor_manifest_digest,
            successor_history_digest,
        })
    }

    /// Borrows the exact sealed transfer set for retry.
    #[must_use]
    pub const fn sealed_transfer_set(&self) -> &SealedState {
        &self.sealed_transfer_set
    }

    /// Returns the state-encryption nonce for the exact sealed transfer set.
    #[must_use]
    pub const fn transfer_nonce(&self) -> StateAeadNonce {
        self.transfer_nonce
    }

    /// Returns the exact sealed-transfer-set digest.
    #[must_use]
    pub const fn transfer_set_digest(&self) -> OpaqueStateHandle {
        self.transfer_set_digest
    }

    /// Returns the authorized selection digest.
    #[must_use]
    pub const fn selection_digest(&self) -> OpaqueStateHandle {
        self.selection_digest
    }

    /// Returns the successor identity generation.
    #[must_use]
    pub const fn successor_generation(&self) -> u64 {
        self.successor_generation
    }

    /// Returns the successor manifest digest.
    #[must_use]
    pub const fn successor_manifest_digest(&self) -> OpaqueStateHandle {
        self.successor_manifest_digest
    }

    /// Returns the successor complete-history digest.
    #[must_use]
    pub const fn successor_history_digest(&self) -> OpaqueStateHandle {
        self.successor_history_digest
    }
}

impl Debug for RecoveryExportHistoryRecord {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryExportHistoryRecord")
            .field("sealed_transfer_set", &"[REDACTED]")
            .field("transfer_nonce", &"[REDACTED]")
            .field("transfer_set_digest", &"[REDACTED]")
            .field("selection_digest", &"[REDACTED]")
            .field("successor_generation", &self.successor_generation)
            .field("successor_manifest_digest", &"[REDACTED]")
            .field("successor_history_digest", &"[REDACTED]")
            .finish()
    }
}

/// An endpoint-authenticated exact-next change of the installed identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalIdentityHistoryAdvance {
    pub(crate) expected_manifest_digest: OpaqueStateHandle,
    pub(crate) expected_history_digest: OpaqueStateHandle,
    pub(crate) successor: IdentityStateRecord,
    pub(crate) successor_history: IdentityHistoryStateRecord,
}

impl LocalIdentityHistoryAdvance {
    /// Binds the successor records to the two expected predecessor digests.
    ///
    /// # Errors
    /// Rejects inconsistent identity, history, lineage, or nonce ownership.
    pub fn new(
        expected_manifest_digest: OpaqueStateHandle,
        expected_history_digest: OpaqueStateHandle,
        successor: IdentityStateRecord,
        successor_history: IdentityHistoryStateRecord,
    ) -> Result<Self, RepositoryError> {
        if successor.manifest_generation <= 1
            || successor.predecessor_digest != Some(expected_manifest_digest)
            || successor.manifest_digest == expected_manifest_digest
            || successor_history.history_digest == expected_history_digest
            || !identity_history_records_coupled(&successor, &successor_history)
        {
            return Err(RepositoryError::InvalidIdentityTransition);
        }
        Ok(Self {
            expected_manifest_digest,
            expected_history_digest,
            successor,
            successor_history,
        })
    }
}

/// One source recovery export coupled to exact successor identity and history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryExportHistoryAdvance {
    pub(crate) claim: OpaqueStateHandle,
    pub(crate) record: RecoveryExportHistoryRecord,
    pub(crate) expected_manifest_digest: OpaqueStateHandle,
    pub(crate) expected_history_digest: OpaqueStateHandle,
    pub(crate) successor: IdentityStateRecord,
    pub(crate) successor_history: IdentityHistoryStateRecord,
}

impl RecoveryExportHistoryAdvance {
    /// Constructs an exact-next history-backed source recovery advance.
    ///
    /// # Errors
    ///
    /// Inconsistent successor identity, history, lineage, or reconciliation
    /// metadata is rejected.
    pub fn new(
        claim: OpaqueStateHandle,
        record: RecoveryExportHistoryRecord,
        expected_manifest_digest: OpaqueStateHandle,
        expected_history_digest: OpaqueStateHandle,
        successor: IdentityStateRecord,
        successor_history: IdentityHistoryStateRecord,
    ) -> Result<Self, RepositoryError> {
        if successor.manifest_generation <= 1
            || successor.predecessor_digest != Some(expected_manifest_digest)
            || successor.manifest_digest == expected_manifest_digest
            || successor_history.history_digest == expected_history_digest
            || !identity_history_records_coupled(&successor, &successor_history)
            || record.successor_generation != successor.manifest_generation
            || record.successor_manifest_digest != successor.manifest_digest
            || record.successor_history_digest != successor_history.history_digest
            || record.transfer_nonce == successor.manifest_nonce
            || record.transfer_nonce == successor.device_secrets_nonce
            || record.transfer_nonce == successor_history.history_nonce
        {
            return Err(RepositoryError::InvalidRecoveryExport);
        }
        Ok(Self {
            claim,
            record,
            expected_manifest_digest,
            expected_history_digest,
            successor,
            successor_history,
        })
    }
}

/// One pending one-use target recovery offer and its crypto-erasure material.
#[derive(Clone, Eq, PartialEq)]
pub struct PendingRecoveryOfferRecord {
    pub(crate) claim: OpaqueStateHandle,
    pub(crate) recipient_key: [u8; 32],
    pub(crate) challenge: [u8; 32],
    pub(crate) target_store_commitment: OpaqueStateHandle,
    pub(crate) expiry_bucket: u64,
    pub(crate) sealed_target_secrets: SealedState,
    pub(crate) wrapped_target_secret_key: SealedState,
    pub(crate) target_secrets_nonce: StateAeadNonce,
    pub(crate) wrapped_key_nonce: StateAeadNonce,
}

impl PendingRecoveryOfferRecord {
    /// Constructs a pending target recovery offer.
    ///
    /// # Errors
    ///
    /// Zero/equal key material, zero expiry, or nonce reuse is rejected.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        claim: OpaqueStateHandle,
        recipient_key: [u8; 32],
        challenge: [u8; 32],
        target_store_commitment: OpaqueStateHandle,
        expiry_bucket: u64,
        sealed_target_secrets: SealedState,
        wrapped_target_secret_key: SealedState,
        target_secrets_nonce: StateAeadNonce,
        wrapped_key_nonce: StateAeadNonce,
    ) -> Result<Self, RepositoryError> {
        if recipient_key == [0; 32]
            || challenge == [0; 32]
            || recipient_key == challenge
            || expiry_bucket == 0
            || target_secrets_nonce == wrapped_key_nonce
        {
            return Err(RepositoryError::InvalidRecoveryOffer);
        }
        Ok(Self {
            claim,
            recipient_key,
            challenge,
            target_store_commitment,
            expiry_bucket,
            sealed_target_secrets,
            wrapped_target_secret_key,
            target_secrets_nonce,
            wrapped_key_nonce,
        })
    }

    /// Returns the one-use offer claim.
    #[must_use]
    pub const fn claim(&self) -> OpaqueStateHandle {
        self.claim
    }

    /// Returns the one-use public HPKE recipient key bytes.
    #[must_use]
    pub const fn recipient_key(&self) -> [u8; 32] {
        self.recipient_key
    }

    /// Returns the one-use challenge bytes.
    #[must_use]
    pub const fn challenge(&self) -> [u8; 32] {
        self.challenge
    }

    /// Returns the commitment binding this offer to one writer epoch.
    #[must_use]
    pub const fn target_store_commitment(&self) -> OpaqueStateHandle {
        self.target_store_commitment
    }

    /// Returns the application-owned nonzero expiry bucket.
    #[must_use]
    pub const fn expiry_bucket(&self) -> u64 {
        self.expiry_bucket
    }

    /// Borrows the independently sealed target private material.
    #[must_use]
    pub const fn sealed_target_secrets(&self) -> &SealedState {
        &self.sealed_target_secrets
    }

    /// Borrows the storage-wrapped per-offer content key.
    #[must_use]
    pub const fn wrapped_target_secret_key(&self) -> &SealedState {
        &self.wrapped_target_secret_key
    }

    /// Returns the nonce for the sealed target private material.
    #[must_use]
    pub const fn target_secrets_nonce(&self) -> StateAeadNonce {
        self.target_secrets_nonce
    }

    /// Returns the nonce for the storage-wrapped content key.
    #[must_use]
    pub const fn wrapped_key_nonce(&self) -> StateAeadNonce {
        self.wrapped_key_nonce
    }
}

impl Debug for PendingRecoveryOfferRecord {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingRecoveryOfferRecord")
            .field("claim", &"[REDACTED]")
            .field("recipient_key", &"[REDACTED]")
            .field("challenge", &"[REDACTED]")
            .field("target_store_commitment", &"[REDACTED]")
            .field("expiry_bucket", &"[REDACTED]")
            .field("sealed_target_secrets", &"[REDACTED]")
            .field("wrapped_target_secret_key", &"[REDACTED]")
            .field("target_secrets_nonce", &"[REDACTED]")
            .field("wrapped_key_nonce", &"[REDACTED]")
            .finish()
    }
}

/// Durable target-side recovery import reconciliation result.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryImportHistoryResult {
    pub(crate) transfer_set_digest: OpaqueStateHandle,
    pub(crate) successor_history_digest: OpaqueStateHandle,
    pub(crate) imported_live_items: u32,
    pub(crate) imported_tombstones: u32,
}

impl RecoveryImportHistoryResult {
    /// Constructs a bounded recovery import result, including account-only imports.
    ///
    /// # Errors
    ///
    /// Arithmetic overflow or more than 96 total items is rejected.
    pub fn new(
        transfer_set_digest: OpaqueStateHandle,
        successor_history_digest: OpaqueStateHandle,
        imported_live_items: u32,
        imported_tombstones: u32,
    ) -> Result<Self, RepositoryError> {
        let total = imported_live_items
            .checked_add(imported_tombstones)
            .ok_or(RepositoryError::InvalidRecoveryImport)?;
        if total > MAX_RECOVERY_TRANSFER_ITEMS {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
        Ok(Self {
            transfer_set_digest,
            successor_history_digest,
            imported_live_items,
            imported_tombstones,
        })
    }

    /// Returns the imported exact transfer-set digest.
    #[must_use]
    pub const fn transfer_set_digest(&self) -> OpaqueStateHandle {
        self.transfer_set_digest
    }

    /// Returns the installed complete-history digest.
    #[must_use]
    pub const fn successor_history_digest(&self) -> OpaqueStateHandle {
        self.successor_history_digest
    }

    /// Returns the count of imported live catalog items.
    #[must_use]
    pub const fn imported_live_items(&self) -> u32 {
        self.imported_live_items
    }

    /// Returns the count of imported tombstones.
    #[must_use]
    pub const fn imported_tombstones(&self) -> u32 {
        self.imported_tombstones
    }
}

impl Debug for RecoveryImportHistoryResult {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryImportHistoryResult")
            .field("transfer_set_digest", &"[REDACTED]")
            .field("successor_history_digest", &"[REDACTED]")
            .field("imported_live_items", &self.imported_live_items)
            .field("imported_tombstones", &self.imported_tombstones)
            .finish()
    }
}

/// Complete bounded sealed application-state batch installed by one recovery.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryImportBatch {
    pub(crate) live_content: Vec<EncryptedContentRecord>,
    pub(crate) tombstones: Vec<TombstoneRecord>,
    pub(crate) catalog: Vec<RecoveryCatalogRecord>,
    pub(crate) pinned_contact_histories: Vec<PinnedContactHistoryRecord>,
    pub(crate) object_state_nonces: Vec<StateAeadNonce>,
    encoded_len: usize,
}

impl RecoveryImportBatch {
    /// Constructs a complete one-to-one recovery import batch.
    ///
    /// # Errors
    ///
    /// An empty batch represents account-only recovery. A batch with contacts
    /// and zero objects, an oversized object set, duplicate or overlapping handles, missing
    /// catalog entries, duplicate contacts, incorrect object-nonce cardinality,
    /// and duplicate nested nonces are rejected. `object_state_nonces` contains
    /// one live wrapping-key nonce per input live record followed by one
    /// tombstone nonce per input tombstone; record/nonce pairs are canonicalized
    /// together by opaque handle.
    pub fn new(
        live_content: Vec<EncryptedContentRecord>,
        tombstones: Vec<TombstoneRecord>,
        mut catalog: Vec<RecoveryCatalogRecord>,
        mut pinned_contact_histories: Vec<PinnedContactHistoryRecord>,
        object_state_nonces: Vec<StateAeadNonce>,
    ) -> Result<Self, RepositoryError> {
        let object_count = live_content
            .len()
            .checked_add(tombstones.len())
            .ok_or(RepositoryError::InvalidRecoveryImport)?;
        if object_state_nonces.len() != object_count {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
        let live_nonce_count = live_content.len();
        let mut object_state_nonces = object_state_nonces.into_iter();
        let mut live_with_nonces = live_content
            .into_iter()
            .zip(object_state_nonces.by_ref().take(live_nonce_count))
            .collect::<Vec<_>>();
        let mut tombstones_with_nonces = tombstones
            .into_iter()
            .zip(object_state_nonces)
            .collect::<Vec<_>>();
        live_with_nonces.sort_by_key(|(record, _)| record.handle());
        tombstones_with_nonces.sort_by_key(|(record, _)| record.target());
        let (live_content, mut canonical_nonces): (Vec<_>, Vec<_>) =
            live_with_nonces.into_iter().unzip();
        let (tombstones, tombstone_nonces): (Vec<_>, Vec<_>) =
            tombstones_with_nonces.into_iter().unzip();
        canonical_nonces.extend(tombstone_nonces);
        catalog.sort_by_key(RecoveryCatalogRecord::handle);
        pinned_contact_histories
            .sort_by_key(PinnedContactHistoryRecord::contact_identity_commitment);
        let live_handles = live_content
            .iter()
            .map(EncryptedContentRecord::handle)
            .collect::<BTreeSet<_>>();
        let tombstone_handles = tombstones
            .iter()
            .map(TombstoneRecord::target)
            .collect::<BTreeSet<_>>();
        let catalog_handles = catalog
            .iter()
            .map(RecoveryCatalogRecord::handle)
            .collect::<BTreeSet<_>>();
        let contact_ids = pinned_contact_histories
            .iter()
            .map(PinnedContactHistoryRecord::contact_identity_commitment)
            .collect::<BTreeSet<_>>();
        let object_count_u32 =
            u32::try_from(object_count).map_err(|_| RepositoryError::InvalidRecoveryImport)?;
        let mut nested_nonces = canonical_nonces.iter().copied().collect::<BTreeSet<_>>();
        let encoded_len = recovery_import_batch_encoded_len(
            &live_content,
            &tombstones,
            &catalog,
            &pinned_contact_histories,
            &canonical_nonces,
        )?;
        if (object_count_u32 == 0 && !pinned_contact_histories.is_empty())
            || object_count_u32 > MAX_RECOVERY_TRANSFER_ITEMS
            || encoded_len > MAX_RECOVERY_IMPORT_BATCH_BYTES
            || pinned_contact_histories.len() > MAX_RECOVERY_IMPORT_CONTACTS
            || live_handles.len() != live_content.len()
            || tombstone_handles.len() != tombstones.len()
            || !live_handles.is_disjoint(&tombstone_handles)
            || catalog_handles.len() != catalog.len()
            || catalog_handles.len() != object_count
            || !catalog_handles
                .iter()
                .all(|handle| live_handles.contains(handle) || tombstone_handles.contains(handle))
            || contact_ids.len() != pinned_contact_histories.len()
            || nested_nonces.len() != canonical_nonces.len()
            || tombstones
                .iter()
                .any(|record| record.deletion_state != DeletionState::LocalErased)
            || catalog
                .iter()
                .any(|record| !nested_nonces.insert(record.metadata_nonce))
            || pinned_contact_histories
                .iter()
                .any(|record| !nested_nonces.insert(record.history_nonce))
        {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
        Ok(Self {
            live_content,
            tombstones,
            catalog,
            pinned_contact_histories,
            object_state_nonces: canonical_nonces,
            encoded_len,
        })
    }

    /// Borrows independently sealed live content records.
    #[must_use]
    pub fn live_content(&self) -> &[EncryptedContentRecord] {
        &self.live_content
    }

    /// Borrows encrypted authenticated anti-resurrection tombstones.
    #[must_use]
    pub fn tombstones(&self) -> &[TombstoneRecord] {
        &self.tombstones
    }

    /// Borrows the exact opaque one-to-one recovery catalog.
    #[must_use]
    pub fn catalog(&self) -> &[RecoveryCatalogRecord] {
        &self.catalog
    }

    /// Borrows opaque pinned contact histories included by the transfer.
    #[must_use]
    pub fn pinned_contact_histories(&self) -> &[PinnedContactHistoryRecord] {
        &self.pinned_contact_histories
    }

    /// Borrows canonical opaque object-state nonces. The first slice segment
    /// aligns with [`Self::live_content`], and the remainder aligns with
    /// [`Self::tombstones`].
    #[must_use]
    pub fn object_state_nonces(&self) -> &[StateAeadNonce] {
        &self.object_state_nonces
    }

    /// Borrows wrapping-key nonces aligned with canonical live-content order.
    #[must_use]
    pub fn live_wrapping_nonces(&self) -> &[StateAeadNonce] {
        &self.object_state_nonces[..self.live_content.len()]
    }

    /// Borrows tombstone nonces aligned with canonical tombstone order.
    #[must_use]
    pub fn tombstone_nonces(&self) -> &[StateAeadNonce] {
        &self.object_state_nonces[self.live_content.len()..]
    }

    /// Returns the exact nested transaction encoding length of this batch.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.encoded_len
    }
}

impl Debug for RecoveryImportBatch {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryImportBatch")
            .field("live_content_count", &self.live_content.len())
            .field("tombstone_count", &self.tombstones.len())
            .field("catalog_count", &self.catalog.len())
            .field(
                "pinned_contact_history_count",
                &self.pinned_contact_histories.len(),
            )
            .field("object_state_nonce_count", &self.object_state_nonces.len())
            .field("encoded_len", &self.encoded_len)
            .finish()
    }
}

fn recovery_import_batch_encoded_len(
    live_content: &[EncryptedContentRecord],
    tombstones: &[TombstoneRecord],
    catalog: &[RecoveryCatalogRecord],
    pinned_contact_histories: &[PinnedContactHistoryRecord],
    object_state_nonces: &[StateAeadNonce],
) -> Result<usize, RepositoryError> {
    let mut total = 20_usize; // Five canonical u32 collection lengths.
    for record in live_content {
        checked_add_recovery_size(&mut total, 40)?; // handle plus two byte lengths
        checked_add_recovery_size(&mut total, record.sealed_content.as_bytes().len())?;
        checked_add_recovery_size(&mut total, record.wrapped_content_key.as_bytes().len())?;
    }
    for record in tombstones {
        checked_add_recovery_size(&mut total, 37)?; // handle, byte length, deletion state
        checked_add_recovery_size(&mut total, record.sealed_tombstone.as_bytes().len())?;
    }
    for record in catalog {
        checked_add_recovery_size(&mut total, 48)?; // handle, byte length, nonce
        checked_add_recovery_size(&mut total, record.sealed_metadata.as_bytes().len())?;
    }
    for record in pinned_contact_histories {
        checked_add_recovery_size(&mut total, 120)?; // ids, generation, byte length, nonce
        checked_add_recovery_size(&mut total, record.sealed_history.as_bytes().len())?;
    }
    for _ in object_state_nonces {
        checked_add_recovery_size(&mut total, 12)?;
    }
    Ok(total)
}

fn checked_add_recovery_size(total: &mut usize, value: usize) -> Result<(), RepositoryError> {
    *total = total
        .checked_add(value)
        .ok_or(RepositoryError::InvalidRecoveryImport)?;
    Ok(())
}

/// One target recovery import coupled to its pending offer and installed history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryImportHistoryInstall {
    pub(crate) claim: OpaqueStateHandle,
    pub(crate) target_store_commitment: OpaqueStateHandle,
    pub(crate) installed: IdentityStateRecord,
    pub(crate) installed_history: IdentityHistoryStateRecord,
    pub(crate) result: RecoveryImportHistoryResult,
    pub(crate) batch: RecoveryImportBatch,
}

impl RecoveryImportHistoryInstall {
    /// Constructs one history-backed target import.
    ///
    /// # Errors
    ///
    /// Genesis-shaped or uncoupled identity/history and invalid item counts
    /// are rejected.
    pub fn new(
        claim: OpaqueStateHandle,
        transfer_set_digest: OpaqueStateHandle,
        target_store_commitment: OpaqueStateHandle,
        installed: IdentityStateRecord,
        installed_history: IdentityHistoryStateRecord,
        batch: RecoveryImportBatch,
    ) -> Result<Self, RepositoryError> {
        if installed.manifest_generation <= 1
            || installed.predecessor_digest.is_none()
            || !identity_history_records_coupled(&installed, &installed_history)
        {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
        if batch
            .pinned_contact_histories
            .iter()
            .any(|contact| contact.contact_identity_commitment == installed.identity_commitment)
        {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
        let mut nonces = BTreeSet::from([
            installed.manifest_nonce,
            installed.device_secrets_nonce,
            installed_history.history_nonce,
        ]);
        if nonces.len() != 3
            || batch
                .object_state_nonces
                .iter()
                .any(|nonce| !nonces.insert(*nonce))
            || batch
                .catalog
                .iter()
                .any(|record| !nonces.insert(record.metadata_nonce))
            || batch
                .pinned_contact_histories
                .iter()
                .any(|record| !nonces.insert(record.history_nonce))
        {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
        let imported_live_items = u32::try_from(batch.live_content.len())
            .map_err(|_| RepositoryError::InvalidRecoveryImport)?;
        let imported_tombstones = u32::try_from(batch.tombstones.len())
            .map_err(|_| RepositoryError::InvalidRecoveryImport)?;
        let result = RecoveryImportHistoryResult::new(
            transfer_set_digest,
            installed_history.history_digest,
            imported_live_items,
            imported_tombstones,
        )?;
        Ok(Self {
            claim,
            target_store_commitment,
            installed,
            installed_history,
            result,
            batch,
        })
    }

    /// Borrows the complete sealed application-state batch.
    #[must_use]
    pub const fn batch(&self) -> &RecoveryImportBatch {
        &self.batch
    }
}

/// Opaque selected-history metadata for one live object or tombstone.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryCatalogRecord {
    pub(crate) handle: OpaqueStateHandle,
    pub(crate) sealed_metadata: SealedState,
    pub(crate) metadata_nonce: StateAeadNonce,
}

impl RecoveryCatalogRecord {
    /// Constructs one opaque recovery-catalog entry.
    #[must_use]
    pub const fn new(
        handle: OpaqueStateHandle,
        sealed_metadata: SealedState,
        metadata_nonce: StateAeadNonce,
    ) -> Self {
        Self {
            handle,
            sealed_metadata,
            metadata_nonce,
        }
    }

    /// Returns the opaque content/tombstone handle.
    #[must_use]
    pub const fn handle(&self) -> OpaqueStateHandle {
        self.handle
    }

    /// Borrows the exact sealed selection metadata.
    #[must_use]
    pub const fn sealed_metadata(&self) -> &SealedState {
        &self.sealed_metadata
    }

    /// Returns the state-encryption nonce for the metadata.
    #[must_use]
    pub const fn metadata_nonce(&self) -> StateAeadNonce {
        self.metadata_nonce
    }
}

impl Debug for RecoveryCatalogRecord {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryCatalogRecord")
            .field("handle", &"[REDACTED]")
            .field("sealed_metadata", &"[REDACTED]")
            .field("metadata_nonce", &"[REDACTED]")
            .finish()
    }
}

/// Opaque authenticated history pinned for one remote contact identity.
#[derive(Clone, Eq, PartialEq)]
pub struct PinnedContactHistoryRecord {
    pub(crate) contact_identity_commitment: OpaqueStateHandle,
    pub(crate) current_generation: u64,
    pub(crate) current_manifest_digest: OpaqueStateHandle,
    pub(crate) history_digest: OpaqueStateHandle,
    pub(crate) sealed_history: SealedState,
    pub(crate) history_nonce: StateAeadNonce,
}

impl PinnedContactHistoryRecord {
    /// Constructs one opaque pinned contact history.
    ///
    /// # Errors
    ///
    /// Generation zero is rejected.
    pub fn new(
        contact_identity_commitment: OpaqueStateHandle,
        current_generation: u64,
        current_manifest_digest: OpaqueStateHandle,
        history_digest: OpaqueStateHandle,
        sealed_history: SealedState,
        history_nonce: StateAeadNonce,
    ) -> Result<Self, RepositoryError> {
        if current_generation == 0 {
            return Err(RepositoryError::InvalidPinnedContactHistory);
        }
        Ok(Self {
            contact_identity_commitment,
            current_generation,
            current_manifest_digest,
            history_digest,
            sealed_history,
            history_nonce,
        })
    }

    /// Returns the opaque contact identity commitment.
    #[must_use]
    pub const fn contact_identity_commitment(&self) -> OpaqueStateHandle {
        self.contact_identity_commitment
    }

    /// Returns the pinned current manifest generation.
    #[must_use]
    pub const fn current_generation(&self) -> u64 {
        self.current_generation
    }

    /// Returns the pinned current manifest digest.
    #[must_use]
    pub const fn current_manifest_digest(&self) -> OpaqueStateHandle {
        self.current_manifest_digest
    }

    /// Returns the pinned complete-history digest.
    #[must_use]
    pub const fn history_digest(&self) -> OpaqueStateHandle {
        self.history_digest
    }

    /// Borrows the exact sealed pinned history bytes.
    #[must_use]
    pub const fn sealed_history(&self) -> &SealedState {
        &self.sealed_history
    }

    /// Returns the state-encryption nonce for the pinned history.
    #[must_use]
    pub const fn history_nonce(&self) -> StateAeadNonce {
        self.history_nonce
    }
}

impl Debug for PinnedContactHistoryRecord {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PinnedContactHistoryRecord")
            .field("contact_identity_commitment", &"[REDACTED]")
            .field("current_generation", &self.current_generation)
            .field("current_manifest_digest", &"[REDACTED]")
            .field("history_digest", &"[REDACTED]")
            .field("sealed_history", &"[REDACTED]")
            .field("history_nonce", &"[REDACTED]")
            .finish()
    }
}

/// Derives the opaque commitment binding a target offer to one writer epoch.
///
/// # Errors
///
/// All-zero or equal recipient-key/challenge bytes are rejected.
pub fn recovery_target_store_commitment(
    anchor: StoreAnchor,
    recipient_key: [u8; 32],
    challenge: [u8; 32],
) -> Result<OpaqueStateHandle, RepositoryError> {
    if recipient_key == [0; 32] || challenge == [0; 32] || recipient_key == challenge {
        return Err(RepositoryError::InvalidRecoveryOffer);
    }
    let mut hash = Sha256::new();
    hash.update(b"wobbegong.secure-v1.recovery-target-store\0");
    hash.update(anchor.writer_epoch().as_bytes());
    hash.update(recipient_key);
    hash.update(challenge);
    OpaqueStateHandle::from_opaque_bytes(hash.finalize().into())
        .map_err(|_| RepositoryError::InvalidRecoveryOffer)
}

fn identity_history_records_coupled(
    identity: &IdentityStateRecord,
    history: &IdentityHistoryStateRecord,
) -> bool {
    identity.identity_commitment == history.identity_commitment
        && identity.manifest_generation == history.current_generation
        && identity.manifest_digest == history.current_manifest_digest
        && identity.manifest_nonce != history.history_nonce
        && identity.device_secrets_nonce != history.history_nonce
}

/// One source-side recovery export coupled to the exact successor identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryExportIdentityAdvance {
    pub(crate) claim: OpaqueStateHandle,
    pub(crate) sealed_transfer: SealedState,
    pub(crate) expected_manifest_digest: OpaqueStateHandle,
    pub(crate) successor: IdentityStateRecord,
}

impl RecoveryExportIdentityAdvance {
    /// Binds an exact transfer to a strict successor manifest.
    ///
    /// # Errors
    ///
    /// A non-successor record is rejected before transaction construction.
    pub fn new(
        claim: OpaqueStateHandle,
        sealed_transfer: SealedState,
        expected_manifest_digest: OpaqueStateHandle,
        successor: IdentityStateRecord,
    ) -> Result<Self, RepositoryError> {
        if successor.manifest_generation <= 1
            || successor.predecessor_digest != Some(expected_manifest_digest)
            || successor.manifest_digest == expected_manifest_digest
        {
            return Err(RepositoryError::InvalidIdentityTransition);
        }
        Ok(Self {
            claim,
            sealed_transfer,
            expected_manifest_digest,
            successor,
        })
    }
}

/// One target-side recovery import coupled to a freshly installed identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryImportIdentityInstall {
    pub(crate) claim: OpaqueStateHandle,
    pub(crate) transfer_digest: OpaqueStateHandle,
    pub(crate) installed: IdentityStateRecord,
}

impl RecoveryImportIdentityInstall {
    /// Binds an exact transfer digest to the installed target identity state.
    ///
    /// # Errors
    ///
    /// A genesis-shaped record cannot be installed by a recovery import.
    pub fn new(
        claim: OpaqueStateHandle,
        transfer_digest: OpaqueStateHandle,
        installed: IdentityStateRecord,
    ) -> Result<Self, RepositoryError> {
        if installed.manifest_generation <= 1 || installed.predecessor_digest.is_none() {
            return Err(RepositoryError::InvalidIdentityTransition);
        }
        Ok(Self {
            claim,
            transfer_digest,
            installed,
        })
    }
}

impl DeletionState {
    fn valid_transition_to(self, next: Self) -> bool {
        if self == next {
            return true;
        }
        match self {
            Self::LocalErased => matches!(
                next,
                Self::RemoteRequested | Self::ExpiryPending | Self::Irreversible
            ),
            Self::RemoteRequested => matches!(
                next,
                Self::BackendConfirmed | Self::ExpiryPending | Self::Irreversible
            ),
            Self::ExpiryPending => {
                matches!(next, Self::BackendConfirmed | Self::Irreversible)
            }
            Self::BackendConfirmed | Self::Irreversible => false,
        }
    }
}

/// Atomic repository mutation. Every value is opaque or sealed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RepositoryMutation {
    /// Store an exact sealed pending notice and reserve its nonce in one commit.
    StageContactRevocationV1(Box<PendingContactRevocationV1>),
    /// Replace retry state for the exact pending notice and reserve a fresh state nonce.
    ReserveContactRevocationRetryV1 {
        /// State nonce of the currently authenticated record being replaced.
        expected_nonce: StateAeadNonce,
        /// Opaque successor record with the same operation and receipt locators.
        record: Box<PendingContactRevocationV1>,
    },
    /// Remove only the retained operation with the exact receipt locator.
    /// Endpoint authorization is required before constructing this mutation.
    RemoveContactRevocationV1 {
        /// Retained operation locator.
        operation: OpaqueStateHandle,
        /// Receipt context locator from the authenticated record.
        receipt: OpaqueStateHandle,
    },
    /// Consume automatic retry budget and backoff before I/O; singleton, no dispatch authority.
    ReserveCarrierRetryV1(CarrierRetryReservationV1),
    /// Atomically bind one fresh later wrapper, original capsule and state nonce.
    RecordRouteFailoverV1(RouteFailoverBindingV1),
    /// Install an opaque sealed inner ciphertext only with its original event fanout.
    RecordRetainedInnerV1(RetainedInnerCapsuleV1),
    /// Persist one exact next issued epoch and reserve its optional bootstrap key.
    /// Singleton transaction; publication claims are permanent, opaque replay claims.
    /// This structural operation neither signs a route nor permits transmission.
    PublishStoredRouteV1 {
        /// Zero only for absence; the successor must be exactly this value plus one.
        expected_epoch: u64,
        /// Endpoint-authenticated issuer record, in its separate scope domain.
        record: Box<StoredRouteRecordV1>,
        /// Domain-separated key assignment; distinct from incoming consumption.
        prekey_claim: Option<OpaqueStateHandle>,
    },
    /// Atomically retain a sealed route and monotonic floor under its exact scope.
    /// Singleton transaction; claims the record nonce without authorizing its bytes.
    AdvanceStoredRouteV1 {
        /// Zero only for absence; otherwise the exact highest retained epoch.
        expected_epoch: u64,
        /// Endpoint-authenticated sealed successor. No expiry eviction exists.
        record: Box<StoredRouteRecordV1>,
    },
    /// Persist one immutable contact intent before its effect. Singleton transaction;
    /// the repository supplies no prompt approval, AEAD verification or live custody.
    BeginContactConfirmation(Box<ContactConfirmationIntentV1>),
    /// Persist one contact intent bound to an invite commitment. Acceptance later
    /// consumes this exact commitment atomically with the contact-history effect.
    BeginContactConfirmationWithInvite {
        /// Exact prepared contact intent.
        intent: Box<ContactConfirmationIntentV1>,
        /// Account-scoped commitment to the canonical signed invite bytes.
        invite_commitment: OpaqueStateHandle,
    },
    /// Couple the exact prepared operation result and optional pin/nonce atomically.
    /// Singleton transaction; a retained claim is not permission for crash replay.
    ApplyContactConfirmation(Box<ContactConfirmationApplyV1>),
    /// Retire only the exact still-prepared operation. Singleton transaction;
    /// the trusted native caller must first establish old-work quiescence.
    AbandonContactConfirmation(ContactConfirmationClaimV1),
    /// Install one immutable exact single-original file package before publishing it.
    /// The only mutation in its transaction; no file or delivery effect is implied.
    RecordFileExportIntent(Box<FileExportIntentV1>),
    /// Atomically fence one already retained carrier attempt before external I/O.
    /// Must be the transaction's only mutation; does not grant live custody.
    BeginCarrierCall(CarrierCallBegin),
    /// Complete only the exact current carrier claim, never a legacy setter.
    /// Must be the transaction's only mutation.
    CompleteCarrierCall(CarrierCallCompletion),
    /// Insert one independently encrypted object version.
    PutEncryptedContent(EncryptedContentRecord),
    /// Insert recoverable content and bind its storage wrapping-key nonce.
    PutRecoverableEncryptedContent {
        /// Independently sealed object version.
        record: EncryptedContentRecord,
        /// State-key nonce used to seal its wrapped per-object content key.
        wrapping_nonce: StateAeadNonce,
    },
    /// Advance one sealed ratchet state exactly once.
    AdvanceRatchet(RatchetAdvance),
    /// Atomically claim a replay token.
    ClaimReplay(OpaqueStateHandle),
    /// Retain the exact result mapping for an already claimed endpoint event.
    RecordEventCommit(EventCommitIntent),
    /// Install sealed recipient membership with a newly committed original event.
    RecordSentEventAckContext(SentEventAckContext),
    /// Atomically apply an endpoint-authenticated received device acknowledgement.
    CommitReceivedDeviceAck(Box<ReceivedDeviceAckBatch>),
    /// Apply one sealed incoming effect and retain its unsent acknowledgement.
    /// Only its exact fresh state-nonce claims may share the transaction.
    CommitIncoming(Box<IncomingCommitBatch>),
    /// Queue one already authenticated ACK with its exact attempt and ratchet.
    /// Only its two fresh state-nonce claims may share the transaction.
    CommitIncomingAckQueue(Box<IncomingAckQueueBatch>),
    /// Atomically consume a prekey token.
    ConsumePrekey(OpaqueStateHandle),
    /// Atomically claim a nonce used under retained state-encryption keys.
    ClaimStateAeadNonce(StateAeadNonce),
    /// Persist an exact outbox intent.
    PutOutboxIntent(OutboxIntent),
    /// Persist a new exact outer attempt and nonce.
    PutDeliveryAttempt(DeliveryAttempt),
    /// Update one attempt through a valid monotonic transition.
    SetAttemptState {
        /// Operation being updated.
        operation_id: DurableOperationId,
        /// Attempt sequence being updated.
        sequence: u32,
        /// New explicit state.
        state: AttemptState,
    },
    /// Deduplicate a verified E2EE device acknowledgement claim.
    RecordVerifiedDeviceAck {
        /// Operation acknowledged by endpoint ciphertext.
        operation_id: DurableOperationId,
        /// Opaque endpoint-verified acknowledgement claim.
        claim: OpaqueAckClaim,
    },
    /// Insert exact sealed bounded reassembly state.
    PutReassembly {
        /// Random reassembly handle.
        handle: OpaqueStateHandle,
        /// Sealed reassembly state.
        sealed_state: SealedState,
    },
    /// Legacy evidence-only import claim retained for codec compatibility.
    RecordLegacyRecoveryImport(OpaqueStateHandle),
    /// Legacy evidence-only exact import retained for codec compatibility.
    RecordRecoveryImportExact {
        /// One-use recovery offer/challenge claim.
        claim: OpaqueStateHandle,
        /// SHA-256 digest of the complete exact sealed transfer bytes.
        transfer_digest: OpaqueStateHandle,
    },
    /// Legacy evidence-only export retained for codec compatibility.
    RecordRecoveryExport {
        /// One-use recovery offer claim.
        claim: OpaqueStateHandle,
        /// Exact sealed transfer bytes retained for ambiguity recovery.
        sealed_transfer: SealedState,
    },
    /// Atomically erase an object/key and retain its tombstone.
    CryptoEraseOwned {
        /// Random object-version handle.
        target: OpaqueStateHandle,
        /// Durable encrypted anti-resurrection tombstone.
        tombstone: TombstoneRecord,
    },
    /// Erase imported/recoverable content and rotate its state-nonce binding.
    CryptoEraseRecoveredOwned {
        /// Random object-version handle.
        target: OpaqueStateHandle,
        /// Exact currently retained wrapping-key nonce.
        expected_wrapping_nonce: StateAeadNonce,
        /// Durable encrypted anti-resurrection tombstone.
        tombstone: TombstoneRecord,
        /// Fresh state-key nonce used to seal the tombstone.
        tombstone_nonce: StateAeadNonce,
    },
    /// Install a transferred tombstone, erasing any stale local content first.
    ImportTombstone(TombstoneRecord),
    /// Advances cooperative deletion reporting without removing the tombstone.
    SetDeletionState {
        /// Random tombstone target handle.
        target: OpaqueStateHandle,
        /// New honest deletion state.
        state: DeletionState,
    },
    /// Installs genesis identity state during a separately authorized local
    /// account-creation transaction.
    InitializeIdentityState(IdentityStateRecord),
    /// Atomically records an exact recovery export and advances source
    /// identity continuity to its authenticated successor.
    CommitRecoveryExportIdentity(RecoveryExportIdentityAdvance),
    /// Atomically records an exact recovery import and installs target local
    /// identity/key state.
    CommitRecoveryImportIdentity(RecoveryImportIdentityInstall),
    /// Atomically initializes coupled local identity and authenticated history.
    InitializeIdentityWithHistory {
        /// Current sealed identity and device-private state.
        identity: IdentityStateRecord,
        /// Complete sealed authenticated identity history.
        history: IdentityHistoryStateRecord,
    },
    /// Atomically retains an exact export result and advances identity/history.
    CommitRecoveryExportHistory(RecoveryExportHistoryAdvance),
    /// Installs one exact successor and its sealed history after three fresh
    /// nonce claims. The endpoint verifies the signatures and transition.
    AdvanceLocalIdentityHistory(Box<LocalIdentityHistoryAdvance>),
    /// Registers one pending target offer and its crypto-erasure material.
    RegisterPendingRecoveryOffer(PendingRecoveryOfferRecord),
    /// Retires the exact current pending offer and erases its sealed key material.
    RetirePendingRecoveryOffer {
        /// One-use offer claim being retired.
        claim: OpaqueStateHandle,
    },
    /// Atomically consumes a pending target offer and installs identity/history.
    CommitRecoveryImportHistory(RecoveryImportHistoryInstall),
    /// Inserts or tombstone-replaces opaque selected-history catalog metadata.
    PutRecoveryCatalogRecord(RecoveryCatalogRecord),
    /// Compare-and-swap installs one cryptographically validated contact history.
    PutPinnedContactHistory {
        /// Absent for first pin; otherwise the exact currently retained digest.
        expected_history_digest: Option<OpaqueStateHandle>,
        /// Opaque sealed successor history.
        record: PinnedContactHistoryRecord,
    },
    /// Atomically replaces only the installed local device's sealed account.
    AdvanceLocalOlmAccount {
        /// Zero only for first installation; otherwise the exact current revision.
        expected_revision: u64,
        /// Successor revision with a separately claimed fresh state nonce.
        record: LocalOlmAccountRecord,
    },
}

/// Generation-CAS transaction replacing the authenticated store tip.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryTransaction {
    expected_generation: StoreGeneration,
    expected_writer_epoch: WriterEpoch,
    expected_store_tip: AuthenticatedStoreTip,
    new_store_tip: AuthenticatedStoreTip,
    mutations: Vec<RepositoryMutation>,
}

impl RepositoryTransaction {
    /// Constructs a bounded nonempty transaction.
    ///
    /// # Errors
    ///
    /// Empty/oversized mutations or unchanged store tips are rejected.
    pub fn new(
        expected_generation: StoreGeneration,
        expected_writer_epoch: WriterEpoch,
        expected_store_tip: AuthenticatedStoreTip,
        new_store_tip: AuthenticatedStoreTip,
        mutations: Vec<RepositoryMutation>,
    ) -> Result<Self, RepositoryError> {
        if mutations.is_empty() || mutations.len() > MAX_MUTATIONS_PER_TRANSACTION {
            return Err(RepositoryError::InvalidTransactionSize);
        }
        if expected_store_tip == new_store_tip {
            return Err(RepositoryError::StoreTipNotAdvanced);
        }
        Ok(Self {
            expected_generation,
            expected_writer_epoch,
            expected_store_tip,
            new_store_tip,
            mutations,
        })
    }

    /// Constructs a transaction whose next tip commits to the exact canonical
    /// profile, expected anchor, ordered mutations, and their sealed bytes.
    ///
    /// # Errors
    ///
    /// Invalid transaction bounds or an encoded transaction larger than the
    /// registered v1 limit are rejected.
    pub fn new_canonical(
        profile: RepositoryProfile,
        expected_anchor: StoreAnchor,
        mutations: Vec<RepositoryMutation>,
    ) -> Result<Self, RepositoryError> {
        transaction_codec::new_canonical_transaction(profile, expected_anchor, mutations)
    }

    /// Returns the complete expected generation/writer/tip CAS anchor.
    #[must_use]
    pub const fn expected_anchor(&self) -> StoreAnchor {
        StoreAnchor::new(
            self.expected_generation,
            self.expected_writer_epoch,
            self.expected_store_tip,
        )
    }

    /// Returns the tip committed by this transaction.
    #[must_use]
    pub const fn new_store_tip(&self) -> AuthenticatedStoreTip {
        self.new_store_tip
    }

    /// Classifies the exact first-device genesis mutation shape: four nonce
    /// claims followed by one identity-with-history installation. This does not
    /// validate the anchor, canonical tip, sealed identity, signatures or human
    /// authorization; ordinary transaction and endpoint validation are required.
    #[must_use]
    pub fn is_identity_initialization_v1(&self) -> bool {
        matches!(
            self.mutations.as_slice(),
            [
                RepositoryMutation::ClaimStateAeadNonce(_),
                RepositoryMutation::ClaimStateAeadNonce(_),
                RepositoryMutation::ClaimStateAeadNonce(_),
                RepositoryMutation::ClaimStateAeadNonce(_),
                RepositoryMutation::InitializeIdentityWithHistory { .. }
            ]
        )
    }
}

/// External authenticated anchor used to detect copies, rollback, and forks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreAnchor {
    generation: StoreGeneration,
    writer_epoch: WriterEpoch,
    tip: AuthenticatedStoreTip,
}

impl StoreAnchor {
    /// Constructs an authenticated-anchor snapshot.
    #[must_use]
    pub const fn new(
        generation: StoreGeneration,
        writer_epoch: WriterEpoch,
        tip: AuthenticatedStoreTip,
    ) -> Self {
        Self {
            generation,
            writer_epoch,
            tip,
        }
    }

    /// Returns the generation guarded by this authenticated snapshot.
    #[must_use]
    pub const fn generation(self) -> StoreGeneration {
        self.generation
    }

    /// Returns the single-writer epoch guarded by this snapshot.
    #[must_use]
    pub const fn writer_epoch(self) -> WriterEpoch {
        self.writer_epoch
    }

    /// Returns the authenticated store tip guarded by this snapshot.
    #[must_use]
    pub const fn tip(self) -> AuthenticatedStoreTip {
        self.tip
    }
}

/// Non-durable reference commit result. This is deliberately not `LocalDurable`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractCommit {
    generation: StoreGeneration,
    anchor: StoreAnchor,
}

impl ContractCommit {
    /// Returns the resulting generation.
    #[must_use]
    pub const fn generation(self) -> StoreGeneration {
        self.generation
    }

    /// Returns the anchor a real secure service would atomically authenticate.
    #[must_use]
    pub const fn anchor(self) -> StoreAnchor {
        self.anchor
    }
}

/// Deterministic atomic reference model. It is not durable storage.
#[derive(Clone)]
pub struct RepositoryContractModel {
    profile: RepositoryProfile,
    generation: StoreGeneration,
    writer_epoch: WriterEpoch,
    store_tip: AuthenticatedStoreTip,
    content: BTreeMap<OpaqueStateHandle, EncryptedContentRecord>,
    ratchets: BTreeMap<OpaqueStateHandle, RatchetRecord>,
    replay_claims: BTreeSet<OpaqueStateHandle>,
    event_commits: BTreeMap<OpaqueStateHandle, EventCommitRecord>,
    event_content_claims: BTreeMap<OpaqueStateHandle, OpaqueStateHandle>,
    event_operation_claims: BTreeMap<DurableOperationId, OpaqueStateHandle>,
    incoming_commits: BTreeMap<OpaqueStateHandle, IncomingCommitRecord>,
    incoming_content_claims: BTreeMap<OpaqueStateHandle, OpaqueStateHandle>,
    queued_incoming_acks: BTreeMap<OpaqueStateHandle, QueuedIncomingAck>,
    sent_event_ack_contexts: BTreeMap<OpaqueStateHandle, SentEventAckRecord>,
    received_device_acks: BTreeMap<OpaqueStateHandle, ReceivedDeviceAckRecord>,
    prekey_claims: BTreeSet<OpaqueStateHandle>,
    state_aead_nonces: BTreeSet<StateAeadNonce>,
    outbox: BTreeMap<DurableOperationId, OutboxIntent>,
    attempts: BTreeMap<(DurableOperationId, u32), AttemptRecord>,
    carrier_calls: BTreeMap<(DurableOperationId, u32), CarrierCallRecord>,
    carrier_retries: BTreeMap<(DurableOperationId, u32), CarrierRetryRecordV1>,
    file_export_intents: BTreeMap<DurableOperationId, FileExportRecordV1>,
    contact_confirmations: BTreeMap<OpaqueStateHandle, ContactConfirmationRecordV1>,
    contact_invite_commitments: BTreeMap<OpaqueStateHandle, OpaqueStateHandle>,
    pending_contact_revocations: BTreeMap<OpaqueStateHandle, PendingContactRevocationV1>,
    route_failovers: BTreeMap<(DurableOperationId, u32), RouteFailoverBindingV1>,
    retained_inner: BTreeMap<DurableOperationId, RetainedInnerCapsuleV1>,
    stored_routes: BTreeMap<OpaqueStateHandle, StoredRouteRecordV1>,
    used_nonces: BTreeSet<AttemptNonce>,
    ack_claims: BTreeMap<DurableOperationId, BTreeSet<OpaqueAckClaim>>,
    reassembly: BTreeMap<OpaqueStateHandle, SealedState>,
    recovery_imports: BTreeSet<OpaqueStateHandle>,
    recovery_import_digests: BTreeMap<OpaqueStateHandle, OpaqueStateHandle>,
    recovery_exports: BTreeMap<OpaqueStateHandle, SealedState>,
    tombstones: BTreeMap<OpaqueStateHandle, TombstoneRecord>,
    identity_state: Option<IdentityStateRecord>,
    identity_history_state: Option<IdentityHistoryStateRecord>,
    pending_recovery_offer: Option<PendingRecoveryOfferRecord>,
    retired_recovery_offers: BTreeSet<OpaqueStateHandle>,
    recovery_catalog: BTreeMap<OpaqueStateHandle, RecoveryCatalogRecord>,
    recovery_export_history: BTreeMap<OpaqueStateHandle, RecoveryExportHistoryRecord>,
    recovery_import_history: BTreeMap<OpaqueStateHandle, RecoveryImportHistoryResult>,
    pinned_contact_histories: BTreeMap<OpaqueStateHandle, PinnedContactHistoryRecord>,
    recovery_object_nonces: BTreeMap<OpaqueStateHandle, StateAeadNonce>,
    local_olm_account: Option<Box<LocalOlmAccountRecord>>,
}

impl RepositoryContractModel {
    /// Creates an empty non-durable contract model.
    #[must_use]
    pub fn new(
        profile: RepositoryProfile,
        initial_generation: StoreGeneration,
        writer_epoch: WriterEpoch,
        initial_store_tip: AuthenticatedStoreTip,
    ) -> Self {
        Self {
            profile,
            generation: initial_generation,
            writer_epoch,
            store_tip: initial_store_tip,
            content: BTreeMap::new(),
            ratchets: BTreeMap::new(),
            replay_claims: BTreeSet::new(),
            event_commits: BTreeMap::new(),
            event_content_claims: BTreeMap::new(),
            event_operation_claims: BTreeMap::new(),
            incoming_commits: BTreeMap::new(),
            incoming_content_claims: BTreeMap::new(),
            queued_incoming_acks: BTreeMap::new(),
            sent_event_ack_contexts: BTreeMap::new(),
            received_device_acks: BTreeMap::new(),
            prekey_claims: BTreeSet::new(),
            state_aead_nonces: BTreeSet::new(),
            outbox: BTreeMap::new(),
            attempts: BTreeMap::new(),
            carrier_calls: BTreeMap::new(),
            carrier_retries: BTreeMap::new(),
            file_export_intents: BTreeMap::new(),
            contact_confirmations: BTreeMap::new(),
            contact_invite_commitments: BTreeMap::new(),
            pending_contact_revocations: BTreeMap::new(),
            route_failovers: BTreeMap::new(),
            retained_inner: BTreeMap::new(),
            stored_routes: BTreeMap::new(),
            used_nonces: BTreeSet::new(),
            ack_claims: BTreeMap::new(),
            reassembly: BTreeMap::new(),
            recovery_imports: BTreeSet::new(),
            recovery_import_digests: BTreeMap::new(),
            recovery_exports: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            identity_state: None,
            identity_history_state: None,
            pending_recovery_offer: None,
            retired_recovery_offers: BTreeSet::new(),
            recovery_catalog: BTreeMap::new(),
            recovery_export_history: BTreeMap::new(),
            recovery_import_history: BTreeMap::new(),
            pinned_contact_histories: BTreeMap::new(),
            recovery_object_nonces: BTreeMap::new(),
            local_olm_account: None,
        }
    }

    /// Returns frozen schema/profile metadata.
    #[must_use]
    pub const fn profile(&self) -> RepositoryProfile {
        self.profile
    }

    /// Returns the current non-durable contract generation.
    #[must_use]
    pub const fn generation(&self) -> StoreGeneration {
        self.generation
    }

    /// Returns the current reference anchor.
    #[must_use]
    pub const fn anchor(&self) -> StoreAnchor {
        StoreAnchor::new(self.generation, self.writer_epoch, self.store_tip)
    }

    /// Borrows mutable local account ciphertext, absent before first issuance.
    #[must_use]
    pub fn local_olm_account(&self) -> Option<&LocalOlmAccountRecord> {
        self.local_olm_account.as_deref()
    }

    /// Verifies this copy against an authenticated external anchor.
    ///
    /// # Errors
    ///
    /// Any generation, writer epoch, or tip mismatch is a rollback/fork fence.
    pub fn verify_anchor(&self, expected: StoreAnchor) -> Result<(), RepositoryError> {
        if self.anchor() != expected {
            return Err(RepositoryError::ForkOrRollback);
        }
        Ok(())
    }

    /// Applies all mutations to a clone, then swaps state in one generation-CAS step.
    ///
    /// # Errors
    ///
    /// Stale generation/writer/tip, replay, nonce reuse, collision, resurrection,
    /// invalid transition, and capacity failures leave the model unchanged.
    pub fn transact(
        &mut self,
        transaction: RepositoryTransaction,
    ) -> Result<ContractCommit, RepositoryError> {
        let (staged, commit) = self.stage_transaction(transaction)?;
        *self = staged;
        Ok(commit)
    }

    /// Validates all mutations on one cloned candidate, leaving this model unchanged.
    ///
    /// Native storage can persist the candidate before installing it, without
    /// cloning an already-cloned model through [`Self::transact`]. The returned
    /// commit describes only that non-durable candidate. It does not establish
    /// persistence, custody, rollback resistance or authority to replace a newer
    /// model; native storage must retain its original anchor and commit fences.
    ///
    /// # Errors
    /// The same CAS, coupling, mutation and capacity checks as [`Self::transact`]
    /// apply. Failure discards the entire candidate, including earlier mutations.
    pub fn stage_transaction(
        &self,
        transaction: RepositoryTransaction,
    ) -> Result<(Self, ContractCommit), RepositoryError> {
        self.stage_transaction_inner(transaction, None, None)
    }

    /// Stages a transaction only if original and candidate clone backing fit.
    ///
    /// Checks [`Self::clone_backing_bound_v1`] before cloning, then checks the
    /// completed candidate so installing it cannot strand the next clone.
    /// Temporary mutation growth, validation scratch and aggregate backend memory
    /// are outside this limit. This grants no persistence or production authority.
    ///
    /// # Errors
    /// Preserves every original staging check. Arithmetic overflow or backing
    /// above `max_clone_bytes` returns [`RepositoryError::CapacityExceeded`].
    /// Excess source backing refuses before cloning; excess candidate backing
    /// discards the candidate. Neither changes this model.
    pub fn stage_transaction_with_clone_limit(
        &self,
        transaction: RepositoryTransaction,
        max_clone_bytes: usize,
    ) -> Result<(Self, ContractCommit), RepositoryError> {
        self.stage_transaction_inner(transaction, Some(max_clone_bytes), None)
    }

    /// Preflights staging backing before coupling validation or candidate cloning.
    ///
    /// Applies [`Self::staging_backing_bound_v1`] to the original model and input,
    /// retaining the separate source and completed-candidate clone limit. This
    /// is a per-call backing ceiling, not a reservation for concurrent work or
    /// an accounting of native persistence, snapshot validation or encoding.
    ///
    /// # Errors
    /// Preserves CAS failures first. Refuses an overflowing or excessive working
    /// bound before allocating staging scratch; all existing coupling, mutation
    /// and final clone-capacity failures still discard the entire candidate.
    pub fn stage_transaction_with_backing_limits(
        &self,
        transaction: RepositoryTransaction,
        max_clone_bytes: usize,
        max_working_bytes: usize,
    ) -> Result<(Self, ContractCommit), RepositoryError> {
        self.stage_transaction_inner(transaction, Some(max_clone_bytes), Some(max_working_bytes))
    }

    fn stage_transaction_inner(
        &self,
        transaction: RepositoryTransaction,
        max_clone_bytes: Option<usize>,
        max_working_bytes: Option<usize>,
    ) -> Result<(Self, ContractCommit), RepositoryError> {
        self.check_transaction_anchor(&transaction)?;
        if let Some(limit) = max_working_bytes
            && self.staging_backing_bound_v1(&transaction)? > limit
        {
            return Err(RepositoryError::CapacityExceeded);
        }
        let resulting_commit = self.checked_transaction_commit(&transaction)?;
        if let Some(limit) = max_clone_bytes
            && self.clone_backing_bound_v1()? > limit
        {
            return Err(RepositoryError::CapacityExceeded);
        }
        let mut staged = self.clone();
        for mutation in transaction.mutations {
            staged.apply_mutation(mutation, resulting_commit)?;
        }
        staged.generation = resulting_commit.generation;
        staged.store_tip = transaction.new_store_tip;
        let anchor = staged.anchor();
        debug_assert_eq!(anchor, resulting_commit.anchor);
        if let Some(limit) = max_clone_bytes
            && staged.clone_backing_bound_v1()? > limit
        {
            return Err(RepositoryError::CapacityExceeded);
        }
        Ok((staged, resulting_commit))
    }

    fn check_transaction_anchor(
        &self,
        transaction: &RepositoryTransaction,
    ) -> Result<(), RepositoryError> {
        if transaction.expected_writer_epoch != self.writer_epoch {
            return Err(RepositoryError::StaleWriterEpoch);
        }
        if transaction.expected_generation != self.generation {
            return Err(RepositoryError::StaleGeneration);
        }
        if transaction.expected_store_tip != self.store_tip {
            return Err(RepositoryError::ForkOrRollback);
        }
        Ok(())
    }

    fn checked_transaction_commit(
        &self,
        transaction: &RepositoryTransaction,
    ) -> Result<ContractCommit, RepositoryError> {
        validate_transaction_coupling(self, &transaction.mutations)?;
        let next_generation = self.generation.next()?;
        Ok(ContractCommit {
            generation: next_generation,
            anchor: StoreAnchor::new(
                next_generation,
                self.writer_epoch,
                transaction.new_store_tip,
            ),
        })
    }

    /// Returns exact stored outer bytes for idempotent retry only.
    #[must_use]
    pub fn exact_attempt(
        &self,
        operation_id: DurableOperationId,
        sequence: u32,
    ) -> Option<&SealedSubmission> {
        self.attempts
            .get(&(operation_id, sequence))
            .map(|record| record.attempt.exact_outer())
    }

    /// Returns the exact stored outbox intent for an operation.
    #[must_use]
    pub fn outbox_intent(&self, operation_id: DurableOperationId) -> Option<&OutboxIntent> {
        self.outbox.get(&operation_id)
    }

    /// Returns the current sealed ratchet version for an opaque handle.
    #[must_use]
    pub fn ratchet_version(&self, handle: OpaqueStateHandle) -> Option<u64> {
        self.ratchets.get(&handle).map(|record| record.version)
    }

    /// Borrows the exact encrypted ratchet state retained for an opaque handle.
    #[must_use]
    pub fn ratchet_state(&self, handle: OpaqueStateHandle) -> Option<&SealedState> {
        self.ratchets
            .get(&handle)
            .map(|record| &record.sealed_state)
    }

    /// Enumerates opaque retained handles in canonical order without allocating.
    ///
    /// Collection inventory only: callers must authenticate the external anchor,
    /// each encrypted record, coupled claims and device/history bindings before
    /// treating a handle as a usable session. Never publish this in discovery or logs.
    #[must_use = "consume the returned opaque handle inventory"]
    pub fn ratchet_handles(&self) -> impl ExactSizeIterator<Item = OpaqueStateHandle> + '_ {
        self.ratchets.keys().copied()
    }

    /// Returns a retained exact event result for ambiguity recovery.
    #[must_use]
    pub fn event_commit(&self, replay_claim: OpaqueStateHandle) -> Option<&EventCommitRecord> {
        self.event_commits.get(&replay_claim)
    }

    /// Borrows one retained independently encrypted content record.
    #[must_use]
    pub fn encrypted_content(&self, handle: OpaqueStateHandle) -> Option<&EncryptedContentRecord> {
        self.content.get(&handle)
    }

    /// Returns whether an authenticated one-time prekey claim was consumed.
    #[must_use]
    pub fn has_prekey_claim(&self, claim: OpaqueStateHandle) -> bool {
        self.prekey_claims.contains(&claim)
    }

    /// Returns whether a retained state-encryption nonce was atomically claimed.
    #[must_use]
    pub fn has_state_aead_nonce(&self, nonce: StateAeadNonce) -> bool {
        self.state_aead_nonces.contains(&nonce)
    }

    /// Returns whether the retained ratchet snapshot names claims coupled by
    /// its committed transactions.
    #[must_use]
    pub fn ratchet_claims_coupled(
        &self,
        handle: OpaqueStateHandle,
        prekey_claim: OpaqueStateHandle,
        state_aead_nonce: StateAeadNonce,
    ) -> bool {
        self.ratchets.get(&handle).is_some_and(|record| {
            record.first_use_prekey_claim == Some(prekey_claim)
                && record.state_aead_nonce == Some(state_aead_nonce)
        })
    }

    /// Returns effective state for one attempt. An unresolved journal masks its
    /// retained accepted/stored baseline as `Ambiguous`; inspect `carrier_call`
    /// to distinguish pending cancellation. This never grants retry authority.
    #[must_use]
    pub fn attempt_state(
        &self,
        operation_id: DurableOperationId,
        sequence: u32,
    ) -> Option<AttemptState> {
        // A pending cancellation must not expose stale accepted/stored evidence.
        // The journal retains that baseline only for monotonic result validation.
        if self
            .carrier_calls
            .get(&(operation_id, sequence))
            .is_some_and(|record| record.phase() != CarrierCallPhase::Resolved)
        {
            return Some(AttemptState::Ambiguous);
        }
        self.attempts
            .get(&(operation_id, sequence))
            .map(|record| record.state)
    }

    /// Returns the number of deduplicated verified E2EE device acknowledgements.
    #[must_use]
    pub fn verified_device_ack_count(&self, operation_id: DurableOperationId) -> usize {
        self.ack_claims.get(&operation_id).map_or(0, BTreeSet::len)
    }

    /// Returns whether a minimal anti-resurrection tombstone is retained.
    #[must_use]
    pub fn has_tombstone(&self, target: OpaqueStateHandle) -> bool {
        self.tombstones.contains_key(&target)
    }

    /// Borrows a retained encrypted authenticated tombstone.
    #[must_use]
    pub fn tombstone(&self, target: OpaqueStateHandle) -> Option<&TombstoneRecord> {
        self.tombstones.get(&target)
    }

    /// Returns whether a recovery import claim is already retained.
    #[must_use]
    pub fn has_recovery_import(&self, claim: OpaqueStateHandle) -> bool {
        self.recovery_imports.contains(&claim)
            || self.recovery_import_digests.contains_key(&claim)
            || self.recovery_import_history.contains_key(&claim)
    }

    /// Returns the retained exact transfer digest for a new-format import.
    #[must_use]
    pub fn recovery_import_digest(&self, claim: OpaqueStateHandle) -> Option<OpaqueStateHandle> {
        self.recovery_import_digests
            .get(&claim)
            .copied()
            .or_else(|| {
                self.recovery_import_history
                    .get(&claim)
                    .map(RecoveryImportHistoryResult::transfer_set_digest)
            })
    }

    /// Returns whether a one-use recovery export challenge is already consumed.
    #[must_use]
    pub fn has_recovery_export(&self, claim: OpaqueStateHandle) -> bool {
        self.recovery_exports.contains_key(&claim)
    }

    /// Borrows the exact sealed recovery transfer retained for retry/reconciliation.
    #[must_use]
    pub fn recovery_export(&self, claim: OpaqueStateHandle) -> Option<&SealedState> {
        self.recovery_exports.get(&claim)
    }

    /// Borrows the current sealed identity continuity record.
    #[must_use]
    pub const fn identity_state(&self) -> Option<&IdentityStateRecord> {
        self.identity_state.as_ref()
    }

    /// Borrows the current sealed authenticated identity history.
    #[must_use]
    pub const fn identity_history_state(&self) -> Option<&IdentityHistoryStateRecord> {
        self.identity_history_state.as_ref()
    }

    /// Borrows the current pending target recovery offer, if any.
    #[must_use]
    pub const fn pending_recovery_offer(&self) -> Option<&PendingRecoveryOfferRecord> {
        self.pending_recovery_offer.as_ref()
    }

    /// Returns whether an offer claim has been durably retired or consumed.
    #[must_use]
    pub fn has_retired_recovery_offer(&self, claim: OpaqueStateHandle) -> bool {
        self.retired_recovery_offers.contains(&claim)
    }

    /// Borrows an exact source recovery result for retry/reconciliation.
    #[must_use]
    pub fn recovery_export_history(
        &self,
        claim: OpaqueStateHandle,
    ) -> Option<&RecoveryExportHistoryRecord> {
        self.recovery_export_history.get(&claim)
    }

    /// Borrows an exact target recovery import result without pending secrets.
    #[must_use]
    pub fn recovery_import_history_result(
        &self,
        claim: OpaqueStateHandle,
    ) -> Option<&RecoveryImportHistoryResult> {
        self.recovery_import_history.get(&claim)
    }

    /// Borrows opaque selected-history metadata for one content/tombstone handle.
    #[must_use]
    pub fn recovery_catalog_record(
        &self,
        handle: OpaqueStateHandle,
    ) -> Option<&RecoveryCatalogRecord> {
        self.recovery_catalog.get(&handle)
    }

    /// Iterates opaque/redacted recovery-catalog records in canonical handle order.
    pub fn recovery_catalog_records(&self) -> impl Iterator<Item = &RecoveryCatalogRecord> {
        self.recovery_catalog.values()
    }

    /// Returns whether catalog entries cover every retained live/tombstone
    /// handle exactly once and contain no extra handle.
    #[must_use]
    pub fn recovery_catalog_is_complete(&self) -> bool {
        self.content
            .len()
            .checked_add(self.tombstones.len())
            .is_some_and(|object_count| {
                self.recovery_catalog.len() == object_count
                    && self
                        .content
                        .keys()
                        .chain(self.tombstones.keys())
                        .all(|handle| self.recovery_catalog.contains_key(handle))
            })
    }

    /// Returns the opaque retained state nonce for recoverable live content or
    /// its replacement tombstone.
    #[must_use]
    pub fn recovered_object_state_nonce(
        &self,
        handle: OpaqueStateHandle,
    ) -> Option<StateAeadNonce> {
        self.recovery_object_nonces.get(&handle).copied()
    }

    /// Borrows the pinned authenticated history for one contact identity.
    #[must_use]
    pub fn pinned_contact_history(
        &self,
        contact_identity_commitment: OpaqueStateHandle,
    ) -> Option<&PinnedContactHistoryRecord> {
        self.pinned_contact_histories
            .get(&contact_identity_commitment)
    }

    /// Iterates opaque/redacted pinned histories in canonical identity order.
    pub fn pinned_contact_histories(&self) -> impl Iterator<Item = &PinnedContactHistoryRecord> {
        self.pinned_contact_histories.values()
    }

    /// Returns honest deletion progress for a retained tombstone.
    #[must_use]
    pub fn deletion_state(&self, target: OpaqueStateHandle) -> Option<DeletionState> {
        self.tombstones
            .get(&target)
            .map(|tombstone| tombstone.deletion_state)
    }

    /// Returns whether encrypted content/key material remains for a handle.
    #[must_use]
    pub fn has_content_material(&self, target: OpaqueStateHandle) -> bool {
        self.content.contains_key(&target)
    }

    #[allow(clippy::too_many_lines)]
    fn apply_mutation(
        &mut self,
        mutation: RepositoryMutation,
        resulting_commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        match mutation {
            RepositoryMutation::BeginContactConfirmation(intent) => {
                self.begin_contact_confirmation(*intent, resulting_commit)
            }
            RepositoryMutation::BeginContactConfirmationWithInvite {
                intent,
                invite_commitment,
            } => self.begin_contact_confirmation_with_invite(
                *intent,
                invite_commitment,
                resulting_commit,
            ),
            RepositoryMutation::ApplyContactConfirmation(apply) => {
                self.apply_contact_confirmation(*apply, resulting_commit)
            }
            RepositoryMutation::AbandonContactConfirmation(claim) => {
                self.abandon_contact_confirmation(claim, resulting_commit)
            }
            RepositoryMutation::StageContactRevocationV1(record) => {
                self.stage_contact_revocation(*record)
            }
            RepositoryMutation::ReserveContactRevocationRetryV1 {
                expected_nonce,
                record,
            } => self.replace_contact_revocation_retry(expected_nonce, *record),
            RepositoryMutation::RemoveContactRevocationV1 { operation, receipt } => {
                self.remove_contact_revocation(operation, receipt)
            }
            RepositoryMutation::RecordRouteFailoverV1(record) => self.record_route_failover(record),
            RepositoryMutation::RecordRetainedInnerV1(record) => self.record_retained_inner(record),
            RepositoryMutation::RecordFileExportIntent(intent) => {
                self.record_file_export_intent(*intent, resulting_commit)
            }
            RepositoryMutation::AdvanceStoredRouteV1 {
                expected_epoch,
                record,
            } => self.advance_stored_route(expected_epoch, *record),
            RepositoryMutation::PublishStoredRouteV1 {
                expected_epoch,
                record,
                prekey_claim,
            } => self.publish_stored_route(expected_epoch, *record, prekey_claim),
            RepositoryMutation::ReserveCarrierRetryV1(request) => {
                self.reserve_carrier_retry(request)
            }
            RepositoryMutation::BeginCarrierCall(begin) => {
                self.begin_carrier_call(begin, resulting_commit)
            }
            RepositoryMutation::CompleteCarrierCall(completion) => {
                self.complete_carrier_call(completion, resulting_commit)
            }
            RepositoryMutation::RecordSentEventAckContext(context) => {
                self.record_sent_ack_context(context, resulting_commit)
            }
            RepositoryMutation::CommitReceivedDeviceAck(batch) => {
                self.commit_received_ack(*batch, resulting_commit)
            }
            RepositoryMutation::CommitIncomingAckQueue(batch) => {
                self.commit_incoming_ack_queue(*batch, resulting_commit)
            }
            RepositoryMutation::CommitIncoming(batch) => {
                self.commit_incoming(*batch, resulting_commit)
            }
            RepositoryMutation::AdvanceLocalOlmAccount {
                expected_revision,
                record,
            } => self.advance_local_olm_account(expected_revision, record),
            RepositoryMutation::PutEncryptedContent(record) => self.put_content(record),
            RepositoryMutation::PutRecoverableEncryptedContent {
                record,
                wrapping_nonce,
            } => self.put_recoverable_content(record, wrapping_nonce),
            RepositoryMutation::AdvanceRatchet(advance) => self.advance_ratchet(advance),
            RepositoryMutation::ClaimReplay(claim) => insert_unique_bounded(
                &mut self.replay_claims,
                claim,
                MAX_REPLAY_CLAIMS,
                RepositoryError::ReplayDetected,
            ),
            RepositoryMutation::RecordEventCommit(intent) => {
                self.record_event_commit(intent, resulting_commit)
            }
            RepositoryMutation::ConsumePrekey(claim) => insert_unique_bounded(
                &mut self.prekey_claims,
                claim,
                MAX_PREKEY_CLAIMS,
                RepositoryError::PrekeyAlreadyConsumed,
            ),
            RepositoryMutation::ClaimStateAeadNonce(nonce) => insert_unique_bounded(
                &mut self.state_aead_nonces,
                nonce,
                MAX_STATE_AEAD_NONCES,
                RepositoryError::StateAeadNonceReuse,
            ),
            RepositoryMutation::PutOutboxIntent(intent) => self.put_outbox(intent),
            RepositoryMutation::PutDeliveryAttempt(attempt) => self.put_attempt(attempt),
            RepositoryMutation::SetAttemptState {
                operation_id,
                sequence,
                state,
            } => self.set_attempt_state(operation_id, sequence, state),
            RepositoryMutation::RecordVerifiedDeviceAck {
                operation_id,
                claim,
            } => self.record_ack(operation_id, claim),
            RepositoryMutation::PutReassembly {
                handle,
                sealed_state,
            } => put_exact_bounded(
                &mut self.reassembly,
                handle,
                sealed_state,
                MAX_REASSEMBLY_RECORDS,
            ),
            RepositoryMutation::RecordLegacyRecoveryImport(claim) => {
                self.record_legacy_recovery_import(claim)
            }
            RepositoryMutation::RecordRecoveryImportExact {
                claim,
                transfer_digest,
            } => self.record_exact_recovery_import(claim, transfer_digest),
            RepositoryMutation::RecordRecoveryExport {
                claim,
                sealed_transfer,
            } => self.record_recovery_export(claim, sealed_transfer),
            RepositoryMutation::CryptoEraseOwned { target, tombstone } => {
                self.crypto_erase(target, tombstone)
            }
            RepositoryMutation::CryptoEraseRecoveredOwned {
                target,
                expected_wrapping_nonce,
                tombstone,
                tombstone_nonce,
            } => self.crypto_erase_recovered(
                target,
                expected_wrapping_nonce,
                tombstone,
                tombstone_nonce,
            ),
            RepositoryMutation::ImportTombstone(tombstone) => self.import_tombstone(tombstone),
            RepositoryMutation::SetDeletionState { target, state } => {
                self.set_deletion_state(target, state)
            }
            RepositoryMutation::InitializeIdentityState(state) => {
                self.initialize_identity_state(state)
            }
            RepositoryMutation::CommitRecoveryExportIdentity(advance) => {
                self.commit_recovery_export_identity(advance)
            }
            RepositoryMutation::CommitRecoveryImportIdentity(install) => {
                self.commit_recovery_import_identity(install)
            }
            RepositoryMutation::InitializeIdentityWithHistory { identity, history } => {
                self.initialize_identity_with_history(identity, history)
            }
            RepositoryMutation::CommitRecoveryExportHistory(advance) => {
                self.commit_recovery_export_history(advance)
            }
            RepositoryMutation::AdvanceLocalIdentityHistory(advance) => {
                self.advance_local_identity_history(*advance)
            }
            RepositoryMutation::RegisterPendingRecoveryOffer(record) => {
                self.register_pending_recovery_offer(record)
            }
            RepositoryMutation::RetirePendingRecoveryOffer { claim } => {
                self.retire_pending_recovery_offer(claim)
            }
            RepositoryMutation::CommitRecoveryImportHistory(install) => {
                self.commit_recovery_import_history(install)
            }
            RepositoryMutation::PutRecoveryCatalogRecord(record) => {
                self.put_recovery_catalog_record(record)
            }
            RepositoryMutation::PutPinnedContactHistory {
                expected_history_digest,
                record,
            } => {
                if self.contact_prepared_for(record.contact_identity_commitment()) {
                    return Err(RepositoryError::InvalidContactConfirmation);
                }
                self.put_pinned_contact_history(expected_history_digest, record)
            }
        }
    }

    fn initialize_identity_state(
        &mut self,
        state: IdentityStateRecord,
    ) -> Result<(), RepositoryError> {
        if self.identity_state.is_some() || self.pending_recovery_offer.is_some() {
            return Err(RepositoryError::IdentityAlreadyInstalled);
        }
        self.require_identity_nonces(&state)?;
        self.identity_state = Some(state);
        Ok(())
    }

    fn commit_recovery_export_identity(
        &mut self,
        advance: RecoveryExportIdentityAdvance,
    ) -> Result<(), RepositoryError> {
        if self.identity_history_state.is_some() {
            return Err(RepositoryError::InvalidIdentityHistoryState);
        }
        let current = self
            .identity_state
            .as_ref()
            .ok_or(RepositoryError::IdentityStateMissing)?;
        if current.manifest_digest != advance.expected_manifest_digest
            || current.identity_commitment != advance.successor.identity_commitment
            || current.local_device_commitment != advance.successor.local_device_commitment
            || current.manifest_generation.checked_add(1)
                != Some(advance.successor.manifest_generation)
            || advance.successor.predecessor_digest != Some(current.manifest_digest)
            || !self
                .state_aead_nonces
                .contains(&advance.successor.manifest_nonce)
            || !self
                .state_aead_nonces
                .contains(&advance.successor.device_secrets_nonce)
        {
            return Err(RepositoryError::InvalidIdentityTransition);
        }
        self.record_recovery_export(advance.claim, advance.sealed_transfer)?;
        self.identity_state = Some(advance.successor);
        Ok(())
    }

    fn commit_recovery_import_identity(
        &mut self,
        install: RecoveryImportIdentityInstall,
    ) -> Result<(), RepositoryError> {
        if self.identity_state.is_some()
            || self.identity_history_state.is_some()
            || self.pending_recovery_offer.is_some()
        {
            return Err(RepositoryError::IdentityAlreadyInstalled);
        }
        self.require_identity_nonces(&install.installed)?;
        self.record_exact_recovery_import(install.claim, install.transfer_digest)?;
        self.identity_state = Some(install.installed);
        Ok(())
    }

    fn initialize_identity_with_history(
        &mut self,
        identity: IdentityStateRecord,
        history: IdentityHistoryStateRecord,
    ) -> Result<(), RepositoryError> {
        if self.identity_state.is_some()
            || self.identity_history_state.is_some()
            || self.pending_recovery_offer.is_some()
        {
            return Err(RepositoryError::IdentityAlreadyInstalled);
        }
        self.require_coupled_identity_history_nonces(&identity, &history)?;
        self.identity_state = Some(identity);
        self.identity_history_state = Some(history);
        Ok(())
    }

    fn commit_recovery_export_history(
        &mut self,
        advance: RecoveryExportHistoryAdvance,
    ) -> Result<(), RepositoryError> {
        let current = self
            .identity_state
            .as_ref()
            .ok_or(RepositoryError::IdentityStateMissing)?;
        let current_history = self
            .identity_history_state
            .as_ref()
            .ok_or(RepositoryError::InvalidIdentityHistoryState)?;
        if current.manifest_digest != advance.expected_manifest_digest
            || current_history.history_digest != advance.expected_history_digest
            || !identity_history_records_coupled(current, current_history)
            || current.identity_commitment != advance.successor.identity_commitment
            || current.local_device_commitment != advance.successor.local_device_commitment
            || current.manifest_generation.checked_add(1)
                != Some(advance.successor.manifest_generation)
            || advance.successor.predecessor_digest != Some(current.manifest_digest)
            || advance.successor.manifest_digest == current.manifest_digest
            || advance.successor_history.history_digest == current_history.history_digest
            || !identity_history_records_coupled(&advance.successor, &advance.successor_history)
            || advance.record.successor_generation != advance.successor.manifest_generation
            || advance.record.successor_manifest_digest != advance.successor.manifest_digest
            || advance.record.successor_history_digest != advance.successor_history.history_digest
            || !self
                .state_aead_nonces
                .contains(&advance.record.transfer_nonce)
        {
            return Err(RepositoryError::InvalidRecoveryExport);
        }
        self.require_coupled_identity_history_nonces(
            &advance.successor,
            &advance.successor_history,
        )?;
        if self.recovery_exports.contains_key(&advance.claim)
            || self.recovery_export_history.contains_key(&advance.claim)
        {
            return Err(RepositoryError::RecoveryExportReplay);
        }
        if self.recovery_export_history.len() >= MAX_RECOVERY_EXPORTS {
            return Err(RepositoryError::CapacityExceeded);
        }
        self.recovery_export_history
            .insert(advance.claim, advance.record);
        self.identity_state = Some(advance.successor);
        self.identity_history_state = Some(advance.successor_history);
        Ok(())
    }

    fn advance_local_identity_history(
        &mut self,
        advance: LocalIdentityHistoryAdvance,
    ) -> Result<(), RepositoryError> {
        let current = self
            .identity_state
            .as_ref()
            .ok_or(RepositoryError::IdentityStateMissing)?;
        let current_history = self
            .identity_history_state
            .as_ref()
            .ok_or(RepositoryError::InvalidIdentityHistoryState)?;
        if current.manifest_digest != advance.expected_manifest_digest
            || current_history.history_digest != advance.expected_history_digest
            || !identity_history_records_coupled(current, current_history)
            || current.identity_commitment != advance.successor.identity_commitment
            || current.local_device_commitment != advance.successor.local_device_commitment
            || current.manifest_generation.checked_add(1)
                != Some(advance.successor.manifest_generation)
        {
            return Err(RepositoryError::InvalidIdentityTransition);
        }
        self.require_coupled_identity_history_nonces(
            &advance.successor,
            &advance.successor_history,
        )?;
        self.identity_state = Some(advance.successor);
        self.identity_history_state = Some(advance.successor_history);
        Ok(())
    }

    fn register_pending_recovery_offer(
        &mut self,
        record: PendingRecoveryOfferRecord,
    ) -> Result<(), RepositoryError> {
        if self.pending_recovery_offer.is_some() {
            return Err(RepositoryError::PendingRecoveryOfferExists);
        }
        let expected_nonces =
            BTreeSet::from([record.target_secrets_nonce, record.wrapped_key_nonce]);
        if !self.target_state_is_empty_except_offer_and_nonces()
            || self.state_aead_nonces != expected_nonces
        {
            return Err(RepositoryError::InvalidRecoveryOffer);
        }
        if self.retired_recovery_offers.contains(&record.claim)
            || self.recovery_imports.contains(&record.claim)
            || self.recovery_import_digests.contains_key(&record.claim)
            || self.recovery_import_history.contains_key(&record.claim)
        {
            return Err(RepositoryError::RecoveryOfferReplay);
        }
        let expected = recovery_target_store_commitment(
            self.anchor(),
            record.recipient_key,
            record.challenge,
        )?;
        if record.target_store_commitment != expected
            || record.target_secrets_nonce == record.wrapped_key_nonce
            || !self
                .state_aead_nonces
                .contains(&record.target_secrets_nonce)
            || !self.state_aead_nonces.contains(&record.wrapped_key_nonce)
        {
            return Err(RepositoryError::InvalidRecoveryOffer);
        }
        self.pending_recovery_offer = Some(record);
        Ok(())
    }

    fn retire_pending_recovery_offer(
        &mut self,
        claim: OpaqueStateHandle,
    ) -> Result<(), RepositoryError> {
        if self.retired_recovery_offers.contains(&claim) {
            return Err(RepositoryError::RecoveryOfferReplay);
        }
        let pending = self
            .pending_recovery_offer
            .as_ref()
            .ok_or(RepositoryError::PendingRecoveryOfferMissing)?;
        if pending.claim != claim {
            return Err(RepositoryError::PendingRecoveryOfferMissing);
        }
        if self.retired_recovery_offers.len() >= MAX_RECOVERY_IMPORTS {
            return Err(RepositoryError::CapacityExceeded);
        }
        self.pending_recovery_offer = None;
        self.retired_recovery_offers.insert(claim);
        Ok(())
    }

    fn commit_recovery_import_history(
        &mut self,
        install: RecoveryImportHistoryInstall,
    ) -> Result<(), RepositoryError> {
        if !self.target_state_is_empty_except_offer_and_nonces() {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
        let pending = self
            .pending_recovery_offer
            .as_ref()
            .ok_or(RepositoryError::PendingRecoveryOfferMissing)?;
        if pending.claim != install.claim
            || pending.target_store_commitment != install.target_store_commitment
            || self.retired_recovery_offers.contains(&install.claim)
            || self.recovery_imports.contains(&install.claim)
            || self.recovery_import_digests.contains_key(&install.claim)
            || self.recovery_import_history.contains_key(&install.claim)
            || install.result.successor_history_digest != install.installed_history.history_digest
        {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
        self.require_coupled_identity_history_nonces(
            &install.installed,
            &install.installed_history,
        )?;
        let mut expected_nonces = BTreeSet::from([
            pending.target_secrets_nonce,
            pending.wrapped_key_nonce,
            install.installed.manifest_nonce,
            install.installed.device_secrets_nonce,
            install.installed_history.history_nonce,
        ]);
        for nonce in install
            .batch
            .object_state_nonces
            .iter()
            .copied()
            .chain(
                install
                    .batch
                    .catalog
                    .iter()
                    .map(|record| record.metadata_nonce),
            )
            .chain(
                install
                    .batch
                    .pinned_contact_histories
                    .iter()
                    .map(|record| record.history_nonce),
            )
        {
            expected_nonces.insert(nonce);
        }
        if self.state_aead_nonces != expected_nonces {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
        if install
            .batch
            .object_state_nonces
            .iter()
            .any(|nonce| !self.state_aead_nonces.contains(nonce))
            || install
                .batch
                .catalog
                .iter()
                .any(|record| !self.state_aead_nonces.contains(&record.metadata_nonce))
            || install
                .batch
                .pinned_contact_histories
                .iter()
                .any(|record| !self.state_aead_nonces.contains(&record.history_nonce))
        {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
        if self.recovery_import_history.len() >= MAX_RECOVERY_IMPORTS
            || self.retired_recovery_offers.len() >= MAX_RECOVERY_IMPORTS
        {
            return Err(RepositoryError::CapacityExceeded);
        }
        for record in install.batch.live_content.iter().cloned() {
            self.put_content(record)?;
        }
        for tombstone in install.batch.tombstones.iter().cloned() {
            self.import_tombstone(tombstone)?;
        }
        for record in install.batch.catalog.iter().cloned() {
            self.put_recovery_catalog_record(record)?;
        }
        for record in install.batch.pinned_contact_histories.iter().cloned() {
            self.put_pinned_contact_history(None, record)?;
        }
        self.install_recovery_object_nonces(&install.batch)?;
        self.recovery_import_history
            .insert(install.claim, install.result);
        self.retired_recovery_offers.insert(install.claim);
        self.pending_recovery_offer = None;
        self.identity_state = Some(install.installed);
        self.identity_history_state = Some(install.installed_history);
        Ok(())
    }

    fn install_recovery_object_nonces(
        &mut self,
        batch: &RecoveryImportBatch,
    ) -> Result<(), RepositoryError> {
        for (handle, nonce) in batch
            .live_content
            .iter()
            .map(EncryptedContentRecord::handle)
            .chain(batch.tombstones.iter().map(TombstoneRecord::target))
            .zip(batch.object_state_nonces.iter().copied())
        {
            if self.recovery_object_nonces.insert(handle, nonce).is_some() {
                return Err(RepositoryError::InvalidRecoveryImport);
            }
        }
        Ok(())
    }

    fn advance_local_olm_account(
        &mut self,
        expected_revision: u64,
        record: LocalOlmAccountRecord,
    ) -> Result<(), RepositoryError> {
        let identity = self
            .identity_state
            .as_ref()
            .ok_or(RepositoryError::InvalidStateAdvance)?;
        if self
            .identity_history_state
            .as_ref()
            .is_none_or(|history| history.identity_commitment != record.identity_commitment)
            || identity.identity_commitment != record.identity_commitment
            || identity.local_device_commitment != record.local_device_commitment
            || self
                .local_olm_account
                .as_ref()
                .map_or(0, |old| old.revision)
                != expected_revision
            || expected_revision.checked_add(1) != Some(record.revision)
        {
            return Err(RepositoryError::InvalidStateAdvance);
        }
        self.local_olm_account = Some(Box::new(record));
        Ok(())
    }

    fn target_state_is_empty_except_offer_and_nonces(&self) -> bool {
        self.content.is_empty()
            && self.ratchets.is_empty()
            && self.replay_claims.is_empty()
            && self.event_commits.is_empty()
            && self.event_content_claims.is_empty()
            && self.event_operation_claims.is_empty()
            && self.incoming_commits.is_empty()
            && self.sent_event_ack_contexts.is_empty()
            && self.received_device_acks.is_empty()
            && self.incoming_content_claims.is_empty()
            && self.queued_incoming_acks.is_empty()
            && self.prekey_claims.is_empty()
            && self.outbox.is_empty()
            && self.attempts.is_empty()
            && self.carrier_calls.is_empty()
            && self.file_export_intents.is_empty()
            && self.contact_confirmations.is_empty()
            && self.contact_invite_commitments.is_empty()
            && self.pending_contact_revocations.is_empty()
            && self.route_failovers.is_empty()
            && self.retained_inner.is_empty()
            && self.stored_routes.is_empty()
            && self.used_nonces.is_empty()
            && self.ack_claims.is_empty()
            && self.reassembly.is_empty()
            && self.recovery_imports.is_empty()
            && self.recovery_import_digests.is_empty()
            && self.recovery_exports.is_empty()
            && self.tombstones.is_empty()
            && self.identity_state.is_none()
            && self.identity_history_state.is_none()
            && self.retired_recovery_offers.is_empty()
            && self.recovery_catalog.is_empty()
            && self.recovery_export_history.is_empty()
            && self.recovery_import_history.is_empty()
            && self.pinned_contact_histories.is_empty()
            && self.recovery_object_nonces.is_empty()
            && self.local_olm_account.is_none()
    }

    fn put_recovery_catalog_record(
        &mut self,
        record: RecoveryCatalogRecord,
    ) -> Result<(), RepositoryError> {
        if let Some(existing) = self.recovery_catalog.get(&record.handle) {
            if existing == &record {
                return Ok(());
            }
            if self.content.contains_key(&record.handle)
                || !self.tombstones.contains_key(&record.handle)
            {
                return Err(RepositoryError::OperationCollision);
            }
        } else {
            if !self.content.contains_key(&record.handle)
                && !self.tombstones.contains_key(&record.handle)
            {
                return Err(RepositoryError::InvalidRecoveryCatalog);
            }
            if self.recovery_catalog.len() >= MAX_RECOVERY_CATALOG_RECORDS {
                return Err(RepositoryError::CapacityExceeded);
            }
        }
        if !self.state_aead_nonces.contains(&record.metadata_nonce) {
            return Err(RepositoryError::InvalidRecoveryCatalog);
        }
        self.recovery_catalog.insert(record.handle, record);
        Ok(())
    }

    fn put_pinned_contact_history(
        &mut self,
        expected_history_digest: Option<OpaqueStateHandle>,
        record: PinnedContactHistoryRecord,
    ) -> Result<(), RepositoryError> {
        if self.identity_state.as_ref().is_some_and(|identity| {
            identity.identity_commitment == record.contact_identity_commitment
        }) {
            return Err(RepositoryError::InvalidPinnedContactHistory);
        }
        match self
            .pinned_contact_histories
            .get(&record.contact_identity_commitment)
        {
            None if expected_history_digest.is_some() => {
                return Err(RepositoryError::InvalidPinnedContactHistory);
            }
            None => {
                if self.pinned_contact_histories.len() >= MAX_PINNED_CONTACT_HISTORIES {
                    return Err(RepositoryError::CapacityExceeded);
                }
            }
            Some(current)
                if expected_history_digest != Some(current.history_digest)
                    || record.current_generation <= current.current_generation
                    || record.current_manifest_digest == current.current_manifest_digest
                    || record.history_digest == current.history_digest =>
            {
                return Err(RepositoryError::InvalidPinnedContactHistory);
            }
            Some(_) => {}
        }
        if !self.state_aead_nonces.contains(&record.history_nonce) {
            return Err(RepositoryError::InvalidPinnedContactHistory);
        }
        self.pinned_contact_histories
            .insert(record.contact_identity_commitment, record);
        Ok(())
    }

    fn require_identity_nonces(&self, state: &IdentityStateRecord) -> Result<(), RepositoryError> {
        if !self.state_aead_nonces.contains(&state.manifest_nonce)
            || !self.state_aead_nonces.contains(&state.device_secrets_nonce)
        {
            return Err(RepositoryError::InvalidIdentityState);
        }
        Ok(())
    }

    fn require_coupled_identity_history_nonces(
        &self,
        identity: &IdentityStateRecord,
        history: &IdentityHistoryStateRecord,
    ) -> Result<(), RepositoryError> {
        if !identity_history_records_coupled(identity, history)
            || !self.state_aead_nonces.contains(&identity.manifest_nonce)
            || !self
                .state_aead_nonces
                .contains(&identity.device_secrets_nonce)
            || !self.state_aead_nonces.contains(&history.history_nonce)
        {
            return Err(RepositoryError::InvalidIdentityHistoryState);
        }
        Ok(())
    }

    fn put_content(&mut self, record: EncryptedContentRecord) -> Result<(), RepositoryError> {
        if self.tombstones.contains_key(&record.handle) {
            return Err(RepositoryError::ResurrectionRejected);
        }
        put_exact_bounded(
            &mut self.content,
            record.handle,
            record,
            MAX_CONTENT_RECORDS,
        )
    }

    fn put_recoverable_content(
        &mut self,
        record: EncryptedContentRecord,
        wrapping_nonce: StateAeadNonce,
    ) -> Result<(), RepositoryError> {
        if !self.state_aead_nonces.contains(&wrapping_nonce)
            || self.recovery_object_nonces.contains_key(&record.handle)
            || self.recovery_object_nonces.len() >= MAX_RECOVERY_CATALOG_RECORDS
        {
            return Err(RepositoryError::InvalidRecoveryCatalog);
        }
        let handle = record.handle;
        self.put_content(record)?;
        self.recovery_object_nonces.insert(handle, wrapping_nonce);
        Ok(())
    }

    fn record_event_commit(
        &mut self,
        intent: EventCommitIntent,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        if !self.replay_claims.contains(&intent.replay_claim)
            || !self.content.contains_key(&intent.content_handle)
            || intent.operation_ids.iter().any(|operation_id| {
                !self.outbox.contains_key(operation_id)
                    || !self.attempts.contains_key(&(*operation_id, 1))
            })
        {
            return Err(RepositoryError::InvalidEventCommit);
        }
        if intent
            .operation_ids
            .iter()
            .any(|operation_id| self.event_operation_claims.contains_key(operation_id))
            || self
                .event_content_claims
                .contains_key(&intent.content_handle)
        {
            return Err(RepositoryError::InvalidEventCommit);
        }
        let replay_claim = intent.replay_claim;
        let content_handle = intent.content_handle;
        let operation_ids = intent.operation_ids.clone();
        put_exact_bounded(
            &mut self.event_commits,
            replay_claim,
            EventCommitRecord { intent, commit },
            MAX_EVENT_COMMITS,
        )?;
        let previous_content = self
            .event_content_claims
            .insert(content_handle, replay_claim);
        debug_assert!(previous_content.is_none());
        for operation_id in operation_ids {
            let previous = self
                .event_operation_claims
                .insert(operation_id, replay_claim);
            debug_assert!(previous.is_none());
        }
        Ok(())
    }

    fn advance_ratchet(&mut self, advance: RatchetAdvance) -> Result<(), RepositoryError> {
        let current = self.ratchets.get(&advance.handle);
        let current_version = current.map_or(0, |record| record.version);
        if current_version != advance.expected_version {
            return Err(RepositoryError::StaleRatchetState);
        }
        if current_version != 0 && advance.first_use_prekey_claim.is_some() {
            return Err(RepositoryError::InvalidStateAdvance);
        }
        // Once nonce coupling is installed, a legacy unbound replacement may
        // not erase it (including after a retained incoming receipt).
        if current.is_some_and(|record| record.state_aead_nonce.is_some())
            && advance.state_aead_nonce.is_none()
        {
            return Err(RepositoryError::InvalidStateAdvance);
        }
        if current_version == 0 && self.ratchets.len() >= MAX_RATCHET_RECORDS {
            return Err(RepositoryError::CapacityExceeded);
        }
        let first_use_prekey_claim = advance
            .first_use_prekey_claim
            .or_else(|| current.and_then(|record| record.first_use_prekey_claim));
        self.ratchets.insert(
            advance.handle,
            RatchetRecord {
                version: advance.new_version,
                sealed_state: advance.sealed_state,
                state_aead_nonce: advance.state_aead_nonce,
                first_use_prekey_claim,
            },
        );
        Ok(())
    }

    fn put_outbox(&mut self, intent: OutboxIntent) -> Result<(), RepositoryError> {
        let operation_id = intent.submission.durable_operation_id();
        put_exact_bounded(
            &mut self.outbox,
            operation_id,
            intent,
            MAX_OUTBOX_OPERATIONS,
        )
    }

    fn put_attempt(&mut self, attempt: DeliveryAttempt) -> Result<(), RepositoryError> {
        let intent = self
            .outbox
            .get(&attempt.operation_id)
            .ok_or(RepositoryError::MissingOutboxIntent)?;
        if intent.submission.durable_operation_id() != attempt.exact_outer.durable_operation_id() {
            return Err(RepositoryError::OperationCollision);
        }
        let key = (attempt.operation_id, attempt.sequence);
        if let Some(existing) = self.attempts.get(&key) {
            return if existing.attempt == attempt {
                Ok(())
            } else {
                Err(RepositoryError::OperationCollision)
            };
        }
        let previous_count = self
            .attempts
            .range((attempt.operation_id, 0)..=(attempt.operation_id, u32::MAX))
            .count();
        let expected_sequence = u32::try_from(previous_count)
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or(RepositoryError::InvalidAttempt)?;
        if attempt.sequence != expected_sequence || attempt.sequence > MAX_ATTEMPTS_PER_OPERATION {
            return Err(RepositoryError::InvalidAttempt);
        }
        if !self.used_nonces.insert(attempt.nonce) {
            return Err(RepositoryError::NonceReuse);
        }
        self.attempts.insert(
            key,
            AttemptRecord {
                attempt,
                state: AttemptState::IntentPersisted,
            },
        );
        Ok(())
    }

    fn set_attempt_state(
        &mut self,
        operation_id: DurableOperationId,
        sequence: u32,
        state: AttemptState,
    ) -> Result<(), RepositoryError> {
        // Enrollment is operation-wide: a fresh sequence must not restore the
        // legacy unfenced result-write path for this same opaque operation.
        if self
            .carrier_calls
            .range((operation_id, 0)..=(operation_id, u32::MAX))
            .next()
            .is_some()
        {
            return Err(RepositoryError::InvalidCarrierJournal);
        }
        let invalid_receipt = match state {
            AttemptState::CarrierAccepted(receipt) => Some((receipt, CarrierEvidence::Accepted)),
            AttemptState::CarrierStored(receipt) => Some((receipt, CarrierEvidence::Stored)),
            AttemptState::Irreversible(receipt) => Some((receipt, CarrierEvidence::Irreversible)),
            _ => None,
        }
        .is_some_and(|(receipt, expected_evidence)| {
            receipt.operation_id() != operation_id || receipt.evidence() != expected_evidence
        });
        if invalid_receipt {
            return Err(RepositoryError::OperationCollision);
        }
        let record = self
            .attempts
            .get_mut(&(operation_id, sequence))
            .ok_or(RepositoryError::MissingAttempt)?;
        if !record.state.valid_transition_to(state) {
            return Err(RepositoryError::InvalidAttemptTransition);
        }
        record.state = state;
        Ok(())
    }

    fn record_ack(
        &mut self,
        operation_id: DurableOperationId,
        claim: OpaqueAckClaim,
    ) -> Result<(), RepositoryError> {
        if !self.outbox.contains_key(&operation_id) {
            return Err(RepositoryError::MissingOutboxIntent);
        }
        let total: usize = self.ack_claims.values().map(BTreeSet::len).sum();
        let claims = self.ack_claims.entry(operation_id).or_default();
        if claims.contains(&claim) {
            return Ok(());
        }
        if total >= MAX_ACK_CLAIMS {
            return Err(RepositoryError::CapacityExceeded);
        }
        claims.insert(claim);
        Ok(())
    }

    fn crypto_erase(
        &mut self,
        target: OpaqueStateHandle,
        tombstone: TombstoneRecord,
    ) -> Result<(), RepositoryError> {
        if self.recovery_object_nonces.contains_key(&target) {
            return Err(RepositoryError::InvalidDeletionTransition);
        }
        self.crypto_erase_content(target, tombstone)
    }

    fn crypto_erase_recovered(
        &mut self,
        target: OpaqueStateHandle,
        expected_wrapping_nonce: StateAeadNonce,
        tombstone: TombstoneRecord,
        tombstone_nonce: StateAeadNonce,
    ) -> Result<(), RepositoryError> {
        if self.recovery_object_nonces.get(&target) != Some(&expected_wrapping_nonce)
            || expected_wrapping_nonce == tombstone_nonce
            || !self.state_aead_nonces.contains(&tombstone_nonce)
            || !self.content.contains_key(&target)
            || self.tombstones.contains_key(&target)
        {
            return Err(RepositoryError::InvalidDeletionTransition);
        }
        self.crypto_erase_content(target, tombstone)?;
        self.recovery_object_nonces.insert(target, tombstone_nonce);
        Ok(())
    }

    fn crypto_erase_content(
        &mut self,
        target: OpaqueStateHandle,
        tombstone: TombstoneRecord,
    ) -> Result<(), RepositoryError> {
        if tombstone.target != target {
            return Err(RepositoryError::TombstoneTargetMismatch);
        }
        if tombstone.deletion_state != DeletionState::LocalErased {
            return Err(RepositoryError::InvalidDeletionTransition);
        }
        if let Some(existing) = self.tombstones.get(&target) {
            return if *existing == tombstone {
                Ok(())
            } else {
                Err(RepositoryError::OperationCollision)
            };
        }
        if self.tombstones.len() >= MAX_TOMBSTONES {
            return Err(RepositoryError::CapacityExceeded);
        }
        if self.content.remove(&target).is_none() {
            return Err(RepositoryError::MissingContent);
        }
        self.tombstones.insert(target, tombstone);
        Ok(())
    }

    fn import_tombstone(&mut self, tombstone: TombstoneRecord) -> Result<(), RepositoryError> {
        if tombstone.deletion_state != DeletionState::LocalErased {
            return Err(RepositoryError::InvalidDeletionTransition);
        }
        let target = tombstone.target;
        if let Some(existing) = self.tombstones.get(&target) {
            return if *existing == tombstone {
                Ok(())
            } else {
                Err(RepositoryError::OperationCollision)
            };
        }
        if self.tombstones.len() >= MAX_TOMBSTONES {
            return Err(RepositoryError::CapacityExceeded);
        }
        self.content.remove(&target);
        self.tombstones.insert(target, tombstone);
        Ok(())
    }

    fn record_recovery_export(
        &mut self,
        claim: OpaqueStateHandle,
        sealed_transfer: SealedState,
    ) -> Result<(), RepositoryError> {
        if self.recovery_export_history.contains_key(&claim) {
            return Err(RepositoryError::RecoveryExportReplay);
        }
        if let Some(existing) = self.recovery_exports.get(&claim) {
            return if *existing == sealed_transfer {
                Ok(())
            } else {
                Err(RepositoryError::RecoveryExportReplay)
            };
        }
        if self.recovery_exports.len() >= MAX_RECOVERY_EXPORTS {
            return Err(RepositoryError::CapacityExceeded);
        }
        self.recovery_exports.insert(claim, sealed_transfer);
        Ok(())
    }

    fn record_exact_recovery_import(
        &mut self,
        claim: OpaqueStateHandle,
        transfer_digest: OpaqueStateHandle,
    ) -> Result<(), RepositoryError> {
        if self.recovery_imports.contains(&claim)
            || self.recovery_import_history.contains_key(&claim)
        {
            return Err(RepositoryError::RecoveryImportReplay);
        }
        if let Some(existing) = self.recovery_import_digests.get(&claim) {
            return if *existing == transfer_digest {
                Ok(())
            } else {
                Err(RepositoryError::RecoveryImportReplay)
            };
        }
        if self
            .recovery_imports
            .len()
            .checked_add(self.recovery_import_digests.len())
            .is_none_or(|count| count >= MAX_RECOVERY_IMPORTS)
        {
            return Err(RepositoryError::CapacityExceeded);
        }
        self.recovery_import_digests.insert(claim, transfer_digest);
        Ok(())
    }

    fn record_legacy_recovery_import(
        &mut self,
        claim: OpaqueStateHandle,
    ) -> Result<(), RepositoryError> {
        if self.recovery_import_digests.contains_key(&claim)
            || self.recovery_import_history.contains_key(&claim)
            || self.recovery_imports.contains(&claim)
        {
            return Err(RepositoryError::RecoveryImportReplay);
        }
        if self
            .recovery_imports
            .len()
            .checked_add(self.recovery_import_digests.len())
            .is_none_or(|count| count >= MAX_RECOVERY_IMPORTS)
        {
            return Err(RepositoryError::CapacityExceeded);
        }
        self.recovery_imports.insert(claim);
        Ok(())
    }

    fn set_deletion_state(
        &mut self,
        target: OpaqueStateHandle,
        state: DeletionState,
    ) -> Result<(), RepositoryError> {
        let tombstone = self
            .tombstones
            .get_mut(&target)
            .ok_or(RepositoryError::MissingTombstone)?;
        if !tombstone.deletion_state.valid_transition_to(state) {
            return Err(RepositoryError::InvalidDeletionTransition);
        }
        tombstone.deletion_state = state;
        Ok(())
    }
}

#[allow(clippy::too_many_lines)]
fn validate_transaction_coupling(
    repository: &RepositoryContractModel,
    mutations: &[RepositoryMutation],
) -> Result<(), RepositoryError> {
    carrier_retry::validate_coupling(mutations)?;
    carrier_journal::validate_coupling(mutations)?;
    file_export::validate_coupling(mutations)?;
    contact_intent::validate_coupling(mutations)?;
    contact_revocation_outbox::validate_coupling(mutations)?;
    route_state::validate_coupling(mutations)?;
    incoming::validate_coupling(mutations)?;
    incoming_ack::validate_coupling(mutations)?;
    ack_receive::validate_coupling(repository, mutations)?;
    retained_inner::validate_coupling(repository, mutations)?;
    route_failover::validate_coupling(repository, mutations)?;
    let replay_claims = mutations
        .iter()
        .filter_map(|mutation| match mutation {
            RepositoryMutation::ClaimReplay(claim) => Some(*claim),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut content_handle_counts = BTreeMap::new();
    let mut outbox_operation_counts = BTreeMap::new();
    let mut first_attempt_operation_counts = BTreeMap::new();
    for mutation in mutations {
        match mutation {
            RepositoryMutation::PutEncryptedContent(record)
            | RepositoryMutation::PutRecoverableEncryptedContent { record, .. } => {
                *content_handle_counts
                    .entry(record.handle)
                    .or_insert(0_usize) += 1;
            }
            RepositoryMutation::PutOutboxIntent(intent) => {
                *outbox_operation_counts
                    .entry(intent.submission.durable_operation_id())
                    .or_insert(0_usize) += 1;
            }
            RepositoryMutation::PutDeliveryAttempt(attempt) if attempt.sequence == 1 => {
                *first_attempt_operation_counts
                    .entry(attempt.operation_id)
                    .or_insert(0_usize) += 1;
            }
            _ => {}
        }
    }
    let prekey_claims = mutations
        .iter()
        .filter_map(|mutation| match mutation {
            RepositoryMutation::ConsumePrekey(claim) => Some(*claim),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let state_nonces = mutations
        .iter()
        .filter_map(|mutation| match mutation {
            RepositoryMutation::ClaimStateAeadNonce(nonce) => Some(*nonce),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let pending_registrations = mutations
        .iter()
        .filter_map(|mutation| match mutation {
            RepositoryMutation::RegisterPendingRecoveryOffer(record) => Some(record),
            _ => None,
        })
        .collect::<Vec<_>>();
    if let Some(record) = pending_registrations.first() {
        let required = BTreeSet::from([record.target_secrets_nonce, record.wrapped_key_nonce]);
        if pending_registrations.len() != 1
            || mutations.len() != 3
            || state_nonces != required
            || mutations.iter().any(|mutation| {
                !matches!(
                    mutation,
                    RepositoryMutation::ClaimStateAeadNonce(_)
                        | RepositoryMutation::RegisterPendingRecoveryOffer(_)
                )
            })
        {
            return Err(RepositoryError::InvalidRecoveryOffer);
        }
    }
    let history_exports = mutations
        .iter()
        .filter_map(|mutation| match mutation {
            RepositoryMutation::CommitRecoveryExportHistory(advance) => Some(advance),
            _ => None,
        })
        .collect::<Vec<_>>();
    if let Some(advance) = history_exports.first() {
        let required = BTreeSet::from([
            advance.record.transfer_nonce,
            advance.successor.manifest_nonce,
            advance.successor.device_secrets_nonce,
            advance.successor_history.history_nonce,
        ]);
        if history_exports.len() != 1
            || required.len() != 4
            || mutations.len() != 5
            || state_nonces != required
            || mutations.iter().any(|mutation| {
                !matches!(
                    mutation,
                    RepositoryMutation::ClaimStateAeadNonce(_)
                        | RepositoryMutation::CommitRecoveryExportHistory(_)
                )
            })
        {
            return Err(RepositoryError::InvalidRecoveryExport);
        }
    }
    if let Some(advance) = mutations.iter().find_map(|mutation| match mutation {
        RepositoryMutation::AdvanceLocalIdentityHistory(advance) => Some(advance),
        _ => None,
    }) {
        let required = BTreeSet::from([
            advance.successor.manifest_nonce,
            advance.successor.device_secrets_nonce,
            advance.successor_history.history_nonce,
        ]);
        if required.len() != 3
            || mutations.len() != 4
            || state_nonces != required
            || !matches!(
                mutations.last(),
                Some(RepositoryMutation::AdvanceLocalIdentityHistory(_))
            )
        {
            return Err(RepositoryError::InvalidIdentityTransition);
        }
    }
    let history_imports = mutations
        .iter()
        .filter_map(|mutation| match mutation {
            RepositoryMutation::CommitRecoveryImportHistory(install) => Some(install),
            _ => None,
        })
        .collect::<Vec<_>>();
    if let Some(install) = history_imports.first() {
        let required = [
            install.installed.manifest_nonce,
            install.installed.device_secrets_nonce,
            install.installed_history.history_nonce,
        ]
        .into_iter()
        .chain(install.batch.object_state_nonces.iter().copied())
        .chain(
            install
                .batch
                .catalog
                .iter()
                .map(|record| record.metadata_nonce),
        )
        .chain(
            install
                .batch
                .pinned_contact_histories
                .iter()
                .map(|record| record.history_nonce),
        )
        .collect::<BTreeSet<_>>();
        if history_imports.len() != 1
            || mutations.len() != required.len() + 1
            || state_nonces != required
            || mutations.iter().any(|mutation| {
                !matches!(
                    mutation,
                    RepositoryMutation::ClaimStateAeadNonce(_)
                        | RepositoryMutation::CommitRecoveryImportHistory(_)
                )
            })
        {
            return Err(RepositoryError::InvalidRecoveryImport);
        }
    }
    let mut event_claims = BTreeSet::new();
    let mut event_contents = BTreeSet::new();
    let mut event_operations = BTreeSet::new();
    let mut advance_prekey_claims = BTreeSet::new();
    let mut state_nonce_consumers = BTreeSet::new();
    let mut local_olm_advance_seen = false;

    for mutation in mutations {
        match mutation {
            RepositoryMutation::RecordRouteFailoverV1(record) => {
                if !state_nonces.contains(&record.nonce)
                    || !state_nonce_consumers.insert(record.nonce)
                {
                    return Err(RepositoryError::InvalidCarrierJournal);
                }
            }
            RepositoryMutation::RecordRetainedInnerV1(record) => {
                if !state_nonces.contains(&record.nonce)
                    || !state_nonce_consumers.insert(record.nonce)
                {
                    return Err(RepositoryError::InvalidEventCommit);
                }
            }
            RepositoryMutation::RecordSentEventAckContext(context) => {
                if !state_nonces.contains(&context.nonce)
                    || !state_nonce_consumers.insert(context.nonce)
                {
                    return Err(RepositoryError::InvalidEventCommit);
                }
            }
            RepositoryMutation::AdvanceLocalOlmAccount { record, .. } => {
                // Require an already installed owner, not a same-transaction
                // initialization/import, and at most one account revision.
                if local_olm_advance_seen
                    || repository.identity_state.is_none()
                    || repository.identity_history_state.is_none()
                    || !state_nonces.contains(&record.nonce)
                    || !state_nonce_consumers.insert(record.nonce)
                {
                    return Err(RepositoryError::InvalidStateAdvance);
                }
                local_olm_advance_seen = true;
            }
            RepositoryMutation::RecordEventCommit(intent) => {
                if !event_claims.insert(intent.replay_claim)
                    || !replay_claims.contains(&intent.replay_claim)
                    || content_handle_counts.get(&intent.content_handle) != Some(&1)
                    || !event_contents.insert(intent.content_handle)
                    || repository.content.contains_key(&intent.content_handle)
                    || repository
                        .event_content_claims
                        .contains_key(&intent.content_handle)
                    || intent.operation_ids.iter().any(|operation_id| {
                        outbox_operation_counts.get(operation_id) != Some(&1)
                            || first_attempt_operation_counts.get(operation_id) != Some(&1)
                            || !event_operations.insert(*operation_id)
                            || repository.outbox.contains_key(operation_id)
                            || repository
                                .attempts
                                .range((*operation_id, 0)..=(*operation_id, u32::MAX))
                                .next()
                                .is_some()
                            || repository.event_operation_claims.contains_key(operation_id)
                    })
                {
                    return Err(RepositoryError::InvalidEventCommit);
                }
            }
            RepositoryMutation::AdvanceRatchet(advance) => {
                if advance.state_aead_nonce.is_some_and(|nonce| {
                    !state_nonces.contains(&nonce) || !state_nonce_consumers.insert(nonce)
                }) || advance.first_use_prekey_claim.is_some_and(|claim| {
                    !prekey_claims.contains(&claim) || !advance_prekey_claims.insert(claim)
                }) {
                    return Err(RepositoryError::InvalidStateAdvance);
                }
            }
            RepositoryMutation::PutRecoverableEncryptedContent { wrapping_nonce, .. } => {
                if !state_nonces.contains(wrapping_nonce)
                    || !state_nonce_consumers.insert(*wrapping_nonce)
                {
                    return Err(RepositoryError::InvalidRecoveryCatalog);
                }
            }
            RepositoryMutation::CryptoEraseRecoveredOwned {
                tombstone_nonce, ..
            } => {
                if !state_nonces.contains(tombstone_nonce)
                    || !state_nonce_consumers.insert(*tombstone_nonce)
                {
                    return Err(RepositoryError::InvalidDeletionTransition);
                }
            }
            RepositoryMutation::InitializeIdentityState(state)
            | RepositoryMutation::CommitRecoveryImportIdentity(RecoveryImportIdentityInstall {
                installed: state,
                ..
            }) => {
                if !state_nonces.contains(&state.manifest_nonce)
                    || !state_nonces.contains(&state.device_secrets_nonce)
                    || !state_nonce_consumers.insert(state.manifest_nonce)
                    || !state_nonce_consumers.insert(state.device_secrets_nonce)
                {
                    return Err(RepositoryError::InvalidIdentityState);
                }
            }
            RepositoryMutation::CommitRecoveryExportIdentity(advance)
                if !state_nonces.contains(&advance.successor.manifest_nonce)
                    || !state_nonces.contains(&advance.successor.device_secrets_nonce)
                    || !state_nonce_consumers.insert(advance.successor.manifest_nonce)
                    || !state_nonce_consumers.insert(advance.successor.device_secrets_nonce) =>
            {
                return Err(RepositoryError::InvalidIdentityTransition);
            }
            RepositoryMutation::InitializeIdentityWithHistory { identity, history } => {
                if !identity_history_records_coupled(identity, history)
                    || !state_nonces.contains(&identity.manifest_nonce)
                    || !state_nonces.contains(&identity.device_secrets_nonce)
                    || !state_nonces.contains(&history.history_nonce)
                    || !state_nonce_consumers.insert(identity.manifest_nonce)
                    || !state_nonce_consumers.insert(identity.device_secrets_nonce)
                    || !state_nonce_consumers.insert(history.history_nonce)
                {
                    return Err(RepositoryError::InvalidIdentityHistoryState);
                }
            }
            RepositoryMutation::CommitRecoveryExportHistory(advance) => {
                if !identity_history_records_coupled(&advance.successor, &advance.successor_history)
                    || !state_nonces.contains(&advance.record.transfer_nonce)
                    || !state_nonces.contains(&advance.successor.manifest_nonce)
                    || !state_nonces.contains(&advance.successor.device_secrets_nonce)
                    || !state_nonces.contains(&advance.successor_history.history_nonce)
                    || !state_nonce_consumers.insert(advance.record.transfer_nonce)
                    || !state_nonce_consumers.insert(advance.successor.manifest_nonce)
                    || !state_nonce_consumers.insert(advance.successor.device_secrets_nonce)
                    || !state_nonce_consumers.insert(advance.successor_history.history_nonce)
                {
                    return Err(RepositoryError::InvalidRecoveryExport);
                }
            }
            RepositoryMutation::RegisterPendingRecoveryOffer(record) => {
                if !state_nonces.contains(&record.target_secrets_nonce)
                    || !state_nonces.contains(&record.wrapped_key_nonce)
                    || !state_nonce_consumers.insert(record.target_secrets_nonce)
                    || !state_nonce_consumers.insert(record.wrapped_key_nonce)
                {
                    return Err(RepositoryError::InvalidRecoveryOffer);
                }
            }
            RepositoryMutation::CommitRecoveryImportHistory(install) => {
                if !identity_history_records_coupled(&install.installed, &install.installed_history)
                    || !state_nonces.contains(&install.installed.manifest_nonce)
                    || !state_nonces.contains(&install.installed.device_secrets_nonce)
                    || !state_nonces.contains(&install.installed_history.history_nonce)
                    || !state_nonce_consumers.insert(install.installed.manifest_nonce)
                    || !state_nonce_consumers.insert(install.installed.device_secrets_nonce)
                    || !state_nonce_consumers.insert(install.installed_history.history_nonce)
                {
                    return Err(RepositoryError::InvalidRecoveryImport);
                }
                for nonce in install
                    .batch
                    .object_state_nonces
                    .iter()
                    .copied()
                    .chain(
                        install
                            .batch
                            .catalog
                            .iter()
                            .map(|record| record.metadata_nonce),
                    )
                    .chain(
                        install
                            .batch
                            .pinned_contact_histories
                            .iter()
                            .map(|record| record.history_nonce),
                    )
                {
                    if !state_nonces.contains(&nonce) || !state_nonce_consumers.insert(nonce) {
                        return Err(RepositoryError::InvalidRecoveryImport);
                    }
                }
            }
            RepositoryMutation::PutRecoveryCatalogRecord(record) => {
                let exact_existing = repository
                    .recovery_catalog
                    .get(&record.handle)
                    .is_some_and(|existing| existing == record);
                if !exact_existing
                    && (!state_nonces.contains(&record.metadata_nonce)
                        || !state_nonce_consumers.insert(record.metadata_nonce))
                {
                    return Err(RepositoryError::InvalidRecoveryCatalog);
                }
            }
            RepositoryMutation::PutPinnedContactHistory { record, .. }
                if !state_nonces.contains(&record.history_nonce)
                    || !state_nonce_consumers.insert(record.history_nonce) =>
            {
                return Err(RepositoryError::InvalidPinnedContactHistory);
            }
            _ => {}
        }
    }
    Ok(())
}

fn insert_unique_bounded<T: Ord>(
    set: &mut BTreeSet<T>,
    value: T,
    maximum: usize,
    duplicate_error: RepositoryError,
) -> Result<(), RepositoryError> {
    if set.contains(&value) {
        return Err(duplicate_error);
    }
    if set.len() >= maximum {
        return Err(RepositoryError::CapacityExceeded);
    }
    set.insert(value);
    Ok(())
}

fn put_exact_bounded<K: Ord, V: Eq>(
    map: &mut BTreeMap<K, V>,
    key: K,
    value: V,
    maximum: usize,
) -> Result<(), RepositoryError> {
    if let Some(existing) = map.get(&key) {
        return if *existing == value {
            Ok(())
        } else {
            Err(RepositoryError::OperationCollision)
        };
    }
    if map.len() >= maximum {
        return Err(RepositoryError::CapacityExceeded);
    }
    map.insert(key, value);
    Ok(())
}

/// Honest delivery projection; carrier evidence is separate from E2EE acks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryState {
    /// Exact intent is durably local (unavailable until the native backend opens).
    LocalDurable,
    /// Carrier accepted opaque bytes.
    CarrierAccepted,
    /// Carrier stored opaque bytes.
    CarrierStored,
    /// Endpoint verified `acknowledged` distinct E2EE device acknowledgements.
    RecipientDevicesAcknowledged {
        /// Number of distinct verified acknowledgement claims.
        acknowledged: u16,
        /// Expected authorized devices at prepare time.
        expected: u16,
    },
    /// Expired without a stronger endpoint result.
    Expired,
    /// Cancelled before handoff.
    Cancelled,
    /// Cancellation was too late.
    CancellationTooLate,
    /// Failed closed.
    FailedClosed,
}

/// Opaque secure-store locator; diagnostics never expose its path or service id.
#[derive(Clone, Eq, PartialEq)]
pub struct SecureStoreLocator([u8; 32]);

impl SecureStoreLocator {
    /// Constructs a random nonzero locator token resolved only by platform code.
    ///
    /// # Errors
    ///
    /// All zeroes are rejected.
    pub fn from_opaque_bytes(bytes: [u8; 32]) -> Result<Self, RepositoryError> {
        if bytes == [0; 32] {
            return Err(RepositoryError::InvalidStoreLocator);
        }
        Ok(Self(bytes))
    }
}

impl Debug for SecureStoreLocator {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecureStoreLocator([REDACTED])")
    }
}

/// Closed platform repository entry point.
pub struct SecureRepository {
    _private: (),
}

impl SecureRepository {
    /// Attempts to open `SQLCipher` 4 using Secret Service material and an
    /// authenticated external anchor. No plaintext or process-local fallback exists.
    ///
    /// # Errors
    ///
    /// This milestone always returns [`RepositoryError::SecureBackendUnavailable`].
    pub fn open(_locator: &SecureStoreLocator) -> Result<Self, RepositoryError> {
        Err(RepositoryError::SecureBackendUnavailable)
    }
}

/// Stable repository errors with no content, paths, keys, or query strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepositoryError {
    /// Writer epoch was the all-zero sentinel.
    InvalidWriterEpoch,
    /// Authenticated store tip was the all-zero sentinel.
    InvalidStoreTip,
    /// State handle was the all-zero sentinel.
    InvalidStateHandle,
    /// Attempt nonce was the all-zero sentinel.
    InvalidAttemptNonce,
    /// State-encryption nonce was the all-zero sentinel.
    InvalidStateAeadNonce,
    /// Acknowledgement claim was the all-zero sentinel.
    InvalidAckClaim,
    /// Store generation was zero.
    InvalidGeneration,
    /// Store generation overflowed.
    GenerationExhausted,
    /// Profile/schema id was zero.
    InvalidProfile,
    /// Sealed state was empty or oversized.
    InvalidSealedStateSize,
    /// Ratchet advance was not sequential.
    InvalidStateAdvance,
    /// Transaction was empty or oversized.
    InvalidTransactionSize,
    /// Canonical transaction bytes were malformed, noncanonical, or over limit.
    InvalidTransactionEncoding,
    /// Canonical current-state snapshot bytes were malformed, noncanonical, or over limit.
    InvalidSnapshotEncoding,
    /// Authenticated store tip did not change.
    StoreTipNotAdvanced,
    /// Another writer epoch owns the store.
    StaleWriterEpoch,
    /// Another commit advanced the store generation.
    StaleGeneration,
    /// Store copy, rollback, fork, or anchor mismatch was detected.
    ForkOrRollback,
    /// Fixed repository capacity was reached.
    CapacityExceeded,
    /// Opaque value collision under one key.
    OperationCollision,
    /// Replay claim was already consumed.
    ReplayDetected,
    /// A retained endpoint event result was malformed or not coupled to its transaction.
    InvalidEventCommit,
    /// Incoming effects/receipt were invalid or lacked atomic state coupling.
    InvalidIncomingCommit,
    /// Prekey was already consumed.
    PrekeyAlreadyConsumed,
    /// State-encryption nonce was already used in this writer epoch.
    StateAeadNonceReuse,
    /// Ratchet expected version was stale.
    StaleRatchetState,
    /// Attempt was malformed, skipped, or exceeded its bound.
    InvalidAttempt,
    /// Attempt nonce was already used anywhere in this writer epoch.
    NonceReuse,
    /// Required outbox intent was absent.
    MissingOutboxIntent,
    /// Required attempt was absent.
    MissingAttempt,
    /// Attempt state moved backward or out of order.
    InvalidAttemptTransition,
    /// Carrier claim/completion was stale, inconsistent, malformed or uncoupled.
    InvalidCarrierJournal,
    /// File package intent was oversized, uncoupled, unsupported or inconsistent.
    InvalidFileExportIntent,
    /// Invalid opaque route floor, scope, nonce or bounded sealed record.
    InvalidRouteState,
    /// Contact operation identity, phase, comparison or atomic binding was invalid.
    InvalidContactConfirmation,
    /// Recovery object was already imported.
    RecoveryImportReplay,
    /// Recovery offer/challenge was already consumed for export.
    RecoveryExportReplay,
    /// Deleted content attempted to re-enter the store.
    ResurrectionRejected,
    /// Tombstone did not name its crypto-erased target.
    TombstoneTargetMismatch,
    /// Content material did not exist for crypto-erasure.
    MissingContent,
    /// Deletion progress referenced an absent tombstone.
    MissingTombstone,
    /// Cooperative deletion progress moved backward or beyond a terminal state.
    InvalidDeletionTransition,
    /// Sealed identity state was malformed or lacked coupled nonce claims.
    InvalidIdentityState,
    /// Identity continuity did not advance by exactly one authenticated predecessor.
    InvalidIdentityTransition,
    /// No current identity state was installed for a requested advance.
    IdentityStateMissing,
    /// An identity state was installed where one already existed.
    IdentityAlreadyInstalled,
    /// Sealed identity history was malformed, uncoupled, or lacked nonce claims.
    InvalidIdentityHistoryState,
    /// A source history-backed recovery export was inconsistent or malformed.
    InvalidRecoveryExport,
    /// A target history-backed recovery import was inconsistent or malformed.
    InvalidRecoveryImport,
    /// A pending target recovery offer was malformed or bound to another writer.
    InvalidRecoveryOffer,
    /// A target already has a pending recovery offer.
    PendingRecoveryOfferExists,
    /// The exact pending recovery offer was absent.
    PendingRecoveryOfferMissing,
    /// A retired, consumed, or otherwise reused offer claim was observed.
    RecoveryOfferReplay,
    /// Opaque recovery-catalog metadata lacked live/tombstone or nonce coupling.
    InvalidRecoveryCatalog,
    /// A pinned contact history violated its generation/digest compare-and-swap.
    InvalidPinnedContactHistory,
    /// Store locator was the all-zero sentinel.
    InvalidStoreLocator,
    /// SQLCipher/Secret Service/anchor backend is unavailable or locked.
    SecureBackendUnavailable,
}

impl RepositoryError {
    /// Stable non-sensitive diagnostic code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidWriterEpoch => "secure_repository.invalid_writer_epoch",
            Self::InvalidStoreTip => "secure_repository.invalid_store_tip",
            Self::InvalidStateHandle => "secure_repository.invalid_state_handle",
            Self::InvalidAttemptNonce => "secure_repository.invalid_attempt_nonce",
            Self::InvalidStateAeadNonce => "secure_repository.invalid_state_aead_nonce",
            Self::InvalidAckClaim => "secure_repository.invalid_ack_claim",
            Self::InvalidGeneration => "secure_repository.invalid_generation",
            Self::GenerationExhausted => "secure_repository.generation_exhausted",
            Self::InvalidProfile => "secure_repository.invalid_profile",
            Self::InvalidSealedStateSize => "secure_repository.invalid_sealed_state_size",
            Self::InvalidStateAdvance => "secure_repository.invalid_state_advance",
            Self::InvalidTransactionSize => "secure_repository.invalid_transaction_size",
            Self::InvalidTransactionEncoding => "secure_repository.invalid_transaction_encoding",
            Self::InvalidSnapshotEncoding => "secure_repository.invalid_snapshot_encoding",
            Self::StoreTipNotAdvanced => "secure_repository.store_tip_not_advanced",
            Self::StaleWriterEpoch => "secure_repository.stale_writer_epoch",
            Self::StaleGeneration => "secure_repository.stale_generation",
            Self::ForkOrRollback => "secure_repository.fork_or_rollback",
            Self::CapacityExceeded => "secure_repository.capacity_exceeded",
            Self::OperationCollision => "secure_repository.operation_collision",
            Self::ReplayDetected => "secure_repository.replay_detected",
            Self::InvalidEventCommit => "secure_repository.invalid_event_commit",
            Self::InvalidIncomingCommit => "secure_repository.invalid_incoming_commit",
            Self::PrekeyAlreadyConsumed => "secure_repository.prekey_already_consumed",
            Self::StateAeadNonceReuse => "secure_repository.state_aead_nonce_reuse",
            Self::StaleRatchetState => "secure_repository.stale_ratchet_state",
            Self::InvalidAttempt => "secure_repository.invalid_attempt",
            Self::NonceReuse => "secure_repository.nonce_reuse",
            Self::MissingOutboxIntent => "secure_repository.missing_outbox_intent",
            Self::MissingAttempt => "secure_repository.missing_attempt",
            Self::InvalidAttemptTransition => "secure_repository.invalid_attempt_transition",
            Self::InvalidCarrierJournal => "secure_repository.invalid_carrier_journal",
            Self::InvalidFileExportIntent => "secure_repository.invalid_file_export_intent",
            Self::InvalidRouteState => "secure_repository.invalid_route_state",
            Self::InvalidContactConfirmation => "secure_repository.invalid_contact_confirmation",
            Self::RecoveryImportReplay => "secure_repository.recovery_import_replay",
            Self::RecoveryExportReplay => "secure_repository.recovery_export_replay",
            Self::ResurrectionRejected => "secure_repository.resurrection_rejected",
            Self::TombstoneTargetMismatch => "secure_repository.tombstone_target_mismatch",
            Self::MissingContent => "secure_repository.missing_content",
            Self::MissingTombstone => "secure_repository.missing_tombstone",
            Self::InvalidDeletionTransition => "secure_repository.invalid_deletion_transition",
            Self::InvalidIdentityState => "secure_repository.invalid_identity_state",
            Self::InvalidIdentityTransition => "secure_repository.invalid_identity_transition",
            Self::IdentityStateMissing => "secure_repository.identity_state_missing",
            Self::IdentityAlreadyInstalled => "secure_repository.identity_already_installed",
            Self::InvalidIdentityHistoryState => "secure_repository.invalid_identity_history_state",
            Self::InvalidRecoveryExport => "secure_repository.invalid_recovery_export",
            Self::InvalidRecoveryImport => "secure_repository.invalid_recovery_import",
            Self::InvalidRecoveryOffer => "secure_repository.invalid_recovery_offer",
            Self::PendingRecoveryOfferExists => "secure_repository.pending_recovery_offer_exists",
            Self::PendingRecoveryOfferMissing => "secure_repository.pending_recovery_offer_missing",
            Self::RecoveryOfferReplay => "secure_repository.recovery_offer_replay",
            Self::InvalidRecoveryCatalog => "secure_repository.invalid_recovery_catalog",
            Self::InvalidPinnedContactHistory => "secure_repository.invalid_pinned_contact_history",
            Self::InvalidStoreLocator => "secure_repository.invalid_store_locator",
            Self::SecureBackendUnavailable => "secure_repository.secure_backend_unavailable",
        }
    }
}

impl Display for RepositoryError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for RepositoryError {}

/// Converts carrier reconciliation into the repository's explicit attempt state.
#[must_use]
pub const fn attempt_state_from_reconciliation(result: Reconciliation) -> AttemptState {
    match result {
        Reconciliation::Unknown | Reconciliation::Pending => AttemptState::Ambiguous,
        Reconciliation::Accepted(receipt) => AttemptState::CarrierAccepted(receipt),
        Reconciliation::Stored(receipt) => AttemptState::CarrierStored(receipt),
        Reconciliation::Irreversible(receipt) => AttemptState::Irreversible(receipt),
        Reconciliation::Rejected => AttemptState::Rejected,
        Reconciliation::Expired => AttemptState::Expired,
        Reconciliation::Cancelled => AttemptState::Cancelled,
        Reconciliation::CancellationTooLate => AttemptState::CancellationTooLate,
    }
}

const _: () = assert!(MAX_WHOLE_WIRE_BYTES_V1 <= MAX_SEALED_STATE_BYTES);

#[cfg(test)]
mod transaction_staging_tests;

#[cfg(test)]
mod tests {
    mod record_absence_tests {
        include!("record_absence_tests.rs");
    }

    use super::*;
    use wobbegong_carrier_api::{
        CarrierEvidence, ExactCiphertext, Expiry, Lane, OpaqueReceiptId, OpaqueRouteHandle,
    };
    use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

    fn handle(byte: u8) -> OpaqueStateHandle {
        OpaqueStateHandle::from_opaque_bytes([byte; 32]).expect("handle")
    }

    fn sealed(byte: u8) -> SealedState {
        SealedState::from_sealed_bytes(&[byte; 32]).expect("sealed")
    }

    fn sealed_len(byte: u8, length: usize) -> SealedState {
        SealedState::from_sealed_bytes(&vec![byte; length]).expect("bounded sealed state")
    }

    fn state_nonce(byte: u8) -> StateAeadNonce {
        StateAeadNonce::from_opaque_bytes([byte; 12]).expect("state nonce")
    }

    fn identity_state(
        generation: u64,
        digest: u8,
        predecessor: Option<OpaqueStateHandle>,
        manifest_nonce: u8,
        secrets_nonce: u8,
        secrets: u8,
    ) -> IdentityStateRecord {
        IdentityStateRecord::new(
            handle(200),
            handle(201),
            generation,
            handle(digest),
            predecessor,
            sealed(digest.wrapping_add(1)),
            sealed(secrets),
            state_nonce(manifest_nonce),
            state_nonce(secrets_nonce),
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
            state_nonce(history_nonce),
        )
        .unwrap()
    }

    #[test]
    fn initialization_shape_is_exact_but_not_a_crypto_or_commit_receipt() {
        let model = model();
        let identity = identity_state(1, 31, None, 32, 33, 34);
        let history = identity_history(&identity, 35, 36);
        let claims =
            [32, 33, 36, 37].map(|n| RepositoryMutation::ClaimStateAeadNonce(state_nonce(n)));
        let installation = RepositoryMutation::InitializeIdentityWithHistory { identity, history };
        let mut mutations = claims.to_vec();
        mutations.push(installation.clone());
        let candidate = transaction(&model, 9, mutations.clone());
        assert!(candidate.is_identity_initialization_v1());
        // Dummy sealed bytes and a caller-chosen noncanonical tip are accepted
        // by this classifier only; it is deliberately not transaction approval.
        assert!(encode_transaction_v1(model.profile(), &candidate).is_err());
        for index in 0..mutations.len() {
            let mut missing = mutations.clone();
            missing.remove(index);
            assert!(!transaction(&model, 9, missing).is_identity_initialization_v1());
        }
        let mut extra = mutations.clone();
        extra.push(RepositoryMutation::ClaimStateAeadNonce(state_nonce(38)));
        assert!(!transaction(&model, 9, extra).is_identity_initialization_v1());
        for index in 0..4 {
            let mut reordered = mutations.clone();
            reordered.swap(index, 4);
            assert!(!transaction(&model, 9, reordered).is_identity_initialization_v1());
        }
    }

    fn pending_offer(
        repository: &RepositoryContractModel,
        claim: u8,
        recipient_key: u8,
        challenge: u8,
        secrets_nonce: u8,
        wrapped_nonce: u8,
    ) -> PendingRecoveryOfferRecord {
        let recipient_key = [recipient_key; 32];
        let challenge = [challenge; 32];
        PendingRecoveryOfferRecord::new(
            handle(claim),
            recipient_key,
            challenge,
            recovery_target_store_commitment(repository.anchor(), recipient_key, challenge)
                .unwrap(),
            10_000,
            sealed(claim.wrapping_add(1)),
            sealed(claim.wrapping_add(2)),
            state_nonce(secrets_nonce),
            state_nonce(wrapped_nonce),
        )
        .unwrap()
    }

    fn operation(byte: u8) -> DurableOperationId {
        DurableOperationId::from_opaque_bytes([byte; 32]).expect("operation")
    }

    fn submission(byte: u8, ciphertext: u8) -> SealedSubmission {
        let route = [byte.wrapping_add(1); 32];
        let canonical = encode_v1(
            &CarrierEnvelopeV1::new(
                WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                Lane::Standard,
                10_000,
                route,
                vec![ciphertext; 32],
            )
            .expect("wire envelope"),
        )
        .expect("canonical encoding")
        .into_bytes();
        SealedSubmission::new(
            operation(byte),
            OpaqueRouteHandle::from_opaque_bytes(route).expect("route"),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(10_000).expect("expiry"),
            ExactCiphertext::from_canonical_bytes(&canonical).expect("canonical ciphertext"),
        )
        .expect("matching visible fields")
    }

    fn model() -> RepositoryContractModel {
        RepositoryContractModel::new(
            RepositoryProfile::new(1, 1).expect("profile"),
            StoreGeneration::new(1).expect("generation"),
            WriterEpoch::from_opaque_bytes([2; 16]).expect("writer"),
            AuthenticatedStoreTip::from_opaque_bytes([3; 32]).expect("tip"),
        )
    }

    fn transaction(
        model: &RepositoryContractModel,
        tip: u8,
        mutations: Vec<RepositoryMutation>,
    ) -> RepositoryTransaction {
        RepositoryTransaction::new(
            model.generation,
            model.writer_epoch,
            model.store_tip,
            AuthenticatedStoreTip::from_opaque_bytes([tip; 32]).expect("tip"),
            mutations,
        )
        .expect("transaction")
    }

    #[test]
    fn ratchet_inventory_is_sorted_exact_and_survives_snapshot_without_mutation() {
        let mut repository = model();
        assert_eq!(repository.ratchet_handles().len(), 0);
        for (ordinal, byte) in [43, 41, 42].into_iter().enumerate() {
            let nonce = state_nonce(byte);
            let prekey = handle(byte + 20);
            let advance =
                RatchetAdvance::new_coupled(handle(byte), 0, 1, sealed(byte), nonce, Some(prekey))
                    .unwrap();
            repository
                .transact(transaction(
                    &repository,
                    u8::try_from(ordinal).unwrap() + 51,
                    vec![
                        RepositoryMutation::AdvanceRatchet(advance),
                        RepositoryMutation::ConsumePrekey(prekey),
                        RepositoryMutation::ClaimStateAeadNonce(nonce),
                    ],
                ))
                .unwrap();
        }
        let snapshot = encode_snapshot_v1(&repository).unwrap();
        let mut inventory = repository.ratchet_handles();
        assert_eq!(inventory.len(), 3);
        assert_eq!(inventory.next(), Some(handle(41)));
        assert_eq!(inventory.len(), 2);
        assert_eq!(inventory.collect::<Vec<_>>(), [handle(42), handle(43)]);
        assert_eq!(
            encode_snapshot_v1(&repository).unwrap().as_bytes(),
            snapshot.as_bytes()
        );
        let reopened = decode_snapshot_v1(snapshot.as_bytes(), repository.profile()).unwrap();
        assert_eq!(
            reopened.ratchet_handles().collect::<Vec<_>>(),
            [handle(41), handle(42), handle(43)]
        );
        let nonce = state_nonce(81);
        let advance =
            RatchetAdvance::new_coupled(handle(42), 1, 2, sealed(82), nonce, None).unwrap();
        repository
            .transact(transaction(
                &repository,
                83,
                vec![
                    RepositoryMutation::AdvanceRatchet(advance),
                    RepositoryMutation::ClaimStateAeadNonce(nonce),
                ],
            ))
            .unwrap();
        assert_eq!(
            repository.ratchet_handles().collect::<Vec<_>>(),
            [handle(41), handle(42), handle(43)]
        );
        assert_eq!(repository.ratchet_version(handle(42)), Some(2));
    }

    #[test]
    fn generation_cas_fences_stale_writer_and_is_atomic() {
        let mut repository = model();
        let stale = transaction(
            &repository,
            4,
            vec![RepositoryMutation::ClaimReplay(handle(1))],
        );
        repository
            .transact(transaction(
                &repository,
                5,
                vec![RepositoryMutation::ClaimReplay(handle(2))],
            ))
            .expect("first commit");
        assert_eq!(
            repository.transact(stale),
            Err(RepositoryError::StaleGeneration)
        );

        let before = repository.anchor();
        let failing = transaction(
            &repository,
            6,
            vec![
                RepositoryMutation::ClaimReplay(handle(3)),
                RepositoryMutation::ClaimReplay(handle(2)),
            ],
        );
        assert_eq!(
            repository.transact(failing),
            Err(RepositoryError::ReplayDetected)
        );
        assert_eq!(repository.anchor(), before);
        // First mutation of the failed transaction was not retained.
        repository
            .transact(transaction(
                &repository,
                7,
                vec![RepositoryMutation::ClaimReplay(handle(3))],
            ))
            .expect("atomic rollback");
    }

    #[test]
    fn copied_store_is_fenced_by_authenticated_anchor() {
        let original = model();
        let mut fork = original.clone();
        fork.transact(transaction(
            &fork,
            8,
            vec![RepositoryMutation::ClaimReplay(handle(4))],
        ))
        .expect("fork commit");
        assert_eq!(
            original.verify_anchor(fork.anchor()),
            Err(RepositoryError::ForkOrRollback)
        );
    }

    #[test]
    fn replay_and_prekey_consumption_are_one_time() {
        let mut repository = model();
        let state_nonce = StateAeadNonce::from_opaque_bytes([9; 12]).expect("nonce");
        repository
            .transact(transaction(
                &repository,
                4,
                vec![
                    RepositoryMutation::ClaimReplay(handle(1)),
                    RepositoryMutation::ConsumePrekey(handle(2)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce),
                ],
            ))
            .expect("claims");
        assert_eq!(
            repository.transact(transaction(
                &repository,
                5,
                vec![RepositoryMutation::ClaimReplay(handle(1))],
            )),
            Err(RepositoryError::ReplayDetected)
        );
        assert_eq!(
            repository.transact(transaction(
                &repository,
                6,
                vec![RepositoryMutation::ConsumePrekey(handle(2))],
            )),
            Err(RepositoryError::PrekeyAlreadyConsumed)
        );
        assert_eq!(
            repository.transact(transaction(
                &repository,
                7,
                vec![RepositoryMutation::ClaimStateAeadNonce(state_nonce)],
            )),
            Err(RepositoryError::StateAeadNonceReuse)
        );
        assert!(repository.has_prekey_claim(handle(2)));
        assert!(repository.has_state_aead_nonce(state_nonce));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn event_commit_result_is_atomic_exact_and_recoverable() {
        let mut repository = model();
        let claim = handle(21);
        let content_handle = handle(22);
        let exact = submission(23, 24);
        let operation_id = exact.durable_operation_id();
        let intent = EventCommitIntent::new(claim, content_handle, [25; 32], vec![operation_id])
            .expect("bounded event intent");
        let commit = repository
            .transact(transaction(
                &repository,
                26,
                vec![
                    RepositoryMutation::ClaimReplay(claim),
                    RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                        content_handle,
                        SealedState::from_sealed_bytes(&[27]).unwrap(),
                        SealedState::from_sealed_bytes(&[28]).unwrap(),
                    )),
                    RepositoryMutation::PutOutboxIntent(OutboxIntent::new(exact.clone(), 1)),
                    RepositoryMutation::PutDeliveryAttempt(
                        DeliveryAttempt::new(
                            operation_id,
                            1,
                            AttemptNonce::from_opaque_bytes([29; 12]).unwrap(),
                            exact.clone(),
                        )
                        .unwrap(),
                    ),
                    RepositoryMutation::RecordEventCommit(intent),
                ],
            ))
            .expect("one coupled event commit");
        let retained = repository
            .event_commit(claim)
            .expect("retained event result");
        assert_eq!(retained.contract_commit(), commit);
        assert_eq!(retained.content_handle(), content_handle);
        assert!(retained.matches_request_digest([25; 32]));
        assert!(!retained.matches_request_digest([26; 32]));
        assert_eq!(retained.operation_ids(), &[operation_id]);
        assert_eq!(repository.exact_attempt(operation_id, 1), Some(&exact));
        assert!(!format!("{retained:?}").contains(&"25".repeat(32)));

        let mut malformed = model();
        let before = malformed.anchor();
        let invalid =
            EventCommitIntent::new(claim, content_handle, [30; 32], vec![operation_id]).unwrap();
        assert_eq!(
            malformed.transact(transaction(
                &malformed,
                31,
                vec![
                    RepositoryMutation::ClaimReplay(claim),
                    RepositoryMutation::RecordEventCommit(invalid),
                ],
            )),
            Err(RepositoryError::InvalidEventCommit)
        );
        assert_eq!(malformed.anchor(), before);
        assert!(malformed.event_commit(claim).is_none());

        let before = repository.anchor();
        let new_claim = handle(32);
        let new_content = handle(33);
        let stale_operations =
            EventCommitIntent::new(new_claim, new_content, [34; 32], vec![operation_id]).unwrap();
        assert_eq!(
            repository.transact(transaction(
                &repository,
                35,
                vec![
                    RepositoryMutation::ClaimReplay(new_claim),
                    RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                        new_content,
                        SealedState::from_sealed_bytes(&[36]).unwrap(),
                        SealedState::from_sealed_bytes(&[37]).unwrap(),
                    )),
                    RepositoryMutation::RecordEventCommit(stale_operations),
                ],
            )),
            Err(RepositoryError::InvalidEventCommit)
        );
        assert_eq!(repository.anchor(), before);

        let rebound_claim = handle(38);
        let rebound_content = handle(39);
        let rebound =
            EventCommitIntent::new(rebound_claim, rebound_content, [40; 32], vec![operation_id])
                .unwrap();
        assert_eq!(
            repository.transact(transaction(
                &repository,
                41,
                vec![
                    RepositoryMutation::ClaimReplay(rebound_claim),
                    RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                        rebound_content,
                        SealedState::from_sealed_bytes(&[42]).unwrap(),
                        SealedState::from_sealed_bytes(&[43]).unwrap(),
                    )),
                    RepositoryMutation::PutOutboxIntent(OutboxIntent::new(exact.clone(), 1)),
                    RepositoryMutation::PutDeliveryAttempt(
                        DeliveryAttempt::new(
                            operation_id,
                            1,
                            AttemptNonce::from_opaque_bytes([29; 12]).unwrap(),
                            exact,
                        )
                        .unwrap(),
                    ),
                    RepositoryMutation::RecordEventCommit(rebound),
                ],
            )),
            Err(RepositoryError::InvalidEventCommit)
        );
        assert_eq!(repository.anchor(), before);

        let content_reuse_outer = submission(66, 67);
        let content_reuse_operation = content_reuse_outer.durable_operation_id();
        let content_reuse_claim = handle(68);
        let content_reuse_intent = EventCommitIntent::new(
            content_reuse_claim,
            content_handle,
            [69; 32],
            vec![content_reuse_operation],
        )
        .unwrap();
        assert_eq!(
            repository.transact(transaction(
                &repository,
                70,
                vec![
                    RepositoryMutation::ClaimReplay(content_reuse_claim),
                    RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                        content_handle,
                        SealedState::from_sealed_bytes(&[27]).unwrap(),
                        SealedState::from_sealed_bytes(&[28]).unwrap(),
                    )),
                    RepositoryMutation::PutOutboxIntent(OutboxIntent::new(
                        content_reuse_outer.clone(),
                        1,
                    )),
                    RepositoryMutation::PutDeliveryAttempt(
                        DeliveryAttempt::new(
                            content_reuse_operation,
                            1,
                            AttemptNonce::from_opaque_bytes([71; 12]).unwrap(),
                            content_reuse_outer,
                        )
                        .unwrap(),
                    ),
                    RepositoryMutation::RecordEventCommit(content_reuse_intent),
                ],
            )),
            Err(RepositoryError::InvalidEventCommit)
        );
        assert_eq!(repository.anchor(), before);

        let mut shared_operation = model();
        let shared_outer = submission(44, 45);
        let shared_operation_id = shared_outer.durable_operation_id();
        let first_claim = handle(46);
        let second_claim = handle(47);
        let first_content = handle(48);
        let second_content = handle(49);
        let first_intent = EventCommitIntent::new(
            first_claim,
            first_content,
            [50; 32],
            vec![shared_operation_id],
        )
        .unwrap();
        let second_intent = EventCommitIntent::new(
            second_claim,
            second_content,
            [51; 32],
            vec![shared_operation_id],
        )
        .unwrap();
        let shared_before = shared_operation.anchor();
        assert_eq!(
            shared_operation.transact(transaction(
                &shared_operation,
                52,
                vec![
                    RepositoryMutation::ClaimReplay(first_claim),
                    RepositoryMutation::ClaimReplay(second_claim),
                    RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                        first_content,
                        SealedState::from_sealed_bytes(&[53]).unwrap(),
                        SealedState::from_sealed_bytes(&[54]).unwrap(),
                    )),
                    RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                        second_content,
                        SealedState::from_sealed_bytes(&[55]).unwrap(),
                        SealedState::from_sealed_bytes(&[56]).unwrap(),
                    )),
                    RepositoryMutation::PutOutboxIntent(
                        OutboxIntent::new(shared_outer.clone(), 1,)
                    ),
                    RepositoryMutation::PutDeliveryAttempt(
                        DeliveryAttempt::new(
                            shared_operation_id,
                            1,
                            AttemptNonce::from_opaque_bytes([57; 12]).unwrap(),
                            shared_outer,
                        )
                        .unwrap(),
                    ),
                    RepositoryMutation::RecordEventCommit(first_intent),
                    RepositoryMutation::RecordEventCommit(second_intent),
                ],
            )),
            Err(RepositoryError::InvalidEventCommit)
        );
        assert_eq!(shared_operation.anchor(), shared_before);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ratchet_claim_coupling_is_transactional_and_tracks_latest_nonce() {
        let mut repository = model();
        let ratchet = handle(41);
        let prekey = handle(42);
        let first_nonce = StateAeadNonce::from_opaque_bytes([43; 12]).unwrap();
        let first = RatchetAdvance::new_coupled(
            ratchet,
            0,
            1,
            SealedState::from_sealed_bytes(&[44]).unwrap(),
            first_nonce,
            Some(prekey),
        )
        .unwrap();
        let before = repository.anchor();
        assert_eq!(
            repository.transact(transaction(
                &repository,
                45,
                vec![RepositoryMutation::AdvanceRatchet(first.clone())],
            )),
            Err(RepositoryError::InvalidStateAdvance)
        );
        assert_eq!(repository.anchor(), before);

        repository
            .transact(transaction(
                &repository,
                46,
                vec![
                    RepositoryMutation::AdvanceRatchet(first),
                    RepositoryMutation::ConsumePrekey(prekey),
                    RepositoryMutation::ClaimStateAeadNonce(first_nonce),
                ],
            ))
            .unwrap();
        assert!(repository.ratchet_claims_coupled(ratchet, prekey, first_nonce));

        let second_nonce = StateAeadNonce::from_opaque_bytes([47; 12]).unwrap();
        let second = RatchetAdvance::new_coupled(
            ratchet,
            1,
            2,
            SealedState::from_sealed_bytes(&[48]).unwrap(),
            second_nonce,
            None,
        )
        .unwrap();
        repository
            .transact(transaction(
                &repository,
                49,
                vec![
                    RepositoryMutation::AdvanceRatchet(second),
                    RepositoryMutation::ClaimStateAeadNonce(second_nonce),
                ],
            ))
            .unwrap();
        assert!(!repository.ratchet_claims_coupled(ratchet, prekey, first_nonce));
        assert!(repository.ratchet_claims_coupled(ratchet, prekey, second_nonce));

        let mut nonce_reuse = model();
        let shared_nonce = StateAeadNonce::from_opaque_bytes([50; 12]).unwrap();
        let first_prekey = handle(51);
        let second_prekey = handle(52);
        let first_advance = RatchetAdvance::new_coupled(
            handle(53),
            0,
            1,
            SealedState::from_sealed_bytes(&[54]).unwrap(),
            shared_nonce,
            Some(first_prekey),
        )
        .unwrap();
        let second_advance = RatchetAdvance::new_coupled(
            handle(55),
            0,
            1,
            SealedState::from_sealed_bytes(&[56]).unwrap(),
            shared_nonce,
            Some(second_prekey),
        )
        .unwrap();
        let nonce_before = nonce_reuse.anchor();
        assert_eq!(
            nonce_reuse.transact(transaction(
                &nonce_reuse,
                57,
                vec![
                    RepositoryMutation::AdvanceRatchet(first_advance),
                    RepositoryMutation::AdvanceRatchet(second_advance),
                    RepositoryMutation::ConsumePrekey(first_prekey),
                    RepositoryMutation::ConsumePrekey(second_prekey),
                    RepositoryMutation::ClaimStateAeadNonce(shared_nonce),
                ],
            )),
            Err(RepositoryError::InvalidStateAdvance)
        );
        assert_eq!(nonce_reuse.anchor(), nonce_before);

        let mut prekey_reuse = model();
        let shared_prekey = handle(58);
        let first_state_nonce = StateAeadNonce::from_opaque_bytes([59; 12]).unwrap();
        let second_state_nonce = StateAeadNonce::from_opaque_bytes([60; 12]).unwrap();
        let first_advance = RatchetAdvance::new_coupled(
            handle(61),
            0,
            1,
            SealedState::from_sealed_bytes(&[62]).unwrap(),
            first_state_nonce,
            Some(shared_prekey),
        )
        .unwrap();
        let second_advance = RatchetAdvance::new_coupled(
            handle(63),
            0,
            1,
            SealedState::from_sealed_bytes(&[64]).unwrap(),
            second_state_nonce,
            Some(shared_prekey),
        )
        .unwrap();
        let prekey_before = prekey_reuse.anchor();
        assert_eq!(
            prekey_reuse.transact(transaction(
                &prekey_reuse,
                65,
                vec![
                    RepositoryMutation::AdvanceRatchet(first_advance),
                    RepositoryMutation::AdvanceRatchet(second_advance),
                    RepositoryMutation::ConsumePrekey(shared_prekey),
                    RepositoryMutation::ClaimStateAeadNonce(first_state_nonce),
                    RepositoryMutation::ClaimStateAeadNonce(second_state_nonce),
                ],
            )),
            Err(RepositoryError::InvalidStateAdvance)
        );
        assert_eq!(prekey_reuse.anchor(), prekey_before);
    }

    #[test]
    fn exact_attempt_is_retained_and_nonce_reuse_fails_atomically() {
        let mut repository = model();
        let first = submission(1, 9);
        let intent = OutboxIntent::new(first.clone(), 2);
        let attempt = DeliveryAttempt::new(
            operation(1),
            1,
            AttemptNonce::from_opaque_bytes([7; 12]).expect("nonce"),
            first.clone(),
        )
        .expect("attempt");
        repository
            .transact(transaction(
                &repository,
                4,
                vec![
                    RepositoryMutation::PutOutboxIntent(intent),
                    RepositoryMutation::PutDeliveryAttempt(attempt),
                ],
            ))
            .expect("intent and attempt atomic");
        assert_eq!(repository.exact_attempt(operation(1), 1), Some(&first));

        let second_outer = submission(1, 10);
        let reused_nonce = DeliveryAttempt::new(
            operation(1),
            2,
            AttemptNonce::from_opaque_bytes([7; 12]).expect("nonce"),
            second_outer,
        )
        .expect("attempt");
        assert_eq!(
            repository.transact(transaction(
                &repository,
                5,
                vec![RepositoryMutation::PutDeliveryAttempt(reused_nonce)],
            )),
            Err(RepositoryError::NonceReuse)
        );
        assert!(repository.exact_attempt(operation(1), 2).is_none());
    }

    #[test]
    fn ambiguity_must_reconcile_and_cannot_move_backwards() {
        let mut repository = model();
        let outer = submission(1, 1);
        let attempt = DeliveryAttempt::new(
            operation(1),
            1,
            AttemptNonce::from_opaque_bytes([1; 12]).expect("nonce"),
            outer.clone(),
        )
        .expect("attempt");
        repository
            .transact(transaction(
                &repository,
                4,
                vec![
                    RepositoryMutation::PutOutboxIntent(OutboxIntent::new(outer, 1)),
                    RepositoryMutation::PutDeliveryAttempt(attempt),
                    RepositoryMutation::SetAttemptState {
                        operation_id: operation(1),
                        sequence: 1,
                        state: AttemptState::Ambiguous,
                    },
                ],
            ))
            .expect("ambiguous persisted");
        assert_eq!(
            repository.attempt_state(operation(1), 1),
            Some(AttemptState::Ambiguous)
        );
        assert_eq!(
            repository.transact(transaction(
                &repository,
                5,
                vec![RepositoryMutation::SetAttemptState {
                    operation_id: operation(1),
                    sequence: 1,
                    state: AttemptState::IntentPersisted,
                }],
            )),
            Err(RepositoryError::InvalidAttemptTransition)
        );
    }

    #[test]
    fn carrier_receipt_does_not_increment_device_ack_count() {
        let mut repository = model();
        let outer = submission(1, 1);
        let attempt = DeliveryAttempt::new(
            operation(1),
            1,
            AttemptNonce::from_opaque_bytes([1; 12]).expect("nonce"),
            outer.clone(),
        )
        .expect("attempt");
        let receipt = CarrierReceipt::new(
            operation(1),
            OpaqueReceiptId::from_opaque_bytes([2; 32]).expect("receipt"),
            CarrierEvidence::Stored,
        );
        repository
            .transact(transaction(
                &repository,
                4,
                vec![
                    RepositoryMutation::PutOutboxIntent(OutboxIntent::new(outer, 1)),
                    RepositoryMutation::PutDeliveryAttempt(attempt),
                    RepositoryMutation::SetAttemptState {
                        operation_id: operation(1),
                        sequence: 1,
                        state: AttemptState::CarrierStored(receipt),
                    },
                ],
            ))
            .expect("carrier stored");
        assert_eq!(repository.verified_device_ack_count(operation(1)), 0);

        repository
            .transact(transaction(
                &repository,
                5,
                vec![RepositoryMutation::RecordVerifiedDeviceAck {
                    operation_id: operation(1),
                    claim: OpaqueAckClaim::from_opaque_bytes([3; 32]).expect("claim"),
                }],
            ))
            .expect("endpoint ack");
        assert_eq!(repository.verified_device_ack_count(operation(1)), 1);
    }

    #[test]
    fn carrier_receipt_must_match_operation_and_state_evidence() {
        for receipt in [
            CarrierReceipt::new(
                operation(2),
                OpaqueReceiptId::from_opaque_bytes([3; 32]).unwrap(),
                CarrierEvidence::Stored,
            ),
            CarrierReceipt::new(
                operation(1),
                OpaqueReceiptId::from_opaque_bytes([4; 32]).unwrap(),
                CarrierEvidence::Accepted,
            ),
        ] {
            let mut repository = model();
            let outer = submission(1, 1);
            let attempt = DeliveryAttempt::new(
                operation(1),
                1,
                AttemptNonce::from_opaque_bytes([5; 12]).unwrap(),
                outer.clone(),
            )
            .unwrap();
            assert_eq!(
                repository.transact(transaction(
                    &repository,
                    6,
                    vec![
                        RepositoryMutation::PutOutboxIntent(OutboxIntent::new(outer, 1)),
                        RepositoryMutation::PutDeliveryAttempt(attempt),
                        RepositoryMutation::SetAttemptState {
                            operation_id: operation(1),
                            sequence: 1,
                            state: AttemptState::CarrierStored(receipt),
                        },
                    ],
                )),
                Err(RepositoryError::OperationCollision)
            );
            assert!(repository.outbox_intent(operation(1)).is_none());
        }
    }

    #[test]
    fn crypto_erasure_retains_tombstone_and_blocks_resurrection() {
        let mut repository = model();
        let content = EncryptedContentRecord::new(handle(1), sealed(2), sealed(3));
        repository
            .transact(transaction(
                &repository,
                4,
                vec![RepositoryMutation::PutEncryptedContent(content.clone())],
            ))
            .expect("content");
        let tombstone = TombstoneRecord::new(handle(1), sealed(4));
        repository
            .transact(transaction(
                &repository,
                5,
                vec![RepositoryMutation::CryptoEraseOwned {
                    target: handle(1),
                    tombstone,
                }],
            ))
            .expect("erase");
        assert!(!repository.has_content_material(handle(1)));
        assert!(repository.has_tombstone(handle(1)));
        assert_eq!(
            repository.deletion_state(handle(1)),
            Some(DeletionState::LocalErased)
        );
        repository
            .transact(transaction(
                &repository,
                6,
                vec![RepositoryMutation::SetDeletionState {
                    target: handle(1),
                    state: DeletionState::RemoteRequested,
                }],
            ))
            .expect("remote request");
        repository
            .transact(transaction(
                &repository,
                7,
                vec![RepositoryMutation::SetDeletionState {
                    target: handle(1),
                    state: DeletionState::BackendConfirmed,
                }],
            ))
            .expect("backend confirmation");
        assert_eq!(
            repository.transact(transaction(
                &repository,
                8,
                vec![RepositoryMutation::SetDeletionState {
                    target: handle(1),
                    state: DeletionState::LocalErased,
                }],
            )),
            Err(RepositoryError::InvalidDeletionTransition)
        );
        assert_eq!(
            repository.transact(transaction(
                &repository,
                9,
                vec![RepositoryMutation::PutEncryptedContent(content)],
            )),
            Err(RepositoryError::ResurrectionRejected)
        );

        let forged_terminal = TombstoneRecord::from_persisted_parts(
            handle(10),
            sealed(11),
            DeletionState::BackendConfirmed,
        );
        assert_eq!(
            repository.transact(transaction(
                &repository,
                12,
                vec![RepositoryMutation::ImportTombstone(forged_terminal)],
            )),
            Err(RepositoryError::InvalidDeletionTransition)
        );
    }

    #[test]
    fn recovery_claims_are_one_use_and_imported_tombstones_erase_stale_content() {
        let mut repository = model();
        repository
            .transact(transaction(
                &repository,
                4,
                vec![
                    RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                        handle(1),
                        sealed(2),
                        sealed(3),
                    )),
                    RepositoryMutation::RecordRecoveryExport {
                        claim: handle(4),
                        sealed_transfer: sealed(14),
                    },
                    RepositoryMutation::RecordLegacyRecoveryImport(handle(5)),
                    RepositoryMutation::RecordRecoveryImportExact {
                        claim: handle(6),
                        transfer_digest: handle(16),
                    },
                ],
            ))
            .expect("initial recovery state");
        assert!(repository.has_recovery_export(handle(4)));
        assert!(repository.has_recovery_import(handle(5)));
        assert_eq!(
            repository.recovery_import_digest(handle(6)),
            Some(handle(16))
        );

        repository
            .transact(transaction(
                &repository,
                5,
                vec![RepositoryMutation::RecordRecoveryImportExact {
                    claim: handle(6),
                    transfer_digest: handle(16),
                }],
            ))
            .expect("exact recovery import digest is idempotent");

        assert_eq!(
            repository.transact(transaction(
                &repository,
                6,
                vec![RepositoryMutation::RecordRecoveryExport {
                    claim: handle(4),
                    sealed_transfer: sealed(15),
                }],
            )),
            Err(RepositoryError::RecoveryExportReplay)
        );
        assert_eq!(
            repository.transact(transaction(
                &repository,
                7,
                vec![RepositoryMutation::RecordRecoveryImportExact {
                    claim: handle(6),
                    transfer_digest: handle(17),
                }],
            )),
            Err(RepositoryError::RecoveryImportReplay)
        );
        assert_eq!(
            repository.transact(transaction(
                &repository,
                8,
                vec![RepositoryMutation::RecordLegacyRecoveryImport(handle(5))],
            )),
            Err(RepositoryError::RecoveryImportReplay)
        );

        let tombstone = TombstoneRecord::new(handle(1), sealed(8));
        repository
            .transact(transaction(
                &repository,
                9,
                vec![RepositoryMutation::ImportTombstone(tombstone.clone())],
            ))
            .expect("transferred tombstone");
        assert!(!repository.has_content_material(handle(1)));
        assert_eq!(repository.tombstone(handle(1)), Some(&tombstone));

        repository
            .transact(transaction(
                &repository,
                10,
                vec![RepositoryMutation::ImportTombstone(tombstone)],
            ))
            .expect("exact duplicate tombstone is idempotent");
        assert_eq!(
            repository.transact(transaction(
                &repository,
                11,
                vec![RepositoryMutation::PutEncryptedContent(
                    EncryptedContentRecord::new(handle(1), sealed(12), sealed(13)),
                )],
            )),
            Err(RepositoryError::ResurrectionRejected)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn recovery_identity_install_and_advance_are_atomic_and_fail_closed() {
        let mut source = model();
        let genesis = identity_state(1, 202, None, 10, 11, 205);
        source
            .transact(transaction(
                &source,
                40,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(10)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(11)),
                    RepositoryMutation::InitializeIdentityState(genesis.clone()),
                ],
            ))
            .unwrap();
        assert_eq!(source.identity_state(), Some(&genesis));
        assert_eq!(
            RecoveryImportIdentityInstall::new(handle(203), handle(204), genesis.clone()),
            Err(RepositoryError::InvalidIdentityTransition)
        );

        let successor = IdentityStateRecord::new(
            genesis.identity_commitment(),
            genesis.local_device_commitment(),
            2,
            handle(206),
            Some(genesis.manifest_digest()),
            sealed(207),
            sealed(213),
            state_nonce(12),
            state_nonce(13),
        )
        .unwrap();
        let advance = RecoveryExportIdentityAdvance::new(
            handle(208),
            sealed(209),
            genesis.manifest_digest(),
            successor.clone(),
        )
        .unwrap();
        source
            .transact(transaction(
                &source,
                41,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(12)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(13)),
                    RepositoryMutation::CommitRecoveryExportIdentity(advance),
                ],
            ))
            .unwrap();
        assert_eq!(source.identity_state(), Some(&successor));
        assert_eq!(source.recovery_export(handle(208)), Some(&sealed(209)));

        let retained_anchor = source.anchor();
        let retained_state = source.identity_state().cloned();
        let conflicting = RecoveryExportIdentityAdvance::new(
            handle(208),
            sealed(210),
            successor.manifest_digest(),
            IdentityStateRecord::new(
                successor.identity_commitment(),
                successor.local_device_commitment(),
                3,
                handle(211),
                Some(successor.manifest_digest()),
                sealed(212),
                sealed(214),
                state_nonce(14),
                state_nonce(15),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            source.transact(transaction(
                &source,
                42,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(14)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(15)),
                    RepositoryMutation::CommitRecoveryExportIdentity(conflicting),
                ],
            )),
            Err(RepositoryError::RecoveryExportReplay)
        );
        assert_eq!(source.anchor(), retained_anchor);
        assert_eq!(source.identity_state(), retained_state.as_ref());

        let mut target = model();
        let installed = identity_state(2, 220, Some(handle(219)), 20, 21, 223);
        target
            .transact(transaction(
                &target,
                43,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(20)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(21)),
                    RepositoryMutation::CommitRecoveryImportIdentity(
                        RecoveryImportIdentityInstall::new(
                            handle(224),
                            handle(225),
                            installed.clone(),
                        )
                        .unwrap(),
                    ),
                ],
            ))
            .unwrap();
        assert_eq!(target.identity_state(), Some(&installed));
        assert_eq!(
            target.recovery_import_digest(handle(224)),
            Some(handle(225))
        );
        assert!(!format!("{installed:?}").contains(&"223".repeat(8)));
    }

    #[test]
    fn identity_and_ratchet_nonce_consumers_cannot_share_one_claim() {
        let mut repository = model();
        let retained_anchor = repository.anchor();
        let shared_nonce = state_nonce(30);
        let secrets_nonce = state_nonce(31);
        let prekey = handle(232);
        let ratchet =
            RatchetAdvance::new_coupled(handle(233), 0, 1, sealed(234), shared_nonce, Some(prekey))
                .unwrap();
        let identity = identity_state(1, 235, None, 30, 31, 238);
        let transaction = transaction(
            &repository,
            44,
            vec![
                RepositoryMutation::ConsumePrekey(prekey),
                RepositoryMutation::ClaimStateAeadNonce(shared_nonce),
                RepositoryMutation::ClaimStateAeadNonce(secrets_nonce),
                RepositoryMutation::AdvanceRatchet(ratchet),
                RepositoryMutation::InitializeIdentityState(identity),
            ],
        );
        assert_eq!(
            repository.transact(transaction),
            Err(RepositoryError::InvalidIdentityState)
        );
        assert_eq!(repository.anchor(), retained_anchor);
        assert!(repository.identity_state().is_none());
        assert_eq!(repository.ratchet_version(handle(233)), None);
    }

    #[test]
    fn recovery_history_constructors_commitment_and_debug_are_bounded() {
        let repository = model();
        let anchor = repository.anchor();
        assert_eq!(
            IdentityHistoryStateRecord::new(
                handle(1),
                0,
                handle(2),
                handle(3),
                sealed(4),
                state_nonce(5),
            ),
            Err(RepositoryError::InvalidIdentityHistoryState)
        );
        assert!(matches!(
            PendingRecoveryOfferRecord::new(
                handle(6),
                [7; 32],
                [7; 32],
                handle(8),
                1,
                sealed(9),
                sealed(10),
                state_nonce(11),
                state_nonce(12),
            ),
            Err(RepositoryError::InvalidRecoveryOffer)
        ));
        let account_only = RecoveryImportHistoryResult::new(handle(13), handle(14), 0, 0).unwrap();
        assert_eq!(account_only.imported_live_items(), 0);
        assert_eq!(account_only.imported_tombstones(), 0);
        assert_eq!(
            RecoveryImportHistoryResult::new(handle(13), handle(14), 96, 1),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        assert_eq!(
            PinnedContactHistoryRecord::new(
                handle(15),
                0,
                handle(16),
                handle(17),
                sealed(18),
                state_nonce(19),
            ),
            Err(RepositoryError::InvalidPinnedContactHistory)
        );

        let first = recovery_target_store_commitment(anchor, [20; 32], [21; 32]).unwrap();
        let other_writer = StoreAnchor::new(
            anchor.generation(),
            WriterEpoch::from_opaque_bytes([22; 16]).unwrap(),
            anchor.tip(),
        );
        assert_ne!(
            first,
            recovery_target_store_commitment(other_writer, [20; 32], [21; 32]).unwrap()
        );
        assert_eq!(
            recovery_target_store_commitment(anchor, [0; 32], [21; 32]),
            Err(RepositoryError::InvalidRecoveryOffer)
        );

        let offer = pending_offer(&repository, 23, 24, 25, 26, 27);
        let rendered = format!("{offer:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains(&"24".repeat(16)));
        let result = RecoveryImportHistoryResult::new(handle(28), handle(29), 1, 2).unwrap();
        assert!(!format!("{result:?}").contains(&"28".repeat(16)));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn recovery_import_batch_enforces_exact_aggregate_byte_bound() {
        assert!(
            RecoveryImportBatch::new(Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new())
                .is_ok()
        );
        assert_eq!(
            RecoveryImportBatch::new(
                vec![EncryptedContentRecord::new(
                    handle(60),
                    sealed(61),
                    sealed(62),
                )],
                Vec::new(),
                Vec::new(),
                Vec::new(),
                vec![state_nonce(59)],
            ),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        assert_eq!(
            RecoveryImportBatch::new(
                vec![EncryptedContentRecord::new(
                    handle(75),
                    sealed(76),
                    sealed(77),
                )],
                Vec::new(),
                vec![RecoveryCatalogRecord::new(
                    handle(75),
                    sealed(78),
                    state_nonce(79),
                )],
                Vec::new(),
                Vec::new(),
            ),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        assert_eq!(
            RecoveryImportBatch::new(
                vec![EncryptedContentRecord::new(
                    handle(80),
                    sealed(81),
                    sealed(82),
                )],
                vec![TombstoneRecord::new(handle(83), sealed(84))],
                vec![
                    RecoveryCatalogRecord::new(handle(80), sealed(85), state_nonce(86)),
                    RecoveryCatalogRecord::new(handle(83), sealed(87), state_nonce(88)),
                ],
                Vec::new(),
                vec![state_nonce(89), state_nonce(89)],
            ),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        assert_eq!(
            RecoveryImportBatch::new(
                vec![EncryptedContentRecord::new(
                    handle(90),
                    sealed(91),
                    sealed(92),
                )],
                Vec::new(),
                vec![RecoveryCatalogRecord::new(
                    handle(90),
                    sealed(93),
                    state_nonce(94),
                )],
                Vec::new(),
                vec![state_nonce(94)],
            ),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        assert_eq!(
            RecoveryImportBatch::new(
                vec![EncryptedContentRecord::new(
                    handle(63),
                    sealed(64),
                    sealed(65),
                )],
                vec![TombstoneRecord::new(handle(63), sealed(66))],
                vec![RecoveryCatalogRecord::new(
                    handle(63),
                    sealed(67),
                    state_nonce(68),
                )],
                Vec::new(),
                vec![state_nonce(69), state_nonce(70)],
            ),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        assert_eq!(
            RecoveryImportBatch::new(
                vec![EncryptedContentRecord::new(
                    handle(50),
                    sealed(51),
                    sealed(52),
                )],
                Vec::new(),
                vec![RecoveryCatalogRecord::new(
                    handle(50),
                    sealed(53),
                    state_nonce(54),
                )],
                vec![
                    PinnedContactHistoryRecord::new(
                        handle(55),
                        1,
                        handle(56),
                        handle(57),
                        sealed(58),
                        state_nonce(54),
                    )
                    .unwrap(),
                ],
                vec![state_nonce(49)],
            ),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        let local = identity_state(2, 59, Some(handle(58)), 60, 61, 62);
        let local_history = identity_history(&local, 63, 64);
        let identity_nonce_overlap = RecoveryImportBatch::new(
            vec![EncryptedContentRecord::new(
                handle(64),
                sealed(65),
                sealed(66),
            )],
            Vec::new(),
            vec![RecoveryCatalogRecord::new(
                handle(64),
                sealed(67),
                state_nonce(68),
            )],
            Vec::new(),
            vec![local.manifest_nonce()],
        )
        .unwrap();
        assert_eq!(
            RecoveryImportHistoryInstall::new(
                handle(69),
                handle(70),
                handle(71),
                local.clone(),
                local_history.clone(),
                identity_nonce_overlap,
            ),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        let self_pinned_batch = RecoveryImportBatch::new(
            vec![EncryptedContentRecord::new(
                handle(65),
                sealed(66),
                sealed(67),
            )],
            Vec::new(),
            vec![RecoveryCatalogRecord::new(
                handle(65),
                sealed(68),
                state_nonce(69),
            )],
            vec![
                PinnedContactHistoryRecord::new(
                    local.identity_commitment(),
                    1,
                    handle(70),
                    handle(71),
                    sealed(72),
                    state_nonce(73),
                )
                .unwrap(),
            ],
            vec![state_nonce(74)],
        )
        .unwrap();
        assert!(matches!(
            RecoveryImportHistoryInstall::new(
                handle(74),
                handle(75),
                handle(76),
                local,
                local_history,
                self_pinned_batch,
            ),
            Err(RepositoryError::InvalidRecoveryImport)
        ));
        let canonical = RecoveryImportBatch::new(
            vec![
                EncryptedContentRecord::new(handle(202), sealed(1), sealed(2)),
                EncryptedContentRecord::new(handle(201), sealed(3), sealed(4)),
            ],
            vec![
                TombstoneRecord::new(handle(204), sealed(5)),
                TombstoneRecord::new(handle(203), sealed(6)),
            ],
            vec![
                RecoveryCatalogRecord::new(handle(204), sealed(7), state_nonce(7)),
                RecoveryCatalogRecord::new(handle(201), sealed(8), state_nonce(8)),
                RecoveryCatalogRecord::new(handle(203), sealed(9), state_nonce(9)),
                RecoveryCatalogRecord::new(handle(202), sealed(10), state_nonce(10)),
            ],
            Vec::new(),
            vec![
                state_nonce(11),
                state_nonce(12),
                state_nonce(13),
                state_nonce(14),
            ],
        )
        .unwrap();
        assert_eq!(
            canonical
                .live_content()
                .iter()
                .map(EncryptedContentRecord::handle)
                .collect::<Vec<_>>(),
            vec![handle(201), handle(202)]
        );
        assert_eq!(
            canonical.live_wrapping_nonces(),
            &[state_nonce(12), state_nonce(11)]
        );
        assert_eq!(
            canonical
                .tombstones()
                .iter()
                .map(TombstoneRecord::target)
                .collect::<Vec<_>>(),
            vec![handle(203), handle(204)]
        );
        assert_eq!(
            canonical.tombstone_nonces(),
            &[state_nonce(14), state_nonce(13)]
        );
        assert_eq!(canonical.object_state_nonces().len(), 4);
        assert!(!format!("{canonical:?}").contains(&"0b".repeat(12)));
        let fixed_overhead = 20 + (2 * 40) + (2 * 48) + (2 * 12);
        let three_maximum_values = 3 * MAX_SEALED_STATE_BYTES;
        let final_wrapped_len = MAX_RECOVERY_IMPORT_BATCH_BYTES
            .checked_sub(fixed_overhead + three_maximum_values + 2)
            .unwrap();
        let build = |final_length| {
            RecoveryImportBatch::new(
                vec![
                    EncryptedContentRecord::new(
                        handle(70),
                        sealed_len(1, MAX_SEALED_STATE_BYTES),
                        sealed_len(2, MAX_SEALED_STATE_BYTES),
                    ),
                    EncryptedContentRecord::new(
                        handle(71),
                        sealed_len(3, MAX_SEALED_STATE_BYTES),
                        sealed_len(4, final_length),
                    ),
                ],
                Vec::new(),
                vec![
                    RecoveryCatalogRecord::new(handle(70), sealed_len(5, 1), state_nonce(6)),
                    RecoveryCatalogRecord::new(handle(71), sealed_len(7, 1), state_nonce(8)),
                ],
                Vec::new(),
                vec![state_nonce(9), state_nonce(10)],
            )
        };
        let exact = build(final_wrapped_len).expect("exact four-MiB batch");
        assert_eq!(exact.encoded_len(), MAX_RECOVERY_IMPORT_BATCH_BYTES);
        assert_eq!(
            build(final_wrapped_len + 1),
            Err(RepositoryError::InvalidRecoveryImport)
        );

        let mut overflowing = usize::MAX;
        assert_eq!(
            checked_add_recovery_size(&mut overflowing, 1),
            Err(RepositoryError::InvalidRecoveryImport)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn history_backed_identity_and_source_export_are_atomic_exact_and_sequential() {
        let mut source = model();
        let genesis = identity_state(1, 101, None, 10, 11, 102);
        let genesis_history = identity_history(&genesis, 103, 12);

        let out_of_order = transaction(
            &source,
            50,
            vec![
                RepositoryMutation::InitializeIdentityWithHistory {
                    identity: genesis.clone(),
                    history: genesis_history.clone(),
                },
                RepositoryMutation::ClaimStateAeadNonce(state_nonce(10)),
                RepositoryMutation::ClaimStateAeadNonce(state_nonce(11)),
                RepositoryMutation::ClaimStateAeadNonce(state_nonce(12)),
            ],
        );
        assert_eq!(
            source.transact(out_of_order),
            Err(RepositoryError::InvalidIdentityHistoryState)
        );
        assert!(source.identity_state().is_none());
        assert!(!source.has_state_aead_nonce(state_nonce(10)));

        source
            .transact(transaction(
                &source,
                51,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(10)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(11)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(12)),
                    RepositoryMutation::InitializeIdentityWithHistory {
                        identity: genesis.clone(),
                        history: genesis_history.clone(),
                    },
                ],
            ))
            .unwrap();
        assert_eq!(source.identity_state(), Some(&genesis));
        assert_eq!(source.identity_history_state(), Some(&genesis_history));

        let successor = IdentityStateRecord::new(
            genesis.identity_commitment(),
            genesis.local_device_commitment(),
            2,
            handle(104),
            Some(genesis.manifest_digest()),
            sealed(105),
            sealed(106),
            state_nonce(13),
            state_nonce(14),
        )
        .unwrap();
        let successor_history = identity_history(&successor, 107, 15);
        let exact_record = RecoveryExportHistoryRecord::new(
            sealed(108),
            state_nonce(19),
            handle(109),
            handle(110),
            2,
            successor.manifest_digest(),
            successor_history.history_digest(),
        )
        .unwrap();
        let advance = RecoveryExportHistoryAdvance::new(
            handle(111),
            exact_record.clone(),
            genesis.manifest_digest(),
            genesis_history.history_digest(),
            successor.clone(),
            successor_history.clone(),
        )
        .unwrap();
        let duplicate_transfer_nonce = RecoveryExportHistoryRecord::new(
            sealed(120),
            successor.manifest_nonce(),
            handle(121),
            handle(122),
            2,
            successor.manifest_digest(),
            successor_history.history_digest(),
        )
        .unwrap();
        assert_eq!(
            RecoveryExportHistoryAdvance::new(
                handle(123),
                duplicate_transfer_nonce,
                genesis.manifest_digest(),
                genesis_history.history_digest(),
                successor.clone(),
                successor_history.clone(),
            ),
            Err(RepositoryError::InvalidRecoveryExport)
        );
        let before_missing_transfer_claim = source.anchor();
        assert_eq!(
            source.transact(transaction(
                &source,
                52,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(13)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(14)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(15)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(20)),
                    RepositoryMutation::CommitRecoveryExportHistory(advance.clone()),
                ],
            )),
            Err(RepositoryError::InvalidRecoveryExport)
        );
        assert_eq!(source.anchor(), before_missing_transfer_claim);
        assert!(!source.has_state_aead_nonce(state_nonce(13)));
        assert!(!source.has_state_aead_nonce(state_nonce(20)));
        source
            .transact(transaction(
                &source,
                52,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(13)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(14)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(15)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(19)),
                    RepositoryMutation::CommitRecoveryExportHistory(advance),
                ],
            ))
            .unwrap();
        assert_eq!(source.identity_state(), Some(&successor));
        assert_eq!(source.identity_history_state(), Some(&successor_history));
        assert_eq!(
            source.recovery_export_history(handle(111)),
            Some(&exact_record)
        );
        assert_eq!(exact_record.transfer_nonce(), state_nonce(19));
        assert!(!format!("{exact_record:?}").contains(&"13".repeat(12)));
        assert_eq!(
            source
                .recovery_export_history(handle(111))
                .unwrap()
                .sealed_transfer_set(),
            &sealed(108)
        );

        let before = source.anchor();
        let skipped = IdentityStateRecord::new(
            successor.identity_commitment(),
            successor.local_device_commitment(),
            4,
            handle(112),
            Some(successor.manifest_digest()),
            sealed(113),
            sealed(114),
            state_nonce(16),
            state_nonce(17),
        )
        .unwrap();
        let skipped_history = identity_history(&skipped, 115, 18);
        let skipped_record = RecoveryExportHistoryRecord::new(
            sealed(116),
            state_nonce(20),
            handle(117),
            handle(118),
            4,
            skipped.manifest_digest(),
            skipped_history.history_digest(),
        )
        .unwrap();
        let skipped_advance = RecoveryExportHistoryAdvance::new(
            handle(119),
            skipped_record,
            successor.manifest_digest(),
            successor_history.history_digest(),
            skipped,
            skipped_history,
        )
        .unwrap();
        assert_eq!(
            source.transact(transaction(
                &source,
                53,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(16)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(17)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(18)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(20)),
                    RepositoryMutation::CommitRecoveryExportHistory(skipped_advance),
                ],
            )),
            Err(RepositoryError::InvalidRecoveryExport)
        );
        assert_eq!(source.anchor(), before);
        assert!(!source.has_state_aead_nonce(state_nonce(16)));
        assert!(source.recovery_export_history(handle(119)).is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pending_offer_import_and_retirement_erase_pending_key_material() {
        let mut target = model();
        let offer = pending_offer(&target, 120, 121, 122, 30, 31);
        let empty_anchor = target.anchor();
        assert_eq!(
            target.transact(transaction(
                &target,
                54,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(30)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(31)),
                    RepositoryMutation::ClaimReplay(handle(119)),
                    RepositoryMutation::RegisterPendingRecoveryOffer(offer.clone()),
                ],
            )),
            Err(RepositoryError::InvalidRecoveryOffer)
        );
        assert_eq!(target.anchor(), empty_anchor);
        assert!(!target.has_state_aead_nonce(state_nonce(30)));
        target
            .transact(transaction(
                &target,
                54,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(30)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(31)),
                    RepositoryMutation::RegisterPendingRecoveryOffer(offer.clone()),
                ],
            ))
            .unwrap();
        assert_eq!(target.pending_recovery_offer(), Some(&offer));

        let before_duplicate = target.anchor();
        assert_eq!(
            target.transact(transaction(
                &target,
                55,
                vec![RepositoryMutation::RegisterPendingRecoveryOffer(
                    offer.clone()
                )],
            )),
            Err(RepositoryError::InvalidRecoveryOffer)
        );
        assert_eq!(target.anchor(), before_duplicate);

        let installed = IdentityStateRecord::new(
            handle(123),
            handle(124),
            2,
            handle(125),
            Some(handle(126)),
            sealed(127),
            sealed(128),
            state_nonce(32),
            state_nonce(33),
        )
        .unwrap();
        let installed_history = identity_history(&installed, 129, 34);
        let import_batch = RecoveryImportBatch::new(
            vec![EncryptedContentRecord::new(
                handle(159),
                sealed(160),
                sealed(161),
            )],
            vec![TombstoneRecord::new(handle(162), sealed(163))],
            vec![
                RecoveryCatalogRecord::new(handle(159), sealed(164), state_nonce(37)),
                RecoveryCatalogRecord::new(handle(162), sealed(165), state_nonce(38)),
            ],
            vec![
                PinnedContactHistoryRecord::new(
                    handle(166),
                    1,
                    handle(167),
                    handle(168),
                    sealed(169),
                    state_nonce(39),
                )
                .unwrap(),
            ],
            vec![state_nonce(35), state_nonce(36)],
        )
        .unwrap();
        let install = RecoveryImportHistoryInstall::new(
            offer.claim(),
            handle(130),
            offer.target_store_commitment(),
            installed.clone(),
            installed_history.clone(),
            import_batch,
        )
        .unwrap();
        let before_incomplete = target.anchor();
        assert_eq!(
            target.transact(transaction(
                &target,
                55,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(32)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(33)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(34)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(35)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(37)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(38)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(39)),
                    RepositoryMutation::CommitRecoveryImportHistory(install.clone()),
                ],
            )),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        assert_eq!(target.anchor(), before_incomplete);
        assert_eq!(target.pending_recovery_offer(), Some(&offer));
        assert!(!target.has_state_aead_nonce(state_nonce(32)));
        assert!(target.recovery_object_nonces.is_empty());
        target
            .transact(transaction(
                &target,
                56,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(32)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(33)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(34)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(35)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(36)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(37)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(38)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(39)),
                    RepositoryMutation::CommitRecoveryImportHistory(install.clone()),
                ],
            ))
            .unwrap();
        assert!(target.pending_recovery_offer().is_none());
        assert!(target.has_retired_recovery_offer(offer.claim()));
        assert_eq!(target.identity_state(), Some(&installed));
        assert_eq!(target.identity_history_state(), Some(&installed_history));
        assert_eq!(
            target.recovery_import_digest(offer.claim()),
            Some(handle(130))
        );
        let result = target
            .recovery_import_history_result(offer.claim())
            .expect("durable import result");
        assert_eq!(result.imported_live_items(), 1);
        assert_eq!(result.imported_tombstones(), 1);
        assert!(target.has_content_material(handle(159)));
        assert!(target.has_tombstone(handle(162)));
        assert!(target.recovery_catalog_record(handle(159)).is_some());
        assert!(target.recovery_catalog_record(handle(162)).is_some());
        assert!(target.pinned_contact_history(handle(166)).is_some());
        assert_eq!(
            target.recovery_object_nonces.get(&handle(159)),
            Some(&state_nonce(35))
        );
        assert_eq!(
            target.recovery_object_nonces.get(&handle(162)),
            Some(&state_nonce(36))
        );

        let completed_anchor = target.anchor();
        assert_eq!(
            target.transact(transaction(
                &target,
                57,
                vec![RepositoryMutation::CommitRecoveryImportHistory(install)],
            )),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        assert_eq!(target.anchor(), completed_anchor);
        assert_eq!(
            target.recovery_import_digest(offer.claim()),
            Some(handle(130))
        );

        let mut retiring = model();
        let retiring_offer = pending_offer(&retiring, 131, 132, 133, 35, 36);
        retiring
            .transact(transaction(
                &retiring,
                58,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(35)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(36)),
                    RepositoryMutation::RegisterPendingRecoveryOffer(retiring_offer.clone()),
                ],
            ))
            .unwrap();
        retiring
            .transact(transaction(
                &retiring,
                59,
                vec![RepositoryMutation::RetirePendingRecoveryOffer {
                    claim: retiring_offer.claim(),
                }],
            ))
            .unwrap();
        assert!(retiring.pending_recovery_offer().is_none());
        assert!(retiring.has_retired_recovery_offer(retiring_offer.claim()));
        assert_eq!(
            retiring.transact(transaction(
                &retiring,
                60,
                vec![RepositoryMutation::RegisterPendingRecoveryOffer(
                    retiring_offer
                )],
            )),
            Err(RepositoryError::InvalidRecoveryOffer)
        );

        let mut other_writer = model();
        other_writer.writer_epoch = WriterEpoch::from_opaque_bytes([99; 16]).unwrap();
        let foreign = offer;
        assert_eq!(
            other_writer.transact(transaction(
                &other_writer,
                61,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(foreign.target_secrets_nonce()),
                    RepositoryMutation::ClaimStateAeadNonce(foreign.wrapped_key_nonce()),
                    RepositoryMutation::RegisterPendingRecoveryOffer(foreign),
                ],
            )),
            Err(RepositoryError::InvalidRecoveryOffer)
        );
        assert!(other_writer.pending_recovery_offer().is_none());
    }

    #[test]
    fn recovery_import_rejects_a_nonempty_target_and_rolls_back_every_nested_item() {
        let mut target = model();
        let offer = pending_offer(&target, 210, 211, 212, 80, 81);
        target
            .transact(transaction(
                &target,
                69,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(80)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(81)),
                    RepositoryMutation::RegisterPendingRecoveryOffer(offer.clone()),
                ],
            ))
            .unwrap();
        target
            .transact(transaction(
                &target,
                70,
                vec![RepositoryMutation::PutEncryptedContent(
                    EncryptedContentRecord::new(handle(213), sealed(214), sealed(215)),
                )],
            ))
            .unwrap();
        let installed = IdentityStateRecord::new(
            handle(216),
            handle(217),
            2,
            handle(218),
            Some(handle(219)),
            sealed(220),
            sealed(221),
            state_nonce(82),
            state_nonce(83),
        )
        .unwrap();
        let installed_history = identity_history(&installed, 222, 84);
        let batch = RecoveryImportBatch::new(
            vec![EncryptedContentRecord::new(
                handle(223),
                sealed(224),
                sealed(225),
            )],
            Vec::new(),
            vec![RecoveryCatalogRecord::new(
                handle(223),
                sealed(226),
                state_nonce(85),
            )],
            Vec::new(),
            vec![state_nonce(86)],
        )
        .unwrap();
        let install = RecoveryImportHistoryInstall::new(
            offer.claim(),
            handle(227),
            offer.target_store_commitment(),
            installed,
            installed_history,
            batch,
        )
        .unwrap();
        let before = target.anchor();
        assert_eq!(
            target.transact(transaction(
                &target,
                71,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(82)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(83)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(84)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(85)),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(86)),
                    RepositoryMutation::CommitRecoveryImportHistory(install),
                ],
            )),
            Err(RepositoryError::InvalidRecoveryImport)
        );
        assert_eq!(target.anchor(), before);
        assert!(target.has_content_material(handle(213)));
        assert!(!target.has_content_material(handle(223)));
        assert!(target.pending_recovery_offer().is_some());
        assert!(!target.has_state_aead_nonce(state_nonce(82)));
        assert!(
            target
                .recovery_import_history_result(offer.claim())
                .is_none()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pending_target_empty_state_predicate_rejects_every_other_collection() {
        macro_rules! assert_dirty {
            ($field:ident, $value:expr) => {{
                let mut repository = model();
                repository.$field = $value;
                assert!(
                    !repository.target_state_is_empty_except_offer_and_nonces(),
                    stringify!($field)
                );
            }};
        }

        assert_dirty!(
            content,
            BTreeMap::from([(
                handle(1),
                EncryptedContentRecord::new(handle(1), sealed(2), sealed(3)),
            )])
        );
        assert_dirty!(
            ratchets,
            BTreeMap::from([(
                handle(4),
                RatchetRecord {
                    version: 1,
                    sealed_state: sealed(5),
                    state_aead_nonce: None,
                    first_use_prekey_claim: None,
                },
            )])
        );
        assert_dirty!(replay_claims, BTreeSet::from([handle(6)]));
        let intent =
            EventCommitIntent::new(handle(7), handle(8), [9; 32], vec![operation(10)]).unwrap();
        let reference = model();
        assert_dirty!(
            event_commits,
            BTreeMap::from([(
                handle(7),
                EventCommitRecord {
                    intent,
                    commit: ContractCommit {
                        generation: reference.generation(),
                        anchor: reference.anchor(),
                    },
                },
            )])
        );
        assert_dirty!(
            event_content_claims,
            BTreeMap::from([(handle(11), handle(12))])
        );
        assert_dirty!(
            event_operation_claims,
            BTreeMap::from([(operation(13), handle(14))])
        );
        assert_dirty!(prekey_claims, BTreeSet::from([handle(15)]));
        let outer = submission(16, 17);
        assert_dirty!(
            outbox,
            BTreeMap::from([(operation(16), OutboxIntent::new(outer.clone(), 1))])
        );
        let attempt = DeliveryAttempt::new(
            operation(16),
            1,
            AttemptNonce::from_opaque_bytes([18; 12]).unwrap(),
            outer,
        )
        .unwrap();
        assert_dirty!(
            attempts,
            BTreeMap::from([(
                (operation(16), 1),
                AttemptRecord {
                    attempt,
                    state: AttemptState::IntentPersisted,
                },
            )])
        );
        assert_dirty!(
            used_nonces,
            BTreeSet::from([AttemptNonce::from_opaque_bytes([19; 12]).unwrap()])
        );
        assert_dirty!(
            ack_claims,
            BTreeMap::from([(
                operation(20),
                BTreeSet::from([OpaqueAckClaim::from_opaque_bytes([21; 32]).unwrap()]),
            )])
        );
        assert_dirty!(reassembly, BTreeMap::from([(handle(22), sealed(23))]));
        assert_dirty!(recovery_imports, BTreeSet::from([handle(24)]));
        assert_dirty!(
            recovery_import_digests,
            BTreeMap::from([(handle(25), handle(26))])
        );
        assert_dirty!(recovery_exports, BTreeMap::from([(handle(27), sealed(28))]));
        assert_dirty!(
            tombstones,
            BTreeMap::from([(handle(29), TombstoneRecord::new(handle(29), sealed(30)))])
        );
        assert_dirty!(
            identity_state,
            Some(identity_state(1, 31, None, 32, 33, 34))
        );
        let identity = identity_state(1, 35, None, 36, 37, 38);
        assert_dirty!(
            identity_history_state,
            Some(identity_history(&identity, 39, 40))
        );
        assert_dirty!(retired_recovery_offers, BTreeSet::from([handle(41)]));
        assert_dirty!(
            recovery_catalog,
            BTreeMap::from([(
                handle(42),
                RecoveryCatalogRecord::new(handle(42), sealed(43), state_nonce(44)),
            )])
        );
        assert_dirty!(
            recovery_export_history,
            BTreeMap::from([(
                handle(45),
                RecoveryExportHistoryRecord::new(
                    sealed(46),
                    state_nonce(51),
                    handle(47),
                    handle(48),
                    2,
                    handle(49),
                    handle(50),
                )
                .unwrap(),
            )])
        );
        assert_dirty!(
            recovery_import_history,
            BTreeMap::from([(
                handle(51),
                RecoveryImportHistoryResult::new(handle(52), handle(53), 1, 0).unwrap(),
            )])
        );
        assert_dirty!(
            pinned_contact_histories,
            BTreeMap::from([(
                handle(54),
                PinnedContactHistoryRecord::new(
                    handle(54),
                    1,
                    handle(55),
                    handle(56),
                    sealed(57),
                    state_nonce(58),
                )
                .unwrap(),
            )])
        );
        assert_dirty!(
            recovery_object_nonces,
            BTreeMap::from([(handle(59), state_nonce(60))])
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn recovery_catalog_and_contact_history_enforce_nonce_and_cas_rules() {
        let mut orphan = model();
        orphan
            .transact(transaction(
                &orphan,
                61,
                vec![RepositoryMutation::PutEncryptedContent(
                    EncryptedContentRecord::new(handle(139), sealed(138), sealed(137)),
                )],
            ))
            .unwrap();
        assert!(!orphan.recovery_catalog_is_complete());

        let mut repository = model();
        let content_handle = handle(140);
        let catalog = RecoveryCatalogRecord::new(content_handle, sealed(141), state_nonce(40));
        let pinned = PinnedContactHistoryRecord::new(
            handle(142),
            1,
            handle(143),
            handle(144),
            sealed(145),
            state_nonce(41),
        )
        .unwrap();
        let empty_anchor = repository.anchor();
        assert_eq!(
            repository.transact(transaction(
                &repository,
                62,
                vec![RepositoryMutation::PutRecoverableEncryptedContent {
                    record: EncryptedContentRecord::new(content_handle, sealed(146), sealed(147),),
                    wrapping_nonce: state_nonce(39),
                }],
            )),
            Err(RepositoryError::InvalidRecoveryCatalog)
        );
        assert_eq!(repository.anchor(), empty_anchor);
        repository
            .transact(transaction(
                &repository,
                62,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(39)),
                    RepositoryMutation::PutRecoverableEncryptedContent {
                        record: EncryptedContentRecord::new(
                            content_handle,
                            sealed(146),
                            sealed(147),
                        ),
                        wrapping_nonce: state_nonce(39),
                    },
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(40)),
                    RepositoryMutation::PutRecoveryCatalogRecord(catalog.clone()),
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(41)),
                    RepositoryMutation::PutPinnedContactHistory {
                        expected_history_digest: None,
                        record: pinned.clone(),
                    },
                ],
            ))
            .unwrap();
        assert_eq!(
            repository.recovery_catalog_record(content_handle),
            Some(&catalog)
        );
        assert_eq!(
            repository.pinned_contact_history(handle(142)),
            Some(&pinned)
        );
        assert_eq!(repository.recovery_catalog_records().count(), 1);
        assert_eq!(repository.pinned_contact_histories().count(), 1);
        assert!(repository.recovery_catalog_is_complete());
        assert_eq!(
            repository.recovered_object_state_nonce(content_handle),
            Some(state_nonce(39))
        );

        repository
            .transact(transaction(
                &repository,
                63,
                vec![RepositoryMutation::PutRecoveryCatalogRecord(
                    catalog.clone(),
                )],
            ))
            .expect("exact catalog retry is idempotent");

        let before_live_replacement = repository.anchor();
        let live_replacement =
            RecoveryCatalogRecord::new(content_handle, sealed(148), state_nonce(42));
        assert_eq!(
            repository.transact(transaction(
                &repository,
                64,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(42)),
                    RepositoryMutation::PutRecoveryCatalogRecord(live_replacement),
                ],
            )),
            Err(RepositoryError::OperationCollision)
        );
        assert_eq!(repository.anchor(), before_live_replacement);
        assert!(!repository.has_state_aead_nonce(state_nonce(42)));

        let tombstone_catalog =
            RecoveryCatalogRecord::new(content_handle, sealed(149), state_nonce(43));
        let before_wrong_delete = repository.anchor();
        assert_eq!(
            repository.transact(transaction(
                &repository,
                65,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(58)),
                    RepositoryMutation::CryptoEraseRecoveredOwned {
                        target: content_handle,
                        expected_wrapping_nonce: state_nonce(38),
                        tombstone: TombstoneRecord::new(content_handle, sealed(150)),
                        tombstone_nonce: state_nonce(58),
                    },
                ],
            )),
            Err(RepositoryError::InvalidDeletionTransition)
        );
        assert_eq!(repository.anchor(), before_wrong_delete);
        assert!(!repository.has_state_aead_nonce(state_nonce(58)));
        repository
            .transact(transaction(
                &repository,
                65,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(59)),
                    RepositoryMutation::CryptoEraseRecoveredOwned {
                        target: content_handle,
                        expected_wrapping_nonce: state_nonce(39),
                        tombstone: TombstoneRecord::new(content_handle, sealed(150)),
                        tombstone_nonce: state_nonce(59),
                    },
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(43)),
                    RepositoryMutation::PutRecoveryCatalogRecord(tombstone_catalog.clone()),
                ],
            ))
            .unwrap();
        assert_eq!(
            repository.recovery_catalog_record(content_handle),
            Some(&tombstone_catalog)
        );
        assert!(repository.recovery_catalog_is_complete());
        assert_eq!(
            repository.recovered_object_state_nonce(content_handle),
            Some(state_nonce(59))
        );

        let updated_pin = PinnedContactHistoryRecord::new(
            pinned.contact_identity_commitment(),
            3,
            handle(151),
            handle(152),
            sealed(153),
            state_nonce(44),
        )
        .unwrap();
        repository
            .transact(transaction(
                &repository,
                66,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(44)),
                    RepositoryMutation::PutPinnedContactHistory {
                        expected_history_digest: Some(pinned.history_digest()),
                        record: updated_pin.clone(),
                    },
                ],
            ))
            .unwrap();
        assert_eq!(
            repository.pinned_contact_history(handle(142)),
            Some(&updated_pin)
        );

        let before_fork = repository.anchor();
        let fork = PinnedContactHistoryRecord::new(
            updated_pin.contact_identity_commitment(),
            4,
            handle(154),
            handle(155),
            sealed(156),
            state_nonce(45),
        )
        .unwrap();
        assert_eq!(
            repository.transact(transaction(
                &repository,
                67,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(45)),
                    RepositoryMutation::PutPinnedContactHistory {
                        expected_history_digest: Some(pinned.history_digest()),
                        record: fork,
                    },
                ],
            )),
            Err(RepositoryError::InvalidPinnedContactHistory)
        );
        assert_eq!(repository.anchor(), before_fork);
        assert!(!repository.has_state_aead_nonce(state_nonce(45)));

        let missing_catalog = RecoveryCatalogRecord::new(handle(157), sealed(158), state_nonce(46));
        assert_eq!(
            repository.transact(transaction(
                &repository,
                68,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(state_nonce(46)),
                    RepositoryMutation::PutRecoveryCatalogRecord(missing_catalog),
                ],
            )),
            Err(RepositoryError::InvalidRecoveryCatalog)
        );
    }

    #[test]
    fn sealed_debug_and_platform_open_fail_closed() {
        assert!(!format!("{:?}", sealed(0x42)).contains("66, 66"));
        let locator = SecureStoreLocator::from_opaque_bytes([1; 32]).expect("locator");
        assert!(matches!(
            SecureRepository::open(&locator),
            Err(RepositoryError::SecureBackendUnavailable)
        ));
        assert!(!std::hint::black_box(LOCAL_DURABILITY_AVAILABLE));
        assert!(!std::hint::black_box(PRODUCTION_REMOTE_SEND_ENABLED));
    }
}
