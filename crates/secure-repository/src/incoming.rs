//! Sealed incoming application effects, not network authentication or decryption.

use super::{
    BTreeSet, ContractCommit, Debug, EncryptedContentRecord, Formatter, LocalOlmAccountRecord,
    MAX_PREKEY_CLAIMS, MAX_REPLAY_CLAIMS, OpaqueStateHandle, RatchetAdvance,
    RepositoryContractModel, RepositoryError, RepositoryMutation, SealedState, StateAeadNonce,
    insert_unique_bounded,
};

/// Maximum retained incoming receipts, including pending acknowledgement intents.
pub const MAX_INCOMING_COMMITS: usize = 16_384;
/// Bound for an endpoint-sealed acknowledgement obligation, not a carrier frame.
pub const MAX_PENDING_INCOMING_ACK_BYTES: usize = 4_096;

/// Endpoint-sealed acknowledgement obligation retained with an applied message.
///
/// This is neither an outbox submission nor evidence of sending/delivery. It must
/// contain only acknowledgement context, not another copy of message content.
#[derive(Clone, Eq, PartialEq)]
pub struct PendingIncomingAck {
    pub(super) nonce: StateAeadNonce,
    pub(super) sealed_state: SealedState,
}

impl PendingIncomingAck {
    /// Constructs a bounded sealed obligation. Its nonce must be claimed by the
    /// incoming transaction, independently of content, account and ratchet nonces.
    ///
    /// # Errors
    /// Rejects a sealed value above the dedicated bound.
    pub fn new(nonce: StateAeadNonce, sealed_state: SealedState) -> Result<Self, RepositoryError> {
        if sealed_state.as_bytes().is_empty()
            || sealed_state.as_bytes().len() > MAX_PENDING_INCOMING_ACK_BYTES
        {
            return Err(invalid());
        }
        Ok(Self {
            nonce,
            sealed_state,
        })
    }

    /// Returns the nonce for authenticated endpoint restoration only.
    #[must_use]
    pub const fn nonce(&self) -> StateAeadNonce {
        self.nonce
    }

    /// Borrows sealed acknowledgement context. No send authority is granted.
    #[must_use]
    pub const fn sealed_state(&self) -> &SealedState {
        &self.sealed_state
    }
}

impl Debug for PendingIncomingAck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingIncomingAck([REDACTED])")
    }
}

/// Replacement of an already persisted local private account during first use.
/// The endpoint must actually remove the corresponding private one-time key;
/// the repository enforces atomic revision/claim coupling, not that cryptography.
#[derive(Clone, Eq, PartialEq)]
pub struct IncomingPrekeyAdvance {
    pub(super) expected_revision: u64,
    pub(super) record: LocalOlmAccountRecord,
}

impl IncomingPrekeyAdvance {
    /// Constructs a strictly sequential replacement of an existing account.
    ///
    /// # Errors
    /// Rejects initial installation, skipped revisions and overflow.
    pub fn new(
        expected_revision: u64,
        record: LocalOlmAccountRecord,
    ) -> Result<Self, RepositoryError> {
        if expected_revision == 0 || expected_revision.checked_add(1) != Some(record.revision()) {
            return Err(invalid());
        }
        Ok(Self {
            expected_revision,
            record,
        })
    }
}

impl Debug for IncomingPrekeyAdvance {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("IncomingPrekeyAdvance([REDACTED])")
    }
}

/// One indivisible incoming application effect over already authenticated bytes.
///
/// Use only with fresh `ClaimStateAeadNonce` mutations for the exact three
/// nonces (content wrapper, ratchet, acknowledgement), plus the account nonce
/// for a first-use receive session. No other mutation may share this transaction.
/// The nonce claims must precede the batch in the ordered mutation list.
/// Network authentication, route/history policy and actual private-key removal
/// remain the endpoint's responsibility. This value cannot enable production.
#[derive(Clone, Eq, PartialEq)]
pub struct IncomingCommitBatch {
    pub(super) replay_claim: OpaqueStateHandle,
    pub(super) request_digest: [u8; 32],
    pub(super) content: EncryptedContentRecord,
    pub(super) wrapping_nonce: StateAeadNonce,
    pub(super) ratchet: RatchetAdvance,
    pub(super) pending_ack: PendingIncomingAck,
    pub(super) account: Option<IncomingPrekeyAdvance>,
}

impl IncomingCommitBatch {
    /// Constructs an incoming effect, never an outbound delivery attempt.
    ///
    /// # Errors
    /// Rejects an empty digest, uncoupled ratchet, missing/spurious first-use
    /// account replacement, invalid account revision or reused state nonces.
    pub fn new(
        replay_claim: OpaqueStateHandle,
        request_digest: [u8; 32],
        content: EncryptedContentRecord,
        wrapping_nonce: StateAeadNonce,
        ratchet: RatchetAdvance,
        pending_ack: PendingIncomingAck,
        account: Option<IncomingPrekeyAdvance>,
    ) -> Result<Self, RepositoryError> {
        let batch = Self {
            replay_claim,
            request_digest,
            content,
            wrapping_nonce,
            ratchet,
            pending_ack,
            account,
        };
        batch.validate()?;
        Ok(batch)
    }

    pub(super) fn validate(&self) -> Result<(), RepositoryError> {
        let first = self.ratchet.expected_version == 0;
        if self.request_digest == [0; 32]
            || self.ratchet.expected_version.checked_add(1) != Some(self.ratchet.new_version)
            || self.ratchet.state_aead_nonce.is_none()
            || first != self.ratchet.first_use_prekey_claim.is_some()
            || first != self.account.is_some()
            || self.pending_ack.sealed_state.as_bytes().is_empty()
            || self.pending_ack.sealed_state.as_bytes().len() > MAX_PENDING_INCOMING_ACK_BYTES
            || self.account.as_ref().is_some_and(|advance| {
                advance.expected_revision == 0
                    || advance.expected_revision.checked_add(1) != Some(advance.record.revision())
            })
            || self.nonces().len() != 3 + usize::from(first)
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn nonces(&self) -> BTreeSet<StateAeadNonce> {
        [self.wrapping_nonce, self.pending_ack.nonce]
            .into_iter()
            .chain(self.ratchet.state_aead_nonce)
            .chain(self.account.as_ref().map(|advance| advance.record.nonce()))
            .collect()
    }
}

impl Debug for IncomingCommitBatch {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("IncomingCommitBatch([REDACTED])")
    }
}

/// Exact retained incoming result, including its unsent acknowledgement intent.
/// The commit is a non-durable model receipt, not `LocalDurable` or delivery.
#[derive(Clone, Eq, PartialEq)]
pub struct IncomingCommitRecord {
    pub(super) replay_claim: OpaqueStateHandle,
    pub(super) request_digest: [u8; 32],
    pub(super) content_handle: OpaqueStateHandle,
    pub(super) ratchet_handle: OpaqueStateHandle,
    pub(super) ratchet_version: u64,
    pub(super) first_use_prekey_claim: Option<OpaqueStateHandle>,
    pub(super) local_account_revision: Option<u64>,
    pub(super) pending_ack: PendingIncomingAck,
    pub(super) commit: ContractCommit,
}

impl IncomingCommitRecord {
    /// Returns the retained content handle; it can now name an owned tombstone.
    #[must_use]
    pub const fn content_handle(&self) -> OpaqueStateHandle {
        self.content_handle
    }
    /// Returns the session handle for endpoint-authenticated reconciliation.
    #[must_use]
    pub const fn ratchet_handle(&self) -> OpaqueStateHandle {
        self.ratchet_handle
    }
    /// Returns the ratchet version installed by this receive, not its latest version.
    #[must_use]
    pub const fn ratchet_version(&self) -> u64 {
        self.ratchet_version
    }
    /// Returns the local private prekey claim consumed by this initial receive.
    /// This is context for endpoint authentication, not private key material.
    #[must_use]
    pub const fn first_use_prekey_claim(&self) -> Option<OpaqueStateHandle> {
        self.first_use_prekey_claim
    }
    /// Returns the local account revision installed atomically by first use.
    #[must_use]
    pub const fn local_account_revision(&self) -> Option<u64> {
        self.local_account_revision
    }
    /// Returns the original model commit, including after later commits/deletion.
    #[must_use]
    pub const fn contract_commit(&self) -> ContractCommit {
        self.commit
    }
    /// Borrows the retained sealed obligation; no carrier submission is performed.
    #[must_use]
    pub const fn pending_ack(&self) -> &PendingIncomingAck {
        &self.pending_ack
    }
    /// Compares the endpoint's exact incoming binding without returning its digest.
    #[must_use]
    pub fn matches_request_digest(&self, candidate: [u8; 32]) -> bool {
        self.request_digest
            .iter()
            .zip(candidate)
            .fold(0_u8, |difference, (a, b)| difference | (*a ^ b))
            == 0
    }
}

impl Debug for IncomingCommitRecord {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("IncomingCommitRecord([REDACTED])")
    }
}

const fn invalid() -> RepositoryError {
    RepositoryError::InvalidIncomingCommit
}

/// A whole incoming effect permits only its own nonce claims and, optionally,
/// one same-content recovery catalogue with its own distinct fresh nonce claim.
/// Legacy uncatalogued batches remain valid; unrelated effects stay isolated.
pub(super) fn validate_coupling(mutations: &[RepositoryMutation]) -> Result<(), RepositoryError> {
    let mut batches = mutations.iter().filter_map(|mutation| match mutation {
        RepositoryMutation::CommitIncoming(batch) => Some(batch.as_ref()),
        _ => None,
    });
    let Some(batch) = batches.next() else {
        return Ok(());
    };
    batch.validate()?;
    let mut nonces = batch.nonces();
    let mut catalogs = mutations.iter().filter_map(|mutation| match mutation {
        RepositoryMutation::PutRecoveryCatalogRecord(record) => Some(record),
        _ => None,
    });
    let catalog = catalogs.next();
    if let Some(record) = catalog {
        // Set insertion must succeed: a union alone would conceal sharing a
        // nonce with a wrapper, ratchet, pending ACK or first-use account state.
        if catalogs.next().is_some()
            || record.handle() != batch.content.handle
            || !nonces.insert(record.metadata_nonce())
        {
            return Err(invalid());
        }
    }
    if batches.next().is_some()
        || mutations.len() != nonces.len() + 1 + usize::from(catalog.is_some())
        || mutations.iter().any(|mutation| match mutation {
            RepositoryMutation::CommitIncoming(_)
            | RepositoryMutation::PutRecoveryCatalogRecord(_) => false,
            RepositoryMutation::ClaimStateAeadNonce(nonce) => !nonces.contains(nonce),
            _ => true,
        })
        || mutations
            .iter()
            .filter_map(|mutation| match mutation {
                RepositoryMutation::ClaimStateAeadNonce(nonce) => Some(*nonce),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            != nonces
    {
        return Err(invalid());
    }
    Ok(())
}

impl RepositoryContractModel {
    /// Borrows a receive-specific exact result. Authentication and digest matching
    /// must precede treating it as an applied message or acknowledgement authority.
    #[must_use]
    pub fn incoming_commit(
        &self,
        replay_claim: OpaqueStateHandle,
    ) -> Option<&IncomingCommitRecord> {
        self.incoming_commits.get(&replay_claim)
    }

    /// Canonical opaque receipt inventory for the endpoint's pending-ACK worker.
    /// No plaintext, keys or carrier authority is exposed by this iterator.
    #[must_use = "consume the returned opaque handle inventory"]
    pub fn incoming_commit_handles(&self) -> impl ExactSizeIterator<Item = OpaqueStateHandle> + '_ {
        self.incoming_commits.keys().copied()
    }

    pub(super) fn commit_incoming(
        &mut self,
        batch: IncomingCommitBatch,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        batch.validate()?;
        if self.identity_state.is_none()
            || self.identity_history_state.is_none()
            || self.incoming_commits.contains_key(&batch.replay_claim)
            || self
                .incoming_content_claims
                .contains_key(&batch.content.handle)
            || self
                .event_content_claims
                .contains_key(&batch.content.handle)
            || self.content.contains_key(&batch.content.handle)
            || self.tombstones.contains_key(&batch.content.handle)
            || batch
                .nonces()
                .iter()
                .any(|nonce| !self.state_aead_nonces.contains(nonce))
            || (batch.ratchet.expected_version != 0
                && self
                    .ratchets
                    .get(&batch.ratchet.handle)
                    .is_none_or(|ratchet| {
                        ratchet
                            .state_aead_nonce
                            .is_none_or(|nonce| !self.state_aead_nonces.contains(&nonce))
                            || ratchet
                                .first_use_prekey_claim
                                .is_none_or(|claim| !self.prekey_claims.contains(&claim))
                    }))
        {
            return Err(invalid());
        }
        if self.incoming_commits.len() >= MAX_INCOMING_COMMITS {
            return Err(RepositoryError::CapacityExceeded);
        }
        let record = IncomingCommitRecord {
            replay_claim: batch.replay_claim,
            request_digest: batch.request_digest,
            content_handle: batch.content.handle,
            ratchet_handle: batch.ratchet.handle,
            ratchet_version: batch.ratchet.new_version,
            first_use_prekey_claim: batch.ratchet.first_use_prekey_claim,
            local_account_revision: batch.account.as_ref().map(|a| a.record.revision()),
            pending_ack: batch.pending_ack,
            commit,
        };
        insert_unique_bounded(
            &mut self.replay_claims,
            batch.replay_claim,
            MAX_REPLAY_CLAIMS,
            RepositoryError::ReplayDetected,
        )?;
        if let Some(prekey) = batch.ratchet.first_use_prekey_claim {
            insert_unique_bounded(
                &mut self.prekey_claims,
                prekey,
                MAX_PREKEY_CLAIMS,
                RepositoryError::PrekeyAlreadyConsumed,
            )?;
        }
        if let Some(account) = batch.account {
            self.advance_local_olm_account(account.expected_revision, account.record)?;
        }
        self.put_recoverable_content(batch.content, batch.wrapping_nonce)?;
        self.advance_ratchet(batch.ratchet)?;
        self.incoming_content_claims
            .insert(record.content_handle, record.replay_claim);
        self.incoming_commits.insert(record.replay_claim, record);
        Ok(())
    }
}

/// Independent snapshot relationships; ciphertext authenticity belongs to the
/// externally anchored native repository and its endpoint, not this validator.
pub(super) fn validate_model(
    model: &RepositoryContractModel,
    nonce_consumers: &mut BTreeSet<StateAeadNonce>,
) -> Result<(), RepositoryError> {
    let mut contents = super::BTreeMap::new();
    let mut ratchet_versions = BTreeSet::new();
    let mut account_revisions = BTreeSet::new();
    let mut first_prekeys = BTreeSet::new();
    let mut commit_generations = BTreeSet::new();
    if model.incoming_commits.len() > MAX_INCOMING_COMMITS
        || (!model.incoming_commits.is_empty()
            && (model.identity_state.is_none() || model.identity_history_state.is_none()))
    {
        return Err(invalid());
    }
    for (claim, record) in &model.incoming_commits {
        let first = record.ratchet_version == 1;
        if claim != &record.replay_claim
            || record.request_digest == [0; 32]
            || record.ratchet_version == 0
            || first != record.first_use_prekey_claim.is_some()
            || first != record.local_account_revision.is_some()
            || !model.replay_claims.contains(claim)
            || model.event_commits.contains_key(claim)
            || model
                .event_content_claims
                .contains_key(&record.content_handle)
            || (!model.content.contains_key(&record.content_handle)
                && !model.tombstones.contains_key(&record.content_handle))
            || !model
                .recovery_object_nonces
                .contains_key(&record.content_handle)
            || contents.insert(record.content_handle, *claim).is_some()
            || !ratchet_versions.insert((record.ratchet_handle, record.ratchet_version))
            || model
                .ratchets
                .get(&record.ratchet_handle)
                .is_none_or(|ratchet| {
                    ratchet.version < record.ratchet_version
                        || ratchet
                            .state_aead_nonce
                            .is_none_or(|nonce| !model.state_aead_nonces.contains(&nonce))
                        || ratchet
                            .first_use_prekey_claim
                            .is_none_or(|claim| !model.prekey_claims.contains(&claim))
                        || record.first_use_prekey_claim.is_some_and(|claim| {
                            ratchet.first_use_prekey_claim != Some(claim)
                                || !model.prekey_claims.contains(&claim)
                        })
                })
            || record
                .first_use_prekey_claim
                .is_some_and(|claim| !first_prekeys.insert(claim))
            || record.local_account_revision.is_some_and(|revision| {
                revision < 2
                    || !account_revisions.insert(revision)
                    || model
                        .local_olm_account
                        .as_ref()
                        .is_none_or(|account| account.revision() < revision)
            })
            || record.pending_ack.sealed_state.as_bytes().is_empty()
            || record.pending_ack.sealed_state.as_bytes().len() > MAX_PENDING_INCOMING_ACK_BYTES
            || !model.state_aead_nonces.contains(&record.pending_ack.nonce)
            || !nonce_consumers.insert(record.pending_ack.nonce)
            || record.commit.generation != record.commit.anchor.generation()
            || !commit_generations.insert(record.commit.generation)
            || record.commit.generation > model.generation
            || record.commit.generation.get() < 2
            || record.commit.anchor.writer_epoch() != model.writer_epoch
            || (record.commit.generation == model.generation
                && record.commit.anchor != model.anchor())
        {
            return Err(invalid());
        }
    }
    if contents != model.incoming_content_claims {
        return Err(invalid());
    }
    Ok(())
}
