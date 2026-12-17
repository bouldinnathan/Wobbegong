//! Persistent contact-operation bookkeeping; never prompt or native authority.
use super::{
    BTreeSet, ContractCommit, Debug, Formatter, MAX_STATE_AEAD_NONCES, OpaqueStateHandle,
    PinnedContactHistoryRecord, RepositoryContractModel, RepositoryError, RepositoryMutation,
    SealedState, StateAeadNonce, insert_unique_bounded,
};

/// Fixed retained operation count. There is no eviction, identifier reuse or reset.
pub const MAX_CONTACT_CONFIRMATION_INTENTS: usize = 1024;
/// Sealed immutable intent metadata; complete histories stay in their own records.
pub const MAX_CONTACT_CONFIRMATION_INTENT_BYTES: usize = 1024;

/// Opaque commitments to one local owner, comparison and exact intended target.
/// The endpoint must authenticate the sealed intent and every commitment.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ContactConfirmationBindingV1 {
    pub(super) local: OpaqueStateHandle,
    pub(super) local_history: OpaqueStateHandle,
    pub(super) peer: OpaqueStateHandle,
    pub(super) candidate: OpaqueStateHandle,
    pub(super) expected: Option<OpaqueStateHandle>,
    pub(super) context: OpaqueStateHandle,
}
impl ContactConfirmationBindingV1 {
    /// Constructs data only; refuses a self-contact. No authorization is inferred.
    /// # Errors
    /// Local and peer identity commitments are identical.
    pub fn new(
        local: OpaqueStateHandle,
        local_history: OpaqueStateHandle,
        peer: OpaqueStateHandle,
        candidate: OpaqueStateHandle,
        expected: Option<OpaqueStateHandle>,
        context: OpaqueStateHandle,
    ) -> Result<Self, RepositoryError> {
        if local == peer {
            return Err(invalid());
        }
        Ok(Self {
            local,
            local_history,
            peer,
            candidate,
            expected,
            context,
        })
    }
    /// Original local identity commitment.
    #[must_use]
    pub const fn local_identity(self) -> OpaqueStateHandle {
        self.local
    }
    /// Exact local history at admission; later history changes require fresh work.
    #[must_use]
    pub const fn local_history(self) -> OpaqueStateHandle {
        self.local_history
    }
    /// Exact peer identity commitment.
    #[must_use]
    pub const fn peer_identity(self) -> OpaqueStateHandle {
        self.peer
    }
    /// Complete candidate history commitment, not a caller-selected successor.
    #[must_use]
    pub const fn candidate_history(self) -> OpaqueStateHandle {
        self.candidate
    }
    /// Original comparison's exact predecessor, or genuine absence.
    #[must_use]
    pub const fn expected_history(self) -> Option<OpaqueStateHandle> {
        self.expected
    }
    /// Endpoint-authenticated one-use ceremony context, including its original
    /// fresh challenge. Reusing this commitment under another operation is refused.
    #[must_use]
    pub const fn context(self) -> OpaqueStateHandle {
        self.context
    }
}

/// One immutable sealed intent and internal operation identity, never GUI syntax.
#[derive(Clone, Eq, PartialEq)]
pub struct ContactConfirmationIntentV1 {
    pub(super) operation: OpaqueStateHandle,
    pub(super) binding: ContactConfirmationBindingV1,
    pub(super) sealed: SealedState,
    pub(super) nonce: StateAeadNonce,
}
impl ContactConfirmationIntentV1 {
    /// Takes bounded already sealed metadata. The endpoint authenticates its AEAD
    /// and exact input binding before every use. This checks structure only.
    /// # Errors
    /// Metadata length/backing is oversized or the binding names a self-contact.
    pub fn new(
        operation: OpaqueStateHandle,
        binding: ContactConfirmationBindingV1,
        sealed: SealedState,
        nonce: StateAeadNonce,
    ) -> Result<Self, RepositoryError> {
        let value = Self {
            operation,
            binding,
            sealed,
            nonce,
        };
        value.validate()?;
        Ok(value)
    }
    pub(super) fn validate(&self) -> Result<(), RepositoryError> {
        if self.binding.local == self.binding.peer
            || self.sealed.as_bytes().is_empty()
            || self.sealed.0.capacity() > MAX_CONTACT_CONFIRMATION_INTENT_BYTES
            || self.sealed.as_bytes().len() > MAX_CONTACT_CONFIRMATION_INTENT_BYTES
        {
            return Err(invalid());
        }
        Ok(())
    }
    /// Internal persistent operation identity; carries no permission to retry.
    #[must_use]
    pub const fn operation(&self) -> OpaqueStateHandle {
        self.operation
    }
    /// Immutable comparison/owner commitments.
    #[must_use]
    pub const fn binding(&self) -> ContactConfirmationBindingV1 {
        self.binding
    }
    /// Exact sealed intent bytes retained across interruption; no raw credential.
    #[must_use]
    pub const fn sealed_intent(&self) -> &SealedState {
        &self.sealed
    }
    /// Original claimed state-encryption nonce.
    #[must_use]
    pub const fn intent_nonce(&self) -> StateAeadNonce {
        self.nonce
    }
}

/// Closed operation state. None of these states grants permission for new effects.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ContactConfirmationPhaseV1 {
    /// Intent persisted; this journal has not atomically recorded its pin effect.
    Prepared,
    /// Exact successor pin and operation result were installed in one transaction.
    Applied,
    /// Exact candidate already existed at this operation's atomic verification.
    AlreadyApplied,
    /// Explicitly retired without application through this operation.
    Abandoned,
}

/// Exact prepared record identity. Stored metadata is not fresh authorization.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ContactConfirmationClaimV1 {
    pub(super) operation: OpaqueStateHandle,
    pub(super) begin: ContractCommit,
}
impl ContactConfirmationClaimV1 {
    /// Combines identifiers only. Mutation admission requires their exact record.
    #[must_use]
    pub const fn new(operation: OpaqueStateHandle, begin: ContractCommit) -> Self {
        Self { operation, begin }
    }
    /// Internal operation identifier.
    #[must_use]
    pub const fn operation(self) -> OpaqueStateHandle {
        self.operation
    }
    /// Exact original preparation commit, not live custody or an effect receipt.
    #[must_use]
    pub const fn begin_commit(self) -> ContractCommit {
        self.begin
    }
}

/// Atomic application candidate; no caller can select the retained binding.
#[derive(Clone, Eq, PartialEq)]
pub struct ContactConfirmationApplyV1 {
    pub(super) claim: ContactConfirmationClaimV1,
    pub(super) history: Option<PinnedContactHistoryRecord>,
}
impl ContactConfirmationApplyV1 {
    /// `None` asks only to record authenticated exact existing state; the endpoint
    /// must authenticate that state, and the model verifies its bound digest.
    #[must_use]
    pub const fn new(
        claim: ContactConfirmationClaimV1,
        history: Option<PinnedContactHistoryRecord>,
    ) -> Self {
        Self { claim, history }
    }
}

/// Immutable intent plus monotonically recorded result. No removal/reset exists.
#[derive(Clone, Eq, PartialEq)]
pub struct ContactConfirmationRecordV1 {
    pub(super) intent: ContactConfirmationIntentV1,
    pub(super) begin: ContractCommit,
    pub(super) terminal: Option<ContractCommit>,
    pub(super) phase: ContactConfirmationPhaseV1,
}
impl ContactConfirmationRecordV1 {
    /// Original exact immutable intent.
    #[must_use]
    pub const fn intent(&self) -> &ContactConfirmationIntentV1 {
        &self.intent
    }
    /// Exact original claim, not permission for restart replay.
    #[must_use]
    pub const fn claim(&self) -> ContactConfirmationClaimV1 {
        ContactConfirmationClaimV1::new(self.intent.operation, self.begin)
    }
    /// Stored operation state; the native endpoint must authenticate custody.
    #[must_use]
    pub const fn phase(&self) -> ContactConfirmationPhaseV1 {
        self.phase
    }
    /// Commit recording this operation's terminal result. For `AlreadyApplied` it
    /// is NOT a fabricated historical contact-installation commit.
    #[must_use]
    pub const fn result_commit(&self) -> Option<ContractCommit> {
        self.terminal
    }
}
macro_rules! redacted {
    ($($name:ident),+ $(,)?) => {$(impl Debug for $name {
        fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result { f.write_str(concat!(stringify!($name), "([REDACTED])")) }
    })+};
}
redacted!(
    ContactConfirmationBindingV1,
    ContactConfirmationIntentV1,
    ContactConfirmationPhaseV1,
    ContactConfirmationClaimV1,
    ContactConfirmationApplyV1,
    ContactConfirmationRecordV1
);
const fn invalid() -> RepositoryError {
    RepositoryError::InvalidContactConfirmation
}

impl RepositoryContractModel {
    /// Reads retained structural evidence only, after native authentication.
    #[must_use]
    pub fn contact_confirmation(
        &self,
        operation: OpaqueStateHandle,
    ) -> Option<&ContactConfirmationRecordV1> {
        self.contact_confirmations.get(&operation)
    }
    /// Bounded canonical-order enumeration for future authenticated reconciliation.
    pub fn contact_confirmations(&self) -> impl Iterator<Item = &ContactConfirmationRecordV1> {
        self.contact_confirmations.values()
    }

    /// Returns the retained commitment consumed with an accepted contact, if
    /// this operation used the invite-aware confirmation path.
    #[must_use]
    pub fn contact_invite_commitment(
        &self,
        operation: OpaqueStateHandle,
    ) -> Option<OpaqueStateHandle> {
        self.contact_invite_commitments.get(&operation).copied()
    }

    fn require_contact_local(
        &self,
        binding: ContactConfirmationBindingV1,
    ) -> Result<(), RepositoryError> {
        if self
            .identity_state
            .as_ref()
            .is_none_or(|r| r.identity_commitment != binding.local)
            || self.identity_history_state.as_ref().is_none_or(|r| {
                r.identity_commitment != binding.local || r.history_digest != binding.local_history
            })
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(super) fn contact_prepared_for(&self, peer: OpaqueStateHandle) -> bool {
        self.contact_confirmations.values().any(|r| {
            r.intent.binding.peer == peer && r.phase == ContactConfirmationPhaseV1::Prepared
        })
    }
    fn claim_contact_nonce(&mut self, nonce: StateAeadNonce) -> Result<(), RepositoryError> {
        insert_unique_bounded(
            &mut self.state_aead_nonces,
            nonce,
            MAX_STATE_AEAD_NONCES,
            RepositoryError::StateAeadNonceReuse,
        )
    }
    pub(super) fn begin_contact_confirmation(
        &mut self,
        intent: ContactConfirmationIntentV1,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        self.begin_contact_confirmation_inner(intent, None, commit)
    }

    pub(super) fn begin_contact_confirmation_with_invite(
        &mut self,
        intent: ContactConfirmationIntentV1,
        invite_commitment: OpaqueStateHandle,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        self.begin_contact_confirmation_inner(intent, Some(invite_commitment), commit)
    }

    fn begin_contact_confirmation_inner(
        &mut self,
        intent: ContactConfirmationIntentV1,
        invite_commitment: Option<OpaqueStateHandle>,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        intent.validate()?;
        self.require_contact_local(intent.binding)?;
        let current = self
            .pinned_contact_history(intent.binding.peer)
            .map(PinnedContactHistoryRecord::history_digest);
        if self.contact_confirmations.contains_key(&intent.operation)
            || self
                .contact_confirmations
                .values()
                .any(|r| r.intent.binding.context == intent.binding.context)
            || self.contact_prepared_for(intent.binding.peer)
            || invite_commitment.is_some_and(|invite| {
                self.contact_invite_commitments
                    .iter()
                    .any(|(operation, prior)| {
                        *prior == invite
                            && self
                                .contact_confirmations
                                .get(operation)
                                .is_some_and(|record| {
                                    record.phase != ContactConfirmationPhaseV1::Abandoned
                                })
                    })
            })
            || (current != intent.binding.expected && current != Some(intent.binding.candidate))
        {
            return Err(invalid());
        }
        if self.contact_confirmations.len() >= MAX_CONTACT_CONFIRMATION_INTENTS {
            return Err(RepositoryError::CapacityExceeded);
        }
        self.claim_contact_nonce(intent.nonce)?;
        let operation = intent.operation;
        self.contact_confirmations.insert(
            operation,
            ContactConfirmationRecordV1 {
                intent,
                begin: commit,
                terminal: None,
                phase: ContactConfirmationPhaseV1::Prepared,
            },
        );
        if let Some(invite) = invite_commitment {
            self.contact_invite_commitments.insert(operation, invite);
        }
        Ok(())
    }
    fn contact_binding_for(
        &self,
        claim: ContactConfirmationClaimV1,
    ) -> Result<ContactConfirmationBindingV1, RepositoryError> {
        let record = self
            .contact_confirmations
            .get(&claim.operation)
            .ok_or(invalid())?;
        if record.begin != claim.begin
            || record.phase != ContactConfirmationPhaseV1::Prepared
            || record.terminal.is_some()
        {
            return Err(invalid());
        }
        Ok(record.intent.binding)
    }
    pub(super) fn apply_contact_confirmation(
        &mut self,
        apply: ContactConfirmationApplyV1,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        let binding = self.contact_binding_for(apply.claim)?;
        self.require_contact_local(binding)?;
        let phase = if let Some(history) = apply.history {
            if history.contact_identity_commitment() != binding.peer
                || history.history_digest() != binding.candidate
                || binding.expected == Some(binding.candidate)
            {
                return Err(invalid());
            }
            self.claim_contact_nonce(history.history_nonce())?;
            self.put_pinned_contact_history(binding.expected, history)?;
            ContactConfirmationPhaseV1::Applied
        } else {
            if self
                .pinned_contact_history(binding.peer)
                .map(PinnedContactHistoryRecord::history_digest)
                != Some(binding.candidate)
            {
                return Err(invalid());
            }
            ContactConfirmationPhaseV1::AlreadyApplied
        };
        self.finish_contact_confirmation(apply.claim, phase, commit)
    }
    pub(super) fn abandon_contact_confirmation(
        &mut self,
        claim: ContactConfirmationClaimV1,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        self.contact_binding_for(claim)?;
        // Trusted native caller must first establish exclusive custody/quiescence.
        // This never licenses a stored ceremony or executes the abandoned effect.
        self.finish_contact_confirmation(claim, ContactConfirmationPhaseV1::Abandoned, commit)
    }
    fn finish_contact_confirmation(
        &mut self,
        claim: ContactConfirmationClaimV1,
        phase: ContactConfirmationPhaseV1,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        self.contact_binding_for(claim)?;
        let record = self
            .contact_confirmations
            .get_mut(&claim.operation)
            .ok_or(invalid())?;
        record.phase = phase;
        record.terminal = Some(commit);
        Ok(())
    }
}

pub(super) fn validate_coupling(mutations: &[RepositoryMutation]) -> Result<(), RepositoryError> {
    if mutations.len() != 1
        && mutations.iter().any(|m| {
            matches!(
                m,
                RepositoryMutation::BeginContactConfirmation(_)
                    | RepositoryMutation::BeginContactConfirmationWithInvite { .. }
                    | RepositoryMutation::ApplyContactConfirmation(_)
                    | RepositoryMutation::AbandonContactConfirmation(_)
            )
        })
    {
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn validate_model(model: &RepositoryContractModel) -> Result<(), RepositoryError> {
    if model.contact_confirmations.len() > MAX_CONTACT_CONFIRMATION_INTENTS
        || model.contact_invite_commitments.len() > MAX_CONTACT_CONFIRMATION_INTENTS
    {
        return Err(invalid());
    }
    let mut prepared = BTreeSet::new();
    let mut contexts = BTreeSet::new();
    let mut generations = BTreeSet::new();
    let mut active_invites = BTreeSet::new();
    for (operation, record) in &model.contact_confirmations {
        record.intent.validate()?;
        let current = model
            .pinned_contact_history(record.intent.binding.peer)
            .map(PinnedContactHistoryRecord::history_digest);
        if *operation != record.intent.operation
            || !contexts.insert(record.intent.binding.context)
            || model
                .identity_state
                .as_ref()
                .is_none_or(|r| r.identity_commitment != record.intent.binding.local)
            || model.identity_history_state.is_none()
            || !model.state_aead_nonces.contains(&record.intent.nonce)
            || (record.phase == ContactConfirmationPhaseV1::Prepared) != record.terminal.is_none()
            || (record.phase == ContactConfirmationPhaseV1::Prepared
                && !prepared.insert(record.intent.binding.peer))
        {
            return Err(invalid());
        }
        if (record.phase == ContactConfirmationPhaseV1::Prepared
            && current != record.intent.binding.expected
            && current != Some(record.intent.binding.candidate))
            || (matches!(
                record.phase,
                ContactConfirmationPhaseV1::Applied | ContactConfirmationPhaseV1::AlreadyApplied
            ) && current.is_none())
        {
            return Err(invalid());
        }
        for commit in [Some(record.begin), record.terminal].into_iter().flatten() {
            if commit.generation() != commit.anchor().generation()
                || commit.anchor().writer_epoch() != model.writer_epoch
                || commit.generation() > model.generation
                || (commit.generation() == model.generation && commit.anchor() != model.anchor())
                || !generations.insert(commit.generation())
            {
                return Err(invalid());
            }
        }
        if record
            .terminal
            .is_some_and(|c| c.generation() <= record.begin.generation())
        {
            return Err(invalid());
        }
    }
    for (operation, invite) in &model.contact_invite_commitments {
        let record = model
            .contact_confirmations
            .get(operation)
            .ok_or_else(invalid)?;
        if record.phase != ContactConfirmationPhaseV1::Abandoned && !active_invites.insert(*invite)
        {
            return Err(invalid());
        }
    }
    Ok(())
}
