//! Disposable private-account changes; only `CommitIncoming` can install them.

use super::{
    AccountState, Consumption, Curve25519PublicKey, EndpointError, EvidenceStorageKeys,
    ExpiryBucket, LocalOlmAccountRecord, OpaqueStateHandle, OwnedSender, RepositoryContractModel,
    SessionConfig, StoreAnchor, Zeroizing, aad, aead_seal, claim, encode, load, rejected,
    sealed_state, state_aead_nonce, validate,
};
use vodozemac::olm::{PreKeyMessage, Session};
use wobbegong_secure_repository::{IncomingPrekeyAdvance, StateAeadNonce};

/// Private, non-cloneable preparation. No transaction or public decrypt API.
pub(in crate::integration_evidence) struct PreparedConsumption {
    state: AccountState,
    expected: StoreAnchor,
    public: [u8; 32],
    pub(in crate::integration_evidence) claim: OpaqueStateHandle,
    pub(in crate::integration_evidence) expiry: ExpiryBucket,
}

impl PreparedConsumption {
    // Invoke only after canonical event/device authorization. All earlier
    // account state was authenticated against this exact anchor by load().
    pub(in crate::integration_evidence) fn finish(
        mut self,
        repository: &RepositoryContractModel,
        keys: &EvidenceStorageKeys<'_>,
        owner: &OwnedSender<'_>,
        replay: OpaqueStateHandle,
    ) -> Result<(IncomingPrekeyAdvance, StateAeadNonce), EndpointError> {
        repository
            .verify_anchor(self.expected)
            .map_err(|_| rejected())?;
        if repository.incoming_commit(replay).is_some() || repository.has_prekey_claim(self.claim) {
            return Err(rejected());
        }
        let prior_revision = self.state.revision;
        let revision = prior_revision.checked_add(1).ok_or_else(rejected)?;
        let entry = self
            .state
            .entries
            .iter_mut()
            .find(|entry| entry.bundle.one_time_key == self.public)
            .ok_or_else(rejected)?;
        if entry.consumed.is_some() {
            return Err(rejected());
        }
        entry.consumed = Some(Consumption { revision, replay });
        // The latest full batch is retained to refuse spent exact retries.
        // Older consumed rows need not remain in the private issuance ledger;
        // their immutable incoming receipt/prekey claim stays in the repository.
        self.state
            .entries
            .retain(|entry| entry.sequence == self.state.last_sequence || entry.consumed.is_none());
        self.state.revision = revision;
        self.state.consumption_format = true;
        validate(&self.state, owner)?;
        let plaintext = encode(&self.state, keys)?;
        let nonce = state_aead_nonce()?;
        let identity = repository.identity_state().ok_or_else(rejected)?;
        let sealed = sealed_state(&aead_seal(
            keys.ratchet,
            nonce.as_bytes(),
            &plaintext,
            &aad(
                repository,
                identity.identity_commitment(),
                identity.local_device_commitment(),
                revision,
            ),
        )?)?;
        let record = LocalOlmAccountRecord::new(
            identity.identity_commitment(),
            identity.local_device_commitment(),
            revision,
            sealed,
            nonce,
        )
        .map_err(|_| rejected())?;
        Ok((
            IncomingPrekeyAdvance::new(prior_revision, record).map_err(|_| rejected())?,
            nonce,
        ))
    }
}

/// Decrypts using a freshly authenticated disposable account, never a held role.
/// The caller must authenticate the peer before entry and the plaintext before
/// finish. Error/drop leaves both the caller's account and repository unchanged.
pub(in crate::integration_evidence) fn prepare_consumption(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    sender_identity: Curve25519PublicKey,
    message: &PreKeyMessage,
    current: ExpiryBucket,
) -> Result<(Session, Zeroizing<Vec<u8>>, PreparedConsumption), EndpointError> {
    repository.verify_anchor(expected).map_err(|_| rejected())?;
    let mut state = load(repository, keys, owner)?.ok_or_else(rejected)?;
    let public = message.one_time_key().to_bytes();
    let entry = state
        .entries
        .iter()
        .find(|entry| entry.bundle.one_time_key == public)
        .ok_or_else(rejected)?;
    let claim = claim(entry)?;
    let expiry = entry.bundle.expiry;
    if entry.consumed.is_some() || expiry <= current || repository.has_prekey_claim(claim) {
        return Err(rejected());
    }
    let before = state.account.stored_one_time_key_count();
    let opened = state
        .account
        .create_inbound_session(SessionConfig::version_1(), sender_identity, message)
        .map_err(|_| rejected())?;
    let plaintext = Zeroizing::new(opened.plaintext);
    if before.checked_sub(1) != Some(state.account.stored_one_time_key_count())
        || state
            .account
            .one_time_keys()
            .values()
            .any(|key| key.to_bytes() == public)
    {
        return Err(rejected());
    }
    Ok((
        opened.session,
        plaintext,
        PreparedConsumption {
            state,
            expected,
            public,
            claim,
            expiry,
        },
    ))
}
