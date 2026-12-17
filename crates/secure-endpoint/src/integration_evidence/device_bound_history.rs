//! Separate storage admission for schema-26/profile-6 identity histories.
//!
//! No legacy AAD, history decoder, or bare-manifest conversion is tried here.
//! Opaque repository records retain their existing encoding; their encrypted
//! payloads have distinct, profile-bound purposes. This remains evidence only.

use super::recovery_delete::identity_commitment;
use super::{
    AEAD_NONCE_BYTES, AEAD_TAG_BYTES, EvidenceStorageKeys, aead_open, map_repository_error,
    sealed_value_nonce, state_aead_nonce,
};
#[cfg(test)]
use super::{aead_seal, sealed_state};
use crate::EndpointError;
use aes_gcm_siv::{
    Aes256GcmSiv,
    aead::{AeadInOut, KeyInit, array::Array},
};
use sha2::{Digest, Sha256};
use wobbegong_secure_identity::VerifiedContact;
#[cfg(feature = "native-linux-integration-evidence")]
use wobbegong_secure_identity::{DeviceId, TransitionAction};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, DEVICE_BOUND_PROFILE_ID_V1, DeviceBoundDecodeLimits,
    IDENTITY_HISTORY_SCHEMA_ID_V2, MAX_IDENTITY_HISTORY_BYTES_V2,
    decode_canonical_identity_history_v2,
};
use wobbegong_secure_repository::{
    ContractCommit, IdentityHistoryStateRecord, OpaqueStateHandle, PinnedContactHistoryRecord,
    RepositoryContractModel, RepositoryMutation, RepositoryTransaction, SealedState,
    StateAeadNonce, StoreAnchor,
};
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "device_bound_history_tests.rs"]
mod tests;

const IDENTITY_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-bound-identity-history\0";
const CONTACT_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-bound-contact-history\0";
const MAX_SEALED_HISTORY_BYTES: usize =
    MAX_IDENTITY_HISTORY_BYTES_V2 + 1 + AEAD_NONCE_BYTES + AEAD_TAG_BYTES;

#[derive(Clone, Copy)]
enum HistoryPurpose {
    Identity,
    Contact,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct HistoryMetadata {
    identity: OpaqueStateHandle,
    generation: u64,
    manifest_digest: OpaqueStateHandle,
    history_digest: OpaqueStateHandle,
}

impl HistoryMetadata {
    fn from_history(history: &CanonicalIdentityHistoryV2) -> Result<Self, EndpointError> {
        let manifest = history.current_manifest().manifest();
        Ok(Self {
            identity: identity_commitment(manifest.identity_root())?,
            generation: manifest.generation(),
            manifest_digest: OpaqueStateHandle::from_opaque_bytes(
                manifest.manifest_hash().to_bytes(),
            )
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
            history_digest: OpaqueStateHandle::from_opaque_bytes(
                Sha256::digest(history.as_bytes()).into(),
            )
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
        })
    }

    fn aad(self, purpose: HistoryPurpose) -> Vec<u8> {
        let domain = match purpose {
            HistoryPurpose::Identity => IDENTITY_AAD_DOMAIN,
            HistoryPurpose::Contact => CONTACT_AAD_DOMAIN,
        };
        let mut aad = Vec::with_capacity(domain.len() + 108);
        aad.extend_from_slice(domain);
        aad.extend_from_slice(&IDENTITY_HISTORY_SCHEMA_ID_V2.to_be_bytes());
        aad.extend_from_slice(&DEVICE_BOUND_PROFILE_ID_V1.to_be_bytes());
        aad.extend_from_slice(&self.identity.as_bytes());
        aad.extend_from_slice(&self.generation.to_be_bytes());
        aad.extend_from_slice(&self.manifest_digest.as_bytes());
        aad.extend_from_slice(&self.history_digest.as_bytes());
        aad
    }
}

pub(super) fn seal_identity_history_record_v2(
    history: &CanonicalIdentityHistoryV2,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<IdentityHistoryStateRecord, EndpointError> {
    let metadata = HistoryMetadata::from_history(history)?;
    let (sealed, nonce) = seal_history(history, metadata, HistoryPurpose::Identity, keys)?;
    IdentityHistoryStateRecord::new(
        metadata.identity,
        metadata.generation,
        metadata.manifest_digest,
        metadata.history_digest,
        sealed,
        nonce,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)
}

// The caller must first verify its external anchor (or native custody anchor).
pub(crate) fn open_identity_history_record_v2(
    repository: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CanonicalIdentityHistoryV2, EndpointError> {
    let record = repository
        .identity_history_state()
        .ok_or(EndpointError::RecoveryUnavailable)?;
    let identity = repository
        .identity_state()
        .ok_or(EndpointError::RecoveryUnavailable)?;
    if identity.identity_commitment() != record.identity_commitment()
        || identity.manifest_generation() != record.current_generation()
        || identity.manifest_digest() != record.current_manifest_digest()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    open_history(
        repository,
        HistoryMetadata {
            identity: record.identity_commitment(),
            generation: record.current_generation(),
            manifest_digest: record.current_manifest_digest(),
            history_digest: record.history_digest(),
        },
        record.sealed_history(),
        record.history_nonce(),
        HistoryPurpose::Identity,
        keys,
    )
}

fn seal_history(
    history: &CanonicalIdentityHistoryV2,
    metadata: HistoryMetadata,
    purpose: HistoryPurpose,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(SealedState, StateAeadNonce), EndpointError> {
    let nonce = state_aead_nonce()?;
    let sealed = SealedState::from_owned_sealed_bytes(history_ciphertext(
        keys.ratchet,
        nonce.as_bytes(),
        history.as_bytes(),
        &metadata.aad(purpose),
    )?)
    .map_err(|_| EndpointError::StateSealFailure)?;
    Ok((sealed, nonce))
}

// The same AEAD/version/nonce/tag representation as aead_seal, using a single
// exact-capacity owned buffer. On any failure the possibly partial plaintext is
// zeroized. Only ciphertext is moved into the bounded repository-owned wrapper.
fn history_ciphertext(
    key: &[u8; 32],
    nonce: [u8; AEAD_NONCE_BYTES],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, EndpointError> {
    if plaintext.len() > MAX_IDENTITY_HISTORY_BYTES_V2 {
        return Err(EndpointError::EnvelopeBounds);
    }
    let prefix = 1 + AEAD_NONCE_BYTES;
    let length = prefix + plaintext.len() + AEAD_TAG_BYTES;
    let mut output = Zeroizing::new(Vec::with_capacity(length));
    output.push(super::SEALED_VALUE_VERSION);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(plaintext);
    let tag = Aes256GcmSiv::new(&Array(*key))
        .encrypt_inout_detached(&Array(nonce), aad, (&mut output[prefix..]).into())
        .map_err(|_| EndpointError::StateSealFailure)?;
    output.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *output))
}

fn open_history(
    repository: &RepositoryContractModel,
    metadata: HistoryMetadata,
    sealed: &SealedState,
    nonce: StateAeadNonce,
    purpose: HistoryPurpose,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CanonicalIdentityHistoryV2, EndpointError> {
    if sealed.as_bytes().len() > MAX_SEALED_HISTORY_BYTES
        || sealed_value_nonce(sealed)? != nonce
        || !repository.has_state_aead_nonce(nonce)
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        sealed.as_bytes(),
        &metadata.aad(purpose),
    )?);
    let history = decode_canonical_identity_history_v2(
        plaintext.as_slice(),
        DeviceBoundDecodeLimits::default(),
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    // Erase the decrypted scratch before metadata hashing allocates again.
    drop(plaintext);
    if HistoryMetadata::from_history(&history)? != metadata {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(history)
}

pub(super) fn open_pinned_history_record_v2(
    repository: &RepositoryContractModel,
    record: &PinnedContactHistoryRecord,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CanonicalIdentityHistoryV2, EndpointError> {
    open_history(
        repository,
        HistoryMetadata {
            identity: record.contact_identity_commitment(),
            generation: record.current_generation(),
            manifest_digest: record.current_manifest_digest(),
            history_digest: record.history_digest(),
        },
        record.sealed_history(),
        record.history_nonce(),
        HistoryPurpose::Contact,
        keys,
    )
}

// Only an import authenticated by the explicitly verified recovering account
// may inherit that account's contact pins. This prepares a record, not a pin
// transaction or a new independent contact verification ceremony.
pub(super) fn seal_pinned_history_record_v2_for_import(
    history: &CanonicalIdentityHistoryV2,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PinnedContactHistoryRecord, EndpointError> {
    let metadata = HistoryMetadata::from_history(history)?;
    let (sealed, nonce) = seal_history(history, metadata, HistoryPurpose::Contact, keys)?;
    PinnedContactHistoryRecord::new(
        metadata.identity,
        metadata.generation,
        metadata.manifest_digest,
        metadata.history_digest,
        sealed,
        nonce,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)
}

/// Pins a device-bound history for an out-of-band verified remote identity root.
///
/// Existing pins require an exact digest compare-and-swap and a strict complete
/// transition-prefix extension. A legacy pin is never reset, converted, or
/// replaced here, even when its manifest hash equals the candidate's hash.
/// An initial root proof does not establish network freshness of its history.
///
/// # Errors
/// Rejects stale anchors, missing/legacy local history, wrong verified roots,
/// self-pins, rollback/forks, legacy pins, nonce reuse and repository failures.
pub fn retain_pinned_contact_history_v2(
    repository: &mut RepositoryContractModel,
    expected_anchor: StoreAnchor,
    verified_contact: VerifiedContact,
    history: &CanonicalIdentityHistoryV2,
    expected_history_digest: Option<OpaqueStateHandle>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ContractCommit, EndpointError> {
    let transaction = prepare_pinned_contact_history_v2(
        repository,
        expected_anchor,
        verified_contact,
        history,
        expected_history_digest,
        keys,
    )?;
    repository
        .transact(transaction)
        .map_err(map_repository_error)
}

// Exact legacy-public admission, split only so native custody can commit the
// sealed transaction after its scoped key callback has returned.
pub(super) fn prepare_pinned_contact_history_v2(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    verified_contact: VerifiedContact,
    history: &CanonicalIdentityHistoryV2,
    expected_history_digest: Option<OpaqueStateHandle>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RepositoryTransaction, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let own = open_identity_history_record_v2(repository, keys)?;
    let root = verified_contact.identity_root();
    if root != history.current_manifest().manifest().identity_root()
        || root == own.current_manifest().manifest().identity_root()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let metadata = HistoryMetadata::from_history(history)?;
    match repository.pinned_contact_history(metadata.identity) {
        None if expected_history_digest.is_some() => {
            return Err(EndpointError::AuthorizationRollback);
        }
        None => {}
        Some(current) => {
            if expected_history_digest != Some(current.history_digest()) {
                return Err(EndpointError::AuthorizationRollback);
            }
            let current_history = open_pinned_history_record_v2(repository, current, keys)?;
            let current_len = current_history.transitions().len();
            if history.genesis_manifest() != current_history.genesis_manifest()
                || history.transitions().len() <= current_len
                || history.transitions().get(..current_len) != Some(current_history.transitions())
            {
                return Err(EndpointError::AuthorizationRollback);
            }
        }
    }
    pin_transaction(
        repository,
        expected_anchor,
        history,
        metadata,
        expected_history_digest,
        keys,
    )
}

/// Accept only a signed revocation extending an already verified contact.
#[cfg(feature = "native-linux-integration-evidence")]
pub(super) fn prepare_pinned_contact_revocation(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    candidate: &CanonicalIdentityHistoryV2,
    lost_device: DeviceId,
    accept_applied_prefix: bool,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Option<RepositoryTransaction>, EndpointError> {
    let manifest = candidate.current_manifest().manifest();
    if !manifest
        .device(lost_device)
        .is_some_and(|record| record.is_revoked())
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    let (_, current) = read_candidate_contact_history_v2(
        repository,
        expected_anchor,
        manifest.identity_root(),
        keys,
    )?;
    let current = current.ok_or(EndpointError::RecoveryUnavailable)?;
    if &current == candidate {
        return Ok(None);
    }
    if accept_applied_prefix
        && candidate.genesis_manifest() == current.genesis_manifest()
        && current.transitions().starts_with(candidate.transitions())
        && current
            .current_manifest()
            .manifest()
            .device(lost_device)
            .is_some_and(|record| record.is_revoked())
    {
        return Ok(None);
    }
    let count = current.transitions().len();
    if candidate.genesis_manifest() != current.genesis_manifest()
        || !candidate.transitions().starts_with(current.transitions())
        || !candidate.transitions()[count..]
            .iter()
            .any(|transition| transition.action() == &TransitionAction::Revoke(lost_device))
    {
        return Err(EndpointError::AuthorizationRollback);
    }
    let metadata = HistoryMetadata::from_history(candidate)?;
    let expected = repository
        .pinned_contact_history(metadata.identity)
        .ok_or(EndpointError::RecoveryUnavailable)?
        .history_digest();
    pin_transaction(
        repository,
        expected_anchor,
        candidate,
        metadata,
        Some(expected),
        keys,
    )
    .map(Some)
}

fn pin_transaction(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    history: &CanonicalIdentityHistoryV2,
    metadata: HistoryMetadata,
    expected_history_digest: Option<OpaqueStateHandle>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RepositoryTransaction, EndpointError> {
    let record = pin_record(history, metadata, keys)?;
    let nonce = record.history_nonce();
    RepositoryTransaction::new_canonical(
        repository.profile(),
        expected_anchor,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce),
            RepositoryMutation::PutPinnedContactHistory {
                expected_history_digest,
                record,
            },
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)
}

fn pin_record(
    history: &CanonicalIdentityHistoryV2,
    metadata: HistoryMetadata,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PinnedContactHistoryRecord, EndpointError> {
    let (sealed, nonce) = seal_history(history, metadata, HistoryPurpose::Contact, keys)?;
    PinnedContactHistoryRecord::new(
        metadata.identity,
        metadata.generation,
        metadata.manifest_digest,
        metadata.history_digest,
        sealed,
        nonce,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)
}

// Fixed native confirmation preparation. `local` is the current strong history
// just authenticated by native role restoration under this same anchor/key scope.
// The exact comparison is already canonical and signed. Authenticate a present
// pin against one of its two complete histories without decoding/cloning a third
// history. Metadata alone never authorizes the unchanged shortcut.
#[cfg(test)]
pub(super) fn prepare_compared_contact_history_v2(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    local: &CanonicalIdentityHistoryV2,
    comparison: &super::ClientContactComparisonV1,
    verified: VerifiedContact,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Option<RepositoryTransaction>, EndpointError> {
    let checked = check_compared_contact_history_v2(
        repository,
        expected_anchor,
        local,
        comparison,
        verified,
        keys,
    )?;
    if checked.unchanged {
        return Ok(None);
    }
    pin_transaction(
        repository,
        expected_anchor,
        checked.candidate,
        checked.metadata,
        checked.expected,
        keys,
    )
    .map(Some)
}

#[cfg(any(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
pub(super) struct CheckedContactHistory<'a> {
    local: OpaqueStateHandle,
    local_history: OpaqueStateHandle,
    candidate: &'a CanonicalIdentityHistoryV2,
    metadata: HistoryMetadata,
    expected: Option<OpaqueStateHandle>,
    invite_commitment: OpaqueStateHandle,
    unchanged: bool,
}
#[cfg(any(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
impl CheckedContactHistory<'_> {
    pub(super) const fn invite_commitment(&self) -> OpaqueStateHandle {
        self.invite_commitment
    }

    pub(super) fn binding(
        &self,
        context: OpaqueStateHandle,
    ) -> Result<wobbegong_secure_repository::ContactConfirmationBindingV1, EndpointError> {
        wobbegong_secure_repository::ContactConfirmationBindingV1::new(
            self.local,
            self.local_history,
            self.metadata.identity,
            self.metadata.history_digest,
            self.expected,
            context,
        )
        .map_err(|_| EndpointError::AuthorizationRejected)
    }
    pub(super) fn prepare_pin(
        self,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<Option<PinnedContactHistoryRecord>, EndpointError> {
        if self.unchanged {
            Ok(None)
        } else {
            pin_record(self.candidate, self.metadata, keys).map(Some)
        }
    }
}

#[cfg(any(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
pub(super) fn check_compared_contact_history_v2<'a>(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    local: &CanonicalIdentityHistoryV2,
    comparison: &'a super::ClientContactComparisonV1,
    verified: VerifiedContact,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CheckedContactHistory<'a>, EndpointError> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let local_metadata = HistoryMetadata::from_history(local)?;
    let identity = repository
        .identity_state()
        .ok_or(EndpointError::RecoveryUnavailable)?;
    let own = repository
        .identity_history_state()
        .ok_or(EndpointError::RecoveryUnavailable)?;
    if local.current_manifest().manifest().identity_root() != comparison.local_identity()
        || local_metadata.identity != identity.identity_commitment()
        || local_metadata.generation != identity.manifest_generation()
        || local_metadata.manifest_digest != identity.manifest_digest()
        || local_metadata.identity != own.identity_commitment()
        || local_metadata.generation != own.current_generation()
        || local_metadata.manifest_digest != own.current_manifest_digest()
        || local_metadata.history_digest != own.history_digest()
        || verified.identity_root() == comparison.local_identity()
        || verified.identity_root() != comparison.candidate().identity_root()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    authenticate_exact_history(
        repository,
        own.sealed_history(),
        own.history_nonce(),
        local_metadata,
        HistoryPurpose::Identity,
        local,
        keys,
    )?;
    let candidate = comparison.candidate().history();
    let previous = comparison.previous_history();
    if previous.is_some_and(|prior| {
        prior.genesis_manifest() != candidate.genesis_manifest()
            || candidate.transitions().get(..prior.transitions().len()) != Some(prior.transitions())
    }) {
        return Err(EndpointError::AuthorizationRollback);
    }
    let metadata = HistoryMetadata::from_history(candidate)?;
    let current = repository.pinned_contact_history(metadata.identity);
    let unchanged = match current {
        None if previous.is_none() => false,
        None => return Err(EndpointError::AuthorizationRollback),
        Some(record) => {
            let actual = HistoryMetadata {
                identity: record.contact_identity_commitment(),
                generation: record.current_generation(),
                manifest_digest: record.current_manifest_digest(),
                history_digest: record.history_digest(),
            };
            let unchanged = actual == metadata;
            let expected = if unchanged {
                candidate
            } else {
                let prior = previous.ok_or(EndpointError::AuthorizationRollback)?;
                if HistoryMetadata::from_history(prior)? != actual {
                    return Err(EndpointError::AuthorizationRollback);
                }
                prior
            };
            authenticate_exact_history(
                repository,
                record.sealed_history(),
                record.history_nonce(),
                actual,
                HistoryPurpose::Contact,
                expected,
                keys,
            )?;
            unchanged
        }
    };
    let expected = previous
        .map(|history| {
            OpaqueStateHandle::from_opaque_bytes(Sha256::digest(history.as_bytes()).into())
                .map_err(|_| EndpointError::RecoveryTransferRejected)
        })
        .transpose()?;
    let invite_commitment = OpaqueStateHandle::from_opaque_bytes(
        Sha256::digest(comparison.candidate().invite_bytes()).into(),
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    Ok(CheckedContactHistory {
        local: local_metadata.identity,
        local_history: local_metadata.history_digest,
        candidate,
        metadata,
        expected,
        invite_commitment,
        unchanged,
    })
}

#[cfg(any(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
fn authenticate_exact_history(
    repository: &RepositoryContractModel,
    sealed: &SealedState,
    nonce: StateAeadNonce,
    metadata: HistoryMetadata,
    purpose: HistoryPurpose,
    expected: &CanonicalIdentityHistoryV2,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    let length = expected
        .as_bytes()
        .len()
        .checked_add(1 + AEAD_NONCE_BYTES + AEAD_TAG_BYTES)
        .ok_or(EndpointError::EnvelopeBounds)?;
    // Bound before decryption allocates. Neither an unexpected stored history
    // nor forged metadata can increase this request's admitted scratch allowance.
    if length > MAX_SEALED_HISTORY_BYTES
        || sealed.as_bytes().len() != length
        || sealed_value_nonce(sealed)? != nonce
        || !repository.has_state_aead_nonce(nonce)
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        sealed.as_bytes(),
        &metadata.aad(purpose),
    )?);
    if plaintext.as_slice() != expected.as_bytes() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(())
}

/// Authenticates and replays an existing strong pin for a verified remote root.
///
/// The returned public history is a snapshot, not a live signing capability or
/// network-freshness proof. No legacy decoder or automatic migration is used.
///
/// # Errors
/// Rejects stale anchors, missing/legacy local state or pins, self-pins, altered
/// metadata, unclaimed/mismatched nonces, invalid proofs and oversized state.
pub fn read_pinned_contact_history_v2(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    verified_contact: VerifiedContact,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CanonicalIdentityHistoryV2, EndpointError> {
    read_optional_pinned_contact_history_v2(repository, expected_anchor, verified_contact, keys)?
        .ok_or(EndpointError::RecoveryUnavailable)
}

// Private selector for already retained client context. This authenticates the
// stored pin, including its local history, but never creates VerifiedContact.
pub(super) fn read_pinned_root_history(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    root: wobbegong_secure_identity::IdentityRoot,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CanonicalIdentityHistoryV2, EndpointError> {
    read_candidate_contact_history_v2(repository, expected_anchor, root, keys)?
        .1
        .ok_or(EndpointError::RecoveryUnavailable)
}

// Absence is a legitimate authenticated lookup result, never a substitute for
// decoding a present legacy, malformed or unauthenticated pin.
pub(super) fn read_optional_pinned_contact_history_v2(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    verified_contact: VerifiedContact,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Option<CanonicalIdentityHistoryV2>, EndpointError> {
    read_candidate_contact_history_v2(
        repository,
        expected_anchor,
        verified_contact.identity_root(),
        keys,
    )
    .map(|(_, history)| history)
}

// Read-only candidate inspection does not mint VerifiedContact. This helper is
// crate-private and cannot pin, write, grant comparison or accept a GUI reference.
pub(super) fn read_candidate_contact_history_v2(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    root: wobbegong_secure_identity::IdentityRoot,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<
    (
        wobbegong_secure_identity::IdentityRoot,
        Option<CanonicalIdentityHistoryV2>,
    ),
    EndpointError,
> {
    repository
        .verify_anchor(expected_anchor)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let local = {
        let own = open_identity_history_record_v2(repository, keys)?;
        own.current_manifest().manifest().identity_root()
    };
    if root == local {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let history = repository
        .pinned_contact_history(identity_commitment(root)?)
        .map(|record| open_pinned_history_record_v2(repository, record, keys))
        .transpose()?;
    Ok((local, history))
}

#[cfg(test)]
mod sealing_allocation_tests {
    use super::*;

    #[test]
    fn one_buffer_history_aead_matches_prior_bytes_and_exact_capacity() {
        for length in [0, 1, 15, 16, 17, 4096, MAX_IDENTITY_HISTORY_BYTES_V2] {
            let plaintext = vec![93; length];
            let sealed =
                history_ciphertext(&[91; 32], [92; 12], &plaintext, b"fixed-history-aad").unwrap();
            assert_eq!(
                sealed,
                aead_seal(&[91; 32], [92; 12], &plaintext, b"fixed-history-aad").unwrap()
            );
            assert_eq!(
                sealed.capacity(),
                length + 1 + AEAD_NONCE_BYTES + AEAD_TAG_BYTES
            );
            assert_eq!(
                aead_open(&[91; 32], &sealed, b"fixed-history-aad").unwrap(),
                plaintext
            );
            let pointer = sealed.as_ptr();
            let owned = SealedState::from_owned_sealed_bytes(sealed).unwrap();
            assert_eq!(owned.as_bytes().as_ptr(), pointer);
            assert!(aead_open(&[91; 32], owned.as_bytes(), b"other-purpose").is_err());
        }
        assert_eq!(
            history_ciphertext(
                &[91; 32],
                [92; 12],
                &vec![93; MAX_IDENTITY_HISTORY_BYTES_V2 + 1],
                b"fixed-history-aad"
            ),
            Err(EndpointError::EnvelopeBounds)
        );
    }
}
