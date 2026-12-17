//! Owned, encrypted bootstrap-key issuance and atomic incoming consumption.
//!
//! Vodozemac's "unpublished" map remains intact: this endpoint's authenticated
//! ledger owns issuance, not a remote server's publication flag. Expiry does not
//! erase private keys. Pool exhaustion refuses before generation, never evicts.

mod consumption;
pub(super) use consumption::prepare_consumption;

use super::owned_dm::{OwnedSender, historical_manifest};
use super::{
    Account, ContractCommit, EndpointError, EvidenceStorageKeys, ExpiryBucket,
    OlmOneTimePrekeyBundleV1, OpaqueStateHandle, RepositoryContractModel, RepositoryMutation,
    RepositoryTransaction, StoreAnchor, aead_open, aead_seal, authorize_recipient_device,
    olm_one_time_prekey_authorization_statement, prekey_claim, sealed_state, sealed_value_nonce,
    state_aead_nonce, validate_prekey_bundle, validate_sender_account,
};
use ed25519_dalek::Signer;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use vodozemac::{
    Curve25519PublicKey,
    olm::{AccountPickle, OlmMessage, SessionConfig},
};
use wobbegong_secure_identity::ManifestHash;
use wobbegong_secure_repository::{LocalOlmAccountRecord, MAX_LOCAL_OLM_ACCOUNT_BYTES};
use zeroize::Zeroizing;

/// The evidence API cannot issue keys for a production endpoint.
pub const PRODUCTION_OWNED_PREKEY_ISSUANCE_ENABLED: bool = false;
/// Maximum retained private OTKs and public issuance entries for this device.
pub const MAX_OUTSTANDING_OWNED_PREKEYS_V1: usize = 50;
const MAGIC: &[u8; 8] = b"WBGOTK01";
const CONSUMED_MAGIC: &[u8; 8] = b"WBGOTK02";
const AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.local-olm-account\0";
const SEALED_OVERHEAD: usize = 29;
const MAX_PLAINTEXT: usize = MAX_LOCAL_OLM_ACCOUNT_BYTES - SEALED_OVERHEAD;

/// Fixed issuance intent. No private key, signing callback, route or state path.
///
/// Sequences begin at one and increase exactly once per accepted batch. Only
/// the latest exact wholly unconsumed batch can be retried. A partly consumed
/// latest batch refuses; use an explicit next sequence to replenish. `current` is caller-observed evidence
/// time, not a trusted clock; equality with expiry refuses. No network publishes.
#[derive(Clone, Copy)]
pub struct OwnedPrekeyIssueRequestV1 {
    sequence: u64,
    manifest_generation: u64,
    count: usize,
    expiry: ExpiryBucket,
    current: ExpiryBucket,
}

impl OwnedPrekeyIssueRequestV1 {
    /// Constructs bounded intent; the unlocked owner authenticates its context.
    ///
    /// # Errors
    /// Zero sequence/generation, count outside 1..=50, or expired intent refuses.
    pub fn new(
        sequence: u64,
        manifest_generation: u64,
        count: usize,
        expiry: ExpiryBucket,
        current: ExpiryBucket,
    ) -> Result<Self, EndpointError> {
        if sequence == 0
            || manifest_generation == 0
            || count == 0
            || count > MAX_OUTSTANDING_OWNED_PREKEYS_V1
            || expiry <= current
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(Self {
            sequence,
            manifest_generation,
            count,
            expiry,
            current,
        })
    }
}

impl Debug for OwnedPrekeyIssueRequestV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedPrekeyIssueRequestV1([REDACTED])")
    }
}

/// Authenticated local issuance counters, not a remote publication observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnedPrekeyInventoryV1 {
    last_sequence: u64,
    outstanding: usize,
}
impl OwnedPrekeyInventoryV1 {
    /// Zero before first issuance; exact next issuance is this value plus one.
    #[must_use]
    pub const fn last_sequence(&self) -> u64 {
        self.last_sequence
    }
    /// Includes expired keys: no automatic private-key retirement is implemented.
    #[must_use]
    pub const fn outstanding(&self) -> usize {
        self.outstanding
    }
    /// Remaining capacity without evicting any previously issued private key.
    #[must_use]
    pub const fn remaining_capacity(&self) -> usize {
        MAX_OUTSTANDING_OWNED_PREKEYS_V1 - self.outstanding
    }
}

/// Only committed, signed public bundles. Not native durability or publication.
pub struct OwnedPrekeyIssueOutcomeV1 {
    bundles: Vec<OlmOneTimePrekeyBundleV1>,
    commit: Option<ContractCommit>,
}
impl OwnedPrekeyIssueOutcomeV1 {
    /// Borrows the exact signed public batch in deterministic public-key order.
    #[must_use]
    pub fn bundles(&self) -> &[OlmOneTimePrekeyBundleV1] {
        &self.bundles
    }
    /// `None` for an authenticated exact latest retry; no original receipt is invented.
    #[must_use]
    pub const fn contract_commit(&self) -> Option<ContractCommit> {
        self.commit
    }
}
impl Debug for OwnedPrekeyIssueOutcomeV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedPrekeyIssueOutcomeV1([REDACTED])")
    }
}

struct Entry {
    sequence: u64,
    bundle: OlmOneTimePrekeyBundleV1,
    consumed: Option<Consumption>,
}
struct Consumption {
    revision: u64,
    replay: OpaqueStateHandle,
}
struct AccountState {
    account: Account,
    revision: u64,
    last_sequence: u64,
    last_count: usize,
    last_generation: u64,
    last_expiry: ExpiryBucket,
    entries: Vec<Entry>,
    consumption_format: bool,
}

/// No plaintext account, signing key or ratchet survives preparation.
pub(super) struct PreparedOwnedPrekeys {
    transaction: Option<RepositoryTransaction>,
    bundles: Vec<OlmOneTimePrekeyBundleV1>,
    expected_commit: Option<StoreAnchor>,
}

#[derive(Clone, Copy)]
pub(super) enum PrekeyOperation<'a> {
    Issue(&'a OwnedPrekeyIssueRequestV1),
    Inventory,
}

pub(super) enum PrekeyOutcome {
    Issued(OwnedPrekeyIssueOutcomeV1),
    Inventory(OwnedPrekeyInventoryV1),
}

/// Scoped custody returns only sealed state and bounded public metadata.
pub(super) enum PreparedPrekeyOperation {
    Issue(Box<PreparedOwnedPrekeys>),
    Inventory(OwnedPrekeyInventoryV1),
}

impl PreparedPrekeyOperation {
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    pub(super) fn reserve_output_for_test(&mut self, capacity: usize) {
        let Self::Issue(value) = self else {
            panic!("issued prekeys required");
        };
        let mut bundles = Vec::with_capacity(capacity);
        bundles.extend_from_slice(&value.bundles);
        value.bundles = bundles;
    }

    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        let Self::Issue(value) = self else {
            return Ok(std::mem::size_of::<Self>());
        };
        let transaction = value
            .transaction
            .as_ref()
            .map(RepositoryTransaction::backing_bound_v1)
            .transpose()
            .map_err(|_| EndpointError::EnvelopeBounds)?
            .unwrap_or(0);
        value
            .bundles
            .capacity()
            .checked_mul(std::mem::size_of::<OlmOneTimePrekeyBundleV1>())
            .and_then(|bytes| {
                bytes.checked_add(64 + std::mem::size_of::<PreparedOwnedPrekeys>() + 64)
            })
            .and_then(|bytes| bytes.checked_add(std::mem::size_of::<Self>()))
            .and_then(|bytes| bytes.checked_add(transaction))
            .ok_or(EndpointError::EnvelopeBounds)
    }

    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        match self {
            Self::Issue(prepared) => prepared.take_transaction(),
            Self::Inventory(_) => None,
        }
    }

    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<PrekeyOutcome, EndpointError> {
        match self {
            Self::Issue(prepared) => prepared.finish(commit).map(PrekeyOutcome::Issued),
            Self::Inventory(inventory) if commit.is_none() => {
                Ok(PrekeyOutcome::Inventory(inventory))
            }
            Self::Inventory(_) => Err(EndpointError::RepositoryCommitFailure),
        }
    }
}

pub(super) fn prepare_operation(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    operation: PrekeyOperation<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<PreparedPrekeyOperation, EndpointError> {
    repository.verify_anchor(expected).map_err(|_| rejected())?;
    match operation {
        PrekeyOperation::Inventory => {
            inventory(repository, keys, owner).map(PreparedPrekeyOperation::Inventory)
        }
        PrekeyOperation::Issue(request) => prepare(repository, expected, request, keys, owner)
            .map(|prepared| PreparedPrekeyOperation::Issue(Box::new(prepared))),
    }
}

pub(super) fn execute(
    repository: &mut RepositoryContractModel,
    expected: StoreAnchor,
    operation: PrekeyOperation<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<PrekeyOutcome, EndpointError> {
    let mut prepared = prepare_operation(repository, expected, operation, keys, owner)?;
    let commit = prepared
        .take_transaction()
        .map(|transaction| repository.transact(transaction))
        .transpose()
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    prepared.finish(commit)
}
impl PreparedOwnedPrekeys {
    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        self.transaction.take()
    }
    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<OwnedPrekeyIssueOutcomeV1, EndpointError> {
        if self.transaction.is_some() || self.expected_commit != commit.map(ContractCommit::anchor)
        {
            return Err(EndpointError::RepositoryCommitFailure);
        }
        Ok(OwnedPrekeyIssueOutcomeV1 {
            bundles: self.bundles,
            commit,
        })
    }
}

fn rejected() -> EndpointError {
    EndpointError::InvalidSessionState
}

// Publication is separate from incoming consumption: reserving a return-route
// bootstrap must not make the corresponding private key unusable for receiving.
pub(super) fn route_publication_claim(
    bundle: &OlmOneTimePrekeyBundleV1,
) -> Result<OpaqueStateHandle, EndpointError> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"wobbegong.route-prekey-publication.v1\0");
    hash.update(bundle.recipient_identity.to_bytes());
    hash.update(bundle.recipient_device.to_bytes());
    hash.update(bundle.olm_identity_key);
    hash.update(bundle.one_time_key);
    OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()).map_err(|_| rejected())
}

pub(super) fn select_route_prekey(
    repository: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    expiry: ExpiryBucket,
) -> Result<OlmOneTimePrekeyBundleV1, EndpointError> {
    let state = load(repository, keys, owner)?.ok_or_else(rejected)?;
    let generation = owner.history.current_manifest().manifest().generation();
    for entry in state.entries {
        if entry.consumed.is_none()
            && entry.bundle.manifest_generation == generation
            && entry.bundle.expiry >= expiry
            && !repository.has_replay_claim(route_publication_claim(&entry.bundle)?)
        {
            return Ok(entry.bundle);
        }
    }
    Err(rejected())
}

pub(super) fn validate_retained_route_prekey(
    repository: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    bundle: &OlmOneTimePrekeyBundleV1,
) -> Result<(), EndpointError> {
    let state = load(repository, keys, owner)?.ok_or_else(rejected)?;
    if !repository.has_replay_claim(route_publication_claim(bundle)?) {
        return Err(rejected());
    }
    let encoded = super::encode_canonical_olm_one_time_prekey_v1(bundle).map_err(|_| rejected())?;
    for entry in state.entries {
        if entry.consumed.is_none()
            && super::encode_canonical_olm_one_time_prekey_v1(&entry.bundle)
                .map_err(|_| rejected())?
                .as_bytes()
                == encoded.as_bytes()
        {
            return Ok(());
        }
    }
    Err(rejected())
}

fn aad(
    repository: &RepositoryContractModel,
    identity: super::OpaqueStateHandle,
    device: super::OpaqueStateHandle,
    revision: u64,
) -> Vec<u8> {
    let mut result = Vec::with_capacity(AAD_DOMAIN.len() + 16 + 32 + 32 + 8);
    result.extend_from_slice(AAD_DOMAIN);
    result.extend_from_slice(&repository.anchor().writer_epoch().as_bytes());
    result.extend_from_slice(&identity.as_bytes());
    result.extend_from_slice(&device.as_bytes());
    result.extend_from_slice(&revision.to_be_bytes());
    result
}

pub(super) fn restored_account(
    repository: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<Option<Account>, EndpointError> {
    load(repository, keys, owner).map(|state| state.map(|state| state.account))
}

pub(super) fn inventory(
    repository: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<OwnedPrekeyInventoryV1, EndpointError> {
    Ok(load(repository, keys, owner)?.map_or(
        OwnedPrekeyInventoryV1 {
            last_sequence: 0,
            outstanding: 0,
        },
        |state| OwnedPrekeyInventoryV1 {
            last_sequence: state.last_sequence,
            outstanding: state
                .entries
                .iter()
                .filter(|entry| entry.consumed.is_none())
                .count(),
        },
    ))
}

fn load(
    repository: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<Option<AccountState>, EndpointError> {
    let Some(record) = repository.local_olm_account() else {
        return Ok(None);
    };
    let identity = repository.identity_state().ok_or_else(rejected)?;
    if record.identity_commitment() != identity.identity_commitment()
        || record.local_device_commitment() != identity.local_device_commitment()
        || !repository.has_state_aead_nonce(record.nonce())
        || sealed_value_nonce(record.sealed_state())? != record.nonce()
        || record.sealed_state().as_bytes().len() > MAX_LOCAL_OLM_ACCOUNT_BYTES
    {
        return Err(rejected());
    }
    let plain = Zeroizing::new(aead_open(
        keys.ratchet,
        record.sealed_state().as_bytes(),
        &aad(
            repository,
            record.identity_commitment(),
            record.local_device_commitment(),
            record.revision(),
        ),
    )?);
    let mut state = decode(&plain, keys, owner)?;
    state.revision = record.revision();
    validate(&state, owner)?;
    validate_receipts(repository, &state)?;
    Ok(Some(state))
}

fn claim(entry: &Entry) -> Result<OpaqueStateHandle, EndpointError> {
    prekey_claim(
        entry.bundle.recipient_identity,
        entry.bundle.recipient_device,
        entry.bundle.olm_identity_key,
        entry.bundle.one_time_key,
    )
}

// Called only for committed state. Preparation validates these links before
// adding exactly one new retirement whose receipt is not installed yet.
fn validate_receipts(
    repository: &RepositoryContractModel,
    state: &AccountState,
) -> Result<(), EndpointError> {
    // Every account advance is one issuance or one atomically retained initial
    // receive. Check legacy state too: accepting an invented V1 revision would
    // otherwise allow a V1 -> V2 commit that its postcommit restore must reject.
    // V2 may omit consumed older rows, never their immutable receive receipts.
    let consumed = repository
        .incoming_commit_handles()
        .filter(|replay| {
            repository
                .incoming_commit(*replay)
                .is_some_and(|receipt| receipt.local_account_revision().is_some())
        })
        .count();
    if (!state.consumption_format && consumed != 0)
        || u64::try_from(consumed)
            .ok()
            .and_then(|count| state.last_sequence.checked_add(count))
            != Some(state.revision)
    {
        return Err(rejected());
    }
    for entry in &state.entries {
        let claim = claim(entry)?;
        if let Some(consumed) = &entry.consumed {
            let receipt = repository
                .incoming_commit(consumed.replay)
                .ok_or_else(rejected)?;
            if !repository.has_prekey_claim(claim)
                || receipt.first_use_prekey_claim() != Some(claim)
                || receipt.local_account_revision() != Some(consumed.revision)
            {
                return Err(rejected());
            }
        } else if repository.has_prekey_claim(claim) {
            return Err(rejected());
        }
    }
    Ok(())
}

// Exact bounded ledger checks followed by actual cryptographic possession
// checks on a disposable account clone. The dependency's public inventory alone
// is insufficient: malformed pickles can disagree with their private-key map.
#[allow(clippy::too_many_lines)]
fn validate(state: &AccountState, owner: &OwnedSender<'_>) -> Result<(), EndpointError> {
    let live = state
        .entries
        .iter()
        .filter(|entry| entry.consumed.is_none())
        .count();
    validate_sender_account(
        &state.account,
        owner.history.current_manifest().manifest(),
        owner.device,
    )?;
    if state.account.curve25519_key() != owner.account.curve25519_key()
        || state.account.ed25519_key() != owner.account.ed25519_key()
        || state.last_sequence == 0
        || state.last_count == 0
        || state.last_count > MAX_OUTSTANDING_OWNED_PREKEYS_V1
        || state.entries.is_empty()
        || state.entries.len() > MAX_OUTSTANDING_OWNED_PREKEYS_V1
        || state.account.stored_one_time_key_count() != live
        || !state.account.fallback_key().is_empty()
    {
        return Err(rejected());
    }
    let public = state.account.one_time_keys();
    let keys: BTreeSet<_> = public
        .values()
        .map(vodozemac::Curve25519PublicKey::to_bytes)
        .collect();
    let issued: BTreeSet<_> = state
        .entries
        .iter()
        .filter(|entry| entry.consumed.is_none())
        .map(|e| e.bundle.one_time_key)
        .collect();
    if public.len() != live || issued.len() != live || issued != keys {
        return Err(rejected());
    }
    let mut manifests = BTreeMap::new();
    let mut last_order = None;
    let mut sequences = BTreeSet::new();
    let mut latest_count = 0;
    let mut all_keys = BTreeSet::new();
    let mut consumed_revisions = BTreeSet::new();
    let mut consumed_replays = BTreeSet::new();
    for entry in &state.entries {
        let bundle = &entry.bundle;
        let order = (entry.sequence, bundle.one_time_key);
        if entry.sequence == 0
            || entry.sequence > state.last_sequence
            || last_order.is_some_and(|previous| previous >= order)
            || !all_keys.insert(bundle.one_time_key)
        {
            return Err(rejected());
        }
        last_order = Some(order);
        sequences.insert(entry.sequence);
        if let Some(consumed) = &entry.consumed
            && (!state.consumption_format
                || entry.sequence != state.last_sequence
                || consumed.revision <= entry.sequence
                || consumed.revision > state.revision
                || !consumed_revisions.insert(consumed.revision)
                || !consumed_replays.insert(consumed.replay))
        {
            return Err(rejected());
        }
        if entry.sequence == state.last_sequence {
            if bundle.manifest_generation != state.last_generation
                || bundle.expiry != state.last_expiry
            {
                return Err(rejected());
            }
            latest_count += 1;
        }
        if let std::collections::btree_map::Entry::Vacant(slot) =
            manifests.entry(bundle.manifest_generation)
        {
            slot.insert(historical_manifest(
                owner.history,
                bundle.manifest_generation,
            )?);
        }
        let manifest = manifests
            .get(&bundle.manifest_generation)
            .ok_or_else(rejected)?;
        let device_keys = manifest
            .device(owner.device)
            .ok_or_else(rejected)?
            .credential()
            .keys();
        let binding = authorize_recipient_device(
            manifest,
            owner.device,
            state.account.curve25519_key().to_bytes(),
            device_keys.route_prekey_x25519(),
        )
        .map_err(|_| rejected())?;
        validate_prekey_bundle(manifest, bundle, binding)?;
    }
    // Version 1 has no key consumption/retirement operation, so every issued
    // batch is still represented. Never normalize missing ledger history.
    if latest_count != state.last_count
        || (!state.consumption_format && sequences.len() as u64 != state.last_sequence)
    {
        return Err(rejected());
    }
    verify_private_prekeys(&state.account, &issued)
}

fn verify_private_prekeys(
    account: &Account,
    issued: &BTreeSet<[u8; 32]>,
) -> Result<(), EndpointError> {
    const CHALLENGE: &[u8] = b"wobbegong-local-prekey-possession-v1";
    let mut proof = Account::from_pickle(account.pickle());
    for public in issued {
        let mut session = account
            .create_outbound_session(
                SessionConfig::version_1(),
                account.curve25519_key(),
                Curve25519PublicKey::from_bytes(*public),
            )
            .map_err(|_| rejected())?;
        let Ok(OlmMessage::PreKey(message)) = session.encrypt(CHALLENGE) else {
            return Err(rejected());
        };
        let before = proof.stored_one_time_key_count();
        let opened = proof
            .create_inbound_session(
                SessionConfig::version_1(),
                account.curve25519_key(),
                &message,
            )
            .map_err(|_| rejected())?;
        let plaintext = Zeroizing::new(opened.plaintext);
        // A fallback match does not remove an OTK and therefore cannot pass.
        if plaintext.as_slice() != CHALLENGE
            || before.checked_sub(1) != Some(proof.stored_one_time_key_count())
        {
            return Err(rejected());
        }
    }
    if proof.stored_one_time_key_count() != 0 || !proof.one_time_keys().is_empty() {
        return Err(rejected());
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
pub(super) fn prepare(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedPrekeyIssueRequestV1,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<PreparedOwnedPrekeys, EndpointError> {
    repository.verify_anchor(expected).map_err(|_| rejected())?;
    let manifest = owner.history.current_manifest().manifest();
    validate_sender_account(owner.account, manifest, owner.device)?;
    if request.manifest_generation != manifest.generation() || request.expiry <= request.current {
        return Err(EndpointError::AuthorizationRollback);
    }
    let mut state = if let Some(state) = load(repository, keys, owner)? {
        state
    } else {
        // Never silently adopt or drop keys generated outside this ledger.
        if owner.account.stored_one_time_key_count() != 0
            || !owner.account.one_time_keys().is_empty()
            || !owner.account.fallback_key().is_empty()
        {
            return Err(rejected());
        }
        AccountState {
            account: Account::from_pickle(owner.account.pickle()),
            revision: 0,
            last_sequence: 0,
            last_count: 0,
            last_generation: 0,
            last_expiry: request.expiry,
            entries: Vec::new(),
            consumption_format: false,
        }
    };
    if request.sequence == state.last_sequence {
        if request.count != state.last_count
            || request.expiry != state.last_expiry
            || request.manifest_generation != state.last_generation
            || state
                .entries
                .iter()
                .any(|entry| entry.sequence == request.sequence && entry.consumed.is_some())
        {
            return Err(rejected());
        }
        let bundles = state
            .entries
            .iter()
            .filter(|e| e.sequence == request.sequence)
            .map(|e| e.bundle.clone())
            .collect();
        return Ok(PreparedOwnedPrekeys {
            transaction: None,
            bundles,
            expected_commit: None,
        });
    }
    state.entries.retain(|entry| entry.consumed.is_none());
    if state.last_sequence.checked_add(1) != Some(request.sequence)
        || state
            .entries
            .len()
            .checked_add(request.count)
            .is_none_or(|n| n > MAX_OUTSTANDING_OWNED_PREKEYS_V1)
    {
        return Err(rejected());
    }
    let revision = state.revision.checked_add(1).ok_or_else(rejected)?;
    let generated = state.account.generate_one_time_keys(request.count);
    if !generated.removed.is_empty() || generated.created.len() != request.count {
        return Err(rejected());
    }
    let mut created: Vec<_> = generated
        .created
        .iter()
        .map(vodozemac::Curve25519PublicKey::to_bytes)
        .collect();
    created.sort_unstable();
    let mut bundles = Vec::with_capacity(request.count);
    for public in created {
        let statement = olm_one_time_prekey_authorization_statement(
            manifest.identity_root(),
            owner.device,
            manifest.generation(),
            manifest.manifest_hash(),
            state.account.curve25519_key().to_bytes(),
            public,
            request.expiry,
        )?;
        let bundle = OlmOneTimePrekeyBundleV1::from_signed_parts(
            manifest.identity_root(),
            owner.device,
            manifest.generation(),
            manifest.manifest_hash(),
            state.account.curve25519_key().to_bytes(),
            public,
            request.expiry,
            owner.authorization.sign(&statement).to_bytes(),
        )?;
        state.entries.push(Entry {
            sequence: request.sequence,
            bundle: bundle.clone(),
            consumed: None,
        });
        bundles.push(bundle);
    }
    state.last_sequence = request.sequence;
    state.last_generation = request.manifest_generation;
    state.last_count = request.count;
    state.last_expiry = request.expiry;
    validate(&state, owner)?;
    let plaintext = encode(&state, keys)?;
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
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        expected,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce),
            RepositoryMutation::AdvanceLocalOlmAccount {
                expected_revision: state.revision,
                record,
            },
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let expected_commit = StoreAnchor::new(
        wobbegong_secure_repository::StoreGeneration::new(
            expected
                .generation()
                .get()
                .checked_add(1)
                .ok_or_else(rejected)?,
        )
        .map_err(|_| rejected())?,
        expected.writer_epoch(),
        transaction.new_store_tip(),
    );
    Ok(PreparedOwnedPrekeys {
        transaction: Some(transaction),
        bundles,
        expected_commit: Some(expected_commit),
    })
}

fn encode(
    state: &AccountState,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    let pickle = state.account.pickle().encrypt(keys.pickle);
    let metadata = if state.consumption_format {
        state.entries.len()
            + 40 * state
                .entries
                .iter()
                .filter(|e| e.consumed.is_some())
                .count()
    } else {
        0
    };
    let length = 8 + 8 + 8 + 2 + 8 + 2 + state.entries.len() * 152 + metadata + 4 + pickle.len();
    if length > MAX_PLAINTEXT {
        return Err(rejected());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(length));
    bytes.extend_from_slice(if state.consumption_format {
        CONSUMED_MAGIC
    } else {
        MAGIC
    });
    bytes.extend_from_slice(&state.last_sequence.to_be_bytes());
    bytes.extend_from_slice(&state.last_generation.to_be_bytes());
    bytes.extend_from_slice(
        &u16::try_from(state.last_count)
            .map_err(|_| rejected())?
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&state.last_expiry.get().to_be_bytes());
    bytes.extend_from_slice(
        &u16::try_from(state.entries.len())
            .map_err(|_| rejected())?
            .to_be_bytes(),
    );
    for entry in &state.entries {
        bytes.extend_from_slice(&entry.sequence.to_be_bytes());
        bytes.extend_from_slice(&entry.bundle.manifest_generation.to_be_bytes());
        bytes.extend_from_slice(&entry.bundle.manifest_hash.to_bytes());
        bytes.extend_from_slice(&entry.bundle.expiry.get().to_be_bytes());
        bytes.extend_from_slice(&entry.bundle.one_time_key);
        bytes.extend_from_slice(&entry.bundle.authorization_signature);
        if state.consumption_format {
            bytes.push(u8::from(entry.consumed.is_some()));
            if let Some(consumed) = &entry.consumed {
                bytes.extend_from_slice(&consumed.revision.to_be_bytes());
                bytes.extend_from_slice(&consumed.replay.as_bytes());
            }
        }
    }
    bytes.extend_from_slice(
        &u32::try_from(pickle.len())
            .map_err(|_| rejected())?
            .to_be_bytes(),
    );
    bytes.extend_from_slice(pickle.as_bytes());
    Ok(bytes)
}

fn decode(
    bytes: &[u8],
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<AccountState, EndpointError> {
    if bytes.len() > MAX_PLAINTEXT {
        return Err(rejected());
    }
    let mut input = Reader(bytes);
    let consumption_format = match input.take(8)? {
        magic if magic == MAGIC => false,
        magic if magic == CONSUMED_MAGIC => true,
        _ => return Err(rejected()),
    };
    let last_sequence = input.u64()?;
    let last_generation = input.u64()?;
    let last_count = usize::from(input.u16()?);
    let last_expiry = ExpiryBucket::new(input.u64()?)?;
    let count = usize::from(input.u16()?);
    if count == 0 || count > MAX_OUTSTANDING_OWNED_PREKEYS_V1 {
        return Err(rejected());
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let sequence = input.u64()?;
        let generation = input.u64()?;
        let digest = ManifestHash::from_bytes(input.array()?);
        let expiry = ExpiryBucket::new(input.u64()?)?;
        let key = input.array()?;
        let signature = input.array()?;
        let bundle = OlmOneTimePrekeyBundleV1::from_signed_parts(
            owner.history.current_manifest().manifest().identity_root(),
            owner.device,
            generation,
            digest,
            owner.account.curve25519_key().to_bytes(),
            key,
            expiry,
            signature,
        )?;
        let consumed = if consumption_format {
            match input.take(1)?[0] {
                0 => None,
                1 => Some(Consumption {
                    revision: input.u64()?,
                    replay: OpaqueStateHandle::from_opaque_bytes(input.array()?)
                        .map_err(|_| rejected())?,
                }),
                _ => return Err(rejected()),
            }
        } else {
            None
        };
        entries.push(Entry {
            sequence,
            bundle,
            consumed,
        });
    }
    let length = usize::try_from(u32::from_be_bytes(input.array()?)).map_err(|_| rejected())?;
    let encrypted = std::str::from_utf8(input.take(length)?).map_err(|_| rejected())?;
    if !input.0.is_empty() {
        return Err(rejected());
    }
    let pickle = AccountPickle::from_encrypted(encrypted, keys.pickle).map_err(|_| rejected())?;
    Ok(AccountState {
        account: Account::from_pickle(pickle),
        revision: 0,
        last_sequence,
        last_count,
        last_generation,
        last_expiry,
        entries,
        consumption_format,
    })
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], EndpointError> {
        let value = self.0.get(..length).ok_or_else(rejected)?;
        self.0 = self.0.get(length..).ok_or_else(rejected)?;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], EndpointError> {
        self.take(N)?.try_into().map_err(|_| rejected())
    }
    fn u16(&mut self) -> Result<u16, EndpointError> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, EndpointError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

#[cfg(test)]
mod consistency_tests {
    use super::*;

    #[test]
    fn prepared_inventory_never_accepts_a_commit_receipt() {
        let counts = OwnedPrekeyInventoryV1 {
            last_sequence: 0,
            outstanding: 0,
        };
        let mut prepared = PreparedPrekeyOperation::Inventory(counts);
        assert!(prepared.take_transaction().is_none());
        assert!(
            matches!(prepared.finish(None), Ok(PrekeyOutcome::Inventory(value)) if value == counts)
        );
        let mut repository = super::super::tests::repository();
        let transaction = RepositoryTransaction::new_canonical(
            repository.profile(),
            repository.anchor(),
            vec![RepositoryMutation::ClaimReplay(
                super::super::OpaqueStateHandle::from_opaque_bytes([240; 32]).unwrap(),
            )],
        )
        .unwrap();
        let unrelated = repository.transact(transaction).unwrap();
        let prepared = PreparedPrekeyOperation::Inventory(counts);
        assert!(matches!(
            prepared.finish(Some(unrelated)),
            Err(EndpointError::RepositoryCommitFailure)
        ));
    }

    #[test]
    fn possession_check_consumes_only_a_clone_and_rejects_foreign_private_keys() {
        let mut account = Account::new();
        account.generate_one_time_keys(3);
        let keys = account.one_time_keys();
        let issued = keys.values().map(Curve25519PublicKey::to_bytes).collect();
        verify_private_prekeys(&account, &issued).unwrap();
        assert_eq!(account.stored_one_time_key_count(), 3);
        assert_eq!(account.one_time_keys(), keys);
        let mut foreign = Account::new();
        foreign.generate_one_time_keys(3);
        assert!(verify_private_prekeys(&foreign, &issued).is_err());
        assert_eq!(foreign.stored_one_time_key_count(), 3);
    }

    #[test]
    fn reusable_fallback_key_cannot_pass_one_time_possession_check() {
        let mut account = Account::new();
        account.generate_fallback_key();
        let keys = account
            .fallback_key()
            .values()
            .map(Curve25519PublicKey::to_bytes)
            .collect();
        assert!(verify_private_prekeys(&account, &keys).is_err());
        account.mark_keys_as_published();
        assert!(account.fallback_key().is_empty());
        // The private fallback remains usable inside the library after marking
        // publication, but still must not satisfy our exact OTK-removal check.
        assert!(verify_private_prekeys(&account, &keys).is_err());
        assert_eq!(account.stored_one_time_key_count(), 0);
    }
}
