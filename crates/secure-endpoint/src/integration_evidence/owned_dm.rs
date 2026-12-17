//! Restored-role outbound preparation shared by model and native evidence owners.
//! No production, carrier dispatch or receive path.

use super::{
    Account, AtomicDmEvidenceCommit, AtomicDmEvidenceEndpoint, AtomicDmEvidenceRequest, BTreeMap,
    BTreeSet, ContractCommit, ConversationId, DeviceId, DeviceManifest, DmTextEventV1,
    EndpointError, EventId, EvidenceRecipientBinding, EvidenceSenderAccount, EvidenceStorageKeys,
    ExpiryBucket, MAX_RECIPIENT_DEVICES, MAX_TEXT_BODY_BYTES, ManifestHash,
    OlmOneTimePrekeyBundleV1, OpaqueStateHandle, PairwiseSessionRecord, PreparedDmOutcome,
    RecipientRoute, RepositoryContractModel, RepositoryTransaction, SealedSubmission, StoreAnchor,
    authorize_recipient_device, dm_text_authorization_statement, event_replay_claim,
    open_ratchet_state, sealed_value_nonce, validate_recipient_set, validate_sender_account,
};
use ed25519_dalek::{Signer, SigningKey};
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, IdentityRoot, VerifiedContact, apply_device_transition_v3,
};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;

/// Owned-role preparation is not production sending.
pub const PRODUCTION_OWNED_DM_ENABLED: bool = false;

// Bounded reference-model discovery, not an efficient production peer index.
// The full repository can contain more bytes; refuse before decrypting anything
// when this operation's budget is exceeded. Never truncate or treat it as empty.
const MAX_DISCOVERY_BYTES: usize = 16 * 1024 * 1024;

#[cfg(test)]
#[path = "owned_dm_boundary_tests.rs"]
mod boundary_tests;

#[cfg(any(
    test,
    all(target_os = "linux", feature = "native-linux-integration-evidence")
))]
#[path = "owned_dm_commit_result.rs"]
mod commit_result;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) use commit_result::DmCommitOutput;
#[cfg(any(
    test,
    all(target_os = "linux", feature = "native-linux-integration-evidence")
))]
pub(super) use commit_result::DmOutput;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) use commit_result::PreparedDmOutput;

/// Borrowed text intent, with no key, arbitrary signer or supplied author identity.
///
/// `author_manifest_generation` identifies the immutable compose context. New
/// events require the current generation. An older generation is accepted only
/// for an exact retained event under this owner's authenticated full history.
/// Bootstrap prekeys are required only for active devices without a committed
/// session; extra bootstrap bundles on a new event are refused. Retained retries
/// do not use bootstrap material or advance sessions. The caller owns text and
/// copies; this request implements neither `Debug` nor `Clone`.
pub struct OwnedDmRequestV1<'a> {
    conversation: ConversationId,
    event: EventId,
    author_generation: u64,
    body: &'a str,
    peer: IdentityRoot,
    current: ExpiryBucket,
    routes: &'a [RecipientRoute],
    bootstrap: &'a [OlmOneTimePrekeyBundleV1],
    retained_bucket: u64,
}

impl<'a> OwnedDmRequestV1<'a> {
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    pub(super) fn file_export_source(
        &self,
        sender: &OwnedSender<'_>,
    ) -> Result<wobbegong_secure_repository::FileExportSourceV1, EndpointError> {
        super::sent_ack_context::event_claim(
            sender.history.current_manifest().manifest().identity_root(),
            self.event,
        )
        .map(wobbegong_secure_repository::FileExportSourceV1::Dm)
    }
    // Called only after complete retained-source authentication. Resolve exactly
    // one full original route; a shared opaque handle is not recipient authority.
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    pub(super) fn file_export_route(
        &self,
        submission: &SealedSubmission,
    ) -> Result<&RecipientRoute, EndpointError> {
        let mut matches = self.routes.iter().filter(|route| {
            route.route_handle.to_bytes() == submission.opaque_route_handle().as_bytes()
                && route.lane == submission.lane()
                && route.expiry.get() == submission.expiry().unix_ms_bucket()
        });
        let selected = matches.next().ok_or(EndpointError::InvalidRoute)?;
        if matches.next().is_some() {
            return Err(EndpointError::InvalidRoute);
        }
        Ok(selected)
    }

    /// Groups bounded inputs; the owner authenticates all history and bindings.
    ///
    /// # Errors
    /// Rejects empty/oversized text, zero generations/retention, too many routes
    /// or bootstrap bundles, and duplicate bootstrap device entries.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        conversation: ConversationId,
        event: EventId,
        author_manifest_generation: u64,
        body: &'a str,
        peer: VerifiedContact,
        current: ExpiryBucket,
        routes: &'a [RecipientRoute],
        bootstrap_prekeys: &'a [OlmOneTimePrekeyBundleV1],
        retained_receipt_bucket: u64,
    ) -> Result<Self, EndpointError> {
        if body.is_empty() || body.len() > MAX_TEXT_BODY_BYTES {
            return Err(EndpointError::TextBounds);
        }
        if author_manifest_generation == 0 || retained_receipt_bucket == 0 {
            return Err(EndpointError::AuthorizationRejected);
        }
        if routes.is_empty()
            || routes.len() > MAX_RECIPIENT_DEVICES
            || bootstrap_prekeys.len() > MAX_RECIPIENT_DEVICES
            || bootstrap_prekeys
                .iter()
                .map(|p| p.recipient_device)
                .collect::<BTreeSet<_>>()
                .len()
                != bootstrap_prekeys.len()
        {
            return Err(EndpointError::RecipientBounds);
        }
        Ok(Self {
            conversation,
            event,
            author_generation: author_manifest_generation,
            body,
            peer: peer.identity_root(),
            current,
            routes,
            bootstrap: bootstrap_prekeys,
            retained_bucket: retained_receipt_bucket,
        })
    }
}

pub(super) struct OwnedSender<'a> {
    pub(super) account: &'a Account,
    pub(super) authorization: &'a SigningKey,
    pub(super) history: &'a CanonicalIdentityHistoryV2,
    pub(super) device: DeviceId,
}

#[cfg(any(test, feature = "native-linux-integration-evidence"))]
#[path = "client_message_send.rs"]
mod draft;

#[cfg(any(test, feature = "native-linux-integration-evidence"))]
#[path = "client_stored_draft_send.rs"]
mod stored_draft;
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
pub use stored_draft::{CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1, ClientStoredDraftSendV1};
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) use stored_draft::{add, decoder_scratch, history_backing, secret_heap, tree};

// A fixed choice of implementation, never an authentication flag or provider.
// Both branches still use actual restored roles and the original transaction.
pub(super) enum Preparation<'a, 'b> {
    Owned(&'a OwnedDmRequestV1<'b>),
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    GuardedStored(&'a super::PreparedSend),
    #[cfg(any(test, feature = "native-linux-integration-evidence"))]
    Draft {
        draft: &'a super::ClientMessageDraftV1,
        request: &'a OwnedDmRequestV1<'b>,
    },
    #[cfg(any(test, feature = "native-linux-integration-evidence"))]
    StoredDraft {
        draft: &'a super::ClientMessageDraftV1,
        context: &'a ClientStoredDraftSendV1,
    },
}
impl Preparation<'_, '_> {
    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    pub(super) fn check_native(
        &self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        keys: &EvidenceStorageKeys<'_>,
        sender: &OwnedSender<'_>,
    ) -> Result<(), EndpointError> {
        match self {
            Self::Owned(request) | Self::Draft { request, .. } => {
                stored_draft::check_native_request(repository, expected, request, keys, sender)
            }
            // Both fixed paths invoke the original stored-draft preflight before
            // session decoding or fanout, under its smaller unchanged ceiling.
            Self::StoredDraft { .. } => Ok(()),
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            Self::GuardedStored(_) => Ok(()),
        }
    }

    pub(super) fn prepare(
        self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        keys: &EvidenceStorageKeys<'_>,
        sender: &OwnedSender<'_>,
        route: &<super::RouteKem as hpke::kem::Kem>::PrivateKey,
    ) -> Result<PreparedOwnedDm, EndpointError> {
        #[cfg(not(any(test, feature = "native-linux-integration-evidence")))]
        let _ = route;
        let request = match self {
            Self::Owned(request) => request,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            Self::GuardedStored(guard) => {
                return guard.prepare(repository, expected, keys, sender, route);
            }
            #[cfg(any(test, feature = "native-linux-integration-evidence"))]
            Self::Draft { draft, request } => {
                draft::check(repository, expected, keys, sender, draft, request)?;
                request
            }
            #[cfg(any(test, feature = "native-linux-integration-evidence"))]
            Self::StoredDraft { draft, context } => {
                return stored_draft::prepare(
                    repository, expected, keys, sender, route, draft, context,
                );
            }
        };
        prepare(repository, expected, request, keys, sender)
    }
}

/// Custody callbacks may return this across an await: sealed bytes and public
/// commitments only. In particular, no staged Olm sessions, signing key, role
/// bundle, plaintext event or caller key reference is retained.
pub(super) struct PreparedOwnedDm {
    transaction: Option<RepositoryTransaction>,
    retained_commit: Option<ContractCommit>,
    content_handle: OpaqueStateHandle,
    canonical_event_digest: [u8; 32],
    submissions: Vec<SealedSubmission>,
}

impl PreparedOwnedDm {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn client_operation_binding(&self) -> [u8; 32] {
        super::client_dm_commit_evidence::operation_binding(
            self.submissions
                .iter()
                .map(SealedSubmission::durable_operation_id),
        )
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn client_outcome_metadata(
        &self,
    ) -> Option<(OpaqueStateHandle, [u8; 32], u8, bool)> {
        if self.transaction.is_some() == self.retained_commit.is_some() {
            return None;
        }
        let count = u8::try_from(self.submissions.len())
            .ok()
            .filter(|n| (1..=32).contains(n))?;
        Some((
            self.content_handle,
            self.canonical_event_digest,
            count,
            self.transaction.is_some(),
        ))
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn minimum_expiry(&self) -> Option<u64> {
        self.submissions
            .iter()
            .map(|s| s.expiry().unix_ms_bucket())
            .min()
    }

    fn from_outcome(outcome: PreparedDmOutcome) -> Self {
        match outcome {
            PreparedDmOutcome::Retained(result) => Self {
                transaction: None,
                retained_commit: Some(result.commit),
                content_handle: result.content_handle,
                canonical_event_digest: result.canonical_event_digest,
                submissions: result.submissions,
            },
            PreparedDmOutcome::New(prepared) => {
                let super::PreparedAtomicDm {
                    transaction,
                    content_handle,
                    canonical_event_digest,
                    submissions,
                    staged_sessions,
                    ..
                } = *prepared;
                drop(staged_sessions);
                Self {
                    transaction: Some(transaction),
                    retained_commit: None,
                    content_handle,
                    canonical_event_digest,
                    submissions,
                }
            }
        }
    }

    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        self.transaction.take()
    }

    pub(super) fn finish(
        self,
        new_commit: Option<ContractCommit>,
    ) -> Result<AtomicDmEvidenceCommit, EndpointError> {
        if self.transaction.is_some() || self.retained_commit.is_some() == new_commit.is_some() {
            return Err(EndpointError::RepositoryCommitFailure);
        }
        let commit = self
            .retained_commit
            .or(new_commit)
            .ok_or(EndpointError::RepositoryCommitFailure)?;
        Ok(AtomicDmEvidenceCommit {
            commit,
            content_handle: self.content_handle,
            canonical_event_digest: self.canonical_event_digest,
            submissions: self.submissions,
        })
    }
}

/// The lifecycle queue owns its one plaintext copy until completion or drop.
/// This private type has no Debug/Clone, key, signer or caller handle map.
#[cfg(feature = "native-linux-integration-evidence")]
pub(super) struct QueuedOwnedDm {
    body: zeroize::Zeroizing<String>,
    conversation: ConversationId,
    event: EventId,
    author_generation: u64,
    peer: IdentityRoot,
    current: ExpiryBucket,
    routes: Vec<RecipientRoute>,
    bootstrap: Vec<OlmOneTimePrekeyBundleV1>,
    retained_bucket: u64,
}

#[cfg(feature = "native-linux-integration-evidence")]
impl QueuedOwnedDm {
    pub(super) fn copy_request(request: &OwnedDmRequestV1<'_>) -> Self {
        Self {
            body: zeroize::Zeroizing::new(request.body.to_owned()),
            conversation: request.conversation,
            event: request.event,
            author_generation: request.author_generation,
            peer: request.peer,
            current: request.current,
            routes: request.routes.to_vec(),
            bootstrap: request.bootstrap.to_vec(),
            retained_bucket: request.retained_bucket,
        }
    }

    pub(super) fn borrow(&self) -> OwnedDmRequestV1<'_> {
        OwnedDmRequestV1 {
            body: &self.body,
            conversation: self.conversation,
            event: self.event,
            author_generation: self.author_generation,
            peer: self.peer,
            current: self.current,
            routes: &self.routes,
            bootstrap: &self.bootstrap,
            retained_bucket: self.retained_bucket,
        }
    }
}

pub(super) fn require_continuation(
    known: &CanonicalIdentityHistoryV2,
    known_device: DeviceId,
    current: &CanonicalIdentityHistoryV2,
    current_device: DeviceId,
) -> Result<(), EndpointError> {
    if known_device != current_device
        || current.genesis_manifest() != known.genesis_manifest()
        || current.transitions().get(..known.transitions().len()) != Some(known.transitions())
    {
        return Err(EndpointError::AuthorizationRollback);
    }
    Ok(())
}

// An exact predecessor in an already authenticated chain identifies the prior
// manifest hash. This avoids replaying/re-encoding each prefix during discovery.
fn history_contains(
    history: &CanonicalIdentityHistoryV2,
    generation: u64,
    hash: ManifestHash,
) -> bool {
    let current = history.current_manifest().manifest();
    (current.generation() == generation && current.manifest_hash() == hash)
        || generation.checked_add(1).is_some_and(|next| {
            history
                .transitions()
                .iter()
                .any(|t| t.generation() == next && t.predecessor() == hash)
        })
}

pub(super) fn historical_manifest(
    history: &CanonicalIdentityHistoryV2,
    generation: u64,
) -> Result<DeviceManifest, EndpointError> {
    let mut current = DeviceBoundManifestV1::from_genesis(history.genesis_manifest())
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    if generation == 0 || generation > history.current_manifest().manifest().generation() {
        return Err(EndpointError::AuthorizationRollback);
    }
    for transition in history.transitions() {
        if current.manifest().generation() == generation {
            break;
        }
        current = apply_device_transition_v3(&current, transition)
            .map_err(|_| EndpointError::AuthorizationRejected)?;
    }
    if current.manifest().generation() != generation {
        return Err(EndpointError::AuthorizationRollback);
    }
    Ok(current.manifest().clone())
}

pub(super) fn discover(
    repository: &RepositoryContractModel,
    sender: &OwnedSender<'_>,
    peer: &CanonicalIdentityHistoryV2,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<AtomicDmEvidenceEndpoint, EndpointError> {
    let author = sender.history.current_manifest().manifest();
    let current_sender = validate_sender_account(sender.account, author, sender.device)?;
    let recipient = peer.current_manifest().manifest();
    // Do not partially inspect a budget-exceeding store and then bootstrap.
    let mut total = 0usize;
    for handle in repository.ratchet_handles() {
        let sealed = repository
            .ratchet_state(handle)
            .ok_or(EndpointError::InvalidSessionState)?;
        total = total
            .checked_add(sealed.as_bytes().len())
            .ok_or(EndpointError::EnvelopeBounds)?;
        if total > MAX_DISCOVERY_BYTES {
            return Err(EndpointError::EnvelopeBounds);
        }
    }
    let mut endpoint = AtomicDmEvidenceEndpoint {
        sender: Some(current_sender),
        sessions: BTreeMap::new(),
    };
    for handle in repository.ratchet_handles() {
        let sealed = repository
            .ratchet_state(handle)
            .ok_or(EndpointError::InvalidSessionState)?;
        let nonce = sealed_value_nonce(sealed)?;
        let record = open_ratchet_state(handle, sealed, keys)?;
        if repository.ratchet_version(handle) != Some(record.version)
            || !repository.ratchet_claims_coupled(handle, record.prekey_claim, nonce)
            || !repository.has_prekey_claim(record.prekey_claim)
            || record.sender_identity != current_sender.identity_root
            || record.sender_device != current_sender.device_id
            || record.sender_olm_identity_key != current_sender.olm_identity_key
            || record.sender_olm_fingerprint_key != current_sender.olm_fingerprint_key
            || !history_contains(
                sender.history,
                record.sender_manifest_generation,
                record.sender_manifest_hash,
            )
        {
            return Err(EndpointError::InvalidSessionState);
        }
        if record.recipient_identity != recipient.identity_root() {
            continue;
        }
        if !history_contains(peer, record.manifest_generation, record.manifest_hash) {
            return Err(EndpointError::AuthorizationRollback);
        }
        let device = recipient
            .device(record.device_id)
            .ok_or(EndpointError::AuthorizationRejected)?;
        if device.credential().keys().olm_curve25519() != record.recipient_olm_identity_key {
            return Err(EndpointError::AuthorizationRejected);
        }
        if device.is_revoked() {
            continue;
        }
        if endpoint.sessions.contains_key(&record.device_id) {
            return Err(EndpointError::InvalidSessionState);
        }
        // Exact membership in full strong history above permits multiple
        // intervening transitions. Legacy bare-manifest APIs stay unchanged.
        endpoint.sessions.insert(
            record.device_id,
            PairwiseSessionRecord {
                recipient_identity: record.recipient_identity,
                recipient_device: record.device_id,
                recipient_olm_identity_key: record.recipient_olm_identity_key,
                prekey_expiry: record.prekey_expiry,
                ratchet_handle: handle,
                prekey_claim: record.prekey_claim,
                version: record.version,
                manifest_generation: recipient.generation(),
                manifest_hash: recipient.manifest_hash(),
                session: record.session,
            },
        );
    }
    Ok(endpoint)
}

pub(super) fn prepare_and_commit(
    repository: &mut RepositoryContractModel,
    expected: StoreAnchor,
    input: Preparation<'_, '_>,
    keys: &EvidenceStorageKeys<'_>,
    sender: &OwnedSender<'_>,
    route: &<super::RouteKem as hpke::kem::Kem>::PrivateKey,
) -> Result<AtomicDmEvidenceCommit, EndpointError> {
    let mut prepared = input.prepare(repository, expected, keys, sender, route)?;
    let commit = prepared
        .take_transaction()
        .map(|transaction| {
            repository
                .transact(transaction)
                .map_err(super::map_repository_error)
        })
        .transpose()?;
    prepared.finish(commit)
}

// Dispatch requires the newer authenticated original-envelope context, even
// though legacy prepare-only retry receipts remain readable without it.
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn retained_for_dispatch(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedDmRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    sender: &OwnedSender<'_>,
    operation: super::CarrierOperationId,
) -> Result<SealedSubmission, EndpointError> {
    let claim = super::sent_ack_context::event_claim(
        sender.history.current_manifest().manifest().identity_root(),
        request.event,
    )?;
    let peer = super::device_bound_history::read_pinned_root_history(
        repository,
        expected,
        request.peer,
        keys,
    )?;
    let context = super::sent_ack_context::authenticate(
        repository,
        claim,
        sender,
        &peer,
        request.conversation,
        keys,
    )?;
    if !context
        .recipients
        .iter()
        .any(|row| row.operation == operation)
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    // authenticate above requires an existing receipt; this cannot create or
    // regenerate a new operation, ratchet, nonce or envelope.
    prepare(repository, expected, request, keys, sender)?
        .finish(None)?
        .submissions()
        .iter()
        .find(|value| value.durable_operation_id() == operation)
        .cloned()
        .ok_or(EndpointError::AuthorizationRejected)
}

pub(super) fn prepare(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedDmRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    sender: &OwnedSender<'_>,
) -> Result<PreparedOwnedDm, EndpointError> {
    prepare_resolved(
        repository,
        expected,
        request,
        keys,
        sender,
        BootstrapSource::Exact,
    )
}

// Stored optional prekeys were authenticated in the same snapshot. Existing
// sessions do not consume them. Public evidence input retains exact-set checking.
#[derive(Clone, Copy)]
enum BootstrapSource {
    Exact,
    #[cfg(any(test, feature = "native-linux-integration-evidence"))]
    Stored,
}

#[allow(clippy::too_many_lines)]
fn prepare_resolved(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedDmRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    sender: &OwnedSender<'_>,
    bootstrap: BootstrapSource,
) -> Result<PreparedOwnedDm, EndpointError> {
    repository
        .verify_anchor(expected)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let current_author = sender.history.current_manifest().manifest();
    let peer = super::device_bound_history::read_pinned_root_history(
        repository,
        expected,
        request.peer,
        keys,
    )?;
    let recipient = peer.current_manifest().manifest();
    validate_recipient_set(recipient, request.routes)?;
    for route in request.routes {
        let device = recipient
            .device(route.recipient_device)
            .ok_or(EndpointError::AuthorizationRejected)?;
        authorize_recipient_device(
            recipient,
            route.recipient_device,
            device.credential().keys().olm_curve25519(),
            route.recipient_prekey,
        )
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    }
    let author = historical_manifest(sender.history, request.author_generation)?;
    let author_key = author
        .device(sender.device)
        .ok_or(EndpointError::AuthorizationRejected)?;
    if author_key.is_revoked()
        || author_key.credential().keys().authorization_ed25519()
            != sender.authorization.verifying_key().to_bytes()
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    let statement = dm_text_authorization_statement(
        request.conversation,
        request.event,
        author.identity_root(),
        sender.device,
        author.generation(),
        request.body,
    )?;
    let event = DmTextEventV1::from_signed_parts(
        request.conversation,
        request.event,
        author.identity_root(),
        sender.device,
        author.generation(),
        request.body.to_owned(),
        sender.authorization.sign(&statement).to_bytes(),
    )?;
    drop(statement);
    let replay = event_replay_claim(&event)?;
    let mut endpoint = AtomicDmEvidenceEndpoint {
        sender: Some(validate_sender_account(
            sender.account,
            &author,
            sender.device,
        )?),
        sessions: BTreeMap::new(),
    };
    let atomic = AtomicDmEvidenceRequest::new_with_recovery_retention(
        expected,
        request.current,
        &author,
        recipient,
        &event,
        request.routes,
        keys,
        request.retained_bucket,
    )?;
    if repository.event_commit(replay).is_some() {
        // Exact request/content/attempt checks occur before discovery or entropy.
        return endpoint
            .prepare_sealed_atomic_dm(repository, &atomic)
            .map(PreparedOwnedDm::from_outcome);
    }
    if request.author_generation != current_author.generation() {
        return Err(EndpointError::AuthorizationRollback);
    }
    endpoint = discover(repository, sender, &peer, keys)?;
    let mut used = BTreeSet::new();
    for route in request.routes {
        if endpoint.sessions.contains_key(&route.recipient_device) {
            continue;
        }
        let prekey = request
            .bootstrap
            .iter()
            .find(|p| p.recipient_device == route.recipient_device)
            .ok_or(EndpointError::MissingPairwiseSession)?;
        endpoint.insert_new_outbound_session(
            &EvidenceSenderAccount::new(sender.account, current_author, sender.device),
            &EvidenceRecipientBinding::new(
                recipient,
                route.recipient_device,
                route.recipient_prekey,
            ),
            prekey,
            request.current,
        )?;
        used.insert(route.recipient_device);
    }
    if matches!(bootstrap, BootstrapSource::Exact) && used.len() != request.bootstrap.len() {
        return Err(EndpointError::InvalidSessionState);
    }
    // No live endpoint/session is returned. Release each advanced session as
    // soon as its sealed mutation and ACK commitments exist; no second full
    // session collection accumulates. Discovery state dies before native await.
    endpoint
        .prepare_sealed_atomic_dm(repository, &atomic)
        .map(PreparedOwnedDm::from_outcome)
}
