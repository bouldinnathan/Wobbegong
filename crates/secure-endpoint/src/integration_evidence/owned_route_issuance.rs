//! Fixed issuer-owned epochs and exact encrypted retries. No carrier publication.
use super::owned_dm::OwnedSender;
use super::owned_route_issuance_codec::{self as codec, Retained, Scope};
use super::{
    ContractCommit, EncodedRouteBundleV1, EvidenceStorageKeys, MAX_ROUTE_BUNDLE_LIFETIME_MS_V1,
    RouteBundlePeerV1, aead_seal, owned_prekeys, read_pinned_contact_history_v2, route_bundle,
    sealed_state, state_aead_nonce,
};
use crate::{EndpointError, ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection};
use sha2::{Digest, Sha256};
use std::fmt::{Debug, Formatter};
use wobbegong_secure_identity::{DeviceId, VerifiedContact};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{
    OpaqueStateHandle, RepositoryContractModel, RepositoryMutation, RepositoryTransaction,
    StoreAnchor, StoreGeneration, StoredRouteRecordV1,
};

/// Issuance evidence cannot enable transport or ordinary client sending.
pub const PRODUCTION_ROUTE_ISSUANCE_ENABLED: bool = false;
/// Exact recipient scope. No constructor installs contact trust or an epoch.
#[derive(Clone, Copy)]
pub struct OwnedRouteIssueQueryV1 {
    pub(super) peer: VerifiedContact,
    pub(super) device: DeviceId,
    pub(super) direction: RouteDirection,
}
impl OwnedRouteIssueQueryV1 {
    /// Select an existing verified contact device; actual pins are restored later.
    /// # Errors
    /// A zero device refuses; absent/revoked/mismatched pinned devices refuse at use.
    pub fn new(
        peer: VerifiedContact,
        device: DeviceId,
        direction: RouteDirection,
    ) -> Result<Self, EndpointError> {
        if device.to_bytes() == [0; 32] {
            return Err(rejected());
        }
        Ok(Self {
            peer,
            device,
            direction,
        })
    }
}
/// Selects payload content only. Neither choice grants publication or consent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteBootstrapV1 {
    /// Route only, for a peer already possessing a session.
    Omit,
    /// Reserve one current, owned, unconsumed and previously unassigned prekey.
    OneTime,
}
/// Compare-and-swap issuance intent. The owner derives the exact next epoch.
/// Evidence time remains caller-observed; trusted core time and privacy policy
/// must be joined before any ordinary client workflow or carrier publication.
#[derive(Clone, Copy)]
pub struct OwnedRouteIssueRequestV1 {
    query: OwnedRouteIssueQueryV1,
    expected_epoch: u64,
    expiry: ExpiryBucket,
    current: ExpiryBucket,
    bootstrap: RouteBootstrapV1,
}
impl OwnedRouteIssueRequestV1 {
    /// Construct bounded intent; zero prior epoch denotes an absent issuer record.
    /// # Errors
    /// Overflow, expired intent or remaining lifetime above five minutes refuses.
    pub fn new(
        query: OwnedRouteIssueQueryV1,
        expected_epoch: u64,
        expiry: ExpiryBucket,
        current: ExpiryBucket,
        bootstrap: RouteBootstrapV1,
    ) -> Result<Self, EndpointError> {
        if expected_epoch == u64::MAX
            || expiry <= current
            || expiry.get() - current.get() > MAX_ROUTE_BUNDLE_LIFETIME_MS_V1
        {
            return Err(rejected());
        }
        Ok(Self {
            query,
            expected_epoch,
            expiry,
            current,
            bootstrap,
        })
    }
}
/// Authenticated issuer floor; expiry and consumption never erase it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnedRouteIssueStatusV1 {
    epoch: u64,
}
impl OwnedRouteIssueStatusV1 {
    /// Zero before issuance; explicit successors compare against this value.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
}
/// Committed encrypted exchange data and locally generated route metadata.
/// Not a carrier mapping, remote delivery observation or live send/output grant.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::OwnedRouteIssueOutcomeV1;
/// fn duplicate(r: &OwnedRouteIssueOutcomeV1) -> OwnedRouteIssueOutcomeV1 { r.clone() }
/// ```
pub struct OwnedRouteIssueOutcomeV1 {
    bundle: EncodedRouteBundleV1,
    route: RecipientRoute,
    commitment: [u8; 32],
    commit: Option<ContractCommit>,
}
impl OwnedRouteIssueOutcomeV1 {
    /// Exact retained ciphertext; retry does not re-encrypt or regenerate a route.
    #[must_use]
    pub const fn bundle(&self) -> &EncodedRouteBundleV1 {
        &self.bundle
    }
    /// Locally issued metadata. No external service is probed or configured.
    #[must_use]
    pub const fn route(&self) -> &RecipientRoute {
        &self.route
    }
    /// Same signed-content commitment the intended recipient independently computes.
    #[must_use]
    pub const fn commitment(&self) -> [u8; 32] {
        self.commitment
    }
    /// New commit only; exact retry returns no invented original receipt.
    #[must_use]
    pub const fn contract_commit(&self) -> Option<ContractCommit> {
        self.commit
    }
}
macro_rules! redacted { ($($ty:ty),+ $(,)?) => {$(impl Debug for $ty {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(concat!(stringify!($ty), "([redacted])"))
    }
})+}; }
redacted!(
    OwnedRouteIssueQueryV1,
    OwnedRouteIssueRequestV1,
    OwnedRouteIssueOutcomeV1
);

#[derive(Clone, Copy)]
pub(super) enum Operation<'a> {
    Issue(&'a OwnedRouteIssueRequestV1),
    Status(&'a OwnedRouteIssueQueryV1),
}
pub(super) enum Outcome {
    Issued(Box<OwnedRouteIssueOutcomeV1>),
    Status(OwnedRouteIssueStatusV1),
}
pub(super) struct Prepared {
    transaction: Option<RepositoryTransaction>,
    result: Outcome,
    expected_anchor: StoreAnchor,
    changed: bool,
}
impl Prepared {
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    pub(super) fn reserve_output_for_test(&mut self, capacity: usize) {
        let Outcome::Issued(value) = &mut self.result else {
            panic!("issued route required");
        };
        let mut bytes = Vec::with_capacity(capacity);
        bytes.extend_from_slice(value.bundle.as_bytes());
        value.bundle = EncodedRouteBundleV1::retained(bytes).unwrap();
    }

    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        let transaction = self
            .transaction
            .as_ref()
            .map(RepositoryTransaction::backing_bound_v1)
            .transpose()
            .map_err(|_| EndpointError::EnvelopeBounds)?
            .unwrap_or(0);
        let output = match &self.result {
            Outcome::Status(_) => 0,
            Outcome::Issued(value) => value
                .bundle
                .native_backing_bytes()?
                .checked_add(std::mem::size_of::<OwnedRouteIssueOutcomeV1>() + 64)
                .ok_or(EndpointError::EnvelopeBounds)?,
        };
        std::mem::size_of::<Self>()
            .checked_add(transaction)
            .and_then(|bytes| bytes.checked_add(output))
            .ok_or(EndpointError::EnvelopeBounds)
    }

    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        self.transaction.take()
    }
    pub(super) fn finish(
        mut self,
        commit: Option<ContractCommit>,
        anchor: StoreAnchor,
    ) -> Result<Outcome, EndpointError> {
        if self.transaction.is_some()
            || anchor != self.expected_anchor
            || self.changed != commit.is_some()
            || commit.is_some_and(|c| c.anchor() != anchor)
        {
            return Err(EndpointError::RepositoryCommitFailure);
        }
        if let Outcome::Issued(value) = &mut self.result {
            value.commit = commit;
        }
        Ok(self.result)
    }
}
pub(super) const fn rejected() -> EndpointError {
    EndpointError::InvalidRoute
}

fn intent(
    request: &OwnedRouteIssueRequestV1,
    owner: &OwnedSender<'_>,
    peer: &CanonicalIdentityHistoryV2,
    scope: Scope,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"wobbegong.issued-route.intent.v1\0");
    hash.update(scope.id.as_bytes());
    for history in [owner.history, peer] {
        let manifest = history.current_manifest().manifest();
        hash.update(manifest.generation().to_be_bytes());
        hash.update(manifest.manifest_hash().to_bytes());
    }
    hash.update(request.expected_epoch.to_be_bytes());
    hash.update(request.expiry.get().to_be_bytes());
    hash.update([u8::from(request.bootstrap == RouteBootstrapV1::OneTime)]);
    hash.finalize().into()
}
fn route(
    owner: &OwnedSender<'_>,
    request: &OwnedRouteIssueRequestV1,
    handle: OpaqueRouteHandle,
) -> Result<RecipientRoute, EndpointError> {
    let record = owner
        .history
        .current_manifest()
        .manifest()
        .device(owner.device)
        .ok_or_else(rejected)?;
    RecipientRoute::from_parts(
        owner.device,
        record.credential().keys().route_prekey_x25519(),
        request.expected_epoch.checked_add(1).ok_or_else(rejected)?,
        request.query.direction,
        handle,
        Lane::Standard,
        request.expiry,
    )
}
pub(super) fn prepare(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    operation: Operation<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<Prepared, EndpointError> {
    model.verify_anchor(expected).map_err(|_| rejected())?;
    let query = match operation {
        Operation::Issue(r) => &r.query,
        Operation::Status(q) => q,
    };
    let peer = read_pinned_contact_history_v2(model, expected, query.peer, keys)?;
    let recipient =
        RouteBundlePeerV1::new(query.peer, &peer, query.device).map_err(|_| rejected())?;
    let scope = codec::scope(owner, query)?;
    let identity = model.identity_state().ok_or_else(rejected)?;
    if identity.identity_commitment() != scope.local
        || identity.local_device_commitment() != scope.device
        || scope.local == scope.peer
    {
        return Err(rejected());
    }
    let old = codec::load(model, scope, query, keys)?;
    let prior = model.stored_route_v1(scope.id);
    let epoch = prior.map_or(0, StoredRouteRecordV1::epoch);
    let Operation::Issue(request) = operation else {
        return Ok(Prepared {
            transaction: None,
            result: Outcome::Status(OwnedRouteIssueStatusV1 { epoch }),
            expected_anchor: expected,
            changed: false,
        });
    };
    let digest = intent(request, owner, &peer, scope);
    if Some(epoch) == request.expected_epoch.checked_add(1) {
        let retained = old.ok_or_else(rejected)?;
        if retained.intent != digest
            || retained.expiry != request.expiry
            || retained.bootstrap.is_some() != (request.bootstrap == RouteBootstrapV1::OneTime)
        {
            return Err(rejected());
        }
        if let Some(bundle) = &retained.bootstrap {
            owned_prekeys::validate_retained_route_prekey(model, keys, owner, bundle)?;
        }
        let route = route(owner, request, retained.handle)?;
        let commitment = route_bundle::issuer_commitment(
            owner.history,
            owner.device,
            owner.authorization,
            &recipient,
            &route,
            retained.bootstrap.as_ref(),
            request.current,
        )
        .map_err(|_| rejected())?;
        if prior.ok_or_else(rejected)?.commitment().as_bytes() != commitment {
            return Err(rejected());
        }
        return Ok(Prepared {
            transaction: None,
            expected_anchor: expected,
            changed: false,
            result: Outcome::Issued(Box::new(OwnedRouteIssueOutcomeV1 {
                bundle: retained.bundle,
                route,
                commitment,
                commit: None,
            })),
        });
    }
    if epoch != request.expected_epoch {
        return Err(EndpointError::AuthorizationRollback);
    }
    prepare_new(model, request, keys, owner, &recipient, scope, digest)
}

fn prepare_new(
    model: &RepositoryContractModel,
    request: &OwnedRouteIssueRequestV1,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    recipient: &RouteBundlePeerV1<'_>,
    scope: Scope,
    digest: [u8; 32],
) -> Result<Prepared, EndpointError> {
    let bootstrap = match request.bootstrap {
        RouteBootstrapV1::Omit => None,
        RouteBootstrapV1::OneTime => Some(owned_prekeys::select_route_prekey(
            model,
            keys,
            owner,
            request.expiry,
        )?),
    };
    let mut handle = [0; 32];
    getrandom::fill(&mut handle).map_err(|_| rejected())?;
    if handle == [0; 32] {
        return Err(rejected());
    }
    let route = route(owner, request, OpaqueRouteHandle::from_bytes(handle))?;
    let (bundle, commitment) = route_bundle::seal_committed(
        owner.history,
        owner.device,
        owner.authorization,
        recipient,
        &route,
        bootstrap.as_ref(),
        request.current,
    )
    .map_err(|_| rejected())?;
    let claim = bootstrap
        .as_ref()
        .map(owned_prekeys::route_publication_claim)
        .transpose()?;
    let retained = Retained {
        intent: digest,
        handle: route.route_handle(),
        expiry: route.expiry(),
        bootstrap,
        bundle,
    };
    let bytes = codec::encode(&retained)?;
    let commitment_handle =
        OpaqueStateHandle::from_opaque_bytes(commitment).map_err(|_| rejected())?;
    let nonce = state_aead_nonce()?;
    let sealed = sealed_state(&aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        &bytes,
        &codec::aad(model, scope, route.route_epoch(), commitment_handle),
    )?)?;
    let record = StoredRouteRecordV1::new(
        scope.id,
        scope.local,
        scope.device,
        scope.peer,
        route.route_epoch(),
        commitment_handle,
        sealed,
        nonce,
    )
    .map_err(|_| rejected())?;
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::PublishStoredRouteV1 {
            expected_epoch: request.expected_epoch,
            record: Box::new(record),
            prekey_claim: claim,
        }],
    )
    .map_err(|_| rejected())?;
    let expected = model.anchor();
    let expected_anchor = StoreAnchor::new(
        StoreGeneration::new(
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
    Ok(Prepared {
        transaction: Some(transaction),
        expected_anchor,
        changed: true,
        result: Outcome::Issued(Box::new(OwnedRouteIssueOutcomeV1 {
            bundle: retained.bundle,
            route,
            commitment,
            commit: None,
        })),
    })
}
