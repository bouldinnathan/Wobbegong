//! Fixed authenticated route retention and selection. No probing or send grant.
use super::recovery_delete::{device_commitment, identity_commitment};
use super::{
    AuthenticatedRouteBundleV1, ContractCommit, EvidenceStorageKeys,
    MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1, RouteBundlePeerV1, RouteKem, aead_open, aead_seal,
    open_route_bundle_for_evidence_v1, sealed_state, sealed_value_nonce, state_aead_nonce,
};
use crate::{EndpointError, ExpiryBucket, RouteDirection};
use hpke::{Serializable, kem::Kem as KemTrait};
use sha2::{Digest, Sha256};
use std::fmt::{Debug, Formatter};
use wobbegong_secure_identity::{DeviceId, IdentityRoot, VerifiedContact};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{
    MAX_STORED_ROUTE_BYTES_V1, OpaqueStateHandle, RepositoryContractModel, RepositoryMutation,
    RepositoryTransaction, StoreAnchor, StoreGeneration, StoredRouteRecordV1,
};
use zeroize::Zeroizing;

/// Native storage support cannot promote sending or bypass route privacy policy.
pub const PRODUCTION_STORED_ROUTES_ENABLED: bool = false;

/// Exact peer device/direction query. Native custody must authenticate its pin.
/// `current` is evidence time; this request cannot establish trusted freshness,
/// direct-IP consent, privacy policy, a carrier capability or client admission.
#[derive(Clone, Copy)]
pub struct OwnedRouteQueryV1 {
    peer: IdentityRoot,
    device: DeviceId,
    direction: RouteDirection,
    current: ExpiryBucket,
}
impl OwnedRouteQueryV1 {
    /// Groups explicit already-verified contact intent; does not install a pin.
    /// # Errors
    /// Rejects a zero device. The owner checks actual current pinned membership.
    pub fn new(
        peer: VerifiedContact,
        device: DeviceId,
        direction: RouteDirection,
        current: ExpiryBucket,
    ) -> Result<Self, EndpointError> {
        Self::from_pinned_root(peer.identity_root(), device, direction, current)
    }

    pub(super) fn from_pinned_root(
        peer: IdentityRoot,
        device: DeviceId,
        direction: RouteDirection,
        current: ExpiryBucket,
    ) -> Result<Self, EndpointError> {
        if device.to_bytes() == [0; 32] {
            return Err(rejected());
        }
        Ok(Self {
            peer,
            device,
            direction,
            current,
        })
    }
}
/// Bounded borrowed ciphertext and exact intended source. No raw key or route.
pub struct OwnedRouteAcceptRequestV1<'a> {
    query: OwnedRouteQueryV1,
    bytes: &'a [u8],
}
impl<'a> OwnedRouteAcceptRequestV1<'a> {
    /// Shape-only ingress. Authentication occurs under the owner, before writes.
    /// # Errors
    /// Refuses empty/oversized bytes; no copied allocation or partial parsing.
    pub fn new(query: OwnedRouteQueryV1, bytes: &'a [u8]) -> Result<Self, EndpointError> {
        if bytes.is_empty() || bytes.len() > MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1 {
            return Err(rejected());
        }
        Ok(Self { query, bytes })
    }
}
/// Route authenticated under the final checked store state, not live send authority.
/// Caller copies cannot be revoked; later use must repeat custody, history,
/// freshness, floor and policy checks. No successful GUI/core output is granted.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::OwnedRouteOutcomeV1;
/// fn duplicate(r: &OwnedRouteOutcomeV1) -> OwnedRouteOutcomeV1 { r.clone() }
/// ```
pub struct OwnedRouteOutcomeV1 {
    bundle: AuthenticatedRouteBundleV1,
    commit: Option<ContractCommit>,
}
impl OwnedRouteOutcomeV1 {
    /// Authenticated routing data and optional bootstrap; no permission to probe.
    #[must_use]
    pub const fn bundle(&self) -> &AuthenticatedRouteBundleV1 {
        &self.bundle
    }
    /// New storage transaction only. Selection/exact retries invent no receipt.
    #[must_use]
    pub const fn contract_commit(&self) -> Option<ContractCommit> {
        self.commit
    }
}
macro_rules! redacted {
    ($($t:ty),+ $(,)?) => {$(impl Debug for $t {
        fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result { f.write_str(concat!(stringify!($t), "([redacted])")) }
    })+};
}
redacted!(
    OwnedRouteQueryV1,
    OwnedRouteAcceptRequestV1<'_>,
    OwnedRouteOutcomeV1
);

pub(super) struct RouteOwner<'a> {
    pub(super) history: &'a CanonicalIdentityHistoryV2,
    pub(super) device: DeviceId,
    pub(super) route: &'a <RouteKem as KemTrait>::PrivateKey,
}
#[derive(Clone, Copy)]
pub(super) enum Operation<'a> {
    Accept(&'a OwnedRouteAcceptRequestV1<'a>),
    Select(&'a OwnedRouteQueryV1),
}
pub(super) struct Prepared {
    transaction: Option<RepositoryTransaction>,
    result: OwnedRouteOutcomeV1,
    expected_anchor: StoreAnchor,
    changed: bool,
}
impl Prepared {
    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        // AuthenticatedRouteBundleV1 contains only fixed-size route/binding fields.
        let transaction = self
            .transaction
            .as_ref()
            .map(RepositoryTransaction::backing_bound_v1)
            .transpose()
            .map_err(|_| EndpointError::EnvelopeBounds)?
            .unwrap_or(0);
        std::mem::size_of::<Self>()
            .checked_add(transaction)
            .ok_or(EndpointError::EnvelopeBounds)
    }

    fn retain_transaction(
        &mut self,
        transaction: RepositoryTransaction,
    ) -> Result<(), EndpointError> {
        let expected = transaction.expected_anchor();
        self.expected_anchor = StoreAnchor::new(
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
        self.transaction = Some(transaction);
        self.changed = true;
        Ok(())
    }
    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        self.transaction.take()
    }
    pub(super) fn finish(
        mut self,
        commit: Option<ContractCommit>,
        anchor: StoreAnchor,
    ) -> Result<OwnedRouteOutcomeV1, EndpointError> {
        if self.transaction.is_some()
            || anchor != self.expected_anchor
            || self.changed != commit.is_some()
            || commit.is_some_and(|c| c.anchor() != anchor)
        {
            return Err(EndpointError::RepositoryCommitFailure);
        }
        self.result.commit = commit;
        Ok(self.result)
    }
}
const fn rejected() -> EndpointError {
    EndpointError::InvalidRoute
}
#[derive(Clone, Copy)]
struct Scope {
    id: OpaqueStateHandle,
    local: OpaqueStateHandle,
    device: OpaqueStateHandle,
    peer: OpaqueStateHandle,
}
fn scope(owner: &RouteOwner<'_>, query: &OwnedRouteQueryV1) -> Result<Scope, EndpointError> {
    let root = owner.history.current_manifest().manifest().identity_root();
    let mut h = Sha256::new();
    h.update(b"wobbegong.stored-route.scope.v1\0");
    h.update(query.peer.to_bytes());
    h.update(query.device.to_bytes());
    h.update(root.to_bytes());
    h.update(owner.device.to_bytes());
    h.update([match query.direction {
        RouteDirection::Outbound => 0,
        RouteDirection::Inbound => 1,
    }]);
    Ok(Scope {
        id: OpaqueStateHandle::from_opaque_bytes(h.finalize().into()).map_err(|_| rejected())?,
        local: identity_commitment(root)?,
        device: device_commitment(owner.device)?,
        peer: identity_commitment(query.peer)?,
    })
}
fn aad(
    model: &RepositoryContractModel,
    scope: Scope,
    epoch: u64,
    commitment: OpaqueStateHandle,
) -> Vec<u8> {
    let mut data = b"wobbegong.stored-route.sealed.v1\0".to_vec();
    data.extend_from_slice(&model.anchor().writer_epoch().as_bytes());
    for v in [scope.id, scope.local, scope.device, scope.peer] {
        data.extend_from_slice(&v.as_bytes());
    }
    data.extend_from_slice(&epoch.to_be_bytes());
    data.extend_from_slice(&commitment.as_bytes());
    data
}
// Expired/old-manifest ciphertext still authenticates its storage floor. It is
// never opened as a usable route until current endpoint authentication succeeds.
fn load(
    model: &RepositoryContractModel,
    scope: Scope,
    query: &OwnedRouteQueryV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Option<Zeroizing<Vec<u8>>>, EndpointError> {
    let Some(record) = model.stored_route_v1(scope.id) else {
        return Ok(None);
    };
    if record.local_identity() != scope.local
        || record.local_device() != scope.device
        || record.peer_identity() != scope.peer
        || !model.has_state_aead_nonce(record.nonce())
        || record.sealed().as_bytes().len() > MAX_STORED_ROUTE_BYTES_V1
        || sealed_value_nonce(record.sealed())? != record.nonce()
    {
        return Err(rejected());
    }
    let plain = Zeroizing::new(aead_open(
        keys.ratchet,
        record.sealed().as_bytes(),
        &aad(model, scope, record.epoch(), record.commitment()),
    )?);
    let outer = super::route_bundle_wire::decode_outer(&plain, MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1)
        .map_err(|_| rejected())?;
    if outer.header.epoch != record.epoch() || outer.header.direction != query.direction {
        return Err(rejected());
    }
    Ok(Some(plain))
}
pub(super) fn prepare(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    operation: Operation<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &RouteOwner<'_>,
) -> Result<Prepared, EndpointError> {
    model.verify_anchor(expected).map_err(|_| rejected())?;
    let (query, candidate) = match operation {
        Operation::Accept(r) => (&r.query, Some(r.bytes)),
        Operation::Select(q) => (q, None),
    };
    // This helper authenticates local history and the actual persisted peer pin.
    let peer =
        super::device_bound_history::read_pinned_root_history(model, expected, query.peer, keys)?;
    let identity = model.identity_state().ok_or_else(rejected)?;
    let scope = scope(owner, query)?;
    if identity.identity_commitment() != scope.local
        || identity.local_device_commitment() != scope.device
    {
        return Err(rejected());
    }
    let old = load(model, scope, query, keys)?;
    let bytes = candidate
        .or_else(|| old.as_deref().map(Vec::as_slice))
        .ok_or_else(rejected)?;
    let issuer = RouteBundlePeerV1::from_pinned_root(query.peer, &peer, query.device)
        .map_err(|_| rejected())?;
    let private = Zeroizing::new(
        owner
            .route
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| rejected())?,
    );
    let bundle = open_route_bundle_for_evidence_v1(
        bytes,
        owner.history,
        owner.device,
        &private,
        &issuer,
        query.current,
    )
    .map_err(|_| rejected())?;
    if bundle.route().direction() != query.direction {
        return Err(rejected());
    }
    let epoch = bundle.route().route_epoch();
    let commitment =
        OpaqueStateHandle::from_opaque_bytes(bundle.commitment()).map_err(|_| rejected())?;
    let previous = model.stored_route_v1(scope.id);
    if previous
        .is_some_and(|r| epoch < r.epoch() || (epoch == r.epoch() && commitment != r.commitment()))
    {
        return Err(EndpointError::AuthorizationRollback);
    }
    let mut prepared = Prepared {
        transaction: None,
        result: OwnedRouteOutcomeV1 {
            bundle,
            commit: None,
        },
        expected_anchor: expected,
        changed: false,
    };
    if previous.is_some_and(|r| epoch == r.epoch()) {
        return Ok(prepared);
    }
    if candidate.is_none() {
        return Err(rejected());
    }
    let nonce = state_aead_nonce()?;
    let sealed = sealed_state(&aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        bytes,
        &aad(model, scope, epoch, commitment),
    )?)?;
    let record = StoredRouteRecordV1::new(
        scope.id,
        scope.local,
        scope.device,
        scope.peer,
        epoch,
        commitment,
        sealed,
        nonce,
    )
    .map_err(|_| rejected())?;
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        expected,
        vec![RepositoryMutation::AdvanceStoredRouteV1 {
            expected_epoch: previous.map_or(0, StoredRouteRecordV1::epoch),
            record: Box::new(record),
        }],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    prepared.retain_transaction(transaction)?;
    Ok(prepared)
}
