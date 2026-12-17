//! Resolve stored recipient routes inside the immutable draft/DM snapshot.
use super::{
    BootstrapSource, OwnedDmRequestV1, OwnedSender, PreparedOwnedDm, draft, prepare_resolved,
};
use crate::integration_evidence::{
    ClientMessageDraftV1, EvidenceStorageKeys, OwnedRouteQueryV1, RouteKem,
    device_bound_history::read_pinned_root_history, owned_routes,
};
use crate::{EndpointError, EventId, ExpiryBucket, MAX_RECIPIENT_DEVICES, RouteDirection};
use hpke::kem::Kem;
use std::fmt;
use wobbegong_secure_repository::{RepositoryContractModel, StoreAnchor};

#[path = "client_send_preparation.rs"]
mod backing;
pub use backing::CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(in crate::integration_evidence) use backing::{
    add, decoder_scratch, history_backing, secret_heap, tree,
};

/// Event/time data for an immutable draft and authenticated stored routes.
/// No body, peer, author, recipient list, route, prekey, signer or store anchor.
/// Construction is shape checking, not core admission, clock trust or consent.
/// A fixed core adapter must retain the original event and check fresh time and
/// owners at the effect boundary. New receipts retain this time; retries recover
/// their original retention bucket from authenticated persisted event/catalog data.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientStoredDraftSendV1;
/// fn duplicate(v: &ClientStoredDraftSendV1) -> ClientStoredDraftSendV1 { v.clone() }
/// ```
pub struct ClientStoredDraftSendV1 {
    event: EventId,
    current: ExpiryBucket,
}
impl ClientStoredDraftSendV1 {
    /// Retain bounded evidence context. Does not generate or authenticate it.
    /// # Errors
    /// A zero event is refused without reading or changing endpoint state.
    pub fn new(event: EventId, current: ExpiryBucket) -> Result<Self, EndpointError> {
        if event.to_bytes() == [0; 32] {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(Self { event, current })
    }
}
impl fmt::Debug for ClientStoredDraftSendV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientStoredDraftSendV1([redacted])")
    }
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn check_native_request(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedDmRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    sender: &OwnedSender<'_>,
) -> Result<(), EndpointError> {
    backing::check_history_phase()?;
    let peer = read_pinned_root_history(model, expected, request.peer, keys)?;
    let claim = crate::integration_evidence::sent_ack_context::event_claim(
        sender.history.current_manifest().manifest().identity_root(),
        request.event,
    )?;
    backing::check_native(model, claim, &peer, request.body.len(), keys)
}

pub(super) fn prepare(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    sender: &OwnedSender<'_>,
    route_key: &<RouteKem as Kem>::PrivateKey,
    original: &ClientMessageDraftV1,
    context: &ClientStoredDraftSendV1,
) -> Result<PreparedOwnedDm, EndpointError> {
    // This is an enforced application allocation ceiling, not core admission.
    // The fixed native adapter must separately reserve it on the original work.
    backing::check_history_phase()?;
    let mut request = OwnedDmRequestV1 {
        conversation: original.conversation().conversation_id(),
        event: context.event,
        author_generation: original.author_manifest_generation(),
        body: original.body(),
        peer: original.conversation().peer_identity(),
        current: context.current,
        routes: &[],
        bootstrap: &[],
        retained_bucket: context.current.get(),
    };
    // No route read, signature, entropy or ratchet mutation before rechecking the
    // original immutable author/peer/body binding in this same restored snapshot.
    draft::check(model, expected, keys, sender, original, &request)?;
    let peer = read_pinned_root_history(model, expected, request.peer, keys)?;
    let claim = crate::integration_evidence::sent_ack_context::event_claim(
        original.conversation().local_identity(),
        context.event,
    )?;
    backing::check(model, claim, &peer, original.body().len(), keys)?;
    if model.event_commit(claim).is_some() {
        request.retained_bucket =
            crate::integration_evidence::sent_ack_context::retained_recovery_bucket(
                model,
                claim,
                sender,
                &peer,
                request.conversation,
                keys,
            )?;
        if request.retained_bucket > context.current.get() {
            return Err(EndpointError::AuthorizationRejected);
        }
    }
    let manifest = peer.current_manifest().manifest();
    let count = manifest.devices().filter(|(_, d)| !d.is_revoked()).count();
    if !(1..=MAX_RECIPIENT_DEVICES).contains(&count) {
        return Err(EndpointError::RecipientBounds);
    }
    let mut devices = Vec::new();
    devices
        .try_reserve_exact(count)
        .map_err(|_| EndpointError::EnvelopeBounds)?;
    devices.extend(
        manifest
            .devices()
            .filter_map(|(device, record)| (!record.is_revoked()).then_some(*device)),
    );
    // Route selection authenticates this same immutable snapshot again. Retain
    // only exact device identities, never two decoded histories at once.
    drop(peer);
    let mut routes = Vec::new();
    let mut bootstrap = Vec::new();
    routes
        .try_reserve_exact(count)
        .map_err(|_| EndpointError::EnvelopeBounds)?;
    bootstrap
        .try_reserve_exact(count)
        .map_err(|_| EndpointError::EnvelopeBounds)?;
    let owner = owned_routes::RouteOwner {
        history: sender.history,
        device: sender.device,
        route: route_key,
    };
    for device in devices {
        let query = OwnedRouteQueryV1::from_pinned_root(
            request.peer,
            device,
            RouteDirection::Outbound,
            context.current,
        )?;
        let selected = owned_routes::prepare(
            model,
            expected,
            owned_routes::Operation::Select(&query),
            keys,
            &owner,
        )?
        .finish(None, expected)?;
        // Selection cannot advance epochs or create a receipt. It authenticates
        // current histories, floor, encrypted bundle, direction and expiry.
        routes.push(selected.bundle().route().clone());
        if let Some(prekey) = selected.bundle().bootstrap_prekey() {
            bootstrap.push(prekey.clone());
        }
    }
    request.routes = &routes;
    request.bootstrap = &bootstrap;
    // Actual authenticated session discovery chooses which stored bootstrap is
    // needed. Existing sessions never consume it; no missing route is skipped.
    prepare_resolved(
        model,
        expected,
        &request,
        keys,
        sender,
        BootstrapSource::Stored,
    )
}
