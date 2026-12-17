//! Actual restored keys and sealed snapshot persistence; no native/GUI acceptance.
use super::*;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_route_admission_tests.rs"]
mod admission;
#[path = "client_stored_draft_send_tests.rs"]
mod draft_send;
#[path = "owned_outbox_tests.rs"]
mod outbox;
use crate::integration_evidence::{
    EncodedRouteBundleV1, OwnedRouteAcceptRequestV1, OwnedRouteOutcomeV1, OwnedRouteQueryV1,
    RouteBundlePeerV1, seal_route_bundle_for_evidence_v1,
};
fn setup(kind: Kind) -> (Case, VerifiedContact) {
    let mut case = Case::new(Kind::First, true);
    let contact = match kind {
        Kind::First => match &case.owner {
            Owner::First(o) => verified(o),
            Owner::Recovered(_) => unreachable!(),
        },
        Kind::Recovered => {
            let (source, model, _, _) = recovered_fixture();
            case.model = model;
            case.kind = kind;
            case.owner = Owner::restored(kind, &case.model);
            case.pin();
            verified(&source.owner)
        }
    };
    (case, contact)
}
fn query(case: &Case, time: u64) -> OwnedRouteQueryV1 {
    OwnedRouteQueryV1::new(
        verified(&case.peer.owner),
        case.route.recipient_device(),
        case.route.direction(),
        ExpiryBucket::new(time).unwrap(),
    )
    .unwrap()
}
fn issue(case: &Case, contact: VerifiedContact) -> EncodedRouteBundleV1 {
    issue_with_bootstrap(case, contact, false)
}
fn issue_with_bootstrap(
    case: &Case,
    contact: VerifiedContact,
    bootstrap: bool,
) -> EncodedRouteBundleV1 {
    let history = match &case.owner {
        Owner::First(o) => o.identity_history().unwrap(),
        Owner::Recovered(o) => o.identity_history().unwrap(),
    };
    let recipient = RouteBundlePeerV1::new(contact, history, case.owner.device()).unwrap();
    let issuer = case.peer.owner.unlocked.as_ref().unwrap();
    seal_route_bundle_for_evidence_v1(
        &issuer.history,
        issuer.roles.device,
        &issuer.roles.authorization,
        &recipient,
        &case.route,
        bootstrap.then_some(&case.bundle),
        ExpiryBucket::new(800).unwrap(),
    )
    .unwrap()
}
fn accept(
    case: &mut Case,
    bytes: &[u8],
    q: OwnedRouteQueryV1,
) -> Result<OwnedRouteOutcomeV1, SendError> {
    let request = OwnedRouteAcceptRequestV1::new(q, bytes).unwrap();
    let a = case.model.anchor();
    let keys = case.kind.keys();
    match &mut case.owner {
        Owner::First(o) => o
            .accept_route_bundle_v1(&mut case.model, a, &request, &keys)
            .map_err(SendError::First),
        Owner::Recovered(o) => o
            .accept_route_bundle_v1(&mut case.model, a, &request, &keys)
            .map_err(SendError::Recovered),
    }
}
fn select(case: &mut Case, q: OwnedRouteQueryV1) -> Result<OwnedRouteOutcomeV1, SendError> {
    let a = case.model.anchor();
    let keys = case.kind.keys();
    match &mut case.owner {
        Owner::First(o) => o
            .select_route_bundle_v1(&mut case.model, a, &q, &keys)
            .map_err(SendError::First),
        Owner::Recovered(o) => o
            .select_route_bundle_v1(&mut case.model, a, &q, &keys)
            .map_err(SendError::Recovered),
    }
}
fn refuse(case: &mut Case, bytes: &[u8], q: OwnedRouteQueryV1) {
    let before = snapshot(&case.model);
    assert!(accept(case, bytes, q).is_err());
    assert_snapshot_unchanged(&case.model, &before);
    case.owner.assert_cleared(true);
    case.restart();
}

#[test]
fn stored_routes_survive_restart_reencrypt_retry_and_strict_monotonic_updates() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let q = query(&case, 800);
        let first = issue(&case, contact);
        let equivalent = issue(&case, contact);
        let before = case.model.anchor();
        let result = accept(&mut case, first.as_bytes(), q).unwrap();
        assert_eq!(result.bundle().route(), &case.route);
        assert_eq!(
            result.contract_commit().unwrap().anchor(),
            case.model.anchor()
        );
        assert_eq!(
            case.model.anchor().generation().get(),
            before.generation().get() + 1
        );
        case.restart();
        let stored = snapshot(&case.model);
        let retry = accept(&mut case, equivalent.as_bytes(), q).unwrap();
        assert!(retry.contract_commit().is_none());
        assert_eq!(retry.bundle().commitment(), result.bundle().commitment());
        assert_snapshot_unchanged(&case.model, &stored);
        let reopened = select(&mut case, q).unwrap();
        assert!(reopened.contract_commit().is_none());
        assert_eq!(reopened.bundle().commitment(), result.bundle().commitment());
        assert!(
            !stored
                .windows(32)
                .any(|w| w == case.route.route_handle().to_bytes())
        );
        case.route.route_handle = OpaqueRouteHandle::from_bytes([73; 32]);
        let conflict = issue(&case, contact);
        refuse(&mut case, conflict.as_bytes(), q);
        case.route.route_epoch = 2;
        let next = issue(&case, contact);
        accept(&mut case, next.as_bytes(), q).unwrap();
        case.restart();
        refuse(&mut case, first.as_bytes(), q);
        assert_eq!(
            select(&mut case, q).unwrap().bundle().route().route_epoch(),
            2
        );
    }
}

#[test]
fn stored_route_expiry_and_direction_never_erase_or_alias_the_floor() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let q = query(&case, 800);
        let original = issue(&case, contact);
        accept(&mut case, original.as_bytes(), q).unwrap();
        let before = snapshot(&case.model);
        let expired = query(&case, 900);
        assert!(select(&mut case, expired).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        case.route.expiry = ExpiryBucket::new(950).unwrap();
        let refresh = issue(&case, contact);
        refuse(&mut case, refresh.as_bytes(), q);
        case.route.direction = RouteDirection::Inbound;
        let inbound = issue(&case, contact);
        refuse(&mut case, inbound.as_bytes(), q);
        let inbound_query = query(&case, 800);
        accept(&mut case, inbound.as_bytes(), inbound_query).unwrap();
        case.restart();
        assert_eq!(
            select(&mut case, q).unwrap().bundle().route().direction(),
            RouteDirection::Outbound
        );
        assert_eq!(
            select(&mut case, inbound_query)
                .unwrap()
                .bundle()
                .route()
                .direction(),
            RouteDirection::Inbound
        );
    }
}

#[test]
fn stored_route_peer_manifest_change_invalidates_selection_without_epoch_reset() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let q = query(&case, 800);
        let original = issue(&case, contact);
        accept(&mut case, original.as_bytes(), q).unwrap();
        let prior = case
            .model
            .pinned_contact_histories()
            .next()
            .unwrap()
            .history_digest();
        let (_, offer, selection) = target();
        case.peer.live(218, "public route membership fixture", true);
        case.peer.export(&offer, &selection);
        let a = case.model.anchor();
        retain_pinned_contact_history_v2(
            &mut case.model,
            a,
            verified(&case.peer.owner),
            case.peer.owner.identity_history().unwrap(),
            Some(prior),
            &kind.keys(),
        )
        .unwrap();
        case.restart();
        let before = snapshot(&case.model);
        assert!(select(&mut case, q).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        let fresh_same_epoch = issue(&case, contact);
        refuse(&mut case, fresh_same_epoch.as_bytes(), q);
        case.route.route_epoch = 2;
        let successor = issue(&case, contact);
        accept(&mut case, successor.as_bytes(), q).unwrap();
        case.restart();
        assert_eq!(
            select(&mut case, q).unwrap().bundle().issuer_manifest(),
            case.peer.owner.manifest().unwrap().manifest_hash()
        );
    }
}

#[test]
fn stored_route_local_membership_change_preserves_the_original_recipient_scope_floor() {
    let (mut case, contact) = setup(Kind::First);
    let q = query(&case, 800);
    let original = issue(&case, contact);
    accept(&mut case, original.as_bytes(), q).unwrap();
    let mut source = Source::restored(&case.model);
    source.live(217, "public recipient enrollment fixture", true);
    let (_, offer, selection) = target();
    source.export(&offer, &selection);
    case.model = source.repository;
    case.restart();
    let before = snapshot(&case.model);
    assert!(select(&mut case, q).is_err());
    assert_snapshot_unchanged(&case.model, &before);
    case.restart();
    let changed = issue(&case, contact);
    refuse(&mut case, changed.as_bytes(), q);
    case.route.route_epoch = 2;
    let successor = issue(&case, contact);
    accept(&mut case, successor.as_bytes(), q).unwrap();
    case.restart();
    assert_eq!(
        select(&mut case, q).unwrap().bundle().recipient_manifest(),
        case.owner.manifest().manifest_hash()
    );
}

#[test]
fn stored_route_malformed_unpinned_locked_and_stale_inputs_are_inert() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let q = query(&case, 800);
        let original = issue(&case, contact);
        let mut corrupt = original.as_bytes().to_vec();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 1;
        refuse(&mut case, &corrupt, q);
        case.owner.lock();
        let before = snapshot(&case.model);
        assert!(accept(&mut case, original.as_bytes(), q).is_err());
        case.owner.assert_cleared(false);
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        let old = case.model.anchor();
        accept(&mut case, original.as_bytes(), q).unwrap();
        let request = OwnedRouteAcceptRequestV1::new(q, original.as_bytes()).unwrap();
        let before = snapshot(&case.model);
        let refused = match &mut case.owner {
            Owner::First(o) => o
                .accept_route_bundle_v1(&mut case.model, old, &request, &kind.keys())
                .is_err(),
            Owner::Recovered(o) => o
                .accept_route_bundle_v1(&mut case.model, old, &request, &kind.keys())
                .is_err(),
        };
        assert!(refused);
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        let mut other = Case::new(kind, false);
        let q = query(&other, 800);
        let before = snapshot(&other.model);
        assert!(accept(&mut other, original.as_bytes(), q).is_err());
        assert_snapshot_unchanged(&other.model, &before);
    }
}

#[test]
fn authenticated_stored_route_feeds_real_atomic_dm_and_peer_decryption() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let q = query(&case, 800);
        let original = issue_with_bootstrap(&case, contact, true);
        accept(&mut case, original.as_bytes(), q).unwrap();
        case.restart();
        let selected = select(&mut case, q).unwrap();
        let mut plan = case.plan(224, "public persisted route DM fixture", true);
        plan.routes = vec![selected.bundle().route().clone()];
        plan.bootstrap = vec![selected.bundle().bootstrap_prekey().unwrap().clone()];
        let result = case.apply(&plan).unwrap();
        case.decrypt_and_verify(&result, &plan);
    }
}

#[test]
fn corrupt_sealed_route_refuses_selection_and_replacement_without_losing_its_floor() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let q = query(&case, 800);
        let bytes = issue(&case, contact);
        accept(&mut case, bytes.as_bytes(), q).unwrap();
        let good = snapshot(&case.model);
        // Locate the documented stable scope, then alter only its sealed bytes
        // in a structurally valid snapshot. This is a hostile portable model;
        // native authenticated-root checks are an additional independent fence.
        let mut hash = Sha256::new();
        hash.update(b"wobbegong.stored-route.scope.v1\0");
        hash.update(verified(&case.peer.owner).identity_root().to_bytes());
        hash.update(case.route.recipient_device().to_bytes());
        hash.update(case.owner.manifest().identity_root().to_bytes());
        hash.update(case.owner.device().to_bytes());
        hash.update([0]);
        let scope = OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()).unwrap();
        let sealed = case
            .model
            .stored_route_v1(scope)
            .unwrap()
            .sealed()
            .as_bytes();
        let positions: Vec<_> = good
            .windows(sealed.len())
            .enumerate()
            .filter_map(|(i, w)| (w == sealed).then_some(i))
            .collect();
        assert_eq!(positions.len(), 1);
        let mut corrupt = good.clone();
        corrupt[positions[0] + sealed.len() - 1] ^= 1;
        case.model =
            wobbegong_secure_repository::decode_snapshot_v1(&corrupt, case.model.profile())
                .unwrap();
        case.restart();
        assert!(select(&mut case, q).is_err());
        assert_snapshot_unchanged(&case.model, &corrupt);
        case.restart();
        case.route.route_epoch = 2;
        let next = issue(&case, contact);
        refuse(&mut case, next.as_bytes(), q);
        case.model =
            wobbegong_secure_repository::decode_snapshot_v1(&good, case.model.profile()).unwrap();
        case.restart();
        accept(&mut case, next.as_bytes(), q).unwrap();
    }
}

#[test]
fn prepared_route_requires_the_exact_committed_anchor_and_no_plaintext_role_escape() {
    use crate::integration_evidence::owned_routes::{self, Operation, RouteOwner};
    let (case, contact) = setup(Kind::First);
    let q = query(&case, 800);
    let bytes = issue(&case, contact);
    let request = OwnedRouteAcceptRequestV1::new(q, bytes.as_bytes()).unwrap();
    let Owner::First(owner) = &case.owner else {
        unreachable!()
    };
    let held = owner.unlocked.as_ref().unwrap();
    let route_owner = RouteOwner {
        history: &held.history,
        device: held.roles.device,
        route: &held.roles.route,
    };
    let prepare = || {
        owned_routes::prepare(
            &case.model,
            case.model.anchor(),
            Operation::Accept(&request),
            &case.kind.keys(),
            &route_owner,
        )
        .unwrap()
    };
    let before = snapshot(&case.model);
    assert!(prepare().finish(None, case.model.anchor()).is_err());
    let mut first = prepare();
    let mut second = prepare();
    let mut model = reopened(&case.model);
    let commit = model.transact(first.take_transaction().unwrap()).unwrap();
    assert!(first.finish(Some(commit), model.anchor()).is_ok());
    let race = second.take_transaction().unwrap();
    assert!(model.transact(race).is_err());
    assert!(second.finish(Some(commit), model.anchor()).is_err());
    assert_snapshot_unchanged(&case.model, &before);
}

#[path = "owned_failover_tests.rs"]
mod failover;
