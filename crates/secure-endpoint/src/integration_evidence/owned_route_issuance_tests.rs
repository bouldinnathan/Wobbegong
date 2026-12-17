//! Actual restored issuer keys, persisted assignment and recipient decryption.
use super::*;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_route_issuance_admission_tests.rs"]
mod admission;
use crate::integration_evidence::{
    AuthenticatedRouteBundleV1, OwnedIncomingRequestV1, OwnedRouteIssueOutcomeV1,
    OwnedRouteIssueQueryV1, OwnedRouteIssueRequestV1, RouteBootstrapV1, RouteBundlePeerV1,
    open_route_bundle_for_evidence_v1, owned_route_issuance,
};

fn setup(kind: Kind) -> (Case, VerifiedContact) {
    let (case, contact, _) = setup_with_source(kind);
    (case, contact)
}
fn setup_with_source(kind: Kind) -> (Case, VerifiedContact, Option<Source>) {
    let mut case = Case::new(Kind::First, true);
    let mut extra = None;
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
            let contact = verified(&source.owner);
            extra = Some(source);
            contact
        }
    };
    let history = match &case.owner {
        Owner::First(o) => o.identity_history().unwrap(),
        Owner::Recovered(o) => o.identity_history().unwrap(),
    };
    let a = case.peer.repository.anchor();
    retain_pinned_contact_history_v2(
        &mut case.peer.repository,
        a,
        contact,
        history,
        None,
        &storage_keys(),
    )
    .unwrap();
    (case, contact, extra)
}
fn query(case: &Case, direction: RouteDirection) -> OwnedRouteIssueQueryV1 {
    OwnedRouteIssueQueryV1::new(
        verified(&case.peer.owner),
        case.route.recipient_device(),
        direction,
    )
    .unwrap()
}
fn request(
    query: OwnedRouteIssueQueryV1,
    epoch: u64,
    expiry: u64,
    bootstrap: RouteBootstrapV1,
) -> OwnedRouteIssueRequestV1 {
    OwnedRouteIssueRequestV1::new(
        query,
        epoch,
        ExpiryBucket::new(expiry).unwrap(),
        ExpiryBucket::new(800).unwrap(),
        bootstrap,
    )
    .unwrap()
}
fn issue(
    case: &mut Case,
    r: &OwnedRouteIssueRequestV1,
) -> Result<OwnedRouteIssueOutcomeV1, SendError> {
    let a = case.model.anchor();
    let keys = case.kind.keys();
    match &mut case.owner {
        Owner::First(o) => o
            .issue_route_bundle_v1(&mut case.model, a, r, &keys)
            .map_err(SendError::First),
        Owner::Recovered(o) => o
            .issue_route_bundle_v1(&mut case.model, a, r, &keys)
            .map_err(SendError::Recovered),
    }
}
fn status(case: &mut Case, q: &OwnedRouteIssueQueryV1) -> u64 {
    let a = case.model.anchor();
    let keys = case.kind.keys();
    match &mut case.owner {
        Owner::First(o) => o
            .route_issuance_status_v1(&mut case.model, a, q, &keys)
            .unwrap()
            .epoch(),
        Owner::Recovered(o) => o
            .route_issuance_status_v1(&mut case.model, a, q, &keys)
            .unwrap()
            .epoch(),
    }
}
fn fill(case: &mut Case, sequence: u64, count: usize) {
    let r = OwnedPrekeyIssueRequestV1::new(
        sequence,
        case.owner.manifest().generation(),
        count,
        ExpiryBucket::new(1100).unwrap(),
        ExpiryBucket::new(700).unwrap(),
    )
    .unwrap();
    let a = case.model.anchor();
    let keys = case.kind.keys();
    match &mut case.owner {
        Owner::First(o) => {
            o.issue_prekeys_v1(&mut case.model, a, &r, &keys).unwrap();
        }
        Owner::Recovered(o) => {
            o.issue_prekeys_v1(&mut case.model, a, &r, &keys).unwrap();
        }
    }
}
fn open(
    case: &Case,
    contact: VerifiedContact,
    result: &OwnedRouteIssueOutcomeV1,
) -> AuthenticatedRouteBundleV1 {
    let history = match &case.owner {
        Owner::First(o) => o.identity_history().unwrap(),
        Owner::Recovered(o) => o.identity_history().unwrap(),
    };
    let issuer = RouteBundlePeerV1::new(contact, history, case.owner.device()).unwrap();
    let peer = case.peer.owner.unlocked.as_ref().unwrap();
    let private = Zeroizing::new(peer.roles.route.to_bytes().as_slice().try_into().unwrap());
    open_route_bundle_for_evidence_v1(
        result.bundle().as_bytes(),
        &peer.history,
        peer.roles.device,
        &private,
        &issuer,
        ExpiryBucket::new(800).unwrap(),
    )
    .unwrap()
}
fn refuse(case: &mut Case, r: &OwnedRouteIssueRequestV1) {
    let before = snapshot(&case.model);
    assert!(issue(case, r).is_err());
    assert_snapshot_unchanged(&case.model, &before);
    case.owner.assert_cleared(true);
    case.restart();
}

#[test]
fn issued_route_restarts_retries_exact_ciphertext_and_advances_only_explicit_epoch() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let q = query(&case, RouteDirection::Outbound);
        assert_eq!(status(&mut case, &q), 0);
        let r = request(q, 0, 900, RouteBootstrapV1::Omit);
        let before = case.model.anchor();
        let first = issue(&mut case, &r).unwrap();
        assert_eq!(
            first.contract_commit().unwrap().anchor(),
            case.model.anchor()
        );
        assert_eq!(
            case.model.anchor().generation().get(),
            before.generation().get() + 1
        );
        let opened = open(&case, contact, &first);
        assert_eq!(opened.route(), first.route());
        assert_eq!(opened.commitment(), first.commitment());
        assert!(opened.bootstrap_prekey().is_none());
        case.restart();
        let retained = snapshot(&case.model);
        let retry = issue(&mut case, &r).unwrap();
        assert!(retry.contract_commit().is_none());
        assert_eq!(retry.bundle().as_bytes(), first.bundle().as_bytes());
        assert_eq!(status(&mut case, &q), 1);
        assert_snapshot_unchanged(&case.model, &retained);
        assert!(
            !retained
                .windows(32)
                .any(|w| w == first.route().route_handle().to_bytes())
        );
        refuse(&mut case, &request(q, 0, 950, RouteBootstrapV1::Omit));
        refuse(&mut case, &request(q, 2, 950, RouteBootstrapV1::Omit));
        let second = issue(&mut case, &request(q, 1, 950, RouteBootstrapV1::Omit)).unwrap();
        assert_eq!(second.route().route_epoch(), 2);
        assert_ne!(second.route().route_handle(), first.route().route_handle());
        assert_eq!(
            open(&case, contact, &second).commitment(),
            second.commitment()
        );
        case.restart();
        refuse(&mut case, &r);
        assert_eq!(status(&mut case, &q), 2);
    }
}

#[test]
fn published_bootstrap_is_reserved_across_direction_replacement_and_restart() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let q = query(&case, RouteDirection::Outbound);
        let r = request(q, 0, 900, RouteBootstrapV1::OneTime);
        refuse(&mut case, &r);
        fill(&mut case, 1, 3);
        let first = issue(&mut case, &r).unwrap();
        let one = open(&case, contact, &first);
        let one = one.bootstrap_prekey().unwrap().clone();
        case.restart();
        let retry = issue(&mut case, &r).unwrap();
        assert_eq!(retry.bundle().as_bytes(), first.bundle().as_bytes());
        let other = query(&case, RouteDirection::Inbound);
        let second = issue(
            &mut case,
            &request(other, 0, 900, RouteBootstrapV1::OneTime),
        )
        .unwrap();
        let two = open(&case, contact, &second);
        let two = two.bootstrap_prekey().unwrap().clone();
        assert_ne!(one, two);
        let third = issue(&mut case, &request(q, 1, 950, RouteBootstrapV1::OneTime)).unwrap();
        let three = open(&case, contact, &third);
        let three = three.bootstrap_prekey().unwrap().clone();
        assert_ne!(one, three);
        assert_ne!(two, three);
        case.restart();
        refuse(&mut case, &request(q, 2, 950, RouteBootstrapV1::OneTime));
        assert_eq!(status(&mut case, &q), 2);
        assert_eq!(status(&mut case, &other), 1);
        for bundle in [&one, &two, &three] {
            assert!(
                case.model.has_replay_claim(
                    crate::integration_evidence::owned_prekeys::route_publication_claim(bundle)
                        .unwrap()
                )
            );
            assert!(
                !case.model.has_prekey_claim(
                    crate::integration_evidence::prekey_claim(
                        bundle.recipient_identity,
                        bundle.recipient_device,
                        bundle.olm_identity_key,
                        bundle.one_time_key
                    )
                    .unwrap()
                )
            );
        }
        fill(&mut case, 2, 1);
        assert_eq!(
            issue(&mut case, &request(q, 2, 1000, RouteBootstrapV1::OneTime))
                .unwrap()
                .route()
                .route_epoch(),
            3
        );
    }
}

#[test]
fn reserved_bootstrap_can_receive_real_message_but_consumed_retry_refuses_without_floor_reset() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact, extra) = setup_with_source(kind);
        fill(&mut case, 1, 2);
        let q = query(&case, RouteDirection::Outbound);
        let r = request(q, 0, 900, RouteBootstrapV1::OneTime);
        let issued = issue(&mut case, &r).unwrap();
        let opened = open(&case, contact, &issued);
        let mut routes = vec![opened.route().clone()];
        let mut bootstrap = vec![opened.bootstrap_prekey().unwrap().clone()];
        // Recovered membership still includes the original device. Preserve the
        // sender's complete active-device fanout rather than weakening that rule.
        if let Some(source) = extra {
            let (route, bundle) = additional_fanout(source, &case);
            routes.push(route);
            bootstrap.push(bundle);
        }
        let message_request = OwnedDmRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            EventId::from_bytes([239; 32]),
            case.peer.owner.manifest().unwrap().generation(),
            "public issued route receive fixture",
            contact,
            ExpiryBucket::new(800).unwrap(),
            &routes,
            &bootstrap,
            800,
        )
        .unwrap();
        let a = case.peer.repository.anchor();
        let sent = case
            .peer
            .owner
            .prepare_and_commit_dm_v1(
                &mut case.peer.repository,
                a,
                &message_request,
                &storage_keys(),
            )
            .unwrap();
        assert_eq!(sent.submissions().len(), routes.len());
        let submission = sent
            .submissions()
            .iter()
            .find(|s| {
                s.opaque_route_handle().as_bytes() == issued.route().route_handle().to_bytes()
            })
            .unwrap();
        let receive = OwnedIncomingRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            verified(&case.peer.owner),
            case.peer.owner.local_device().unwrap(),
            ExpiryBucket::new(800).unwrap(),
            issued.route(),
            submission.durable_operation_id(),
            submission.ciphertext().as_bytes(),
        )
        .unwrap();
        let a = case.model.anchor();
        let keys = kind.keys();
        let received = match &mut case.owner {
            Owner::First(o) => o
                .receive_and_commit_dm_v1(&mut case.model, a, &receive, &keys)
                .unwrap(),
            Owner::Recovered(o) => o
                .receive_and_commit_dm_v1(&mut case.model, a, &receive, &keys)
                .unwrap(),
        };
        assert_eq!(
            received.canonical_event_digest(),
            sent.canonical_event_digest()
        );
        case.restart();
        assert_eq!(status(&mut case, &q), 1);
        refuse(&mut case, &r);
        let next = issue(&mut case, &request(q, 1, 950, RouteBootstrapV1::OneTime)).unwrap();
        assert_ne!(
            open(&case, contact, &next).bootstrap_prekey().unwrap(),
            &bootstrap[0]
        );
        assert_eq!(next.route().route_epoch(), 2);
    }
}

fn additional_fanout(
    mut source: Source,
    case: &Case,
) -> (RecipientRoute, OlmOneTimePrekeyBundleV1) {
    let a = source.repository.anchor();
    retain_pinned_contact_history_v2(
        &mut source.repository,
        a,
        verified(&case.peer.owner),
        case.peer.owner.identity_history().unwrap(),
        None,
        &storage_keys(),
    )
    .unwrap();
    let r = OwnedPrekeyIssueRequestV1::new(
        1,
        source.owner.manifest().unwrap().generation(),
        1,
        ExpiryBucket::new(1100).unwrap(),
        ExpiryBucket::new(700).unwrap(),
    )
    .unwrap();
    let a = source.repository.anchor();
    let keys = source
        .owner
        .issue_prekeys_v1(&mut source.repository, a, &r, &storage_keys())
        .unwrap();
    let q = query(case, RouteDirection::Outbound);
    let a = source.repository.anchor();
    let issued = source
        .owner
        .issue_route_bundle_v1(
            &mut source.repository,
            a,
            &request(q, 0, 900, RouteBootstrapV1::OneTime),
            &storage_keys(),
        )
        .unwrap();
    (issued.route().clone(), keys.bundles()[0].clone())
}

#[test]
fn changed_peer_membership_refuses_old_retry_and_preserves_issuer_floor() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let q = query(&case, RouteDirection::Outbound);
        let r = request(q, 0, 900, RouteBootstrapV1::Omit);
        issue(&mut case, &r).unwrap();
        let prior = case
            .model
            .pinned_contact_histories()
            .next()
            .unwrap()
            .history_digest();
        let (_, offer, selection) = target();
        case.peer
            .live(216, "public issuer peer enrollment fixture", true);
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
        assert_eq!(status(&mut case, &q), 1);
        refuse(&mut case, &r);
        let next = issue(&mut case, &request(q, 1, 950, RouteBootstrapV1::Omit)).unwrap();
        assert_eq!(
            open(&case, contact, &next).recipient_manifest(),
            case.peer.owner.manifest().unwrap().manifest_hash()
        );
    }
}

#[test]
fn changed_local_membership_and_expiry_never_reset_issuer_floor() {
    let (mut case, contact) = setup(Kind::First);
    let q = query(&case, RouteDirection::Outbound);
    let r = request(q, 0, 900, RouteBootstrapV1::Omit);
    issue(&mut case, &r).unwrap();
    let mut source = Source::restored(&case.model);
    source.live(215, "public issuer enrollment fixture", true);
    let (_, offer, selection) = target();
    source.export(&offer, &selection);
    case.model = source.repository;
    case.restart();
    assert_eq!(status(&mut case, &q), 1);
    refuse(&mut case, &r);
    let r = OwnedRouteIssueRequestV1::new(
        q,
        1,
        ExpiryBucket::new(1100).unwrap(),
        ExpiryBucket::new(1000).unwrap(),
        RouteBootstrapV1::Omit,
    )
    .unwrap();
    let next = issue(&mut case, &r).unwrap();
    assert_eq!(next.route().route_epoch(), 2);
    assert_eq!(
        open(&case, contact, &next).issuer_manifest(),
        case.owner.manifest().manifest_hash()
    );
}

#[test]
fn corrupt_issuer_ledger_refuses_status_retry_and_replacement_inertly() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let q = query(&case, RouteDirection::Outbound);
        let r = request(q, 0, 900, RouteBootstrapV1::Omit);
        let result = issue(&mut case, &r).unwrap();
        let mut hash = Sha256::new();
        hash.update(b"wobbegong.issued-route.scope.v1\0");
        hash.update(case.owner.manifest().identity_root().to_bytes());
        hash.update(case.owner.device().to_bytes());
        hash.update(verified(&case.peer.owner).identity_root().to_bytes());
        hash.update(case.route.recipient_device().to_bytes());
        hash.update([0]);
        let scope = OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()).unwrap();
        let record = case.model.stored_route_v1(scope).unwrap();
        let sealed = record.sealed().as_bytes();
        let mut bytes = snapshot(&case.model);
        let positions: Vec<_> = bytes
            .windows(sealed.len())
            .enumerate()
            .filter_map(|(i, w)| (w == sealed).then_some(i))
            .collect();
        assert_eq!(positions.len(), 1);
        bytes[positions[0] + sealed.len() - 1] ^= 1;
        case.model =
            wobbegong_secure_repository::decode_snapshot_v1(&bytes, case.model.profile()).unwrap();
        case.restart();
        let a = case.model.anchor();
        let refused = match &mut case.owner {
            Owner::First(o) => o
                .route_issuance_status_v1(&mut case.model, a, &q, &kind.keys())
                .is_err(),
            Owner::Recovered(o) => o
                .route_issuance_status_v1(&mut case.model, a, &q, &kind.keys())
                .is_err(),
        };
        assert!(refused);
        assert_snapshot_unchanged(&case.model, &bytes);
        case.restart();
        refuse(&mut case, &r);
        refuse(
            &mut case,
            &request(q, result.route().route_epoch(), 950, RouteBootstrapV1::Omit),
        );
    }
}

#[test]
fn issuance_rejects_invalid_bounds_unpinned_locked_and_stale_anchors() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let q = query(&case, RouteDirection::Outbound);
        for (epoch, expiry, current) in [
            (u64::MAX, 900, 800),
            (0, 800, 800),
            (0, 799, 800),
            (0, 300_801, 800),
        ] {
            assert!(
                OwnedRouteIssueRequestV1::new(
                    q,
                    epoch,
                    ExpiryBucket::new(expiry).unwrap(),
                    ExpiryBucket::new(current).unwrap(),
                    RouteBootstrapV1::Omit
                )
                .is_err()
            );
        }
        let r = request(q, 0, 900, RouteBootstrapV1::Omit);
        case.owner.lock();
        let before = snapshot(&case.model);
        assert!(issue(&mut case, &r).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.owner.assert_cleared(false);
        case.restart();
        let old = case.model.anchor();
        issue(&mut case, &r).unwrap();
        let before = snapshot(&case.model);
        let refused = match &mut case.owner {
            Owner::First(o) => o
                .issue_route_bundle_v1(&mut case.model, old, &r, &kind.keys())
                .is_err(),
            Owner::Recovered(o) => o
                .issue_route_bundle_v1(&mut case.model, old, &r, &kind.keys())
                .is_err(),
        };
        assert!(refused);
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        let mut unpinned = Case::new(kind, false);
        let q = query(&unpinned, RouteDirection::Outbound);
        refuse(&mut unpinned, &request(q, 0, 900, RouteBootstrapV1::Omit));
    }
}

#[test]
fn prepared_issuance_requires_exact_commit_and_never_exposes_uncommitted_output() {
    use crate::integration_evidence::owned_dm::OwnedSender;
    let (case, _) = setup(Kind::First);
    let q = query(&case, RouteDirection::Outbound);
    let r = request(q, 0, 900, RouteBootstrapV1::Omit);
    let Owner::First(o) = &case.owner else {
        unreachable!()
    };
    let held = o.unlocked.as_ref().unwrap();
    let sender = OwnedSender {
        history: &held.history,
        device: held.roles.device,
        account: &held.roles.olm,
        authorization: &held.roles.authorization,
    };
    let prepare = || {
        owned_route_issuance::prepare(
            &case.model,
            case.model.anchor(),
            owned_route_issuance::Operation::Issue(&r),
            &case.kind.keys(),
            &sender,
        )
        .unwrap()
    };
    assert!(prepare().finish(None, case.model.anchor()).is_err());
    let mut first = prepare();
    let mut second = prepare();
    let mut model = reopened(&case.model);
    let committed = model.transact(first.take_transaction().unwrap()).unwrap();
    assert!(first.finish(Some(committed), model.anchor()).is_ok());
    assert!(model.transact(second.take_transaction().unwrap()).is_err());
    assert!(second.finish(Some(committed), model.anchor()).is_err());
}
