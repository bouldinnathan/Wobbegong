//! Actual custody issuance/restart/cancellation fixtures; no GUI or carrier grant.
use super::*;
use crate::integration_evidence::{
    OwnedRouteIssueOutcomeV1, OwnedRouteIssueQueryV1, OwnedRouteIssueRequestV1, RouteBootstrapV1,
    RouteBundlePeerV1, open_route_bundle_for_evidence_v1,
};
impl Owner {
    async fn issue_route(
        &mut self,
        request: &OwnedRouteIssueRequestV1,
    ) -> Result<OwnedRouteIssueOutcomeV1, ()> {
        match self {
            Self::First(o) => o.issue_route_bundle_v1(request).await.map_err(|_| ()),
            Self::Recovered(o) => o.issue_route_bundle_v1(request).await.map_err(|_| ()),
        }
    }
    async fn issuance_epoch(&mut self, q: &OwnedRouteIssueQueryV1) -> u64 {
        match self {
            Self::First(o) => checked(o.route_issuance_status_v1(q).await).epoch(),
            Self::Recovered(o) => checked(o.route_issuance_status_v1(q).await).epoch(),
        }
    }
}
fn query(peer: &Peer) -> OwnedRouteIssueQueryV1 {
    checked(OwnedRouteIssueQueryV1::new(
        verified(&peer.owner),
        peer.routes[0].recipient_device(),
        RouteDirection::Outbound,
    ))
}
fn request(q: OwnedRouteIssueQueryV1, epoch: u64) -> OwnedRouteIssueRequestV1 {
    checked(OwnedRouteIssueRequestV1::new(
        q,
        epoch,
        checked(ExpiryBucket::new(900)),
        checked(ExpiryBucket::new(800)),
        RouteBootstrapV1::OneTime,
    ))
}
async fn initialize(
    root: &Path,
    id: u8,
    kind: Kind,
    peer: &Peer,
) -> (Fixture, wobbegong_secure_identity::VerifiedContact) {
    let fixture = Box::pin(Fixture::new(root, id, kind, peer)).await;
    // Root trust originates only in the actual first-device source. Ordinary
    // recovered roles cannot invent a root-authorized verified contact.
    let mut source = NativeFirstDeviceSessionV1::locked();
    checked(source.unlock(configuration(root, id)).await);
    let contact = verified(&source.roles);
    source.lock();
    released(id).await;
    let r = checked(OwnedPrekeyIssueRequestV1::new(
        1,
        fixture.history.current_manifest().manifest().generation(),
        2,
        checked(ExpiryBucket::new(1000)),
        checked(ExpiryBucket::new(700)),
    ));
    let mut owner = Owner::open(kind, &fixture.config).await;
    match &mut owner {
        Owner::First(o) => {
            checked(o.issue_prekeys_v1(&r).await);
        }
        Owner::Recovered(o) => {
            checked(o.issue_prekeys_v1(&r).await);
        }
    }
    owner.lock();
    released(fixture.id).await;
    (fixture, contact)
}
fn verify(
    fixture: &Fixture,
    peer: &Peer,
    contact: wobbegong_secure_identity::VerifiedContact,
    result: &OwnedRouteIssueOutcomeV1,
) {
    let issuer = checked(RouteBundlePeerV1::new(
        contact,
        &fixture.history,
        fixture.device,
    ));
    let held = peer.owner.unlocked.as_ref().unwrap();
    let private = Zeroizing::new(held.roles.route.to_bytes().as_slice().try_into().unwrap());
    let opened = checked(open_route_bundle_for_evidence_v1(
        result.bundle().as_bytes(),
        &held.history,
        held.roles.device,
        &private,
        &issuer,
        checked(ExpiryBucket::new(800)),
    ));
    assert_eq!(opened.route(), result.route());
    assert_eq!(opened.commitment(), result.commitment());
    assert!(opened.bootstrap_prekey().is_some());
}
async fn roundtrip(root: &Path, id: u8, kind: Kind) {
    let peer = Box::pin(Peer::new(root, id)).await;
    let (fixture, contact) = Box::pin(initialize(root, id, kind, &peer)).await;
    let before = fixture.stored(242).await;
    let q = query(&peer);
    let r = request(q, 0);
    let mut owner = Owner::open(kind, &fixture.config).await;
    assert_eq!(owner.issuance_epoch(&q).await, 0);
    let issued = checked(owner.issue_route(&r).await);
    verify(&fixture, &peer, contact, &issued);
    assert!(issued.contract_commit().is_some());
    owner.lock();
    released(fixture.id).await;
    let after = fixture.stored(242).await;
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    let mut fresh = Owner::open(kind, &fixture.config).await;
    assert_eq!(fresh.issuance_epoch(&q).await, 1);
    let retry = checked(fresh.issue_route(&r).await);
    assert!(retry.contract_commit().is_none());
    assert_eq!(retry.bundle().as_bytes(), issued.bundle().as_bytes());
    fresh.lock();
    released(fixture.id).await;
    unchanged(&after, &fixture.stored(242).await);
    let mut fresh = Owner::open(kind, &fixture.config).await;
    let next = checked(fresh.issue_route(&request(q, 1)).await);
    assert_eq!(next.route().route_epoch(), 2);
    verify(&fixture, &peer, contact, &next);
    fresh.lock();
    released(fixture.id).await;
    assert_eq!(
        fixture.stored(242).await.anchor.generation().get(),
        before.anchor.generation().get() + 2
    );
}
async fn cancellation(root: &Path, id: u8, kind: Kind, point: Point, committed: bool) {
    let peer = Box::pin(Peer::new(root, id)).await;
    let (fixture, contact) = Box::pin(initialize(root, id, kind, &peer)).await;
    let before = fixture.stored(243).await;
    let q = query(&peer);
    let r = request(q, 0);
    let mut owner = Owner::open(kind, &fixture.config).await;
    cancel_at(point, owner.issue_route(&r)).await;
    owner.assert_fenced();
    released(fixture.id).await;
    owner.assert_sticky(&fixture.config).await;
    let interrupted = fixture.stored(243).await;
    if committed {
        assert_eq!(
            interrupted.anchor.generation().get(),
            before.anchor.generation().get() + 1
        );
    } else {
        unchanged(&before, &interrupted);
    }
    let mut fresh = Owner::open(kind, &fixture.config).await;
    assert_eq!(fresh.issuance_epoch(&q).await, u64::from(committed));
    let issued = checked(fresh.issue_route(&r).await);
    assert_eq!(issued.contract_commit().is_none(), committed);
    verify(&fixture, &peer, contact, &issued);
    let retry = checked(fresh.issue_route(&r).await);
    assert!(retry.contract_commit().is_none());
    assert_eq!(retry.bundle().as_bytes(), issued.bundle().as_bytes());
    fresh.lock();
    released(fixture.id).await;
    let after = fixture.stored(243).await;
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    assert_eq!(after.versions, before.versions);
    assert!(after.retained.is_none());
    unchanged(&after, &fixture.stored(243).await);
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private native custody/recovery opt-ins and isolated storage"]
async fn native_route_issuance_roundtrip_restart_and_exact_retry() {
    let marker = "native-route-issuance-roundtrip.ready";
    let root = test_root(marker).expect("private native campaign required");
    for (kind, id) in [(Kind::First, 180), (Kind::Recovered, 183)] {
        checked(timeout(CASE_BOUND, Box::pin(roundtrip(&root, id, kind))).await);
    }
    complete(&root, marker, b"native-route-issuance-roundtrip-v1:2\n");
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private native custody/recovery opt-ins and isolated storage"]
async fn native_route_issuance_cancellation_cut_matrix() {
    let marker = "native-route-issuance-cancellation.ready";
    let root = test_root(marker).expect("private native campaign required");
    let mut count = 0;
    for (kind, id, point, committed) in [
        (Kind::First, 190, Point::RouteIssueBegun, false),
        (Kind::First, 193, Point::RouteIssuePrepared, false),
        (Kind::First, 196, Point::RouteIssueCommitted, true),
        (Kind::First, 199, Point::RouteIssueChecked, true),
        (Kind::Recovered, 202, Point::RouteIssueBegun, false),
        (Kind::Recovered, 205, Point::RouteIssuePrepared, false),
        (Kind::Recovered, 208, Point::RouteIssueCommitted, true),
        (Kind::Recovered, 211, Point::RouteIssueChecked, true),
    ] {
        checked(
            timeout(
                CASE_BOUND,
                Box::pin(cancellation(&root, id, kind, point, committed)),
            )
            .await,
        );
        count += 1;
    }
    assert_eq!(count, 8);
    complete(&root, marker, b"native-route-issuance-cancellation-v1:8\n");
}
