//! Private native storage/cancellation fixtures. No ordinary route policy/GUI.
use super::*;
use crate::integration_evidence::{
    EncodedRouteBundleV1, OwnedRouteAcceptRequestV1, OwnedRouteOutcomeV1, OwnedRouteQueryV1,
    RouteBundlePeerV1, seal_route_bundle_for_evidence_v1,
};
impl Owner {
    async fn accept_route(
        &mut self,
        request: &OwnedRouteAcceptRequestV1<'_>,
    ) -> Result<OwnedRouteOutcomeV1, ()> {
        match self {
            Self::First(o) => o.accept_route_bundle_v1(request).await.map_err(|_| ()),
            Self::Recovered(o) => o.accept_route_bundle_v1(request).await.map_err(|_| ()),
        }
    }
    async fn select_route(&mut self, q: &OwnedRouteQueryV1) -> Result<OwnedRouteOutcomeV1, ()> {
        match self {
            Self::First(o) => o.select_route_bundle_v1(q).await.map_err(|_| ()),
            Self::Recovered(o) => o.select_route_bundle_v1(q).await.map_err(|_| ()),
        }
    }
}
fn query(peer: &Peer) -> OwnedRouteQueryV1 {
    checked(OwnedRouteQueryV1::new(
        verified(&peer.owner),
        peer.routes[0].recipient_device(),
        peer.routes[0].direction(),
        checked(ExpiryBucket::new(800)),
    ))
}
async fn issue(root: &Path, id: u8, fixture: &Fixture, peer: &Peer) -> EncodedRouteBundleV1 {
    // The ordinary recovered device cannot mint root authority. Its original
    // actual source is reopened only as an explicit private test control.
    let mut source = NativeFirstDeviceSessionV1::locked();
    checked(source.unlock(configuration(root, id)).await);
    let contact = verified(&source.roles);
    source.lock();
    released(id).await;
    let target = checked(RouteBundlePeerV1::new(
        contact,
        &fixture.history,
        fixture.device,
    ));
    let issuer = peer.owner.unlocked.as_ref().unwrap();
    checked(seal_route_bundle_for_evidence_v1(
        &issuer.history,
        issuer.roles.device,
        &issuer.roles.authorization,
        &target,
        &peer.routes[0],
        Some(&peer.prekeys[0]),
        checked(ExpiryBucket::new(800)),
    ))
}
async fn roundtrip(root: &Path, id: u8, kind: Kind) {
    let peer = Box::pin(Peer::new(root, id)).await;
    let fixture = Box::pin(Fixture::new(root, id, kind, &peer)).await;
    let bytes = issue(root, id, &fixture, &peer).await;
    let reencrypted = issue(root, id, &fixture, &peer).await;
    let q = query(&peer);
    let request = checked(OwnedRouteAcceptRequestV1::new(q, bytes.as_bytes()));
    let before = fixture.stored(240).await;
    let mut owner = Owner::open(kind, &fixture.config).await;
    let result = checked(owner.accept_route(&request).await);
    assert_eq!(result.bundle().route(), &peer.routes[0]);
    assert_eq!(result.bundle().bootstrap_prekey(), Some(&peer.prekeys[0]));
    assert!(result.contract_commit().is_some());
    owner.lock();
    released(fixture.id).await;
    let after = fixture.stored(240).await;
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    assert_eq!(after.versions, before.versions);
    assert!(after.retained.is_none());
    let mut owner = Owner::open(kind, &fixture.config).await;
    let selected = checked(owner.select_route(&q).await);
    assert_eq!(selected.bundle().commitment(), result.bundle().commitment());
    assert!(selected.contract_commit().is_none());
    let retry = checked(
        owner
            .accept_route(&checked(OwnedRouteAcceptRequestV1::new(
                q,
                reencrypted.as_bytes(),
            )))
            .await,
    );
    assert!(retry.contract_commit().is_none());
    assert_eq!(retry.bundle().commitment(), result.bundle().commitment());
    owner.lock();
    released(fixture.id).await;
    unchanged(&after, &fixture.stored(240).await);
}
async fn cancellation(root: &Path, id: u8, kind: Kind, point: Point, committed: bool) {
    let peer = Box::pin(Peer::new(root, id)).await;
    let fixture = Box::pin(Fixture::new(root, id, kind, &peer)).await;
    let bytes = issue(root, id, &fixture, &peer).await;
    let q = query(&peer);
    let request = checked(OwnedRouteAcceptRequestV1::new(q, bytes.as_bytes()));
    let before = fixture.stored(241).await;
    let mut owner = Owner::open(kind, &fixture.config).await;
    cancel_at(point, owner.accept_route(&request)).await;
    owner.assert_fenced();
    released(fixture.id).await;
    owner.assert_sticky(&fixture.config).await;
    let interrupted = fixture.stored(241).await;
    if committed {
        assert_eq!(
            interrupted.anchor.generation().get(),
            before.anchor.generation().get() + 1
        );
    } else {
        unchanged(&before, &interrupted);
    }
    let mut fresh = Owner::open(kind, &fixture.config).await;
    let accepted = checked(fresh.accept_route(&request).await);
    assert_eq!(accepted.contract_commit().is_none(), committed);
    let selected = checked(fresh.select_route(&q).await);
    assert_eq!(
        selected.bundle().commitment(),
        accepted.bundle().commitment()
    );
    fresh.lock();
    released(fixture.id).await;
    let after = fixture.stored(241).await;
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    assert_eq!(after.versions, before.versions);
    assert!(after.retained.is_none());
    unchanged(&after, &fixture.stored(241).await);
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private native custody/recovery opt-ins and isolated storage"]
async fn native_stored_route_roundtrip_restart_and_reencrypted_retry() {
    let marker = "native-stored-route-roundtrip.ready";
    let root = test_root(marker).expect("private native campaign required");
    for (kind, id) in [(Kind::First, 180), (Kind::Recovered, 183)] {
        checked(timeout(CASE_BOUND, Box::pin(roundtrip(&root, id, kind))).await);
    }
    complete(&root, marker, b"native-stored-route-roundtrip-v1:2\n");
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private native custody/recovery opt-ins and isolated storage"]
async fn native_stored_route_cancellation_cut_matrix() {
    let marker = "native-stored-route-cancellation.ready";
    let root = test_root(marker).expect("private native campaign required");
    let mut count = 0;
    for (kind, id, point, committed) in [
        (Kind::First, 190, Point::RouteBegun, false),
        (Kind::First, 193, Point::RoutePrepared, false),
        (Kind::First, 196, Point::RouteCommitted, true),
        (Kind::First, 199, Point::RouteChecked, true),
        (Kind::Recovered, 202, Point::RouteBegun, false),
        (Kind::Recovered, 205, Point::RoutePrepared, false),
        (Kind::Recovered, 208, Point::RouteCommitted, true),
        (Kind::Recovered, 211, Point::RouteChecked, true),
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
    complete(&root, marker, b"native-stored-route-cancellation-v1:8\n");
}

#[path = "native_failover_tests.rs"]
mod failover;
