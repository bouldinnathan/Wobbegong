//! Native route setup for the actual GTK send campaign; no fabricated receipts.
use super::*;
use crate::integration_evidence::{
    OwnedContactPinRequestV1, OwnedRouteAcceptRequestV1, OwnedRouteIssueQueryV1,
    OwnedRouteIssueRequestV1, OwnedRouteQueryV1, RouteBootstrapV1,
};
use crate::{ExpiryBucket, RouteDirection};

pub(super) const BODIES: [&str; 2] = ["public GTK selected send", "public GTK catalogue send"];

pub(super) async fn seed_route(
    files: &Files,
    config: &NativeRepositoryConfig,
    seed: &Seed,
    (current, expiry): (ExpiryBucket, ExpiryBucket),
) {
    let mut local = NativeFirstDeviceSessionV1::locked();
    local.unlock(config.clone()).await.unwrap();
    let history = local.identity_history().await.unwrap();
    let identity = local.manifest().await.unwrap();
    let now = current.get();
    let invite = local
        .issue_contact_invite_v1(
            &ContactInviteRequestV1::new(current, expiry, InviteDirectionV1::Offer).unwrap(),
        )
        .await
        .unwrap();
    let root = identity.identity_root();
    let contact = verify_expiring_contact_v1(
        root,
        root.safety_code(),
        &invite,
        InviteDirectionV1::Offer,
        now,
    )
    .unwrap();
    let peer_config = NativeRepositoryConfig::new(
        files.path("content-one.db"),
        SecretStoreHandle::from_opaque_bytes([0x71; 32]).unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    let mut peer = NativeFirstDeviceSessionV1::locked();
    peer.unlock(peer_config).await.unwrap();
    let pin = peer
        .pin_contact_history_v2(&OwnedContactPinRequestV1::new(contact, &history, None).unwrap())
        .await
        .unwrap();
    assert!(pin.contract_commit().is_some());
    let peer_identity = peer.manifest().await.unwrap();
    let same_peer = peer_identity.identity_root() == seed.contacts[1].identity_root();
    assert!(same_peer);
    assert_eq!(identity.devices().len(), 1);
    assert_eq!(peer_identity.devices().len(), 1);
    // Existing seeded Olm sessions need no new bootstrap. The actual issuer
    // derives route keys, handle and epoch; only its encrypted bundle is accepted.
    let request = OwnedRouteIssueRequestV1::new(
        OwnedRouteIssueQueryV1::new(contact, identity.genesis_device(), RouteDirection::Outbound)
            .unwrap(),
        0,
        expiry,
        current,
        RouteBootstrapV1::Omit,
    )
    .unwrap();
    let issued = peer.issue_route_bundle_v1(&request).await.unwrap();
    assert!(issued.contract_commit().is_some());
    assert_eq!(issued.route().expiry(), expiry);
    let accepted = local
        .accept_route_bundle_v1(
            &OwnedRouteAcceptRequestV1::new(
                OwnedRouteQueryV1::new(
                    seed.contacts[1],
                    peer_identity.genesis_device(),
                    RouteDirection::Outbound,
                    current,
                )
                .unwrap(),
                issued.bundle().as_bytes(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(accepted.contract_commit().is_some());
    let same_route = accepted.bundle().route() == issued.route();
    assert!(same_route);
    let mut label = String::with_capacity(64);
    for byte in peer_identity.identity_root().to_bytes() {
        use std::fmt::Write;
        write!(label, "{byte:02x}").unwrap();
    }
    std::fs::write("/contact-send-peer", label).unwrap();
    peer.lock();
    local.lock();
    drop((peer, local));
    custody_released().await;
    peer_released().await;
}

async fn peer_released() {
    let connection = zbus::Connection::session().await.unwrap();
    let proxy = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
    let name = format!("org.wobbegong.Repository.h{}", "71".repeat(32));
    timeout(Duration::from_secs(3), async {
        while proxy
            .name_has_owner(name.as_str().try_into().unwrap())
            .await
            .unwrap()
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
