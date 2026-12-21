//! Identity policy applies to authenticated links, individual submissions and their destinations.
use std::time::Duration;

use tokio::time::{sleep, timeout};

use crate::{
    AppCall, AppMessage, AppReply, HopKeyPair, MeshAccess, OverlayConfig, OverlayError,
    OverlayNode, PrivateRoute, RouteHop, format_tunnel_addr,
};

fn profile(key: HopKeyPair, mesh_access: MeshAccess, relay_enabled: bool) -> OverlayConfig {
    OverlayConfig {
        relay_enabled,
        hop_keypair: Some(key),
        mesh_access,
        io_timeout: Duration::from_secs(1),
        rpc_timeout: Duration::from_secs(1),
        ..OverlayConfig::default()
    }
}

#[tokio::test]
async fn mesh_access_revokes_live_router_links_and_follows_the_key_to_a_new_address() {
    let first = HopKeyPair::generate().unwrap();
    let second = HopKeyPair::generate().unwrap();
    let denied = second.public_key();
    let allowed = vec![first.public_key(), denied];
    let policy = MeshAccess::restricted(allowed.clone(), vec![]);
    assert!(!MeshAccess::default().is_restricted());
    assert!(!MeshAccess::restricted(vec![], vec![]).allows(&denied));
    assert!(policy.is_restricted() && policy.allows(&denied));
    let a = OverlayNode::bind(profile(first, policy.clone(), true))
        .await
        .unwrap();
    let mut other = profile(second, policy, true);
    let b = OverlayNode::bind(other.clone()).await.unwrap();
    for (from, to) in [(&a, &b), (&b, &a)] {
        to.set_inbound_router_pins(vec![from.local_route_hop()])
            .await;
        from.connect_relay(&to.peer_spec()).await.unwrap();
        assert_eq!(to.inbound_router_links().await, [from.local_route_hop()]);
    }

    // The key is still listed as allowed and both return paths are approved.
    a.set_mesh_access(MeshAccess::restricted(allowed, vec![denied]))
        .await;
    assert!(!a.mesh_allows(&denied));
    timeout(Duration::from_secs(2), async {
        while !a.relay_peers().await.is_empty()
            || !b.relay_peers().await.is_empty()
            || !a.inbound_router_links().await.is_empty()
            || !b.inbound_router_links().await.is_empty()
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("revocation must close both directions of a live router link");
    assert!(b.connect_relay(&a.peer_spec()).await.is_err());

    // Linux routes all of 127/8 locally. Elsewhere use another loopback port.
    if cfg!(target_os = "linux") {
        other.listen_addr = ([127, 0, 0, 2], 0).into();
    }
    let moved = OverlayNode::bind(other).await.unwrap();
    assert_ne!(b.local_addr(), moved.local_addr());
    assert_eq!(moved.hop_public_key(), denied);
    let pin = moved.peer_spec();
    assert!(a.connect_relay(&pin).await.is_err());
    assert!(a.connect_discovered_relay(&pin).await.is_err());
    assert!(
        a.connect_saved_relay_checked(&pin, |_| Ok::<_, OverlayError>(()))
            .await
            .is_err()
    );
    assert!(a.relay_peers().await.is_empty());
    for node in [a, b, moved] {
        node.shutdown();
    }
}

#[tokio::test]
async fn mesh_access_requires_a_bound_sender_and_an_allowed_mailbox_target() {
    let dir = tempfile::tempdir().unwrap();
    let relay = HopKeyPair::generate().unwrap();
    let client = HopKeyPair::generate().unwrap();
    let blocked_device = HopKeyPair::generate().unwrap();
    let offline_device = HopKeyPair::generate().unwrap();
    let blocked = blocked_device.public_key();
    let offline = offline_device.public_key();
    let keys = vec![relay.public_key(), client.public_key(), blocked, offline];
    let mut config = profile(
        relay,
        MeshAccess::restricted(keys.clone(), vec![blocked]),
        true,
    );
    config.mailbox_dir = Some(dir.path().to_owned());
    config.allow_mailbox_checks = true;
    let relay = OverlayNode::bind(config).await.unwrap();
    let hop = relay.local_route_hop();
    use crate::node::check_mailbox_activity;
    assert!(
        !check_mailbox_activity(&hop, &offline_device, false)
            .await
            .unwrap()
    );
    assert!(
        check_mailbox_activity(&hop, &blocked_device, false)
            .await
            .is_err()
    );
    let route = |target| {
        PrivateRoute::with_relays(
            vec![hop.clone()],
            RouteHop::new(format_tunnel_addr(&target), target),
        )
        .unwrap()
    };
    let frame = |recipient_id| AppMessage::DmRatchetFrame {
        sender_id: client.public_key(),
        recipient_id,
        msg_id: "opaque".into(),
        payload: vec![3; 32],
    };

    // This node owns an allowed key, but ordinary open-mode submissions
    // supply no proof of it. The router must deny both RPC and forwarding.
    let anonymous = OverlayNode::bind(profile(client.clone(), MeshAccess::default(), false))
        .await
        .unwrap();
    assert!(
        anonymous
            .call_direct(&hop, AppCall::Ping { nonce: 1 })
            .await
            .is_err()
    );
    assert!(!matches!(
        anonymous
            .send_message_route_report(None, &route(offline), frame(offline))
            .await,
        Ok(true)
    ));
    assert_eq!(relay.mailbox_counts().await.0, 0);
    anonymous.shutdown();

    let sender = OverlayNode::bind(profile(
        client.clone(),
        MeshAccess::restricted(keys, vec![]),
        false,
    ))
    .await
    .unwrap();
    sender.connect_relay(&relay.peer_spec()).await.unwrap();
    assert_eq!(
        sender
            .call_direct(&hop, AppCall::Ping { nonce: 2 })
            .await
            .unwrap(),
        AppReply::Pong {
            nonce: 2,
            relay_capable: true
        }
    );
    // The sender permits both destinations. The router makes its own decision.
    assert!(!matches!(
        sender
            .send_message_route_report(None, &route(blocked), frame(blocked))
            .await,
        Ok(true)
    ));
    assert!(
        sender
            .send_message_route_report(None, &route(offline), frame(offline))
            .await
            .unwrap()
    );
    assert_eq!(relay.mailbox_stats(&blocked).await.0, 0);
    assert!(
        check_mailbox_activity(&hop, &offline_device, false)
            .await
            .unwrap()
    );
    assert!(!check_mailbox_activity(&hop, &client, false).await.unwrap());
    assert_eq!(relay.mailbox_stats(&offline).await.0, 1);
    sender.shutdown();
    relay.shutdown();
}
