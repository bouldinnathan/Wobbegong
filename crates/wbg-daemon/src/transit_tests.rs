//! A strict client may use an approved middle router without ever dialing it.
#![cfg(not(feature = "experimental-remote"))]

use std::path::Path;
use std::time::Duration;

use serde_json::json;
use tokio::time::{sleep, timeout};

use crate::config::write_atomic_0600;
use crate::router_directory::install_test_directory;
use crate::{
    AcceptInviteRequest, CreateAccountRequest, DaemonConfig, DaemonHandle, MessageView,
    SelectServerRequest, VerifyContactRequest,
};

fn router(dir: &Path) -> DaemonConfig {
    let mut config = DaemonConfig::new(dir);
    config.relay_enabled = true;
    config.managed_router = true;
    config.allow_pinned_remote_relays = true;
    config.automatic_relay_discovery = false;
    config
}

async fn link(from: &DaemonHandle, to: &DaemonHandle) {
    from.overlay().connect_relay(&to.peer_spec()).await.unwrap();
    let fingerprint = crate::relay_trust::fingerprint(&from.overlay().hop_public_key());
    to.core
        .router_links(Some((fingerprint, true)))
        .await
        .unwrap();
}

async fn client(
    dir: &Path,
    name: &str,
    primary: &DaemonHandle,
    transit: &[String],
    mode: &str,
) -> (DaemonHandle, String) {
    install_test_directory(&dir.join("transit"), transit);
    write_atomic_0600(
        &dir.join("network-preferences.json"),
        &serde_json::to_vec(&json!({"mode":mode,"strict":true})).unwrap(),
    )
    .unwrap();
    let mut config = DaemonConfig::new(dir);
    config.allow_pinned_remote_relays = true;
    config.reconnect_saved_relays = true;
    config.sync_interval = Duration::from_millis(120);
    let node = DaemonHandle::spawn(config).await.unwrap();
    node.core
        .select_server(SelectServerRequest {
            domain: primary.peer_spec(),
        })
        .await
        .unwrap();
    let account = node
        .core
        .create_account(CreateAccountRequest {
            alias: name.into(),
            passphrase: "disposable transit fixture".into(),
            home_domain: None,
        })
        .await
        .unwrap();
    assert!(node.core.network.strict());
    (node, account.account.account_id)
}

async fn verify_pair(alice: &DaemonHandle, alice_id: &str, bob: &DaemonHandle, bob_id: &str) {
    let mut updates = alice.core.subscribe_events();
    let invite = alice.core.create_invite().await.unwrap();
    let contact = bob
        .core
        .accept_invite(AcceptInviteRequest {
            invite_code: invite.invite_code.clone(),
            alias: None,
        })
        .await
        .unwrap();
    assert_eq!(contact.contact_id, alice_id);
    timeout(Duration::from_secs(5), async {
        loop {
            let event = updates.recv().await.unwrap();
            if event.event == "contact_updated" && event.data["contact"]["contact_id"] == bob_id {
                break;
            }
        }
    })
    .await
    .expect("the signed invitation must cross the approved path");
    for (node, peer) in [(alice, bob_id), (bob, alice_id)] {
        node.core
            .verify_contact(VerifyContactRequest {
                contact_id: peer.into(),
                safety_code: contact.safety_code.clone(),
            })
            .await
            .unwrap();
    }
}

async fn send(node: &DaemonHandle, peer: &str, body: &str) -> MessageView {
    let request = serde_json::from_value(json!({"body": body})).unwrap();
    node.core.send_dm(peer, request).await.unwrap().message
}

async fn delivered(node: &DaemonHandle, peer: &str, sent: &MessageView) {
    timeout(Duration::from_secs(6), async {
        loop {
            let history = node.core.list_dm_messages(peer).await.unwrap();
            if history.messages.iter().any(|m| {
                m.message_id == sent.message_id
                    && m.receipt_state == "DeliveredToRecipient"
                    && m.retry_pending.is_none()
            }) {
                return;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("missing authenticated recipient receipt");
}

#[tokio::test]
async fn approved_dm_transit_fails_over_and_recovers_in_order() {
    timeout(Duration::from_secs(20), transit_trial())
        .await
        .expect("the isolated transit trial must finish within its time budget");
}

async fn transit_trial() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let a = DaemonHandle::spawn(router(&dir.join("a"))).await.unwrap();
    let b = DaemonHandle::spawn(router(&dir.join("b"))).await.unwrap();
    let c = DaemonHandle::spawn(router(&dir.join("c"))).await.unwrap();
    let mut restore = router(&dir.join("d"));
    let d = DaemonHandle::spawn(restore.clone()).await.unwrap();
    restore.listen_addr = d.listen_addr();
    for middle in [&b, &d] {
        link(&a, middle).await;
        link(middle, &c).await;
    }
    let transit = [b.peer_spec(), d.peer_spec()];
    // A privacy change on one side must not disrupt the other endpoint
    // or allow a retry to dial the recipient or an intermediate router.
    let (alice, alice_id) = client(&dir.join("alice"), "Alice", &a, &transit, "relay_only").await;
    let (bob, bob_id) = client(&dir.join("bob"), "Bob", &c, &transit, "automatic").await;
    verify_pair(&alice, &alice_id, &bob, &bob_id).await;

    let before = b.overlay().relayed_envelopes();
    let first = send(&alice, &bob_id, "via B").await;
    delivered(&alice, &bob_id, &first).await;
    let reply = send(&bob, &alice_id, "return via B").await;
    delivered(&bob, &alice_id, &reply).await;
    assert!(b.overlay().relayed_envelopes() > before);

    // A working invitation through B must not leave the caller with silent audio.
    let call = |peer: &str, answer_only| crate::CallRoomRequest {
        room_id: format!("dm-{peer}"),
        answer_only,
    };
    let mut listener = bob.core.subscribe_events();
    alice.core.join_call(call(&bob_id, false)).await.unwrap();
    while listener.recv().await.unwrap().event != "call_state" {}
    let mut caller = alice.core.subscribe_events();
    bob.core.join_call(call(&alice_id, true)).await.unwrap();
    while caller.recv().await.unwrap().event != "call_state" {}
    alice
        .core
        .send_call_frame(crate::SendCallFrameRequest {
            room_id: format!("dm-{bob_id}"),
            kind: "audio".into(),
            data_b64: "AQID".into(),
        })
        .await
        .unwrap();
    loop {
        let event = listener.recv().await.unwrap();
        if event.event == "call_frame" {
            assert_eq!(event.data["sender_id"], alice_id);
            assert_eq!(event.data["data_b64"], "AQID");
            break;
        }
    }
    bob.core.leave_call(call(&alice_id, false)).await.unwrap();

    b.shutdown().await;
    while a.overlay().relay_peers().await.len() != 1
        || c.overlay().inbound_router_links().await.len() != 1
    {
        sleep(Duration::from_millis(25)).await;
    }
    let before = d.overlay().relayed_envelopes();
    let switched = send(&alice, &bob_id, "via D").await;
    delivered(&alice, &bob_id, &switched).await;
    assert!(d.overlay().relayed_envelopes() > before);

    d.shutdown().await;
    while !a.overlay().relay_peers().await.is_empty()
        || !c.overlay().inbound_router_links().await.is_empty()
    {
        sleep(Duration::from_millis(25)).await;
    }
    let mut arrivals = bob.core.subscribe_events();
    let queued = send(&alice, &bob_id, "queued first").await;
    let next = send(&alice, &bob_id, "queued second").await;
    for msg in [&queued, &next] {
        assert_eq!(msg.receipt_state, "QueuedLocal");
        assert_eq!(msg.retry_pending, Some(true));
        // Simulate a prolonged outage to exercise the path watcher.
        alice
            .core
            .unlocked
            .lock()
            .await
            .as_ref()
            .unwrap()
            .vault
            .mark_outbox_attempt(
                &format!("dm:{}", msg.message_id),
                super::super::unix_ms() + 30_000,
            )
            .unwrap()
            .unwrap();
    }

    // D retains its identity and return authorization. A reconnects to its
    // existing pin. Neither sender nor recipient receives a new router.
    let d = DaemonHandle::spawn(restore).await.unwrap();
    assert_eq!(d.peer_spec(), transit[1]);
    d.overlay().connect_relay(&c.peer_spec()).await.unwrap();
    for msg in [&queued, &next] {
        loop {
            let event = arrivals.recv().await.unwrap();
            if event.event == "dm_message" {
                assert_eq!(event.data["message"]["message_id"], msg.message_id);
                break;
            }
        }
        delivered(&alice, &bob_id, msg).await;
    }
    let history = bob.core.list_dm_messages(&alice_id).await.unwrap().messages;
    assert_eq!(history.len(), 5);
    for (actual, sent) in history
        .iter()
        .zip([&first, &reply, &switched, &queued, &next])
    {
        assert_eq!(actual.message_id, sent.message_id);
        assert_eq!(actual.body, sent.body);
    }
    for (client, primary) in [(&alice, &a), (&bob, &c), (&a, &d), (&d, &c)] {
        assert_eq!(
            client.overlay().relay_peers().await,
            [primary.overlay().local_route_hop()]
        );
    }
    bob.shutdown().await;
    let offline = send(&alice, &bob_id, "mailbox via D").await;
    assert_eq!(offline.receipt_state, "StoredRemotely");
    assert_eq!(offline.retry_pending, Some(true));
    assert!(c.overlay().mailbox_counts().await.0 > 0);
    let mut config = DaemonConfig::new(dir.join("bob"));
    config.allow_pinned_remote_relays = true;
    config.reconnect_saved_relays = true;
    config.sync_interval = Duration::from_millis(120);
    let bob = DaemonHandle::spawn(config).await.unwrap();
    bob.core
        .unlock_account(crate::PassphraseRequest {
            passphrase: "disposable transit fixture".into(),
        })
        .await
        .unwrap();
    delivered(&alice, &bob_id, &offline).await;
    let history = bob.core.list_dm_messages(&alice_id).await.unwrap().messages;
    assert_eq!(history.len(), 6);
    assert_eq!(history.last().unwrap().message_id, offline.message_id);
    for node in [alice, bob, a, d, c] {
        node.shutdown().await;
    }
}
