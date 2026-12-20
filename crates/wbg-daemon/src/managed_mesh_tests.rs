//! Managed profiles must stay isolated across invitations, outages and revocation.
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};
use wbg_crypto::{decode_wbg0_cbor_string, encode_wbg0_cbor_string};

use crate::config::{load_or_create_hop_key, write_atomic_0600};
use crate::types::InviteWireToken;
use crate::{
    AcceptInviteRequest, CreateAccountRequest, DaemonConfig, DaemonHandle, MessageView,
    PassphraseRequest, SelectServerRequest, VerifyContactRequest, load_saved_relays,
    save_connected_relay,
};

const PASS: &str = "disposable office pilot";

fn provision(dir: &Path, doc: &Value) {
    write_atomic_0600(
        &dir.join("mesh-access.json"),
        &serde_json::to_vec(doc).unwrap(),
    )
    .unwrap();
}

async fn until<F: Future<Output = bool>>(reason: &str, mut check: impl FnMut() -> F) {
    timeout(Duration::from_secs(6), async {
        while !check().await {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect(reason);
}

struct Profile {
    dir: PathBuf,
    id: String,
    key: [u8; 32],
}

impl Profile {
    async fn create(dir: PathBuf, name: &str) -> (Self, DaemonHandle) {
        let mut cfg = DaemonConfig::new(&dir);
        cfg.automatic_relay_discovery = false;
        let node = DaemonHandle::spawn(cfg).await.unwrap();
        let account = node
            .core
            .create_account(CreateAccountRequest {
                alias: name.into(),
                passphrase: PASS.into(),
                home_domain: None,
            })
            .await
            .unwrap()
            .account;
        (
            Self {
                dir,
                id: account.account_id,
                key: node.overlay().hop_public_key(),
            },
            node,
        )
    }

    async fn reopen(&self, outside: &DaemonHandle) -> DaemonHandle {
        let mut cfg = DaemonConfig::new(&self.dir);
        cfg.allow_pinned_remote_relays = true;
        cfg.reconnect_saved_relays = true;
        cfg.sync_interval = Duration::from_millis(120);
        // A valid operator-supplied pin does not grant group membership.
        cfg.bootstrap_relays.push(outside.peer_spec());
        let node = DaemonHandle::spawn(cfg).await.unwrap();
        let account = node
            .core
            .unlock_account(PassphraseRequest {
                passphrase: PASS.into(),
            })
            .await
            .unwrap()
            .account;
        assert_eq!(account.account_id, self.id);
        assert_eq!(node.overlay().hop_public_key(), self.key);
        assert!(node.overlay().mesh_restricted());
        assert!(!node.core.network.strict());
        assert_eq!(
            node.core.network_status().await.unwrap()["lan_enabled"],
            false
        );
        node
    }
}

fn invitation(code: &str) -> AcceptInviteRequest {
    AcceptInviteRequest {
        invite_code: code.into(),
        alias: None,
    }
}

async fn connected(node: &DaemonHandle, hub: &DaemonHandle) -> bool {
    node.overlay().relay_peers().await == [hub.overlay().local_route_hop()]
}

async fn pair(
    a: &DaemonHandle,
    alice: &str,
    b: &DaemonHandle,
    bob: &str,
    outsider: &DaemonHandle,
    outside_router: &DaemonHandle,
) {
    let personal = outsider.core.create_invite().await.unwrap();
    let office = a.core.create_invite().await.unwrap();
    assert!(
        a.core
            .accept_invite(invitation(&personal.invite_code))
            .await
            .is_err()
    );
    assert!(
        outsider
            .core
            .accept_invite(invitation(&office.invite_code))
            .await
            .is_err()
    );
    // Removing the compatibility hint cannot erase the signed group.
    let mut wire: InviteWireToken = decode_wbg0_cbor_string(&office.invite_code).unwrap();
    assert!(wire.managed_mesh);
    wire.managed_mesh = false;
    let stripped = encode_wbg0_cbor_string(&wire).unwrap();
    assert!(
        outsider
            .core
            .accept_invite(invitation(&stripped))
            .await
            .is_err()
    );
    for node in [a, outsider] {
        assert!(node.core.list_contacts().await.unwrap().contacts.is_empty());
    }
    // The signed offer is valid. An extra untrusted member hint must be ignored.
    wire.managed_mesh = true;
    wire.relay_hints.insert(0, outside_router.peer_spec());
    let code = encode_wbg0_cbor_string(&wire).unwrap();
    let contact = b.core.accept_invite(invitation(&code)).await.unwrap();
    assert_eq!(contact.contact_id, alice);
    until("invitation response did not reach Alice", || async {
        a.core
            .list_contacts()
            .await
            .unwrap()
            .contacts
            .iter()
            .any(|c| c.contact_id == bob)
    })
    .await;
    for (node, peer) in [(a, bob), (b, alice)] {
        node.core
            .verify_contact(VerifyContactRequest {
                contact_id: peer.into(),
                safety_code: contact.safety_code.clone(),
            })
            .await
            .unwrap();
    }
}

async fn send(node: &DaemonHandle, peer: &str, body: &str) -> crate::Result<MessageView> {
    let request = serde_json::from_value(json!({"body": body})).unwrap();
    Ok(node.core.send_dm(peer, request).await?.message)
}

async fn exchange(node: &DaemonHandle, peer: &str, body: &str) {
    let sent = send(node, peer, body).await.unwrap();
    until("missing authenticated recipient receipt", || async {
        node.core
            .list_dm_messages(peer)
            .await
            .unwrap()
            .messages
            .iter()
            .any(|m| {
                m.message_id == sent.message_id
                    && m.receipt_state == "DeliveredToRecipient"
                    && m.retry_pending.is_none()
            })
    })
    .await;
}

#[tokio::test]
async fn managed_mesh_enrollment_isolation_and_live_revocation_survive_restart() {
    timeout(Duration::from_secs(25), pilot())
        .await
        .expect("managed profile pilot timed out");
}

async fn pilot() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let (alice, a) = Profile::create(dir.join("alice"), "Alice").await;
    let (bob, b) = Profile::create(dir.join("bob"), "Bob").await;
    a.shutdown().await;
    b.shutdown().await;
    let (personal, outsider) = Profile::create(dir.join("personal"), "Personal").await;
    let mut outside_config = DaemonConfig::new(dir.join("outside-router"));
    outside_config.relay_enabled = true;
    outside_config.automatic_relay_discovery = false;
    let outside = DaemonHandle::spawn(outside_config).await.unwrap();
    let router_dir = dir.join("router");
    let router_key = load_or_create_hop_key(&router_dir).unwrap().public_key();
    let router_id = URL_SAFE_NO_PAD.encode(router_key);
    let alice_key = URL_SAFE_NO_PAD.encode(alice.key);
    let bob_key = URL_SAFE_NO_PAD.encode(bob.key);
    let mut clients = json!({
        "version": 2, "mesh": "office-a", "routers": [router_id], "block": [],
        "members": [{"account":alice.id, "device":alice_key}, {"account":bob.id, "device":bob_key}]
    });
    let mut router = json!({
        "version": 2, "mesh": "office-a", "routers": [router_id], "block": [],
        "devices": [alice_key, bob_key]
    });
    provision(&router_dir, &router);
    let mut config = DaemonConfig::new(&router_dir);
    config.relay_enabled = true;
    config.managed_router = true;
    config.allow_pinned_remote_relays = true;
    config.automatic_relay_discovery = false;
    let hub = DaemonHandle::spawn(config.clone()).await.unwrap();
    config.listen_addr = hub.listen_addr();
    let pin = hub.peer_spec();
    for member in [&alice, &bob] {
        provision(&member.dir, &clients);
        save_connected_relay(&member.dir, &pin).unwrap();
    }
    let a = alice.reopen(&outside).await;
    let b = bob.reopen(&outside).await;
    until("both devices must use only the group router", || async {
        connected(&a, &hub).await && connected(&b, &hub).await
    })
    .await;
    for node in [&outsider, &outside] {
        assert!(node.overlay().connect_relay(&pin).await.is_err());
    }
    assert!(
        a.core
            .select_server(SelectServerRequest {
                domain: outside.peer_spec()
            })
            .await
            .is_err()
    );
    pair(&a, &alice.id, &b, &bob.id, &outsider, &outside).await;
    let before = hub.overlay().relayed_envelopes();
    exchange(&a, &bob.id, "office message").await;
    exchange(&b, &alice.id, "office reply").await;
    assert!(hub.overlay().relayed_envelopes() > before);

    hub.shutdown().await;
    until("router outage did not clear live paths", || async {
        a.overlay().relay_peers().await.is_empty() && b.overlay().relay_peers().await.is_empty()
    })
    .await;
    let queued = send(&a, &bob.id, "waiting locally").await.unwrap();
    assert_eq!(queued.receipt_state, "QueuedLocal");
    assert_eq!(queued.retry_pending, Some(true));

    // Revoke on Alice first. Reconnecting both devices must not release the queued DM.
    clients["block"] = json!([bob_key]);
    provision(&alice.dir, &clients);
    until("Alice did not apply the block", || async {
        !a.overlay().mesh_allows(&bob.key)
    })
    .await;
    let hub = DaemonHandle::spawn(config.clone()).await.unwrap();
    assert_eq!(hub.peer_spec(), pin);
    until("router did not recover both links", || async {
        connected(&a, &hub).await && connected(&b, &hub).await
    })
    .await;
    assert!(send(&a, &bob.id, "forbidden").await.is_err());
    router["block"] = json!([bob_key]);
    provision(&router_dir, &router);
    until("router did not close Bob's existing tunnel", || async {
        !hub.overlay().mesh_allows(&bob.key) && b.overlay().relay_peers().await.is_empty()
    })
    .await;
    assert!(connected(&a, &hub).await);
    provision(&bob.dir, &clients);
    until("revoked device did not go offline", || async {
        !b.overlay().mesh_allows(&router_key)
    })
    .await;
    for node in [a, b, hub] {
        node.shutdown().await;
    }

    let hub = DaemonHandle::spawn(config).await.unwrap();
    let a = alice.reopen(&outside).await;
    let b = bob.reopen(&outside).await;
    until(
        "approved device did not reconnect after restart",
        || async { connected(&a, &hub).await },
    )
    .await;
    assert!(b.overlay().relay_peers().await.is_empty());
    assert!(!hub.overlay().mesh_allows(&bob.key));
    assert!(send(&a, &bob.id, "still forbidden").await.is_err());
    let outgoing = a.core.list_dm_messages(&bob.id).await.unwrap().messages;
    assert_eq!(outgoing.len(), 3);
    let pending = outgoing
        .iter()
        .find(|m| m.message_id == queued.message_id)
        .unwrap();
    assert_eq!(pending.receipt_state, "QueuedLocal");
    assert_eq!(pending.retry_pending, Some(true));
    let history = b.core.list_dm_messages(&alice.id).await.unwrap().messages;
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].body, "office message");
    assert_eq!(history[1].body, "office reply");
    for member in [&alice, &bob] {
        assert_eq!(
            load_saved_relays(&member.dir).as_slice(),
            std::slice::from_ref(&pin)
        );
    }
    for node in [&outsider, &outside] {
        assert_eq!(node.overlay().bootstrap_handshakes(), 0);
        assert!(!node.overlay().mesh_restricted());
    }
    assert!(
        outsider
            .core
            .list_contacts()
            .await
            .unwrap()
            .contacts
            .is_empty()
    );
    assert!(!personal.dir.join("mesh-access.required").exists());
    for node in [a, b, hub, outsider, outside] {
        node.shutdown().await;
    }
}
