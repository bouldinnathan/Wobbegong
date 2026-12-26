//! Endpoint for the opt-in offline and cold-boot tests in `tests/offline_day.py`.
//! The dedicated virtio port carries private setup transfers. Standard
//! streams are discarded. No profile or identity seed leaves its guest.
use super::*;
use crate::{
    AcceptInviteRequest, CreateAccountRequest, DaemonConfig, DaemonHandle, PassphraseRequest,
    VerifyContactRequest, device_history,
};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
};
use wbg_vault::vault::device_link::{LinkRequest, LinkState};

const ROOT: &str = "/lab/profile";
const ORIGINAL: &str = "disposable original fixture";
const CONTACT: &str = "disposable contact fixture";
const SECOND: &[u8] = b"disposable linked fixture";
const BEFORE: &str = "before approval";
const QUEUED: &str = "while both were off";
const AFTER: &str = "after the wait";
const REPLY: &str = "from the linked device";
const WINDOW: InboxDuration = InboxDuration::DayWithSetup;

struct Control(BufReader<File>);

impl Control {
    fn send(&mut self, event: &str, data: Value) {
        let mut line = serde_json::to_vec(&(event, data)).unwrap();
        line.push(b'\n');
        self.0.get_mut().write_all(&line).unwrap();
    }

    fn receive(&mut self, event: &str) -> Value {
        let mut line = String::new();
        self.0.by_ref().take(300_000).read_line(&mut line).unwrap();
        let (name, data): (String, Value) = serde_json::from_str(&line).unwrap();
        assert!(name == event);
        data
    }
}

fn now() -> u64 {
    unix_ms() / 1000
}

fn account(data: &Value) -> AccountId {
    AccountId::from_wbg0_string(data.as_str().unwrap()).unwrap()
}

async fn desktop(spec: &str, owner: bool, resume: bool) -> DaemonHandle {
    let mut config = DaemonConfig::new(ROOT);
    config.automatic_relay_discovery = false;
    config.sync_interval = Duration::from_millis(500);
    let node = DaemonHandle::spawn(config).await.unwrap();
    node.overlay().connect_relay(spec).await.unwrap();
    let passphrase = if owner { ORIGINAL } else { CONTACT }.into();
    if resume {
        node.core
            .unlock_account(PassphraseRequest { passphrase })
            .await
            .unwrap();
    } else {
        node.core
            .create_account(CreateAccountRequest {
                alias: if owner { "Owner" } else { "Contact" }.into(),
                passphrase,
                home_domain: None,
            })
            .await
            .unwrap();
    }
    node
}

async fn verify(node: &DaemonHandle, control: &mut Control) -> AccountId {
    let contact = loop {
        if let Some(contact) = node.core.list_contacts().await.unwrap().contacts.pop() {
            break contact;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let account = AccountId::from_wbg0_string(&contact.contact_id).unwrap();
    control.send("compare", json!(contact.safety_code));
    let checked = control.receive("verify");
    node.core
        .verify_contact(VerifyContactRequest {
            contact_id: contact.contact_id,
            safety_code: checked.as_str().unwrap().to_owned(),
        })
        .await
        .unwrap();
    account
}

async fn send(node: &DaemonHandle, to: AccountId, text: &str) {
    let request = serde_json::from_value(json!({"body":text})).unwrap();
    node.core
        .send_dm(&to.to_wbg0_string(), request)
        .await
        .unwrap();
}

async fn check_desktop(node: &DaemonHandle, other: AccountId, owner: bool, expected: &[&str]) {
    let mut clean = 0;
    loop {
        {
            let guard = node.core.unlocked.lock().await;
            let me = guard.as_ref().unwrap();
            let rows = me.vault.list_dm_messages(&other.to_wbg0_string()).unwrap();
            let pending =
                me.vault.list_outbox_entries().unwrap().iter().any(|r| {
                    r.entry_id.starts_with("device-sync:") || r.entry_id.starts_with("dm:")
                });
            for &body in expected {
                let sender = if (body == REPLY) == owner {
                    me.account_id
                } else {
                    other
                };
                let mut matches = rows.iter().filter(|row| row.body == body);
                if let Some(row) = matches.next() {
                    assert!(row.sender_id == sender.to_wbg0_string() && matches.next().is_none());
                }
            }
            if expected
                .iter()
                .all(|body| rows.iter().any(|row| row.body == *body))
                && !pending
            {
                clean += 1;
                if clean == 5 {
                    return;
                }
            } else {
                clean = 0;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn original(port: &mut Control, spec: &str) {
    let node = desktop(spec, true, false).await;
    let invite = node.core.create_invite().await.unwrap();
    port.send("invite", json!(invite.invite_code));
    let bob = verify(&node, port).await;
    check_desktop(&node, bob, true, &[BEFORE]).await;
    {
        let guard = node.core.unlocked.lock().await;
        let alice = guard.as_ref().unwrap();
        port.send(
            "accounts",
            json!([alice.account_id.to_wbg0_string(), bob.to_wbg0_string()]),
        );
        let data = port.receive("link");
        let key: [u8; 32] = serde_json::from_value(data[0].clone()).unwrap();
        let request = LinkRequest::check(data[1].as_str().unwrap(), &key, now()).unwrap();
        let proof = alice
            .vault
            .approve_device_link(&alice.identity, &request, now())
            .unwrap();
        port.send("proof", json!(proof));
        let history = port.receive("history");
        let page = device_history::export(
            &alice.vault,
            &alice.identity,
            &key,
            history.as_str().unwrap(),
            &[&bob.to_wbg0_string()],
        )
        .unwrap();
        port.send("page", json!(hex::encode(page.into_wire_bytes())));
        let request = hex::decode(port.receive("request").as_str().unwrap()).unwrap();
        let pin = pin(Path::new(ROOT), spec).unwrap();
        let grant = alice
            .vault
            .authorize_inbox_text(
                &alice.identity,
                &key,
                bob,
                (&request, pin, WINDOW),
                now(),
                &Envelopes,
            )
            .unwrap();
        port.send("grant", json!([key, hex::encode(grant)]));
    }
    node.shutdown().await;
}

async fn contact(port: &mut Control, spec: &str) {
    let node = desktop(spec, false, false).await;
    let invite = port.receive("invite");
    node.core
        .accept_invite(AcceptInviteRequest {
            invite_code: invite.as_str().unwrap().to_owned(),
            alias: Some("Owner".into()),
        })
        .await
        .unwrap();
    let alice = verify(&node, port).await;
    send(&node, alice, BEFORE).await;
    let data = port.receive("grant");
    let key = serde_json::from_value(data[0].clone()).unwrap();
    let grant = hex::decode(data[1].as_str().unwrap()).unwrap();
    {
        let guard = node.core.unlocked.lock().await;
        let bob = guard.as_ref().unwrap();
        bob.vault
            .device_text(
                Endpoint::Peer(&bob.identity, key),
                alice,
                Action::AcceptInbox(&grant, pin(Path::new(ROOT), spec).unwrap(), WINDOW),
                now(),
                &Envelopes,
            )
            .unwrap();
    }
    port.send("accepted", json!(now()));
    port.receive("queue");
    send(&node, alice, QUEUED).await;
    port.send("queued", Value::Null);
    port.receive("later");
    send(&node, alice, AFTER).await;
    port.send("sent", json!(now()));
    port.receive("catchup");
    check_desktop(&node, alice, false, &[BEFORE, QUEUED, AFTER, REPLY]).await;
    node.shutdown().await;
}

fn enroll(port: &mut Control, spec: &str, alice: AccountId, bob: AccountId) {
    let dir = Path::new(ROOT);
    let LinkState::Pending { device, code } = VaultDb::new_device_link(dir, SECOND, now()).unwrap()
    else {
        panic!()
    };
    let db = VaultDb::open_existing(dir, SECOND).unwrap();
    port.send("link", json!([device, code]));
    db.finish_device_link(port.receive("proof").as_str().unwrap(), alice, now())
        .unwrap();
    port.send("history", json!(db.request_linked_history(now()).unwrap()));
    let wire = hex::decode(port.receive("page").as_str().unwrap()).unwrap();
    device_history::import(&db, &SealedEnvelope::from_wire_bytes(wire).unwrap()).unwrap();
    assert!(db.linked_contacts().unwrap().len() == 1);
    let issued = now();
    let Outcome::Sealed(request) = db
        .device_text(
            Endpoint::Linked,
            bob,
            Action::RequestInbox(pin(dir, spec).unwrap(), WINDOW),
            issued,
            &Envelopes,
        )
        .unwrap()
    else {
        panic!()
    };
    port.send("request", json!([issued, hex::encode(request)]));
}

async fn exchange(port: &mut Control, spec: &str, bob: AccountId) {
    let dir = Path::new(ROOT);
    let db = VaultDb::open_existing(dir, SECOND).unwrap();
    let relay = device_relay(dir, spec).unwrap();
    let inbox = ForegroundInbox::new(dir, &db, bob, relay);
    let deadline = inbox.ready(false).unwrap().expires_at;
    port.send("ready", json!(deadline));
    port.receive("check");
    let saved = || db.linked_history_for(Some(&bob.to_wbg0_string())).unwrap();
    for _ in 0..4 {
        inbox.check(None).await.unwrap();
        if saved().messages.iter().any(|m| m.body == AFTER) {
            break;
        }
    }
    let before = saved();
    for text in [BEFORE, QUEUED, AFTER] {
        assert!(
            before
                .messages
                .iter()
                .filter(|m| !m.outgoing && m.body == text)
                .count()
                == 1
        );
    }
    let reply = inbox
        .check(Some(Zeroizing::new(REPLY.into())))
        .await
        .unwrap();
    assert!(reply.delivered);
    assert!(inbox.check(None).await.unwrap().received == 0);
    let final_copy = saved();
    assert!(final_copy.messages.len() == 4);
    assert!(
        final_copy
            .messages
            .iter()
            .filter(|m| m.outgoing && m.body == REPLY)
            .count()
            == 1
    );
    port.send("replied", json!(now()));
}

// The coordinator starts a new kernel with just the original disk. Only
// fixed progress events leave the guest, never vault records or boot IDs.
fn boot_permissions(port: &mut Control, resumed: bool) {
    use std::{fs, path::Path};
    assert!(std::env::var_os("WBG_DEVICE_PERMISSION_BOOT_DIR").is_some());
    assert!(!Path::new("/dev/tpm0").exists() && !Path::new("/dev/vdb").exists());
    let boot = fs::read("/proc/sys/kernel/random/boot_id").unwrap();
    let alice = IdentityKeyPair::from_seed(&[1; 32]);
    let bob = IdentityKeyPair::from_seed(&[2; 32]);
    let a = alice.account_id();
    let b = bob.account_id();
    let owner_dir = Path::new(ROOT);
    let peer_dir = Path::new("/lab/peer");
    let pin = HopKeyPair::generate().unwrap().public_key();
    let open = |path: &Path| VaultDb::open_existing(path, b"fixture").unwrap();
    let before = "dm-1-1234abcd";
    if !resumed {
        fs::write("/lab/first-boot", &boot).unwrap();
        fs::create_dir(owner_dir).unwrap();
        fs::create_dir(peer_dir).unwrap();
        let owner = vault(owner_dir, &alice);
        let peer = vault(peer_dir, &bob);
        conversation_with(&owner, &alice, &bob);
        conversation_with(&peer, &bob, &alice);
        crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
        let phone = tempdir().unwrap();
        opt_in(
            &owner,
            &alice,
            &peer,
            &bob,
            phone.path(),
            pin,
            InboxDuration::OneDay,
        );
        enqueue_ordinary(&peer, a, b, before, BEFORE, now());
        drop(owner);
        drop(peer);
        let owner = open(owner_dir);
        let peer = open(peer_dir);
        assert_eq!(owner.device_approvals().unwrap().len(), 1);
        assert!(owner.paused_device_approvals().unwrap().is_empty());
        assert_eq!(peer.inbox_destinations(&bob, a, now()).unwrap().len(), 1);
        assert_eq!(peer.due_inbox_texts(unix_ms()).unwrap().len(), 1);
        port.send("approved", Value::Null);
        return;
    }
    assert!(fs::read("/lab/first-boot").unwrap() != boot);
    let owner = open(owner_dir);
    let peer = open(peer_dir);
    let approvals = owner.device_approvals().unwrap();
    assert_eq!(approvals.len(), 1);
    assert!(owner.paused_device_approvals().unwrap() == approvals);
    assert!(peer.inbox_destinations(&bob, a, now()).unwrap().is_empty());
    assert!(peer.due_inbox_texts(unix_ms()).unwrap().is_empty());
    assert!(
        peer.get_outbox_entry(&format!("dm:{before}"))
            .unwrap()
            .is_some()
    );
    port.send("paused", Value::Null);
    owner.revoke_device_link(&alice, &approvals[0]).unwrap();
    let phone = tempdir().unwrap();
    let (_linked, key) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        phone.path(),
        pin,
        InboxDuration::OneDay,
    );
    assert!(key != approvals[0] && owner.device_approvals().unwrap() == [key]);
    enqueue_ordinary(&peer, a, b, "dm-2-1234abcd", AFTER, now());
    let due = peer.due_inbox_texts(unix_ms()).unwrap();
    assert_eq!(due.len(), 1);
    assert!(due[0].relay == pin);
    let host = HopKeyPair::generate().unwrap().public_key();
    assert!(
        peer.prepare_inbox_text(&bob, host, &due[0], unix_ms(), &Envelopes)
            .unwrap()
            .wire
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "only inside disposable offline_day.py guests with a private virtio port"]
async fn independent_offline_day() {
    let dev = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/vport0p1")
        .unwrap();
    let mut port = Control(BufReader::new(dev));
    port.send("boot", json!(now()));
    let data = port.receive("start");
    let role = data[0].as_str().unwrap();
    if matches!(role, "setup-boot" | "verify-boot") {
        boot_permissions(&mut port, role == "verify-boot");
    } else if role == "router" {
        let relay = OverlayNode::bind(OverlayConfig {
            listen_addr: "10.78.0.1:29410".parse().unwrap(),
            relay_enabled: true,
            private_router_directory: true,
            loopback_only: false,
            ..OverlayConfig::default()
        })
        .await
        .unwrap();
        port.send("router", json!(relay.peer_spec()));
        port.receive("stop");
        relay.shutdown();
    } else {
        let spec = data[1].as_str().unwrap();
        assert!(spec.starts_with("10.78.0.1:29410#"));
        match role {
            "original" => original(&mut port, spec).await,
            "contact" => contact(&mut port, spec).await,
            "linked" => enroll(&mut port, spec, account(&data[2]), account(&data[3])),
            "exchange" => exchange(&mut port, spec, account(&data[3])).await,
            "reopen" => {
                let node = desktop(spec, true, true).await;
                check_desktop(
                    &node,
                    account(&data[3]),
                    true,
                    &[BEFORE, QUEUED, AFTER, REPLY],
                )
                .await;
                node.shutdown().await;
            }
            _ => panic!(),
        }
    }
    port.send("done", Value::Null);
}
