//! Comprehensive end-to-end & adversarial integration tests for `wbg-daemon` (`wbgd` + `wbg`).

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha1::Digest as _;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use wbg_daemon::{
    CAPABILITY_HEADER, DaemonConfig, DaemonError, DaemonHandle, HOP_KEY_FILENAME,
    read_daemon_ipc_file, write_saved_media_relay_limit,
};
use wbg_overlay::{
    AppCall, AppReply, BootstrapReply, HopKeyPair, NodePublicDescriptor, SealedEnvelope,
};
use wbg_vault::{BlockStore, VaultDb};

// -----------------------------------------------------------------------------
// Minimal Async HTTP/1.1 + Chunked NDJSON Test Client
// -----------------------------------------------------------------------------

struct IpcTestClient {
    addr: SocketAddr,
    capability: String,
}

impl IpcTestClient {
    fn from_handle(handle: &DaemonHandle) -> Self {
        Self {
            addr: handle.ipc_addr(),
            capability: handle.capability().to_string(),
        }
    }

    fn from_data_dir(data_dir: &Path) -> Self {
        let file = read_daemon_ipc_file(data_dir).unwrap();
        let host_port = file.api_url.strip_prefix("http://").unwrap();
        Self {
            addr: host_port.parse().unwrap(),
            capability: file.capability.clone(),
        }
    }

    async fn raw_request(
        &self,
        method: &str,
        raw_target: &str,
        cap_override: Option<&str>,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let mut stream = TcpStream::connect(self.addr)
            .await
            .expect("connect loopback IPC");
        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v).expect("serialize JSON"),
            None if method == "POST" => b"{}".to_vec(),
            None => Vec::new(),
        };

        let mut req = String::new();
        let _ = write!(
            req,
            "{method} {raw_target} HTTP/1.1\r\nHost: {}\r\n",
            self.addr
        );
        if let Some(cap) = cap_override {
            let _ = write!(req, "{CAPABILITY_HEADER}: {cap}\r\n");
        }
        let _ = write!(
            req,
            "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_bytes.len()
        );

        // Unauthorized IPC requests can be rejected at the end of the
        // headers. Send their tiny body in the same write to avoid a reset.
        let mut request = req.into_bytes();
        request.extend_from_slice(&body_bytes);
        stream.write_all(&request).await.unwrap();
        stream.flush().await.unwrap();

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let hdr_end = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header delimiter");
        let head = std::str::from_utf8(&resp[..hdr_end]).unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let val: Value = serde_json::from_slice(&resp[hdr_end + 4..]).unwrap();
        (status, val)
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        self.raw_request("GET", path, Some(&self.capability), None)
            .await
    }

    async fn video_range(&self, path: &str, range: &str) -> (String, Vec<u8>) {
        let mut stream = TcpStream::connect(self.addr).await.unwrap();
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\n{CAPABILITY_HEADER}: {}\r\nRange: {range}\r\nConnection: close\r\n\r\n",
            self.addr, self.capability
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let boundary = response
            .windows(4)
            .position(|item| item == b"\r\n\r\n")
            .unwrap();
        (
            String::from_utf8(response[..boundary].to_vec()).unwrap(),
            response[boundary + 4..].to_vec(),
        )
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        self.raw_request("POST", path, Some(&self.capability), Some(&body))
            .await
    }

    async fn reviewed_space_join(&self, code: &Value) -> Value {
        let mut request = json!({ "space_invite_code": code });
        let (status, preview) = self
            .post("/api/v1/spaces/join-review", request.clone())
            .await;
        assert_eq!(status, 200);
        assert_eq!(preview["review"]["rules_version"], 1);
        assert!(!preview["rules"].as_array().unwrap().is_empty());
        request["accept"] = preview["review"].clone();
        request
    }

    async fn subscribe_ndjson(&self) -> mpsc::UnboundedReceiver<Value> {
        let mut stream = TcpStream::connect(self.addr)
            .await
            .expect("connect NDJSON stream");
        let req = format!(
            "POST /api/v1/events HTTP/1.1\r\n\
             Host: {}\r\n\
             {CAPABILITY_HEADER}: {}\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}",
            self.addr, self.capability
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stream);
            // Read response status & headers up to blank line.
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                if line == "\r\n" {
                    break;
                }
            }
            // De-chunk HTTP/1.1 `Transfer-Encoding: chunked` frames.
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let size_hex = line.trim();
                let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
                    break;
                };
                if chunk_len == 0 {
                    break;
                }
                let mut buf = vec![0u8; chunk_len + 2];
                if reader.read_exact(&mut buf).await.is_err() {
                    break;
                }
                let chunk_slice = &buf[..chunk_len];
                for json_line in chunk_slice.split(|&b| b == b'\n') {
                    if json_line.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    if let Ok(parsed) = serde_json::from_slice::<Value>(json_line)
                        && tx.send(parsed).is_err()
                    {
                        return;
                    }
                }
            }
        });
        rx
    }
}

fn pct_seg(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

async fn wait_until<F, Fut>(timeout: Duration, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if cond().await {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?} waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn recv_matching_event<P>(
    rx: &mut mpsc::UnboundedReceiver<Value>,
    timeout: Duration,
    mut pred: P,
) -> Value
where
    P: FnMut(&Value) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        assert!(
            !rem.is_zero(),
            "timed out waiting for matching NDJSON event"
        );
        let ev = tokio::time::timeout(rem, rx.recv())
            .await
            .expect("NDJSON event timeout")
            .expect("NDJSON stream closed unexpectedly");
        if pred(&ev) {
            return ev;
        }
    }
}

const CAMERA_FIXTURE_JPEG: &str = concat!(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8U",
    "HRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAADAAQBAREA",
    "/8QAFAABAAAAAAAAAAAAAAAAAAAABv/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AHv/Z",
);

fn fast_daemon_config(dir: &Path, relay: bool) -> DaemonConfig {
    let mut cfg = DaemonConfig::new(dir);
    cfg.relay_enabled = relay;
    cfg.sync_interval = Duration::from_millis(120);
    cfg
}

fn public_handle_daemon_config(dir: &Path) -> DaemonConfig {
    let mut cfg = fast_daemon_config(dir, false);
    cfg.publish_public_handles = true;
    cfg
}

#[tokio::test]
async fn reauthentication_preserves_the_live_vault_session() {
    let tmp = TempDir::new().unwrap();
    let daemon = DaemonHandle::spawn(fast_daemon_config(tmp.path(), false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&daemon);
    let unlock = "/api/v1/account/unlock";
    let lock = "/api/v1/account/lock";
    let calls = "/api/v1/calls/active";
    let passphrase = "vault-session-test";
    let check = "/api/v1/account/check-passphrase";
    let correct = json!({ "passphrase": passphrase });
    let (code, created) = api
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Local owner", "passphrase": passphrase }),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(
        api.post(unlock, correct.clone()).await,
        (200, created.clone())
    );
    assert_eq!(api.post(lock, json!({})).await.0, 200);
    let (code, opened) = api.post(unlock, correct.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(opened["account_id"], created["account_id"]);
    assert_eq!(
        api.post("/api/v1/calls/join", json!({ "room_id": "lobby" }))
            .await
            .0,
        200
    );
    let roster = json!({ "calls": [{
        "room_id": "lobby",
        "participants": [opened["account_id"]],
    }] });
    assert_eq!(api.get(calls).await, (200, roster.clone()));
    let wrong = api
        .post(unlock, json!({ "passphrase": "wrong-passphrase" }))
        .await;
    assert_eq!(wrong, (403, json!({ "error": "invalid_passphrase" })));
    assert_eq!(
        api.post(check, json!({"passphrase":"incorrect"})).await,
        wrong
    );
    assert_eq!(
        api.post(check, correct.clone()).await,
        (200, json!({"verified":true}))
    );
    assert_eq!(
        api.get("/api/v1/status").await.1["vault_lock_generation"],
        opened["vault_lock_generation"]
    );
    assert_eq!(api.get(calls).await, (200, roster.clone()));
    assert_eq!(api.post(unlock, correct.clone()).await, (200, opened));
    assert_eq!(api.get(calls).await, (200, roster));

    assert_eq!(api.post(lock, json!({})).await.0, 200);
    assert_eq!(
        api.post(check, correct.clone()).await,
        (403, json!({"error":"vault_locked"}))
    );
    assert_eq!(api.get("/api/v1/status").await.1["unlocked"], false);
    assert_eq!(api.get(calls).await.0, 403);
    assert_eq!(api.post(unlock, correct).await.0, 200);
    assert_eq!(api.get(calls).await, (200, json!({ "calls": [] })));
}

async fn hold_dht_registration(relay: &DaemonHandle) -> (Arc<Notify>, Arc<Semaphore>) {
    let started = Arc::new(Notify::new());
    let hold = Arc::new(Semaphore::new(0));
    relay
        .overlay()
        .set_call_handler({
            let started = Arc::clone(&started);
            let hold = Arc::clone(&hold);
            Arc::new(move |call| {
                let started = Arc::clone(&started);
                let hold = Arc::clone(&hold);
                Box::pin(async move {
                    if matches!(call, AppCall::DhtRegister { .. }) {
                        started.notify_one();
                        let _ = hold.acquire().await;
                    }
                    AppReply::Error {
                        message: "Directory publication deliberately stalled".to_owned(),
                    }
                })
            })
        })
        .await;
    (started, hold)
}

#[tokio::test]
async fn account_lock_stays_locked_during_initial_relay_setup() {
    let tmp = TempDir::new().unwrap();
    let client = DaemonHandle::spawn(fast_daemon_config(tmp.path(), false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&client);
    let stalled = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = stalled.local_addr().unwrap().to_string();
    let passphrase = "vault-transition-fixture";
    let create_api = IpcTestClient::from_handle(&client);
    let create = tokio::spawn(async move {
        create_api
            .post(
                "/api/v1/account/create",
                json!({"alias": "First", "passphrase": passphrase, "home_domain": addr}),
            )
            .await
    });
    let (connection, _) = tokio::time::timeout(Duration::from_secs(3), stalled.accept())
        .await
        .expect("create reached the selected relay")
        .unwrap();
    assert!(!create.is_finished());
    let (_, opening) = api.get("/api/v1/status").await;
    assert_eq!(opening["vault_status"], "found");
    assert_eq!(opening["unlocked"], true);

    let (status, lock) = tokio::time::timeout(
        Duration::from_secs(1),
        api.post("/api/v1/account/lock", json!({})),
    )
    .await
    .expect("lock finishes while relay setup waits");
    assert_eq!(status, 200);
    assert_eq!(lock["locked"], true);
    assert_ne!(
        lock["vault_lock_generation"],
        opening["vault_lock_generation"]
    );
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({"alias": "Second", "passphrase": "other-transition-fixture"}),
        )
        .await
        .0,
        409
    );
    drop(connection);
    drop(stalled);
    let (status, created) = tokio::time::timeout(Duration::from_secs(5), create)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        created["vault_lock_generation"],
        opening["vault_lock_generation"]
    );
    let (_, locked) = api.get("/api/v1/status").await;
    assert_eq!(locked["unlocked"], false);
    assert_eq!(api.get("/api/v1/contacts").await.0, 403);

    let (status, reopened) = api
        .post("/api/v1/account/unlock", json!({"passphrase": passphrase}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(reopened["account_id"], created["account_id"]);
    assert_eq!(reopened["alias"], "First");
    assert_eq!(
        reopened["vault_lock_generation"],
        lock["vault_lock_generation"]
    );
    client.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pending_invitation_cannot_cross_a_vault_lock() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let issuer = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("issuer"), false))
        .await
        .unwrap();
    let recipient = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("recipient"), false))
        .await
        .unwrap();
    let issuer_api = IpcTestClient::from_handle(&issuer);
    let api = IpcTestClient::from_handle(&recipient);
    let connect = json!({"addr": relay.peer_spec(), "relay": true});
    assert_eq!(
        issuer_api
            .post("/api/v1/peers/connect", connect.clone())
            .await
            .0,
        200
    );
    let passphrase = "contact-lock-fixture";
    let account = |alias: &str| json!({"alias": alias, "passphrase": passphrase});
    assert_eq!(
        issuer_api
            .post("/api/v1/account/create", account("Issuer"))
            .await
            .0,
        200
    );
    let (status, invite) = issuer_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(status, 200);
    // Preserve the signed relay hint in the invitation while removing the issuer's background lookups.
    issuer.shutdown().await;

    let accept_route = "/api/v1/invites/accept";
    let accept = json!({"invite_code": invite["invite_code"]});
    let (status, refused) = api.post(accept_route, accept.clone()).await;
    assert_eq!(status, 403);
    assert_eq!(refused["error"], "vault_locked");
    assert_eq!(
        api.get("/api/v1/status").await.1["peer_count"],
        0,
        "a locked recipient must not connect to a relay from an invite"
    );
    assert_eq!(api.post("/api/v1/invites/create", json!({})).await.0, 403);
    assert_eq!(api.post("/api/v1/peers/connect", connect).await.0, 200);
    assert_eq!(
        api.post("/api/v1/account/create", account("Recipient"))
            .await
            .0,
        200
    );

    let lookup_started = Arc::new(Notify::new());
    let hold_lookup = Arc::new(Semaphore::new(0));
    relay
        .overlay()
        .set_call_handler({
            let lookup_started = Arc::clone(&lookup_started);
            let hold_lookup = Arc::clone(&hold_lookup);
            Arc::new(move |call| {
                let lookup_started = Arc::clone(&lookup_started);
                let hold_lookup = Arc::clone(&hold_lookup);
                Box::pin(async move {
                    if let AppCall::DhtGet { subkey, .. } = call
                        && subkey == wbg_dht::INVITE_RESPONSE_SUBKEY
                    {
                        lookup_started.notify_one();
                        let _ = hold_lookup.acquire().await;
                    }
                    AppReply::Error {
                        message: "Lookup unavailable in this fixture".into(),
                    }
                })
            })
        })
        .await;
    let pending_api = IpcTestClient::from_handle(&recipient);
    let pending_body = accept.clone();
    let pending = tokio::spawn(async move { pending_api.post(accept_route, pending_body).await });
    tokio::time::timeout(Duration::from_secs(3), lookup_started.notified())
        .await
        .expect("invite acceptance reached the relay lookup");
    assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);
    assert_eq!(
        api.post("/api/v1/account/unlock", json!({"passphrase": passphrase}))
            .await
            .0,
        200
    );
    let (status, interrupted) = tokio::time::timeout(Duration::from_secs(1), pending)
        .await
        .expect("locking cancels the pending lookup without waiting for the relay")
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(interrupted["error"], "vault_locked");
    assert_eq!(api.get("/api/v1/contacts").await.1["contacts"], json!([]));

    hold_lookup.close();
    let (status, contact) = api.post(accept_route, accept).await;
    assert_eq!(status, 200);
    assert_eq!(contact["alias"], "Issuer");
    assert_eq!(contact["verified"], false);
    recipient.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test]
async fn approved_discovered_relay_can_reconnect_without_the_seed() {
    let tmp = TempDir::new().unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    let primary_spec = primary.peer_spec();
    let standby_spec = standby.peer_spec();
    primary
        .overlay()
        .connect_relay(&standby_spec)
        .await
        .unwrap();

    let client_dir = tmp.path().join("client");
    let mut config = fast_daemon_config(&client_dir, false);
    config.reconnect_saved_relays = true;
    let client = DaemonHandle::spawn(config.clone()).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    let save = "/api/v1/peers/save";
    let prefer = "/api/v1/peers/prefer";
    assert_eq!(
        api.post(save, json!({"peer_spec": standby_spec})).await.0,
        403
    );
    assert_eq!(
        api.post(prefer, json!({"peer_spec": standby_spec})).await.0,
        403
    );
    let passphrase = "discovered-relay-fixture";
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({"alias":"RelayOwner", "passphrase":passphrase})
        )
        .await
        .0,
        200
    );
    let standby_addr = standby.listen_addr_string();
    let primary_addr = primary.listen_addr_string();
    let (code, _) = api
        .post("/api/v1/server/select", json!({"domain": primary_spec}))
        .await;
    assert_eq!(code, 200);
    let relay_row = |status: &Value| {
        status["relay_connections"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["address"] == standby_addr)
            .cloned()
    };
    wait_until(Duration::from_secs(3), || async {
        let (_, status) = api.get("/api/v1/status").await;
        relay_row(&status).is_some_and(|row| row["save_spec"] == standby_spec)
    })
    .await;
    assert_eq!(
        wbg_daemon::load_saved_relays(&client_dir),
        [primary_spec.as_str()]
    );
    let alternate_key = primary_spec.split_once('#').unwrap().1;
    let wrong_spec = format!("{standby_addr}#{alternate_key}");
    let (code, _) = api.post(prefer, json!({"peer_spec": wrong_spec})).await;
    assert_eq!(code, 409);
    assert_eq!(
        api.get("/api/v1/status").await.1["relay_addr"],
        primary_addr
    );
    let (code, refused) = api.post(save, json!({"peer_spec": wrong_spec})).await;
    assert_eq!(code, 409);
    assert_eq!(refused["error"], "relay_key_mismatch");
    assert_eq!(
        wbg_daemon::load_saved_relays(&client_dir),
        [primary_spec.as_str()]
    );

    let pin_file = client_dir.join(wbg_daemon::SAVED_RELAYS_FILENAME);
    let prior_pins = std::fs::read(&pin_file).unwrap();
    let damaged_pins = b"incomplete pin list fixture";
    std::fs::write(&pin_file, damaged_pins).unwrap();
    let (code, refused) = api.post(save, json!({"peer_spec": standby_spec})).await;
    assert_eq!(code, 503);
    assert_eq!(refused["error"], "relay_pins_unavailable");
    let (_, status) = api.get("/api/v1/status").await;
    assert_eq!(status["relay_addr"], primary_addr);
    assert_eq!(status["relay_connections"]["saved_pins_unavailable"], true);
    assert!(relay_row(&status).unwrap().get("save_spec").is_none());
    assert_eq!(std::fs::read(&pin_file).unwrap(), damaged_pins);
    std::fs::write(&pin_file, prior_pins).unwrap();

    let cli_dir = client_dir.clone();
    let confirmed_spec = standby_spec.clone();
    let saved = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &cli_dir,
            &["peers", "save", &confirmed_spec],
        )
    })
    .await
    .unwrap();
    assert_eq!(saved["relay_addr"], primary_addr);
    assert_eq!(saved["home_domain"], primary_addr);
    assert_eq!(
        relay_row(&saved).unwrap(),
        json!({"address": standby_addr, "role": "standby", "saved": true, "saved_spec": standby_spec,
            "prefer_spec": standby_spec})
    );

    let cli_dir = client_dir.clone();
    let confirmed_spec = standby_spec.clone();
    let preferred = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &cli_dir,
            &["peers", "prefer", &confirmed_spec],
        )
    })
    .await
    .unwrap();
    assert_eq!(preferred["relay_addr"], standby_addr);
    assert_eq!(preferred["home_domain"], primary_addr);
    assert_eq!(relay_row(&preferred).unwrap()["role"], "primary");
    assert_eq!(
        wbg_daemon::load_saved_relays(&client_dir),
        [primary_spec, standby_spec.clone()]
    );

    let recipient_dir = tmp.path().join("recipient");
    let recipient = DaemonHandle::spawn(fast_daemon_config(&recipient_dir, false))
        .await
        .unwrap();
    let recipient_api = IpcTestClient::from_handle(&recipient);
    assert_eq!(
        recipient_api
            .post(
                "/api/v1/peers/connect",
                json!({"addr": standby_spec, "relay": true})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        recipient_api
            .post(
                "/api/v1/account/create",
                json!({"alias": "Recipient", "passphrase": passphrase})
            )
            .await
            .0,
        200
    );
    let (code, invitation) = api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(code, 200);
    let (code, contact) = recipient_api
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code": invitation["invite_code"]}),
        )
        .await;
    assert_eq!(code, 200);
    let vault = VaultDb::open_existing(&recipient_dir, passphrase.as_bytes()).unwrap();
    let stored = vault
        .get_contact(contact["contact_id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    let route = wbg_overlay::PrivateRoute::from_bytes(&stored.route_blob).unwrap();
    assert_eq!(route.hops[0].addr, standby_addr);
    drop(vault);
    recipient.shutdown().await;

    client.shutdown().await;
    primary.shutdown().await;
    let restarted = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&restarted);
    assert_eq!(api.get("/api/v1/status").await.1["peer_count"], 0);
    assert_eq!(
        api.post("/api/v1/account/unlock", json!({"passphrase":passphrase}))
            .await
            .0,
        200
    );
    wait_until(Duration::from_secs(3), || async {
        let (_, status) = api.get("/api/v1/status").await;
        status["peer_count"] == 1 && status["relay_addr"] == standby_addr
    })
    .await;
    assert_eq!(
        api.get("/api/v1/status").await.1["home_domain"],
        primary_addr
    );
    restarted.shutdown().await;
    standby.shutdown().await;
}

#[tokio::test]
async fn saved_relays_recover_without_replacing_the_working_primary() {
    let tmp = TempDir::new().unwrap();
    let node_dir = tmp.path().join("client");
    let mut config = fast_daemon_config(&node_dir, false);
    config.reconnect_saved_relays = true;
    let client = DaemonHandle::spawn(config.clone()).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({ "alias": "Alice", "passphrase": "alice-test-passphrase" }),
        )
        .await
        .0,
        200
    );
    client.shutdown().await;

    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    let mut returning_config = fast_daemon_config(&tmp.path().join("returning"), true);
    let returning = DaemonHandle::spawn(returning_config.clone()).await.unwrap();
    let returning_addr = returning.listen_addr_string();
    let returning_spec = returning.peer_spec();
    returning_config.listen_addr = returning_addr.parse().unwrap();
    returning.shutdown().await;
    let stalled = TcpListener::bind(returning_config.listen_addr)
        .await
        .unwrap();
    let standby_spec = standby.peer_spec();
    wbg_daemon::save_connected_relay(&node_dir, &standby_spec).unwrap();
    wbg_daemon::save_connected_relay(&node_dir, &returning_spec).unwrap();

    let client = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    assert_eq!(
        api.post(
            "/api/v1/account/unlock",
            json!({ "passphrase": "alice-test-passphrase" }),
        )
        .await
        .0,
        200
    );
    let (mut stalled_socket, _) = tokio::time::timeout(Duration::from_secs(3), stalled.accept())
        .await
        .expect("client starts the first saved handshake")
        .unwrap();
    assert!(stalled_socket.read_u32().await.unwrap() > 0);

    let standby_addr = standby.listen_addr_string();
    wait_until(Duration::from_millis(1200), || async {
        let (_, status) = api.get("/api/v1/status").await;
        status["peer_count"] == 1 && status["relay_addr"] == standby_addr
    })
    .await;
    let (_, status) = api.get("/api/v1/status").await;
    assert_eq!(
        status["relay_connections"],
        json!({
            "reconnect_saved_after_unlock": true,
            "discovery_enabled": true,
            "media_denied_specs": [],
            "restore_targets": [standby_spec],
            "entries": [
                {"address": standby_addr, "role": "primary", "saved": true, "saved_spec": standby_spec},
                {"address": returning_addr, "role": "unavailable", "saved": true, "saved_spec": returning_spec}
            ]
        })
    );
    let hops = client.overlay().relay_peers().await;
    assert!(matches!(
        client
            .overlay()
            .call_direct(&hops[0], AppCall::Ping { nonce: 42 })
            .await
            .unwrap(),
        AppReply::Pong { nonce: 42, .. }
    ));
    assert_eq!(
        wbg_daemon::load_saved_relays(&node_dir),
        [returning_spec.clone(), standby_spec.clone()]
    );

    drop(stalled_socket);
    drop(stalled);
    let returning = DaemonHandle::spawn(returning_config).await.unwrap();
    assert_eq!(returning.peer_spec(), returning_spec);
    wait_until(Duration::from_secs(7), || async {
        let (_, status) = api.get("/api/v1/status").await;
        status["relay_connections"]["entries"]
            == json!([
                {"address": standby_addr, "role": "primary", "saved": true, "saved_spec": standby_spec},
                {"address": returning_addr, "role": "standby", "saved": true, "saved_spec": returning_spec,
                    "prefer_spec": returning_spec}
            ])
    })
    .await;

    standby.shutdown().await;
    wait_until(Duration::from_millis(1500), || async {
        let (_, status) = api.get("/api/v1/status").await;
        status["relay_addr"] == returning_addr
    })
    .await;
    client.shutdown().await;
    returning.shutdown().await;
}

#[tokio::test]
async fn adding_a_relay_preserves_the_live_and_saved_primary() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("client");
    let mut config = fast_daemon_config(&dir, false);
    config.automatic_relay_discovery = false;
    let client = DaemonHandle::spawn(config).await.unwrap();
    let home = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("home"), true))
        .await
        .unwrap();
    let extra = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("extra"), true))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&client);
    let path = "/api/v1/peers/add-relay";
    let pin = json!({"peer_spec":extra.peer_spec()});
    assert_eq!(api.post(path, pin.clone()).await.1["error"], "vault_locked");
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({"alias":"Reef", "passphrase":"reef-test-passphrase"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        api.post("/api/v1/server/select", json!({"domain":home.peer_spec()}))
            .await
            .0,
        200
    );
    let before = api.get("/api/v1/status").await.1;
    assert_eq!(
        api.post(path, json!({"peer_spec":extra.listen_addr_string()}))
            .await
            .0,
        400
    );
    assert_eq!(wbg_daemon::load_saved_relays(&dir), [home.peer_spec()]);

    let cli_dir = dir.clone();
    let spec = extra.peer_spec();
    let added = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &cli_dir,
            &["peers", "add-relay", &spec],
        )
    })
    .await
    .unwrap();
    assert_eq!(added["connected"], true);
    assert_eq!(api.post(path, pin.clone()).await.0, 200);
    let after = api.get("/api/v1/status").await.1;
    assert_eq!(after["relay_addr"], home.listen_addr_string());
    assert_eq!(after["home_domain"], before["home_domain"]);
    assert_eq!(after["peer_count"], 2);
    assert_eq!(
        wbg_daemon::load_saved_relays(&dir),
        [home.peer_spec(), extra.peer_spec()]
    );
    let (code, switched) = api.post("/api/v1/peers/prefer", pin).await;
    assert_eq!(code, 200);
    assert_eq!(switched["relay_addr"], extra.listen_addr_string());
    client.shutdown().await;
    extra.shutdown().await;
    home.shutdown().await;
}

#[tokio::test]
async fn manually_reconnects_only_the_selected_saved_relay() {
    let tmp = TempDir::new().unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    let client_dir = tmp.path().join("client");
    std::fs::create_dir(&client_dir).unwrap();
    let standby_spec = standby.peer_spec();
    wbg_daemon::save_connected_relay(&client_dir, &standby_spec).unwrap();
    let mut config = fast_daemon_config(&client_dir, false);
    config.automatic_relay_discovery = false;
    let client = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    let path = "/api/v1/peers/reconnect";
    let reconnect = json!({ "peer_spec": standby_spec });
    assert_eq!(
        api.post(path, reconnect.clone()).await.1["error"],
        "vault_locked"
    );
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({ "alias": "Alice", "passphrase": "alice-test-passphrase" }),
        )
        .await
        .0,
        200
    );
    assert_eq!(
        api.post(
            "/api/v1/server/select",
            json!({ "domain": primary.peer_spec() })
        )
        .await
        .0,
        200
    );
    let standby_addr = standby.listen_addr_string();
    let wrong_key = primary.peer_spec().split_once('#').unwrap().1.to_owned();
    assert_eq!(
        api.post(
            path,
            json!({ "peer_spec": format!("{standby_addr}#{wrong_key}") })
        )
        .await
        .1["error"],
        "relay_key_mismatch"
    );
    let (_, before) = api.get("/api/v1/status").await;
    assert_eq!(before["peer_count"], 1);
    assert_eq!(
        before["relay_connections"]["reconnect_saved_after_unlock"],
        false
    );
    assert_eq!(before["relay_connections"]["discovery_enabled"], false);
    let pins = wbg_daemon::load_saved_relays(&client_dir);

    let cli_dir = client_dir.clone();
    let cli_spec = standby_spec.clone();
    let status = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &cli_dir,
            &["peers", "reconnect", &cli_spec],
        )
    })
    .await
    .unwrap();
    assert_eq!(status["peer_count"], 2);
    assert_eq!(status["relay_addr"], before["relay_addr"]);
    assert_eq!(status["home_domain"], before["home_domain"]);
    let row = &status["relay_connections"]["entries"][1];
    assert_eq!(row["address"], standby_addr);
    assert_eq!(row["role"], "standby");
    let (code, again) = api.post(path, reconnect).await;
    assert_eq!(code, 200);
    assert_eq!(again["relay_connections"], status["relay_connections"]);
    assert_eq!(wbg_daemon::load_saved_relays(&client_dir), pins);

    let target = json!({"peer_spec": standby_spec});
    let (_, paused) = api.post("/api/v1/peers/disconnect", target.clone()).await;
    assert_eq!(
        paused["relay_connections"]["disconnected_specs"],
        json!([standby_spec])
    );
    assert_eq!(paused["peer_count"], 1);
    assert_ne!(api.post(path, target.clone()).await.0, 200);
    assert_eq!(
        api.post("/api/v1/peers/resume", target.clone()).await.0,
        200
    );
    assert_eq!(api.post(path, target.clone()).await.0, 200);
    let (_, denied) = api.post("/api/v1/peers/block", target.clone()).await;
    assert_eq!(
        denied["relay_connections"]["blocked_specs"],
        json!([standby_spec])
    );
    assert_eq!(denied["relay_addr"], before["relay_addr"]);
    assert_eq!(denied["peer_count"], 1);
    assert_ne!(api.post(path, target.clone()).await.0, 200);
    assert_eq!(wbg_daemon::load_saved_relays(&client_dir), pins);
    client.shutdown().await;

    let mut config = fast_daemon_config(&client_dir, false);
    config.automatic_relay_discovery = false;
    let client = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    assert_eq!(
        api.post("/api/v1/peers/unblock", target.clone()).await.0,
        403
    );
    assert_eq!(
        api.post(
            "/api/v1/account/unlock",
            json!({"passphrase": "alice-test-passphrase"})
        )
        .await
        .0,
        200
    );
    let attempts = standby.overlay().bootstrap_handshakes();
    assert_ne!(api.post(path, target.clone()).await.0, 200);
    let alias = wbg_overlay::RouteHop::new(
        format!("127.0.0.1:{}", primary.listen_addr().port()),
        standby.overlay().hop_public_key(),
    );
    assert!(!client.overlay().mesh_router_allowed(&alias.hop_pk));
    assert!(
        client
            .overlay()
            .connect_discovered_relay(&alias.to_peer_spec())
            .await
            .is_err()
    );
    assert_eq!(standby.overlay().bootstrap_handshakes(), attempts);
    assert_eq!(
        api.post("/api/v1/peers/unblock", target.clone()).await.0,
        200
    );
    assert_eq!(api.post(path, target).await.0, 200);
    assert_eq!(wbg_daemon::load_saved_relays(&client_dir), pins);
    client.shutdown().await;
    standby.shutdown().await;
    primary.shutdown().await;
}

#[tokio::test]
async fn malformed_relay_pin_pauses_new_connections_until_corrected() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let address = relay.listen_addr_string();
    let client_dir = tmp.path().join("client");
    std::fs::create_dir(&client_dir).unwrap();
    let pin_file = client_dir.join(wbg_daemon::SAVED_RELAYS_FILENAME);
    let damaged = serde_json::to_vec(&[format!("{address}#invalid-key")]).unwrap();
    std::fs::write(&pin_file, &damaged).unwrap();
    let mut config = fast_daemon_config(&client_dir, false);
    config.bootstrap_relays.push(address.clone());
    config.reconnect_saved_relays = true;
    let client = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({"alias":"RelayOwner", "passphrase":"pin-file-fixture"}),
        )
        .await
        .0,
        200
    );
    for (path, request) in [
        ("/api/v1/server/select", json!({"domain":address})),
        (
            "/api/v1/peers/connect",
            json!({"addr":address, "relay":true}),
        ),
        (
            "/api/v1/peers/forget",
            json!({"peer_spec": relay.peer_spec()}),
        ),
    ] {
        let (code, refused) = api.post(path, request).await;
        assert_eq!(code, 503);
        assert_eq!(refused["error"], "relay_pins_unavailable");
    }
    tokio::time::sleep(Duration::from_millis(350)).await;
    let (_, status) = api.get("/api/v1/status").await;
    assert_eq!(status["peer_count"], 0);
    assert_eq!(status["relay_connections"]["saved_pins_unavailable"], true);
    assert_eq!(std::fs::read(&pin_file).unwrap(), damaged);

    let pinned = relay.peer_spec();
    let replacement = client_dir.join("pin-file-fixture");
    let valid_pins = serde_json::to_vec(&[&pinned]).unwrap();
    std::fs::write(&replacement, &valid_pins).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let linked = client_dir.join("linked-pin-fixture");
        symlink(&replacement, &linked).unwrap();
        let writable = client_dir.join("writable-pin-fixture");
        std::fs::write(&writable, &valid_pins).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
        for untrusted in [&linked, &writable] {
            std::fs::rename(untrusted, &pin_file).unwrap();
            let status = api.get("/api/v1/status").await.1;
            assert_eq!(status["relay_connections"]["saved_pins_unavailable"], true);
            assert_eq!(status["peer_count"], 0);
            assert_eq!(
                api.post(
                    "/api/v1/peers/connect",
                    json!({"addr": &pinned, "relay": true}),
                )
                .await,
                (503, json!({"error": "relay_pins_unavailable"}))
            );
        }
        assert_eq!(std::fs::read(&replacement).unwrap(), valid_pins);
    }
    std::fs::rename(&replacement, &pin_file).unwrap();
    wait_until(Duration::from_secs(3), || async {
        let relay_status = api.get("/api/v1/status").await.1["relay_connections"].clone();
        relay_status.get("saved_pins_unavailable").is_none()
            && relay_status["entries"]
                == json!([
                    {"address": address, "role": "primary", "saved": true, "saved_spec": pinned}
                ])
    })
    .await;
    client.shutdown().await;
    relay.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn failed_pin_write_does_not_install_a_new_relay() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let candidate = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("candidate"), true))
        .await
        .unwrap();
    let data_dir = tmp.path().join("client");
    let client = DaemonHandle::spawn(fast_daemon_config(&data_dir, false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&client);
    let primary_spec = primary.peer_spec();
    let primary_addr = primary.listen_addr_string();
    let candidate_spec = candidate.peer_spec();
    let candidate_addr = candidate.listen_addr_string();
    let select = "/api/v1/server/select";
    assert_eq!(
        api.post(select, json!({"domain":primary_spec})).await.0,
        200
    );
    let pin_file = data_dir.join(wbg_daemon::SAVED_RELAYS_FILENAME);
    let before = std::fs::read(&pin_file).unwrap();

    // A missing pin file is valid on first selection, but a dangling directory
    // link makes the later atomic write fail even for privileged test runs.
    let parked = tmp.path().join("parked-client");
    std::fs::rename(&data_dir, &parked).unwrap();
    symlink(tmp.path().join("missing-destination"), &data_dir).unwrap();
    let rejected = api.post(select, json!({"domain":candidate_spec})).await;
    std::fs::remove_file(&data_dir).unwrap();
    std::fs::rename(&parked, &data_dir).unwrap();

    assert_eq!(rejected, (500, json!({"error":"relay_pin_save_failed"})));
    assert!(candidate.overlay().bootstrap_handshakes() >= 1);
    assert_eq!(std::fs::read(pin_file).unwrap(), before);
    let (_, current) = api.get("/api/v1/status").await;
    assert_eq!(current["relay_addr"], primary_addr);
    assert_eq!(current["home_domain"], primary_addr);
    assert_eq!(current["peers"], json!([primary_addr]));
    let routes = client.overlay().relay_peers().await;
    assert_eq!(routes.len(), 1);
    assert!(matches!(
        client
            .overlay()
            .call_direct(&routes[0], AppCall::Ping { nonce: 73 })
            .await
            .unwrap(),
        AppReply::Pong {
            nonce: 73,
            relay_capable: true
        }
    ));

    let (code, selected) = api.post(select, json!({"domain":candidate_spec})).await;
    assert_eq!(code, 200);
    assert_eq!(selected["relay_addr"], candidate_addr);
    assert_eq!(selected["home_domain"], candidate_addr);
    assert_eq!(
        wbg_daemon::load_saved_relays(&data_dir),
        [candidate_spec, primary_spec]
    );
    client.shutdown().await;
    candidate.shutdown().await;
    primary.shutdown().await;
}

#[tokio::test]
async fn relay_key_rotation_retires_only_the_replaced_tunnel() {
    let tmp = TempDir::new().unwrap();
    let original = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("original"), true))
        .await
        .unwrap();
    let replacement =
        DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("replacement"), true))
            .await
            .unwrap();
    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let (switch, target) = watch::channel(original.listen_addr());
    let (report_closed, mut original_closed) = oneshot::channel();
    let proxy = tokio::spawn(async move {
        let mut report_closed = Some(report_closed);
        let mut pipes = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                incoming = listener.accept() => {
                    let (mut stream, _) = incoming.unwrap();
                    let backend = *target.borrow();
                    let report_closed = report_closed.take();
                    pipes.spawn(async move {
                        let mut relay = TcpStream::connect(backend).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut relay).await;
                        if let Some(report_closed) = report_closed {
                            let _ = report_closed.send(());
                        }
                    });
                }
                _ = pipes.join_next(), if !pipes.is_empty() => {}
            }
        }
    });

    let mut config = fast_daemon_config(&tmp.path().join("client"), false);
    config.automatic_relay_discovery = false;
    let data_dir = config.data_dir.clone();
    let client = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    let original_key = original.overlay().hop_public_key();
    let replacement_key = replacement.overlay().hop_public_key();
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({
                "alias":"Key review", "passphrase":"local-rotation-fixture"
            })
        )
        .await
        .0,
        200
    );
    let original_spec = wbg_overlay::RouteHop::new(&endpoint, original_key).to_peer_spec();
    let replacement_spec = wbg_overlay::RouteHop::new(&endpoint, replacement_key).to_peer_spec();
    let select = "/api/v1/server/select";
    assert_eq!(
        api.post(select, json!({"domain": original_spec})).await.0,
        200
    );
    assert_eq!(
        api.post(select, json!({"domain": standby.peer_spec()}))
            .await
            .0,
        200
    );

    // New TCP connections now go to the replacement. The original tunnel
    // is still open, so rotation must retire it rather than rely on TCP loss.
    switch.send_replace(replacement.listen_addr());
    let wrong_spec = wbg_overlay::RouteHop::new(&endpoint, [41; 32]).to_peer_spec();
    assert_eq!(
        api.post(select, json!({"domain": wrong_spec})).await,
        (409, json!({"error": "relay_key_mismatch"}))
    );
    assert!(matches!(
        original_closed.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(wbg_daemon::load_saved_relays(&data_dir).contains(&original_spec));

    let review = "/api/v1/peers/review-replacement";
    let replace = "/api/v1/peers/replace";
    assert_eq!(
        api.post(select, json!({"domain": replacement_spec}))
            .await
            .0,
        409
    );
    let (code, checked) = api.post(review, json!({"peer_spec": original_spec})).await;
    assert_eq!(code, 200, "{checked}");
    assert_eq!(checked["replacement_spec"], replacement_spec);
    assert_eq!(
        checked["old_fingerprint"],
        wbg_daemon::relay_trust::fingerprint(&original_key)
    );
    assert_eq!(
        checked["new_fingerprint"],
        wbg_daemon::relay_trust::fingerprint(&replacement_key)
    );
    let change = json!({"peer_spec": original_spec, "replacement_spec": replacement_spec});
    let previous = wbg_daemon::load_saved_relays(&data_dir);
    switch.send_replace(original.listen_addr());
    assert_ne!(api.post(replace, change.clone()).await.0, 200);
    assert_eq!(wbg_daemon::load_saved_relays(&data_dir), previous);
    assert!(matches!(
        original_closed.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    switch.send_replace(replacement.listen_addr());
    let (code, after) = api.post(replace, change.clone()).await;
    assert_eq!(code, 200, "{after}");
    assert_eq!(after["relay_addr"], standby.listen_addr_string());
    assert_ne!(api.post(replace, change).await.0, 200);
    tokio::time::timeout(Duration::from_secs(2), original_closed)
        .await
        .expect("the accepted replacement must close the old relay tunnel")
        .unwrap();
    let saved = wbg_daemon::load_saved_relays(&data_dir);
    assert_eq!(saved.len(), 2);
    assert!(saved.contains(&replacement_spec));
    assert_eq!(saved.first(), previous.first());
    assert!(saved.contains(&standby.peer_spec()));
    let live = client.overlay().relay_peers().await;
    assert_eq!(live.len(), 2);
    assert!(
        live.iter()
            .any(|peer| peer.hop_pk == replacement_key && peer.addr == endpoint)
    );
    assert!(
        live.iter()
            .any(|peer| peer.hop_pk == standby.overlay().hop_public_key())
    );

    client.shutdown().await;
    proxy.abort();
    let _ = proxy.await;
    original.shutdown().await;
    replacement.shutdown().await;
    standby.shutdown().await;
}

#[tokio::test]
async fn a_full_relay_pin_list_rejects_new_entries_and_allows_rotation() {
    let tmp = TempDir::new().unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let candidate = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("candidate"), true))
        .await
        .unwrap();
    let rotated = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("rotated"), true))
        .await
        .unwrap();
    let data_dir = tmp.path().join("client");
    let client = DaemonHandle::spawn(fast_daemon_config(&data_dir, false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&client);
    let candidate_spec = candidate.peer_spec();
    let rotated_spec = rotated.peer_spec();
    let connect = "/api/v1/peers/connect";
    let select = "/api/v1/server/select";
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({
                "alias": "Relay Owner", "passphrase": "relay-pin-limit-fixture",
            })
        )
        .await
        .0,
        200
    );
    assert_eq!(
        api.post(select, json!({"domain": primary.peer_spec()}))
            .await
            .0,
        200
    );
    let fixture_key = wbg_crypto::encode_wbg0_string(&[83; 32]);
    for port in 8200..8214 {
        wbg_daemon::save_connected_relay(&data_dir, &format!("127.0.0.1:{port}#{fixture_key}"))
            .unwrap();
    }
    let previous_key = format!("{}#{fixture_key}", rotated.listen_addr_string());
    wbg_daemon::save_connected_relay(&data_dir, &previous_key).unwrap();
    let pin_file = data_dir.join(wbg_daemon::SAVED_RELAYS_FILENAME);
    let before = std::fs::read(&pin_file).unwrap();
    let pin_limit = (409, json!({"error":"relay_pins_full"}));
    assert_eq!(
        api.post(select, json!({"domain": candidate_spec})).await,
        pin_limit
    );
    assert_eq!(candidate.overlay().bootstrap_handshakes(), 0);

    // Implicit peer selection learns the role through the handshake. Its
    // persistence check must still run before the tunnel is installed.
    assert_eq!(
        api.post(connect, json!({"addr": candidate_spec})).await,
        pin_limit
    );
    let (_, status) = api.get("/api/v1/status").await;
    assert_eq!(status["relay_addr"], primary.listen_addr_string());
    assert_eq!(status["home_domain"], primary.listen_addr_string());
    assert_eq!(status["peers"], json!([primary.listen_addr_string()]));

    client
        .overlay()
        .connect_discovered_relay(&candidate_spec)
        .await
        .unwrap();
    assert_eq!(
        api.post("/api/v1/peers/save", json!({"peer_spec": candidate_spec}))
            .await,
        pin_limit
    );
    assert_eq!(std::fs::read(&pin_file).unwrap(), before);

    assert_eq!(
        api.post(
            "/api/v1/peers/replace",
            json!({
                "peer_spec":previous_key, "replacement_spec":rotated_spec
            })
        )
        .await
        .0,
        200
    );
    assert_eq!(
        api.post(select, json!({"domain": rotated_spec})).await.0,
        200
    );
    let mut expected: Vec<String> = serde_json::from_slice(&before).unwrap();
    assert_eq!(expected.first(), Some(&previous_key));
    expected[0] = rotated_spec.clone();
    assert_eq!(wbg_daemon::load_saved_relays(&data_dir), expected);

    let forget = "/api/v1/peers/forget";
    assert_eq!(
        api.post(forget, json!({"peer_spec": previous_key})).await,
        (409, json!({"error": "relay_key_mismatch"}))
    );
    assert_eq!(
        api.raw_request(
            "POST",
            forget,
            None,
            Some(&json!({"peer_spec": rotated_spec}))
        )
        .await
        .0,
        401
    );
    assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);
    assert_eq!(
        api.post(forget, json!({"peer_spec": rotated_spec})).await.0,
        403
    );
    assert_eq!(wbg_daemon::load_saved_relays(&data_dir), expected);
    assert_eq!(
        api.post(
            "/api/v1/account/unlock",
            json!({"passphrase": "relay-pin-limit-fixture"})
        )
        .await
        .0,
        200
    );
    let cli_dir = data_dir.clone();
    let remove_spec = rotated_spec.clone();
    let after = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &cli_dir,
            &["peers", "forget", &remove_spec],
        )
    })
    .await
    .unwrap();
    let rotated_addr = rotated.listen_addr_string();
    assert_eq!(after["relay_addr"], rotated_addr);
    assert_eq!(after["home_domain"], rotated_addr);
    assert!(after["relay_connections"]["entries"].as_array().unwrap().contains(
        &json!({"address": rotated_addr, "role": "primary", "saved": false, "save_spec": rotated_spec})
    ));
    expected.remove(0);
    assert_eq!(wbg_daemon::load_saved_relays(&data_dir), expected);
    assert_eq!(
        api.post(forget, json!({"peer_spec": rotated_spec})).await.0,
        200
    );
    assert_eq!(
        api.post(select, json!({"domain": candidate_spec})).await.0,
        200
    );
    expected.insert(0, candidate_spec);
    assert_eq!(wbg_daemon::load_saved_relays(&data_dir), expected);
    client.shutdown().await;
    rotated.shutdown().await;
    candidate.shutdown().await;
    primary.shutdown().await;
}

#[tokio::test]
async fn equivalent_numeric_relay_addresses_enforce_the_saved_pin() {
    let fixtures: &[(&str, &str)] = if cfg!(feature = "experimental-remote") {
        &[
            ("127.0.0.1:0", "[::ffff:7f00:1]"),
            ("[::1]:0", "[0:0:0:0:0:0:0:1]"),
        ]
    } else {
        &[("127.0.0.1:0", "[::ffff:7f00:1]")]
    };
    for &(listen, alias) in fixtures {
        let tmp = TempDir::new().unwrap();
        let mut relay_cfg = fast_daemon_config(&tmp.path().join("relay"), true);
        relay_cfg.listen_addr = listen.parse().unwrap();
        let relay = DaemonHandle::spawn(relay_cfg).await.unwrap();
        let address = relay.listen_addr_string();
        let dial_port = address.rsplit_once(':').unwrap().1;
        let alias = format!("{alias}:{dial_port}");
        let stale_pin = wbg_overlay::RouteHop::new(&alias, [19_u8; 32]).to_peer_spec();
        let client_dir = tmp.path().join("client");
        wbg_daemon::save_connected_relay(&client_dir, &stale_pin).unwrap();
        let mut config = fast_daemon_config(&client_dir, false);
        config.bootstrap_relays.push(address.clone());
        config.reconnect_saved_relays = true;
        let client = DaemonHandle::spawn(config).await.unwrap();
        let api = IpcTestClient::from_handle(&client);

        // A bootstrap written with the alternate spelling must wait for unlock.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(relay.overlay().bootstrap_handshakes(), 0);
        let (_, status) = api.get("/api/v1/status").await;
        assert_eq!(
            status["relay_connections"]["entries"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let select = "/api/v1/server/select";
        if !cfg!(feature = "experimental-remote") {
            let (code, refused) = api.post(select, json!({"domain":alias})).await;
            assert_eq!(code, 403);
            assert_eq!(refused["error"], "remote_transport_disabled");
        }
        let (code, refused) = api.post(select, json!({"domain":address})).await;
        assert_eq!(
            (code, refused),
            (409, json!({"error":"relay_key_mismatch"}))
        );
        assert_eq!(api.get("/api/v1/status").await.1["peer_count"], 0);
        let replacement_pin = relay.peer_spec();
        // An explicit key at an alias cannot bypass a saved pin, even
        // before creating a vault. Provision the correct pin separately.
        assert_eq!(
            api.post(select, json!({"domain":replacement_pin})).await.0,
            409
        );
        assert_eq!(wbg_daemon::load_saved_relays(&client_dir), [stale_pin]);
        client.shutdown().await;
        wbg_daemon::save_connected_relay(&client_dir, &replacement_pin).unwrap();
        let client = DaemonHandle::spawn(fast_daemon_config(&client_dir, false))
            .await
            .unwrap();
        let api = IpcTestClient::from_handle(&client);
        let (code, selected) = api.post(select, json!({"domain":replacement_pin})).await;
        assert_eq!(code, 200);
        assert_eq!(
            selected["relay_connections"]["entries"],
            json!([{
                "address": address, "role": "primary", "saved": true, "saved_spec": replacement_pin,
            }])
        );
        assert_eq!(
            wbg_daemon::load_saved_relays(&client_dir),
            [replacement_pin]
        );
        client.shutdown().await;
        relay.shutdown().await;
    }
}

#[tokio::test]
async fn mesh_discovery_respects_saved_relay_reconnect_and_vault_lock() {
    let tmp = TempDir::new().unwrap();
    let seed = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("seed"), true))
        .await
        .unwrap();
    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    let standby_spec = standby.peer_spec();
    seed.overlay().connect_relay(&standby_spec).await.unwrap();
    let standby_handshakes = standby.overlay().bootstrap_handshakes();
    let client_config = fast_daemon_config(&tmp.path().join("client"), false);
    wbg_daemon::save_connected_relay(&client_config.data_dir, &standby_spec).unwrap();
    let passphrase = "saved mesh relay fixture";
    let select = json!({"domain": seed.peer_spec()});
    let client = DaemonHandle::spawn(client_config.clone()).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({"alias": "Alice", "passphrase": passphrase})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        api.post("/api/v1/server/select", select.clone()).await.0,
        200
    );
    assert_eq!(standby.overlay().bootstrap_handshakes(), standby_handshakes);
    assert_eq!(client.overlay().relay_peers().await.len(), 1);
    client.shutdown().await;

    let mut config = client_config;
    config.reconnect_saved_relays = true;
    let client = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    assert_eq!(api.post("/api/v1/server/select", select).await.0, 200);
    let (_, locked) = api.get("/api/v1/status").await;
    assert_eq!(locked["unlocked"], false);
    assert_eq!(locked["relay_addr"], seed.listen_addr_string());
    assert_eq!(standby.overlay().bootstrap_handshakes(), standby_handshakes);
    assert_eq!(client.overlay().relay_peers().await.len(), 1);

    assert_eq!(
        api.post("/api/v1/account/unlock", json!({"passphrase": passphrase}))
            .await
            .0,
        200
    );
    wait_until(Duration::from_secs(3), || async {
        client
            .overlay()
            .relay_peers()
            .await
            .iter()
            .any(|peer| peer.addr == standby.listen_addr_string())
    })
    .await;
    assert!(standby.overlay().bootstrap_handshakes() > standby_handshakes);
    client.shutdown().await;
    standby.shutdown().await;
    seed.shutdown().await;
}

#[tokio::test]
async fn locking_during_saved_relay_handshake_refuses_the_negotiated_tunnel() {
    let tmp = TempDir::new().unwrap();
    let client_config = fast_daemon_config(&tmp.path().join("client"), false);
    let client = DaemonHandle::spawn(client_config.clone()).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    let passphrase = "saved relay pending handshake fixture";
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({"alias": "Alice", "passphrase": passphrase})
        )
        .await
        .0,
        200
    );
    client.shutdown().await;

    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let actual_addr = relay.listen_addr_string();
    let relay_spec = relay.peer_spec();
    let (_, pin) = relay_spec.split_once('#').unwrap();
    wbg_daemon::save_connected_relay(
        &client_config.data_dir,
        &format!("{}#{pin}", proxy.local_addr().unwrap()),
    )
    .unwrap();
    let (accepted, did_accept) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let delay = tokio::spawn(async move {
        let (mut incoming, _) = proxy.accept().await.unwrap();
        accepted.send(()).unwrap();
        released.await.unwrap();
        let mut backend = TcpStream::connect(actual_addr).await.unwrap();
        tokio::io::copy_bidirectional(&mut incoming, &mut backend)
            .await
            .unwrap();
    });
    let mut config = client_config;
    config.reconnect_saved_relays = true;
    let client = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    assert_eq!(
        api.post("/api/v1/account/unlock", json!({"passphrase": passphrase}))
            .await
            .0,
        200
    );
    tokio::time::timeout(Duration::from_secs(3), did_accept)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), delay)
        .await
        .expect("a relay negotiated by the old session must close")
        .unwrap();
    assert_eq!(relay.overlay().bootstrap_handshakes(), 1);
    assert!(client.overlay().relay_peers().await.is_empty());
    assert!(client.overlay().peers().await.is_empty());
    client.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn saved_relay_reconnects_after_restart_and_unlock() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let node_dir = tmp.path().join("client");
    let mut config = fast_daemon_config(&node_dir, false);
    config.reconnect_saved_relays = true;
    let client = DaemonHandle::spawn(config.clone()).await.unwrap();
    let first_api = IpcTestClient::from_handle(&client);
    let (status, account) = first_api
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Alice", "passphrase": "alice-test-passphrase" }),
        )
        .await;
    assert_eq!(status, 200);
    let scope = account["media_preference_scope"].as_str().unwrap();
    let device = account["local_device_id"].as_str().unwrap();
    assert_eq!(hex::decode(device).unwrap().len(), 32);
    assert_eq!(
        first_api.get("/api/v1/status").await.1["account"]["local_device_id"],
        device
    );
    assert_eq!(scope.len(), 32);
    assert!(
        scope
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(
        first_api.get("/api/v1/status").await.1["account"]["media_preference_scope"],
        scope
    );
    let relay_addr = relay.listen_addr_string();
    let pinned = relay.peer_spec();
    let (status, _) = first_api
        .post(
            "/api/v1/peers/connect",
            json!({ "addr": pinned, "relay": true }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(wbg_daemon::load_saved_relays(&node_dir), [pinned.clone()]);
    client.shutdown().await;

    // A bootstrap using the same unpinned address cannot bypass the saved key.
    config.bootstrap_relays.push(relay_addr.clone());
    let restarted = DaemonHandle::spawn(config.clone()).await.unwrap();
    let api = IpcTestClient::from_handle(&restarted);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let (_, locked) = api.get("/api/v1/status").await;
    assert_eq!(locked["unlocked"], false);
    assert_eq!(locked["peer_count"], 0);
    assert!(locked["account"].is_null());
    assert!(!locked.to_string().contains(scope));
    assert!(!locked.to_string().contains(device));

    let (status, unlocked) = api
        .post(
            "/api/v1/account/unlock",
            json!({ "passphrase": "alice-test-passphrase" }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(unlocked["account_id"], account["account_id"]);
    assert_eq!(unlocked["media_preference_scope"], scope);
    assert_eq!(unlocked["local_device_id"], device);
    assert_eq!(unlocked["identity_pk"], account["identity_pk"]);
    wait_until(Duration::from_secs(3), || async {
        let (_, status) = api.get("/api/v1/status").await;
        status["peer_count"] == 1 && status["relay_addr"] == relay_addr
    })
    .await;
    let hops = restarted.overlay().relay_peers().await;
    assert_eq!(hops.len(), 1);
    assert!(matches!(
        restarted
            .overlay()
            .call_direct(&hops[0], AppCall::Ping { nonce: 42 })
            .await
            .unwrap(),
        AppReply::Pong {
            nonce: 42,
            relay_capable: true
        }
    ));

    assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);
    let (publication_started, hold_publication) = hold_dht_registration(&relay).await;
    let (status, reopened) = tokio::time::timeout(
        Duration::from_secs(2),
        api.post(
            "/api/v1/account/unlock",
            json!({"passphrase": "alice-test-passphrase"}),
        ),
    )
    .await
    .expect("the local unlock must finish while the relay is stalled");
    assert_eq!(status, 200);
    assert_eq!(reopened["account_id"], account["account_id"]);
    tokio::time::timeout(Duration::from_secs(2), publication_started.notified())
        .await
        .expect("directory publication starts in the background");
    let (status, contacts) = api.get("/api/v1/contacts").await;
    assert_eq!(status, 200);
    assert_eq!(contacts["contacts"], json!([]));
    hold_publication.close();

    restarted.shutdown().await;
    relay.shutdown().await;

    let mut replacement_config = fast_daemon_config(&tmp.path().join("replacement"), true);
    replacement_config.listen_addr = relay_addr.parse().unwrap();
    let replacement = DaemonHandle::spawn(replacement_config.clone())
        .await
        .unwrap();
    assert_ne!(replacement.peer_spec(), pinned);
    config.bootstrap_relays.push(replacement.peer_spec());
    let client = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(replacement.overlay().bootstrap_handshakes(), 0);
    assert_eq!(
        api.post(
            "/api/v1/account/unlock",
            json!({ "passphrase": "alice-test-passphrase" })
        )
        .await
        .0,
        200
    );
    for (path, body) in [
        (
            "/api/v1/peers/connect",
            json!({ "addr": pinned, "relay": true }),
        ),
        (
            "/api/v1/peers/connect",
            json!({ "addr": relay_addr, "relay": true }),
        ),
        ("/api/v1/server/select", json!({ "domain": relay_addr })),
        (
            "/api/v1/contacts/resolve",
            json!({ "address": format!("bob@{}", replacement.peer_spec()) }),
        ),
    ] {
        assert_eq!(
            api.post(path, body).await,
            (409, json!({ "error": "relay_key_mismatch" }))
        );
    }
    assert_eq!(api.get("/api/v1/status").await.1["peer_count"], 0);
    assert_eq!(wbg_daemon::load_saved_relays(&node_dir), [pinned.clone()]);

    let seed = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("seed"), true))
        .await
        .unwrap();
    replacement
        .overlay()
        .connect_peer(&seed.peer_spec())
        .await
        .unwrap();
    assert_eq!(
        api.post(
            "/api/v1/peers/connect",
            json!({ "addr": seed.peer_spec(), "relay": true }),
        )
        .await
        .0,
        200
    );
    assert_eq!(
        api.get("/api/v1/status").await.1["peers"],
        json!([seed.listen_addr_string()])
    );
    assert_eq!(
        wbg_daemon::load_saved_relays(&node_dir),
        [seed.peer_spec(), pinned.clone()]
    );

    let change = json!({"peer_spec": pinned, "replacement_spec": replacement.peer_spec()});
    assert_eq!(
        api.post("/api/v1/peers/replace", change.clone()).await.0,
        403
    );
    assert_eq!(
        api.post(
            "/api/v1/peers/connect",
            json!({"addr": replacement.peer_spec(), "relay": true})
        )
        .await
        .0,
        409
    );
    // Withdraw the bootstrap configuration before changing the client approval.
    client.shutdown().await;
    let client = DaemonHandle::spawn(fast_daemon_config(&node_dir, false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&client);
    assert_eq!(
        api.post(
            "/api/v1/account/unlock",
            json!({"passphrase":"alice-test-passphrase"})
        )
        .await
        .0,
        200
    );
    assert_eq!(api.post("/api/v1/peers/replace", change).await.0, 200);
    assert_eq!(
        api.post(
            "/api/v1/peers/connect",
            json!({ "addr": replacement.peer_spec(), "relay": true })
        )
        .await
        .0,
        200
    );
    assert_eq!(
        wbg_daemon::load_saved_relays(&node_dir),
        [replacement.peer_spec(), seed.peer_spec()]
    );
    let replacement_pin = replacement.peer_spec();
    client.shutdown().await;
    replacement.shutdown().await;
    seed.shutdown().await;

    // Neither role can take over the other profile's directory.
    assert!(matches!(
        DaemonHandle::spawn(fast_daemon_config(&node_dir, true)).await,
        Err(DaemonError::ProfileRoleConflict)
    ));
    replacement_config.relay_enabled = false;
    assert!(matches!(
        DaemonHandle::spawn(replacement_config.clone()).await,
        Err(DaemonError::ProfileRoleConflict)
    ));
    // Simulate the operator turning forwarding off with the same endpoint and key.
    let secret = zeroize::Zeroizing::new(
        std::fs::read(replacement_config.data_dir.join(HOP_KEY_FILENAME))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let ordinary_peer = wbg_overlay::OverlayNode::bind(wbg_overlay::OverlayConfig {
        listen_addr: replacement_config.listen_addr,
        hop_keypair: Some(HopKeyPair::from_secret_bytes(*secret)),
        loopback_only: true,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(ordinary_peer.peer_spec(), replacement_pin);
    let client = DaemonHandle::spawn(fast_daemon_config(&node_dir, false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&client);
    assert_eq!(
        api.post("/api/v1/server/select", json!({ "domain": relay_addr }))
            .await,
        (403, json!({ "error": "relay_not_router" }))
    );
    assert_eq!(api.get("/api/v1/status").await.1["peer_count"], 0);
    assert_eq!(wbg_daemon::load_saved_relays(&node_dir)[0], replacement_pin);
    client.shutdown().await;
    ordinary_peer.shutdown();
}

#[tokio::test]
async fn relay_tunnel_loss_switches_routes_while_directory_publication_is_stalled() {
    let tmp = TempDir::new().unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    let node_dir = tmp.path().join("client");
    let client = DaemonHandle::spawn(fast_daemon_config(&node_dir, false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&client);
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({ "alias": "Alice", "passphrase": "relay-failover-test" }),
        )
        .await
        .0,
        200
    );
    let mut events = api.subscribe_ndjson().await;
    client
        .overlay()
        .connect_relay(&primary.peer_spec())
        .await
        .unwrap();
    let primary_addr = primary.listen_addr_string();
    recv_matching_event(&mut events, Duration::from_secs(3), |event| {
        event["event"] == "peer_status" && event["data"]["relay_addr"] == primary_addr
    })
    .await;

    let (publication_started, hold_publication) = hold_dht_registration(&standby).await;
    client
        .overlay()
        .connect_relay(&standby.peer_spec())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), publication_started.notified())
        .await
        .expect("the standby is holding directory publication");
    let standby_addr = standby.listen_addr_string();
    let (_, before) = api.get("/api/v1/status").await;
    assert_eq!(
        before["relay_connections"]["entries"],
        json!([
            {"address": primary_addr, "role": "primary", "saved": false, "save_spec": primary.peer_spec()},
            {"address": standby_addr, "role": "standby", "saved": false, "save_spec": standby.peer_spec(),
                "prefer_spec": standby.peer_spec()}
        ])
    );
    primary.shutdown().await;
    let status = recv_matching_event(&mut events, Duration::from_secs(1), |event| {
        event["event"] == "peer_status" && event["data"]["relay_addr"] == standby_addr
    })
    .await;
    assert_eq!(status["data"]["peers"], json!([standby_addr]));
    assert_eq!(
        status["data"]["relay_connections"],
        json!({
            "reconnect_saved_after_unlock": false,
            "discovery_enabled": true,
            "media_denied_specs": [],
            "restore_targets": [standby.peer_spec()],
            "entries": [
                {"address": standby_addr, "role": "primary", "saved": false, "save_spec": standby.peer_spec()},
                {"address": primary_addr, "role": "unavailable", "saved": false}
            ]
        })
    );
    let vault = VaultDb::open_existing(&node_dir, b"relay-failover-test").unwrap();
    let account = vault.get_local_account().unwrap().unwrap();
    let route = wbg_overlay::PrivateRoute::from_bytes(&account.route_secret_blob).unwrap();
    assert_eq!(route.hops[0].addr, standby_addr);

    hold_publication.close();
    client.shutdown().await;
    standby.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn router_activity_counts_existing_tunnels_and_tracks_reconnects() {
    use wbg_overlay::{AppMessage, OverlayNode, PrivateRoute, RouteHop, format_tunnel_addr};

    let tmp = TempDir::new().unwrap();
    let hub_dir = tmp.path().join("hub");
    let mut config = fast_daemon_config(&hub_dir, true);
    let hub = DaemonHandle::spawn(config.clone()).await.unwrap();
    config.listen_addr = hub.listen_addr();
    let leaf = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("leaf"), true))
        .await
        .unwrap();
    let client = OverlayNode::bind_loopback(false).await.unwrap();
    let hub_api = IpcTestClient::from_handle(&hub);
    let leaf_api = IpcTestClient::from_handle(&leaf);
    let links = "/api/v1/host/router-links";
    assert!(hub_api.get(links).await.1["activity"]["last_inbound_bind_seconds_ago"].is_null());
    leaf.overlay()
        .connect_relay(&hub.peer_spec())
        .await
        .unwrap();
    hub.overlay()
        .connect_relay(&leaf.peer_spec())
        .await
        .unwrap();
    client.connect_relay(&hub.peer_spec()).await.unwrap();

    // The first CLI query sees two peers, despite three live tunnels. Probes
    // don't count as traffic, and the client never appears in the router list.
    let output = run_wbg_cli_with_stdin(
        env!("CARGO_BIN_EXE_wbg"),
        &hub_dir,
        &["router", "links"],
        b"",
    );
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("0 active, 2 idle"));
    assert!(text.contains("Public reachability is untested"));
    assert!(!text.contains(&client.listen_addr_string()));
    let initial = hub_api.get(links).await.1;
    let activity = &initial["activity"];
    assert_eq!(activity["inbound_tunnels"], 2);
    assert!(activity["uptime_seconds"].is_u64());
    assert!(activity["last_inbound_bind_seconds_ago"].is_u64());
    assert!(activity["last_outbound_bind_seconds_ago"].is_u64());
    assert!(activity["last_tunnel_write_seconds_ago"].is_null());

    let key = client.hop_public_key();
    let route = PrivateRoute::with_relays(
        vec![hub.overlay().local_route_hop()],
        RouteHop::new(format_tunnel_addr(&key), key),
    )
    .unwrap();
    leaf.overlay()
        .send_message_route(
            None,
            &route,
            AppMessage::DmRatchetFrame {
                sender_id: [1; 32],
                recipient_id: [2; 32],
                msg_id: "telemetry".into(),
                payload: vec![3],
            },
        )
        .await
        .unwrap();
    wait_until(Duration::from_secs(2), || async {
        let status = hub_api.get(links).await.1;
        let activity = &status["activity"];
        activity["active_peers"] == 1
            && activity["idle_peers"] == 1
            && activity["last_tunnel_write_seconds_ago"].is_u64()
    })
    .await;
    client.shutdown();
    hub.shutdown().await;
    wait_until(Duration::from_secs(3), || async {
        let status = leaf_api.get(links).await.1;
        let activity = &status["activity"];
        activity["inbound_tunnels"] == 0
            && activity["last_inbound_bind_seconds_ago"].is_u64()
            && activity["reconnecting_tunnels"] == 1
            && activity["reconnect_attempts_since_start"].as_u64().unwrap() > 0
    })
    .await;
    let hub = DaemonHandle::spawn(config).await.unwrap();
    wait_until(Duration::from_secs(3), || async {
        let status = leaf_api.get(links).await.1;
        status["activity"]["reconnecting_tunnels"] == 0 && status["activity"]["idle_peers"] == 1
    })
    .await;
    leaf.shutdown().await;
    hub.shutdown().await;
}

struct RunningDaemon(std::process::Child);

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// The managed upstream worker lives in wbgd. Start the real executable on
// each boot so the trial cannot accidentally repair the link by hand.
#[cfg(not(feature = "experimental-remote"))]
async fn start_leaf_router(
    dir: &Path,
    listen: SocketAddr,
    hub_pin: &str,
) -> (RunningDaemon, String) {
    let previous = read_daemon_ipc_file(dir).ok();
    let mut process = RunningDaemon(
        Command::new(env!("CARGO_BIN_EXE_wbgd"))
            .args([
                "--managed-router",
                "--relay",
                "--allow-pinned-remote-relays",
            ])
            .args(["--no-relay-discovery", "--listen-addr", &listen.to_string()])
            .args(["--bootstrap-relay", hub_pin, "--data-dir"])
            .arg(dir)
            .env_remove("NOTIFY_SOCKET")
            .env("TOKIO_WORKER_THREADS", "2")
            .spawn()
            .unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            assert!(
                process.0.try_wait().unwrap().is_none(),
                "leaf router exited"
            );
            if let Ok(ipc) = read_daemon_ipc_file(dir)
                && previous
                    .as_ref()
                    .is_none_or(|old| old.capability != ipc.capability)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("fresh router control socket");
    let api = IpcTestClient::from_data_dir(dir);
    let hub = wbg_overlay::RouteHop::from_peer_spec(hub_pin).unwrap();
    wait_until(Duration::from_secs(5), || async {
        api.get("/api/v1/status").await.1["peers"] == json!([hub.addr])
    })
    .await;
    let pin = api.get("/api/v1/status").await.1["relay_peer_spec"]
        .as_str()
        .unwrap()
        .to_owned();
    (process, pin)
}

#[cfg(not(feature = "experimental-remote"))]
fn strict_dm_config(dir: &Path) -> DaemonConfig {
    let mut cfg = fast_daemon_config(dir, false);
    cfg.allow_pinned_remote_relays = true;
    cfg.reconnect_saved_relays = true;
    cfg
}

#[cfg(not(feature = "experimental-remote"))]
async fn strict_dm_client(dir: &Path, alias: &str, pin: &str) -> (DaemonHandle, IpcTestClient) {
    std::fs::create_dir_all(dir).unwrap();
    wbg_daemon::config::write_atomic_0600(
        &dir.join("network-preferences.json"),
        br#"{"mode":"automatic","strict":true}"#,
    )
    .unwrap();
    let (daemon, api) = pinned_dm_client(dir, alias, pin).await;
    assert_eq!(api.get("/api/v1/network").await.1["active_strict"], true);
    (daemon, api)
}

#[cfg(not(feature = "experimental-remote"))]
async fn pinned_dm_client(dir: &Path, alias: &str, pin: &str) -> (DaemonHandle, IpcTestClient) {
    let daemon = DaemonHandle::spawn(strict_dm_config(dir)).await.unwrap();
    let api = IpcTestClient::from_handle(&daemon);
    assert_eq!(
        api.post("/api/v1/server/select", json!({"domain": pin}))
            .await
            .0,
        200
    );
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({"alias": alias, "passphrase": "two-router-fixture"}),
        )
        .await
        .0,
        200
    );
    assert_eq!(wbg_daemon::load_saved_relays(dir), [pin]);
    (daemon, api)
}

#[cfg(not(feature = "experimental-remote"))]
async fn unlock_existing(api: &IpcTestClient) {
    assert_eq!(
        api.post(
            "/api/v1/account/unlock",
            json!({"passphrase": "two-router-fixture"}),
        )
        .await
        .0,
        200
    );
}

#[cfg(not(feature = "experimental-remote"))]
async fn send_trial_dm(api: &IpcTestClient, scope: &str, body: &str) -> Value {
    let (code, response) = api
        .post(&format!("{scope}/send"), json!({"body": body}))
        .await;
    assert_eq!(code, 200, "send {body}");
    response["message"].clone()
}

#[cfg(not(feature = "experimental-remote"))]
async fn wait_for_trial_receipt(api: &IpcTestClient, scope: &str, sent: &Value, state: &str) {
    let path = format!("{scope}/messages");
    let id = sent["message_id"].as_str().unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let (status, page) = api.get(&path).await;
            assert_eq!(status, 200);
            if page["messages"].as_array().unwrap().iter().any(|msg| {
                msg["message_id"] == id
                    && msg["receipt_state"] == state
                    && msg["retry_pending"] != true
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(result.is_ok(), "missing {state} for {}", sent["body"]);
}

#[cfg(not(feature = "experimental-remote"))]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn router_claim_requires_both_hosts_and_survives_restart_until_revoked() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = fast_daemon_config(&tmp.path().join("router"), true);
    cfg.managed_router = true;
    cfg.automatic_relay_discovery = false;
    cfg.allow_pinned_remote_relays = true;
    let mut router = DaemonHandle::spawn(cfg.clone()).await.unwrap();
    cfg.listen_addr = router.listen_addr();
    let pin = router.peer_spec();
    let profile = tmp.path().join("alice");
    let (client, api) = strict_dm_client(&profile, "Alice", &pin).await;
    let owner = IpcTestClient::from_handle(&router);
    let host = "/api/v1/host/router-claim";
    let nodes = "/api/v1/host/nodes";
    let uploads = "/api/v1/host/relay-uploads";
    let traffic = "/api/v1/host/router-traffic";
    let share = json!({"action":"share-traffic"});
    let sharing = (200, json!({"state":"sharing","sharing_seconds_left":3600}));
    assert_eq!(owner.get(traffic).await.1["sharing_seconds_left"], 0);
    assert_eq!(owner.post(host, share.clone()).await.0, 403);
    let issue = json!({"action":"start"});
    assert_eq!(api.post(host, issue.clone()).await.0, 403);
    assert_eq!(owner.post(nodes, json!({"action":"list"})).await.0, 403);
    let ui = router
        .spawn_ui_gateway("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let cookie = pair_ui_gateway(&router, ui).await;
    assert_eq!(
        ui_gateway_request(ui, "POST", host, Some(&cookie), Some(&issue))
            .await
            .0,
        404
    );
    let (status, offer) = owner.post(host, issue.clone()).await;
    assert_eq!(status, 200);
    let link = json!({"action":"link","invitation":offer["invitation"]});
    let (status, pending) = api.post(nodes, link.clone()).await;
    assert_eq!(status, 200, "first claim request");
    let id = pending["id"].as_str().unwrap();
    let command = |action: &str| json!({"action":action,"id":id});
    let label = |text: &str| json!({"action":"label","id":id,"label":text});
    let list = json!({"action":"list"});
    assert_eq!(
        ui_gateway_request(ui, "POST", nodes, Some(&cookie), Some(&label("private")))
            .await
            .0,
        404
    );
    assert_eq!(
        api.post(nodes, label("  NAS (Étage_2).  ")).await,
        (200, json!({"id":id,"state":"labeled"}))
    );
    for bad in ["  ", "hidden\n", "a\u{202e}b", "\u{3164}", &"x".repeat(41)] {
        assert_eq!(api.post(nodes, label(bad)).await.0, 400);
    }
    assert_eq!(
        api.post(nodes, list.clone()).await.1["nodes"],
        json!([{"id":id, "state":"pending", "label":"NAS (Étage_2)."}])
    );
    assert_eq!(
        api.post(nodes, label("")).await,
        (200, json!({"id":id,"state":"cleared"}))
    );
    assert_eq!(
        api.post(nodes, list.clone()).await.1["nodes"],
        json!([{"id":id, "state":"pending"}])
    );
    let private = (200, json!({"id":id,"state":"unavailable"}));
    assert_eq!(owner.post(host, share.clone()).await.0, 403);
    assert_eq!(
        api.post(nodes, command("traffic")).await,
        (200, json!({"id":id,"state":"pending"}))
    );
    assert_eq!(
        api.post(nodes, command("pause")).await.1["state"],
        "pending"
    );
    assert_eq!(owner.get(uploads).await.1["paused"], false);
    let (other, other_api) = strict_dm_client(&tmp.path().join("other"), "Other", &pin).await;
    assert_eq!(other_api.post(nodes, link.clone()).await.0, 403);
    assert_eq!(
        owner
            .post(host, json!({"action":"approve","code":pending["code"]}))
            .await
            .0,
        200
    );
    assert_eq!(owner.post(host, issue.clone()).await.0, 409);
    assert_eq!(other_api.post(nodes, link.clone()).await.0, 403);
    assert_eq!(
        other_api.post(nodes, json!({"action":"list"})).await.1["nodes"],
        json!([])
    );
    assert_eq!(
        api.post(nodes, command("status")).await.1["state"],
        "linked"
    );
    // Linking alone gives no access to the host's history or even idle totals.
    let check_report = async |sharing: bool, file: Option<&str>| {
        let profile = profile.clone();
        let selection = file.map(|message| (id.to_owned(), message.to_owned()));
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_wbg"));
            cmd.arg("--data-dir").arg(profile).args(["nodes", "report"]);
            if let Some((router, message)) = selection {
                cmd.args([router.as_str(), "--verify-copy", &message, "0", "--consent"]);
            }
            cmd.output().unwrap()
        })
        .await
        .unwrap();
        assert_eq!(out.status.success(), sharing);
        let text = String::from_utf8(out.stdout).unwrap();
        if sharing {
            assert!(
                text.contains("Forwarded envelopes") && text.contains("Encrypted copies saved")
            );
            assert!(text.contains("do not prove delivery or earn credit"));
            assert!(!text.contains(id) && !text.contains(&pin));
            assert_eq!(text.contains("Verified retrieval"), file.is_some());
            if let Some(message) = file {
                assert!(text.contains("17 encrypted bytes") && !text.contains(message));
            }
        } else {
            assert!(text.is_empty());
            assert!(String::from_utf8_lossy(&out.stderr).contains("wbg router traffic share"));
        }
    };
    assert_eq!(api.post(nodes, command("traffic")).await, private);
    check_report(false, None).await;
    assert_eq!(owner.post(host, share.clone()).await, sharing);
    check_report(true, None).await;
    let left = owner.get(traffic).await.1["sharing_seconds_left"]
        .as_u64()
        .unwrap();
    assert!((1..=3600).contains(&left));
    let (status, report) = api.post(nodes, command("traffic")).await;
    assert_eq!(status, 200);
    assert_eq!(
        report,
        json!({
            "id":id, "state":"linked", "verified_for_credit":false,
            "elapsed_seconds":report["elapsed_seconds"].as_u64().unwrap(),
            "traffic":{
                "forwarded":0, "forwarded_bytes":0, "mailbox_collected":0,
                "replicas_stored":0, "replica_bytes_stored":0,
                "replica_chunks_read":0, "replica_bytes_read":0,
            },
        })
    );
    // The sender and a spare router have this file. Neither can satisfy
    // a check of the linked router, which has paused new copies.
    let (_, invite) = other_api.post("/api/v1/invites/create", json!({})).await;
    let (code, contact) = api
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code":invite["invite_code"]}),
        )
        .await;
    assert_eq!(code, 200);
    other.shutdown().await;
    let spare = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("spare"), true))
        .await
        .unwrap();
    let spare_api = IpcTestClient::from_handle(&spare);
    let spare_pin = json!({"peer_spec":spare.peer_spec()});
    assert_eq!(
        api.post("/api/v1/peers/add-relay", spare_pin.clone())
            .await
            .0,
        200
    );
    assert_eq!(owner.post(uploads, json!({"paused":true})).await.0, 200);
    let (_, upload) = api
        .post(
            "/api/v1/media/upload",
            json!({"filename":"one.bin","mime":"application/octet-stream","data_b64":"AQ=="}),
        )
        .await;
    assert_eq!(upload["replicas_stored"], 1);
    assert_eq!(
        spare_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        17
    );
    let send = format!(
        "/api/v1/dms/{}/send",
        pct_seg(contact["contact_id"].as_str().unwrap())
    );
    let (code, sent) = api
        .post(
            &send,
            json!({"body":"One byte","attachments":[upload["attachment"]]}),
        )
        .await;
    assert_eq!(code, 200);
    let msg = sent["message"]["message_id"].as_str().unwrap();
    let verify = |consent: bool| {
        json!({
            "action": "verify-copy", "id": id, "message_id": msg,
            "attachment_index": 0, "user_consented": consent,
        })
    };
    assert_eq!(api.post(nodes, verify(false)).await.0, 403);
    assert_eq!(api.post(nodes, verify(true)).await.0, 404);
    assert_eq!(owner.post(uploads, json!({"paused":false})).await.0, 200);
    let attachment = format!("/api/v1/messages/{}/attachments/0", pct_seg(msg));
    let (_, copied) = api
        .post(
            &format!("{attachment}/restore-relay-copy-to"),
            json!({"relay_spec":pin,"user_consented":true}),
        )
        .await;
    assert_eq!(copied["replicas_stored"], 1);
    assert_eq!(
        api.post(&format!("{attachment}/remove-local"), json!({}))
            .await
            .1["removed_chunks"],
        1
    );
    check_report(true, Some(msg)).await;
    assert_eq!(
        api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        0
    );
    let reads = async || owner.get(traffic).await.1["since_start"]["replica_chunks_read"].clone();
    assert_eq!(reads().await, 1);
    assert_eq!(
        owner.post(host, json!({"action":"stop-sharing"})).await,
        (200, json!({"state":"private","sharing_seconds_left":0}))
    );
    assert_eq!(api.post(nodes, command("traffic")).await, private);
    check_report(false, None).await;
    check_report(false, Some(msg)).await;
    assert_eq!(reads().await, 1);
    assert_eq!(api.post("/api/v1/peers/forget", spare_pin).await.0, 200);
    spare.shutdown().await;
    assert_eq!(owner.post(host, share.clone()).await, sharing);
    assert_eq!(
        api.post(nodes, command("pause")).await.1["uploads_paused"],
        true
    );
    assert_eq!(owner.get(uploads).await.1["paused"], true);
    // This is an account-local edit. The router can be completely offline.
    router.shutdown().await;
    assert_eq!(api.post(nodes, label("Spare-1")).await.0, 200);
    assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);
    assert_eq!(api.post(nodes, label("locked")).await.0, 403);
    assert_eq!(api.post(nodes, command("resume")).await.0, 403);
    assert_eq!(api.post(nodes, command("traffic")).await.0, 403);
    assert_eq!(api.post(nodes, verify(true)).await.0, 403);
    client.shutdown().await;

    let router = DaemonHandle::spawn(cfg).await.unwrap();
    assert_eq!(router.peer_spec(), pin);
    let owner = IpcTestClient::from_handle(&router);
    assert_eq!(owner.post(host, issue.clone()).await.0, 409);
    assert_eq!(owner.get(uploads).await.1["paused"], true);
    assert_eq!(owner.get(traffic).await.1["sharing_seconds_left"], 0);
    let client = DaemonHandle::spawn(strict_dm_config(&profile))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&client);
    unlock_existing(&api).await;
    assert_eq!(
        api.post(nodes, list.clone()).await.1["nodes"],
        json!([{"id":id,"state":"linked","label":"Spare-1"}])
    );
    let hop = router.overlay().local_route_hop();
    tokio::time::timeout(Duration::from_secs(4), async {
        while !client.overlay().has_live_relay_tunnel(&hop).await {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("saved router pin reconnects");
    assert_eq!(api.post(nodes, command("traffic")).await, private);
    assert_eq!(
        api.post(nodes, command("resume")).await.1["uploads_paused"],
        false
    );
    assert_eq!(owner.post(uploads, json!({"paused":true})).await.0, 200);
    assert_eq!(
        api.post(nodes, command("resume")).await.1["uploads_paused"],
        true
    );
    assert_eq!(owner.post(host, share.clone()).await, sharing);
    assert_eq!(
        api.post(nodes, command("unlink")).await.1["state"],
        "unlinked"
    );
    assert_eq!(owner.get(traffic).await.1["sharing_seconds_left"], 0);
    assert_eq!(owner.get(uploads).await.1["paused"], true);
    assert_eq!(api.post(nodes, link).await.0, 403);
    assert_eq!(api.post(nodes, label("stale")).await.0, 404);
    let offer = owner.post(host, issue).await.1;
    let pending = api
        .post(
            nodes,
            json!({"action":"link","invitation":offer["invitation"]}),
        )
        .await
        .1;
    // A fresh controller for the same router must not inherit its former label.
    assert_eq!(
        api.post(nodes, list.clone()).await.1["nodes"],
        json!([{"id":id,"state":"pending"}])
    );
    assert_eq!(
        owner
            .post(host, json!({"action":"approve","code":pending["code"]}))
            .await
            .0,
        200
    );
    assert_eq!(
        api.post(nodes, command("status")).await.1["state"],
        "linked"
    );
    assert_eq!(api.post(nodes, command("traffic")).await, private);
    assert_eq!(owner.post(host, share).await, sharing);
    assert_eq!(owner.post(host, json!({"action":"revoke"})).await.0, 200);
    assert_eq!(owner.get(traffic).await.1["sharing_seconds_left"], 0);
    assert_eq!(api.post(nodes, command("traffic")).await, private);
    assert_eq!(
        api.post(nodes, command("resume")).await.1["state"],
        "unavailable"
    );
    assert_eq!(api.post(nodes, label("Revoked")).await.0, 200);
    assert_eq!(
        api.post(nodes, command("forget")).await.1["state"],
        "forgotten"
    );
    assert_eq!(api.post(nodes, list).await.1["nodes"], json!([]));
    assert_eq!(router.peer_spec(), pin);
    client.shutdown().await;
    router.shutdown().await;
}

#[cfg(not(feature = "experimental-remote"))]
async fn verified_trial_paths(a: &IpcTestClient, b: &IpcTestClient) -> [String; 2] {
    let (_, invite) = a.post("/api/v1/invites/create", json!({})).await;
    let (code, contact) = b
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code": invite["invite_code"]}),
        )
        .await;
    assert_eq!(code, 200);
    wait_until(Duration::from_secs(4), || async {
        a.get("/api/v1/contacts").await.1["contacts"]
            .as_array()
            .is_some_and(|list| !list.is_empty())
    })
    .await;
    let contacts = a.get("/api/v1/contacts").await.1;
    let bob_id = contacts["contacts"][0]["contact_id"].as_str().unwrap();
    let alice_id = contact["contact_id"].as_str().unwrap();
    for (api, id) in [(a, bob_id), (b, alice_id)] {
        assert_eq!(
            api.post(
                "/api/v1/contacts/verify",
                json!({"contact_id": id, "safety_code": contact["safety_code"]})
            )
            .await
            .0,
            200
        );
    }
    [bob_id, alice_id].map(|id| format!("/api/v1/dms/{}", pct_seg(id)))
}

#[cfg(not(feature = "experimental-remote"))]
#[tokio::test]
async fn strict_shared_router_diagnosis_requires_an_actual_pending_dm() {
    let tmp = TempDir::new().unwrap();
    let hub = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("hub"), true))
        .await
        .unwrap();
    let pin = hub.peer_spec();
    let (alice, a) = strict_dm_client(&tmp.path().join("alice"), "Alice", &pin).await;
    let (bob, b) = strict_dm_client(&tmp.path().join("bob"), "Bob", &pin).await;
    let [path, return_path] = verified_trial_paths(&a, &b).await;
    let diag = async || a.get("/api/v1/network").await.1["diagnostics"].clone();
    // The invitation and its handshake alone must not trigger a DM warning.
    assert_eq!(diag().await["last_shared_router_hold_ms"], Value::Null);
    let held = send_trial_dm(&a, &path, "Hold without falling back").await;
    assert_eq!(held["receipt_state"], "QueuedLocal");
    let snapshot = diag().await;
    assert!(snapshot["last_shared_router_hold_ms"].as_u64().is_some());
    assert_eq!(snapshot["pending_dms"], 1);
    assert_eq!(snapshot["waiting_for_receipt"], 0);
    assert_eq!(snapshot["last_failure"], Value::Null);
    assert_eq!(
        b.get(&format!("{return_path}/messages")).await.1["messages"],
        json!([])
    );
    let ingress = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("ingress"), true))
        .await
        .unwrap();
    ingress.overlay().connect_relay(&pin).await.unwrap();
    for api in [&b, &a] {
        let extra = json!({"peer_spec": ingress.peer_spec()});
        assert_eq!(api.post("/api/v1/peers/add-relay", extra).await.0, 200);
    }
    wait_for_trial_receipt(&a, &path, &held, "DeliveredToRecipient").await;
    for api in [&a, &b] {
        assert_eq!(api.get("/api/v1/network").await.1["active_strict"], true);
    }
    assert_eq!(diag().await["pending_dms"], 0);
    alice.shutdown().await;
    bob.shutdown().await;
    ingress.shutdown().await;
    hub.shutdown().await;
}

#[cfg(not(feature = "experimental-remote"))]
#[tokio::test]
async fn shared_routers_deliver_once_after_primary_loss_and_total_outage() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = fast_daemon_config(&tmp.path().join("primary"), true);
    let primary = DaemonHandle::spawn(cfg.clone()).await.unwrap();
    cfg.listen_addr = primary.listen_addr();
    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    let pin = primary.peer_spec();
    let (alice, a) = pinned_dm_client(&tmp.path().join("alice"), "Alice", &pin).await;
    let (bob, b) = pinned_dm_client(&tmp.path().join("bob"), "Bob", &pin).await;
    for (client, api) in [(&alice, &a), (&bob, &b)] {
        let extra = json!({"peer_spec": standby.peer_spec()});
        assert_eq!(api.post("/api/v1/peers/add-relay", extra).await.0, 200);
        assert_eq!(client.overlay().relay_peers().await.len(), 2);
        assert_eq!(api.get("/api/v1/network").await.1["active_strict"], false);
    }
    // Both desktops have both pins. Neither router has a link to the other.
    assert!(primary.overlay().relay_peers().await.is_empty());
    assert!(standby.overlay().relay_peers().await.is_empty());
    let [ab, ba] = verified_trial_paths(&a, &b).await;
    let exchange = async |label: &str| {
        let sent = send_trial_dm(&a, &ab, &format!("Alice {label}")).await;
        wait_for_trial_receipt(&a, &ab, &sent, "DeliveredToRecipient").await;
        let reply = send_trial_dm(&b, &ba, &format!("Bob {label}")).await;
        wait_for_trial_receipt(&b, &ba, &reply, "DeliveredToRecipient").await;
    };
    exchange("both up").await;
    primary.shutdown().await;
    wait_until(Duration::from_secs(4), || async {
        alice.overlay().relay_peers().await.len() == 1
            && bob.overlay().relay_peers().await.len() == 1
    })
    .await;
    exchange("standby only").await;
    standby.shutdown().await;
    wait_until(Duration::from_secs(4), || async {
        alice.overlay().relay_peers().await.is_empty()
            && bob.overlay().relay_peers().await.is_empty()
    })
    .await;
    let queued = send_trial_dm(&a, &ab, "both down").await;
    assert_eq!(queued["receipt_state"], "QueuedLocal");
    let restored = DaemonHandle::spawn(cfg).await.unwrap();
    assert_eq!(restored.peer_spec(), pin);
    wait_for_trial_receipt(&a, &ab, &queued, "DeliveredToRecipient").await;
    for (api, path) in [(&a, &ab), (&b, &ba)] {
        let (_, page) = api.get(&format!("{path}/messages")).await;
        let messages = page["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 5);
        for body in [
            "Alice both up",
            "Bob both up",
            "Alice standby only",
            "Bob standby only",
            "both down",
        ] {
            assert!(messages.iter().any(|msg| msg["body"] == body), "{body}");
        }
    }
    alice.shutdown().await;
    bob.shutdown().await;
    restored.shutdown().await;
}

#[cfg(not(feature = "experimental-remote"))]
#[tokio::test]
async fn shared_routers_retry_after_silent_primary_loss() {
    let tmp = TempDir::new().unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop = wbg_overlay::RouteHop::new(
        listener.local_addr().unwrap().to_string(),
        primary.overlay().hop_public_key(),
    );
    let backend = primary.listen_addr();
    let (cut, blocked) = watch::channel(false);
    let losses = Arc::new(AtomicUsize::new(0));
    let discarded = Arc::clone(&losses);
    let proxy = tokio::spawn(async move {
        let mut pipes = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                incoming = listener.accept() => {
                    let (mut stream, _) = incoming.unwrap();
                    let drop_frame = *blocked.borrow();
                    let discarded = Arc::clone(&discarded);
                    pipes.spawn(async move {
                        if drop_frame {
                            // Read the complete frame so the write succeeds. Leave existing
                            // tunnels open, but send no reply and never pass the frame to A.
                            if let Ok(len) = stream.read_u32().await {
                                let mut frame = stream.take(u64::from(len));
                                let _ = tokio::io::copy(&mut frame, &mut tokio::io::sink()).await;
                                // The direct directory lookup fits in the smallest bucket.
                                // An envelope wrapping the recipient's frame cannot.
                                if frame.limit() == 0 && len as usize > wbg_overlay::ENVELOPE_BUCKETS[0] {
                                    discarded.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        } else if let Ok(mut relay) = TcpStream::connect(backend).await {
                            let _ = tokio::io::copy_bidirectional(&mut stream, &mut relay).await;
                        }
                    });
                }
                _ = pipes.join_next(), if !pipes.is_empty() => {}
            }
        }
    });
    let pin = hop.to_peer_spec();
    let (alice, a) = pinned_dm_client(&tmp.path().join("alice"), "Alice", &pin).await;
    let (bob, b) = pinned_dm_client(&tmp.path().join("bob"), "Bob", &pin).await;
    for api in [&a, &b] {
        let extra = json!({"peer_spec": standby.peer_spec()});
        assert_eq!(api.post("/api/v1/peers/add-relay", extra).await.0, 200);
    }
    let [ab, ba] = verified_trial_paths(&a, &b).await;
    let forwarded = standby.overlay().relayed_envelopes();
    cut.send(true).unwrap();
    let sent = send_trial_dm(&a, &ab, "A loses the write").await;
    assert_eq!(sent["receipt_state"], "AcceptedByCarrier");
    assert_eq!(sent["retry_pending"], true);
    assert_eq!(
        b.get(&format!("{ba}/messages")).await.1["messages"],
        json!([])
    );
    wait_for_trial_receipt(&a, &ab, &sent, "DeliveredToRecipient").await;
    assert!(standby.overlay().relayed_envelopes() > forwarded);
    // No DM is pending now. Isolate Bob's read receipt while A still drops traffic.
    let before = losses.load(Ordering::Relaxed);
    let forwarded = standby.overlay().relayed_envelopes();
    let read = json!({"message_id": sent["message_id"]});
    assert_eq!(b.post(&format!("{ba}/read"), read).await.0, 200);
    wait_for_trial_receipt(&a, &ab, &sent, "ReadByRecipient").await;
    assert!(losses.load(Ordering::Relaxed) > before);
    assert!(standby.overlay().relayed_envelopes() > forwarded);
    for client in [&alice, &bob] {
        assert!(client.overlay().has_live_relay_tunnel(&hop).await);
    }
    let (_, history) = b.get(&format!("{ba}/messages")).await;
    let messages = history["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["message_id"], sent["message_id"]);
    alice.shutdown().await;
    bob.shutdown().await;
    proxy.abort();
    primary.shutdown().await;
    standby.shutdown().await;
}

#[cfg(not(feature = "experimental-remote"))]
#[tokio::test]
async fn shared_routers_retry_a_stored_dm_when_only_the_recipient_moves() {
    offline_dm_copies(false).await;
}

#[cfg(not(feature = "experimental-remote"))]
#[tokio::test]
async fn three_then_four_routers_check_both_ingresses_before_direct_fallback() {
    let tmp = TempDir::new().unwrap();
    let router = async |name: &str| {
        DaemonHandle::spawn(fast_daemon_config(&tmp.path().join(name), true))
            .await
            .unwrap()
    };
    let primary = router("A").await;
    let standby = router("B").await;
    let ingress = router("C").await;
    let pin = primary.peer_spec();
    let (alice, a) = pinned_dm_client(&tmp.path().join("alice"), "Alice", &pin).await;
    let (bob, b) = pinned_dm_client(&tmp.path().join("bob"), "Bob", &pin).await;
    for (api, node) in [(&a, &standby), (&b, &standby), (&a, &ingress)] {
        let extra = json!({"peer_spec": node.peer_spec()});
        assert_eq!(api.post("/api/v1/peers/add-relay", extra).await.0, 200);
    }
    let [ab, _] = verified_trial_paths(&a, &b).await;
    // Only C can forward to B. Both primary routes still point to A.
    ingress
        .overlay()
        .connect_relay(&standby.peer_spec())
        .await
        .unwrap();
    let prior = ingress.overlay().router_traffic().forwarded;
    let sent = send_trial_dm(&a, &ab, "Use C to reach B").await;
    assert_eq!(ingress.overlay().router_traffic().forwarded, prior + 1);
    wait_for_trial_receipt(&a, &ab, &sent, "DeliveredToRecipient").await;

    // C still has a tunnel to B but now reports NoRoute. Only D can forward.
    let other = router("D").await;
    let extra = json!({"peer_spec": other.peer_spec()});
    assert_eq!(a.post("/api/v1/peers/add-relay", extra).await.0, 200);
    other
        .overlay()
        .connect_relay(&standby.peer_spec())
        .await
        .unwrap();
    ingress.overlay().set_router_draining(true);
    let c = ingress.overlay().local_route_hop();
    let exit = standby.overlay().local_route_hop();
    assert!(ingress.overlay().has_live_relay_tunnel(&exit).await);
    assert!(!alice.overlay().relay_can_forward(&c, &exit).await);
    let prior = other.overlay().router_traffic().forwarded;
    let sent = send_trial_dm(&a, &ab, "Use D to reach B").await;
    assert_eq!(other.overlay().router_traffic().forwarded, prior + 1);
    wait_for_trial_receipt(&a, &ab, &sent, "DeliveredToRecipient").await;
    assert!(alice.overlay().has_live_relay_tunnel(&c).await);
    for node in [alice, bob, ingress, other, primary, standby] {
        node.shutdown().await;
    }
}

#[cfg(not(feature = "experimental-remote"))]
#[tokio::test]
async fn four_routers_use_separate_paths_to_the_two_mailboxes() {
    offline_dm_copies(true).await;
}

#[cfg(not(feature = "experimental-remote"))]
async fn offline_dm_copies(two_hops: bool) {
    let tmp = TempDir::new().unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    let pin = primary.peer_spec();
    let bob_dir = tmp.path().join("bob");
    let (alice, a) = pinned_dm_client(&tmp.path().join("alice"), "Alice", &pin).await;
    let (bob, b) = pinned_dm_client(&bob_dir, "Bob", &pin).await;
    for api in [&a, &b] {
        let extra = json!({"peer_spec": standby.peer_spec()});
        assert_eq!(api.post("/api/v1/peers/add-relay", extra).await.0, 200);
    }
    // Either ingress can reach either mailbox, so using both is a routing choice.
    let mut ingress = Vec::new();
    if two_hops {
        for name in ["C", "D"] {
            let node = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join(name), true))
                .await
                .unwrap();
            for exit in [&primary, &standby] {
                node.overlay()
                    .connect_relay(&exit.peer_spec())
                    .await
                    .unwrap();
            }
            let extra = json!({"peer_spec": node.peer_spec()});
            assert_eq!(a.post("/api/v1/peers/add-relay", extra).await.0, 200);
            ingress.push(node);
        }
    }
    let [ab, ba] = verified_trial_paths(&a, &b).await;
    // Forgetting the saved pin changes Bob's next login, leaving A live for Alice.
    let forget = json!({"peer_spec": pin});
    assert_eq!(b.post("/api/v1/peers/forget", forget).await.0, 200);
    bob.shutdown().await;
    let router = IpcTestClient::from_handle(&primary);
    let backup = IpcTestClient::from_handle(&standby);
    let remaining = 1 + ingress.len();
    wait_until(Duration::from_secs(3), || async {
        router.get("/api/v1/host/router-links").await.1["activity"]["inbound_tunnels"] == remaining
            && backup.get("/api/v1/host/router-links").await.1["activity"]["inbound_tunnels"]
                == remaining
    })
    .await;
    let pending = async || {
        (
            primary.overlay().mailbox_counts().await.0,
            standby.overlay().mailbox_counts().await.0,
        )
    };
    let before = pending().await;
    let counts: Vec<_> = ingress
        .iter()
        .map(|node| node.overlay().router_traffic().forwarded)
        .collect();
    let stored = send_trial_dm(&a, &ab, "Stored on A, delivered via B").await;
    assert_eq!(stored["receipt_state"], "StoredRemotely");
    assert_eq!(stored["retry_pending"], true);
    assert_eq!(
        pending().await,
        (before.0 + 1, before.1 + 1),
        "each independent mailbox must receive a copy"
    );
    for (node, prior) in ingress.into_iter().zip(counts) {
        assert_eq!(node.overlay().router_traffic().forwarded, prior + 1);
        node.shutdown().await;
    }

    let mut cfg = strict_dm_config(&bob_dir);
    cfg.automatic_relay_discovery = false;
    let bob = DaemonHandle::spawn(cfg).await.unwrap();
    let b = IpcTestClient::from_handle(&bob);
    unlock_existing(&b).await;
    wait_for_trial_receipt(&a, &ab, &stored, "DeliveredToRecipient").await;
    assert_eq!(
        a.get("/api/v1/status").await.1["relay_addr"],
        primary.listen_addr_string()
    );
    assert_eq!(
        bob.overlay().relay_peers().await,
        [standby.overlay().local_route_hop()]
    );
    assert!(primary.overlay().relay_peers().await.is_empty());
    assert!(standby.overlay().relay_peers().await.is_empty());
    // Collect the other encrypted copy after B already confirmed delivery.
    let collected = primary.overlay().router_traffic().mailbox_collected;
    let reconnect = json!({"peer_spec": primary.peer_spec()});
    assert_eq!(b.post("/api/v1/peers/add-relay", reconnect).await.0, 200);
    wait_until(Duration::from_secs(3), || async {
        primary.overlay().router_traffic().mailbox_collected > collected
            && pending().await == (0, 0)
    })
    .await;
    let (_, history) = b.get(&format!("{ba}/messages")).await;
    let messages = history["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["message_id"], stored["message_id"]);
    alice.shutdown().await;
    bob.shutdown().await;
    primary.shutdown().await;
    standby.shutdown().await;
}

#[cfg(not(feature = "experimental-remote"))]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn two_router_dms_and_receipts_recover_once_after_outage_and_restart() {
    let tmp = TempDir::new().unwrap();
    let hub_dir = tmp.path().join("hub");
    let leaf_dir = tmp.path().join("leaf");
    std::fs::create_dir_all(leaf_dir.join("mailboxes")).unwrap();
    let alice_dir = tmp.path().join("alice");
    let bob_dir = tmp.path().join("bob");
    let mut cfg = fast_daemon_config(&hub_dir, true);
    cfg.allow_pinned_remote_relays = true;
    cfg.managed_router = true;
    cfg.automatic_relay_discovery = false;
    let hub = DaemonHandle::spawn(cfg.clone()).await.unwrap();
    cfg.listen_addr = hub.listen_addr();
    let hub_pin = hub.peer_spec();
    let leaf_addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let (leaf, leaf_pin) = start_leaf_router(&leaf_dir, leaf_addr, &hub_pin).await;
    // Only B dials A. Production pin checks reject hints for the other router,
    // and strict routing forbids directly sending through the recipient's entry.
    let (alice, a) = strict_dm_client(&alice_dir, "Alice", &hub_pin).await;
    let (bob, b) = strict_dm_client(&bob_dir, "Bob", &leaf_pin).await;
    let a_hop = wbg_overlay::RouteHop::from_peer_spec(&hub_pin).unwrap();
    let b_hop = wbg_overlay::RouteHop::from_peer_spec(&leaf_pin).unwrap();
    let hub_api = IpcTestClient::from_handle(&hub);
    let links = "/api/v1/host/router-links";
    let fingerprint = wbg_daemon::relay_trust::fingerprint(&b_hop.hop_pk);
    let health = "/api/v1/host/router-health";
    assert_eq!(a.get(health).await.0, 403);
    let leaf_api = IpcTestClient::from_data_dir(&leaf_dir);
    assert_eq!(leaf_api.get(health).await.1["upstream_state"], "connected");
    let mut summary = json!({
        "upstream_state": "standalone", "incoming_ready": 0,
        "incoming_needs_approval": 1, "incoming_update_required": 0,
        "incoming_excluded": 0, "approval_state_unreadable": false,
    });
    // Before a link probe or approval, only a local connection is known.
    assert_eq!(hub_api.get(health).await, (200, summary.clone()));
    assert!(!hub_dir.join("inbound-routers.json").exists());
    let (code, pending) = hub_api.get(links).await;
    assert_eq!(code, 200);
    assert_eq!(pending["links"].as_array().unwrap().len(), 1);
    assert_eq!(pending["links"][0]["connected"], true);
    assert_eq!(pending["links"][0]["approved"], false);
    assert_eq!(pending["links"][0]["fingerprint"], fingerprint);
    assert!(!alice.overlay().relay_can_forward(&a_hop, &b_hop).await);
    assert_eq!(
        hub_api
            .post(links, json!({"fingerprint": fingerprint, "approved": true}))
            .await
            .0,
        200
    );
    wait_until(Duration::from_secs(5), || async {
        alice.overlay().relay_can_forward(&a_hop, &b_hop).await
            && bob.overlay().relay_can_forward(&b_hop, &a_hop).await
    })
    .await;
    assert!(hub.overlay().relay_peers().await.is_empty());
    summary["incoming_ready"] = json!(1);
    summary["incoming_needs_approval"] = json!(0);
    assert_eq!(hub_api.get(health).await, (200, summary.clone()));
    let mut events = a.subscribe_ndjson().await;
    let (code, invite) = a.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(code, 200);
    let (code, contact) = b
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code": invite["invite_code"]}),
        )
        .await;
    assert_eq!(code, 200);
    let accepted = recv_matching_event(&mut events, Duration::from_secs(5), |ev| {
        ev["event"] == "contact_updated"
    })
    .await;
    let bob_id = accepted["data"]["contact"]["contact_id"].as_str().unwrap();
    let alice_id = contact["contact_id"].as_str().unwrap();
    for (api, id) in [(&a, bob_id), (&b, alice_id)] {
        assert_eq!(
            api.post(
                "/api/v1/contacts/verify",
                json!({"contact_id": id, "safety_code": contact["safety_code"]}),
            )
            .await
            .0,
            200
        );
    }
    let ab = format!("/api/v1/dms/{}", pct_seg(bob_id));
    let ba = format!("/api/v1/dms/{}", pct_seg(alice_id));
    let delivered = "DeliveredToRecipient";
    let first = send_trial_dm(&a, &ab, "A to B").await;
    wait_for_trial_receipt(&a, &ab, &first, delivered).await;
    assert_eq!(
        b.post(
            &format!("{ba}/read"),
            json!({"message_id": first["message_id"]})
        )
        .await
        .0,
        200
    );
    wait_for_trial_receipt(&a, &ab, &first, "ReadByRecipient").await;
    let reply = send_trial_dm(&b, &ba, "B to A").await;
    wait_for_trial_receipt(&b, &ba, &reply, delivered).await;
    assert!(
        a.get("/api/v1/network").await.1["diagnostics"]["last_shared_router_hold_ms"].is_null()
    );
    assert_eq!(alice.overlay().relay_peers().await, [a_hop.clone()]);
    assert_eq!(bob.overlay().relay_peers().await, [b_hop.clone()]);

    drop(leaf);
    wait_until(Duration::from_secs(3), || async {
        bob.overlay().relay_peers().await.is_empty()
            && !alice.overlay().relay_can_forward(&a_hop, &b_hop).await
    })
    .await;
    let queued = send_trial_dm(&a, &ab, "while B is down").await;
    let vault = VaultDb::open_existing(&alice_dir, b"two-router-fixture").unwrap();
    let next = send_trial_dm(&a, &ab, "second while B is down").await;
    let mut incoming = b.subscribe_ndjson().await;
    let entries = [&queued, &next].map(|message| {
        assert_eq!(message["receipt_state"], "QueuedLocal");
        assert_eq!(message["retry_pending"], true);
        format!("dm:{}", message["message_id"].as_str().unwrap())
    });
    // Simulate a long backoff in the real journal. No retry can become due
    // during the test unless a recovered route wakes this contact's queue.
    let deferred = i64::MAX as u64;
    let mut retries = 0;
    for entry in &entries {
        let retry = vault.mark_outbox_attempt(entry, deferred).unwrap().unwrap();
        assert_eq!(retry.next_retry_ms, deferred);
        retries += retry.attempts - 1;
    }
    assert!(retries >= 2);

    // Check the complete public shape. Only the local router address,
    // forwarding result, timestamps and aggregate counts may appear here.
    let check_report = |response: &Value, forwarding: &str, pending: u32, attempts: u32| {
        let report = &response["diagnostics"];
        let success = report["last_success_ms"].as_u64().unwrap();
        let failure = report["last_failure_ms"].as_u64().unwrap();
        let expected = json!({
            "links": [{"address": a_hop.addr, "direction": "outgoing", "forwarding": forwarding}],
            "pending_dms": pending, "waiting_for_receipt": 0, "retry_attempts": attempts,
            "delivered_dms": 3 - pending, "read_dms": 1,
            "last_success_ms": success, "last_failure_ms": failure, "last_failure": "no_route",
            "last_shared_router_hold_ms": null
        });
        assert!(
            report == &expected,
            "unexpected network diagnostics while forwarding is {forwarding}"
        );
        (success, failure)
    };
    let (code, waiting) = a.get("/api/v1/network").await;
    assert_eq!(code, 200);
    let (last_success, failure) = check_report(&waiting, "no_route", 2, retries);
    assert!(failure >= last_success);
    let (leaf, restored) = start_leaf_router(&leaf_dir, leaf_addr, &hub_pin).await;
    assert_eq!(restored, leaf_pin);
    assert_eq!(hub_api.get(health).await, (200, summary));
    wait_until(Duration::from_secs(3), || async {
        entries.iter().all(|id| {
            vault
                .get_outbox_entry(id)
                .unwrap()
                .is_none_or(|entry| entry.next_retry_ms < deferred)
        })
    })
    .await;
    for (message, entry) in [&queued, &next].into_iter().zip(&entries) {
        let event = recv_matching_event(&mut incoming, Duration::from_secs(5), |event| {
            event["event"] == "dm_message"
        })
        .await;
        assert_eq!(
            event["data"]["message"]["message_id"],
            message["message_id"]
        );
        wait_for_trial_receipt(&a, &ab, message, delivered).await;
        assert!(!vault.has_outbox_entry(entry).unwrap());
    }
    let (code, recovered) = a.get("/api/v1/network").await;
    assert_eq!(code, 200);
    let (success, last_failure) = check_report(&recovered, "available", 0, 0);
    assert!(success >= last_failure && last_failure >= failure);
    assert_eq!(recovered["single_relay"], false);
    drop(vault);

    // A successful write is a router observation. Only Alice's vault can
    // count the three recipient confirmations. Repeated host reads don't
    // count the same writes twice, even if the router restarts.
    let traffic = "/api/v1/host/router-traffic";
    assert_eq!(a.get(traffic).await.0, 403);
    let local = IpcTestClient::from_handle(&hub);
    let report = local.get(traffic).await.1;
    let forwarded = report["since_start"]["forwarded"].as_u64().unwrap();
    assert!(forwarded >= 4);
    assert!(report["since_start"]["accepted"].as_u64().unwrap() >= 4);
    assert_eq!(report["verified_for_credit"], false);
    assert!(report["since_start"].get("delivered_dms").is_none());
    assert!(
        report["daily"]
            .as_array()
            .unwrap()
            .iter()
            .all(|day| day["claimed"] == false)
    );
    let total = |report: &Value| {
        report["daily"]
            .as_array()
            .unwrap()
            .iter()
            .map(|day| day["forwarded"].as_u64().unwrap())
            .sum::<u64>()
    };
    assert_eq!(total(&report), forwarded);
    // Keep this single-threaded runtime available to serve the CLI's IPC call.
    let again = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &hub_dir,
            &["router", "traffic", "--json"],
        )
    })
    .await
    .unwrap();
    assert_eq!(total(&again), again["since_start"]["forwarded"]);
    drop(leaf);
    // Upgrade an unmarked mailbox directory in place, including when empty.
    let mailbox = leaf_dir.join("mailboxes");
    let marker = "router-mailbox.id";
    std::fs::remove_file(leaf_dir.join(marker)).unwrap();
    std::fs::remove_file(mailbox.join(marker)).unwrap();
    hub.shutdown().await;
    let hub = DaemonHandle::spawn(cfg).await.unwrap();
    assert_eq!(hub.peer_spec(), hub_pin);
    let after_restart = IpcTestClient::from_handle(&hub).get(traffic).await.1;
    assert!(total(&after_restart) >= forwarded);
    assert_eq!(after_restart["since_start"]["forwarded"], 0);
    let (leaf, restored) = start_leaf_router(&leaf_dir, leaf_addr, &hub_pin).await;
    assert_eq!(restored, leaf_pin);
    let after = send_trial_dm(&a, &ab, "A after restart").await;
    wait_for_trial_receipt(&a, &ab, &after, delivered).await;
    let answer = send_trial_dm(&b, &ba, "B after restart").await;
    wait_for_trial_receipt(&b, &ba, &answer, delivered).await;
    for (api, scope) in [(&a, &ab), (&b, &ba)] {
        let (_, page) = api.get(&format!("{scope}/messages")).await;
        let history = page["messages"].as_array().unwrap();
        assert_eq!(history.len(), 6);
        for (actual, sent) in history
            .iter()
            .zip([&first, &reply, &queued, &next, &after, &answer])
        {
            assert_eq!(actual["message_id"], sent["message_id"]);
            assert_eq!(actual["body"], sent["body"]);
        }
    }
    assert!(hub.overlay().relay_peers().await.is_empty());
    assert_eq!(alice.overlay().relay_peers().await, [a_hop.clone()]);
    assert_eq!(bob.overlay().relay_peers().await, [b_hop.clone()]);

    // Bob is offline but his router can acknowledge a durable mailbox write.
    bob.shutdown().await;
    let stored = send_trial_dm(&a, &ab, "while Bob is offline").await;
    assert_eq!(stored["receipt_state"], "StoredRemotely");
    assert_eq!(stored["retry_pending"], true);
    let diagnostics = a.get("/api/v1/network").await.1;
    assert_eq!(diagnostics["diagnostics"]["delivered_dms"], 4);
    let pending_path = "/api/v1/dms/pending";
    let (status, pending) = a.post(pending_path, json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(pending["messages"][0]["message_id"], stored["message_id"]);
    assert_eq!(pending["messages"][0]["receipt_state"], "stored_remotely");
    let (_, history) = a.get(&format!("{ab}/messages")).await;
    let last = history["messages"].as_array().unwrap().last().unwrap();
    assert_eq!(last["message_id"], stored["message_id"]);
    assert_eq!(last["receipt_state"], "StoredRemotely");
    assert_eq!(last["retry_pending"], true);

    // Keep Alice's retry worker locked so only the reloaded mailbox can
    // deliver the message. Bob must still send a separate recipient receipt.
    assert_eq!(a.post("/api/v1/account/lock", json!({})).await.0, 200);
    drop(leaf);
    // The DM was acknowledged on this disk. Do not recreate an absent
    // mount, enroll an empty replacement, or open the hub's mailbox.
    let parked = tmp.path().join("parked-mailbox");
    std::fs::rename(&mailbox, &parked).unwrap();
    let reject = async || {
        assert!(matches!(
            DaemonHandle::spawn(fast_daemon_config(&leaf_dir, true)).await,
            Err(DaemonError::InvalidRouterMailbox)
        ));
    };
    reject().await;
    assert!(!mailbox.exists());
    std::fs::create_dir(&mailbox).unwrap();
    reject().await;
    assert!(std::fs::read_dir(&mailbox).unwrap().next().is_none());
    let other = tmp.path().join("hub/mailboxes").join(marker);
    std::fs::copy(&other, mailbox.join(marker)).unwrap();
    reject().await;
    assert_eq!(
        std::fs::read(mailbox.join(marker)).unwrap(),
        std::fs::read(other).unwrap()
    );
    std::fs::rename(&mailbox, tmp.path().join("wrong-mailbox")).unwrap();
    std::fs::rename(&parked, &mailbox).unwrap();
    // Interrupted enrollment after the volume record but before its witness.
    std::fs::remove_file(leaf_dir.join(marker)).unwrap();
    let (_leaf, restored) = start_leaf_router(&leaf_dir, leaf_addr, &hub_pin).await;
    assert_eq!(restored, leaf_pin);
    assert_eq!(
        std::fs::read(leaf_dir.join(marker)).unwrap(),
        std::fs::read(mailbox.join(marker)).unwrap()
    );
    let leaf_api = IpcTestClient::from_data_dir(&leaf_dir);
    let (_, status) = leaf_api.get("/api/v1/status").await;
    assert!(status["router"]["mailbox_pending"].as_u64().unwrap() > 0);
    let bob = DaemonHandle::spawn(strict_dm_config(&bob_dir))
        .await
        .unwrap();
    let b = IpcTestClient::from_handle(&bob);
    unlock_existing(&b).await;
    wait_for_trial_receipt(&b, &ba, &stored, delivered).await;
    unlock_existing(&a).await;
    wait_for_trial_receipt(&a, &ab, &stored, delivered).await;
    assert_eq!(
        a.get("/api/v1/network").await.1["diagnostics"]["delivered_dms"],
        5
    );
    assert_eq!(
        a.post(pending_path, json!({})).await.1["messages"],
        json!([])
    );

    // Bob moves to a different primary. His old router stays up, but its
    // return approval is withdrawn. Alice has no DHT or direct link to either.
    let new_addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let (_new_leaf, new_pin) =
        start_leaf_router(&tmp.path().join("new-leaf"), new_addr, &hub_pin).await;
    let new_hop = wbg_overlay::RouteHop::from_peer_spec(&new_pin).unwrap();
    let new_identity = wbg_daemon::relay_trust::fingerprint(&new_hop.hop_pk);
    let hub_api = IpcTestClient::from_handle(&hub);
    for (identity, approved) in [(&new_identity, true), (&fingerprint, false)] {
        assert_eq!(
            hub_api
                .post(
                    links,
                    json!({"fingerprint": identity, "approved": approved})
                )
                .await
                .0,
            200
        );
    }
    assert!(!alice.overlay().relay_can_forward(&a_hop, &b_hop).await);
    let vault = VaultDb::open_existing(&alice_dir, b"two-router-fixture").unwrap();
    let old_seq = vault
        .verified_dm_route(bob_id)
        .unwrap()
        .expect("signed route from Bob")
        .0;
    assert_eq!(
        b.post("/api/v1/server/select", json!({"domain": new_pin}))
            .await
            .0,
        200
    );
    wait_until(Duration::from_secs(4), || async {
        vault
            .verified_dm_route(bob_id)
            .unwrap()
            .is_some_and(|(seq, _)| seq > old_seq)
    })
    .await;
    let moved = send_trial_dm(&a, &ab, "after a primary switch").await;
    wait_for_trial_receipt(&a, &ab, &moved, delivered).await;
    assert_eq!(alice.overlay().relay_peers().await, [a_hop]);
    assert_eq!(wbg_daemon::load_saved_relays(&alice_dir), [hub_pin.clone()]);

    // Lose forwarding and stop Alice while her DM is still local. Make
    // the retry so distant that only the first usable tunnel can wake it.
    let approve = |approved: bool| json!({"fingerprint": new_identity, "approved": approved});
    assert_eq!(hub_api.post(links, approve(false)).await.0, 200);
    let paused = send_trial_dm(&a, &ab, "before sender restart").await;
    assert_eq!(paused["receipt_state"], "QueuedLocal");
    let removed = moved["message_id"].as_str().unwrap();
    let deletion = format!("del:{removed}:{bob_id}");
    let (status, removal) = a
        .post(
            &format!("/api/v1/messages/{}/delete", pct_seg(removed)),
            json!({}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(removal["dm_retraction_queued"], true);
    alice.shutdown().await;
    // A prolonged outage used to discard this signed retraction after
    // 64 failures. Only a fresh tunnel can wake this deferred retry.
    let mut retry = vault.get_outbox_entry(&deletion).unwrap().unwrap();
    retry.attempts = 65;
    retry.next_retry_ms = deferred;
    vault.enqueue_outbox(&retry).unwrap();
    let bob_vault = VaultDb::open_existing(&bob_dir, b"two-router-fixture").unwrap();
    assert!(!bob_vault.get_message(removed).unwrap().unwrap().deleted);
    let entry = format!("dm:{}", paused["message_id"].as_str().unwrap());
    vault
        .mark_outbox_attempt(&entry, deferred)
        .unwrap()
        .unwrap();
    assert_eq!(hub_api.post(links, approve(true)).await.0, 200);
    let mut config = strict_dm_config(&alice_dir);
    config.reconnect_saved_relays = false;
    let alice = DaemonHandle::spawn(config).await.unwrap();
    let a = IpcTestClient::from_handle(&alice);
    assert_eq!(
        a.post("/api/v1/server/select", json!({"domain": hub_pin}))
            .await
            .0,
        200
    );
    assert_eq!(alice.overlay().tunnel_bind_epoch(), 1);
    assert_eq!(
        vault
            .get_outbox_entry(&entry)
            .unwrap()
            .unwrap()
            .next_retry_ms,
        deferred
    );
    unlock_existing(&a).await;
    wait_for_trial_receipt(&a, &ab, &paused, delivered).await;
    assert_eq!(alice.overlay().tunnel_bind_epoch(), 1);
    assert!(!vault.has_outbox_entry(&entry).unwrap());
    wait_until(Duration::from_secs(4), || async {
        bob_vault
            .get_message(removed)
            .unwrap()
            .is_some_and(|row| row.deleted && row.body.is_empty())
            && !vault.has_outbox_entry(&deletion).unwrap()
    })
    .await;
    drop(bob_vault);
    let history = b.get(&format!("{ba}/messages")).await.1;
    assert_eq!(
        history["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["message_id"] == paused["message_id"])
            .count(),
        1
    );
    #[cfg(target_os = "linux")]
    {
        // A substitute volume must not lend the original DB its free
        // space. Only media goes offline. The approved path still works.
        let blocks = tmp.path().join("hub/blocks");
        let parked = tmp.path().join("hub-media");
        std::fs::rename(&blocks, &parked).unwrap();
        std::fs::create_dir(&blocks).unwrap();
        let state = hub_api.get("/api/v1/status").await.1;
        assert_eq!(state["router"]["media_store_detached"], true);
        assert_eq!(state["router"]["mailbox_directory_detached"], false);
        assert!(state["media_storage"].is_null());
        let during = send_trial_dm(&a, &ab, "media disk offline").await;
        wait_for_trial_receipt(&a, &ab, &during, delivered).await;
        std::fs::remove_dir(&blocks).unwrap();
        std::fs::rename(&parked, &blocks).unwrap();
        assert_eq!(
            hub_api.get("/api/v1/status").await.1["router"]["media_store_detached"],
            true
        );
    }
    drop(vault);
    alice.shutdown().await;
    bob.shutdown().await;
    hub.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn relay_tunnel_loss_refreshes_both_verified_contact_routes_and_delivers_queued_dm() {
    let tmp = TempDir::new().unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    primary
        .overlay()
        .connect_peer(&standby.peer_spec())
        .await
        .unwrap();
    let primary_addr = primary.listen_addr_string();
    let standby_addr = standby.listen_addr_string();
    let alice_dir = tmp.path().join("alice");
    let alice = DaemonHandle::spawn(fast_daemon_config(&alice_dir, false))
        .await
        .unwrap();
    let bob_dir = tmp.path().join("bob");
    let bob = DaemonHandle::spawn(fast_daemon_config(&bob_dir, false))
        .await
        .unwrap();
    let alice_api = IpcTestClient::from_handle(&alice);
    let bob_api = IpcTestClient::from_handle(&bob);
    let mut alice_events = alice_api.subscribe_ndjson().await;
    let mut bob_events = bob_api.subscribe_ndjson().await;
    for (api, alias) in [(&alice_api, "Alice"), (&bob_api, "Bob")] {
        assert_eq!(
            api.post(
                "/api/v1/server/select",
                json!({"domain": primary.peer_spec()})
            )
            .await
            .0,
            200
        );
        assert_eq!(
            api.post(
                "/api/v1/account/create",
                json!({"alias": alias, "passphrase": "relay-failover-test"})
            )
            .await
            .0,
            200
        );
    }
    let (_, before) = alice_api.get("/api/v1/status").await;
    assert_eq!(before["relay_addr"], primary_addr);
    assert!(
        before["peers"]
            .as_array()
            .unwrap()
            .contains(&json!(standby_addr))
    );
    assert_eq!(
        wbg_daemon::load_saved_relays(&alice_dir),
        [primary.peer_spec()]
    );

    let (status, invite) = alice_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(status, 200);
    let (status, contact) = bob_api
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code": invite["invite_code"]}),
        )
        .await;
    assert_eq!(status, 200);
    let accepted = recv_matching_event(&mut alice_events, Duration::from_secs(5), |event| {
        event["event"] == "contact_updated"
    })
    .await;
    let bob_id = accepted["data"]["contact"]["contact_id"].as_str().unwrap();
    let alice_id = contact["contact_id"].as_str().unwrap();
    for (api, contact_id) in [(&alice_api, bob_id), (&bob_api, alice_id)] {
        assert_eq!(
            api.post(
                "/api/v1/contacts/verify",
                json!({"contact_id": contact_id, "safety_code": contact["safety_code"]}),
            )
            .await
            .0,
            200
        );
    }
    for (dir, contact_id) in [(&alice_dir, bob_id), (&bob_dir, alice_id)] {
        let vault = VaultDb::open_existing(dir, b"relay-failover-test").unwrap();
        let stored = vault.get_contact(contact_id).unwrap().unwrap();
        let route = wbg_overlay::PrivateRoute::from_bytes(&stored.route_blob).unwrap();
        assert_eq!(route.hops[0].addr, primary_addr);
        assert!(vault.verified_dm_route(contact_id).unwrap().is_none());
    }

    // Standby has no outbound forwarding link back to primary. Both clients
    // still reach the recipient's entry relay.
    let standby_forwards = standby.overlay().relayed_envelopes();
    let standby_refusals = standby.overlay().dropped_disallowed_relays();
    let (status, sent) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(bob_id)),
            json!({"body": "Direct entry when the safety link is unavailable"}),
        )
        .await;
    assert_eq!(status, 200);
    recv_matching_event(&mut bob_events, Duration::from_secs(2), |event| {
        event["event"] == "dm_message"
            && event["data"]["message"]["message_id"] == sent["message"]["message_id"]
    })
    .await;
    assert_eq!(standby.overlay().relayed_envelopes(), standby_forwards);
    assert_eq!(
        standby.overlay().dropped_disallowed_relays(),
        standby_refusals
    );

    primary.shutdown().await;
    let switched = recv_matching_event(&mut alice_events, Duration::from_secs(5), |event| {
        event["event"] == "peer_status" && event["data"]["relay_addr"] == standby_addr
    })
    .await;
    assert_eq!(switched["data"]["peers"], json!([standby_addr]));
    assert_eq!(switched["data"]["home_domain"], primary_addr);
    let (_, bob_status) = bob_api.get("/api/v1/status").await;
    assert_eq!(bob_status["relay_addr"], standby_addr);

    // Wait for Bob to publish his current signed route. A live signal has no outbox retry.
    assert_eq!(
        bob_api
            .post(
                "/api/v1/contacts/verify",
                json!({"contact_id": alice_id, "safety_code": contact["safety_code"]}),
            )
            .await
            .0,
        200
    );
    assert_eq!(
        alice_api
            .post(
                "/api/v1/typing",
                json!({"scope_kind": "dm", "scope_id": bob_id})
            )
            .await
            .0,
        200
    );
    recv_matching_event(&mut bob_events, Duration::from_secs(2), |event| {
        event["event"] == "typing" && event["data"]["sender_id"] == alice_id
    })
    .await;
    let alice_vault = VaultDb::open_existing(&alice_dir, b"relay-failover-test").unwrap();
    assert!(alice_vault.verified_dm_route(bob_id).unwrap().is_some());
    let stored = alice_vault.get_contact(bob_id).unwrap().unwrap();
    let stored_route = wbg_overlay::PrivateRoute::from_bytes(&stored.route_blob).unwrap();
    assert_eq!(stored_route.hops[0].addr, primary_addr);

    // The cached announcement must work even while new route lookups wait.
    let hold_lookup = Arc::new(Semaphore::new(0));
    standby
        .overlay()
        .set_call_handler({
            let hold_lookup = Arc::clone(&hold_lookup);
            Arc::new(move |call| {
                let hold_lookup = Arc::clone(&hold_lookup);
                Box::pin(async move {
                    if matches!(call, AppCall::DhtGet { subkey: 0, .. }) {
                        let _ = hold_lookup.acquire().await;
                    }
                    AppReply::Error {
                        message: "Route lookup deliberately unavailable in this test".to_owned(),
                    }
                })
            })
        })
        .await;

    for (api, recipient_id, events, body) in [
        (&alice_api, bob_id, &mut bob_events, "After relay loss"),
        (
            &bob_api,
            alice_id,
            &mut alice_events,
            "Reply to the new route",
        ),
    ] {
        let started = Instant::now();
        let (status, sent) = api
            .post(
                &format!("/api/v1/dms/{}/send", pct_seg(recipient_id)),
                json!({"body": body}),
            )
            .await;
        assert_eq!(status, 200);
        let delivery_timeout = Duration::from_secs(if recipient_id == bob_id { 1 } else { 5 });
        let remaining = delivery_timeout.saturating_sub(started.elapsed());
        let delivered = recv_matching_event(events, remaining, |event| {
            event["event"] == "dm_message"
                && event["data"]["message"]["message_id"] == sent["message"]["message_id"]
        })
        .await;
        hold_lookup.close();
        assert_eq!(delivered["data"]["message"]["body"], body);
        wait_until(Duration::from_secs(5), || async {
            api.get(&format!("/api/v1/dms/{}/messages", pct_seg(recipient_id)))
                .await
                .1["messages"]
                .as_array()
                .is_some_and(|messages| {
                    messages.iter().any(|message| {
                        message["message_id"] == sent["message"]["message_id"]
                            && message["receipt_state"] == "DeliveredToRecipient"
                    })
                })
        })
        .await;
    }
    drop(alice_vault);
    assert!(standby.overlay().relayed_envelopes() > 0);
    standby.shutdown().await;
    let disconnected = recv_matching_event(&mut alice_events, Duration::from_secs(5), |event| {
        event["event"] == "peer_status" && event["data"]["peer_count"] == 0
    })
    .await;
    assert!(disconnected["data"]["relay_addr"].is_null());
    bob.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn signed_contact_update_connects_unknown_relay_without_replacing_pins() {
    let tmp = TempDir::new().unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let directory = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("directory"), true))
        .await
        .unwrap();
    let replacement =
        DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("replacement"), true))
            .await
            .unwrap();
    let alice_dir = tmp.path().join("alice");
    let mut alice_config = fast_daemon_config(&alice_dir, false);
    alice_config.reconnect_saved_relays = true;
    let alice = DaemonHandle::spawn(alice_config).await.unwrap();
    let bob = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("bob"), false))
        .await
        .unwrap();
    let alice_api = IpcTestClient::from_handle(&alice);
    let bob_api = IpcTestClient::from_handle(&bob);
    let mut alice_events = alice_api.subscribe_ndjson().await;
    let mut bob_events = bob_api.subscribe_ndjson().await;
    let original_pin = primary.peer_spec();
    for (client, api, alias) in [(&alice, &alice_api, "Alice"), (&bob, &bob_api, "Bob")] {
        assert_eq!(
            api.post("/api/v1/server/select", json!({ "domain": original_pin }))
                .await
                .0,
            200
        );
        assert_eq!(
            api.post(
                "/api/v1/account/create",
                json!({ "alias": alias, "passphrase": "verified-route-dial-fixture" }),
            )
            .await
            .0,
            200
        );
        client
            .overlay()
            .connect_relay(&directory.peer_spec())
            .await
            .unwrap();
    }

    let (status, invite) = alice_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(status, 200);
    let (status, accepted) = bob_api
        .post(
            "/api/v1/invites/accept",
            json!({ "invite_code": invite["invite_code"] }),
        )
        .await;
    assert_eq!(status, 200);
    let alice_accepted = recv_matching_event(&mut alice_events, Duration::from_secs(5), |event| {
        event["event"] == "contact_updated"
    })
    .await;
    let bob_id = alice_accepted["data"]["contact"]["contact_id"]
        .as_str()
        .unwrap();
    let alice_id = accepted["contact_id"].as_str().unwrap();
    for (api, id) in [(&alice_api, bob_id), (&bob_api, alice_id)] {
        assert_eq!(
            api.post(
                "/api/v1/contacts/verify",
                json!({
                    "contact_id": id, "safety_code": accepted["safety_code"],
                })
            )
            .await
            .0,
            200
        );
    }
    let primary_addr = primary.listen_addr_string();
    let directory_addr = directory.listen_addr_string();
    let replacement_addr = replacement.listen_addr_string();
    primary.shutdown().await;
    wait_until(Duration::from_secs(5), || async {
        alice_api.get("/api/v1/status").await.1["relay_addr"] == directory_addr
    })
    .await;
    assert_eq!(
        bob_api
            .post(
                "/api/v1/server/select",
                json!({ "domain": replacement.peer_spec() })
            )
            .await
            .0,
        200
    );
    assert_eq!(
        bob_api
            .post(
                "/api/v1/contacts/verify",
                json!({
                    "contact_id": alice_id, "safety_code": accepted["safety_code"],
                })
            )
            .await
            .0,
        200
    );
    let replacement_key = replacement.overlay().hop_public_key();
    assert!(
        !alice
            .overlay()
            .peers()
            .await
            .iter()
            .any(|peer| peer.addr == replacement_addr)
    );

    let pins = alice_dir.join(wbg_daemon::SAVED_RELAYS_FILENAME);
    let saved_pins = std::fs::read(&pins).unwrap();
    let conflicting = NodePublicDescriptor {
        relay_capable: true,
        hop_x25519_pk: directory.overlay().hop_public_key(),
    }
    .format_peer_spec(&replacement_addr);
    wbg_daemon::save_connected_relay(&alice_dir, &conflicting).unwrap();
    let typing = json!({ "scope_kind": "dm", "scope_id": bob_id });
    let _ = alice_api.post("/api/v1/typing", typing.clone()).await;
    assert!(
        !alice
            .overlay()
            .peers()
            .await
            .iter()
            .any(|peer| peer.addr == replacement_addr)
    );
    std::fs::write(&pins, saved_pins).unwrap();

    assert_eq!(alice_api.post("/api/v1/typing", typing).await.0, 200);
    recv_matching_event(&mut bob_events, Duration::from_secs(3), |event| {
        event["event"] == "typing" && event["data"]["sender_id"] == alice_id
    })
    .await;
    assert!(
        alice
            .overlay()
            .relay_peers()
            .await
            .iter()
            .any(|hop| { hop.addr == replacement_addr && hop.hop_pk == replacement_key })
    );
    assert_eq!(wbg_daemon::load_saved_relays(&alice_dir), [original_pin]);
    let (_, status) = alice_api.get("/api/v1/status").await;
    assert_eq!(status["home_domain"], primary_addr);
    assert_eq!(status["relay_addr"], directory_addr);

    let body = "Encrypted DM via the verified replacement route";
    let (status, sent) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(bob_id)),
            json!({ "body": body }),
        )
        .await;
    assert_eq!(status, 200);
    let delivered = recv_matching_event(&mut bob_events, Duration::from_secs(5), |event| {
        event["event"] == "dm_message"
            && event["data"]["message"]["message_id"] == sent["message"]["message_id"]
    })
    .await;
    assert_eq!(delivered["data"]["message"]["body"], body);

    bob.shutdown().await;
    alice.shutdown().await;
    replacement.shutdown().await;
    directory.shutdown().await;
}

#[tokio::test]
#[cfg(all(target_os = "linux", feature = "experimental-remote"))]
async fn linux_interface_bound_relay_negotiates_pinned_tunnel() {
    let tmp = TempDir::new().unwrap();
    let mut invalid = fast_daemon_config(&tmp.path().join("invalid"), true);
    invalid.overlay_interface = Some("wbg-no-device".into());
    assert!(matches!(
        DaemonHandle::spawn(invalid).await.unwrap_err(),
        DaemonError::Overlay(wbg_overlay::OverlayError::Transport(
            "tcp interface bind failed"
        ))
    ));

    let mut relay_config = fast_daemon_config(&tmp.path().join("relay"), true);
    relay_config.overlay_interface = Some("lo".into());
    let relay = DaemonHandle::spawn(relay_config).await.unwrap();
    let mut client_config = fast_daemon_config(&tmp.path().join("client"), false);
    client_config.overlay_interface = Some("lo".into());
    let client = DaemonHandle::spawn(client_config).await.unwrap();
    let spec = relay.peer_spec();
    let hostname = spec.replacen("127.0.0.1", "localhost", 1);
    assert!(matches!(
        client.overlay().connect_relay(&hostname).await,
        Err(wbg_overlay::OverlayError::InvalidPeerAddress)
    ));
    let peer = client.overlay().connect_relay(&spec).await.unwrap();
    assert_eq!(peer.hop_x25519_pk, relay.overlay().hop_public_key());
    assert_eq!(client.overlay().relay_peers().await, [peer.to_route_hop()]);
    client.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test]
#[cfg(feature = "experimental-remote")]
async fn relay_discovers_advertised_endpoint_and_rejects_unmatched_source() {
    let tmp = TempDir::new().unwrap();
    let seed = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("seed"), true))
        .await
        .unwrap();
    let forward = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forwarded = forward.local_addr().unwrap();
    let mut config = fast_daemon_config(&tmp.path().join("forwarded"), true);
    config.relay_advertise_addr = Some(forwarded);
    let mapped = DaemonHandle::spawn(config).await.unwrap();
    let internal = mapped.listen_addr();
    assert_ne!(forwarded, internal);
    let forwarder = tokio::spawn(async move {
        let mut pipes = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                stream = forward.accept() => {
                    let Ok((mut incoming, _)) = stream else { break };
                    pipes.spawn(async move {
                        if let Ok(mut backend) = TcpStream::connect(internal).await {
                            let _ = tokio::io::copy_bidirectional(&mut incoming, &mut backend).await;
                        }
                    });
                }
                _ = pipes.join_next(), if !pipes.is_empty() => {}
            }
        }
    });
    let mapped_api = IpcTestClient::from_handle(&mapped);
    let (code, status) = mapped_api.get("/api/v1/status").await;
    assert_eq!(code, 200);
    assert_eq!(status["listen_addr"], internal.to_string());
    assert_eq!(status["relay_peer_spec"], mapped.peer_spec());
    assert!(mapped.peer_spec().starts_with(&format!("{forwarded}#")));
    assert_eq!(
        mapped_api
            .post(
                "/api/v1/peers/connect",
                json!({"addr": seed.peer_spec(), "relay": true}),
            )
            .await
            .0,
        200
    );

    let mut wrong_config = fast_daemon_config(&tmp.path().join("wrong-source"), true);
    wrong_config.relay_advertise_addr = Some("127.0.0.2:9090".parse().unwrap());
    let wrong = DaemonHandle::spawn(wrong_config).await.unwrap();
    wrong
        .overlay()
        .connect_relay(&seed.peer_spec())
        .await
        .unwrap();
    let known = seed.overlay().known_relay_specs().await;
    assert!(known.contains(&mapped.peer_spec()));
    assert!(!known.contains(&wrong.peer_spec()));

    let client = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("client"), false))
        .await
        .unwrap();
    let client_api = IpcTestClient::from_handle(&client);
    let (code, result) = client_api
        .post(
            "/api/v1/peers/connect",
            json!({"addr": seed.peer_spec(), "relay": true}),
        )
        .await;
    assert_eq!(code, 200);
    let peers = result["peers"].as_array().unwrap();
    assert!(peers.contains(&json!(forwarded)));
    assert!(!peers.contains(&json!(internal)));
    let hop = client
        .overlay()
        .relay_peers()
        .await
        .into_iter()
        .find(|hop| hop.addr == forwarded.to_string())
        .expect("keep the authenticated forwarded relay");
    assert!(matches!(
        client
            .overlay()
            .call_direct(&hop, AppCall::Ping { nonce: 42 })
            .await
            .unwrap(),
        AppReply::Pong {
            nonce: 42,
            relay_capable: true
        }
    ));

    client.shutdown().await;
    wrong.shutdown().await;
    mapped.shutdown().await;
    seed.shutdown().await;
    forwarder.abort();
}

#[tokio::test]
async fn discovery_connects_healthy_standby_while_another_relay_stalls() {
    let tmp = TempDir::new().unwrap();
    let seed = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("seed"), true))
        .await
        .unwrap();
    let stalled = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("stalled"), true))
        .await
        .unwrap();
    let standby = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("standby"), true))
        .await
        .unwrap();
    for relay in [&stalled, &standby] {
        relay
            .overlay()
            .connect_peer(&seed.peer_spec())
            .await
            .unwrap();
    }
    let stalled_addr = stalled.listen_addr();
    let stalled_endpoint = stalled.listen_addr_string();
    let stalled_key = stalled.overlay().hop_public_key();
    let stalled_secret = zeroize::Zeroizing::new(
        std::fs::read(tmp.path().join("stalled").join(HOP_KEY_FILENAME))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let stalled_hop = HopKeyPair::from_secret_bytes(*stalled_secret);
    assert_eq!(stalled_hop.public_key(), stalled_key);
    stalled.shutdown().await;
    let listener = TcpListener::bind(stalled_addr).await.unwrap();
    let client = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("client"), false))
        .await
        .unwrap();
    client
        .overlay()
        .connect_peer(&seed.peer_spec())
        .await
        .unwrap();
    let mut waiting = tokio::time::timeout(Duration::from_secs(4), async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let length = socket.read_u32().await.unwrap() as usize;
        assert!((1..=131_072).contains(&length));
        let mut wire = vec![0; length];
        socket.read_exact(&mut wire).await.unwrap();
        let hello = SealedEnvelope::from_wire_bytes(wire)
            .unwrap()
            .open_bootstrap_hello()
            .unwrap();
        let mut bootstrap_reply = BootstrapReply {
            descriptor: NodePublicDescriptor {
                hop_x25519_pk: stalled_key,
                relay_capable: true,
            },
            challenge: hello.challenge,
            hop_proof: [0; 32],
            relay_bind_challenge: Some([0x44; 16]),
            submission_challenge: None,
            managed_mesh: false,
            mailbox_receipts: false,
            known_relays: Vec::new(),
        };
        bootstrap_reply
            .prove_hop_key(&stalled_hop, &hello.reply_ephemeral_pk)
            .unwrap();
        let reply =
            SealedEnvelope::seal_bootstrap_reply(&hello.reply_ephemeral_pk, &bootstrap_reply)
                .unwrap();
        let bytes = reply.as_wire_bytes();
        socket
            .write_u32(u32::try_from(bytes.len()).unwrap())
            .await
            .unwrap();
        socket.write_all(bytes).await.unwrap();
        socket
    })
    .await
    .expect("start the stalled relay's bootstrap");
    // The stalled relay answered bootstrap and has not acknowledged its tunnel bind.
    let bind_length = tokio::time::timeout(Duration::from_secs(1), waiting.read_u32())
        .await
        .unwrap()
        .unwrap();
    assert!(bind_length > 0);
    let standby_addr = standby.listen_addr_string();
    wait_until(Duration::from_secs(1), || async {
        client
            .overlay()
            .relay_peers()
            .await
            .iter()
            .any(|hop| hop.addr == standby_addr)
    })
    .await;
    assert!(
        client
            .overlay()
            .peers()
            .await
            .iter()
            .all(|peer| peer.addr != stalled_endpoint)
    );
    assert_eq!(client.overlay().tunnel_bind_epoch(), 2);
    client.shutdown().await;
    drop(waiting);
    standby.shutdown().await;
    seed.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn direct_send_operation_recovers_original_message_after_restart() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let receiver = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("receiver"), false))
        .await
        .unwrap();
    let sender_dir = tmp.path().join("sender");
    let sender = DaemonHandle::spawn(fast_daemon_config(&sender_dir, false))
        .await
        .unwrap();
    let receiver_api = IpcTestClient::from_handle(&receiver);
    let sender_api = IpcTestClient::from_handle(&sender);
    let passphrase = "local-operation-test";
    for (client, alias) in [(&receiver_api, "Receiver"), (&sender_api, "Sender")] {
        assert_eq!(
            client
                .post(
                    "/api/v1/account/create",
                    json!({"alias": alias, "passphrase": passphrase})
                )
                .await
                .0,
            200
        );
        assert_eq!(
            client
                .post(
                    "/api/v1/peers/connect",
                    json!({"addr": relay.peer_spec(), "relay": true})
                )
                .await
                .0,
            200
        );
    }
    let (status, invite) = receiver_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(status, 200);
    let (status, _) = sender_api
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code": invite["invite_code"]}),
        )
        .await;
    assert_eq!(status, 200);
    let account = receiver_api.get("/api/v1/status").await.1;
    let contact = account["account"]["account_id"].as_str().unwrap();
    let peer = pct_seg(contact);
    let cli_bin = env!("CARGO_BIN_EXE_wbg");
    let generated = Command::new(cli_bin)
        .arg("--data-dir")
        .arg(tmp.path().join("no-vault"))
        .args(["dm", "new-send-id"])
        .output()
        .unwrap();
    assert!(generated.status.success());
    let encoded = String::from_utf8(generated.stdout).unwrap();
    let operation_id = encoded.trim();
    assert_eq!(hex::decode(operation_id).unwrap().len(), 16);
    let cli_send = |text: &'static str| {
        let (dir, contact, operation) = (
            sender_dir.clone(),
            contact.to_owned(),
            operation_id.to_owned(),
        );
        tokio::task::spawn_blocking(move || {
            run_wbg_cli_with_stdin(
                cli_bin,
                &dir,
                &["dm", "send-once", &contact, &operation],
                text.as_bytes(),
            )
        })
    };
    let text = "Message with an uncertain response\nRecife 🌊\n";
    let request = json!({ "operation_id": operation_id, "body": text });
    let endpoint = format!("/api/v1/dms/{peer}/send-once");
    let history = format!("/api/v1/dms/{peer}/messages");
    assert_eq!(
        sender_api
            .post(
                &endpoint,
                json!({"body": "Request without an operation ID"})
            )
            .await
            .0,
        400
    );
    let (cli_result, repeated) =
        tokio::join!(cli_send(text), sender_api.post(&endpoint, request.clone()));
    let cli_result = cli_result.unwrap();
    assert!(cli_result.status.success());
    assert_eq!(repeated.0, 200);
    let first: Value = serde_json::from_slice(&cli_result.stdout).unwrap();
    let id = first["message"]["message_id"].as_str().unwrap();
    assert_eq!(first["message"]["body"], text);
    assert_eq!(repeated.1["message"]["message_id"], id);
    assert!(first["message"].get("operation_id").is_none());

    let mut changed = request.clone();
    changed["body"] = json!("Different request");
    assert_eq!(sender_api.post(&endpoint, changed).await.0, 409);
    assert_eq!(
        sender_api
            .post("/api/v1/dms/another-contact/send-once", request.clone())
            .await
            .0,
        409
    );
    sender.shutdown().await;
    let sender = DaemonHandle::spawn(fast_daemon_config(&sender_dir, false))
        .await
        .unwrap();
    let sender_api = IpcTestClient::from_handle(&sender);
    assert_eq!(
        sender_api
            .post("/api/v1/account/unlock", json!({"passphrase": passphrase}))
            .await
            .0,
        200
    );
    let replayed = cli_send(text).await.unwrap();
    assert!(replayed.status.success());
    let replay: Value = serde_json::from_slice(&replayed.stdout).unwrap();
    assert_eq!(replay["message"]["message_id"], id);
    let conflicting = cli_send("Different terminal text").await.unwrap();
    assert_eq!(conflicting.status.code(), Some(1));
    let (status, messages) = sender_api.get(&history).await;
    assert_eq!(status, 200);
    assert_eq!(messages["messages"].as_array().unwrap().len(), 1);
    assert_eq!(
        sender_api
            .post(&format!("/api/v1/messages/{id}/delete"), json!({}))
            .await
            .0,
        200
    );
    assert_eq!(sender_api.post(&endpoint, request).await.0, 409);
    sender.shutdown().await;
    receiver.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test]
async fn read_receipt_reaches_sender_after_recipient_restart_with_relay_offline() {
    let tmp = TempDir::new().unwrap();
    let mut relay_config = fast_daemon_config(&tmp.path().join("relay"), true);
    let relay = DaemonHandle::spawn(relay_config.clone()).await.unwrap();
    relay_config.listen_addr = relay.listen_addr();
    let relay_spec = relay.peer_spec();
    let sender = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("sender"), false))
        .await
        .unwrap();
    let receiver_dir = tmp.path().join("receiver");
    let receiver_config = fast_daemon_config(&receiver_dir, false);
    let receiver = DaemonHandle::spawn(receiver_config.clone()).await.unwrap();
    let sender_api = IpcTestClient::from_handle(&sender);
    let receiver_api = IpcTestClient::from_handle(&receiver);
    let passphrase = "receipt-restart-fixture";
    let privacy_path = "/api/v1/account/device-privacy";
    let default_privacy = json!({"level":"high","custom":null});
    let mut ids = Vec::new();
    for (client, alias) in [(&sender_api, "Sender"), (&receiver_api, "Receiver")] {
        let (status, account) = client
            .post(
                "/api/v1/account/create",
                json!({"alias": alias, "passphrase": passphrase}),
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(account["device_privacy"], default_privacy);
        ids.push(pct_seg(account["account_id"].as_str().unwrap()));
        assert_eq!(
            client
                .post(
                    "/api/v1/peers/connect",
                    json!({"addr": relay_spec, "relay": true}),
                )
                .await
                .0,
            200
        );
    }
    let sender_scope = format!("/api/v1/dms/{}", ids[1]);
    let receiver_scope = format!("/api/v1/dms/{}", ids[0]);
    let (status, invite) = receiver_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(
        sender_api
            .post(
                "/api/v1/invites/accept",
                json!({"invite_code": invite["invite_code"]}),
            )
            .await
            .0,
        200
    );
    let mut sender_events = sender_api.subscribe_ndjson().await;
    let (status, sent) = sender_api
        .post(
            &format!("{sender_scope}/send"),
            json!({"body": "Read during outage"}),
        )
        .await;
    assert_eq!(status, 200);
    let message_id = sent["message"]["message_id"].as_str().unwrap();
    let receipt_for = |state: &'static str| {
        move |event: &Value| {
            event["event"] == "dm_receipt"
                && event["data"]["message_id"] == message_id
                && event["data"]["state"] == state
        }
    };
    recv_matching_event(
        &mut sender_events,
        Duration::from_secs(6),
        receipt_for("DeliveredToRecipient"),
    )
    .await;

    let contact_id = receiver_api.get("/api/v1/contacts").await.1["contacts"][0]["contact_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let alerts_path = "/api/v1/contacts/dm-alerts";
    let mute_alerts = json!({ "contact_id": contact_id, "muted": true });
    let mut receiver_events = receiver_api.subscribe_ndjson().await;
    recv_matching_event(&mut receiver_events, Duration::from_secs(2), |event| {
        event["event"] == "peer_status"
    })
    .await;
    let muted_snapshot = json!({ "revision": 1, "muted_contacts": [contact_id] });
    assert_eq!(
        receiver_api.post(alerts_path, mute_alerts.clone()).await,
        (200, muted_snapshot.clone())
    );
    let update = recv_matching_event(&mut receiver_events, Duration::from_secs(2), |event| {
        event["event"] == "dm_alerts_updated"
    })
    .await;
    assert_eq!(update["data"], muted_snapshot);
    assert_eq!(
        sender_api.get("/api/v1/contacts").await.1["dm_alerts"]["muted_contacts"],
        json!([])
    );

    let (status, second) = sender_api
        .post(
            &format!("{sender_scope}/send"),
            json!({"body": "Keep unread through restart"}),
        )
        .await;
    assert_eq!(status, 200);
    let second_id = &second["message"]["message_id"];
    recv_matching_event(&mut sender_events, Duration::from_secs(6), |event| {
        event["event"] == "dm_receipt"
            && &event["data"]["message_id"] == second_id
            && event["data"]["state"] == "DeliveredToRecipient"
    })
    .await;
    let unread = "/api/v1/dms/unread";
    assert_eq!(
        sender_api.get(unread).await,
        (200, json!({"unread_counts": {}}))
    );
    assert_eq!(
        receiver_api.get(unread).await,
        (200, json!({"unread_counts": {(contact_id.as_str()): 2}}))
    );

    relay.shutdown().await;
    wait_until(Duration::from_secs(2), || async {
        receiver.overlay().relay_peers().await.is_empty()
    })
    .await;
    let read_body = json!({"message_id": message_id});
    assert_eq!(
        sender_api
            .post(&format!("{sender_scope}/read"), read_body.clone())
            .await
            .0,
        400
    );
    let read_path = format!("{receiver_scope}/read");
    let (status, read) = receiver_api.post(&read_path, read_body).await;
    assert_eq!(status, 200);
    assert_eq!(read["updated"], true);
    // Changing a media preset must not turn previously disabled activity
    // signals back on. No site grant or free-form data belongs in the vault.
    let privacy = json!({"level":"medium","custom":{
        "base":"high","embedded":"auto","images":"tap","gifs":"auto",
        "audio":"never","lookup":"tap","networkImages":"auto","networkGifs":"tap",
        "websites":"once","youtube":"tap","commons":"never","browser":"tap",
        "typing":"never","readReceipts":"never","alerts":"silent"
    }});
    assert_eq!(
        receiver_api.post(privacy_path, privacy.clone()).await,
        (200, privacy.clone())
    );
    let change = recv_matching_event(&mut receiver_events, Duration::from_secs(2), |event| {
        event["event"] == "device_privacy_changed"
    })
    .await;
    assert_eq!(change["data"], json!({}));
    let mut with_site = privacy.clone();
    with_site["custom"]["sites"] = json!(["https://example.invalid"]);
    let mut bad_choice = privacy.clone();
    bad_choice["custom"]["typing"] = json!("sometimes");
    for invalid in [
        with_site,
        bad_choice,
        json!({"level":"custom","custom":null}),
        json!({"level":"high"}),
    ] {
        assert_eq!(receiver_api.post(privacy_path, invalid).await.0, 400);
    }
    assert_eq!(
        receiver_api.get("/api/v1/status").await.1["account"]["device_privacy"],
        privacy
    );
    assert_eq!(
        sender_api.get("/api/v1/status").await.1["account"]["device_privacy"],
        default_privacy
    );
    assert!(
        sender_api.get(&format!("{sender_scope}/messages")).await.1["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|msg| msg["message_id"] == message_id
                && msg["receipt_state"] == "DeliveredToRecipient")
    );
    receiver.shutdown().await;
    {
        let vault =
            wbg_vault::VaultDb::open_existing(&receiver_dir, passphrase.as_bytes()).unwrap();
        assert_eq!(
            vault
                .get_message(message_id)
                .unwrap()
                .unwrap()
                .receipt_state,
            wbg_vault::ReceiptState::ReadByRecipient
        );
        // This restart unlocks before the first bind. The receipt cannot
        // arrive on the normal retry timer during this test.
        let deferred = i64::MAX as u64;
        let ack = vault
            .mark_outbox_attempt(&format!("ack-3:{message_id}"), deferred)
            .unwrap()
            .unwrap();
        assert_eq!(ack.next_retry_ms, deferred);
    }

    let relay = DaemonHandle::spawn(relay_config).await.unwrap();
    let receiver = DaemonHandle::spawn(receiver_config).await.unwrap();
    let receiver_api = IpcTestClient::from_handle(&receiver);
    assert_eq!(receiver_api.post(alerts_path, mute_alerts).await.0, 403);
    assert_eq!(receiver_api.get(unread).await.0, 403);
    assert_eq!(
        receiver_api.post(privacy_path, default_privacy).await.0,
        403
    );
    let (status, unlocked) = receiver_api
        .post("/api/v1/account/unlock", json!({"passphrase": passphrase}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(unlocked["device_privacy"], privacy);
    for scope in ["dm", "channel"] {
        assert_eq!(
            receiver_api
                .post(
                    "/api/v1/typing",
                    json!({
                        "scope_kind":scope, "scope_id":contact_id
                    })
                )
                .await,
            (200, json!({"sent":false}))
        );
    }
    assert_eq!(
        receiver_api.get("/api/v1/contacts").await.1["dm_alerts"],
        json!({ "revision": 0, "muted_contacts": [contact_id] })
    );
    assert_eq!(
        receiver_api.get(unread).await,
        (200, json!({"unread_counts": {(contact_id.as_str()): 1}}))
    );
    assert_eq!(
        receiver_api
            .post(
                alerts_path,
                json!({ "contact_id": contact_id, "muted": false })
            )
            .await,
        (200, json!({ "revision": 1, "muted_contacts": [] }))
    );
    for client in [&sender_api, &receiver_api] {
        assert_eq!(
            client
                .post(
                    "/api/v1/peers/connect",
                    json!({"addr": relay_spec, "relay": true}),
                )
                .await
                .0,
            200
        );
    }
    recv_matching_event(
        &mut sender_events,
        Duration::from_secs(6),
        receipt_for("ReadByRecipient"),
    )
    .await;
    assert_eq!(
        receiver_api
            .post(&read_path, json!({"message_id": second_id}))
            .await
            .0,
        200
    );
    assert_eq!(
        receiver_api.get(unread).await,
        (200, json!({"unread_counts": {}}))
    );
    receiver.shutdown().await;
    // A stale browser requested /read for the second message after the
    // restart. Its read must remain local, including on sender retries.
    let vault = wbg_vault::VaultDb::open_existing(&receiver_dir, passphrase.as_bytes()).unwrap();
    let second_id = second_id.as_str().unwrap();
    assert!(vault.dm_read_is_private(second_id).unwrap());
    assert!(
        vault
            .get_outbox_entry(&format!("ack-3:{second_id}"))
            .unwrap()
            .is_none()
    );
    sender.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn queued_dm_retries_while_relay_discovery_waits() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("seed"), true))
        .await
        .unwrap();
    let alice_dir = tmp.path().join("alice");
    let alice = DaemonHandle::spawn(fast_daemon_config(&alice_dir, false))
        .await
        .unwrap();
    let bob = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("bob"), false))
        .await
        .unwrap();
    let alice_api = IpcTestClient::from_handle(&alice);
    let bob_api = IpcTestClient::from_handle(&bob);
    let mut alice_events = alice_api.subscribe_ndjson().await;
    let mut bob_events = bob_api.subscribe_ndjson().await;
    let passphrase = "discovery-retry-test";
    for (api, alias) in [(&alice_api, "Alice"), (&bob_api, "Bob")] {
        assert_eq!(
            api.post(
                "/api/v1/peers/connect",
                json!({"addr": relay.peer_spec(), "relay": true}),
            )
            .await
            .0,
            200
        );
        assert_eq!(
            api.post(
                "/api/v1/account/create",
                json!({"alias": alias, "passphrase": passphrase}),
            )
            .await
            .0,
            200
        );
    }
    let (code, invite) = alice_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(code, 200);
    let (code, _) = bob_api
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code": invite["invite_code"]}),
        )
        .await;
    assert_eq!(code, 200);
    let contact = recv_matching_event(&mut alice_events, Duration::from_secs(4), |event| {
        event["event"] == "contact_updated"
    })
    .await;
    let bob_id = contact["data"]["contact"]["contact_id"].as_str().unwrap();
    assert_eq!(bob_api.post("/api/v1/account/lock", json!({})).await.0, 200);
    let (code, sent) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(bob_id)),
            json!({"body": "Keep sending during discovery"}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(sent["message"]["retry_pending"], true);

    let spare = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("spare"), true))
        .await
        .unwrap();
    let spare_addr = spare.listen_addr();
    // Only the spare makes an outbound connection. The seed keeps its advertisement.
    spare
        .overlay()
        .connect_peer(&relay.peer_spec())
        .await
        .unwrap();
    spare.shutdown().await;
    let stalled_listener = TcpListener::bind(spare_addr).await.unwrap();
    let stalled_clients = tokio::time::timeout(Duration::from_secs(4), async {
        let alice_or_bob = stalled_listener.accept().await.unwrap().0;
        let other = stalled_listener.accept().await.unwrap().0;
        (alice_or_bob, other)
    })
    .await
    .expect("both clients entered relay discovery");
    for client in [&alice, &bob] {
        assert!(
            client
                .overlay()
                .peers()
                .await
                .iter()
                .all(|peer| peer.addr != spare_addr.to_string()),
            "the spare must be a discovery candidate, with no existing tunnel"
        );
    }

    let message_id = sent["message"]["message_id"].as_str().unwrap();
    let entry_id = format!("dm:{message_id}");
    let vault = VaultDb::open_existing(&alice_dir, passphrase.as_bytes()).unwrap();
    let mut retry = vault.get_outbox_entry(&entry_id).unwrap().unwrap();
    retry.next_retry_ms = 0;
    vault.enqueue_outbox(&retry).unwrap();
    wait_until(Duration::from_secs(3), || async {
        vault
            .get_outbox_entry(&entry_id)
            .unwrap()
            .is_some_and(|current| current.attempts > retry.attempts)
    })
    .await;
    assert_eq!(
        bob_api
            .post("/api/v1/account/unlock", json!({"passphrase": passphrase}))
            .await
            .0,
        200
    );
    let delivered = recv_matching_event(&mut bob_events, Duration::from_secs(3), |event| {
        event["event"] == "dm_message" && event["data"]["message"]["message_id"] == message_id
    })
    .await;
    assert_eq!(
        delivered["data"]["message"]["body"],
        "Keep sending during discovery"
    );
    recv_matching_event(&mut alice_events, Duration::from_secs(3), |event| {
        event["event"] == "dm_receipt"
            && event["data"]["message_id"] == message_id
            && event["data"]["receipt_state"] == "DeliveredToRecipient"
    })
    .await;
    alice.shutdown().await;
    bob.shutdown().await;
    drop(stalled_clients);
    relay.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn queued_dm_retries_while_an_invite_lookup_waits() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let alice_dir = tmp.path().join("alice");
    let alice = DaemonHandle::spawn(fast_daemon_config(&alice_dir, false))
        .await
        .unwrap();
    let bob = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("bob"), false))
        .await
        .unwrap();
    let alice_api = IpcTestClient::from_handle(&alice);
    let bob_api = IpcTestClient::from_handle(&bob);
    let mut alice_events = alice_api.subscribe_ndjson().await;
    let passphrase = "outbox-lookup-test";
    for (api, alias) in [(&alice_api, "Alice"), (&bob_api, "Bob")] {
        assert_eq!(
            api.post(
                "/api/v1/peers/connect",
                json!({"addr": relay.peer_spec(), "relay": true}),
            )
            .await
            .0,
            200
        );
        assert_eq!(
            api.post(
                "/api/v1/account/create",
                json!({"alias": alias, "passphrase": passphrase}),
            )
            .await
            .0,
            200
        );
    }
    let (status, invite) = alice_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(
        bob_api
            .post(
                "/api/v1/invites/accept",
                json!({"invite_code": invite["invite_code"]}),
            )
            .await
            .0,
        200
    );
    let contact = recv_matching_event(&mut alice_events, Duration::from_secs(4), |event| {
        event["event"] == "contact_updated"
    })
    .await;
    let bob_id = contact["data"]["contact"]["contact_id"].as_str().unwrap();
    assert_eq!(bob_api.post("/api/v1/account/lock", json!({})).await.0, 200);
    let (status, sent) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(bob_id)),
            json!({"body": "Retry while the next invite is waiting"}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(sent["message"]["retry_pending"], true);
    let message_id = sent["message"]["message_id"].as_str().unwrap();
    let entry_id = format!("dm:{message_id}");
    let vault = VaultDb::open_existing(&alice_dir, passphrase.as_bytes()).unwrap();

    // This second invite is deliberately never accepted.
    assert_eq!(
        alice_api.post("/api/v1/invites/create", json!({})).await.0,
        200
    );
    let lookup_started = Arc::new(Notify::new());
    let hold_lookup = Arc::new(Semaphore::new(0));
    relay
        .overlay()
        .set_call_handler({
            let lookup_started = Arc::clone(&lookup_started);
            let hold_lookup = Arc::clone(&hold_lookup);
            Arc::new(move |call| {
                let lookup_started = Arc::clone(&lookup_started);
                let hold_lookup = Arc::clone(&hold_lookup);
                Box::pin(async move {
                    if let AppCall::DhtGet { subkey, .. } = call
                        && subkey == wbg_dht::INVITE_RESPONSE_SUBKEY
                    {
                        lookup_started.notify_one();
                        let _ = hold_lookup.acquire().await;
                    }
                    AppReply::Error {
                        message: "Lookup deliberately unavailable in this test".to_owned(),
                    }
                })
            })
        })
        .await;
    tokio::time::timeout(Duration::from_secs(3), lookup_started.notified())
        .await
        .expect("the pending invite lookup reached the relay");

    let mut retry = vault.get_outbox_entry(&entry_id).unwrap().unwrap();
    retry.next_retry_ms = 0;
    vault.enqueue_outbox(&retry).unwrap();
    wait_until(Duration::from_secs(3), || async {
        vault
            .get_outbox_entry(&entry_id)
            .unwrap()
            .is_some_and(|current| current.attempts > retry.attempts)
    })
    .await;
    hold_lookup.close();

    assert_eq!(
        bob_api
            .post("/api/v1/account/unlock", json!({"passphrase": passphrase}))
            .await
            .0,
        200
    );
    recv_matching_event(&mut alice_events, Duration::from_secs(3), |event| {
        event["event"] == "dm_receipt"
            && event["data"]["message_id"] == message_id
            && event["data"]["receipt_state"] == "DeliveredToRecipient"
    })
    .await;
    alice.shutdown().await;
    bob.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn queued_dm_retries_while_another_contacts_route_waits() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let alice_dir = tmp.path().join("alice");
    let alice = DaemonHandle::spawn(fast_daemon_config(&alice_dir, false))
        .await
        .unwrap();
    let bob = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("bob"), false))
        .await
        .unwrap();
    let carol = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("carol"), false))
        .await
        .unwrap();
    let alice_api = IpcTestClient::from_handle(&alice);
    let bob_api = IpcTestClient::from_handle(&bob);
    let carol_api = IpcTestClient::from_handle(&carol);
    let mut alice_events = alice_api.subscribe_ndjson().await;
    let passphrase = "outbox-contact-test";
    for (api, alias) in [
        (&alice_api, "Alice"),
        (&bob_api, "Bob"),
        (&carol_api, "Carol"),
    ] {
        assert_eq!(
            api.post(
                "/api/v1/peers/connect",
                json!({"addr": relay.peer_spec(), "relay": true}),
            )
            .await
            .0,
            200
        );
        assert_eq!(
            api.post(
                "/api/v1/account/create",
                json!({"alias": alias, "passphrase": passphrase}),
            )
            .await
            .0,
            200
        );
    }

    let vault = VaultDb::open_existing(&alice_dir, passphrase.as_bytes()).unwrap();
    let mut queued = Vec::new();
    for (api, alias) in [(&bob_api, "Bob"), (&carol_api, "Carol")] {
        let (status, invite) = alice_api.post("/api/v1/invites/create", json!({})).await;
        assert_eq!(status, 200);
        assert_eq!(
            api.post(
                "/api/v1/invites/accept",
                json!({"invite_code": invite["invite_code"]}),
            )
            .await
            .0,
            200
        );
        let accepted = recv_matching_event(&mut alice_events, Duration::from_secs(4), |event| {
            event["event"] == "contact_updated" && event["data"]["contact"]["alias"] == alias
        })
        .await;
        let contact = &accepted["data"]["contact"];
        if alias == "Bob" {
            assert_eq!(
                alice_api
                    .post(
                        "/api/v1/contacts/verify",
                        json!({"contact_id": contact["contact_id"], "safety_code": contact["safety_code"]}),
                    )
                    .await
                    .0,
                200
            );
        }
        assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);
        let id = pct_seg(contact["contact_id"].as_str().unwrap());
        let (status, sent) = alice_api
            .post(
                &format!("/api/v1/dms/{id}/send"),
                json!({"body": format!("Queued for {alias}")}),
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(sent["message"]["retry_pending"], true);
        let message_id = sent["message"]["message_id"].as_str().unwrap().to_owned();
        let mut attempt = vault
            .get_outbox_entry(&format!("dm:{message_id}"))
            .unwrap()
            .unwrap();
        attempt.next_retry_ms = i64::MAX as u64;
        vault.enqueue_outbox(&attempt).unwrap();
        queued.push((message_id, attempt));
    }

    let lookup_started = Arc::new(Notify::new());
    let hold_lookup = Arc::new(Semaphore::new(0));
    relay
        .overlay()
        .set_call_handler({
            let lookup_started = Arc::clone(&lookup_started);
            let hold_lookup = Arc::clone(&hold_lookup);
            Arc::new(move |call| {
                let lookup_started = Arc::clone(&lookup_started);
                let hold_lookup = Arc::clone(&hold_lookup);
                Box::pin(async move {
                    if matches!(call, AppCall::DhtGet { subkey: 0, .. }) {
                        lookup_started.notify_one();
                        let _ = hold_lookup.acquire().await;
                    }
                    AppReply::Error {
                        message: "Route lookup deliberately unavailable in this test".to_owned(),
                    }
                })
            })
        })
        .await;

    // Bob's verified route is looked up first. Carol uses her existing route.
    let [(_, slow), (message_id, fast)] = queued.as_mut_slice() else {
        panic!("the test needs exactly two queued messages");
    };
    for (entry, due) in [(&mut *slow, 0), (&mut *fast, 1)] {
        entry.next_retry_ms = due;
        vault.enqueue_outbox(entry).unwrap();
    }
    tokio::time::timeout(Duration::from_secs(3), lookup_started.notified())
        .await
        .expect("Bob's route lookup reached the relay");
    wait_until(Duration::from_millis(900), || async {
        vault
            .get_outbox_entry(&fast.entry_id)
            .unwrap()
            .is_some_and(|current| current.attempts > fast.attempts)
    })
    .await;
    assert_eq!(
        vault
            .get_outbox_entry(&slow.entry_id)
            .unwrap()
            .unwrap()
            .attempts,
        slow.attempts,
        "the other DM must retry before Bob's route lookup finishes"
    );
    hold_lookup.close();

    assert_eq!(
        carol_api
            .post("/api/v1/account/unlock", json!({"passphrase": passphrase}))
            .await
            .0,
        200
    );
    recv_matching_event(&mut alice_events, Duration::from_secs(3), |event| {
        event["event"] == "dm_receipt"
            && event["data"]["message_id"] == message_id.as_str()
            && event["data"]["receipt_state"] == "DeliveredToRecipient"
    })
    .await;
    alice.shutdown().await;
    bob.shutdown().await;
    carol.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn saved_gif_is_previewed_locally_and_staged_for_another_dm() {
    let tmp = TempDir::new().unwrap();
    let mut alice_config = fast_daemon_config(&tmp.path().join("alice"), false);
    alice_config.media_quota_bytes = 4_096;
    let alice = DaemonHandle::spawn(alice_config).await.unwrap();
    let mut bob_config = fast_daemon_config(&tmp.path().join("bob"), false);
    bob_config.mobile_media_controls = true;
    let mut bob = DaemonHandle::spawn(bob_config).await.unwrap();
    let cara = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("cara"), false))
        .await
        .unwrap();
    let alice_api = IpcTestClient::from_handle(&alice);
    let bob_api = IpcTestClient::from_handle(&bob);
    let cara_api = IpcTestClient::from_handle(&cara);
    let mut cara_events = cara_api.subscribe_ndjson().await;
    let mut ids = Vec::new();
    for (api, alias) in [
        (&alice_api, "Alice"),
        (&bob_api, "Bob"),
        (&cara_api, "Cara"),
    ] {
        let (code, account) = api
            .post(
                "/api/v1/account/create",
                json!({"alias": alias, "passphrase": "saved-gif-test"}),
            )
            .await;
        assert_eq!(code, 200);
        ids.push(account["account_id"].as_str().unwrap().to_owned());
    }
    for (api, contact_id) in [(&bob_api, &ids[1]), (&cara_api, &ids[2])] {
        let (code, invite) = alice_api.post("/api/v1/invites/create", json!({})).await;
        assert_eq!(code, 200);
        assert_eq!(
            api.post(
                "/api/v1/invites/accept",
                json!({"invite_code": invite["invite_code"]})
            )
            .await
            .0,
            200
        );
        wait_until(Duration::from_secs(4), || async {
            alice_api.get("/api/v1/contacts").await.1["contacts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|contact| contact["contact_id"] == *contact_id)
        })
        .await;
    }

    let gif = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";
    let (code, uploaded) = alice_api
        .post(
            "/api/v1/media/upload",
            json!({
                "filename": "Lantern.gif", "mime": "image/gif", "data_b64": gif, "contact_id": ids[1],
            }),
        )
        .await;
    assert_eq!(code, 200);
    let webm = STANDARD.encode([
        0x1a, 0x45, 0xdf, 0xa3, 0x87, 0x42, 0x82, 0x84, b'w', b'e', b'b', b'm',
    ]);
    let (code, uploaded_video) = alice_api
        .post(
            "/api/v1/media/upload",
            json!({
                "filename": "Lantern clip.webm", "mime": "video/webm", "data_b64": webm,
            }),
        )
        .await;
    assert_eq!(code, 200);
    let attributed = |upload: &Value, page_id, file_name: &str, data: &str| {
        let mut value = upload["attachment"].clone();
        value["commons_source"] = json!({
            "page_id": page_id,
            "revision": hex::encode(sha1::Sha1::digest(STANDARD.decode(data).unwrap())),
            "page_url": format!("https://commons.wikimedia.org/wiki/File:{file_name}"),
            "license": "CC0", "creator": "Test creator",
        });
        value
    };
    let mut saved_gif = attributed(&uploaded, 81, "Lantern_loop.gif", gif);
    saved_gif["alt_text"] = json!("A lantern flickers in the wind.");
    let saved_video = attributed(&uploaded_video, 82, "Lantern_clip.webm", &webm);
    let mut mislabeled = attributed(&uploaded_video, 83, "Wrong_copy.webm", &webm);
    mislabeled["commons_source"]["revision"] = json!("0".repeat(40));
    let mut attachments = vec![saved_gif.clone(), saved_video.clone(), mislabeled];
    let video_formats = [
        ("webm", "video/webm"),
        ("mp4", "video/mp4"),
        ("ogv", "video/ogg"),
        ("mov", "video/quicktime"),
        ("m4v", "video/x-m4v"),
        ("mkv", "video/matroska"),
        ("legacy.mkv", "video/x-matroska"),
    ];
    let clip_contents = |extension: &str| match extension {
        "mp4" => "video inventory fixture original",
        "ogv" => "video inventory fixture longer original",
        _ => "video inventory fixture",
    };
    for (extension, mime) in video_formats
        .into_iter()
        .chain([("bin", "application/octet-stream")])
    {
        let contents = clip_contents(extension);
        let (code, uploaded) = alice_api
            .post(
                "/api/v1/media/upload",
                json!({
                    "filename": format!("Uploaded lantern.{extension}"),
                    "mime": mime,
                    "data_b64": STANDARD.encode(contents),
                }),
            )
            .await;
        assert_eq!(code, 200);
        attachments.push(uploaded["attachment"].clone());
    }
    let still = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==";
    let (code, uploaded_image) = alice_api
        .post(
            "/api/v1/media/upload",
            json!({"filename": "Lantern.png", "mime": "image/png", "data_b64": still}),
        )
        .await;
    assert_eq!(code, 200);
    let image_index = attachments.len();
    let mut uploaded_image = uploaded_image["attachment"].clone();
    uploaded_image["alt_text"] = json!("A lantern on the pier.");
    attachments.push(uploaded_image.clone());
    let bob_path = format!("/api/v1/dms/{}", pct_seg(&ids[1]));
    let cara_path = format!("/api/v1/dms/{}", pct_seg(&ids[2]));
    // The sender can offer two independent uploads, never a missing original,
    // the same key under a different encoding, a chain or a second alternative.
    let standalone_clip = attachments[3].clone();
    let larger = attachments[4].clone();
    attachments[3]["smaller_video_for"] = larger["blob_cid"].clone();
    let small = &attachments[3];
    let mut same_key = larger.clone();
    same_key["media_key"] = json!(hex::encode_upper(
        wbg_crypto::decode_wbg0_fixed::<32>(small["media_key"].as_str().unwrap()).unwrap()
    ));
    let mut middle = larger.clone();
    middle["smaller_video_for"] = attachments[5]["blob_cid"].clone();
    let mut second = attachments[6].clone();
    second["smaller_video_for"] = larger["blob_cid"].clone();
    let mut attributed_video = larger.clone();
    attributed_video["commons_source"] = saved_video["commons_source"].clone();
    let mut equal = larger.clone();
    equal["total_bytes"] = small["total_bytes"].clone();
    for invalid in [
        json!([small]),
        json!([small, same_key]),
        json!([small, middle, attachments[5]]),
        json!([small, larger, second]),
        json!([small, attributed_video]),
        json!([small, equal]),
    ] {
        let (code, _) = alice_api
            .post(&format!("{bob_path}/send"), json!({"attachments":invalid}))
            .await;
        assert_eq!(code, 400);
    }
    // A newly staged capability is already bound to Bob before its first send.
    assert_eq!(
        alice_api
            .post(
                &format!("{cara_path}/send"),
                json!({"attachments":[saved_gif]})
            )
            .await,
        (403, json!({"error":"attachment_audience_mismatch"}))
    );
    let mut invalid_image = uploaded_image.clone();
    invalid_image["alt_text"] = json!("🌊".repeat(129));
    assert_eq!(
        alice_api
            .post(
                &format!("{bob_path}/send"),
                json!({ "attachments": [invalid_image] }),
            )
            .await
            .0,
        400
    );
    let (code, source) = alice_api
        .post(
            &format!("{bob_path}/send"),
            json!({
                "attachments": attachments, "body": "Saved media",
            }),
        )
        .await;
    assert_eq!(code, 200);
    let message_id = source["message"]["message_id"].as_str().unwrap();
    let inventory = "/api/v1/media/list-local";
    let video_from_this_dm = json!({"video_filter": {"query": "LANTERN CLIP", "current_contact_id": ids[1], "offline_only": true}});
    let (code, videos) = alice_api.post(inventory, video_from_this_dm.clone()).await;
    assert_eq!(code, 200);
    let videos = videos["entries"].as_array().unwrap();
    assert_eq!(videos.len(), 1);
    let video = &videos[0];
    assert_eq!(video["message_id"], message_id);
    assert_eq!(video["attachment_index"], 1);
    assert_eq!(video["from_current_dm"], true);
    assert_eq!(video["commons_source"], saved_video["commons_source"]);
    assert!(video["stored_bytes"].as_u64().unwrap() > 0);
    assert!(video.get("media_key").is_none());
    let upload_filter =
        json!({"query": "UPLOADED LANTERN.", "current_contact_id": ids[1], "offline_only": true});
    let (code, uploaded_videos) = alice_api
        .post(inventory, json!({"video_filter": upload_filter}))
        .await;
    assert_eq!(code, 200);
    let uploaded_videos = uploaded_videos["entries"].as_array().unwrap();
    assert_eq!(uploaded_videos.len(), video_formats.len());
    // The inventory ranks larger stored copies first. Equal sizes keep
    // their attachment order, including the smaller WebM alternative.
    let mut expected_formats = video_formats;
    expected_formats.sort_by_key(|(ext, _)| std::cmp::Reverse(clip_contents(ext).len()));
    for (entry, (extension, mime)) in uploaded_videos.iter().zip(expected_formats) {
        assert_eq!(entry["filename"], format!("Uploaded lantern.{extension}"));
        let path = format!(
            "/media/video/{}/{}/local",
            pct_seg(message_id),
            entry["attachment_index"]
        );
        let (headers, body) = alice_api.video_range(&path, "bytes=6-14").await;
        assert!(headers.starts_with("HTTP/1.1 206 "));
        assert!(
            headers
                .to_ascii_lowercase()
                .lines()
                .any(|header| header == format!("content-type: {mime}"))
        );
        assert_eq!(body, b"inventory");
        assert_eq!(entry["message_id"], message_id);
        assert_eq!(entry["contact_id"], ids[1]);
        assert_eq!(entry["uploaded_video"], true);
        assert_eq!(entry["from_current_dm"], true);
        assert!(entry["stored_bytes"].as_u64().unwrap() > 0);
        assert!(entry.get("commons_source").is_none());
        assert!(entry.get("media_key").is_none());
    }
    let (_, excluded) = alice_api
        .post(
            inventory,
            json!({"video_filter": {"query": "Uploaded lantern", "exclude_contact_id": ids[1]}}),
        )
        .await;
    assert_eq!(excluded["entries"], json!([]));
    let uploaded_clip = &source["message"]["attachments"][3];
    assert_eq!(uploaded_clip["smaller_video_for"], larger["blob_cid"]);
    let clip_cid = &uploaded_clip["blob_cid"];
    let video_path = format!("/api/v1/messages/{}/attachments/3", pct_seg(message_id));
    let stage_video = format!("{video_path}/stage-saved-video");
    let mut copy_video =
        json!({"contact_id": ids[2], "blob_cid": clip_cid, "user_consented": false});
    assert_eq!(
        alice_api.post(&stage_video, copy_video.clone()).await.0,
        403
    );
    copy_video["user_consented"] = json!(true);
    copy_video["blob_cid"] = saved_video["blob_cid"].clone();
    assert_eq!(
        alice_api.post(&stage_video, copy_video.clone()).await.0,
        409
    );
    let stage_commons_as_upload = format!(
        "/api/v1/messages/{}/attachments/1/stage-saved-video",
        pct_seg(message_id)
    );
    assert_eq!(
        alice_api
            .post(&stage_commons_as_upload, copy_video.clone())
            .await
            .0,
        400
    );
    copy_video["blob_cid"] = clip_cid.clone();
    let (code, copied) = alice_api.post(&stage_video, copy_video.clone()).await;
    assert_eq!(code, 200);
    let copy = &copied["attachment"];
    assert_eq!(copy["mime"], uploaded_clip["mime"]);
    assert!(copy.get("smaller_video_for").is_none());
    assert_ne!(copy["blob_cid"], *clip_cid);
    assert_ne!(copy["media_key"], uploaded_clip["media_key"]);
    let (code, read) = alice_api
        .post(
            "/api/v1/media/download",
            json!({"attachment": copy, "local_only": true}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(
        read["data_b64"],
        STANDARD.encode(b"video inventory fixture")
    );
    let images = json!({"image_filter": {"query": "LANTERN", "current_contact_id": ids[1], "offline_only": true}});
    let (status, result) = alice_api.post(inventory, images.clone()).await;
    assert_eq!(status, 200);
    let entries = result["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let image = &entries[0];
    assert_eq!(image["message_id"], message_id);
    assert_eq!(image["attachment_index"], image_index);
    assert_eq!(image["mime"], "image/png");
    assert_eq!(image["alt_text"], uploaded_image["alt_text"]);
    assert_eq!(image["contact_id"], ids[1]);
    assert_eq!(image["from_current_dm"], true);
    assert!(image["stored_bytes"].as_u64().unwrap() > 0);
    assert!(image.get("media_key").is_none());
    let mut both_filters = images;
    both_filters["video_filter"] = upload_filter;
    assert_eq!(alice_api.post(inventory, both_filters).await.0, 400);

    let reference = json!({
        "message_id": message_id, "attachment_index": image_index, "blob_cid": image["blob_cid"],
        "alt_text": "A pier lantern seen from the water.",
    });
    let send = json!({"reused_images": [reference], "operation_id": "ab".repeat(16)});
    let send_image = format!("{bob_path}/send-once");
    let wrong_dm = format!("{cara_path}/send-once");
    assert_eq!(alice_api.post(&wrong_dm, send.clone()).await.0, 403);
    let (status, sent) = alice_api.post(&send_image, send.clone()).await;
    assert_eq!(status, 200);
    let mut description_changed = uploaded_image.clone();
    description_changed["alt_text"] = json!("A pier lantern seen from the water.");
    assert_eq!(sent["message"]["attachments"][0], description_changed);
    let (status, replayed) = alice_api.post(&send_image, send).await;
    assert_eq!(status, 200);
    assert_eq!(
        replayed["message"]["message_id"],
        sent["message"]["message_id"]
    );

    let stage_image = format!(
        "/api/v1/messages/{}/attachments/{image_index}/stage-saved-image",
        pct_seg(message_id)
    );
    let mut copy_request = json!({
        "contact_id": ids[2], "blob_cid": image["blob_cid"], "user_consented": false,
    });
    assert_eq!(
        alice_api.post(&stage_image, copy_request.clone()).await.0,
        403
    );
    copy_request["user_consented"] = json!(true);
    let (status, saved_image) = alice_api.post(&stage_image, copy_request).await;
    assert_eq!(status, 200);
    assert_ne!(saved_image["attachment"]["blob_cid"], image["blob_cid"]);
    assert_eq!(
        saved_image["attachment"]["alt_text"],
        uploaded_image["alt_text"]
    );
    let (status, readback) = alice_api
        .post(
            "/api/v1/media/download",
            json!({"attachment": saved_image["attachment"], "local_only": true}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(readback["data_b64"], still);
    let source_path = format!("/api/v1/messages/{}/attachments/0", pct_seg(message_id));
    let preview = format!("{source_path}/preview-saved-gif");
    let stage = format!("{source_path}/stage-saved-gif");
    let (code, saved) = alice_api
        .post(
            "/api/v1/media/list-local",
            json!({
                "gif_filter": {"query": "LANTERN", "exclude_contact_id": ids[2]},
            }),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(saved["entries"][0]["message_id"], message_id);
    assert_eq!(saved["entries"][0]["conversation"], "Bob");
    assert!(saved["entries"][0].get("media_key").is_none());
    let current_gif_filter =
        json!({"gif_filter": {"query": "lantern", "current_contact_id": ids[1]}});
    let (code, current) = alice_api
        .post("/api/v1/media/list-local", current_gif_filter.clone())
        .await;
    assert_eq!(code, 200);
    let original = &source["message"]["attachments"][0];
    let mut oversized = original.clone();
    oversized["chunk_count"] = json!(1025);
    oversized["total_bytes"] = json!(1025 * wbg_crypto::MEDIA_CHUNK_BYTES);
    assert_eq!(
        alice_api
            .post("/api/v1/media/download", json!({ "attachment": oversized }))
            .await
            .0,
        400
    );
    assert_eq!(current["entries"][0]["message_id"], message_id);
    assert_eq!(current["entries"][0]["from_current_dm"], true);
    assert_eq!(current["entries"][0]["blob_cid"], original["blob_cid"]);
    assert_eq!(current["entries"][0]["alt_text"], saved_gif["alt_text"]);
    assert_eq!(
        current["entries"][0]["commons_source"],
        saved_gif["commons_source"]
    );
    assert!(current["entries"][0].get("media_key").is_none());
    let mut offline_gif_filter = current_gif_filter.clone();
    offline_gif_filter["gif_filter"]["offline_only"] = json!(true);
    offline_gif_filter["gif_filter"]["include_relay_candidates"] = json!(true);
    assert_eq!(
        alice_api
            .post("/api/v1/media/list-local", offline_gif_filter.clone())
            .await,
        (200, current),
    );
    let reuse = json!({"reused_gifs": [{
        "message_id": message_id, "attachment_index": 0, "blob_cid": original["blob_cid"],
    }]});
    // Neither pasting the original capability nor changing its encoding
    // may bypass the audience check on the saved-reference route.
    for field in ["media_key", "blob_cid"] {
        let mut mixed = original.clone();
        mixed["media_key"] = json!(hex::encode([17_u8; 32]));
        mixed["blob_cid"] = json!(hex::encode([18_u8; 32]));
        let decoded =
            wbg_crypto::decode_wbg0_fixed::<32>(original[field].as_str().unwrap()).unwrap();
        mixed[field] = json!(hex::encode_upper(decoded));
        assert_eq!(
            alice_api
                .post(&format!("{cara_path}/send"), json!({"attachments":[mixed]}))
                .await,
            (403, json!({"error":"attachment_audience_mismatch"}))
        );
    }
    assert_eq!(
        alice_api
            .post(&format!("{cara_path}/send"), reuse.clone())
            .await
            .0,
        403
    );
    let mut changed = reuse.clone();
    changed["reused_gifs"][0]["blob_cid"] = uploaded_video["attachment"]["blob_cid"].clone();
    assert_eq!(
        alice_api.post(&format!("{bob_path}/send"), changed).await.0,
        409
    );
    for (query, exclude) in [("lantern", &ids[1]), ("different name", &ids[2])] {
        assert_eq!(
            alice_api
                .post(
                    "/api/v1/media/list-local",
                    json!({
                        "gif_filter": {"query": query, "exclude_contact_id": exclude},
                    })
                )
                .await
                .1["entries"],
            json!([])
        );
    }
    let (code, opened) = alice_api.post(&preview, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(opened["data_b64"], gif);
    assert_eq!(cara_api.post(&preview, json!({})).await.0, 404);
    assert_eq!(
        alice_api
            .post(
                &stage,
                json!({"contact_id": ids[2], "user_consented": false})
            )
            .await
            .0,
        403
    );
    let consent = json!({"contact_id": ids[2], "user_consented": true});
    let (code, staged) = alice_api.post(&stage, consent.clone()).await;
    assert_eq!(code, 200);
    let copy = &staged["attachment"];
    assert_ne!(copy["media_key"], uploaded["attachment"]["media_key"]);
    assert_ne!(copy["blob_cid"], uploaded["attachment"]["blob_cid"]);
    assert_eq!(copy["alt_text"], saved_gif["alt_text"]);
    assert_eq!(staged["relays_attempted"], 0);
    assert_eq!(
        alice_api.get(&format!("{cara_path}/messages")).await.1["messages"],
        json!([])
    );
    assert_eq!(
        alice_api
            .post(
                "/api/v1/media/download",
                json!({
                    "attachment": copy, "local_only": true,
                })
            )
            .await
            .1["data_b64"],
        gif
    );
    let (code, sent) = alice_api
        .post(
            &format!("{cara_path}/send"),
            json!({
                "attachments": [copy], "body": "A saved GIF with a new message",
            }),
        )
        .await;
    assert_eq!(code, 200);
    let received = recv_matching_event(&mut cara_events, Duration::from_secs(3), |event| {
        event["event"] == "dm_message"
            && event["data"]["message"]["message_id"] == sent["message"]["message_id"]
    })
    .await;
    assert_eq!(received["data"]["message"]["attachments"][0], *copy);

    for (index, file_name, original) in [
        (0, "Lantern%20loop.gif", &saved_gif),
        (1, "Lantern%20clip.webm", &saved_video),
    ] {
        let url = format!("https://commons.wikimedia.org/wiki/File:{file_name}");
        let (code, lookup) = alice_api
            .post(
                "/api/v1/media/list-local",
                json!({
                    "commons_filter": {"url": url, "exclude_contact_id": ids[2]},
                }),
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(lookup["entries"][0]["message_id"], message_id);
        assert_eq!(lookup["entries"][0]["attachment_index"], index);
        assert_eq!(
            lookup["entries"][0]["commons_source"],
            original["commons_source"]
        );
        assert!(lookup["entries"][0].get("media_key").is_none());
        let stage = format!(
            "/api/v1/messages/{}/attachments/{index}/stage-saved-commons",
            pct_seg(message_id)
        );
        let (code, staged) = alice_api
            .post(
                &stage,
                json!({
                    "contact_id": ids[2], "url": url, "user_consented": true,
                }),
            )
            .await;
        assert_eq!(code, 200);
        let copy = &staged["attachment"];
        assert_eq!(copy["commons_source"], original["commons_source"]);
        assert_eq!(copy["mime"], original["mime"]);
        assert_ne!(copy["media_key"], original["media_key"]);
        assert_ne!(copy["blob_cid"], original["blob_cid"]);
        assert_eq!(staged["relays_attempted"], 0);
    }
    let wrong_path = format!(
        "/api/v1/messages/{}/attachments/2/stage-saved-commons",
        pct_seg(message_id)
    );
    assert_eq!(alice_api.post(&wrong_path, json!({
        "contact_id": ids[2], "url": "https://commons.wikimedia.org/wiki/File:Wrong_copy.webm",
        "user_consented": true,
    })).await.0, 409);
    assert_eq!(alice_api.post(&wrong_path, json!({
        "contact_id": ids[2], "url": "https://commons.wikimedia.org/wiki/File:Different.webm",
        "user_consented": true,
    })).await.0, 404);

    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    assert_eq!(
        alice_api
            .post(
                "/api/v1/peers/connect",
                json!({"addr": relay.peer_spec(), "relay": true}),
            )
            .await
            .0,
        200
    );
    let (code, restored) = alice_api
        .post(
            &format!("{source_path}/restore-relay-copy"),
            json!({"user_consented": true}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(restored["replicas_stored"], 1);
    let (code, video_replica) = alice_api
        .post(
            &format!("{video_path}/restore-relay-copy"),
            json!({"user_consented": true}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(video_replica["replicas_stored"], 1);
    assert_eq!(
        alice_api
            .post(&format!("{video_path}/remove-local"), json!({}))
            .await
            .0,
        200
    );
    assert_eq!(
        alice_api.post(&stage_video, copy_video.clone()).await.0,
        404
    );
    copy_video["allow_relay"] = json!(true);
    let (code, relay_video) = alice_api.post(&stage_video, copy_video).await;
    assert_eq!(code, 200);
    assert_ne!(relay_video["attachment"]["blob_cid"], *clip_cid);
    let (code, read) = alice_api
        .post(
            "/api/v1/media/download",
            json!({"attachment": relay_video["attachment"], "local_only": true}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(
        read["data_b64"],
        STANDARD.encode(b"video inventory fixture")
    );
    let relay_preview = format!("{source_path}/preview-relay-gif");
    let preview_consent = json!({"user_consented": true});
    assert_eq!(
        bob_api
            .post(
                "/api/v1/peers/connect",
                json!({"addr": relay.peer_spec(), "relay": true}),
            )
            .await
            .0,
        200
    );
    assert_eq!(bob_api.post(&relay_preview, json!({})).await.0, 403);
    assert_eq!(
        cara_api
            .post(&relay_preview, preview_consent.clone())
            .await
            .0,
        404
    );
    let alice_path = format!("/api/v1/dms/{}/messages", pct_seg(&ids[0]));
    wait_until(Duration::from_secs(3), || async {
        bob_api.get(&alice_path).await.1["messages"]
            .as_array()
            .is_some_and(|messages| {
                messages.iter().any(|message| {
                    message["message_id"] == message_id
                        && message["attachments"][3]["smaller_video_for"] == larger["blob_cid"]
                })
            })
    })
    .await;
    let (code, opened) = bob_api.post(&relay_preview, preview_consent.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(opened["data_b64"], gif);
    assert_eq!(opened["available_offline"], false);
    assert_eq!(bob_api.post(&preview, json!({})).await.0, 404);
    assert_eq!(
        alice_api
            .post(&format!("{source_path}/remove-local"), json!({}))
            .await
            .0,
        200
    );
    assert_eq!(alice_api.post(&preview, json!({})).await.0, 404);
    assert_eq!(alice_api.post(&stage, consent).await.0, 404);
    let mut filter = json!({"query": "lantern", "exclude_contact_id": ids[2]});
    let (_, offline) = alice_api
        .post(inventory, json!({"gif_filter": filter}))
        .await;
    assert_eq!(offline["entries"], json!([]));
    filter["include_relay_candidates"] = json!(true);
    let (code, matches) = alice_api
        .post(inventory, json!({"gif_filter": filter}))
        .await;
    assert_eq!(code, 200);
    assert_eq!(matches["entries"][0]["message_id"], message_id);
    assert_eq!(matches["entries"][0]["stored_bytes"], 0);
    assert!(matches["entries"][0].get("media_key").is_none());
    let (code, offline) = alice_api.post(inventory, offline_gif_filter).await;
    assert_eq!(code, 200);
    let offline_entries = offline["entries"].as_array().unwrap();
    assert_eq!(offline_entries.len(), 1);
    assert_eq!(
        offline_entries[0]["message_id"],
        sent["message"]["message_id"]
    );
    assert_eq!(offline_entries[0]["blob_cid"], copy["blob_cid"]);

    let mut relay_share = json!({
        "contact_id": ids[2], "user_consented": false, "allow_relay": true,
    });
    assert_eq!(alice_api.post(&stage, relay_share.clone()).await.0, 403);
    relay_share["user_consented"] = json!(true);
    assert_eq!(cara_api.post(&stage, relay_share.clone()).await.0, 404);
    let messages = format!("{cara_path}/messages");
    let (_, before) = alice_api.get(&messages).await;
    let (code, relay_gif) = alice_api.post(&stage, relay_share).await;
    assert_eq!(code, 200);
    let fresh = &relay_gif["attachment"];
    assert_ne!(fresh["blob_cid"], original["blob_cid"]);
    assert_ne!(fresh["media_key"], original["media_key"]);
    assert_eq!(fresh["commons_source"], saved_gif["commons_source"]);
    assert_eq!(
        alice_api
            .post(
                "/api/v1/media/download",
                json!({
                    "attachment": fresh, "local_only": true,
                })
            )
            .await
            .1["data_b64"],
        gif
    );
    assert_eq!(
        alice_api.get(&messages).await.1["messages"],
        before["messages"]
    );

    let url = "https://commons.wikimedia.org/wiki/File:Lantern_loop.gif";
    let filter = json!({"url": url, "exclude_contact_id": ids[2]});
    let (_, local_only) = alice_api
        .post(
            "/api/v1/media/list-local",
            json!({"commons_filter": filter}),
        )
        .await;
    assert_eq!(local_only["entries"], json!([]));
    let mut filter = filter;
    filter["include_relay_candidates"] = json!(true);
    let (code, candidates) = alice_api
        .post(
            "/api/v1/media/list-local",
            json!({"commons_filter": filter}),
        )
        .await;
    assert_eq!(code, 200);
    let candidate = &candidates["entries"][0];
    assert_eq!(candidate["message_id"], message_id);
    assert_eq!(candidate["stored_bytes"], 0);
    assert!(candidate.get("media_key").is_none());

    let commons_path = format!("{source_path}/stage-saved-commons");
    let mut share = json!({"url": url, "contact_id": ids[2], "user_consented": true});
    assert_eq!(alice_api.post(&commons_path, share.clone()).await.0, 404);
    share["allow_relay"] = json!(true);
    assert_eq!(cara_api.post(&commons_path, share.clone()).await.0, 404);
    share["user_consented"] = json!(false);
    assert_eq!(alice_api.post(&commons_path, share.clone()).await.0, 403);
    share["user_consented"] = json!(true);
    share["expected_revision"] = json!({
        "page_id": saved_gif["commons_source"]["page_id"],
        "revision": "f".repeat(40),
    });
    assert_eq!(alice_api.post(&commons_path, share.clone()).await.0, 409);
    share["expected_revision"]["revision"] = saved_gif["commons_source"]["revision"].clone();

    let (code, staged) = alice_api.post(&commons_path, share.clone()).await;
    assert_eq!(code, 200);
    let relay_copy = &staged["attachment"];
    assert_eq!(relay_copy["commons_source"], saved_gif["commons_source"]);
    assert_ne!(relay_copy["media_key"], original["media_key"]);
    assert_ne!(relay_copy["blob_cid"], original["blob_cid"]);
    assert_eq!(
        alice_api
            .post(
                "/api/v1/media/download",
                json!({"attachment": relay_copy, "local_only": true}),
            )
            .await
            .1["data_b64"],
        gif
    );
    assert_eq!(alice_api.post(&preview, json!({})).await.0, 404);
    let ciphertext_bytes =
        original["total_bytes"].as_u64().unwrap() + original["chunk_count"].as_u64().unwrap() * 16;
    let image_path = format!(
        "/api/v1/messages/{}/attachments/{image_index}",
        pct_seg(message_id)
    );
    let preview_image = format!("{image_path}/preview-image");
    let image_request = json!({"blob_cid": uploaded_image["blob_cid"]});
    assert_eq!(
        cara_api.post(&preview_image, image_request.clone()).await.0,
        404
    );
    assert_eq!(
        bob_api.post(&preview_image, image_request.clone()).await.0,
        404
    );
    assert_eq!(
        bob_api
            .post(&preview_image, json!({"blob_cid": original["blob_cid"]}))
            .await
            .0,
        409
    );
    let mut relay_image_request = image_request.clone();
    relay_image_request["allow_relay"] = json!(true);
    assert_eq!(
        bob_api
            .post(&preview_image, relay_image_request.clone())
            .await
            .0,
        403
    );
    let (code, restored_image) = alice_api
        .post(
            &format!("{image_path}/restore-relay-copy"),
            json!({"user_consented": true}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(restored_image["replicas_stored"], 1);
    let (_, before_image_preview) = bob_api.get("/api/v1/status").await;
    relay_image_request["user_consented"] = json!(true);
    let (code, opened_image) = bob_api.post(&preview_image, relay_image_request).await;
    assert_eq!(code, 200);
    assert_eq!(opened_image["mime"], "image/png");
    assert_eq!(opened_image["data_b64"], still);
    assert_eq!(opened_image["available_offline"], false);
    let (_, after_image_preview) = bob_api.get("/api/v1/status").await;
    assert_eq!(
        before_image_preview["media_storage"]["used_bytes"],
        after_image_preview["media_storage"]["used_bytes"]
    );

    // Bob reuses Alice's GIF in its original DM using only the message
    // reference. The saved copy retains its provider attribution.
    let reply_id = {
        let relay_api = IpcTestClient::from_handle(&relay);
        let used = |status: &Value| status["media_storage"]["used_bytes"].as_u64().unwrap();
        let relay_bytes = used(&relay_api.get("/api/v1/status").await.1);
        let send_back = format!("/api/v1/dms/{}/send", pct_seg(&ids[0]));
        let (code, reply) = bob_api.post(&send_back, reuse.clone()).await;
        assert_eq!(code, 200);
        let reply = &reply["message"];
        assert_ne!(reply["message_id"], message_id);
        assert_eq!(reply["attachments"], json!([original]));
        let history = format!("{bob_path}/messages");
        wait_until(Duration::from_secs(3), || async {
            alice_api.get(&history).await.1["messages"]
                .as_array()
                .is_some_and(|messages| {
                    messages.iter().any(|message| {
                        message["message_id"] == reply["message_id"]
                            && message["attachments"] == reply["attachments"]
                    })
                })
        })
        .await;
        assert_eq!(
            used(&bob_api.get("/api/v1/status").await.1),
            used(&after_image_preview)
        );
        assert_eq!(used(&relay_api.get("/api/v1/status").await.1), relay_bytes);
        reply["message_id"].as_str().unwrap().to_owned()
    };

    assert_dm_copy_quota(&alice_api, &relay, &source_path, &ids[2], ciphertext_bytes).await;
    relay.shutdown().await;
    assert_eq!(
        bob_api
            .post(
                &format!("{image_path}/keep-offline"),
                json!({"user_consented": true})
            )
            .await
            .0,
        200
    );
    let (code, local_image) = bob_api.post(&preview_image, image_request).await;
    assert_eq!(code, 200);
    assert_eq!(local_image["data_b64"], still);
    assert_eq!(local_image["available_offline"], true);

    let (code, cached) = bob_api.post(&relay_preview, preview_consent).await;
    assert_eq!(code, 200);
    assert_eq!(cached["data_b64"], gif);
    assert_eq!(cached["available_offline"], false);

    let (_, history) = alice_api
        .post("/api/v1/media/list-local", current_gif_filter)
        .await;
    assert_eq!(history["entries"][0]["from_current_dm"], true);
    assert_eq!(history["entries"][0]["stored_bytes"], 0);
    let (code, history) = alice_api
        .post(
            "/api/v1/media/list-local",
            json!({"commons_filter": {"url": url, "current_contact_id": ids[1]}}),
        )
        .await;
    assert_eq!(code, 200);
    let archived = &history["entries"][0];
    assert_eq!(archived["from_current_dm"], true);
    assert_eq!(archived["stored_bytes"], 0);
    assert_eq!(archived["blob_cid"], saved_gif["blob_cid"]);
    assert!(archived.get("media_key").is_none());

    let reuse_commons = json!({"reused_commons": [{
        "message_id": archived["message_id"], "attachment_index": archived["attachment_index"],
        "blob_cid": archived["blob_cid"], "url": url,
    }, {
        "message_id": message_id, "attachment_index": 1, "blob_cid": saved_video["blob_cid"],
        "url": "https://commons.wikimedia.org/wiki/File:Lantern%20clip.webm",
    }]});
    assert_eq!(
        alice_api
            .post(&format!("{cara_path}/send"), reuse_commons.clone())
            .await
            .0,
        403
    );
    let mut changed = reuse_commons.clone();
    changed["reused_commons"][0]["blob_cid"] = saved_video["blob_cid"].clone();
    assert_eq!(
        alice_api.post(&format!("{bob_path}/send"), changed).await.0,
        409
    );

    let (_, storage_before) = alice_api.get("/api/v1/status").await;
    let mut reuse_video = json!({"reused_videos": [{
        "message_id": message_id, "attachment_index": 3, "blob_cid": clip_cid,
    }]});
    assert_eq!(
        alice_api
            .post(&format!("{cara_path}/send"), reuse_video.clone())
            .await
            .0,
        403
    );
    reuse_video["operation_id"] = json!("cd".repeat(16));
    let (code, reused) = alice_api
        .post(&format!("{bob_path}/send-once"), reuse_video.clone())
        .await;
    assert_eq!(code, 200);
    assert_eq!(reused["message"]["attachments"], json!([standalone_clip]));
    let (code, retried) = alice_api
        .post(&format!("{bob_path}/send-once"), reuse_video.clone())
        .await;
    assert_eq!(code, 200);
    assert_eq!(
        retried["message"]["message_id"],
        reused["message"]["message_id"]
    );
    let mut changed_video = reuse_video.clone();
    changed_video["reused_videos"][0]["attachment_index"] = json!(4);
    assert_eq!(
        alice_api
            .post(&format!("{bob_path}/send-once"), changed_video)
            .await
            .0,
        409
    );
    let (code, sent) = alice_api
        .post(&format!("{bob_path}/send"), reuse.clone())
        .await;
    assert_eq!(code, 200);
    assert_eq!(sent["message"]["attachments"], json!([original]));
    let (code, sent) = alice_api
        .post(&format!("{bob_path}/send"), reuse_commons.clone())
        .await;
    assert_eq!(code, 200);
    assert_eq!(
        sent["message"]["attachments"],
        json!([saved_gif, saved_video])
    );
    let (_, storage_after) = alice_api.get("/api/v1/status").await;
    assert_eq!(
        storage_before["media_storage"]["used_bytes"],
        storage_after["media_storage"]["used_bytes"]
    );
    assert_eq!(
        alice_api
            .post(
                &format!("/api/v1/messages/{}/delete", pct_seg(message_id)),
                json!({})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        alice_api.post(&format!("{bob_path}/send"), reuse).await.0,
        404
    );
    assert_eq!(
        alice_api
            .post(&format!("{bob_path}/send"), reuse_commons)
            .await
            .0,
        404
    );
    reuse_video.as_object_mut().unwrap().remove("operation_id");
    assert_eq!(
        alice_api
            .post(&format!("{bob_path}/send"), reuse_video)
            .await
            .0,
        404
    );
    let reused_id = sent["message"]["message_id"].as_str().unwrap();
    assert_eq!(
        alice_api
            .post(
                &format!(
                    "/api/v1/messages/{}/attachments/1/remove-local",
                    pct_seg(reused_id)
                ),
                json!({}),
            )
            .await
            .0,
        200
    );
    let (_, offline) = alice_api.post(inventory, video_from_this_dm).await;
    assert_eq!(offline["entries"], json!([]));
    let cross_dm = json!({"query": "Lantern clip", "current_contact_id": ids[2]});
    let (_, local) = alice_api
        .post(inventory, json!({"video_filter": cross_dm}))
        .await;
    assert_eq!(local["entries"], json!([]));
    let mut cross_dm = cross_dm;
    cross_dm["include_relay_candidates"] = json!(true);
    let (code, relay_candidates) = alice_api
        .post(inventory, json!({"video_filter": cross_dm}))
        .await;
    assert_eq!(code, 200);
    assert_eq!(
        relay_candidates["entries"][0]["blob_cid"],
        saved_video["blob_cid"]
    );
    assert_eq!(relay_candidates["entries"][0]["stored_bytes"], 0);
    assert_eq!(relay_candidates["entries"][0]["from_current_dm"], false);
    tokio::time::timeout(
        Duration::from_secs(4),
        assert_android_image_export(&mut bob, &bob_api, &reply_id, gif),
    )
    .await
    .unwrap();
    alice.shutdown().await;
    bob.shutdown().await;
    cara.shutdown().await;
}

async fn assert_android_image_export(
    bob: &mut DaemonHandle,
    owner: &IpcTestClient,
    id: &str,
    gif: &str,
) {
    let bytes = STANDARD.decode(gif).unwrap();
    let path = format!("/media/image/{id}/0/gif/{}", bytes.len());
    let headers = "X-Wbg-Ui-Request: 1\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Dest: empty\r\nAccept: image/gif\r\n";
    let listen = "127.0.0.1:0".parse().unwrap();
    let paired = bob.spawn_headless_ui_gateway(listen).await.unwrap();
    let paired_cookie = pair_ui_gateway(bob, paired).await;
    let paired_headers = format!("Cookie: {paired_cookie}\r\n{headers}");
    assert_eq!(owner.get(&path).await.0, 404);
    assert_eq!(
        ui_gateway_with_headers(paired, "GET", &path, &paired_headers, None)
            .await
            .0,
        404
    );

    let token = "2b".repeat(32);
    let bootstrap = format!("X-Wbg-Ui-Bootstrap: {token}\r\n");
    let phone = bob
        .spawn_private_ui_gateway(listen, zeroize::Zeroizing::new(token))
        .await
        .unwrap();
    let (status, response, _) = ui_gateway_with_headers(phone, "GET", "/", &bootstrap, None).await;
    assert_eq!(status, 200);
    let cookie = response
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .and_then(|value| value.split(';').next())
        .unwrap();
    let get = async |url: &str, fields: &str| {
        ui_gateway_with_headers(phone, "GET", url, fields, None).await
    };
    assert_eq!(get(&path, headers).await.0, 401);
    let auth = format!("Cookie: {cookie}\r\n{headers}");
    assert_eq!(get(&path, &auth.replace("empty", "image")).await.0, 401);
    assert_eq!(get(&path.replace("/0/", "/00/"), &auth).await.0, 404);
    assert_eq!(get(&format!("{path}0"), &auth).await.0, 409);
    assert_eq!(
        get(
            &path.replace("/gif/", "/png/"),
            &auth.replace("image/gif", "image/png")
        )
        .await
        .0,
        409
    );
    let (status, response, original) = get(&path, &auth).await;
    assert_eq!(status, 200);
    assert!(response.contains("Content-Type: image/gif\r\n"));
    assert!(original == bytes);
    // Another message still carries this GIF. It cannot authorize this URL.
    assert_eq!(
        owner
            .post(&format!("/api/v1/messages/{id}/delete"), json!({}))
            .await
            .0,
        200
    );
    assert_eq!(get(&path, &auth).await.0, 404);
}

async fn assert_dm_copy_quota(
    api: &IpcTestClient,
    relay: &DaemonHandle,
    source_path: &str,
    contact_id: &str,
    ciphertext_bytes: u64,
) {
    let upload = "/api/v1/media/upload";
    let (_, status) = api.get("/api/v1/status").await;
    let available = status["media_storage"]["available_bytes"].as_u64().unwrap();
    let filler = usize::try_from(available - ciphertext_bytes - 16).unwrap();
    assert_eq!(
        api.post(
            upload,
            json!({
                "filename": "filler.bin", "mime": "application/octet-stream",
                "data_b64": STANDARD.encode(vec![9; filler]),
            })
        )
        .await
        .0,
        200
    );
    let read_started = Arc::new(Notify::new());
    let release_read = Arc::new(Semaphore::new(0));
    let read_count = Arc::new(AtomicUsize::new(0));
    relay
        .overlay()
        .set_call_handler({
            let read_started = Arc::clone(&read_started);
            let release_read = Arc::clone(&release_read);
            let read_count = Arc::clone(&read_count);
            Arc::new(move |call| {
                let read_started = Arc::clone(&read_started);
                let release_read = Arc::clone(&release_read);
                let read_count = Arc::clone(&read_count);
                Box::pin(async move {
                    if let AppCall::ReplicaGetChunk { chunk_index, .. } = call {
                        read_count.fetch_add(1, Ordering::Relaxed);
                        read_started.notify_one();
                        let _ = release_read.acquire().await;
                        return AppReply::ReplicaGetChunkResult {
                            chunk_index,
                            data: None,
                        };
                    }
                    AppReply::Error {
                        message: "This fixture exercises replica reads".into(),
                    }
                })
            })
        })
        .await;
    let stage = format!("{source_path}/stage-saved-gif");
    let request = json!({"contact_id": contact_id, "user_consented": true, "allow_relay": true});
    let tiny =
        json!({"filename": "one.bin", "mime": "application/octet-stream", "data_b64": "AA=="});
    let refusal = (507, json!({"error":"media_storage_full"}));
    let ((code, _), ()) = tokio::join!(api.post(&stage, request.clone()), async {
        tokio::time::timeout(Duration::from_secs(2), read_started.notified())
            .await
            .expect("the attachment copy reserved space before fetching");
        let (_, pending) = api.get("/api/v1/status").await;
        assert_eq!(pending["media_storage"]["available_bytes"], 0);
        assert_eq!(
            pending["media_storage"]["attachment_reserved_bytes"],
            ciphertext_bytes
        );
        assert_eq!(api.post(upload, tiny.clone()).await, refusal);
        release_read.close();
    });
    assert_eq!(code, 404);
    let (_, released) = api.get("/api/v1/status").await;
    assert_eq!(
        released["media_storage"]["available_bytes"],
        ciphertext_bytes
    );
    assert!(
        released["media_storage"]
            .get("attachment_reserved_bytes")
            .is_none()
    );
    assert_eq!(api.post(upload, tiny).await.0, 200);
    assert_eq!(api.post(&stage, request.clone()).await, refusal);
    let share = format!("{source_path}/share-to-dm");
    assert_eq!(api.post(&share, request).await, refusal);
    assert_eq!(read_count.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn attachment_upload_honors_relay_copy_limit() {
    let tmp = TempDir::new().unwrap();
    let spare = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("spare"), true))
        .await
        .unwrap();
    let mut full_config = fast_daemon_config(&tmp.path().join("full"), true);
    // Two 17-byte copies fit without dipping into the 18-byte reserve.
    full_config.media_quota_bytes = 52;
    full_config.relay_local_reserve_bytes = 18;
    let full = DaemonHandle::spawn(full_config).await.unwrap();
    let mut sender_config = fast_daemon_config(&tmp.path().join("sender"), false);
    sender_config.media_relay_limit = Some(1);
    let sender = DaemonHandle::spawn(sender_config.clone()).await.unwrap();
    let sender_api = IpcTestClient::from_handle(&sender);
    let spare_api = IpcTestClient::from_handle(&spare);
    let full_api = IpcTestClient::from_handle(&full);
    let password = "attachment-relay-copy-test";
    assert_eq!(
        sender_api
            .post(
                "/api/v1/account/create",
                json!({ "alias": "sender", "passphrase": password }),
            )
            .await
            .0,
        200
    );
    let connect = |relay: &DaemonHandle| json!({ "addr": relay.peer_spec(), "relay": true });
    let peers = "/api/v1/peers/connect";
    for relay in [&spare, &full] {
        assert_eq!(sender_api.post(peers, connect(relay)).await.0, 200);
    }
    let status = "/api/v1/status";
    let sender_status = sender_api.get(status).await.1;
    assert_eq!(sender_status["relay_addr"], full.listen_addr_string());
    assert_eq!(sender_status["media_storage"]["relay_copy_limit"], 1);
    assert!(
        sender_status["media_storage"]
            .get("relay_new_copy_limit_bytes")
            .is_none()
    );

    let upload = "/api/v1/media/upload";
    let payload =
        json!({ "filename": "test.bin", "mime": "application/octet-stream", "data_b64": "AA==" });
    let (code, first_copy) = sender_api
        .post(
            upload,
            json!({ "filename": "first.bin", "mime": "application/octet-stream", "data_b64": "AQ==" }),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(first_copy["replicas_stored"], 1);
    let (_, full_status) = full_api.get(status).await;
    assert_eq!(full_status["media_storage"]["available_bytes"], 35);
    assert_eq!(
        full_status["media_storage"]["relay_local_reserve_bytes"],
        18
    );
    assert_eq!(full_status["media_storage"]["relay_available_bytes"], 17);
    assert_eq!(
        full_status["media_storage"]["relay_new_copy_limit_bytes"],
        17
    );
    let mut oversized = payload.clone();
    oversized["data_b64"] = json!("AAE=");
    let (code, rejected) = sender_api.post(upload, oversized).await;
    assert_eq!(code, 200);
    assert_eq!(rejected["relay_copy_limit"], 1);
    assert_eq!(rejected["relays_attempted"], 1);
    assert_eq!(rejected["relays_without_space"], 1);
    assert_eq!(rejected["replicas_stored"], 0);
    assert_eq!(
        full_api.get(status).await.1["media_storage"]["used_bytes"],
        17
    );
    // The primary still has room and remains the routing choice. Filtering
    // before the one-copy limit lets the spare host this upload instead.
    let deny = "/api/v1/peers/deny-media";
    let allow = "/api/v1/peers/allow-media";
    let primary_pin = json!({"peer_spec": full.peer_spec()});
    let spare_pin = json!({"peer_spec": spare.peer_spec()});
    let (code, denied) = sender_api.post(deny, primary_pin.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(denied["relay_addr"], full.listen_addr_string());
    assert_eq!(denied["peer_count"], 2);
    assert_eq!(
        denied["relay_connections"]["media_denied_specs"],
        json!([full.peer_spec()])
    );
    let (code, placed) = sender_api.post(upload, payload.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(placed["relays_attempted"], 1);
    assert_eq!(placed["replicas_stored"], 1);
    assert_eq!(
        spare_api.get(status).await.1["media_storage"]["used_bytes"],
        17
    );
    assert_eq!(sender_api.post(deny, spare_pin.clone()).await.0, 200);
    let (code, local) = sender_api.post(upload, payload.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(local["relay_copy_limit"], 1);
    assert_eq!(local["relays_attempted"], 0);
    assert_eq!(local["replicas_stored"], 0);
    assert_eq!(sender_api.post(allow, primary_pin).await.0, 200);
    let (code, exact_fit) = sender_api.post(upload, payload.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(exact_fit["replicas_stored"], 1);
    let (_, full_status) = full_api.get(status).await;
    assert_eq!(full_status["media_storage"]["used_bytes"], 34);
    assert_eq!(full_status["media_storage"]["available_bytes"], 18);
    assert_eq!(full_status["media_storage"]["relay_available_bytes"], 0);
    assert_eq!(
        full_status["media_storage"]["relay_new_copy_limit_bytes"],
        0
    );
    assert_eq!(full_status["media_storage"]["relay_free_upload_slots"], 32);
    assert_eq!(
        spare_api.get(status).await.1["media_storage"]["used_bytes"],
        17
    );
    sender.shutdown().await;

    write_saved_media_relay_limit(&sender_config.data_dir, Some(0)).unwrap();
    sender_config.media_relay_limit = None;
    let sender = DaemonHandle::spawn(sender_config).await.unwrap();
    let sender_api = IpcTestClient::from_handle(&sender);
    assert_eq!(
        sender_api
            .post("/api/v1/account/unlock", json!({ "passphrase": password }))
            .await
            .0,
        200
    );
    let offline = sender_api.get(status).await.1;
    assert_eq!(offline["peer_count"], 0);
    assert_eq!(
        offline["relay_connections"]["media_denied_specs"],
        json!([spare.peer_spec()])
    );
    let alias =
        wbg_overlay::RouteHop::new(full.listen_addr_string(), spare.overlay().hop_public_key());
    assert_eq!(
        sender_api
            .post(allow, json!({"peer_spec": alias.to_peer_spec()}))
            .await
            .0,
        409
    );
    let (code, allowed) = sender_api.post(allow, spare_pin).await;
    assert_eq!(code, 200);
    assert_eq!(allowed["peer_count"], 0);
    assert_eq!(
        allowed["relay_connections"]["media_denied_specs"],
        json!([])
    );
    assert_eq!(sender_api.post(peers, connect(&spare)).await.0, 200);
    let (code, local) = sender_api.post(upload, payload).await;
    assert_eq!(code, 200);
    assert_eq!(local["relay_copy_limit"], 0);
    assert_eq!(local["relays_attempted"], 0);
    assert_eq!(local["replicas_stored"], 0);
    assert_eq!(
        spare_api.get(status).await.1["media_storage"]["used_bytes"],
        17
    );
    assert_eq!(
        sender_api
            .post(
                "/api/v1/media/local-preview",
                json!({ "attachment": local["attachment"] })
            )
            .await
            .1["data_b64"],
        "AA=="
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_can_apply_saved_media_limit_without_restarting() {
    let tmp = TempDir::new().unwrap();
    let mut config = fast_daemon_config(tmp.path(), false);
    config.media_quota_bytes = 16;
    let mut daemon = DaemonHandle::spawn(config).await.unwrap();
    let owner = IpcTestClient::from_handle(&daemon);
    let route = "/api/v1/host/media-limit";
    let status = "/api/v1/status";
    assert_eq!(
        owner
            .raw_request("POST", route, None, Some(&json!({})))
            .await
            .0,
        401
    );
    assert_eq!(owner.post(route, json!({"quota_bytes": 1})).await.0, 400);

    let ui = daemon
        .spawn_ui_gateway("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let cookie = pair_ui_gateway(&daemon, ui).await;
    assert_eq!(
        ui_gateway_request(ui, "POST", route, Some(&cookie), Some(&json!({})))
            .await
            .0,
        404
    );

    assert_eq!(
        owner
            .post(
                "/api/v1/account/create",
                json!({"alias": "QuotaOwner", "passphrase": "live-media-limit-test"})
            )
            .await
            .0,
        200
    );
    let upload = "/api/v1/media/upload";
    let payload =
        json!({"filename": "one.bin", "mime": "application/octet-stream", "data_b64": "AA=="});
    assert_eq!(owner.post(upload, payload.clone()).await.0, 507);

    let cli = |action: &[&str]| run_wbg_cli(env!("CARGO_BIN_EXE_wbg"), tmp.path(), action);
    assert_eq!(cli(&["media", "limit", "1"])["saved_limit_mib"], 1);
    assert_eq!(
        owner.get(status).await.1["media_storage"]["quota_bytes"],
        16
    );
    let one_mib = 1024 * 1024;
    assert_eq!(
        cli(&["media", "limit", "apply"]),
        json!({"quota_bytes": one_mib})
    );
    let (code, uploaded) = owner.post(upload, payload).await;
    assert_eq!(code, 200);
    assert_eq!(
        owner
            .post(
                "/api/v1/media/local-preview",
                json!({"attachment": uploaded["attachment"]})
            )
            .await
            .1["data_b64"],
        "AA=="
    );
    let storage = &owner.get(status).await.1["media_storage"];
    assert_eq!(storage["quota_bytes"], one_mib);
    assert_eq!(storage["configured_quota_bytes"], one_mib);
    assert_eq!(storage["used_bytes"], 17);
    assert_eq!(storage["available_bytes"], one_mib - 17);
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_can_pause_new_relay_uploads_without_interrupting_existing_copies() {
    async fn check_traffic(host: &IpcTestClient, since_start: [u64; 4], history: [u64; 4]) {
        let (code, report) = host.get("/api/v1/host/router-traffic").await;
        assert_eq!(code, 200);
        assert_eq!(report["claimed"], false);
        assert_eq!(report["verified_for_credit"], false);
        let days = report["daily"].as_array().unwrap();
        assert!(days.iter().all(|day| day["claimed"] == false));
        for (index, key) in [
            "replicas_stored",
            "replica_bytes_stored",
            "replica_chunks_read",
            "replica_bytes_read",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                report["since_start"][key].as_u64(),
                Some(since_start[index]),
                "{key}"
            );
            let sum = days
                .iter()
                .map(|day| day[key].as_u64().unwrap())
                .sum::<u64>();
            assert_eq!(sum, history[index], "{key}");
        }
    }

    let tmp = TempDir::new().unwrap();
    let relay_dir = tmp.path().join("relay");
    let config = fast_daemon_config(&relay_dir, true);
    let mut relay = DaemonHandle::spawn(config.clone()).await.unwrap();
    let sender = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("sender"), false))
        .await
        .unwrap();
    let owner = IpcTestClient::from_handle(&relay);
    let route = "/api/v1/host/relay-uploads";
    let drain = "/api/v1/host/router-drain";
    let withdraw = "/api/v1/host/router-withdraw";
    let consent = json!({"user_consented":true});
    assert_eq!(IpcTestClient::from_handle(&sender).get(drain).await.0, 403);
    assert_eq!(
        IpcTestClient::from_handle(&sender)
            .post(withdraw, consent.clone())
            .await
            .0,
        403
    );
    assert_eq!(owner.post(withdraw, consent.clone()).await.0, 409);
    assert_eq!(
        owner
            .raw_request("POST", withdraw, None, Some(&consent))
            .await
            .0,
        401
    );
    assert_eq!(
        owner
            .raw_request("POST", route, None, Some(&json!({ "paused": true })))
            .await
            .0,
        401
    );
    assert_eq!(owner.post(route, json!({})).await.0, 400);
    assert_eq!(IpcTestClient::from_handle(&sender).get(route).await.0, 403);

    let cli = |action: &[&str]| run_wbg_cli(env!("CARGO_BIN_EXE_wbg"), &relay_dir, action);
    assert_eq!(cli(&["media", "relay-uploads"]), json!({ "paused": false }));
    let ui = relay
        .spawn_ui_gateway("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let cookie = pair_ui_gateway(&relay, ui).await;
    assert_eq!(
        ui_gateway_request(
            ui,
            "POST",
            route,
            Some(&cookie),
            Some(&json!({ "paused": true }))
        )
        .await
        .0,
        404
    );

    for (path, payload) in [
        (drain, json!({"draining": true})),
        (withdraw, consent.clone()),
    ] {
        assert_eq!(
            ui_gateway_request(ui, "POST", path, Some(&cookie), Some(&payload))
                .await
                .0,
            404
        );
    }
    let head = vec![5; wbg_crypto::MEDIA_CHUNK_BYTES + 16];
    let middle = vec![8; head.len()];
    let tail = vec![6; 17];
    let total = (head.len() + middle.len() + tail.len()) as u64;
    let hashes: Vec<u8> = [&head, &middle, &tail]
        .into_iter()
        .flat_map(|part| *blake3::hash(part).as_bytes())
        .collect();
    let staging_call = |chunk_index, data| AppCall::ReplicaStageChunk {
        handle: [1; 32],
        chunk_index,
        ciphertext_bytes: total,
        data,
        part_hashes: if chunk_index == 0 {
            hashes.clone()
        } else {
            Vec::new()
        },
        accept_expiring: true,
    };
    let accepted = |verified_complete| AppReply::ReplicaStageChunkAck {
        accepted: true,
        verified_complete,
        refusal: None,
        uploads_paused: false,
        expires_at_ms: None,
    };
    let rejected = |uploads_paused| AppReply::ReplicaStageChunkAck {
        accepted: false,
        verified_complete: None,
        refusal: Some(wbg_overlay::ReplicaStageRefusal::Rejected),
        uploads_paused,
        expires_at_ms: None,
    };
    let hop = sender
        .overlay()
        .connect_peer(&relay.peer_spec())
        .await
        .unwrap()
        .to_route_hop();
    let call = async |request| sender.overlay().call_direct(&hop, request).await.unwrap();
    assert_eq!(call(staging_call(0, head)).await, accepted(Some(false)));
    // A bad tail has the correct length. Its valid retry can precede the middle,
    // but neither a probe nor a direct read may see staged parts.
    assert_eq!(call(staging_call(2, vec![9; 17])).await, rejected(false));
    assert_eq!(
        call(staging_call(2, tail.clone())).await,
        accepted(Some(false))
    );
    let probe = || AppCall::ReplicaProbe {
        handle: [1; 32],
        ciphertext_bytes: total,
    };
    assert_eq!(
        call(probe()).await,
        AppReply::ReplicaProbeResult {
            availability: wbg_overlay::ReplicaAvailability::Missing,
            present: Vec::new(),
            expires_at_ms: None,
            draining: false,
        }
    );
    assert_eq!(
        call(AppCall::ReplicaGetChunk {
            handle: [1; 32],
            chunk_index: 2,
        })
        .await,
        AppReply::ReplicaGetChunkResult {
            chunk_index: 2,
            data: None,
        }
    );
    check_traffic(&owner, [0; 4], [0; 4]).await;
    let pending = owner.get("/api/v1/status").await.1;
    assert_eq!(pending["media_storage"]["relay_free_upload_slots"], 31);
    assert_eq!(
        pending["media_storage"]["relay_new_copy_limit_bytes"],
        64 * 1024 * 1024 - total
    );
    assert_eq!(
        cli(&["media", "relay-uploads", "pause"]),
        json!({ "paused": true })
    );
    assert_eq!(
        cli(&["media", "relay-uploads", "pause"]),
        json!({ "paused": true })
    );
    let (_, status) = owner.get("/api/v1/status").await;
    assert_eq!(status["media_storage"]["relay_uploads_paused"], true);
    assert_eq!(status["media_storage"]["relay_reserved_bytes"], total);
    assert_eq!(status["media_storage"]["relay_free_upload_slots"], 31);
    assert_eq!(status["media_storage"]["relay_new_copy_limit_bytes"], 0);

    let new_replica = || AppCall::ReplicaStageChunk {
        handle: [2; 32],
        chunk_index: 0,
        ciphertext_bytes: 17,
        data: vec![7; 17],
        part_hashes: Vec::new(),
        accept_expiring: true,
    };
    let progress = cli(&["router", "drain", "start"]);
    assert_eq!(progress["pending_uploads"], 1);
    assert_eq!(progress["drained"], false);
    assert_eq!(owner.post(withdraw, consent.clone()).await.0, 409);
    assert_eq!(owner.post(route, json!({"paused":false})).await.0, 409);
    assert_eq!(call(new_replica()).await, rejected(true));
    assert_eq!(call(staging_call(1, middle)).await, accepted(Some(true)));
    assert_eq!(call(staging_call(2, tail.clone())).await, accepted(None));
    assert_eq!(
        call(probe()).await,
        AppReply::ReplicaProbeResult {
            availability: wbg_overlay::ReplicaAvailability::Complete,
            present: Vec::new(),
            expires_at_ms: None,
            draining: true,
        }
    );
    assert_eq!(
        owner.get("/api/v1/status").await.1["media_storage"]["relay_active_copies"],
        1
    );
    // All three committed parts count once, including after a retried tail.
    check_traffic(&owner, [1, total, 0, 0], [1, total, 0, 0]).await;

    relay.shutdown().await;
    let relay = DaemonHandle::spawn(config).await.unwrap();
    assert_eq!(cli(&["media", "relay-uploads"]), json!({ "paused": true }));
    let owner = IpcTestClient::from_handle(&relay);
    let progress = cli(&["router", "drain"]);
    assert_eq!(progress["drained"], true);
    assert_eq!(progress["draining"], true);
    assert_eq!(progress["hosted_media_copies"], 1);
    assert_eq!(progress["hosted_media_bytes"], total);
    assert_eq!(
        owner
            .post(withdraw, json!({"user_consented":false}))
            .await
            .0,
        403
    );
    let hop = sender
        .overlay()
        .connect_peer(&relay.peer_spec())
        .await
        .unwrap()
        .to_route_hop();
    for _ in 0..2 {
        let read = AppCall::ReplicaGetChunk {
            handle: [1; 32],
            chunk_index: 2,
        };
        assert_eq!(
            sender.overlay().call_direct(&hop, read).await.unwrap(),
            AppReply::ReplicaGetChunkResult {
                chunk_index: 2,
                data: Some(tail.clone())
            }
        );
    }
    // The restart clears session counts. Both successful reads served ciphertext.
    let served = 2 * tail.len() as u64;
    check_traffic(&owner, [0, 0, 2, served], [1, total, 2, served]).await;
    assert_eq!(
        sender
            .overlay()
            .call_direct(&hop, new_replica())
            .await
            .unwrap(),
        rejected(true)
    );
    let removed = cli(&["router", "media", "withdraw", "--consent"]);
    assert_eq!(removed["replicas_removed"], 1);
    assert_eq!(removed["ciphertext_bytes_freed"], total);
    assert_eq!(removed["remaining_copies"], 0);
    // The host still drains, but a missing copy discloses no drain state.
    assert_eq!(
        sender.overlay().call_direct(&hop, probe()).await.unwrap(),
        AppReply::ReplicaProbeResult {
            availability: wbg_overlay::ReplicaAvailability::Missing,
            present: Vec::new(),
            expires_at_ms: None,
            draining: false,
        }
    );
    let cancelled = cli(&["router", "drain", "cancel"]);
    assert_eq!(cancelled["draining"], false);
    assert_eq!(cancelled["uploads_paused"], true);
    assert_eq!(
        cli(&["media", "relay-uploads", "resume"]),
        json!({ "paused": false })
    );
    let reopened = cli(&["status"]);
    assert_eq!(reopened["media_storage"]["relay_free_upload_slots"], 32);
    assert_eq!(
        reopened["media_storage"]["relay_new_copy_limit_bytes"],
        64 * 1024 * 1024
    );
    assert_eq!(
        sender
            .overlay()
            .call_direct(&hop, new_replica())
            .await
            .unwrap(),
        accepted(None)
    );
    #[cfg(target_os = "linux")]
    {
        use std::fs;
        let db = relay_dir.join("blocks/blocks.db");
        let parked = relay_dir.join("original.db");
        let read = || AppCall::ReplicaGetChunk {
            handle: [2; 32],
            chunk_index: 0,
        };
        let call = async |request| sender.overlay().call_direct(&hop, request).await.unwrap();
        assert_eq!(
            call(read()).await,
            AppReply::ReplicaGetChunkResult {
                chunk_index: 0,
                data: Some(vec![7; 17])
            }
        );
        fs::rename(&db, &parked).unwrap();
        fs::write(&db, b"replacement").unwrap();
        // Even an identical retry must not confirm detached storage.
        assert_eq!(call(new_replica()).await, rejected(false));
        assert_eq!(
            call(read()).await,
            AppReply::ReplicaGetChunkResult {
                chunk_index: 0,
                data: None
            }
        );
        assert_eq!(cli(&["status"])["router"]["media_store_detached"], true);
        assert_eq!(fs::read(&db).unwrap(), b"replacement");
        fs::remove_file(&db).unwrap();
        fs::rename(&parked, &db).unwrap();
        assert_eq!(call(new_replica()).await, rejected(false));
    }
    relay.shutdown().await;
    assert!(
        !BlockStore::open_default(&relay_dir.join("blocks"))
            .unwrap()
            .relay_uploads_paused()
            .unwrap()
    );
    sender.shutdown().await;
}

#[tokio::test]
async fn attachment_upload_reports_a_paused_primary_and_places_a_spare_copy() {
    let tmp = TempDir::new().unwrap();
    let spare = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("spare"), true))
        .await
        .unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let mut other_config = fast_daemon_config(&tmp.path().join("other-host"), true);
    other_config.listen_addr = ([127, 0, 0, 2], 0).into();
    other_config.allow_pinned_remote_relays = true;
    let other = DaemonHandle::spawn(other_config).await.unwrap();
    let mut config = fast_daemon_config(&tmp.path().join("sender"), false);
    config.media_relay_limit = Some(2);
    config.allow_pinned_remote_relays = true;
    config.automatic_relay_discovery = false;
    let sender = DaemonHandle::spawn(config).await.unwrap();
    let sender_api = IpcTestClient::from_handle(&sender);
    let primary_api = IpcTestClient::from_handle(&primary);
    let spare_api = IpcTestClient::from_handle(&spare);
    assert_eq!(
        primary_api
            .post("/api/v1/host/relay-uploads", json!({ "paused": true }))
            .await
            .0,
        200
    );
    assert_eq!(
        sender_api
            .post(
                "/api/v1/account/create",
                json!({ "alias": "Sender", "passphrase": "paused-primary-fixture" })
            )
            .await
            .0,
        200
    );
    // Primary and spare share an IP. The other host should get the second
    // attempt despite the spare appearing earlier in the peer list.
    for relay in [&spare, &other, &primary] {
        assert_eq!(
            sender_api
                .post(
                    "/api/v1/peers/connect",
                    json!({ "addr": relay.peer_spec(), "relay": true })
                )
                .await
                .0,
            200
        );
    }
    let status = "/api/v1/status";
    assert_eq!(
        sender_api.get(status).await.1["relay_addr"],
        primary.listen_addr_string()
    );
    let (code, result) = sender_api.post("/api/v1/media/upload",
        json!({ "filename": "pause.bin", "mime": "application/octet-stream", "data_b64": "AA==" })).await;
    assert_eq!(code, 200);
    assert_eq!(result["replicas_stored"], 1);
    assert_eq!(result["relays_attempted"], 2);
    assert_eq!(result["relays_paused"], 1);
    assert_eq!(result["relays_without_space"], 0);
    assert_eq!(
        primary_api.get(status).await.1["media_storage"]["used_bytes"],
        0
    );
    let other_api = IpcTestClient::from_handle(&other);
    assert_eq!(
        other_api.get(status).await.1["media_storage"]["used_bytes"],
        17
    );
    assert_eq!(
        spare_api.get(status).await.1["media_storage"]["used_bytes"],
        0
    );

    // A host preference never bypasses a media block. With no other host
    // eligible, a different approved port still gets the second attempt.
    let other_pin = json!({"peer_spec": other.peer_spec()});
    assert_eq!(
        sender_api
            .post("/api/v1/peers/deny-media", other_pin.clone())
            .await
            .0,
        200
    );
    let (code, fallback) = sender_api.post("/api/v1/media/upload",
        json!({ "filename": "fallback.bin", "mime": "application/octet-stream", "data_b64": "AQ==" })).await;
    assert_eq!(code, 200);
    assert_eq!(fallback["relays_attempted"], 2);
    assert_eq!(fallback["relays_paused"], 1);
    assert_eq!(fallback["replicas_stored"], 1);
    assert_eq!(
        other_api.get(status).await.1["media_storage"]["used_bytes"],
        17
    );
    assert_eq!(
        spare_api.get(status).await.1["media_storage"]["used_bytes"],
        17
    );

    // The primary and other host now share an operator. Prefer the spare
    // in a different group even though it shares the primary's IP address.
    assert_eq!(
        sender_api
            .post("/api/v1/peers/allow-media", other_pin)
            .await
            .0,
        200
    );
    assert_eq!(
        primary_api
            .post("/api/v1/host/relay-uploads", json!({"paused":false}))
            .await
            .0,
        200
    );
    for (router, group) in [(&primary, 1), (&other, 1), (&spare, 32)] {
        let spec = router.peer_spec();
        let key = spec.split_once('#').unwrap().1;
        let tag = json!({"mode":"storage_group", "key":key, "group":group});
        let (code, snapshot) = sender_api
            .post("/api/v1/contacts/relay-placement", tag)
            .await;
        assert_eq!(code, 200);
        assert_eq!(snapshot["storage_groups"][key], group);
        assert_eq!(snapshot["placements"], json!({}));
    }
    let (code, grouped) = sender_api
        .post(
            "/api/v1/media/upload",
            json!({"filename":"grouped.bin","mime":"application/octet-stream","data_b64":"Ag=="}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(grouped["relays_attempted"], 2);
    assert_eq!(grouped["replicas_stored"], 2);
    assert_eq!(
        primary_api.get(status).await.1["media_storage"]["used_bytes"],
        17
    );
    assert_eq!(
        spare_api.get(status).await.1["media_storage"]["used_bytes"],
        34
    );
    assert_eq!(
        other_api.get(status).await.1["media_storage"]["used_bytes"],
        17
    );
}

#[tokio::test]
async fn local_media_pages_resume_after_the_last_examined_reference() {
    use wbg_vault::{ContactRecord, MessageRecord, MessageScopeKind, ReceiptState};

    let temp = TempDir::new().unwrap();
    let daemon = DaemonHandle::spawn(fast_daemon_config(temp.path(), false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&daemon);
    let passphrase = "local-inventory-window";
    let (status, account) = api
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Inventory", "passphrase": passphrase }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);

    let vault = VaultDb::open_existing(temp.path(), passphrase.as_bytes()).unwrap();
    vault
        .upsert_contact(&ContactRecord {
            contact_id: "inventory-contact".into(),
            alias: "Inventory peer".into(),
            descriptor_cbor: Vec::new(),
            safety_code: String::new(),
            verified: false,
            route_blob: Vec::new(),
            dht_record_cap_opt: None,
            updated_at_ms: 100,
        })
        .unwrap();
    let store = BlockStore::open_default(&temp.path().join("blocks")).unwrap();
    let mut record = MessageRecord {
        message_id: String::new(),
        scope_kind: MessageScopeKind::Dm,
        scope_id: "inventory-contact".into(),
        thread_root_id: None,
        reply_to_id: None,
        sender_id: account["account_id"].as_str().unwrap().to_owned(),
        sender_alias: "Inventory".into(),
        body: String::new(),
        attachments_json: String::new(),
        embed_json: String::new(),
        receipt_state: ReceiptState::DeliveredToRecipient,
        deleted: false,
        edited_at_ms: None,
        created_at_ms: 100,
    };
    for index in 0_u8..226 {
        let bytes = vec![index; 17 + usize::from(26_u8.saturating_sub(index))];
        let cid = blake3::hash(&bytes);
        if index < 26 {
            store.put_verified_blob(cid.as_bytes(), &[&bytes]).unwrap();
        }
        record.message_id = format!("fixture-{index:03}");
        record.attachments_json = json!([{
            "blob_cid": hex::encode(cid.as_bytes()),
            "filename": format!("copy-{index:03}.bin"),
            "mime": "application/octet-stream",
            "total_bytes": bytes.len() - 16,
        }])
        .to_string();
        assert!(vault.put_message(&record).unwrap());
    }
    drop(vault);
    drop(store);
    assert_eq!(
        api.post(
            "/api/v1/account/unlock",
            json!({ "passphrase": passphrase })
        )
        .await
        .0,
        200
    );
    let path = "/api/v1/media/list-local";
    let (code, recent) = api.post(path, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(recent["entries"], json!([]));
    assert!(recent["next"].is_object());
    let (code, middle) = api.post(path, json!({ "after": recent["next"] })).await;
    assert_eq!(code, 200);
    let entries = middle["entries"].as_array().unwrap();
    let expected: Vec<_> = (2..26)
        .map(|index| format!("copy-{index:03}.bin"))
        .collect();
    let shown: Vec<_> = entries
        .iter()
        .map(|entry| entry["filename"].as_str().unwrap())
        .collect();
    assert_eq!(shown, expected);
    assert!(middle["next"].is_object());
    let (code, oldest) = api.post(path, json!({ "after": middle["next"] })).await;
    assert_eq!(code, 200);
    let entries = oldest["entries"].as_array().unwrap();
    let shown: Vec<_> = entries
        .iter()
        .map(|entry| entry["filename"].as_str().unwrap())
        .collect();
    assert_eq!(shown, ["copy-000.bin", "copy-001.bin"]);
    assert!(oldest["next"].is_null());
    daemon.shutdown().await;
}

#[tokio::test]
async fn media_quota_is_local_and_full_cache_allows_session_playback() {
    let tmp = TempDir::new().unwrap();
    let mut sender_config = fast_daemon_config(&tmp.path().join("sender"), false);
    sender_config.media_quota_bytes = 100;
    let mut recipient_config = fast_daemon_config(&tmp.path().join("recipient"), false);
    recipient_config.media_quota_bytes = 64;
    let mut sender = DaemonHandle::spawn(sender_config).await.unwrap();
    let recipient = DaemonHandle::spawn(recipient_config).await.unwrap();
    let mut relay_config = fast_daemon_config(&tmp.path().join("relay"), true);
    relay_config.media_quota_bytes = 80;
    relay_config.relay_retention_hours = std::num::NonZeroU32::new(1);
    let relay = DaemonHandle::spawn(relay_config).await.unwrap();

    let sender_api = IpcTestClient::from_handle(&sender);
    let recipient_api = IpcTestClient::from_handle(&recipient);
    let relay_api = IpcTestClient::from_handle(&relay);
    assert_eq!(
        recipient_api
            .post("/api/v1/dms/attachments", json!({}))
            .await
            .0,
        403
    );
    for (api, alias) in [(&sender_api, "sender"), (&recipient_api, "recipient")] {
        let (code, _) = api
            .post(
                "/api/v1/account/create",
                json!({ "alias": alias, "passphrase": "media-quota-test" }),
            )
            .await;
        assert_eq!(code, 200);
    }
    for (api, peer, is_relay) in [
        (&sender_api, &relay, true),
        (&sender_api, &recipient, false),
        (&recipient_api, &sender, false),
        (&recipient_api, &relay, true),
    ] {
        let (code, result) = api
            .post(
                "/api/v1/peers/connect",
                json!({ "addr": peer.peer_spec(), "relay": is_relay }),
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(result["connected"], true);
    }

    let data_b64 = STANDARD.encode([7_u8; 48]);
    let upload = json!({ "filename": "clip.webm", "mime": "video/webm", "data_b64": data_b64 });
    let (code, stored) = sender_api
        .post("/api/v1/media/upload", upload.clone())
        .await;
    assert_eq!(code, 200);
    assert_eq!(stored["replicas_stored"], 1);
    assert_eq!(stored["relays_attempted"], 1);
    assert_eq!(stored["relays_without_space"], 0);
    let expiry = stored["earliest_relay_expiry_ms"].as_u64().unwrap();
    assert!(expiry > 0);
    let (_, sender_status) = sender_api.get("/api/v1/status").await;
    let usage = &sender_status["media_storage"];
    assert_eq!(usage["quota_bytes"], 100);
    let used = usage["used_bytes"].as_u64().unwrap();
    assert!(used > 48 && used < 100, "quota must count ciphertext bytes");
    assert_eq!(usage["available_bytes"], 100 - used);

    let (_, relay_status) = relay_api.get("/api/v1/status").await;
    assert_eq!(relay_status["media_storage"]["used_bytes"], used);
    assert_eq!(relay_status["media_storage"]["relay_active_copies"], 1);
    assert_eq!(relay_status["media_storage"]["relay_active_bytes"], used);
    assert_eq!(relay_status["media_storage"]["relay_reserved_bytes"], 0);
    assert_eq!(relay_status["media_storage"]["available_bytes"], 80 - used);
    assert_eq!(relay_status["media_storage"]["relay_retention_hours"], 1);
    let (_, recipient_status) = recipient_api.get("/api/v1/status").await;
    assert_eq!(
        recipient_status["media_storage"],
        json!({ "used_bytes": 0, "quota_bytes": 64, "configured_quota_bytes": 268435456, "available_bytes": 64 })
    );
    let capacity_fixture = [31_u8; 32];
    let capacity_cid = blake3::hash(&capacity_fixture);
    let recipient_blocks = BlockStore::open_default(&tmp.path().join("recipient/blocks")).unwrap();
    recipient_blocks
        .put_verified_blob(capacity_cid.as_bytes(), &[capacity_fixture])
        .unwrap();

    let (code, refused) = sender_api.post("/api/v1/media/upload", upload).await;
    assert_eq!(code, 507);
    assert_eq!(refused["error"], "media_storage_full");
    let (_, sender_status) = sender_api.get("/api/v1/status").await;
    assert_eq!(sender_status["media_storage"], *usage);

    let blob_cid =
        wbg_crypto::decode_wbg0_fixed::<32>(stored["attachment"]["blob_cid"].as_str().unwrap())
            .unwrap();
    for (host, is_relay) in [(&sender, false), (&relay, true)] {
        let hop = recipient
            .overlay()
            .connect_peer(&host.peer_spec())
            .await
            .unwrap()
            .to_route_hop();
        let legacy_read = recipient
            .overlay()
            .call_direct(
                &hop,
                AppCall::BlockGetChunk {
                    blob_cid,
                    chunk_index: 0,
                },
            )
            .await
            .unwrap();
        assert!(matches!(legacy_read, AppReply::Error { .. }));
        let legacy_write = recipient
            .overlay()
            .call_direct(
                &hop,
                AppCall::ReplicaPutChunk {
                    handle: blob_cid,
                    chunk_index: 0,
                    data: vec![1; 16],
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            legacy_write,
            AppReply::ReplicaPutChunkAck { stored: false }
        ));
        let digest_as_handle = recipient
            .overlay()
            .call_direct(
                &hop,
                AppCall::ReplicaGetChunk {
                    handle: blob_cid,
                    chunk_index: 0,
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            digest_as_handle,
            AppReply::ReplicaGetChunkResult { data: None, .. }
        ));
        let probe = recipient
            .overlay()
            .call_direct(
                &hop,
                AppCall::ReplicaProbe {
                    handle: blob_cid,
                    ciphertext_bytes: used,
                },
            )
            .await
            .unwrap();
        if is_relay {
            assert!(matches!(
                probe,
                AppReply::ReplicaProbeResult {
                    availability: wbg_overlay::ReplicaAvailability::Missing,
                    expires_at_ms: None,
                    draining: false,
                    ..
                }
            ));
        } else {
            assert!(matches!(probe, AppReply::Error { .. }));
        }
    }
    let mut wrong_attachment = stored["attachment"].clone();
    wrong_attachment["media_key"] = json!(wbg_crypto::encode_wbg0_string(&[0u8; 32]));
    let (code, _) = recipient_api
        .post(
            "/api/v1/media/download",
            json!({ "attachment": wrong_attachment }),
        )
        .await;
    assert_eq!(code, 404);

    let (code, local_only) = sender_api.post("/api/v1/media/upload", json!({
        "filename": "small.webm", "mime": "video/webm", "data_b64": STANDARD.encode([11_u8; 10]),
    })).await;
    assert_eq!(code, 200);
    assert_eq!(local_only["replicas_stored"], 0);
    assert_eq!(local_only["relays_attempted"], 1);
    assert_eq!(local_only["relays_without_space"], 1);
    assert_eq!(
        relay_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        used
    );
    assert_eq!(
        sender_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        used + 26
    );

    let mut sender_events = sender_api.subscribe_ndjson().await;
    let mut recipient_events = recipient_api.subscribe_ndjson().await;
    let (code, invite) = sender_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(code, 200);
    let (code, saved_sender) = recipient_api
        .post(
            "/api/v1/invites/accept",
            json!({
                "invite_code": invite["invite_code"], "alias": "Sender",
            }),
        )
        .await;
    assert_eq!(code, 200);
    let contact = recv_matching_event(&mut sender_events, Duration::from_secs(5), |ev| {
        ev["event"] == "contact_updated"
    })
    .await;
    let recipient_id = contact["data"]["contact"]["contact_id"].as_str().unwrap();
    let mut attachments = vec![local_only["attachment"].clone(); 24];
    attachments.push(stored["attachment"].clone());
    let (code, sent) = sender_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(recipient_id)),
            json!({
                "body": "Restorable files", "attachments": attachments,
            }),
        )
        .await;
    assert_eq!(code, 200);
    let message_id = sent["message"]["message_id"].as_str().unwrap();
    recv_matching_event(&mut recipient_events, Duration::from_secs(5), |ev| {
        ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == message_id
    })
    .await;
    let sender_id = saved_sender["contact_id"].as_str().unwrap().to_owned();
    let recipient_dir = tmp.path().join("recipient");
    let list_path_dm = format!("/api/v1/dms/{}/attachments", pct_seg(&sender_id));
    let ids = message_id.to_owned();
    tokio::task::spawn_blocking(move || {
        let cli = env!("CARGO_BIN_EXE_wbg");
        let list = |flags: &[&str]| {
            let mut args = vec!["media", "list", sender_id.as_str()];
            args.extend(flags);
            run_wbg_cli(cli, &recipient_dir, &args)
        };
        let first = list(&[]);
        let expected = |index| {
            json!({
                "message_id": ids, "attachment_index": index,
                "filename": "small.webm", "mime": "video/webm", "total_bytes": 10,
            })
        };
        assert_eq!(
            first["entries"],
            json!((0..24).map(expected).collect::<Vec<_>>())
        );
        let next = &first["next"];
        assert_eq!(next["index"], 23);
        let cursor = format!("{}:{}", next["row_id"], next["index"]);
        let last = json!({ "entries": [{
            "message_id": ids, "attachment_index": 24,
            "filename": "clip.webm", "mime": "video/webm", "total_bytes": 48,
        }], "next": null });
        assert_eq!(list(&["--after", &cursor]), last);
        assert_eq!(list(&["--filename", "CLIP"]), last);
        let all_dms = run_wbg_cli(
            cli,
            &recipient_dir,
            &["media", "list", "--filename", "CLIP"],
        );
        let mut expected_search = last;
        expected_search["entries"][0]["contact_id"] = json!(sender_id);
        assert_eq!(all_dms, expected_search);
        assert_eq!(
            list(&["--filename", "missing"]),
            json!({"entries": [], "next": null})
        );
    })
    .await
    .unwrap();
    assert_eq!(recipient_blocks.used_bytes().unwrap(), 32);
    assert_eq!(
        recipient_api
            .post("/api/v1/dms/unknown/attachments", json!({}))
            .await
            .0,
        404,
    );
    let message_media = format!("/api/v1/messages/{}/attachments", pct_seg(message_id));
    let approved = json!({ "user_consented": true });
    let keep_video = format!("{message_media}/24/keep-offline");
    assert_eq!(recipient_api.post(&keep_video, json!({})).await.0, 403);
    assert_eq!(
        recipient_api.post(&keep_video, approved.clone()).await,
        (507, json!({ "error": "media_storage_full" })),
    );
    let video_status = format!("{message_media}/24/video-copy-status");
    let before_playback = recipient_api.get(&video_status).await;
    assert_eq!(before_playback.0, 200);
    assert_eq!(before_playback.1["available_chunks"], 0);
    assert_eq!(recipient_blocks.used_bytes().unwrap(), 32);

    let retain_video = format!("{message_media}/24/video-save-while-playing");
    let auto_save = format!("{message_media}/24/start-video-save-if-idle");
    // A 10-byte clip needs 26 ciphertext bytes. While waiting for its
    // first range, another upload cannot spend the same bytes.
    let small_save = format!("{message_media}/0/video-save-while-playing");
    assert_eq!(
        recipient_api
            .post(&small_save, json!({"enabled": true}))
            .await
            .0,
        200
    );
    let held = recipient_api.get("/api/v1/status").await.1;
    assert_eq!(held["media_storage"]["attachment_reserved_bytes"], 26);
    assert_eq!(held["media_storage"]["available_bytes"], 6);
    assert_eq!(
        recipient_api.post("/api/v1/media/upload", json!({
            "filename":"competing.webm", "mime":"video/webm", "data_b64": STANDARD.encode([1_u8; 10]),
        })).await,
        (507, json!({"error":"media_storage_full"}))
    );
    assert_eq!(
        recipient_api
            .post(&small_save, json!({"enabled": false}))
            .await
            .0,
        200
    );
    let released = recipient_api.get("/api/v1/status").await.1;
    assert!(
        released["media_storage"]
            .get("attachment_reserved_bytes")
            .is_none()
    );
    assert_eq!(released["media_storage"]["available_bytes"], 32);
    let (code, offline) = sender_api.post(&auto_save, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(offline["saved_chunks"], 1);
    assert!(offline.get("saving_while_playing").is_none());
    assert_eq!(
        recipient_api
            .raw_request("POST", &auto_save, None, Some(&json!({})))
            .await
            .0,
        401,
    );
    let (code, active) = recipient_api.post(&auto_save, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(active["saving_while_playing"], true);
    assert_eq!(active["available_chunks"], 0);
    assert_eq!(
        recipient_api
            .post(
                &format!("{message_media}/0/start-video-save-if-idle"),
                json!({})
            )
            .await,
        (409, json!({"error": "conflict"})),
    );
    assert_eq!(recipient_api.get(&video_status).await, (200, active));

    let mut altered_attachment = stored["attachment"].clone();
    altered_attachment
        .as_object_mut()
        .unwrap()
        .remove("sha256_or_b3");
    let (code, playback_only) = recipient_api
        .post(
            "/api/v1/media/download",
            json!({"attachment": altered_attachment, "cache_on_disk": false}),
        )
        .await;
    assert_eq!(code, 200);
    assert!(playback_only.get("cache_saved").is_none());
    assert!(
        recipient_api
            .get(&video_status)
            .await
            .1
            .get("save_failure")
            .is_none()
    );

    let (code, opened) = recipient_api
        .post(
            "/api/v1/media/download",
            json!({ "attachment": stored["attachment"], "cache_on_disk": false }),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(opened["data_b64"], data_b64);
    assert_eq!(opened["cache_saved"], false);
    assert_eq!(opened["cache_failure"], "quota");
    assert_eq!(opened["available_offline"], false);
    let (_, recipient_status) = recipient_api.get("/api/v1/status").await;
    assert_eq!(recipient_status["media_storage"]["used_bytes"], 32);

    let (code, retention) = recipient_api.get(&video_status).await;
    assert_eq!(code, 200);
    assert_eq!(retention["saved_chunks"], 0);
    assert_eq!(retention["available_chunks"], 1);
    assert_eq!(retention["save_failure"], "quota");
    let local_video = format!("/media/video/{}/24/local", pct_seg(message_id));
    assert_eq!(
        recipient_api
            .raw_request("GET", &local_video, None, None)
            .await
            .0,
        401
    );
    // The receiver has a cached relay chunk but has no saved copy.
    assert_eq!(recipient_api.get(&local_video).await.0, 404);
    let (headers, local_bytes) = sender_api.video_range(&local_video, "bytes=3-11").await;
    assert!(headers.starts_with("HTTP/1.1 206 Partial Content"));
    assert_eq!(local_bytes, [7_u8; 9]);
    let playback_ui = sender
        .spawn_ui_gateway("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(
        ui_gateway_request(playback_ui, "GET", &local_video, None, None)
            .await
            .0,
        401
    );
    let cookie = pair_ui_gateway(&sender, playback_ui).await;
    let mut browser = TcpStream::connect(playback_ui).await.unwrap();
    let request = format!(
        "GET {local_video} HTTP/1.1\r\nHost: {playback_ui}\r\nCookie: {cookie}\r\n\
         Sec-Fetch-Site: same-origin\r\nSec-Fetch-Dest: video\r\nConnection: close\r\n\r\n"
    );
    browser.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    browser.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with(&[7_u8; 48]));
    let (_, played) = recipient_api
        .video_range(
            &format!("/media/video/{}/24", pct_seg(message_id)),
            "bytes=0-",
        )
        .await;
    assert_eq!(played, [7_u8; 48]);
    assert_eq!(
        recipient_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        32
    );
    let retry_save = format!(
        "/api/v1/messages/{}/attachments/24/retry-video-save",
        pct_seg(message_id)
    );
    assert_eq!(
        recipient_api
            .raw_request("POST", &retry_save, None, Some(&json!({})))
            .await
            .0,
        401
    );
    assert_eq!(
        recipient_api.post(&retry_save, json!({})).await,
        (200, retention)
    );
    let (_, cancelled) = recipient_api
        .post(&retain_video, json!({"enabled": false}))
        .await;
    assert!(cancelled.get("saving_while_playing").is_none());
    assert_eq!(
        recipient_api.post(&retry_save, json!({})).await,
        (200, cancelled)
    );
    let (code, playback_only) = recipient_api
        .post(
            "/api/v1/media/download",
            json!({"attachment": stored["attachment"], "cache_on_disk": false}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(playback_only["data_b64"], data_b64);
    assert!(playback_only.get("cache_saved").is_none());
    assert_eq!(recipient_blocks.used_bytes().unwrap(), 32);
    let (_, restaged) = recipient_api
        .post(&retain_video, json!({"enabled": true}))
        .await;
    assert_eq!(restaged["save_failure"], "quota");
    assert_eq!(
        recipient_blocks
            .delete_blob(capacity_cid.as_bytes())
            .unwrap(),
        1
    );
    assert_eq!(
        recipient_api.post(&retry_save, json!({})).await,
        (
            200,
            json!({"saved_chunks": 1, "available_chunks": 1, "total_chunks": 1})
        )
    );
    let (code, saved) = recipient_api
        .post(
            "/api/v1/media/local-preview",
            json!({"attachment": stored["attachment"]}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(saved["data_b64"], data_b64);
    assert_eq!(saved["available_offline"], true);
    let remove_video = format!(
        "/api/v1/messages/{}/attachments/24/remove-local",
        pct_seg(message_id)
    );
    assert_eq!(
        recipient_api.post(&remove_video, json!({})).await,
        (200, json!({"removed_chunks": 1}))
    );
    let goal_path = "/api/v1/contacts/relay-copy-goal";
    let goal_peer = saved_sender["contact_id"].as_str().unwrap();
    let goal = |copies| json!({"contact_id": goal_peer, "copies": copies});
    let contacts = "/api/v1/contacts";
    assert_eq!(recipient_api.post(goal_path, goal(33)).await.0, 400);
    assert_eq!(
        recipient_api
            .post(goal_path, json!({"contact_id": recipient_id, "copies": 3}))
            .await
            .0,
        404
    );
    let (status, selected) = recipient_api.post(goal_path, goal(3)).await;
    assert_eq!(status, 200);
    assert!(selected["revision"].is_u64());
    assert_eq!(selected["goals"], json!({(goal_peer): 3}));
    assert_eq!(
        recipient_api.get(contacts).await.1["relay_copy_goals"],
        selected
    );
    assert_eq!(
        sender_api.get(contacts).await.1["relay_copy_goals"]["goals"],
        json!({})
    );
    let check_relays = format!(
        "/api/v1/messages/{}/attachments/24/check-video-relays",
        pct_seg(message_id)
    );
    assert_eq!(
        recipient_api
            .raw_request("POST", &check_relays, None, Some(&json!({})))
            .await
            .0,
        401
    );
    assert_eq!(
        recipient_api.post(&check_relays, json!({})).await,
        (
            200,
            json!({
                "complete": 1, "partial": 0, "expired": 0, "missing": 0, "unchecked": 0,
                "copy_goal": 3, "earliest_relay_expiry_ms": expiry,
            })
        )
    );
    let check_file_relays = format!(
        "/api/v1/messages/{}/attachments/0/check-relays",
        pct_seg(message_id)
    );
    assert_eq!(
        recipient_api
            .raw_request("POST", &check_file_relays, None, Some(&json!({})))
            .await
            .0,
        401
    );
    assert_eq!(
        recipient_api.post(&check_file_relays, json!({})).await,
        (
            200,
            json!({"complete": 0, "partial": 0, "expired": 0, "missing": 1, "unchecked": 0, "copy_goal": 3})
        )
    );
    // A draining source can still serve the complete video. Only its detail
    // row carries the warning, and cancelling the drain removes that warning.
    for draining in [true, false] {
        assert_eq!(
            relay_api
                .post("/api/v1/host/router-drain", json!({ "draining": draining }))
                .await
                .0,
            200
        );
        let (status, details) = recipient_api
            .post(&check_relays, json!({"include_details": true}))
            .await;
        assert_eq!(status, 200);
        assert_eq!(details["complete"], 1);
        let mut row = json!({
            "relay_spec": relay.peer_spec(), "status": "complete", "expires_at_ms": expiry,
        });
        if draining {
            row["draining"] = json!(true);
            let (status, missing) = recipient_api
                .post(&check_file_relays, json!({"include_details": true}))
                .await;
            assert_eq!(status, 200);
            assert_eq!(
                missing["relays"],
                json!([{"relay_spec": relay.peer_spec(), "status": "missing"}])
            );
        }
        assert_eq!(details["relays"], json!([row]));
    }
    let missing_attachment = format!(
        "/api/v1/messages/{}/attachments/25/check-relays",
        pct_seg(message_id)
    );
    assert_eq!(
        recipient_api.post(&missing_attachment, json!({})).await.0,
        404
    );
    let restore_path = format!(
        "/api/v1/messages/{}/attachments/0/restore-relay-copy",
        pct_seg(message_id)
    );
    let replication_report = |stored, attempted, full| {
        json!({
            "replicas_stored": stored,
            "relays_attempted": attempted,
            "relays_without_space": full,
        })
    };
    let check_recovery = |mut report: Value, local: u64, remote: u64| {
        let details = report.as_object_mut().unwrap().remove("recovery").unwrap();
        let copies = report["replicas_stored"].as_u64().unwrap();
        // A short operation can take zero milliseconds. Only acknowledged copies
        // count toward payload, and none proves independent storage service.
        assert_eq!(
            details,
            json!({
                "verified_local_bytes": local,
                "verified_remote_bytes": remote,
                "recovery_ms": details["recovery_ms"].as_u64().unwrap(),
                "replication_ms": details["replication_ms"].as_u64().unwrap(),
                "acknowledged_copy_bytes": (local + remote) * copies,
                "storage_service": "unverified",
            })
        );
        report
    };
    assert_eq!(
        sender_api
            .post(&restore_path, json!({ "user_consented": false }))
            .await
            .0,
        403
    );
    assert_eq!(
        recipient_api.post(&restore_path, approved.clone()).await.0,
        404
    );
    assert_eq!(
        sender_api.post(&restore_path, approved.clone()).await,
        (200, replication_report(0, 1, 1))
    );

    let replacement =
        DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("replacement"), true))
            .await
            .unwrap();
    let replacement_api = IpcTestClient::from_handle(&replacement);
    for api in [&sender_api, &recipient_api] {
        assert_eq!(
            api.post(
                "/api/v1/peers/connect",
                json!({
                    "addr": replacement.peer_spec(), "relay": true,
                })
            )
            .await
            .0,
            200
        );
    }
    let cli = |args: &[&str]| {
        let sender_dir = tmp.path().join("sender");
        let args = args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        async move {
            tokio::task::spawn_blocking(move || {
                Command::new(env!("CARGO_BIN_EXE_wbg"))
                    .arg("--data-dir")
                    .arg(sender_dir)
                    .args(args)
                    .output()
                    .unwrap()
            })
            .await
            .unwrap()
        }
    };
    let cli_json = |args: &[&str]| {
        let output = cli(args);
        async move {
            let result = output.await;
            assert!(
                result.status.success(),
                "wbg failed: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            serde_json::from_slice::<Value>(&result.stdout).unwrap()
        }
    };
    let full_spec = relay.peer_spec();
    let replacement_spec = replacement.peer_spec();
    let mut expected_targets = vec![&full_spec, &replacement_spec];
    expected_targets.sort_unstable();
    assert_eq!(
        sender_api.get("/api/v1/status").await.1["relay_connections"]["restore_targets"],
        json!(expected_targets)
    );
    let targeted_path = format!("{restore_path}-to");
    let target_request = |spec: &str| json!({ "user_consented": true, "relay_spec": spec });
    assert_eq!(
        sender_api
            .post(
                &targeted_path,
                json!({ "user_consented": false, "relay_spec": replacement_spec })
            )
            .await
            .0,
        403
    );
    assert_eq!(
        sender_api
            .post(&restore_path, target_request(&replacement_spec))
            .await
            .0,
        400
    );
    let wrong_key_spec = format!(
        "{}#{}",
        replacement.listen_addr_string(),
        full_spec.split_once('#').unwrap().1,
    );
    let verify_path = format!("{message_media}/24/verify-relay-copy");
    let verify_request =
        |spec: &str, consent: bool| json!({"user_consented": consent, "source_relay": spec});
    // The sender has a good local copy and a good relay. Neither can stand in
    // for the selected empty router, even when its address has a familiar key.
    for (spec, consent, expected) in [
        (&full_spec, false, 403),
        (&wrong_key_spec, true, 409),
        (&replacement_spec, true, 404),
    ] {
        assert_eq!(
            sender_api
                .post(&verify_path, verify_request(spec, consent))
                .await
                .0,
            expected
        );
    }
    // The recipient has room for the whole file. Verification must leave it free.
    let (status, verified) = recipient_api
        .post(&verify_path, verify_request(&full_spec, true))
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        verified,
        json!({
            "verified_remote_bytes": used,
            "recovery_ms": verified["recovery_ms"].as_u64().unwrap(),
            "storage_service": "unverified",
        })
    );
    assert_eq!(recipient_blocks.used_bytes().unwrap(), 0);
    assert_eq!(
        replacement_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        0
    );
    let repair_jobs_path = "/api/v1/media/relay-repairs";
    assert_eq!(
        recipient_api.get(repair_jobs_path).await,
        (200, json!({"jobs": []}))
    );
    assert_eq!(
        sender_api
            .post(&targeted_path, target_request(&wrong_key_spec))
            .await,
        (409, json!({ "error": "relay_key_mismatch" }))
    );
    assert_eq!(
        sender_api
            .post(&targeted_path, target_request(&full_spec))
            .await,
        (200, replication_report(0, 1, 1))
    );
    let pin = json!({"peer_spec": replacement_spec});
    assert_eq!(
        sender_api
            .post("/api/v1/peers/deny-media", pin.clone())
            .await
            .0,
        200
    );
    assert_eq!(
        sender_api
            .post(
                &format!("{message_media}/0/repair-relay-copy"),
                target_request(&replacement_spec)
            )
            .await
            .0,
        403
    );
    assert_eq!(
        sender_api.post("/api/v1/peers/allow-media", pin).await.0,
        200
    );
    assert_eq!(
        replacement_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        0
    );
    for (action, destination_flag) in [
        ("repair-relay-copy", "--to"),
        ("restore-relay-copy", "--relay"),
    ] {
        assert_eq!(
            cli_json(&[
                "media",
                action,
                message_id,
                "0",
                destination_flag,
                &replacement_spec,
                "--consent",
            ])
            .await,
            replication_report(1, 1, 0)
        );
    }
    assert_eq!(
        cli_json(&["media", "restore-relay-copy", message_id, "0", "--consent"]).await,
        replication_report(1, 2, 1)
    );
    let expected_file_status =
        json!({"complete": 1, "partial": 0, "expired": 0, "missing": 1, "unchecked": 0});
    assert_eq!(
        cli_json(&["media", "check-relays", message_id, "0"]).await,
        expected_file_status
    );
    let mut with_goal = expected_file_status.clone();
    with_goal["copy_goal"] = json!(3);
    assert_eq!(
        recipient_api.post(&check_file_relays, json!({})).await,
        (200, with_goal)
    );
    let mut expected_details = [(&full_spec, "missing"), (&replacement_spec, "complete")];
    expected_details.sort_unstable_by_key(|(spec, _)| *spec);
    let mut detailed_file_status = expected_file_status;
    detailed_file_status["ciphertext_bytes"] = json!(10 + 16);
    detailed_file_status["relays"] = json!(
        expected_details
            .into_iter()
            .map(|(spec, status)| json!({"relay_spec": spec, "status": status}))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        cli_json(&["media", "check-relays", message_id, "0", "--details"]).await,
        detailed_file_status
    );
    let download_path = "/api/v1/media/download";
    let local_preview_path = "/api/v1/media/local-preview";
    let small_attachment = &local_only["attachment"];
    let preview_request = json!({
        "attachment": small_attachment, "cache_on_disk": true, "local_only": false,
    });
    assert_eq!(
        recipient_api
            .post(local_preview_path, preview_request.clone())
            .await,
        (200, json!({ "available_offline": false }))
    );
    assert_eq!(
        recipient_api
            .raw_request(
                "POST",
                &format!("{message_media}/0/export"),
                None,
                Some(&json!({ "allow_relay": true }))
            )
            .await
            .0,
        401,
    );
    let export_media = |output: &std::path::Path, from_relays: bool| {
        let directory = tmp.path().join("recipient");
        let id = message_id.to_owned();
        let output = output.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut args = vec![
                "media",
                "export",
                &id,
                "0",
                "--output",
                output.to_str().unwrap(),
            ];
            if from_relays {
                args.push("--from-relays");
            }
            run_wbg_cli_with_stdin(env!("CARGO_BIN_EXE_wbg"), &directory, &args, b"")
        })
    };
    let relay_output = tmp.path().join("relay export.bin");
    let local_refusal = export_media(&relay_output, false).await.unwrap();
    assert!(!local_refusal.status.success());
    assert!(String::from_utf8_lossy(&local_refusal.stderr).contains("HTTP 404"));
    assert!(!relay_output.exists());
    let downloaded_file = export_media(&relay_output, true).await.unwrap();
    assert!(downloaded_file.status.success());
    assert!(downloaded_file.stderr.is_empty());
    let export_result = json!({ "exported": true, "bytes": 10 });
    assert_eq!(
        serde_json::from_slice::<Value>(&downloaded_file.stdout).unwrap(),
        export_result
    );
    assert_eq!(std::fs::read(&relay_output).unwrap(), [11_u8; 10]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&relay_output)
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
    let refused_overwrite = export_media(&relay_output, true).await.unwrap();
    assert!(!refused_overwrite.status.success());
    assert!(String::from_utf8_lossy(&refused_overwrite.stderr).contains("already exists"));
    assert_eq!(std::fs::read(&relay_output).unwrap(), [11_u8; 10]);
    assert_eq!(recipient_blocks.used_bytes().unwrap(), 0);

    let keep_small = format!("{message_media}/0/keep-offline");
    let remove_path = format!("{message_media}/0/remove-local");
    assert_eq!(
        recipient_api.post(&keep_small, approved.clone()).await,
        (200, json!({ "available_offline": true })),
    );
    assert_eq!(
        recipient_api.post(&remove_path, json!({})).await,
        (200, json!({ "removed_chunks": 1 })),
    );
    let (status, session_copy) = recipient_api
        .post(
            download_path,
            json!({ "attachment": small_attachment, "cache_on_disk": false }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(session_copy["data_b64"], STANDARD.encode([11_u8; 10]));
    assert_eq!(session_copy["available_offline"], false);
    let (status, downloaded) = recipient_api
        .post(
            "/api/v1/media/download",
            json!({
                "attachment": local_only["attachment"], "cache_on_disk": true,
            }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(downloaded["data_b64"], STANDARD.encode([11_u8; 10]));
    assert_eq!(downloaded["available_offline"], true);
    let (status, restored) = recipient_api
        .post(
            &restore_path,
            json!({"user_consented": true, "include_details": true}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        check_recovery(restored, 10 + 16, 0),
        replication_report(1, 2, 1)
    );
    assert_eq!(
        replacement_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        26
    );
    assert_eq!(
        sender_api.post(&restore_path, approved.clone()).await,
        (200, replication_report(1, 2, 1))
    );
    let list_path = "/api/v1/media/list-local";
    let first_page = cli_json(&["media", "list-local"]).await;
    let saved_copies = first_page["entries"].as_array().unwrap();
    assert_eq!(saved_copies.len(), 2);
    assert!(first_page["next"].is_null());
    assert_eq!(saved_copies[0]["attachment_index"], 24);
    assert_eq!(saved_copies[0]["filename"], "clip.webm");
    assert_eq!(saved_copies[0]["stored_bytes"], used);
    assert_eq!(saved_copies[0]["can_verify_relay"], true);
    assert_eq!(
        saved_copies[1],
        json!({
            "message_id": message_id,
            "attachment_index": 0,
            "blob_cid": local_only["attachment"]["blob_cid"],
            "filename": "small.webm", "conversation": contact["data"]["contact"]["alias"],
            "can_verify_relay": true,
            "from_current_dm": false, "stored_bytes": 26, "total_bytes": 10,
        })
    );
    let clip_search = cli_json(&["media", "list-local", "--filename", " CLIP "]).await;
    assert_eq!(clip_search["entries"], json!([saved_copies[0]]));
    assert!(clip_search["next"].is_null());
    let (code, picker) = sender_api
        .post(list_path, json!({"video_filter": {"query": "clip"}}))
        .await;
    assert_eq!(code, 200);
    assert_eq!(picker["entries"][0]["message_id"], message_id);
    assert!(picker["entries"][0].get("can_verify_relay").is_none());
    assert_eq!(
        recipient_api
            .post(list_path, json!({ "filename": "clip" }))
            .await,
        (200, json!({ "entries": [], "next": null })),
    );
    assert_eq!(
        sender_api.post(list_path, json!({ "filename": "%" })).await,
        (200, json!({ "entries": [], "next": null })),
    );
    let (code, recipient_page) = recipient_api.post(list_path, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(recipient_page["entries"].as_array().unwrap().len(), 1);
    assert_eq!(recipient_page["entries"][0]["stored_bytes"], 26);
    assert_eq!(recipient_page["entries"][0]["can_verify_relay"], true);
    assert!(recipient_page["next"].is_null());
    assert_eq!(
        cli(&["media", "remove-local", message_id, "0"])
            .await
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        cli_json(&["media", "remove-local", message_id, "0", "--consent"]).await,
        json!({ "removed_chunks": 1 }),
    );
    assert_eq!(
        sender_api.post(list_path, json!({})).await.1["entries"],
        clip_search["entries"]
    );
    assert_eq!(
        sender_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        used
    );
    assert_eq!(
        replacement_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        26
    );
    let preview_path = "/api/v1/media/cleanup-preview";
    let cleanup_path = "/api/v1/media/cleanup";
    let release_path = "/api/v1/media/release-draft";
    let draft_payload = json!({
        "filename": "abandoned.bin", "mime": "application/octet-stream",
        "data_b64": STANDARD.encode([33_u8; 10]),
    });
    let (code, discarded) = sender_api
        .post("/api/v1/media/upload", draft_payload.clone())
        .await;
    assert_eq!(code, 200);
    let mut release = json!({
        "blob_cid": discarded["attachment"]["blob_cid"],
        "draft_release_token": local_only["draft_release_token"],
    });
    assert_eq!(sender_api.post(release_path, release.clone()).await.0, 403);
    assert_eq!(
        sender_api.post(preview_path, json!({})).await.1["copies"],
        0
    );
    release["draft_release_token"] = discarded["draft_release_token"].clone();
    assert_eq!(
        sender_api.post(release_path, release.clone()).await,
        (200, json!({ "released": true }))
    );
    assert_eq!(
        sender_api.post(release_path, release).await,
        (200, json!({ "released": false }))
    );
    let (_, discarded_review) = sender_api.post(preview_path, json!({})).await;
    assert_eq!(discarded_review["copies"], 1);
    assert_eq!(discarded_review["ciphertext_bytes"], 26);
    assert_eq!(
        sender_api
            .post(
                cleanup_path,
                json!({
                    "preview_id": discarded_review["preview_id"], "user_consented": true,
                })
            )
            .await,
        (200, discarded_review)
    );
    assert_eq!(
        sender_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        used
    );
    let (code, draft) = sender_api.post("/api/v1/media/upload", draft_payload).await;
    assert_eq!(code, 200);
    assert_eq!(
        sender_api.post(preview_path, json!({})).await.1["copies"],
        0
    );
    assert_eq!(
        sender_api.post("/api/v1/account/lock", json!({})).await.0,
        200
    );
    assert_eq!(
        sender_api.post(&restore_path, approved.clone()).await.0,
        403
    );
    assert_eq!(sender_api.post(list_path, json!({})).await.0, 403);
    assert_eq!(sender_api.post(preview_path, json!({})).await.0, 403);
    let locked = cli(&["media", "list-local"]).await;
    assert_eq!(locked.status.code(), Some(1));
    assert_eq!(
        sender_api
            .post(
                "/api/v1/account/unlock",
                json!({
                    "passphrase": "media-quota-test",
                })
            )
            .await
            .0,
        200
    );
    assert_eq!(
        sender_api
            .post(
                release_path,
                json!({
                    "blob_cid": draft["attachment"]["blob_cid"],
                    "draft_release_token": draft["draft_release_token"],
                })
            )
            .await
            .0,
        403
    );
    let review = cli_json(&["media", "cleanup-preview"]).await;
    assert_eq!(review["copies"], 1);
    assert_eq!(review["ciphertext_bytes"], 26);
    assert_eq!(
        sender_api
            .post(
                cleanup_path,
                json!({
                    "preview_id": review["preview_id"], "user_consented": false,
                })
            )
            .await
            .0,
        403
    );
    let request = json!({ "preview_id": review["preview_id"], "user_consented": true });
    let (code, reused) = sender_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(recipient_id)),
            json!({ "body": "Keep this copy", "attachments": [draft["attachment"]] }),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(sender_api.post(cleanup_path, request.clone()).await.0, 409);
    assert_eq!(
        sender_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        used + 26
    );
    let reused_id = reused["message"]["message_id"].as_str().unwrap();
    assert_eq!(
        sender_api
            .post(
                &format!("/api/v1/messages/{}/delete", pct_seg(reused_id)),
                json!({}),
            )
            .await
            .0,
        200
    );
    assert_eq!(sender_api.post(preview_path, json!({})).await.1, review);
    let preview_id = review["preview_id"].as_str().unwrap();
    assert_eq!(
        cli(&["media", "cleanup", preview_id]).await.status.code(),
        Some(2)
    );
    assert_eq!(
        cli_json(&["media", "cleanup", preview_id, "--consent"]).await,
        review
    );
    assert_eq!(sender_api.post(cleanup_path, request).await.0, 409);
    assert_eq!(
        sender_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        used
    );

    let replacement_hop = recipient
        .overlay()
        .connect_peer(&replacement.peer_spec())
        .await
        .unwrap()
        .to_route_hop();
    let first_chunk = vec![6; wbg_crypto::MEDIA_CHUNK_BYTES + 16];
    let reservation = (first_chunk.len() + 17) as u64;
    assert_eq!(
        recipient
            .overlay()
            .call_direct(
                &replacement_hop,
                AppCall::ReplicaStageChunk {
                    handle: [77; 32],
                    chunk_index: 0,
                    ciphertext_bytes: reservation,
                    data: first_chunk,
                    part_hashes: Vec::new(),
                    accept_expiring: false,
                }
            )
            .await
            .unwrap(),
        AppReply::ReplicaStageChunkAck {
            accepted: true,
            verified_complete: None,
            refusal: None,
            uploads_paused: false,
            expires_at_ms: None,
        }
    );
    let (_, replacement_status) = replacement_api.get("/api/v1/status").await;
    assert_eq!(replacement_status["media_storage"]["used_bytes"], 78);
    assert_eq!(
        replacement_status["media_storage"]["relay_reserved_bytes"],
        reservation
    );

    // A received attachment can move from a draining relay while the local cache is full.
    let handoff_path = format!("{message_media}/24/handoff-relay-copy");
    let repair_path = format!("{message_media}/24/repair-relay-copy");
    let schedule_path = format!("{message_media}/24/schedule-relay-repair");
    let source_spec = relay.peer_spec();
    let request = |source: &str, destination: &str, consent: bool| {
        json!({
            "user_consented": consent, "source_relay": source, "destination_relay": destination,
        })
    };
    assert_eq!(
        recipient_api
            .post(
                &handoff_path,
                request(&source_spec, &replacement_spec, false)
            )
            .await
            .0,
        403
    );
    assert_eq!(
        recipient_api
            .post(&handoff_path, request(&source_spec, &source_spec, true))
            .await
            .0,
        400
    );
    assert_eq!(
        recipient_api
            .post(&handoff_path, request(&source_spec, &wrong_key_spec, true))
            .await,
        (409, json!({ "error": "relay_key_mismatch" }))
    );
    assert_eq!(
        recipient_api
            .post(
                &repair_path,
                json!({"user_consented": false, "relay_spec": replacement_spec})
            )
            .await
            .0,
        403
    );
    assert_eq!(
        recipient_api
            .post(
                &repair_path,
                json!({"user_consented": true, "relay_spec": wrong_key_spec})
            )
            .await,
        (409, json!({"error": "relay_key_mismatch"}))
    );
    for (consented, destination, expected) in [
        (false, &replacement_spec, 403),
        (true, &wrong_key_spec, 409),
    ] {
        assert_eq!(
            recipient_api
                .post(
                    &schedule_path,
                    json!({"user_consented": consented, "relay_spec": destination})
                )
                .await
                .0,
            expected
        );
    }
    assert_eq!(
        recipient_api.get(repair_jobs_path).await,
        (200, json!({"jobs": []}))
    );
    let corrupted_source = wbg_overlay::OverlayNode::bind_loopback(true).await.unwrap();
    corrupted_source
        .set_sync_call_handler(move |call| {
            if let AppCall::ReplicaGetChunk { chunk_index, .. } = call {
                AppReply::ReplicaGetChunkResult {
                    chunk_index,
                    data: Some(vec![0; used as usize]),
                }
            } else {
                AppReply::Error {
                    message: "fixture serves only a corrupted copy".into(),
                }
            }
        })
        .await;
    let corrupted_spec = corrupted_source.peer_spec();
    assert_eq!(
        recipient_api
            .post(
                "/api/v1/peers/connect",
                json!({ "addr": corrupted_spec, "relay": true })
            )
            .await
            .0,
        200
    );
    assert_eq!(
        recipient_api
            .post(&verify_path, verify_request(&corrupted_spec, true))
            .await
            .0,
        404
    );
    assert_eq!(
        recipient_api
            .post(
                &handoff_path,
                request(&corrupted_spec, &replacement_spec, true)
            )
            .await
            .0,
        404
    );
    assert_eq!(
        replacement_api.get("/api/v1/status").await.1["media_storage"],
        replacement_status["media_storage"]
    );
    let (code, details) = recipient_api
        .post(&check_relays, json!({"include_details": true}))
        .await;
    assert_eq!(code, 200);
    assert_eq!(details["unchecked"], 1);
    assert_eq!(details["copy_goal"], 3);
    assert_eq!(details["ciphertext_bytes"], used);
    assert_eq!(details["earliest_relay_expiry_ms"], expiry);
    assert!(details["relays"].as_array().unwrap().contains(&json!({
        "relay_spec": source_spec, "status": "complete", "expires_at_ms": expiry,
    })));
    assert!(details["relays"].as_array().unwrap().contains(&json!({
        "relay_spec": corrupted_spec, "status": "unchecked",
    })));
    corrupted_source.shutdown();
    assert_eq!(
        relay_api
            .post("/api/v1/host/relay-uploads", json!({ "paused": true }))
            .await
            .0,
        200
    );
    let fill_cache = [9; 38];
    let fill_cid = blake3::hash(&fill_cache);
    recipient_blocks
        .put_verified_blob(fill_cid.as_bytes(), &[fill_cache])
        .unwrap();
    assert_eq!(
        recipient_api.get("/api/v1/status").await.1["media_storage"]["available_bytes"],
        0
    );
    let current = recipient_api.get("/api/v1/status").await.1;
    let mut earlier_session = request(&source_spec, &replacement_spec, true);
    earlier_session["include_details"] = json!(true);
    earlier_session["expected_vault_lock_generation"] =
        json!(current["vault_lock_generation"].as_u64().unwrap() + 1);
    assert_eq!(
        recipient_api.post(&handoff_path, earlier_session).await,
        (403, json!({"error": "vault_locked"}))
    );
    let run_batch = |first: &'static str, second: &'static str, consent: bool| {
        let recipient_dir = tmp.path().join("recipient");
        let handoff_id = message_id.to_owned();
        let source = source_spec.clone();
        let destination = replacement_spec.clone();
        tokio::task::spawn_blocking(move || {
            let mut args = vec![
                "media",
                "handoff-relay-copies",
                &handoff_id,
                first,
                &handoff_id,
                second,
                "--from",
                &source,
                "--to",
                &destination,
            ];
            if consent {
                args.push("--consent");
            }
            run_wbg_cli_with_stdin(env!("CARGO_BIN_EXE_wbg"), &recipient_dir, &args, b"")
        })
    };
    let run_repair = || {
        let recipient_dir = tmp.path().join("recipient");
        let handoff_id = message_id.to_owned();
        let destination = replacement_spec.clone();
        tokio::task::spawn_blocking(move || {
            run_wbg_cli_with_stdin(
                env!("CARGO_BIN_EXE_wbg"),
                &recipient_dir,
                &[
                    "media",
                    "repair-relay-copy",
                    &handoff_id,
                    "24",
                    "--to",
                    &destination,
                    "--consent",
                    "--details",
                ],
                b"",
            )
        })
    };
    let refused = run_batch("23", "24", false).await.unwrap();
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stdout.is_empty());
    assert_eq!(
        replacement_api
            .post("/api/v1/host/relay-uploads", json!({"paused": true}))
            .await
            .0,
        200
    );
    let paused = run_batch("24", "23", true).await.unwrap();
    assert_eq!(paused.status.code(), Some(1));
    let paused: Value = serde_json::from_slice(&paused.stdout).unwrap();
    assert_eq!(paused["confirmed"], 0);
    assert_eq!(paused["results"][0]["outcome"], "destination_paused");
    assert_eq!(paused["results"].as_array().unwrap().len(), 1);
    assert_eq!(
        paused["unattempted"],
        json!([{"message_id": message_id, "attachment_index": 23}])
    );
    let failed_repair = run_repair().await.unwrap();
    assert_eq!(failed_repair.status.code(), Some(1));
    let failed_repair: Value = serde_json::from_slice(&failed_repair.stdout).unwrap();
    let failed_repair = check_recovery(failed_repair, 0, 48 + 16);
    assert_eq!(failed_repair["replicas_stored"], 0);
    assert_eq!(failed_repair["relays_paused"], 1);
    assert_eq!(
        replacement_api
            .post("/api/v1/host/relay-uploads", json!({"paused": false}))
            .await
            .0,
        200
    );
    let schedule_id = {
        let recipient_dir = tmp.path().join("recipient");
        let attachment_message = message_id.to_owned();
        let destination = replacement_spec.clone();
        tokio::task::spawn_blocking(move || {
            let cli = env!("CARGO_BIN_EXE_wbg");
            let args = [
                "media",
                "schedule-relay-repair",
                &attachment_message,
                "24",
                "--to",
                &destination,
                "--consent",
            ];
            let registered = run_wbg_cli(cli, &recipient_dir, &args);
            assert_eq!(run_wbg_cli(cli, &recipient_dir, &args), registered);
            registered["id"].as_i64().unwrap()
        })
        .await
        .unwrap()
    };
    wait_until(Duration::from_secs(5), || async {
        let (status, response) = recipient_api.get(repair_jobs_path).await;
        status == 200 && response["jobs"][0]["last_result"] == "confirmed"
    })
    .await;
    let jobs = recipient_api.get(repair_jobs_path).await.1;
    assert_eq!(jobs["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(jobs["jobs"][0]["id"], schedule_id);
    assert_eq!(jobs["jobs"][0]["relay_spec"], replacement_spec);
    // This destination has no retention deadline. Never inherit the
    // source router's date when a copy is repaired somewhere else.
    assert_eq!(jobs["jobs"][0].get("expires_at_ms"), Some(&Value::Null));
    assert!(jobs["jobs"][0].get("attachment_handle").is_none());
    assert_eq!(
        replacement_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        78 + used
    );
    let repaired = run_repair().await.unwrap();
    assert!(
        repaired.status.success(),
        "{}",
        String::from_utf8_lossy(&repaired.stdout)
    );
    let repaired = serde_json::from_slice(&repaired.stdout).unwrap();
    assert_eq!(
        check_recovery(repaired, 0, 48 + 16),
        replication_report(1, 1, 0)
    );
    let report = run_batch("23", "24", true).await.unwrap();
    assert_eq!(report.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(report["confirmed"], 1);
    assert_eq!(report["unattempted"], json!([]));
    assert_eq!(
        report["results"][0]["outcome"],
        "attachment_or_source_unavailable"
    );
    assert_eq!(report["results"][1]["outcome"], "confirmed");
    assert_eq!(report["results"][1]["report"], replication_report(1, 1, 0));
    assert_eq!(
        recipient_api.get("/api/v1/status").await.1["media_storage"]["available_bytes"],
        0
    );
    assert_eq!(
        relay_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        used
    );
    assert_eq!(
        replacement_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        78 + used
    );

    relay.shutdown().await;
    assert_eq!(
        recipient_api
            .post(
                &repair_path,
                json!({"user_consented": true, "relay_spec": replacement_spec}),
            )
            .await
            .0,
        404,
        "the destination cannot also be its own source",
    );
    let media_key =
        wbg_crypto::decode_wbg0_fixed::<32>(stored["attachment"]["media_key"].as_str().unwrap())
            .unwrap();
    let mut handle = blake3::Hasher::new_keyed(&media_key);
    handle.update(b"wbg.v0.media.replica-handle\0");
    handle.update(&blob_cid);
    let copy = recipient
        .overlay()
        .call_direct(
            &replacement_hop,
            AppCall::ReplicaGetChunk {
                handle: *handle.finalize().as_bytes(),
                chunk_index: 0,
            },
        )
        .await
        .unwrap();
    let sender_blocks = BlockStore::open_default(&tmp.path().join("sender/blocks")).unwrap();
    let ciphertext = sender_blocks.get_chunk(&blob_cid, 0).unwrap().unwrap();
    assert_eq!(
        copy,
        AppReply::ReplicaGetChunkResult {
            chunk_index: 0,
            data: Some(ciphertext)
        }
    );
    replacement.shutdown().await;
    assert_eq!(
        recipient_blocks.delete_blob(fill_cid.as_bytes()).unwrap(),
        1
    );
    assert_eq!(recipient_api.post(&remove_path, json!({})).await.0, 200);
    let local_preview = json!({ "attachment": small_attachment, "local_only": true });
    assert_eq!(
        recipient_api.post(download_path, local_preview).await.0,
        404
    );
    let cached_output = tmp.path().join("cached export.bin");
    let cached_export = export_media(&cached_output, false).await.unwrap();
    assert!(cached_export.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&cached_export.stdout).unwrap(),
        export_result
    );
    assert_eq!(std::fs::read(&cached_output).unwrap(), [11_u8; 10]);
    assert_eq!(recipient_blocks.used_bytes().unwrap(), 0);
    let save_offline = json!({ "attachment": small_attachment, "cache_on_disk": true });
    let recipient_dir = tmp.path().join("recipient");
    let keep_message_id = message_id.to_owned();
    tokio::task::spawn_blocking(move || {
        let cli = env!("CARGO_BIN_EXE_wbg");
        let args = ["media", "keep-offline", &keep_message_id, "0", "--consent"];
        let without_consent = run_wbg_cli_with_stdin(cli, &recipient_dir, &args[..4], b"");
        assert!(!without_consent.status.success());
        assert!(String::from_utf8_lossy(&without_consent.stderr).contains("--consent"));
        for _ in 0..2 {
            assert_eq!(
                run_wbg_cli(cli, &recipient_dir, &args),
                json!({ "available_offline": true })
            );
        }
    })
    .await
    .unwrap();
    let (status, offline_preview) = recipient_api
        .post(local_preview_path, preview_request.clone())
        .await;
    assert_eq!(status, 200);
    assert_eq!(offline_preview["available_offline"], true);
    assert_eq!(offline_preview["data_b64"], session_copy["data_b64"]);

    let small_cid =
        wbg_crypto::decode_wbg0_fixed::<32>(small_attachment["blob_cid"].as_str().unwrap())
            .unwrap();
    let recipient_blocks = BlockStore::open_default(&tmp.path().join("recipient/blocks")).unwrap();
    recipient_blocks
        .put_chunk(&small_cid, 1, b"broken")
        .unwrap();
    assert_eq!(recipient_blocks.used_bytes().unwrap(), 32);
    let (code, inventory) = recipient_api.post(list_path, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(inventory["entries"][0]["damaged"], true);
    assert_eq!(inventory["entries"][0]["stored_bytes"], 32);
    assert_eq!(
        recipient_api.post(&remove_path, json!({})).await,
        (200, json!({"removed_chunks": 2}))
    );
    assert_eq!(recipient_blocks.used_bytes().unwrap(), 0);
    assert_eq!(
        recipient_api.post(list_path, json!({})).await.1["entries"],
        json!([])
    );
    assert_eq!(
        recipient_api
            .post("/api/v1/account/lock", json!({}))
            .await
            .0,
        200
    );
    assert_eq!(
        recipient_api
            .post(local_preview_path, preview_request)
            .await
            .0,
        403
    );
    assert_eq!(
        recipient_api.post(&check_file_relays, json!({})).await.0,
        403
    );
    assert_eq!(recipient_api.post(&keep_small, approved).await.0, 403);
    assert_eq!(recipient_api.post(&list_path_dm, json!({})).await.0, 403);
    assert_eq!(recipient_api.get(repair_jobs_path).await.0, 403);
    let locked_output = tmp.path().join("locked export.bin");
    let locked_export = export_media(&locked_output, true).await.unwrap();
    assert!(!locked_export.status.success());
    assert!(String::from_utf8_lossy(&locked_export.stderr).contains("vault_locked"));
    assert!(!locked_output.exists());
    assert_eq!(
        recipient_api
            .post(
                "/api/v1/account/unlock",
                json!({ "passphrase": "media-quota-test" })
            )
            .await
            .0,
        200
    );
    assert_eq!(recipient_api.post(download_path, save_offline).await.0, 404);
    assert_video_ranges_share_relay_fetch(
        &recipient,
        &recipient_api,
        saved_sender["contact_id"].as_str().unwrap(),
    )
    .await;
    recipient.shutdown().await;
    let recipient_dir = tmp.path().join("recipient");
    let restarted = DaemonHandle::spawn(fast_daemon_config(&recipient_dir, false))
        .await
        .unwrap();
    let restarted_api = IpcTestClient::from_handle(&restarted);
    assert_eq!(restarted_api.get(repair_jobs_path).await.0, 403);
    assert_eq!(restarted_api.post(goal_path, goal(0)).await.0, 403);
    assert_eq!(
        restarted_api
            .post(
                "/api/v1/account/unlock",
                json!({"passphrase": "media-quota-test"})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        restarted_api.get(contacts).await.1["relay_copy_goals"]["goals"],
        selected["goals"]
    );
    let (status, cleared) = restarted_api.post(goal_path, goal(0)).await;
    assert_eq!(status, 200);
    assert_eq!(cleared["goals"], json!({}));
    assert_eq!(
        restarted_api.get(contacts).await.1["relay_copy_goals"],
        cleared
    );
    // After clearing, the disconnected client reports only the original counts.
    assert_eq!(
        restarted_api.post(&check_file_relays, json!({})).await,
        (
            200,
            json!({"complete": 0, "partial": 0, "expired": 0, "missing": 0, "unchecked": 0})
        )
    );
    tokio::task::spawn_blocking(move || {
        let cli = env!("CARGO_BIN_EXE_wbg");
        assert_eq!(
            run_wbg_cli(cli, &recipient_dir, &["media", "relay-repairs"]),
            jobs
        );
        assert_eq!(
            run_wbg_cli(
                cli,
                &recipient_dir,
                &["media", "cancel-relay-repair", &schedule_id.to_string()]
            ),
            json!({"cancelled": true})
        );
    })
    .await
    .unwrap();
    assert_eq!(
        restarted_api.get(repair_jobs_path).await,
        (200, json!({"jobs": []}))
    );
    restarted.shutdown().await;
    sender.shutdown().await;
}

async fn media_dm_pair(root: &Path, passphrase: &str) -> (DaemonHandle, DaemonHandle, String) {
    media_dm_pair_with_config(
        root,
        passphrase,
        fast_daemon_config(&root.join("owner"), false),
    )
    .await
}

async fn media_dm_pair_with_config(
    root: &Path,
    passphrase: &str,
    config: DaemonConfig,
) -> (DaemonHandle, DaemonHandle, String) {
    let client = DaemonHandle::spawn(config).await.unwrap();
    let peer = DaemonHandle::spawn(fast_daemon_config(&root.join("peer"), false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&client);
    let other = IpcTestClient::from_handle(&peer);
    for (host, alias) in [(&api, "Owner"), (&other, "Peer")] {
        let account = json!({"alias": alias, "passphrase": passphrase});
        assert_eq!(host.post("/api/v1/account/create", account).await.0, 200);
    }
    let (code, invite) = other.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(code, 200);
    let (code, contact) = api
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code": invite["invite_code"]}),
        )
        .await;
    assert_eq!(code, 200);
    (
        client,
        peer,
        contact["contact_id"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn contact_relay_placement_preserves_order_and_never_falls_back() {
    const PLACEMENT: &str = "/api/v1/contacts/relay-placement";
    const CONTACTS: &str = "/api/v1/contacts";
    const STATUS: &str = "/api/v1/status";
    const PASSWORD: &str = "placement-fixture";

    async fn upload(
        api: &IpcTestClient,
        contact: Option<&str>,
        selected: Option<u64>,
        copies: u64,
    ) {
        let mut body =
            json!({"filename":"one.bin","mime":"application/octet-stream","data_b64":"AA=="});
        if let Some(id) = contact {
            body["contact_id"] = json!(id);
        }
        let (code, report) = api.post("/api/v1/media/upload", body).await;
        assert_eq!(code, 200);
        assert_eq!(
            report.get("selected_router_count").cloned(),
            selected.map(Value::from)
        );
        assert_eq!(report["relays_attempted"], copies);
        assert_eq!(report["replicas_stored"], copies);
    }

    let tmp = TempDir::new().unwrap();
    let (owner, peer, contact) = media_dm_pair(tmp.path(), PASSWORD).await;
    let api = IpcTestClient::from_handle(&owner);
    let safety = api.get(CONTACTS).await.1["contacts"][0]["safety_code"].clone();
    let verify = json!({"contact_id": contact, "safety_code": safety});
    assert_eq!(api.post("/api/v1/contacts/verify", verify).await.0, 200);
    let spare = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("spare"), true))
        .await
        .unwrap();
    let primary = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("primary"), true))
        .await
        .unwrap();
    let connect = "/api/v1/peers/connect";
    let pin = |router: &DaemonHandle| json!({"addr": router.peer_spec(), "relay": true});
    let key = |node: &DaemonHandle| node.peer_spec().split_once('#').unwrap().1.to_owned();
    let preferred = key(&spare);
    let primary_key = key(&primary);
    let selected = |keys: Value| json!({"contact_id": contact, "mode": "selected", "keys": keys});
    let tag = |key: &str, group: u8| json!({"mode":"storage_group","key":key,"group":group});
    for router in [&spare, &primary] {
        assert_eq!(api.post(connect, pin(router)).await.0, 200);
    }
    assert_eq!(
        api.get(CONTACTS).await.1["relay_placements"]["storage_groups"],
        json!({})
    );
    for invalid in [tag("invalid", 1), tag(&key(&peer), 1), tag(&preferred, 33)] {
        assert_eq!(api.post(PLACEMENT, invalid).await.0, 400);
    }
    for router in [&preferred, &primary_key] {
        assert_eq!(api.post(PLACEMENT, tag(router, 7)).await.0, 200);
    }
    let order = json!([preferred, primary_key]);
    let (code, saved) = api.post(PLACEMENT, selected(order.clone())).await;
    assert_eq!(code, 200);
    assert!(saved["revision"].is_u64());
    assert_eq!(saved["placements"], json!({(contact.as_str()): order}));
    assert_eq!(
        saved["storage_groups"],
        json!({(preferred.as_str()):7, (primary_key.as_str()):7})
    );
    for keys in [
        json!(["invalid"]),
        json!([preferred, preferred]),
        json!([key(&peer)]),
    ] {
        assert_eq!(api.post(PLACEMENT, selected(keys)).await.0, 400);
    }
    assert_eq!(api.get(CONTACTS).await.1["relay_placements"], saved);
    // A stale edit cannot override newer destinations. Enabling separation
    // keeps the selected order, but skips the second router on this host.
    let owner_dir = tmp.path().join("owner");
    let destination = contact.clone();
    let separated = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &owner_dir,
            &["contacts", "separate-copies", &destination, "on"],
        )
    })
    .await
    .unwrap();
    assert_eq!(separated["separate_contacts"], json!([contact]));
    assert_eq!(separated["placements"], saved["placements"]);
    let change = |revision: &Value| {
        json!({"mode":"separate", "contact_id": contact,
        "enabled": false, "revision": revision})
    };
    assert_eq!(api.post(PLACEMENT, change(&saved["revision"])).await.0, 409);
    let (code, result) = api
        .post(
            "/api/v1/media/upload",
            json!({
                "contact_id": contact, "filename":"separate.bin",
                "mime":"application/octet-stream","data_b64":"Qg=="
            }),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(result["separation_skipped"], 1);
    assert_eq!(result["replicas_stored"], 1);
    let (code, sent) = api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(&contact)),
            json!({"body":"Separated copy","attachments":[result["attachment"]]}),
        )
        .await;
    assert_eq!(code, 200);
    let msg = sent["message"]["message_id"].as_str().unwrap();
    let check = format!(
        "/api/v1/messages/{}/attachments/0/check-relays",
        pct_seg(msg)
    );
    assert_eq!(api.post(&check, json!({})).await.0, 409);
    let (code, probes) = api
        .post(
            &check,
            json!({"include_separation":true, "include_details":true}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(probes["complete"], 1);
    assert_eq!(probes["separated_complete"], 1);
    assert_eq!(probes["placement_revision"], separated["revision"]);
    owner.shutdown().await;

    let mut config = fast_daemon_config(&tmp.path().join("owner"), false);
    config.media_relay_limit = Some(1);
    config.automatic_relay_discovery = false;
    let restarted = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&restarted);
    assert_eq!(
        api.post("/api/v1/account/unlock", json!({"passphrase": PASSWORD}))
            .await
            .0,
        200
    );
    let restored = api.get(CONTACTS).await.1["relay_placements"].clone();
    assert_eq!(restored["placements"], saved["placements"]);
    assert_eq!(restored["storage_groups"], saved["storage_groups"]);
    assert_eq!(restored["separate_contacts"], json!([contact]));
    // A saved DM selection alone cannot authorize a new group while offline.
    assert_eq!(api.get(STATUS).await.1["peer_count"], 0);
    assert_eq!(api.post(PLACEMENT, tag(&preferred, 8)).await.0, 200);
    let (code, untagged) = api.post(PLACEMENT, tag(&primary_key, 0)).await;
    assert_eq!(code, 200);
    assert_eq!(untagged["storage_groups"], json!({(preferred.as_str()):8}));
    assert_eq!(untagged["placements"], saved["placements"]);
    assert_eq!(api.post(PLACEMENT, tag(&primary_key, 7)).await.0, 400);
    for router in [&spare, &primary] {
        assert_eq!(api.post(connect, pin(router)).await.0, 200);
    }
    let main = IpcTestClient::from_handle(&primary);
    let backup = IpcTestClient::from_handle(&spare);
    let dm = Some(contact.as_str());
    upload(&api, dm, Some(2), 1).await;
    upload(&api, None, Some(0), 0).await;
    let only_spare = selected(json!([preferred]));
    assert_eq!(api.post(PLACEMENT, only_spare.clone()).await.0, 200);
    upload(&api, dm, Some(1), 1).await;
    assert_eq!(
        api.get(STATUS).await.1["relay_addr"],
        primary.listen_addr_string()
    );
    assert_eq!(
        backup.get(STATUS).await.1["media_storage"]["used_bytes"],
        51
    );
    let deny = json!({"peer_spec": spare.peer_spec()});
    assert_eq!(api.post("/api/v1/peers/deny-media", deny).await.0, 200);
    upload(&api, dm, Some(1), 0).await;

    let (code, local) = api.post(PLACEMENT, selected(json!([]))).await;
    assert_eq!(code, 200);
    assert_eq!(local["placements"], json!({(contact.as_str()): []}));
    assert_eq!(api.post(PLACEMENT, only_spare).await.0, 400);
    upload(&api, dm, Some(0), 0).await;
    assert_eq!(main.get(STATUS).await.1["media_storage"]["used_bytes"], 0);
    assert_eq!(
        backup.get(STATUS).await.1["media_storage"]["used_bytes"],
        51
    );
    let reset = json!({"contact_id": contact, "mode": "default"});
    let (code, cleared) = api.post(PLACEMENT, reset).await;
    assert_eq!(code, 200);
    assert_eq!(cleared["placements"], json!({}));
    assert_eq!(cleared["storage_groups"], untagged["storage_groups"]);
    assert_eq!(api.get(CONTACTS).await.1["relay_placements"], cleared);
    assert_eq!(cleared["separate_contacts"], json!([contact]));
    let (code, disabled) = api.post(PLACEMENT, change(&cleared["revision"])).await;
    assert_eq!(code, 200);
    assert_eq!(disabled["separate_contacts"], json!([]));
    upload(&api, None, None, 1).await;
    assert_eq!(main.get(STATUS).await.1["media_storage"]["used_bytes"], 17);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn temporary_dm_seed_requires_consent_and_stops_on_withdrawal_or_block() {
    const WAIT: Duration = Duration::from_secs(4);
    const PASSPHRASE: &str = "seed-fixture";
    const SEEDS: &str = "/api/v1/media/seeds";
    const BLOCKS: &str = "/api/v1/contacts/dm-blocks";
    const STATUS: &str = "/api/v1/status";
    let tmp = TempDir::new().unwrap();
    let (sender, receiver, bob) = media_dm_pair(tmp.path(), PASSPHRASE).await;
    let a = IpcTestClient::from_handle(&sender);
    let b = IpcTestClient::from_handle(&receiver);
    let status = a.get(STATUS).await.1;
    let alice = status["account"]["account_id"].as_str().unwrap();
    let mut events = b.subscribe_ndjson().await;
    recv_matching_event(&mut events, WAIT, |ev| ev["event"] == "peer_status").await;
    wait_until(WAIT, || async {
        b.get("/api/v1/contacts").await.1["contacts"][0]["contact_id"] == alice
    })
    .await;

    // Send before connecting any router. Only the sender has the encrypted original.
    let data = json!({"filename":"seed.bin", "mime":"application/octet-stream", "data_b64":"AQ=="});
    let (code, upload) = a.post("/api/v1/media/upload", data).await;
    assert_eq!(code, 200);
    assert_eq!(upload["replicas_stored"], 0);
    let send = format!("/api/v1/dms/{}/send", pct_seg(&bob));
    let message = json!({"body":"One copy", "attachments":[upload["attachment"]]});
    let (code, sent) = a.post(&send, message).await;
    assert_eq!(code, 200);
    let id = sent["message"]["message_id"].as_str().unwrap();
    recv_matching_event(&mut events, WAIT, |ev| {
        ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == id
    })
    .await;

    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let router = IpcTestClient::from_handle(&relay);
    let pin = relay.peer_spec();
    let connect = json!({"addr":pin, "relay":true});
    assert_eq!(a.post("/api/v1/peers/connect", connect).await.0, 200);
    let path = format!("/api/v1/messages/{}/attachments/0/seed", pct_seg(id));
    let seed = |minutes: u32, consent: bool| {
        json!({
            "relay_spec": pin, "minutes": minutes, "user_consented": consent,
        })
    };
    assert_eq!(a.post(&path, seed(15, true)).await.0, 403);
    let contacts = a.get("/api/v1/contacts").await.1;
    let safety = &contacts["contacts"][0]["safety_code"];
    for (api, contact) in [(&a, bob.as_str()), (&b, alice)] {
        let verify = json!({"contact_id":contact, "safety_code":safety});
        assert_eq!(api.post("/api/v1/contacts/verify", verify).await.0, 200);
    }
    assert_eq!(a.post(&path, seed(15, false)).await.0, 403);
    assert_eq!(a.post(&path, seed(16, true)).await.0, 400);
    let empty = json!({"enabled":true, "jobs":[]});
    assert_eq!(a.get(SEEDS).await.1, empty);
    assert_eq!(router.get(STATUS).await.1["media_storage"]["used_bytes"], 0);

    let (code, grant) = a.post(&path, seed(15, true)).await;
    assert_eq!(code, 200);
    let job_id = grant["id"].as_str().unwrap();
    assert_eq!(a.post(&path, seed(60, true)).await.0, 409);
    let notice = recv_matching_event(&mut events, WAIT, |ev| ev["event"] == "dm_seed_notice").await;
    let timestamp = notice["data"]["sent_at_ms"].as_u64().unwrap();
    assert!(timestamp > 0);
    // Exact shape excludes the chosen host, key, attachment capability and local job ID.
    assert_eq!(
        notice["data"],
        json!({"contact_id":alice, "message_id":id, "attachment_index":0, "sent_at_ms":timestamp})
    );
    wait_until(WAIT, || async {
        let snapshot = a.get(SEEDS).await.1;
        let job = &snapshot["jobs"][0];
        job["id"] == job_id && job["last_result"] == "confirmed"
    })
    .await;
    let active = a.get(SEEDS).await.1;
    let job = &active["jobs"][0];
    assert_eq!(job["message_id"], id);
    assert_eq!(job["attachment_index"], 0);
    assert_eq!(job["relay_spec"], pin);
    assert!(job["expires_at_ms"].as_u64().unwrap() > timestamp);
    assert_eq!(b.get(SEEDS).await.1, empty);
    let vault = VaultDb::open_existing(&tmp.path().join("owner"), PASSPHRASE.as_bytes()).unwrap();
    let original = format!("dm:{id}");
    for entry in vault.list_outbox_entries().unwrap() {
        if entry.entry_id.starts_with("dm:") {
            assert_eq!(
                entry.entry_id, original,
                "notice must never enter the DM outbox"
            );
        }
    }
    drop(vault);

    let withdraw = json!({"id":job_id});
    assert_eq!(
        a.post("/api/v1/media/withdraw-seed", withdraw).await,
        (200, json!({"ok":true}))
    );
    assert_eq!(a.get(SEEDS).await.1, empty);
    // Withdrawal stops future work. The router still retains the one ciphertext copy.
    assert_eq!(
        router.get(STATUS).await.1["media_storage"]["used_bytes"],
        17
    );
    assert_eq!(a.post(&path, seed(60, true)).await.0, 200);
    for blocked in [true, false] {
        let request = json!({"contact_id":bob, "blocked":blocked});
        assert_eq!(a.post(BLOCKS, request).await.0, 200);
    }
    // Unblock before reading the list so filtering blocked contacts cannot fake cancellation.
    assert_eq!(a.get(SEEDS).await.1, empty);
    assert_eq!(a.post(&path, seed(15, true)).await.0, 200);
    assert_eq!(a.post("/api/v1/account/lock", json!({})).await.0, 200);
    let unlock = json!({"passphrase":PASSPHRASE});
    assert_eq!(a.post("/api/v1/account/unlock", unlock).await.0, 200);
    assert_eq!(a.get(SEEDS).await.1, empty);
    assert_eq!(a.post(&path, seed(15, true)).await.0, 200);
    let delete = format!("/api/v1/messages/{}/delete", pct_seg(id));
    assert_eq!(a.post(&delete, json!({})).await.0, 200);
    assert_eq!(a.get(SEEDS).await.1, empty);
    sender.shutdown().await;
    receiver.shutdown().await;
    relay.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn offline_dm_files_reassemble_once_and_require_a_separate_receipt() {
    const PASSPHRASE: &str = "file-transfer-fixture";
    const NETWORK: &str = "/api/v1/network";
    const WAIT: Duration = Duration::from_secs(5);
    async fn reopen(dir: &Path, mobile: bool) -> (DaemonHandle, IpcTestClient) {
        let mut config = fast_daemon_config(dir, false);
        config.mobile_media_controls = mobile;
        let daemon = DaemonHandle::spawn(config).await.unwrap();
        let api = IpcTestClient::from_handle(&daemon);
        let unlock = json!({"passphrase": PASSPHRASE});
        assert_eq!(api.post("/api/v1/account/unlock", unlock).await.0, 200);
        let network = api.get(NETWORK).await.1;
        assert_eq!(network["active_mode"], "offline");
        assert_eq!(network["active_strict"], false);
        (daemon, api)
    }
    fn transfer(dir: &Path, action: &str, id: &str, path: &Path, consent: bool) -> bool {
        let args = ["dm", action, id, path.to_str().unwrap(), "--consent"];
        let args = if consent { &args[..] } else { &args[..4] };
        run_wbg_cli_with_stdin(env!("CARGO_BIN_EXE_wbg"), dir, args, b"")
            .status
            .success()
    }

    let tmp = TempDir::new().unwrap();
    let owner = tmp.path().join("owner");
    let peer = tmp.path().join("peer");
    let (sender, receiver, bob) = media_dm_pair(tmp.path(), PASSPHRASE).await;
    let a = IpcTestClient::from_handle(&sender);
    let b = IpcTestClient::from_handle(&receiver);
    let status = a.get("/api/v1/status").await.1;
    let alice = status["account"]["account_id"].as_str().unwrap();
    wait_until(WAIT, || async {
        b.get("/api/v1/contacts").await.1["contacts"][0]["contact_id"] == alice
    })
    .await;
    let contacts = a.get("/api/v1/contacts").await.1;
    let code = &contacts["contacts"][0]["safety_code"];
    for (api, id) in [(&a, bob.as_str()), (&b, alice)] {
        let verify = json!({"contact_id": id, "safety_code": code});
        assert_eq!(api.post("/api/v1/contacts/verify", verify).await.0, 200);
    }
    let send = format!("/api/v1/dms/{}/send", pct_seg(&bob));
    let outgoing = format!("/api/v1/dms/{}/messages", pct_seg(&bob));
    let incoming = format!("/api/v1/dms/{}/messages", pct_seg(alice));
    assert_eq!(a.post(&send, json!({"body": "Connected"})).await.0, 200);
    wait_until(WAIT, || async {
        a.get(&outgoing).await.1["messages"][0]["receipt_state"] == "DeliveredToRecipient"
    })
    .await;
    for api in [&a, &b] {
        let offline = json!({"mode": "offline", "strict": false});
        assert_eq!(api.post(NETWORK, offline).await.0, 200);
    }
    sender.shutdown().await;
    receiver.shutdown().await;

    let (sender, a) = reopen(&owner, false).await;
    let (receiver, b) = reopen(&peer, false).await;
    let body = "Private offline message. ".repeat(100);
    let (status, sent) = a.post(&send, json!({"body": body})).await;
    assert_eq!(status, 200);
    assert_eq!(sent["message"]["receipt_state"], "QueuedLocal");
    let id = sent["message"]["message_id"].as_str().unwrap();
    let message = tmp.path().join("message");
    let receipt = tmp.path().join("receipt");
    assert!(!transfer(&owner, "export-file", id, &message, false));
    assert!(!message.exists());
    assert!(transfer(&owner, "export-file", id, &message, true));

    let first = message.join("part-00.wbg");
    let second = message.join("part-01.wbg");
    let import = || transfer(&peer, "import-file", alice, &message, true);
    let missing = tmp.path().join("not-transferred");
    std::fs::rename(&second, &missing).unwrap();
    assert!(!import());
    std::fs::rename(&missing, &second).unwrap();
    let mut bytes = std::fs::read(&first).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&first, &bytes).unwrap();
    assert!(!import());
    // A courier can recompute a transport checksum. The recipient still
    // authenticates the sealed envelope before touching its live session.
    let mut parts = std::fs::read_dir(&message)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    parts.sort();
    let mut transit = blake3::Hasher::new();
    for part in &parts {
        transit.update(&std::fs::read(part).unwrap()[44..]);
    }
    let changed = transit.finalize();
    for checksum in [changed.as_bytes().as_slice(), &bytes[12..44]] {
        for part in &parts {
            let mut data = std::fs::read(part).unwrap();
            data[12..44].copy_from_slice(checksum);
            std::fs::write(part, data).unwrap();
        }
        if checksum == changed.as_bytes() {
            assert!(!import());
        }
    }
    let before = b.get(&incoming).await.1;
    assert_eq!(before["messages"].as_array().unwrap().len(), 1);
    // Restore the sealed bytes in reversed filename order. The embedded indices win.
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&first, std::fs::read(&second).unwrap()).unwrap();
    std::fs::write(&second, bytes).unwrap();
    let blocks = "/api/v1/contacts/dm-blocks";
    let block = |blocked: bool| json!({"contact_id": alice, "blocked": blocked});
    assert_eq!(b.post(blocks, block(true)).await.0, 200);
    assert!(!import());
    assert_eq!(b.post(blocks, block(false)).await.0, 200);
    assert!(import());
    receiver.shutdown().await;
    let (mut receiver, b) = reopen(&peer, true).await;
    assert!(!import());
    let history = b.get(&incoming).await.1;
    assert_eq!(history["messages"].as_array().unwrap().len(), 2);
    assert_eq!(history["messages"][1]["message_id"], id);
    assert!(history["messages"][1]["body"] == body);
    assert!(transfer(&peer, "export-receipt", id, &receipt, true));
    let pending = a.get(&outgoing).await.1;
    assert_eq!(pending["messages"][1]["receipt_state"], "QueuedLocal");
    assert_eq!(pending["messages"][1]["retry_pending"], true);
    assert!(transfer(&owner, "import-file", &bob, &receipt, true));
    assert!(!transfer(&owner, "import-file", &bob, &receipt, true));
    let confirmed = a.get(&outgoing).await.1;
    assert_eq!(
        confirmed["messages"][1]["receipt_state"],
        "DeliveredToRecipient"
    );
    assert_ne!(confirmed["messages"][1]["retry_pending"], true);

    // The same conversation can continue between a Linux terminal and a private WebView.
    let bootstrap = "a3".repeat(32);
    let header = format!("X-Wbg-Ui-Bootstrap: {bootstrap}\r\n");
    let ui = receiver
        .spawn_private_ui_gateway(
            "127.0.0.1:0".parse().unwrap(),
            zeroize::Zeroizing::new(bootstrap),
        )
        .await
        .unwrap();
    let (status, headers, _) =
        tokio::time::timeout(WAIT, ui_gateway_with_headers(ui, "GET", "/", &header, None))
            .await
            .unwrap();
    assert_eq!(status, 200);
    let cookie = headers
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .and_then(|line| line.split(';').next())
        .unwrap();
    let mobile = async |path: &str, body: Option<Value>| {
        let method = if body.is_some() { "POST" } else { "GET" };
        let request = ui_gateway_request(ui, method, path, Some(cookie), body.as_ref());
        let (status, _, bytes) = tokio::time::timeout(WAIT, request).await.unwrap();
        (status, serde_json::from_slice::<Value>(&bytes).unwrap())
    };
    assert_eq!(
        mobile("/api/v1/status", None).await.1["offline_dm_codes"],
        true
    );
    let (status, sent) = a
        .post(&send, json!({"body":"Second offline message"}))
        .await;
    assert_eq!(status, 200);
    let id = sent["message"]["message_id"].as_str().unwrap();
    let cli = env!("CARGO_BIN_EXE_wbg");
    let exported =
        run_wbg_cli_with_stdin(cli, &owner, &["dm", "export-code", id, "--consent"], b"");
    assert!(exported.status.success());
    let line = std::str::from_utf8(&exported.stdout).unwrap();
    assert_eq!(line.lines().count(), 1);
    let sealed = line
        .lines()
        .next()
        .unwrap()
        .strip_prefix("WBG-DM1:")
        .unwrap();
    assert!(STANDARD.decode(sealed).is_ok());
    let import = "/api/v1/android/dm-file/import";
    let request =
        |consent: bool| Some(json!({"consent":consent, "contact_id":alice, "sealed":sealed}));
    assert_eq!(mobile(import, request(false)).await.0, 403);
    let (status, applied) = mobile(import, request(true)).await;
    assert_eq!(status, 200);
    assert!(applied == json!({"kind":"message", "message_id":id}));
    assert_eq!(mobile(import, request(true)).await.0, 409);
    let history = b.get(&incoming).await.1;
    assert_eq!(history["messages"].as_array().unwrap().len(), 3);
    assert!(history["messages"][2]["body"] == "Second offline message");

    let export = "/api/v1/android/dm-file/export";
    let request = |consent: bool| {
        Some(json!({"consent":consent, "contact_id":alice, "message_id":id, "receipt":true}))
    };
    assert_eq!(mobile(export, request(false)).await.0, 403);
    let (status, receipt) = mobile(export, request(true)).await;
    assert_eq!(status, 200);
    assert_eq!(
        a.get(&outgoing).await.1["messages"][2]["receipt_state"],
        "QueuedLocal"
    );
    let code = format!("WBG-DM1:{}\n", receipt["sealed"].as_str().unwrap());
    let confirm = || {
        run_wbg_cli_with_stdin(
            cli,
            &owner,
            &["dm", "import-code", &bob, "--consent"],
            code.as_bytes(),
        )
        .status
        .success()
    };
    assert!(confirm());
    assert!(!confirm());
    assert_eq!(
        a.get(&outgoing).await.1["messages"][2]["receipt_state"],
        "DeliveredToRecipient"
    );
    receiver.shutdown().await;
    sender.shutdown().await;
}

#[tokio::test]
async fn dm_retention_is_prospective_local_and_resists_late_edits() {
    const CONTACTS: &str = "/api/v1/contacts";
    const RETENTION: &str = "/api/v1/contacts/dm-retention";
    const WAIT: Duration = Duration::from_secs(4);
    const DAY: u64 = 86_400_000;
    const PASS: &str = "local-retention-fixture";

    async fn send(api: &IpcTestClient, id: &str, body: &str) -> Value {
        let path = format!("/api/v1/dms/{}/send", pct_seg(id));
        let (status, sent) = api.post(&path, json!({"body":body})).await;
        assert_eq!(status, 200);
        sent["message"].clone()
    }

    async fn hits(api: &IpcTestClient, query: &str) -> usize {
        let (status, page) = api.post("/api/v1/dms/search", json!({"query":query})).await;
        assert_eq!(status, 200);
        page["matches"].as_array().unwrap().len()
    }

    let tmp = TempDir::new().unwrap();
    let (owner, peer, contact) = media_dm_pair(tmp.path(), PASS).await;
    let api = IpcTestClient::from_handle(&owner);
    let other = IpcTestClient::from_handle(&peer);
    let old = send(&api, &contact, "permanent older plan").await;
    let account = old["sender_id"].as_str().unwrap();
    wait_until(WAIT, || async { hits(&other, "older plan").await == 1 }).await;
    let setting = |revision: &Value, days: u32| {
        json!({
            "account_id": account, "contact_id": contact, "revision": revision,
            "days": days, "confirm": true
        })
    };
    let original = api.get(CONTACTS).await.1["dm_retention"].clone();
    assert_eq!(original["days"], json!({}));
    let revision = &original["revision"];
    for (field, value, expected) in [
        ("account_id", json!(contact), 409),
        ("confirm", json!(false), 400),
    ] {
        let mut invalid = setting(revision, 1);
        invalid[field] = value;
        assert_eq!(api.post(RETENTION, invalid).await.0, expected);
    }
    assert_eq!(api.post(RETENTION, setting(revision, 2)).await.0, 400);
    assert_eq!(api.post(RETENTION, setting(revision, 7)).await.0, 200);
    assert_eq!(api.post(RETENTION, setting(revision, 0)).await.0, 409);
    assert!(old.get("local_expires_at_ms").is_none());
    let timed = send(&api, &contact, "permanent after cancelling").await;
    let active = api.get(CONTACTS).await.1;
    let seven_days = timed["local_expires_at_ms"].as_u64().unwrap();
    assert_eq!(
        timed["local_expiry_revision"],
        active["dm_retention"]["revision"]
    );
    assert!(seven_days > active["dm_retention"]["as_of_ms"].as_u64().unwrap() + 6 * DAY);
    assert_eq!(active["dm_retention"]["days"][&contact], 7);
    let cancel = setting(&active["dm_retention"]["revision"], 0);
    assert_eq!(api.post(RETENTION, cancel).await.0, 200);
    let off = api.get(CONTACTS).await.1;
    assert_eq!(off["dm_retention"]["days"], json!({}));
    let path = format!("/api/v1/dms/{}/messages", pct_seg(&contact));
    let (status, history) = api.get(&path).await;
    assert_eq!(status, 200);
    assert!(
        history["messages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m.get("local_expires_at_ms").is_none())
    );
    let enable = setting(&off["dm_retention"]["revision"], 1);
    assert_eq!(api.post(RETENTION, enable).await.0, 200);
    send(&api, &contact, "temporary outgoing").await;
    wait_until(WAIT, || async { hits(&other, "temporary").await == 1 }).await;
    let incoming = send(&other, account, "temporary incoming").await;
    assert!(incoming.get("local_expires_at_ms").is_none());
    wait_until(WAIT, || async { hits(&api, "temporary").await == 2 }).await;

    // Advance just the stopped vault's sweep clock. The peer stays online.
    let mut config = fast_daemon_config(&tmp.path().join("owner"), false);
    config.listen_addr = owner.listen_addr();
    owner.shutdown().await;
    let open = || VaultDb::open_existing(&config.data_dir, PASS.as_bytes()).unwrap();
    {
        let db = open();
        let now = incoming["created_at_ms"].as_u64().unwrap();
        let sweep = |at| db.expire_local_dms(at, |_, _| None).unwrap();
        assert!(sweep(now + DAY / 2).is_empty());
        let id = incoming["message_id"].as_str().unwrap();
        let edit = format!("dmedit:{id}:10");
        let held = |at| {
            db.dm_handoff_cancelled("edit", Some(&edit), &contact, at)
                .unwrap()
        };
        assert!(!held(now + DAY / 2));
        assert!(held(now + 2 * DAY));
        assert_eq!(sweep(now + 2 * DAY).len(), 2);
        assert!(held(now + DAY / 2));
        assert!(sweep(now + 32 * DAY).is_empty());
        assert!(
            !db.list_outbox_entries()
                .unwrap()
                .iter()
                .any(|e| e.entry_id.starts_with("del:"))
        );
    }

    let owner = DaemonHandle::spawn(config.clone()).await.unwrap();
    let api = IpcTestClient::from_handle(&owner);
    assert_eq!(
        api.post("/api/v1/account/unlock", json!({"passphrase":PASS}))
            .await
            .0,
        200
    );
    assert_eq!(
        api.get(CONTACTS).await.1["dm_retention"]["days"][&contact],
        1
    );
    assert_eq!(hits(&api, "permanent").await, 2);
    assert_eq!(hits(&api, "temporary").await, 0);
    assert_eq!(hits(&other, "temporary").await, 2);

    // Prove the peer's late edit arrived before checking for resurrection.
    let vault = open();
    let session = || vault.get_dm_session(&contact).unwrap().unwrap();
    let before = session();
    let id = incoming["message_id"].as_str().unwrap();
    let edit = format!("/api/v1/messages/{}/edit", pct_seg(id));
    assert_eq!(
        other
            .post(&edit, json!({"body":"temporary late edit"}))
            .await
            .0,
        200
    );
    wait_until(WAIT, || async {
        session().ratchet_state_bytes != before.ratchet_state_bytes
    })
    .await;
    let stub = vault.get_message(id).unwrap().unwrap();
    assert!(stub.deleted && stub.body.is_empty());
    assert_eq!(hits(&api, "temporary").await, 0);
    drop(vault);
    owner.shutdown().await;
    peer.shutdown().await;
}

#[tokio::test]
async fn dm_block_survives_restart_without_losing_history_or_ratchet() {
    const BLOCKS: &str = "/api/v1/contacts/dm-blocks";
    const REMOVAL: &str = "/api/v1/contacts/removal";
    const WAIT: Duration = Duration::from_secs(4);
    let tmp = TempDir::new().unwrap();
    let passphrase = "dm-block-fixture";
    let (sender, receiver, peer) = media_dm_pair(tmp.path(), passphrase).await;
    let sender_api = IpcTestClient::from_handle(&sender);
    let receiver_api = IpcTestClient::from_handle(&receiver);
    let sender_id = sender_api.get("/api/v1/status").await.1["account"]["account_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let send = format!("/api/v1/dms/{}/send", pct_seg(&peer));
    let reply = format!("/api/v1/dms/{}/send", pct_seg(&sender_id));
    let history = format!("/api/v1/dms/{}/messages", pct_seg(&sender_id));
    let dir = tmp.path().join("peer");
    let vault = VaultDb::open_existing(&dir, passphrase.as_bytes()).unwrap();
    wait_until(WAIT, || async {
        vault.get_dm_session(&sender_id).unwrap().is_some()
    })
    .await;
    let (status, sent) = sender_api.post(&send, json!({"body": "Keep this"})).await;
    assert_eq!(status, 200);
    let first = sent["message"]["message_id"].as_str().unwrap();
    wait_until(WAIT, || async {
        vault.get_message(first).unwrap().is_some()
    })
    .await;

    let original = receiver_api.get("/api/v1/contacts").await.1;
    assert_eq!(original["contacts"][0]["contact_id"], sender_id);
    assert_eq!(
        vault
            .search_dm_messages("Keep this", || false)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(vault.unread_dm_counts().unwrap().get(&sender_id), Some(&1));
    let block = |blocked: bool| json!({"contact_id": sender_id, "blocked": blocked});
    let remove = |removed: bool| json!({"contact_id": sender_id, "removed": removed});
    let removed_snapshot = |revision: u64| {
        json!({"revision": revision, "blocked_contacts": [sender_id],
            "removed_contacts": {(sender_id.as_str()): "Owner"}})
    };
    assert_eq!(receiver_api.post(REMOVAL, remove(true)).await.0, 409);
    assert_eq!(
        receiver_api.post(BLOCKS, block(true)).await,
        (200, json!({"revision": 1, "blocked_contacts": [sender_id]}))
    );
    assert_eq!(
        receiver_api.post(&reply, json!({"body": "Held"})).await.0,
        403
    );
    assert_eq!(
        receiver_api.post(REMOVAL, remove(true)).await,
        (200, removed_snapshot(2))
    );
    assert_eq!(
        receiver_api.get("/api/v1/contacts").await.1["contacts"],
        json!([])
    );
    assert!(
        vault
            .search_dm_messages("Keep this", || false)
            .unwrap()
            .is_empty()
    );
    assert!(vault.unread_dm_counts().unwrap().is_empty());
    // Require evidence that the recipient handled the frame. An undelivered
    // packet would also be missing from history, but would leave the ratchet unchanged.
    let session = || vault.get_dm_session(&sender_id).unwrap().unwrap();
    let before = session();
    let (status, sent) = sender_api
        .post(&send, json!({"body": "Discard this"}))
        .await;
    assert_eq!(status, 200);
    let discarded = sent["message"]["message_id"].as_str().unwrap();
    wait_until(WAIT, || async {
        session().ratchet_state_bytes != before.ratchet_state_bytes
    })
    .await;
    assert!(vault.get_message(discarded).unwrap().is_none());
    assert!(vault.dm_receipt_key(discarded).unwrap().is_none());
    drop(before);
    drop(vault);
    receiver.shutdown().await;

    let receiver = DaemonHandle::spawn(fast_daemon_config(&dir, false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&receiver);
    assert_eq!(
        api.post("/api/v1/account/unlock", json!({"passphrase": passphrase}))
            .await
            .0,
        200
    );
    let contacts = api.get("/api/v1/contacts").await.1;
    assert_eq!(contacts["contacts"], json!([]));
    assert_eq!(contacts["dm_blocks"], removed_snapshot(0));
    assert_eq!(api.post(BLOCKS, block(false)).await.0, 409);
    let (status, retained) = api.get(&history).await;
    assert_eq!(status, 200);
    assert_eq!(retained["messages"].as_array().unwrap().len(), 1);
    assert_eq!(retained["messages"][0]["message_id"], first);
    assert_eq!(
        api.post(REMOVAL, remove(false)).await,
        (200, json!({"revision": 1, "blocked_contacts": [sender_id]}))
    );
    assert_eq!(
        api.get("/api/v1/contacts").await.1["contacts"],
        original["contacts"]
    );
    assert_eq!(
        api.post(&reply, json!({"body": "Still blocked"})).await.0,
        403
    );
    assert_eq!(
        api.post(BLOCKS, block(false)).await,
        (200, json!({"revision": 2, "blocked_contacts": []}))
    );
    let (status, sent) = api.post(&reply, json!({"body": "Back in touch"})).await;
    assert_eq!(status, 200);
    let resumed = sent["message"]["message_id"].as_str().unwrap();
    let other_history = format!("/api/v1/dms/{}/messages", pct_seg(&peer));
    wait_until(WAIT, || async {
        sender_api.get(&other_history).await.1["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|message| message["message_id"] == resumed)
    })
    .await;
    receiver.shutdown().await;
    sender.shutdown().await;
}

async fn send_video_reference(
    api: &IpcTestClient,
    contact_id: &str,
    cap: &wbg_crypto::AttachmentCapability,
) -> String {
    let (code, sent) = api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(contact_id)),
            json!({"body": "Range playback", "attachments": [{
                "blob_cid": cap.blob_cid.to_wbg0_string(),
                "media_key": wbg_crypto::encode_wbg0_string(cap.media_key.as_bytes()),
                "filename": "range.webm", "mime": cap.mime,
                "total_bytes": cap.total_bytes, "chunk_count": cap.chunk_count,
                "sha256_or_b3": wbg_crypto::encode_wbg0_string(&cap.sha256_or_b3),
            }]}),
        )
        .await;
    assert_eq!(code, 200);
    pct_seg(sent["message"]["message_id"].as_str().unwrap())
}

#[tokio::test]
async fn saved_dm_estimate_counts_shared_payloads_once_and_respects_removal() {
    const ESTIMATE: &str = "/api/v1/dms/storage-estimate";
    let tmp = TempDir::new().unwrap();
    let (owner, first, first_id) = media_dm_pair(tmp.path(), "dm-estimate-test").await;
    let api = IpcTestClient::from_handle(&owner);
    let second = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("second"), false))
        .await
        .unwrap();
    let other = IpcTestClient::from_handle(&second);
    let account = json!({"alias": "Second", "passphrase": "dm-estimate-test"});
    let (_, created) = other.post("/api/v1/account/create", account).await;
    let second_id = created["account_id"].as_str().unwrap();
    let (_, invite) = api.post("/api/v1/invites/create", json!({})).await;
    let (_, accepted) = other
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code": invite["invite_code"]}),
        )
        .await;
    let owner_id = accepted["contact_id"].as_str().unwrap();

    // Model an independently received reference to an existing payload.
    // The owner cannot forward its key directly into a different DM.
    let (_, reused) = wbg_crypto::encrypt_media(&[8], "video/webm").unwrap();
    let (_, fresh) = wbg_crypto::encrypt_media(&[8], "video/webm").unwrap();
    send_video_reference(&api, &first_id, &reused).await;
    send_video_reference(&other, owner_id, &reused).await;
    send_video_reference(&other, owner_id, &fresh).await;
    let history = format!("/api/v1/dms/{}/messages", pct_seg(second_id));
    wait_until(Duration::from_secs(4), || async {
        api.get(&history).await.1["messages"]
            .as_array()
            .is_some_and(|items| items.len() == 2)
    })
    .await;
    let plan = json!({"copies": 3, "reserve_percent": 10});
    let expected = json!({
        "copies": 3, "reserve_percent": 10, "references": 3, "unique_files": 2,
        "plaintext_bytes": 2, "encryption_bytes": 32, "ciphertext_bytes": 34,
        "replica_bytes": 102, "reserve_bytes": 11, "total_bytes": 113, "truncated": false
    });
    // The older reference requests three copies of the shared payload.
    // Only the separately encrypted file uses the one-copy fallback.
    assert_eq!(
        api.post(
            "/api/v1/contacts/relay-copy-goal",
            json!({"contact_id": first_id, "copies": 3}),
        )
        .await
        .0,
        200
    );
    let saved = json!({"use_saved_goals": true, "copies": 1, "reserve_percent": 10});
    let saved_expected = json!({
        "fallback_copies": 1, "saved_goal_references": 1, "planned_copies": 4,
        "reserve_percent": 10, "references": 3, "unique_files": 2,
        "plaintext_bytes": 2, "encryption_bytes": 32, "ciphertext_bytes": 34,
        "replica_bytes": 68, "reserve_bytes": 7, "total_bytes": 75, "truncated": false
    });
    assert_eq!(
        api.post(ESTIMATE, saved.clone()).await,
        (200, saved_expected.clone())
    );
    let first_only = format!("/api/v1/dms/{}/storage-estimate", pct_seg(&first_id));
    assert_eq!(api.post(&first_only, saved.clone()).await.0, 400);
    let owner_dir = tmp.path().join("owner");
    let (result, saved_result, mut on_disk) = tokio::task::spawn_blocking(move || {
        let run = |args: &[&str]| run_wbg_cli(env!("CARGO_BIN_EXE_wbg"), &owner_dir, args);
        (
            run(&["media", "estimate-dms", "--copies", "3"]),
            run(&["media", "estimate-dms", "--saved-goals", "--copies", "1"]),
            run(&[
                "media",
                "estimate-dms",
                "--disk",
                "--saved-goals",
                "--copies",
                "1",
            ]),
        )
    })
    .await
    .unwrap();
    assert_eq!(result, expected);
    assert_eq!(saved_result, saved_expected);
    let disk = on_disk.as_object_mut().unwrap().remove("disk").unwrap();
    assert_eq!(on_disk, saved_expected);
    assert_eq!(disk["chunk_rows"], 4);
    let page = disk["page_bytes"].as_u64().unwrap();
    let occupied = page * 5 * 3;
    assert_eq!(disk["database_bytes"], occupied);
    assert_eq!(disk["overhead_bytes"], occupied - 68);
    assert_eq!(disk["total_bytes"], occupied + occupied.div_ceil(10));
    assert!(disk["local_store"]["database_bytes"].as_u64().unwrap() >= page);
    assert_eq!(
        api.post(
            "/api/v1/contacts/dm-blocks",
            json!({"contact_id": second_id, "blocked": true})
        )
        .await
        .0,
        200
    );
    assert_eq!(api.post(ESTIMATE, plan.clone()).await, (200, expected));
    assert_eq!(
        api.post(ESTIMATE, saved.clone()).await,
        (200, saved_expected)
    );
    assert_eq!(
        api.post(
            "/api/v1/contacts/removal",
            json!({"contact_id": second_id, "removed": true})
        )
        .await
        .0,
        200
    );
    let remaining = api.post(&first_only, plan.clone()).await;
    assert_eq!(remaining.1["references"], 1);
    assert_eq!(remaining.1["total_bytes"], 57);
    assert_eq!(api.post(ESTIMATE, plan.clone()).await, remaining);
    let saved_remaining = json!({
        "fallback_copies": 1, "saved_goal_references": 1, "planned_copies": 3,
        "reserve_percent": 10, "references": 1, "unique_files": 1,
        "plaintext_bytes": 1, "encryption_bytes": 16, "ciphertext_bytes": 17,
        "replica_bytes": 51, "reserve_bytes": 6, "total_bytes": 57, "truncated": false
    });
    assert_eq!(
        api.post(ESTIMATE, saved.clone()).await,
        (200, saved_remaining)
    );
    assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);
    assert_eq!(api.post(ESTIMATE, plan).await.0, 403);
    assert_eq!(api.post(ESTIMATE, saved).await.0, 403);
    second.shutdown().await;
    first.shutdown().await;
    owner.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_file_restore_requires_a_matching_live_dm() {
    let tmp = TempDir::new().unwrap();
    let (owner, peer, contact) = media_dm_pair(tmp.path(), "dm-file-copy-test").await;
    let api = IpcTestClient::from_handle(&owner);
    let raw = vec![0x54; wbg_crypto::MEDIA_CHUNK_BYTES + 123];
    let (status, draft) = api.post("/api/v1/media/upload", json!({
        "filename":"local-only.bin","mime":"application/octet-stream","data_b64":STANDARD.encode(&raw)
    })).await;
    assert_eq!(status, 200);
    let (status, sent) = api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(&contact)),
            json!({"body":"Test backup","attachments":[draft["attachment"]]}),
        )
        .await;
    assert_eq!(status, 200);
    let message = sent["message"]["message_id"].as_str().unwrap();
    let id = pct_seg(message);
    let attachment = format!("/api/v1/messages/{id}/attachments/0");
    let file = tmp.path().join("test.wbgmedia");
    let copy = |op: &str| {
        Command::new(env!("CARGO_BIN_EXE_wbg"))
            .arg("--data-dir")
            .arg(tmp.path().join("owner"))
            .args(["media", op, message, "0"])
            .arg(&file)
            .arg("--consent")
            .output()
            .unwrap()
    };
    let backup = copy("backup-file");
    assert!(
        backup.status.success(),
        "{}",
        String::from_utf8_lossy(&backup.stderr)
    );
    assert!(!copy("backup-file").status.success());
    let mut bytes = std::fs::read(&file).unwrap();
    assert_eq!(bytes.len(), b"WBGDMEDIA\x01".len() + raw.len() + 2 * 16);
    let remove = format!("{attachment}/remove-local");
    assert_eq!(api.post(&remove, json!({})).await.1["removed_chunks"], 2);
    bytes[84] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    assert!(!copy("restore-file").status.success());
    let export = format!("{attachment}/export");
    let local = json!({"allow_relay":false});
    assert_ne!(api.post(&export, local.clone()).await.0, 200);
    bytes[84] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    let restored = copy("restore-file");
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert_eq!(
        api.post(&export, local).await.1["data_b64"],
        STANDARD.encode(raw)
    );
    assert_eq!(api.post(&remove, json!({})).await.1["removed_chunks"], 2);
    assert_eq!(
        api.post(&format!("/api/v1/messages/{id}/delete"), json!({}))
            .await
            .0,
        200
    );
    assert!(!copy("restore-file").status.success());
    peer.shutdown().await;
    owner.shutdown().await;
}

async fn partial_repair_source(
    part: wbg_crypto::EncryptedChunk,
    reading: Arc<Notify>,
    release: Arc<Semaphore>,
    small_calls: mpsc::UnboundedSender<(&'static str, u32)>,
    draining_expiry: Option<u64>,
) -> wbg_overlay::OverlayNode {
    let relay = wbg_overlay::OverlayNode::bind_loopback(true).await.unwrap();
    let part = Arc::new(part);
    relay
        .set_call_handler(Arc::new(move |call| {
            let part = Arc::clone(&part);
            let reading = Arc::clone(&reading);
            let release = Arc::clone(&release);
            let small_calls = small_calls.clone();
            Box::pin(async move {
                match call {
                    // Both sources already hold the separate one-byte video plus its tag.
                    AppCall::ReplicaProbe {
                        ciphertext_bytes: 17,
                        ..
                    } => {
                        small_calls.send(("probe", part.chunk_index)).unwrap();
                        AppReply::ReplicaProbeResult {
                            availability: wbg_overlay::ReplicaAvailability::Complete,
                            present: Vec::new(),
                            expires_at_ms: draining_expiry,
                            draining: draining_expiry.is_some(),
                        }
                    }
                    AppCall::ReplicaStageChunk { .. } => {
                        small_calls.send(("upload", part.chunk_index)).unwrap();
                        AppReply::Error {
                            message: "Unexpected upload".into(),
                        }
                    }
                    AppCall::ReplicaProbe { .. } => AppReply::ReplicaProbeResult {
                        availability: wbg_overlay::ReplicaAvailability::Partial,
                        present: vec![1 << part.chunk_index],
                        expires_at_ms: None,
                        draining: false,
                    },
                    AppCall::ReplicaGetChunk { chunk_index, .. } => {
                        if chunk_index == part.chunk_index && chunk_index == 1 {
                            reading.notify_one();
                            let _ = release.acquire().await;
                        }
                        AppReply::ReplicaGetChunkResult {
                            chunk_index,
                            data: (chunk_index == part.chunk_index)
                                .then(|| part.ciphertext.clone()),
                        }
                    }
                    _ => AppReply::Error {
                        message: "Read-only fixture".into(),
                    },
                }
            })
        }))
        .await;
    relay
}

#[tokio::test]
async fn scheduled_repair_moves_only_after_a_fresh_drain_report() {
    const JOBS: &str = "/api/v1/media/relay-repairs";
    const STANDBY: &str = "/api/v1/media/relay-repair-standby";
    const PASSWORD: &str = "standby-fixture";
    const WAIT: Duration = Duration::from_secs(4);

    async fn pin(api: &IpcTestClient, router: &DaemonHandle) {
        let request = json!({"addr": router.peer_spec(), "relay": true});
        assert_eq!(api.post("/api/v1/peers/connect", request).await.0, 200);
    }
    async fn router(root: &Path, name: &str, host: u8) -> DaemonHandle {
        let mut cfg = fast_daemon_config(&root.join(name), true);
        cfg.listen_addr = ([127, 0, 0, host], 0).into();
        cfg.allow_pinned_remote_relays = true;
        cfg.automatic_relay_discovery = false;
        DaemonHandle::spawn(cfg).await.unwrap()
    }
    async fn wait_for_job(api: &IpcTestClient, result: &str) -> Value {
        wait_until(WAIT, || async {
            api.get(JOBS).await.1["jobs"][0]["last_result"] == result
        })
        .await;
        let jobs = api.get(JOBS).await.1;
        assert_eq!(jobs["jobs"].as_array().unwrap().len(), 1);
        jobs["jobs"][0].clone()
    }

    let tmp = TempDir::new().unwrap();
    let owner_dir = tmp.path().join("owner");
    let mut cfg = fast_daemon_config(&owner_dir, false);
    cfg.allow_pinned_remote_relays = true;
    cfg.automatic_relay_discovery = false;
    let (client, peer, contact) =
        media_dm_pair_with_config(tmp.path(), PASSWORD, cfg.clone()).await;
    let api = IpcTestClient::from_handle(&client);
    let source = router(tmp.path(), "source", 2).await;
    let spare = router(tmp.path(), "spare", 3).await;
    let spare_api = IpcTestClient::from_handle(&spare);
    pin(&api, &source).await;
    let (code, upload) = api
        .post(
            "/api/v1/media/upload",
            json!({
                "contact_id": contact, "filename":"one.bin", "mime":"application/octet-stream",
                "data_b64":"QQ=="
            }),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(upload["replicas_stored"], 1);
    let (code, sent) = api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(&contact)),
            json!({"body":"Keep one copy", "attachments":[upload["attachment"]]}),
        )
        .await;
    assert_eq!(code, 200);
    let message = sent["message"]["message_id"].as_str().unwrap();
    let file = format!("/api/v1/messages/{}/attachments/0", pct_seg(message));
    // Only the source can supply the file. A successful handoff must read it.
    assert_eq!(
        api.post(&format!("{file}/remove-local"), json!({})).await,
        (200, json!({"removed_chunks":1}))
    );
    pin(&api, &spare).await;
    let schedule = format!("{file}/schedule-relay-repair");
    let request = json!({"relay_spec": source.peer_spec(), "user_consented":true});
    let (code, scheduled) = api.post(&schedule, request.clone()).await;
    assert_eq!(code, 200);
    let id = scheduled["id"].as_i64().unwrap();
    let job = wait_for_job(&api, "reported_complete").await;
    let standby = |enabled, consent| {
        json!({
            "id":id, "message_id":message, "attachment_index":0,
            "source_relay":source.peer_spec(), "standby_relay":spare.peer_spec(),
            "standby_revision":job["standby_revision"].as_u64().unwrap_or(0),
            "enabled":enabled, "user_consented":consent
        })
    };
    assert_eq!(api.post(STANDBY, standby(true, false)).await.0, 403);
    let cli_dir = owner_dir.clone();
    let (from, to) = (source.peer_spec(), spare.peer_spec());
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            run_wbg_cli(
                env!("CARGO_BIN_EXE_wbg"),
                &cli_dir,
                &[
                    "media",
                    "standby-relay",
                    &id.to_string(),
                    "--from",
                    &from,
                    "--to",
                    &to,
                    "--consent",
                ],
            ),
            json!({"ok":true})
        );
    })
    .await
    .unwrap();
    assert_eq!(api.post(STANDBY, standby(false, true)).await.0, 409);
    client.shutdown().await;

    // Bring the next check forward only in this stopped disposable vault.
    VaultDb::open_existing(&owner_dir, PASSWORD.as_bytes())
        .unwrap()
        .record_relay_repair(id, 0, "scheduled", None)
        .unwrap();
    let client = DaemonHandle::spawn(cfg).await.unwrap();
    let api = IpcTestClient::from_handle(&client);
    pin(&api, &spare).await;
    assert_eq!(
        api.post("/api/v1/account/unlock", json!({"passphrase":PASSWORD}))
            .await
            .0,
        200
    );
    let waiting = wait_for_job(&api, "destination_unavailable").await;
    assert_eq!(waiting["relay_spec"], source.peer_spec());
    assert_eq!(waiting["standby_relay"], spare.peer_spec());
    // A manual move must have fresh consent for this exact grant. The only
    // copy is on the disconnected router, so even an approved move fails.
    let mut manual = standby(true, true);
    manual["promote_now"] = true.into();
    assert_eq!(api.post(STANDBY, manual.clone()).await.0, 409);
    manual["standby_revision"] = waiting["standby_revision"].clone();
    manual["user_consented"] = false.into();
    assert_eq!(api.post(STANDBY, manual.clone()).await.0, 403);
    manual["user_consented"] = true.into();
    assert_eq!(api.post(STANDBY, manual).await.0, 503);
    assert_eq!(
        api.get(JOBS).await.1["jobs"][0]["relay_spec"],
        source.peer_spec()
    );
    assert_eq!(
        spare_api.get("/api/v1/status").await.1["media_storage"]["used_bytes"],
        0
    );

    // An outage is not withdrawal. Reconnect after the source starts draining
    // and wake the due worker with an idempotent request for the same schedule.
    let host = IpcTestClient::from_handle(&source);
    assert_eq!(
        host.post("/api/v1/host/router-drain", json!({"draining":true}))
            .await
            .0,
        200
    );
    pin(&api, &source).await;
    assert_eq!(api.post(&schedule, request).await, (200, scheduled));
    let moved = wait_for_job(&api, "handoff_confirmed").await;
    assert_eq!(moved["id"], id);
    assert_eq!(moved["message_id"], message);
    assert_eq!(moved["attachment_index"], 0);
    assert_eq!(moved["relay_spec"], spare.peer_spec());
    assert!(moved["standby_relay"].is_null());
    for router in [&source, &spare] {
        let read = json!({"source_relay":router.peer_spec(), "user_consented":true});
        let (code, report) = api.post(&format!("{file}/verify-relay-copy"), read).await;
        assert_eq!(code, 200);
        assert_eq!(report["verified_remote_bytes"], 17);
    }
    // The new destination can also disappear without draining. With a
    // local original and fresh approval, switch to the nominated third
    // router without a live connection to either of the first two.
    let third = router(tmp.path(), "third", 4).await;
    pin(&api, &third).await;
    let mut next = standby(true, true);
    next["source_relay"] = spare.peer_spec().into();
    next["standby_relay"] = third.peer_spec().into();
    next["standby_revision"] = moved["standby_revision"].clone();
    assert_eq!(api.post(STANDBY, next).await.0, 200);
    assert_eq!(
        api.post(
            &format!("{file}/keep-offline"),
            json!({"user_consented":true})
        )
        .await
        .0,
        200
    );
    let (from, to) = (spare.peer_spec(), third.peer_spec());
    source.shutdown().await;
    spare.shutdown().await;
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            run_wbg_cli(
                env!("CARGO_BIN_EXE_wbg"),
                &owner_dir,
                &[
                    "media",
                    "standby-relay",
                    &id.to_string(),
                    "--from",
                    &from,
                    "--to",
                    &to,
                    "--move-now",
                    "--consent",
                ]
            ),
            json!({"ok":true})
        );
    })
    .await
    .unwrap();
    let recovered = wait_for_job(&api, "handoff_confirmed").await;
    assert_eq!(recovered["relay_spec"], third.peer_spec());
    assert!(recovered["standby_relay"].is_null());
    assert_eq!(recovered["id"], id);
    assert_eq!(
        IpcTestClient::from_handle(&third)
            .get("/api/v1/status")
            .await
            .1["media_storage"]["used_bytes"],
        17
    );
    client.shutdown().await;
    peer.shutdown().await;
    third.shutdown().await;
}

#[tokio::test]
async fn scheduled_repair_combines_partial_sources_and_honors_in_flight_deletion() {
    const JOBS: &str = "/api/v1/media/relay-repairs";
    const WAIT: Duration = Duration::from_secs(4);
    let tmp = TempDir::new().unwrap();
    let (client, peer, contact) = media_dm_pair(tmp.path(), "relay-repair-test").await;
    let api = IpcTestClient::from_handle(&client);
    let video = vec![7; 2 * wbg_crypto::MEDIA_CHUNK_BYTES + 24];
    let (chunks, mut cap) = wbg_crypto::encrypt_media(&video, "video/webm").unwrap();
    let deleted = send_video_reference(&api, &contact, &cap).await;
    let retained = send_video_reference(&api, &contact, &cap).await;
    cap.sha256_or_b3[0] ^= 1;
    let bad_digest = send_video_reference(&api, &contact, &cap).await;
    let (_, small_cap) = wbg_crypto::encrypt_media(&[8], "video/webm").unwrap();
    let small = send_video_reference(&api, &contact, &small_cap).await;

    // Plan before connecting any storage router. Three references to the
    // same encrypted video cost one copy, even with a changed plaintext
    // digest. The one-byte file adds one more authenticated chunk.
    let estimate = format!("/api/v1/dms/{}/storage-estimate", pct_seg(&contact));
    let plan = json!({"copies": 3, "reserve_percent": 10});
    let plaintext = video.len() + 1;
    let encrypted = plaintext + 4 * 16;
    let reserve = (3 * encrypted).div_ceil(10);
    let expected = json!({
        "copies": 3, "reserve_percent": 10, "references": 4, "unique_files": 2,
        "plaintext_bytes": plaintext, "encryption_bytes": 64, "ciphertext_bytes": encrypted,
        "replica_bytes": 3 * encrypted, "reserve_bytes": reserve, "total_bytes": 3 * encrypted + reserve,
        "truncated": false,
    });
    assert_eq!(
        api.post(&estimate, plan.clone()).await,
        (200, expected.clone())
    );
    let owner_dir = tmp.path().join("owner");
    let target = contact.clone();
    let cli_plan = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &owner_dir,
            &["media", "estimate-dm", &target, "--copies", "3"],
        )
    })
    .await
    .unwrap();
    assert_eq!(cli_plan, expected);
    assert_eq!(
        api.post("/api/v1/dms/unknown/storage-estimate", plan.clone())
            .await
            .0,
        404
    );
    for (copies, percent) in [(0, 10), (33, 10), (3, 101)] {
        assert_eq!(
            api.post(
                &estimate,
                json!({"copies": copies, "reserve_percent": percent})
            )
            .await
            .0,
            400
        );
    }

    // No single source has a complete copy. Only the client holds the tail.
    BlockStore::open_default(&tmp.path().join("owner/blocks"))
        .unwrap()
        .put_chunk(cap.blob_cid.as_bytes(), 2, &chunks[2].ciphertext)
        .unwrap();
    let reading = Arc::new(Notify::new());
    let release = Arc::new(Semaphore::new(0));
    let (small_calls, mut checked) = mpsc::unbounded_channel();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let expiry = u64::try_from(now.as_millis()).unwrap() + 630_000;
    let mut sources = Vec::new();
    for part in &chunks[..2] {
        let source = partial_repair_source(
            part.clone(),
            reading.clone(),
            release.clone(),
            small_calls.clone(),
            (part.chunk_index == 0).then_some(expiry),
        )
        .await;
        client
            .overlay()
            .connect_relay(&source.peer_spec())
            .await
            .unwrap();
        sources.push(source);
    }
    let destination = wbg_overlay::OverlayNode::bind_loopback(true).await.unwrap();
    let (writes, mut received) = mpsc::unbounded_channel();
    let last_part = chunks.last().unwrap().chunk_index;
    let probes = Arc::new(AtomicUsize::new(0));
    let probe_counter = probes.clone();
    destination
        .set_sync_call_handler(move |call| match call {
            AppCall::ReplicaProbe { .. } => {
                probe_counter.fetch_add(1, Ordering::SeqCst);
                AppReply::ReplicaProbeResult {
                    availability: wbg_overlay::ReplicaAvailability::Missing,
                    present: Vec::new(),
                    expires_at_ms: None,
                    draining: false,
                }
            }
            AppCall::ReplicaStageChunk {
                chunk_index,
                data,
                part_hashes,
                ..
            } => {
                writes.send((chunk_index, data, part_hashes)).unwrap();
                // Legacy sequential staging reports expiry only on the final acknowledgment.
                AppReply::ReplicaStageChunkAck {
                    accepted: true,
                    verified_complete: None,
                    refusal: None,
                    uploads_paused: false,
                    expires_at_ms: (chunk_index == last_part).then_some(expiry),
                }
            }
            _ => AppReply::Error {
                message: "Write-only fixture".into(),
            },
        })
        .await;
    client
        .overlay()
        .connect_relay(&destination.peer_spec())
        .await
        .unwrap();
    let request = json!({"user_consented": true, "relay_spec": destination.peer_spec()});
    let path = |id: &str| format!("/api/v1/messages/{id}/attachments/0/schedule-relay-repair");
    let job_by_id = |jobs: &Value, id: &Value| {
        jobs["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|job| job["id"] == *id)
            .unwrap()
            .clone()
    };
    // Hold a manual transfer at the second source while the worker wakes.
    // No destination probe was attempted, so a new wake can retry right away.
    let repair = format!("/api/v1/messages/{bad_digest}/attachments/0/repair-relay-copy");
    let (attempt, original_job) = tokio::join!(api.post(&repair, request.clone()), async {
        tokio::time::timeout(WAIT, reading.notified())
            .await
            .unwrap();
        let (code, job) = api.post(&path(&deleted), request.clone()).await;
        assert_eq!(code, 200);
        wait_until(WAIT, || async {
            api.get(JOBS).await.1["jobs"][0]["last_result"] == "transfer_busy"
        })
        .await;
        // The other DM references the same encrypted copy. It must not
        // obtain a second schedule or borrow consent from the first DM.
        let (code, duplicate) = api.post(&path(&retained), request.clone()).await;
        assert_eq!(code, 409);
        assert_eq!(duplicate["error"], "relay_repair_already_scheduled");
        assert_eq!(probes.load(Ordering::SeqCst), 0);
        release.add_permits(1);
        job
    });
    assert_eq!(attempt.0, 400);
    assert!(
        received.is_empty(),
        "digest mismatch must stop the entire upload"
    );
    release.try_acquire().unwrap().forget();
    assert_eq!(
        api.post(&path(&deleted), request.clone()).await,
        (200, original_job.clone())
    );
    tokio::time::timeout(WAIT, reading.notified())
        .await
        .expect("repair reached the second source");
    assert_eq!(probes.load(Ordering::SeqCst), 1);

    // Queue both checks behind the stalled transfer. Withdraw upload permission
    // for the first destination before the worker can inspect either schedule.
    let check = |i: usize| json!({"user_consented": true, "relay_spec": sources[i].peer_spec()});
    let pin = json!({"peer_spec": sources[0].peer_spec()});
    let (code, first) = api.post(&path(&small), check(0)).await;
    assert_eq!(code, 200);
    let due = job_by_id(&api.get(JOBS).await.1, &first["id"])["next_check_ms"].clone();
    assert_eq!(
        api.post("/api/v1/peers/deny-media", pin.clone()).await.0,
        200
    );
    let (code, second) = api.post(&path(&small), check(1)).await;
    assert_eq!(code, 200);
    let delete = format!("/api/v1/messages/{deleted}/delete");
    assert_eq!(api.post(&delete, json!({})).await.0, 200);
    assert_eq!(api.get(JOBS).await.1["jobs"].as_array().unwrap().len(), 2);
    release.close();
    let mut after_delete = expected;
    after_delete["references"] = json!(3);
    assert_eq!(api.post(&estimate, plan).await, (200, after_delete));

    wait_until(WAIT, || async {
        let jobs = api.get(JOBS).await.1;
        let waiting = job_by_id(&jobs, &first["id"]);
        waiting["last_result"] == "destination_unavailable"
            && waiting["next_check_ms"] == due
            && job_by_id(&jobs, &second["id"])["last_result"] == "reported_complete"
    })
    .await;
    assert_eq!(checked.try_recv().unwrap(), ("probe", 1));
    assert_eq!(
        job_by_id(&api.get(JOBS).await.1, &second["id"]).get("expires_at_ms"),
        Some(&Value::Null)
    );
    assert!(checked.is_empty());
    assert_eq!(api.post("/api/v1/peers/allow-media", pin).await.0, 200);
    assert_eq!(
        api.post(&path(&small), check(0)).await,
        (200, first.clone())
    );
    wait_until(WAIT, || async {
        job_by_id(&api.get(JOBS).await.1, &first["id"])["last_result"]
            == "reported_complete_draining"
    })
    .await;
    assert_eq!(checked.try_recv().unwrap(), ("probe", 0));
    let draining = job_by_id(&api.get(JOBS).await.1, &first["id"]);
    assert_eq!(draining["expires_at_ms"], expiry);
    assert_eq!(draining["next_check_ms"], expiry + 1_000);
    assert!(
        checked.is_empty(),
        "a withdrawal warning triggered a transfer"
    );

    // This wake must skip both recent successes and resume the multipart repair.
    // Count every destination write, including any late or duplicate part.
    let (code, job) = api.post(&path(&retained), request.clone()).await;
    assert_eq!(code, 200);
    assert_ne!(job["id"], original_job["id"]);
    wait_until(WAIT, || async {
        job_by_id(&api.get(JOBS).await.1, &job["id"])["last_result"] == "confirmed"
    })
    .await;
    let repaired = job_by_id(&api.get(JOBS).await.1, &job["id"]);
    assert_eq!(repaired["expires_at_ms"], expiry);
    assert_eq!(repaired["next_check_ms"], expiry + 1_000);
    assert!(checked.is_empty(), "a successful check was repeated early");
    let mut offered: Vec<u8> = chunks
        .iter()
        .flat_map(|part| *blake3::hash(&part.ciphertext).as_bytes())
        .collect();
    for expected in &chunks {
        let (index, bytes, hashes) = received.try_recv().unwrap();
        assert_eq!(index, expected.chunk_index);
        assert!(bytes == expected.ciphertext);
        assert!(hashes == offered);
        offered.clear();
    }
    assert!(received.is_empty(), "deleted message also caused an upload");
    assert_eq!(probes.load(Ordering::SeqCst), 2);
    destination.shutdown();
    for source in sources {
        source.shutdown();
    }
    client.shutdown().await;
    peer.shutdown().await;
    let reopened = VaultDb::open_existing(&tmp.path().join("owner"), b"relay-repair-test").unwrap();
    let schedules = reopened.list_relay_repairs().unwrap();
    assert!(
        schedules
            .iter()
            .any(|entry| entry.id == first["id"].as_i64().unwrap()
                && entry.last_result == "reported_complete_draining"
                && entry.expires_at_ms == Some(expiry))
    );
    let saved = schedules
        .iter()
        .find(|entry| entry.message_id == retained)
        .unwrap();
    assert_eq!(saved.expires_at_ms, Some(expiry));
    assert!(reopened.cancel_relay_repair(saved.id).unwrap());
    assert!(!reopened.has_relay_repair(saved.id).unwrap());
}

struct StalledVideoRelay {
    video: Vec<u8>,
    message_id: String,
    relay: wbg_overlay::OverlayNode,
    requested: mpsc::UnboundedReceiver<u32>,
    probes: Arc<AtomicUsize>,
    release: Arc<Semaphore>,
}

async fn stalled_video_relay(
    client: &DaemonHandle,
    api: &IpcTestClient,
    contact_id: &str,
    stalled_part: u32,
) -> StalledVideoRelay {
    // The encrypted parts exist only on this loopback relay.
    let mut video = vec![7; wbg_crypto::MEDIA_CHUNK_BYTES];
    video.resize(2 * wbg_crypto::MEDIA_CHUNK_BYTES, 8);
    video.resize(3 * wbg_crypto::MEDIA_CHUNK_BYTES, 9);
    video.extend_from_slice(&[10; 24]);
    let (chunks, cap) = wbg_crypto::encrypt_media(&video, "video/webm").unwrap();
    let message_id = send_video_reference(api, contact_id, &cap).await;
    let relay = wbg_overlay::OverlayNode::bind_loopback(true).await.unwrap();
    let (requests, requested) = mpsc::unbounded_channel();
    let probes = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Semaphore::new(0));
    relay
        .set_call_handler({
            let chunks = Arc::new(chunks);
            let probes = Arc::clone(&probes);
            let release = Arc::clone(&release);
            Arc::new(move |call| {
                let chunks = Arc::clone(&chunks);
                let probes = Arc::clone(&probes);
                let release = Arc::clone(&release);
                let requests = requests.clone();
                Box::pin(async move {
                    if matches!(call, AppCall::ReplicaProbe { .. }) {
                        probes.fetch_add(1, Ordering::SeqCst);
                        return AppReply::ReplicaProbeResult {
                            availability: wbg_overlay::ReplicaAvailability::Partial,
                            present: vec![1 << 2],
                            expires_at_ms: None,
                            draining: false,
                        };
                    }
                    if let AppCall::ReplicaGetChunk { chunk_index, .. } = call {
                        requests.send(chunk_index).unwrap();
                        // A permit releases the stalled read as a miss. Closing
                        // the semaphore makes the actual part available again.
                        if chunk_index == stalled_part && release.acquire().await.is_ok() {
                            return AppReply::ReplicaGetChunkResult {
                                chunk_index,
                                data: None,
                            };
                        }
                        return AppReply::ReplicaGetChunkResult {
                            chunk_index,
                            data: chunks
                                .get(chunk_index as usize)
                                .map(|part| part.ciphertext.clone()),
                        };
                    }
                    AppReply::Error {
                        message: "Fixture only serves video parts".into(),
                    }
                })
            })
        })
        .await;
    client
        .overlay()
        .connect_relay(&relay.peer_spec())
        .await
        .unwrap();
    StalledVideoRelay {
        video,
        message_id,
        relay,
        requested,
        probes,
        release,
    }
}

async fn assert_video_ranges_share_relay_fetch(
    client: &DaemonHandle,
    api: &IpcTestClient,
    contact_id: &str,
) {
    let StalledVideoRelay {
        video,
        message_id,
        relay,
        mut requested,
        probes,
        release,
    } = stalled_video_relay(client, api, contact_id, 0).await;
    let video_path = format!("/media/video/{message_id}/0");
    let status = format!("/api/v1/messages/{message_id}/attachments/0/video-copy-status");
    tokio::time::timeout(Duration::from_secs(3), async {
        let local = format!("{video_path}/local");
        assert_eq!(api.get(&local).await.0, 404);
        assert!(requested.is_empty(), "local reads must not contact the relay");

        // Drop the old seek's socket while the first part is still blocked.
        tokio::select! {
            index = requested.recv() => assert_eq!(index, Some(0)),
            _ = api.video_range(&video_path, "bytes=24-47") => panic!("stalled seek returned early"),
        }
        let (first, crossing, ()) = tokio::join!(
            api.video_range(&video_path, "bytes=0-23"),
            api.video_range(&video_path, "bytes=65512-65559"),
            async {
                let mut starts = [requested.recv().await.unwrap(), requested.recv().await.unwrap()];
                starts.sort_unstable();
                assert_eq!(starts, [0, 1], "the new seeks must share the first part");
                // The second part must pass authentication before part zero returns.
                wait_until(Duration::from_secs(1), || async {
                    api.get(&status).await.1["available_chunks"] == 1
                })
                .await;
                release.close();
            },
        );
        assert!(first.0.starts_with("HTTP/1.1 206 Partial Content"));
        assert_eq!(first.1, [7_u8; 24]);
        assert!(crossing.0.starts_with("HTTP/1.1 206 Partial Content"));
        assert_eq!(crossing.1, video[65512..=65559]);
        assert_eq!(api.get(&local).await.0, 404);
        assert!(requested.is_empty(), "unexpected duplicate or local-only read");
        assert_eq!(probes.load(Ordering::SeqCst), 0, "playback must not probe");
    })
    .await
    .expect("a disconnected seek must release its read gate before the relay answers");
    relay.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn queued_offline_save_cancels_and_resumes_missing_parts_after_restart() {
    const SAVES: &str = "/api/v1/offline-saves";
    const STATUS: &str = "/api/v1/status";
    const WAIT: Duration = Duration::from_secs(3);
    async fn control(api: &IpcTestClient, id: i64, action: &str) {
        let path = format!("{SAVES}/{id}/{action}");
        assert_eq!(api.post(&path, json!({})).await, (200, json!({"ok": true})));
    }

    async fn queue_partial(
        api: &IpcTestClient,
        queue: &str,
        requests: &mut mpsc::UnboundedReceiver<u32>,
    ) -> i64 {
        let consent = json!({"user_consented": true});
        let (code, job) = api.post(queue, consent.clone()).await;
        assert_eq!(code, 200);
        let id = job["id"].as_i64().unwrap();
        assert_eq!(api.post(queue, consent).await, (200, job));
        tokio::time::timeout(WAIT, async {
            assert_eq!(requests.recv().await, Some(0));
            assert_eq!(requests.recv().await, Some(1));
        })
        .await
        .expect("the second part should be in flight");
        let jobs = api.get(SAVES).await.1;
        assert_eq!(jobs["jobs"].as_array().unwrap().len(), 1);
        assert_eq!(jobs["jobs"][0]["id"], id);
        assert_eq!(jobs["jobs"][0]["status"], "saving");
        assert_eq!(
            jobs["jobs"][0]["saved_bytes"],
            wbg_crypto::MEDIA_CHUNK_BYTES
        );
        let storage = api.get(STATUS).await.1;
        assert!(storage["media_storage"]["used_bytes"].as_u64().unwrap() > 0);
        id
    }

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("owner");
    let passphrase = "offline-save-test";
    let (client, peer, contact) = media_dm_pair(tmp.path(), passphrase).await;
    let api = IpcTestClient::from_handle(&client);
    let mut source = stalled_video_relay(&client, &api, &contact, 1).await;
    let queue = format!(
        "/api/v1/messages/{}/attachments/0/queue-offline",
        source.message_id
    );
    let local = format!("/media/video/{}/0/local", source.message_id);
    assert_eq!(api.post(&queue, json!({})).await.0, 403);
    assert_eq!(api.get(SAVES).await.1["jobs"], json!([]));
    assert!(source.requested.is_empty());

    let first = queue_partial(&api, &queue, &mut source.requested).await;
    assert_eq!(api.get(&local).await.0, 404);
    control(&api, first, "cancel").await;
    assert_eq!(api.get(SAVES).await.1["jobs"], json!([]));
    assert_eq!(api.get(STATUS).await.1["media_storage"]["used_bytes"], 0);

    // A queue request alone must never probe. Explicitly check once and
    // keep the relay's sparse map out of the response sent to the browser.
    assert_eq!(source.probes.load(Ordering::SeqCst), 0);
    let check = format!(
        "/api/v1/messages/{}/attachments/0/check-relays",
        source.message_id
    );
    assert_eq!(
        api.post(&check, json!({})).await,
        (
            200,
            json!({"complete": 0, "partial": 1, "expired": 0, "missing": 0, "unchecked": 0})
        )
    );
    assert_eq!(source.probes.load(Ordering::SeqCst), 1);
    assert!(source.requested.is_empty());
    source.release.add_permits(1);
    let (code, job) = api.post(&queue, json!({"user_consented": true})).await;
    assert_eq!(code, 200);
    let id = job["id"].as_i64().unwrap();
    wait_until(WAIT, || async {
        api.get(SAVES).await.1["jobs"][0]["status"] == "waiting"
    })
    .await;
    // Part two is advertised. Zero and three also exist despite the stale
    // map. The miss at one must not prevent saving the short final part.
    for expected in [2, 0, 1, 3] {
        assert_eq!(source.requested.try_recv().unwrap(), expected);
    }
    assert!(source.requested.is_empty());
    let saved = source.video.len() - wbg_crypto::MEDIA_CHUNK_BYTES;
    assert_eq!(api.get(SAVES).await.1["jobs"][0]["saved_bytes"], saved);
    assert_eq!(api.get(&local).await.0, 404);
    client.shutdown().await;
    source.release.close();
    // On a phone, restart or a queued retry must not grant permission to use
    // a costly link. A fresh native observation should wake the same job.
    let mut config = fast_daemon_config(&dir, false);
    config.mobile_media_controls = true;
    let restarted = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&restarted);
    assert_eq!(api.get(SAVES).await.0, 403);
    let unlock = json!({"passphrase": passphrase});
    assert_eq!(api.post("/api/v1/account/unlock", unlock).await.0, 200);
    wait_until(WAIT, || async {
        api.get(SAVES).await.1["jobs"][0]["status"] == "waiting"
    })
    .await;
    assert_eq!(api.get(SAVES).await.1["jobs"][0]["saved_bytes"], saved);
    restarted
        .overlay()
        .connect_relay(&source.relay.peer_spec())
        .await
        .unwrap();
    control(&api, id, "retry").await;
    let paused = api.get(SAVES).await.1;
    assert_eq!(paused["mobile_transfers"], "paused");
    assert_eq!(paused["jobs"][0]["saved_bytes"], saved);
    // With transfers paused, requeue must revive the same partial save.
    {
        let vault = VaultDb::open_existing(&dir, passphrase.as_bytes()).unwrap();
        let saved = saved as u64;
        for status in ["quota", "disk_full", "failed"] {
            vault.update_offline_save(id, saved, status, 0).unwrap();
            assert_eq!(
                api.post(&queue, json!({"user_consented": true})).await,
                (200, job.clone())
            );
            let resumed = vault.offline_save(id).unwrap().unwrap();
            assert_eq!(resumed.status, "queued");
            assert_eq!(resumed.saved_bytes, saved);
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), source.requested.recv())
            .await
            .is_err()
    );
    restarted.update_mobile_conditions(true);
    wait_until(WAIT, || async {
        api.get(SAVES).await.1["jobs"][0]["status"] == "complete"
    })
    .await;
    restarted.update_mobile_conditions(false);
    assert_eq!(source.requested.try_recv().unwrap(), 1);
    assert!(
        source.requested.is_empty(),
        "resume must reuse all three verified parts"
    );
    assert_eq!(source.probes.load(Ordering::SeqCst), 1, "unexpected probe");
    source.relay.shutdown();
    control(&api, id, "cancel").await;
    assert_eq!(api.get(SAVES).await.1["jobs"], json!([]));
    let (headers, bytes) = api.video_range(&local, "bytes=65530-65541").await;
    assert!(headers.starts_with("HTTP/1.1 206 Partial Content"));
    assert_eq!(bytes, source.video[65530..=65541]);
    let (headers, bytes) = api.video_range(&local, "bytes=0-").await;
    assert!(headers.starts_with("HTTP/1.1 206 Partial Content"));
    assert_eq!(bytes, source.video);

    // A user can still play a new video while optional transfers are paused.
    // One range crosses two parts. The first must finish before requesting the second.
    assert_eq!(api.get(SAVES).await.1["mobile_transfers"], "paused");
    let mut playback = stalled_video_relay(&restarted, &api, &contact, 0).await;
    let path = format!("/media/video/{}/0", playback.message_id);
    let ((headers, bytes), ()) = tokio::time::timeout(WAIT, async {
        tokio::join!(api.video_range(&path, "bytes=65530-65541"), async {
            assert_eq!(playback.requested.recv().await, Some(0));
            assert!(
                tokio::time::timeout(Duration::from_millis(100), playback.requested.recv())
                    .await
                    .is_err(),
                "a constrained range fetched ahead of the stalled first part"
            );
            playback.release.close();
        })
    })
    .await
    .expect("explicit range playback must continue while optional transfers are paused");
    assert!(headers.starts_with("HTTP/1.1 206 Partial Content"));
    assert_eq!(bytes, playback.video[65530..=65541]);
    assert_eq!(playback.requested.try_recv(), Ok(1));
    assert!(playback.requested.is_empty());
    assert_eq!(playback.probes.load(Ordering::SeqCst), 0);
    playback.relay.shutdown();
    restarted.shutdown().await;
    peer.shutdown().await;
}

#[cfg(not(feature = "experimental-remote"))]
#[tokio::test]
async fn ordinary_build_refuses_non_loopback_overlay_before_dial() {
    let tmp = TempDir::new().unwrap();

    for forbidden in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 0),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    ] {
        let mut cfg = DaemonConfig::new(tmp.path().join("bad-bind"));
        cfg.listen_addr = forbidden;
        assert!(matches!(
            DaemonHandle::spawn(cfg).await,
            Err(DaemonError::RemoteTransportDisabled)
        ));
    }
    for forbidden in [
        "203.0.113.7:8080",
        "relay.example:8080",
        "localhost:8080",
        "127.0.0.2:8080",
        "[::1]:8080",
    ] {
        let mut cfg = DaemonConfig::new(tmp.path().join("bad-bootstrap"));
        cfg.bootstrap_relays.push(forbidden.to_string());
        assert!(matches!(
            DaemonHandle::spawn(cfg).await,
            Err(DaemonError::RemoteTransportDisabled)
        ));
    }
    let mut loopback_cfg = DaemonConfig::new(tmp.path().join("loopback-bootstrap"));
    loopback_cfg.bootstrap_relays.push("127.0.0.1".to_string());
    assert!(loopback_cfg.validate().is_ok());

    let node_dir = tmp.path().join("alice");
    let daemon = DaemonHandle::spawn(DaemonConfig::new(&node_dir))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&daemon);
    let (code, body) = api
        .post(
            "/api/v1/account/create",
            json!({
                "alias": "Alice",
                "passphrase": "alice-test-passphrase",
                "home_domain": "203.0.113.7:8080"
            }),
        )
        .await;
    assert_eq!(code, 403);
    assert_eq!(body["error"], "remote_transport_disabled");
    assert!(!VaultDb::exists(&node_dir));

    let (code, _) = api
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Alice", "passphrase": "alice-test-passphrase" }),
        )
        .await;
    assert_eq!(code, 200);
    for forbidden in [
        "203.0.113.7:8080",
        "relay.example:8080",
        "localhost:8080",
        "127.0.0.2:8080",
        "[::1]:8080",
    ] {
        let (code, body) = tokio::time::timeout(
            Duration::from_secs(2),
            api.post("/api/v1/peers/connect", json!({ "addr": forbidden })),
        )
        .await
        .expect("external peer must be rejected without a network dial");
        assert_eq!(code, 403);
        assert_eq!(body["error"], "remote_transport_disabled");
    }
    let (code, status) = api.get("/api/v1/status").await;
    assert_eq!(code, 200);
    assert_eq!(status["peer_count"], 0);
    daemon.shutdown().await;
}

#[cfg(not(feature = "experimental-remote"))]
#[tokio::test]
async fn pinned_remote_relays_mode_enforces_pins_and_loopback_ipc() {
    let tmp = TempDir::new().unwrap();
    let sample_key_1 = hex::encode([0x11u8; 32]);
    let sample_key_2 = hex::encode([0x22u8; 32]);

    // Default mode still rejects non-loopback even when #KEY-pinned.
    let mut default_cfg = DaemonConfig::new(tmp.path().join("default-pinned"));
    assert!(!default_cfg.allow_pinned_remote_relays);
    default_cfg
        .bootstrap_relays
        .push(format!("198.51.100.1:8080#{sample_key_1}"));
    assert!(matches!(
        default_cfg.validate(),
        Err(DaemonError::RemoteTransportDisabled)
    ));

    // Pinned-remote mode keeps IPC strictly 127.0.0.1-only.
    let mut bad_ipc = DaemonConfig::new(tmp.path().join("bad-ipc"));
    bad_ipc.allow_pinned_remote_relays = true;
    bad_ipc.ipc_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    assert!(matches!(
        bad_ipc.validate(),
        Err(DaemonError::NonLoopbackIpcBind)
    ));

    // Pinned-remote mode rejects bare/TOFU and malformed non-loopback bootstrap relays.
    for forbidden in [
        "203.0.113.7:8080".to_string(),
        "relay.example:8080".to_string(),
        "127.0.0.2:8080".to_string(),
        "[::1]:8080".to_string(),
        "203.0.113.7:8080#not-a-valid-key".to_string(),
        format!("0.0.0.0:8080#{sample_key_1}"),
    ] {
        let mut cfg = DaemonConfig::new(tmp.path().join("bad-pinned"));
        cfg.allow_pinned_remote_relays = true;
        cfg.bootstrap_relays.push(forbidden);
        assert!(matches!(
            cfg.validate(),
            Err(DaemonError::RemoteTransportDisabled)
        ));
    }

    // Pinned-remote mode accepts non-loopback listen/advertise and multiple #KEY-pinned relays.
    let mut valid_cfg = DaemonConfig::new(tmp.path().join("valid-pinned"));
    valid_cfg.allow_pinned_remote_relays = true;
    valid_cfg.relay_enabled = true;
    valid_cfg.listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0);
    valid_cfg.relay_advertise_addr = Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        8080,
    ));
    valid_cfg.bootstrap_relays = vec![
        format!("198.51.100.1:8080#{sample_key_1}"),
        format!("198.51.100.2:8080#{sample_key_2}"),
    ];
    assert!(valid_cfg.validate().is_ok());

    // Live runtime check on 127.0.0.2 (non-127.0.0.1, exercising the remote-pinned boundary).
    let mut relay_a_cfg = DaemonConfig::new(tmp.path().join("relay-a"));
    relay_a_cfg.allow_pinned_remote_relays = true;
    relay_a_cfg.relay_enabled = true;
    relay_a_cfg.listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0);
    let relay_a = DaemonHandle::spawn(relay_a_cfg).await.unwrap();
    let relay_a_api = IpcTestClient::from_handle(&relay_a);
    let (code, relay_a_status) = relay_a_api.get("/api/v1/status").await;
    assert_eq!(code, 200);
    let relay_a_addr = relay_a_status["listen_addr"].as_str().unwrap().to_string();
    let relay_a_spec = relay_a_status["relay_peer_spec"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(relay_a_addr.starts_with("127.0.0.2:"));

    // Second unpinned remote relay known to relay-a; client must NOT auto-dial it via gossip.
    let mut relay_b_cfg = DaemonConfig::new(tmp.path().join("relay-b"));
    relay_b_cfg.allow_pinned_remote_relays = true;
    relay_b_cfg.relay_enabled = true;
    relay_b_cfg.listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0);
    let relay_b = DaemonHandle::spawn(relay_b_cfg).await.unwrap();
    let relay_b_api = IpcTestClient::from_handle(&relay_b);
    let (_, relay_b_status) = relay_b_api.get("/api/v1/status").await;
    let relay_b_spec = relay_b_status["relay_peer_spec"]
        .as_str()
        .unwrap()
        .to_string();
    let (code, _) = relay_a_api
        .post(
            "/api/v1/peers/connect",
            json!({ "addr": relay_b_spec, "relay": true }),
        )
        .await;
    assert_eq!(code, 200);

    let mut client_cfg = DaemonConfig::new(tmp.path().join("client"));
    client_cfg.allow_pinned_remote_relays = true;
    let client = DaemonHandle::spawn(client_cfg).await.unwrap();
    let api = IpcTestClient::from_handle(&client);

    // Preview never installs a tunnel or writes a pin, even when the relay
    // advertises other peers. Closing the prompt needs no network cleanup.
    let preview = "/api/v1/server/preview";
    let (code, first) = api.post(preview, json!({"domain": relay_a_addr})).await;
    assert_eq!(code, 200);
    assert_eq!(first["needs_approval"], true);
    assert_eq!(first["peer_spec"], relay_a_spec);
    assert_eq!(api.get("/api/v1/status").await.1["peer_count"], 0);
    assert!(wbg_daemon::load_saved_relays(&tmp.path().join("client")).is_empty());

    // Bare remote home_domain is refused before vault creation.
    let (code, body) = api
        .post(
            "/api/v1/account/create",
            json!({
                "alias": "Alice",
                "passphrase": "alice-test-passphrase",
                "home_domain": "203.0.113.7:8080"
            }),
        )
        .await;
    assert_eq!(code, 403);
    assert_eq!(body["error"], "remote_transport_disabled");

    let (code, _) = api
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Alice", "passphrase": "alice-test-passphrase" }),
        )
        .await;
    assert_eq!(code, 200);

    // Bare/TOFU non-loopback peer connect is refused without dialing.
    let (code, body) = api
        .post("/api/v1/peers/connect", json!({ "addr": relay_a_addr }))
        .await;
    assert_eq!(code, 403);
    assert_eq!(body["error"], "remote_transport_disabled");

    // Foreign/wrong key pin on the real remote relay is refused.
    let wrong_spec = format!("{relay_a_addr}#{sample_key_1}");
    let (code, body) = api
        .post(
            "/api/v1/peers/connect",
            json!({ "addr": wrong_spec, "relay": true }),
        )
        .await;
    assert_ne!(code, 200);
    assert_eq!(body["error"], "relay_key_mismatch");

    // Exact #KEY-pinned remote relay succeeds; unpinned gossiped relay-b is NOT dialed.
    let (code, _) = api
        .post(
            "/api/v1/peers/connect",
            json!({ "addr": relay_a_spec, "relay": true }),
        )
        .await;
    assert_eq!(code, 200);
    let (code, status) = api.get("/api/v1/status").await;
    assert_eq!(code, 200);
    assert_eq!(status["peer_count"], 1);
    assert_eq!(status["relay_addr"], relay_a_addr);

    let (_, known) = api.post(preview, json!({"domain": relay_a_addr})).await;
    assert_eq!(known["needs_approval"], false);
    assert_eq!(known["fingerprint"], first["fingerprint"]);
    let mut stale = DaemonConfig::new(tmp.path().join("stale"));
    stale.allow_pinned_remote_relays = true;
    std::fs::create_dir_all(&stale.data_dir).unwrap();
    wbg_daemon::save_connected_relay(&stale.data_dir, &wrong_spec).unwrap();
    let changed = wbg_daemon::relay_trust::preview(&relay_a_addr, Some(&stale))
        .await
        .unwrap();
    assert!(changed.peer_spec.is_none());
    assert!(!changed.needs_approval);
    assert_ne!(
        changed.previous_fingerprint.as_ref(),
        Some(&changed.fingerprint)
    );
    assert_eq!(
        wbg_daemon::load_saved_relays(&stale.data_dir),
        vec![wrong_spec]
    );

    client.shutdown().await;
    relay_a.shutdown().await;
    relay_b.shutdown().await;
}

// -----------------------------------------------------------------------------
// 1. Loopback Bind Enforcement, Capability Gate, Query Gate & Restart Lock
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn headless_discord_package_imports_only_the_confirmed_server_channel() {
    let temp = TempDir::new().unwrap();
    let vault = temp.path().join("vault");
    let cli = env!("CARGO_BIN_EXE_wbg");
    let package = temp.path().join("Discord package");
    let channel = package.join("messages/c501");
    let private = package.join("messages/c502");
    std::fs::create_dir_all(&channel).unwrap();
    std::fs::create_dir_all(&private).unwrap();
    let write = |folder: &Path, name: &str, data: &Value| {
        std::fs::write(folder.join(name), data.to_string()).unwrap();
    };
    let descriptor = json!({
        "id": 501, "type": 0, "name": "reef", "guild": {"id": "500", "name": "Fixture server"},
    });
    let message = json!({
        "ID": 123456789123456789u64,
        "Timestamp": "2026-11-28T09:11:00Z",
        "Contents": "Selected package message",
        "Attachments": "https://example.test/reef.png http://example.test/skip.jpg",
        "author": "Do not retain this field",
    });
    write(&channel, "channel.json", &descriptor);
    write(&channel, "messages.json", &json!([message]));
    // Even a descriptor claiming a public channel must not carry private recipients.
    let mut disguised = descriptor.clone();
    disguised["id"] = json!(502);
    disguised["recipients"] = json!(["600"]);
    write(&private, "channel.json", &disguised);
    let refused = |action, folder: &Path| {
        run_wbg_cli_with_stdin(
            cli,
            &vault,
            &["archives", action, folder.to_str().unwrap()],
            b"",
        )
    };
    let selected = channel.to_str().unwrap();
    let preview = run_wbg_cli(cli, &vault, &["archives", "inspect-package", selected]);
    assert_eq!(
        preview,
        json!({
            "guild_id": "500", "channel_id": "501", "server": "Fixture server",
            "channel": "reef", "channel_type": "GuildTextChat", "messages": 1,
        })
    );
    // Stored descriptors and deflated transcripts. Channel 502 has private recipients.
    // Channel 503 is a server channel with a transcript that must not be parsed during inspection.
    let zip_file = temp.path().join("discord-data-package.zip");
    let fixture = include_str!("fixtures/discord-data-package.zip.b64")
        .lines()
        .collect::<String>();
    std::fs::write(&zip_file, STANDARD.decode(fixture).unwrap()).unwrap();
    let zip = zip_file.to_str().unwrap();
    let zip_preview = run_wbg_cli(cli, &vault, &["archives", "inspect-package", zip]);
    for args in [
        vec!["archives", "inspect-package", selected, "--summary"],
        vec!["archives", "inspect-package", zip, "--channel", "500/501"],
    ] {
        let details = run_wbg_cli(cli, &vault, &args);
        assert_eq!(details["summary"]["scope"], "package_owner_messages_only");
        assert_eq!(details["summary"]["distinct_messages"], 1);
        assert!(!details.to_string().contains("Selected package message"));
    }
    assert_eq!(
        zip_preview,
        json!({"channels": [
            {"guild_id": "500", "channel_id": "501", "server": "Fixture server",
             "channel": "reef", "channel_type": "GuildTextChat"},
            {"guild_id": "500", "channel_id": "503", "server": "Fixture server",
             "channel": "spare", "channel_type": "GuildTextChat"},
        ]}),
    );
    assert!(!vault.exists());
    assert!(
        String::from_utf8_lossy(&refused("inspect-package", &private).stderr)
            .contains("private recipients")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let transcript = channel.join("messages.json");
        let outside = package.join("other.json");
        std::fs::rename(&transcript, &outside).unwrap();
        symlink(&outside, &transcript).unwrap();
        let linked = refused("inspect-package", &channel);
        assert!(
            String::from_utf8_lossy(&linked.stderr).contains("could not open the package JSON")
        );
        std::fs::remove_file(&transcript).unwrap();
        std::fs::rename(&outside, &transcript).unwrap();
    }
    assert!(!refused("import-package", &channel).status.success());
    assert!(!refused("import-package", &zip_file).status.success());
    let daemon = DaemonHandle::spawn(fast_daemon_config(&vault, false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&daemon);
    let approved = ["archives", "import-package", selected, "--consent"];
    let locked = run_wbg_cli_with_stdin(cli, &vault, &approved, b"");
    assert!(String::from_utf8_lossy(&locked.stderr).contains("HTTP 403"));
    let approved_zip = [
        "archives",
        "import-package",
        zip,
        "--channel",
        "500/501",
        "--consent",
    ];
    let locked_zip = run_wbg_cli_with_stdin(cli, &vault, &approved_zip, b"");
    assert!(String::from_utf8_lossy(&locked_zip.stderr).contains("HTTP 403"));
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({
                "alias": "Archivist", "passphrase": "package-fixture-passphrase",
            })
        )
        .await
        .0,
        200
    );

    for choice in ["500/502", "501/501", "500/503"] {
        let args = [
            "archives",
            "import-package",
            zip,
            "--channel",
            choice,
            "--consent",
        ];
        assert!(
            !run_wbg_cli_with_stdin(cli, &vault, &args, b"")
                .status
                .success()
        );
    }
    assert!(
        !run_wbg_cli_with_stdin(cli, &vault, &approved_zip[..5], b"")
            .status
            .success()
    );
    let mut foreign = message.clone();
    foreign["channel_id"] = json!(502);
    write(&channel, "messages.json", &json!([message, foreign]));
    let mixed = run_wbg_cli_with_stdin(cli, &vault, &approved, b"");
    assert!(String::from_utf8_lossy(&mixed.stderr).contains("different server or channel"));
    let path = "/api/v1/archives/discord/500/501";
    assert_eq!(api.get(path).await.0, 404);
    write(&channel, "messages.json", &json!([message]));

    assert_eq!(
        run_wbg_cli(cli, &vault, &approved_zip),
        json!({
            "new_messages": 1, "new_versions": 0, "unchanged_messages": 0,
        })
    );
    assert_eq!(
        run_wbg_cli(cli, &vault, &approved),
        json!({
            "new_messages": 0, "new_versions": 0, "unchanged_messages": 1,
        })
    );
    let (status, saved) = api.get(path).await;
    assert_eq!(status, 200);
    assert_eq!(saved["entries"][0]["id"], "123456789123456789");
    assert_eq!(saved["entries"][0]["author"], "Package owner");
    assert_eq!(saved["entries"][0]["source_format"], "discord_data_package");
    assert_eq!(
        saved["entries"][0]["attachments"],
        json!([{"fileName": null, "url": "https://example.test/reef.png"}])
    );
    assert_eq!(api.get("/api/v1/archives/discord/500/502").await.0, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn headless_discord_inspection_and_selected_import_keep_channels_scoped() {
    let temp = TempDir::new().unwrap();
    let vault_dir = temp.path().join("vault");
    let cli = env!("CARGO_BIN_EXE_wbg");
    let fixture = |channel: &str, kind: &str, id: &str, text: &str| {
        json!({
            "guild": { "id": "500", "name": "Fixture server" },
            "channel": { "id": channel, "name": "Fixture channel", "type": kind },
            "messages": [{ "id": id, "content": text, "timestamp": "2026-11-28T09:00:00Z" }],
        })
    };
    let mut disguised = fixture("501", "GuildTextChat", "607", "Disguised private fixture");
    disguised["channel"]["recipients"] = json!([{ "id": "600" }]);
    let mut foreign = fixture("501", "GuildTextChat", "608", "Foreign message fixture");
    foreign["messages"][0]["channel_id"] = json!("503");
    let mut files = Vec::new();
    for (file, value) in [
        (
            "one.json",
            fixture("501", "GuildTextChat", "601", "First selected message"),
        ),
        (
            "other.json",
            fixture("502", "GuildNews", "605", "Other channel fixture"),
        ),
        (
            "two.json",
            fixture("501", "GuildTextChat", "602", "Second selected message"),
        ),
        (
            "dm.json",
            fixture("503", "DirectTextChat", "606", "Private chat fixture"),
        ),
        ("disguised.json", disguised.clone()),
        ("foreign.json", foreign),
    ] {
        let path = temp.path().join(file);
        std::fs::write(&path, value.to_string()).unwrap();
        files.push(path.into_os_string().into_string().unwrap());
    }
    let inspect: Vec<_> = ["archives", "inspect"]
        .into_iter()
        .chain(files.iter().map(String::as_str))
        .collect();
    let catalog = run_wbg_cli(cli, &vault_dir, &inspect);
    // These ZIPs carry the same synthetic channel exports and Discrub messages used below.
    let write_zip = |filename, fixture: &str| {
        let path = temp.path().join(filename);
        std::fs::write(
            &path,
            STANDARD
                .decode(fixture.lines().collect::<String>())
                .unwrap(),
        )
        .unwrap();
        path.into_os_string().into_string().unwrap()
    };
    let exporter_zip = write_zip(
        "exporter.zip",
        include_str!("fixtures/discord-chat-exporter.zip.b64"),
    );
    let discrub_zip = write_zip("discrub.zip", include_str!("fixtures/discrub.zip.b64"));
    assert_eq!(
        run_wbg_cli(cli, &vault_dir, &["archives", "inspect", &exporter_zip]),
        catalog,
    );
    assert_eq!(
        run_wbg_cli(
            cli,
            &vault_dir,
            &["archives", "inspect-discrub", &discrub_zip]
        ),
        json!({"groups": [
            {"group": "guild/dup", "page_count": 2},
            {"group": "guild/reef", "page_count": 2},
            {"group": "guild/threads/other", "page_count": 1},
        ]}),
    );
    assert!(!vault_dir.exists());
    assert_eq!(catalog["skipped_files"], 3);
    assert_eq!(catalog["channels"].as_array().unwrap().len(), 2);
    assert_eq!(catalog["channels"][0]["guild_id"], "500");
    assert_eq!(catalog["channels"][0]["channel_id"], "501");
    assert_eq!(catalog["channels"][0]["parts"], 2);
    assert_eq!(catalog["channels"][0]["messages"], 2);
    let repeated = run_wbg_cli(
        cli,
        &vault_dir,
        &["archives", "inspect", &files[0], &files[0], &files[2]],
    );
    assert_eq!(
        repeated["channels"][0]["summary"],
        json!({
            "total_rows": 3, "distinct_messages": 2, "duplicate_rows": 1,
            "additional_versions": 0, "coverage": "unknown",
        })
    );
    assert_eq!(catalog["channels"][1]["channel_id"], "502");
    assert!(!catalog.to_string().contains("First selected message"));

    let mut args: Vec<_> = ["archives", "import", "--channel", "500/501"]
        .into_iter()
        .chain(files.iter().map(String::as_str))
        .collect();
    assert_eq!(
        run_wbg_cli_with_stdin(cli, &vault_dir, &args, b"")
            .status
            .code(),
        Some(2)
    );
    args.push("--consent");
    let daemon = DaemonHandle::spawn(fast_daemon_config(&vault_dir, false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&daemon);
    assert_eq!(
        api.post(
            "/api/v1/account/create",
            json!({
                "alias": "Archivist", "passphrase": "headless-selection-fixture",
            })
        )
        .await
        .0,
        200
    );
    let exporter_import = [
        "archives",
        "import",
        &exporter_zip,
        "--channel",
        "500/501",
        "--consent",
    ];
    let zip_without_channel = ["archives", "import", &exporter_zip, "--consent"];
    let missing_channel = run_wbg_cli_with_stdin(cli, &vault_dir, &zip_without_channel, b"");
    assert!(String::from_utf8_lossy(&missing_channel.stderr).contains("use --channel"));
    assert!(
        !run_wbg_cli_with_stdin(cli, &vault_dir, &exporter_import[..5], b"")
            .status
            .success()
    );
    let import = run_wbg_cli(cli, &vault_dir, &exporter_import);
    assert_eq!(
        import,
        json!({
            "new_messages": 2, "new_versions": 0, "unchanged_messages": 0, "skipped_files": 3,
        })
    );
    assert_eq!(
        run_wbg_cli(cli, &vault_dir, &args),
        json!({"new_messages": 0, "new_versions": 0, "unchanged_messages": 2, "skipped_files": 3}),
    );
    let archives = "/api/v1/archives/discord";
    assert_eq!(
        api.post(
            archives,
            json!({
                "source_json": disguised.to_string(), "authorized_to_retain": true,
            })
        )
        .await
        .0,
        400
    );
    let (status, saved) = api.get("/api/v1/archives/discord/500/501").await;
    assert_eq!(status, 200);
    assert_eq!(saved["entries"].as_array().unwrap().len(), 2);
    assert_eq!(saved["entries"][0]["text"], "First selected message");
    assert_eq!(saved["entries"][1]["text"], "Second selected message");
    let first_discrub = temp.path().join("reef-pages-1.json");
    let later_discrub = temp.path().join("reef-pages-2.json");
    let page = json!([{
        "id": 123456789123456789u64, "channel_id": "501", "guild_id": 500,
        "content": "Discrub survey log", "timestamp": "2026-11-28T09:11:00Z",
        "edited_timestamp": "2026-11-28T09:12:00Z",
        "author": {"global_name": "Reef", "email": "unrelated account data"},
        "member": {"nick": "Harbor"},
        "message_reference": {"message_id": 601, "channel_id": "501"},
        "attachments": [{"filename": "reef.png", "url": "https://example.test/reef.png"}],
    }]);
    let mut second = json!([{
        "id": "609", "channel_id": "502", "guild_id": "500",
        "content": "Other channel text", "timestamp": "2026-11-28T09:13:00Z",
    }]);
    std::fs::write(&first_discrub, page.to_string()).unwrap();
    std::fs::write(&later_discrub, second.to_string()).unwrap();
    let mut discrub = vec![
        "archives",
        "import-discrub",
        "--channel",
        "500/501",
        first_discrub.to_str().unwrap(),
        later_discrub.to_str().unwrap(),
    ];
    assert_eq!(
        run_wbg_cli_with_stdin(cli, &vault_dir, &discrub, b"")
            .status
            .code(),
        Some(2),
    );
    discrub.push("--consent");
    let mixed = run_wbg_cli_with_stdin(cli, &vault_dir, &discrub, b"");
    assert!(!mixed.status.success());
    assert!(String::from_utf8_lossy(&mixed.stderr).contains("selected server channel"));
    assert_eq!(
        api.get("/api/v1/archives/discord/500/501").await,
        (200, saved)
    );
    let wrong_target = json!({"messages": second, "authorized_to_retain": true});
    assert_eq!(
        api.post(
            "/api/v1/archives/discord/500/502/discrub",
            wrong_target.clone()
        )
        .await
        .0,
        404,
    );
    assert_eq!(
        api.post("/api/v1/archives/discord/500/501/discrub", wrong_target)
            .await
            .0,
        400,
    );
    second[0]["channel_id"] = json!("501");
    second[0]["content"] = json!("Second Discrub page");
    std::fs::write(&later_discrub, second.to_string()).unwrap();
    let mut zip_group = [
        "archives",
        "import-discrub",
        &discrub_zip,
        "--channel",
        "500/501",
        "--group",
        "guild/dup",
        "--consent",
    ];
    let duplicate = run_wbg_cli_with_stdin(cli, &vault_dir, &zip_group, b"");
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("repeats a page number"));
    zip_group[6] = "guild/threads/other";
    let wrong_channel = run_wbg_cli_with_stdin(cli, &vault_dir, &zip_group, b"");
    assert!(String::from_utf8_lossy(&wrong_channel.stderr).contains("selected server channel"));
    zip_group[6] = "guild/reef";
    assert!(
        !run_wbg_cli_with_stdin(cli, &vault_dir, &zip_group[..7], b"")
            .status
            .success()
    );
    assert_eq!(
        run_wbg_cli(cli, &vault_dir, &zip_group),
        json!({"new_messages": 2, "new_versions": 0, "unchanged_messages": 0}),
    );
    assert_eq!(
        run_wbg_cli(cli, &vault_dir, &discrub),
        json!({"new_messages": 0, "new_versions": 0, "unchanged_messages": 2}),
    );
    let (_, saved) = api.get("/api/v1/archives/discord/500/501").await;
    assert_eq!(saved["entries"].as_array().unwrap().len(), 4);
    let last = &saved["entries"][3];
    assert_eq!(last["id"], "123456789123456789");
    assert_eq!(last["text"], "Discrub survey log");
    assert_eq!(last["author"], "Harbor");
    assert_eq!(last["edited_at"], "2026-11-28T09:12:00Z");
    assert_eq!(last["reference"]["messageId"], "601");
    assert_eq!(last["attachments"][0]["fileName"], "reef.png");
    assert_eq!(last["source_format"], "discrub_json");
    assert!(!saved.to_string().contains("unrelated account data"));
    assert_eq!(
        api.get(archives).await.1["channels"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    daemon.shutdown().await;
}

#[tokio::test]
async fn saved_discord_channel_is_private_versioned_and_reopens_after_restart() {
    let tmp = TempDir::new().unwrap();
    let config = fast_daemon_config(tmp.path(), false);
    let daemon = DaemonHandle::spawn(config.clone()).await.unwrap();
    let api = IpcTestClient::from_handle(&daemon);
    let account = json!({"alias": "archive-owner", "passphrase": "archive-fixture-passphrase"});
    assert_eq!(
        api.post("/api/v1/account/create", account.clone()).await.0,
        200
    );

    let route = "/api/v1/archives/discord";
    let channel = "/api/v1/archives/discord/100/101";
    let search = "/api/v1/archives/discord/search";
    let open_message = "/api/v1/archives/discord/open-message";
    let message = json!({"guild_id": "100", "channel_id": "101", "message_id": "102"});
    let search_body = |query: &str| json!({"query": query});
    let text = "encrypted-discord-local-canary-410";
    let export = json!({
        "guild": {"id": "100", "name": "Archive server"},
        "channel": {"id": "101", "type": "GuildTextChat", "name": "reef"},
        "messages": [
            {"id": "102", "timestamp": "2026-11-26T23:30:00-05:00", "content": text,
             "author": {"name": "Harbor"}, "reference": {"messageId": "99", "channelId": "101", "guildId": "109"},
             "attachments": [{"fileName": "map.png", "url": "https://example.test/map.png"}]},
            {"id": "103", "timestamp": "Unknown date", "content": "Another message",
             "reference": {"messageId": "102", "guildId": "00"}}
        ],
        "unrelated": {"token": "unrelated account-package data"}
    });
    let save = |source: &Value, consent: bool| json!({"source_json": source.to_string(), "authorized_to_retain": consent});
    assert_eq!(api.post(route, save(&export, false)).await.0, 403);
    let mut private = export.clone();
    private["channel"]["type"] = json!("DirectGroupTextChat");
    assert_eq!(api.post(route, save(&private, true)).await.0, 400);
    let mut foreign_message = export.clone();
    foreign_message["messages"][0]["channel_id"] = json!("999");
    assert_eq!(api.post(route, save(&foreign_message, true)).await.0, 400);
    foreign_message["messages"][0]["channel_id"] = json!("101");
    foreign_message["messages"][0]["guild_id"] = json!("999");
    assert_eq!(api.post(route, save(&foreign_message, true)).await.0, 400);
    let mut first_part = export.clone();
    first_part["messages"] = json!([export["messages"][0]]);
    let save_parts = |second: &Value, consent: bool| {
        json!({
            "source_parts": [first_part.to_string(), second.to_string()],
            "authorized_to_retain": consent,
        })
    };
    let mut different_channel = export.clone();
    different_channel["channel"]["id"] = json!("999");
    let mut conflicting_part = export.clone();
    conflicting_part["messages"][0]["content"] = json!("Edited harbor report");
    conflicting_part["messages"][0]["timestampEdited"] = json!("2026-11-27T15:00:00+00:00");
    assert_eq!(api.post(route, save_parts(&export, false)).await.0, 403);
    assert_eq!(
        api.post(route, save_parts(&different_channel, true))
            .await
            .0,
        400
    );
    assert_eq!(api.post(route, save_parts(&private, true)).await.0, 400);
    assert_eq!(api.get(route).await.1["channels"], json!([]));
    let (status, merged) = api.post(route, save_parts(&conflicting_part, true)).await;
    assert_eq!(status, 200);
    let summary = |added, versions, unchanged| json!({"new_messages": added, "new_versions": versions, "unchanged_messages": unchanged});
    assert_eq!(merged["import_summary"], summary(2, 1, 0));
    assert_eq!(merged["entries"].as_array().unwrap().len(), 2);
    assert_eq!(merged["entries"][0]["text"], "Edited harbor report");
    assert_eq!(merged["entries"][0]["previous_versions"][0]["text"], text);
    assert_eq!(merged["entries"][1]["id"], "103");
    let extra = json!({
        "guild": {"id": "100", "name": "Archive server"},
        "channel": {"id": "105", "type": "GuildPublicThread", "name": "maps",
            "categoryId": "101", "category": "reef"},
        "messages": [{"id": "106", "timestamp": "2026-11-27T15:00:00+00:00",
            "content": format!("{} {text}", "İ".repeat(250)),
            "author": {"name": "Harbor"}}]
    });
    let sparse = json!({
        "guild": {"id": "100"}, "channel": {"id": "105", "type": "GuildPublicThread"},
        "messages": extra["messages"]
    });
    let thread_parts = |first: &Value| {
        json!({
            "source_parts": [first.to_string(), extra.to_string()],
            "authorized_to_retain": true,
        })
    };
    let mut moved = extra.clone();
    moved["channel"]["categoryId"] = json!("999");
    assert_eq!(api.post(route, thread_parts(&moved)).await.0, 400);
    // Only the second part names the parent. A sparse re-import must preserve that link.
    assert_eq!(api.post(route, thread_parts(&sparse)).await.0, 200);
    assert_eq!(api.post(route, save(&sparse, true)).await.0, 200);
    assert_eq!(api.post(route, save(&moved, true)).await.0, 409);

    // A repeated partial import preserves the previously saved version order and history.
    let (status, repeated_parts) = api.post(route, save_parts(&conflicting_part, true)).await;
    assert_eq!(status, 200);
    assert_eq!(repeated_parts["import_summary"], summary(0, 0, 2));
    let (status, repeated) = api.post(route, save(&first_part, true)).await;
    assert_eq!(status, 200);
    assert_eq!(repeated["import_summary"], summary(0, 0, 1));
    assert_eq!(repeated["entries"][0]["text"], "Edited harbor report");
    assert_eq!(repeated["entries"][1]["id"], "103");
    daemon.shutdown().await;
    let raw = std::fs::read(tmp.path().join("vault.db")).unwrap();
    assert!(
        !raw.windows(text.len())
            .any(|bytes| bytes == text.as_bytes())
    );

    let restarted = DaemonHandle::spawn(config).await.unwrap();
    let api = IpcTestClient::from_handle(&restarted);
    assert_eq!(api.get(channel).await.0, 403);
    assert_eq!(api.get(route).await.0, 403);
    assert_eq!(api.post(search, search_body(text)).await.0, 403);
    assert_eq!(api.post(open_message, message.clone()).await.0, 403);
    assert_eq!(
        api.post(
            open_message,
            json!({"guild_id": "100", "channel_id": "101", "message_id": "102", "context": 1})
        )
        .await
        .0,
        403
    );
    let cli_dir = tmp.path().to_owned();
    let request = search_body(text).to_string();
    let locked_search = tokio::task::spawn_blocking(move || {
        run_wbg_cli_with_stdin(
            env!("CARGO_BIN_EXE_wbg"),
            &cli_dir,
            &["archives", "search"],
            request.as_bytes(),
        )
    })
    .await
    .unwrap();
    assert_eq!(locked_search.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&locked_search.stdout).unwrap(),
        json!({"error": "vault_locked"})
    );
    assert!(locked_search.stderr.is_empty());
    assert_eq!(api.post(search, json!({"author": "Harbor"})).await.0, 403);
    assert_eq!(
        api.post(
            search,
            json!({"exact_phrase": "harbor report", "exclude_terms": "draft"})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        api.post(
            search,
            json!({"attachment_name": "map.png", "message_ref": "102"})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        api.post("/api/v1/account/unlock", account.clone()).await.0,
        200
    );
    assert_eq!(
        api.get(route).await.1["channels"].as_array().unwrap().len(),
        2
    );
    let (opened, mut thread) = api.get("/api/v1/archives/discord/100/105").await;
    assert_eq!(opened, 200);
    assert_eq!(thread["server"], "Archive server");
    assert_eq!(thread["channel"], "maps");
    assert_eq!(thread["parent_id"], "101");
    assert_eq!(thread["parent"], "reef");
    thread["parent_id"] = json!("999");
    let moved_snapshot = json!({
        "snapshot": {"format": "wobbegong.discord-channel", "version": 1, "archive": thread},
        "authorized_to_retain": true
    });
    assert_eq!(api.post(route, moved_snapshot).await.0, 409);
    let (opened, view) = api.get(channel).await;
    assert_eq!(opened, 200);
    let entries = view["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["text"], "Edited harbor report");
    assert_eq!(entries[0]["reference"]["messageId"], "99");
    assert_eq!(entries[0]["reference"]["guildId"], "109");
    assert_eq!(entries[0]["reference"]["channelId"], "101");
    assert!(entries[1]["reference"].is_null());
    assert_eq!(entries[0]["attachments"][0]["fileName"], "map.png");
    let previous = entries[0]["previous_versions"].as_array().unwrap();
    assert_eq!(previous.len(), 1);
    assert_eq!(previous[0]["text"], text);
    assert!(!view.to_string().contains("unrelated account-package data"));
    let (status, results) = api
        .post(search, search_body(&format!("HARBOR {text}")))
        .await;
    assert_eq!(status, 200);
    assert_eq!(results["total"], 2);
    assert_eq!(results["channels_searched"], 2);
    assert_eq!(results["hits"][0]["message_id"], "106");
    assert!(
        results["hits"][0]["excerpt"]
            .as_str()
            .unwrap()
            .contains(text)
    );
    assert_eq!(results["hits"][0]["previous_version"], false);
    assert_eq!(results["hits"][1]["message_id"], "102");
    assert_eq!(results["hits"][1]["previous_version"], true);
    let reef = json!({"guild_id": "100", "channel_id": "101"});
    let (status, filtered) = api
        .post(
            search,
            json!({
                "query": text, "author": " hArBoR ", "channel": reef,
                "sent_from": "2026-11-26", "sent_through": "2026-11-26"
            }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(filtered["channels_searched"], 1);
    assert_eq!(filtered["total"], 1);
    assert_eq!(filtered["hits"][0]["message_id"], "102");
    assert_eq!(filtered["hits"][0]["previous_version"], true);
    let (status, matched_phrase) = api
        .post(
            search,
            json!({
                "exact_phrase": text.to_uppercase(), "exclude_terms": "edited draft",
                "channel": reef
            }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(matched_phrase["total"], 1);
    assert_eq!(matched_phrase["hits"][0]["message_id"], "102");
    assert_eq!(matched_phrase["hits"][0]["previous_version"], true);
    assert_eq!(matched_phrase["hits"][0]["excerpt"], text);
    let mut focused_request = message.clone();
    focused_request["observation_id"] = matched_phrase["hits"][0]["observation_id"].clone();
    let (status, focused) = api.post(open_message, focused_request.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(focused["focused_message"]["channel_message_count"], 2);
    assert_eq!(focused["focused_message"]["matched_previous_index"], 0);
    assert_eq!(focused["entries"].as_array().unwrap().len(), 1);
    assert_eq!(focused["entries"][0]["id"], "102");
    assert_eq!(focused["entries"][0]["text"], "Edited harbor report");
    assert_eq!(focused["entries"][0]["previous_versions"][0]["text"], text);
    let mut nearby = focused_request.clone();
    nearby["context"] = json!(11);
    assert_eq!(api.post(open_message, nearby.clone()).await.0, 400);
    nearby["context"] = json!(1);
    let (status, surrounding) = api.post(open_message, nearby).await;
    assert_eq!(status, 200);
    assert_eq!(surrounding["focused_message"]["message_id"], "102");
    assert_eq!(
        surrounding["focused_message"]["observation_id"],
        focused_request["observation_id"]
    );
    assert_eq!(surrounding["focused_message"]["matched_previous_index"], 0);
    assert_eq!(surrounding["focused_message"]["context"], 1);
    assert_eq!(
        surrounding["entries"],
        json!([focused["entries"][0], entries[1]])
    );
    let cli_dir = tmp.path().to_owned();
    let observation = focused_request["observation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (cli_channels, cli_message, cli_surrounding) = tokio::task::spawn_blocking(move || {
        let cli = env!("CARGO_BIN_EXE_wbg");
        let args = [
            "archives",
            "open-message",
            "100",
            "101",
            "102",
            "--observation-id",
            &observation,
        ];
        let mut context_args = args.to_vec();
        context_args.extend(["--context", "1"]);
        (
            run_wbg_cli(cli, &cli_dir, &["archives", "list"]),
            run_wbg_cli(cli, &cli_dir, &args),
            run_wbg_cli(cli, &cli_dir, &context_args),
        )
    })
    .await
    .unwrap();
    assert_eq!(cli_channels, api.get(route).await.1);
    assert_eq!(cli_message, focused);
    assert_eq!(cli_surrounding, surrounding);
    let mut wrong_observation = focused_request.clone();
    wrong_observation["message_id"] = json!("103");
    assert_eq!(api.post(open_message, wrong_observation).await.0, 404);
    for (phrase, excluded, expected) in [
        ("HARBOR REPORT", "cancelled draft", 1),
        ("report harbor", "cancelled draft", 0),
        ("harbor report", "cancelled EDITED", 0),
    ] {
        let (status, result) = api
            .post(
                search,
                json!({"exact_phrase": phrase, "exclude_terms": excluded}),
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(result["total"], expected);
    }
    let (status, latest) = api
        .post(search, json!({"query": text, "latest_only": true}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(latest["total"], 1);
    assert_eq!(latest["hits"][0]["message_id"], "106");
    let (status, date_only) = api
        .post(search, json!({"sent_through": "2026-11-26"}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(date_only["total"], 1);
    assert_eq!(date_only["hits"][0]["message_id"], "102");
    let (status, author_only) = api.post(search, json!({"author": "Another"})).await;
    assert_eq!(status, 200);
    assert_eq!(
        author_only["total"], 0,
        "author filters must not match message text"
    );
    for invalid in [
        json!({"sent_from": "2026-02-29"}),
        json!({"sent_from": "2026-11-27", "sent_through": "2026-11-26"}),
        json!({"channel": {"guild_id": "100"}}),
        json!({"latest_only": true}),
        json!({"message_ref": "https://discord.com/channels/@me/101/102"}),
        json!({"message_ref": "https://example.test/channels/100/101/102"}),
        json!({"message_ref": "https://discord.com/channels/100/101/102?extra"}),
        json!({"exact_phrase": "x".repeat(201)}),
        json!({"exclude_terms": "draft ".repeat(13)}),
        json!({"query": text, "before": {"message_id": "0", "guild_id": "100", "channel_id": "101"}}),
    ] {
        assert_eq!(api.post(search, invalid).await.0, 400);
    }
    assert_eq!(
        api.post(search, search_body(&format!("edited {text}")))
            .await
            .1["total"],
        0
    );
    assert_eq!(api.post(search, search_body("  ")).await.0, 400);
    let package = json!({
        "guild": {"id": "100"},
        "channel": {"id": "101", "type": "GuildTextChat"},
        "wobbegong_source": "discord_data_package",
        "messages": [{"id": "102", "timestamp": "2026-11-26 15:00:00",
            "content": "Selected package message", "author": {"name": "Unrelated name"}}]
    });
    for _ in 0..2 {
        let (status, view) = api.post(route, save(&package, true)).await;
        assert_eq!(status, 200);
        assert_eq!(view["server"], "Archive server");
        assert_eq!(view["channel"], "reef");
        assert_eq!(view["entries"][0]["source_format"], "discord_data_package");
        assert_eq!(view["entries"][0]["author"], "Package owner");
        assert_eq!(
            view["entries"][0]["previous_versions"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            view["entries"][0]["previous_versions"][1]["reference"]["messageId"],
            "99"
        );
    }
    let (status, focused) = api.post(open_message, focused_request).await;
    assert_eq!(status, 200);
    let index = focused["focused_message"]["matched_previous_index"]
        .as_u64()
        .unwrap() as usize;
    assert_eq!(
        focused["entries"][0]["previous_versions"][index]["text"],
        text
    );
    assert_eq!(focused["entries"][0]["text"], "Selected package message");
    let (status, found) = api
        .post(search, json!({"attachment_name": " MAP.PnG ", "message_ref": "https://discord.com/channels/100/101/102"}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(found["channels_searched"], 1);
    assert_eq!(found["total"], 1);
    assert_eq!(found["hits"][0]["message_id"], "102");
    assert_eq!(found["hits"][0]["attachment_file_name"], "map.png");
    assert_eq!(found["hits"][0]["previous_version"], true);
    assert!(!found.to_string().contains("https://example.test"));
    let (status, latest) = api
        .post(
            search,
            json!({"attachment_name": "map", "latest_only": true}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(latest["total"], 0);
    for message_ref in ["106", "https://discordapp.com/channels/100/105/106"] {
        let (status, exact) = api.post(search, json!({"message_ref": message_ref})).await;
        assert_eq!(status, 200);
        assert_eq!(exact["total"], 1);
        assert_eq!(exact["hits"][0]["channel_id"], "105");
        assert_eq!(exact["hits"][0]["message_id"], "106");
    }
    let (status, wrong_channel) = api
        .post(
            search,
            json!({"message_ref": "https://discord.com/channels/100/101/106"}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(wrong_channel["total"], 0);
    let mut discrub = json!({
        "guild": {"id": "100"},
        "channel": {"id": "101", "type": "GuildTextChat"},
        "wobbegong_source": "discrub_json",
        "messages": [{"id": "104", "timestamp": "2026-11-26T15:00:00Z", "content": "Third-party export"}]
    });
    assert_eq!(api.post(route, save(&discrub, true)).await.0, 400);
    discrub["messages"][0]["channel_id"] = json!("999");
    assert_eq!(api.post(route, save(&discrub, true)).await.0, 400);
    discrub["messages"][0]["channel_id"] = json!("101");
    discrub["messages"][0]["guild_id"] = json!("999");
    assert_eq!(api.post(route, save(&discrub, true)).await.0, 400);
    discrub["messages"][0]["guild_id"] = json!("100");
    let (code, saved_discrub) = api.post(route, save(&discrub, true)).await;
    assert_eq!(code, 200);
    assert_eq!(saved_discrub["entries"][2]["id"], "104");
    assert_eq!(saved_discrub["entries"][2]["source_format"], "discrub_json");
    assert_eq!(saved_discrub["import_summary"], summary(1, 0, 0));
    let (status, around_middle) = api
        .post(
            open_message,
            json!({"guild_id": "100", "channel_id": "101", "message_id": "103", "context": 1}),
        )
        .await;
    assert_eq!(status, 200);
    let adjacent = around_middle["entries"].as_array().unwrap();
    assert_eq!(
        adjacent
            .iter()
            .map(|message| message["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["102", "103", "104"]
    );
    assert_eq!(adjacent[0]["text"], "Selected package message");
    assert_eq!(adjacent[0]["previous_versions"], json!([]));

    let (_, view) = api.get(channel).await;
    assert!(view.get("import_summary").is_none());
    let snapshot = json!({"format": "wobbegong.discord-channel", "version": 1, "archive": view});
    let files = TempDir::new().unwrap();
    let export_file = files.path().join("selected channel.json");
    let source_dir = tmp.path().to_owned();
    let export_path = export_file.clone();
    tokio::task::spawn_blocking(move || {
        let cli = env!("CARGO_BIN_EXE_wbg");
        let args = [
            "archives",
            "export",
            "100",
            "101",
            "--output",
            export_path.to_str().unwrap(),
        ];
        assert_eq!(
            run_wbg_cli(cli, &source_dir, &args),
            json!({"exported": true})
        );
        let original = std::fs::read(&export_path).unwrap();
        let duplicate = run_wbg_cli_with_stdin(cli, &source_dir, &args, b"");
        assert!(!duplicate.status.success());
        assert!(String::from_utf8_lossy(&duplicate.stderr).contains("already exists"));
        assert_eq!(std::fs::read(&export_path).unwrap(), original);
    })
    .await
    .unwrap();
    let archived: Value = serde_json::from_slice(&std::fs::read(&export_file).unwrap()).unwrap();
    assert_eq!(archived, snapshot);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&export_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }

    let restore = |source: &Value, consent: bool| json!({"snapshot": source, "authorized_to_retain": consent});
    let destination = TempDir::new().unwrap();
    let other = DaemonHandle::spawn(fast_daemon_config(destination.path(), false))
        .await
        .unwrap();
    let other_api = IpcTestClient::from_handle(&other);
    assert_eq!(other_api.post(route, restore(&snapshot, true)).await.0, 403);
    let other_account =
        json!({"alias": "archive-reader", "passphrase": "reader-fixture-passphrase"});
    assert_eq!(
        other_api
            .post("/api/v1/account/create", other_account)
            .await
            .0,
        200
    );
    assert_eq!(
        other_api.post(route, restore(&snapshot, false)).await.0,
        403
    );
    let mut invalid = snapshot.clone();
    invalid["archive"]["channel_type"] = json!("DirectGroupTextChat");
    assert_eq!(other_api.post(route, restore(&invalid, true)).await.0, 400);
    assert_eq!(other_api.get(channel).await.0, 404);

    let import_dir = destination.path().to_owned();
    let private_file = files.path().join("private exporter.json");
    std::fs::write(&private_file, private.to_string()).unwrap();
    let imported = tokio::task::spawn_blocking(move || {
        let cli = env!("CARGO_BIN_EXE_wbg");
        let path = export_file.to_str().unwrap();
        let without_consent =
            run_wbg_cli_with_stdin(cli, &import_dir, &["archives", "import", path], b"");
        assert!(!without_consent.status.success());
        let forbidden = run_wbg_cli_with_stdin(
            cli,
            &import_dir,
            &[
                "archives",
                "import",
                private_file.to_str().unwrap(),
                "--consent",
            ],
            b"",
        );
        assert!(!forbidden.status.success());
        assert!(String::from_utf8_lossy(&forbidden.stderr).contains("HTTP 400"));
        run_wbg_cli(cli, &import_dir, &["archives", "import", path, "--consent"])
    })
    .await
    .unwrap();
    assert_eq!(imported, summary(3, 2, 0));
    assert_eq!(other_api.get(channel).await.1, view);
    let (status, mut repeated) = other_api.post(route, restore(&snapshot, true)).await;
    assert_eq!(status, 200);
    assert_eq!(
        repeated.as_object_mut().unwrap().remove("import_summary"),
        Some(summary(0, 0, 3))
    );
    assert_eq!(repeated, view);

    // A missing row proves nothing. A specific removal report persists
    // separately from the observed versions, even after older snapshots.
    let mut omitted = export.clone();
    omitted["messages"] = json!([]);
    let (_, untouched) = other_api.post(route, save(&omitted, true)).await;
    assert!(untouched["entries"][0].get("source_removed").is_none());
    let mut reported = first_part.clone();
    reported["messages"][0]["wobbegongSourceRemoved"] = json!(true);
    let (code, observed) = other_api.post(route, save(&reported, true)).await;
    assert_eq!(code, 200);
    assert_eq!(observed["import_summary"]["new_removal_reports"], 1);
    assert_eq!(observed["import_summary"]["unchanged_messages"], 0);
    assert_eq!(observed["import_summary"]["new_versions"], 0);
    let (_, replay) = other_api.post(route, restore(&snapshot, true)).await;
    assert_eq!(replay["entries"][0]["source_removed"], true);
    let (_, repeats) = other_api.post(route, save(&reported, true)).await;
    assert!(
        repeats["import_summary"]
            .get("new_removal_reports")
            .is_none()
    );

    let first_file = files.path().join("part-one.json");
    let second_file = files.path().join("part-two.json");
    let mut first = first_part.clone();
    first["channel"]["id"] = json!("201");
    first["messages"][0]["content"] = json!("CLI split fixture earlier version");
    let mut second = first.clone();
    second["messages"][0]["content"] = json!("CLI split fixture later version");
    std::fs::write(&first_file, first.to_string()).unwrap();
    std::fs::write(&second_file, second.to_string()).unwrap();
    let import_dir = destination.path().to_owned();
    let imported_parts = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &import_dir,
            &[
                "archives",
                "import",
                first_file.to_str().unwrap(),
                second_file.to_str().unwrap(),
                "--consent",
            ],
        )
    })
    .await
    .unwrap();
    assert_eq!(imported_parts, summary(1, 1, 0));
    let (status, saved_parts) = other_api.get("/api/v1/archives/discord/100/201").await;
    assert_eq!(status, 200);
    assert_eq!(
        saved_parts["entries"][0]["text"],
        "CLI split fixture later version"
    );
    assert_eq!(
        saved_parts["entries"][0]["previous_versions"][0]["text"],
        "CLI split fixture earlier version"
    );

    let (_, results) = other_api.post(search, search_body(text)).await;
    assert_eq!(results["total"], 1);
    assert_eq!(results["hits"][0]["source_removed"], true);
    assert_eq!(results["hits"][0]["previous_version"], true);
    other.shutdown().await;

    let mut older = snapshot.clone();
    older["archive"]["channel"] = json!("older name");
    older["archive"]["entries"][0]["text"] = json!("A missing older version");
    let (status, mut merged) = api.post(route, restore(&older, true)).await;
    assert_eq!(status, 200);
    assert_eq!(merged["channel"], "reef");
    assert_eq!(merged["entries"][0]["text"], "Selected package message");
    assert_eq!(
        merged["entries"][0]["previous_versions"][2]["text"],
        "A missing older version"
    );
    assert_eq!(
        merged.as_object_mut().unwrap().remove("import_summary"),
        Some(summary(0, 1, 2))
    );
    assert_eq!(api.get(channel).await.1, merged);

    let archive_message = |id: u64| {
        json!({"id": id.to_string(), "timestamp": "2026-11-26T15:00:00Z",
            "author": {"name": "Harbor"}, "content": "Pagination fixture"})
    };
    let mut paged = export.clone();
    paged["messages"] = Value::Array((1000..=1050).map(archive_message).collect());
    assert_eq!(api.post(route, save(&paged, true)).await.0, 200);
    paged["channel"] = extra["channel"].clone();
    paged["messages"] = json!([archive_message(1001)]);
    assert_eq!(api.post(route, save(&paged, true)).await.0, 200);

    let (code, newest) = api
        .post(
            search,
            json!({"query": "pagination fixture", "author": "Harbor"}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(newest["total"], 52);
    assert_eq!(newest["hits"].as_array().unwrap().len(), 50);
    assert_eq!(newest["hits"][0]["message_id"], "1050");
    let cursor = &newest["next_cursor"];
    assert_eq!(
        cursor,
        &json!({"message_id": "1001", "guild_id": "100", "channel_id": "105"})
    );
    let cli_dir = tmp.path().to_owned();
    let request =
        json!({"exact_phrase": "pagination fixture", "author": "Harbor", "before": cursor})
            .to_string();
    let older = tokio::task::spawn_blocking(move || {
        let output = run_wbg_cli_with_stdin(
            env!("CARGO_BIN_EXE_wbg"),
            &cli_dir,
            &["archives", "search"],
            request.as_bytes(),
        );
        assert!(output.status.success());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(older["total"], 52);
    assert_eq!(older["hits"].as_array().unwrap().len(), 2);
    assert_eq!(older["hits"][0]["channel_id"], "101");
    assert_eq!(older["hits"][0]["message_id"], "1001");
    assert_eq!(older["hits"][1]["message_id"], "1000");
    assert!(older["next_cursor"].is_null());

    let erasure_path = format!("{channel}/messages/102/erase");
    assert_eq!(
        api.post(&erasure_path, json!({"authorized_to_erase": false}))
            .await
            .0,
        403
    );
    let cli_dir = tmp.path().to_owned();
    tokio::task::spawn_blocking(move || {
        let cli = env!("CARGO_BIN_EXE_wbg");
        let erase = [
            "archives",
            "erase-message",
            "100",
            "101",
            "102",
            "--consent",
        ];
        assert_eq!(run_wbg_cli(cli, &cli_dir, &erase), json!({"erased": true}));
    })
    .await
    .unwrap();
    assert_eq!(
        api.post(&erasure_path, json!({"authorized_to_erase": true}))
            .await,
        (200, json!({"erased": true}))
    );
    assert_eq!(api.post(open_message, message.clone()).await.0, 404);
    let (_, after_erasure) = api.get(channel).await;
    let entries = after_erasure["entries"].as_array().unwrap();
    assert!(entries.iter().any(|entry| entry["id"] == "103"));
    assert!(!entries.iter().any(|entry| entry["id"] == "102"));
    let (_, results) = api
        .post(search, search_body("A missing older version"))
        .await;
    assert_eq!(results["total"], 0);
    let reimports = [
        save_parts(&conflicting_part, true),
        save(&package, true),
        restore(&snapshot, true),
    ];
    for input in reimports {
        let (code, imported) = api.post(route, input).await;
        assert_eq!(code, 200);
        assert_eq!(imported["import_summary"]["erased_messages_skipped"], 1);
        assert!(
            !imported["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == "102")
        );
    }
    let mut hint = discrub["messages"][0].clone();
    hint["id"] = json!("102");
    let (code, imported) = api
        .post(
            &format!("{channel}/discrub"),
            json!({"messages": [hint], "authorized_to_retain": true}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(imported["import_summary"]["erased_messages_skipped"], 1);

    let cli_dir = tmp.path().to_owned();
    tokio::task::spawn_blocking(move || {
        let cli = env!("CARGO_BIN_EXE_wbg");
        let list = || run_wbg_cli(cli, &cli_dir, &["archives", "list"]);
        let before = list();
        let usage = &before["usage"];
        assert_eq!(usage["channels_used"], 2);
        assert_eq!(usage["channel_limit"], 32);
        assert_eq!(usage["quota_bytes"], 64 * 1024 * 1024);
        assert_eq!(
            run_wbg_cli_with_stdin(cli, &cli_dir, &["archives", "remove", "100", "101"], b"")
                .status
                .code(),
            Some(2)
        );
        assert_eq!(list(), before);
        let remove = ["archives", "remove", "100", "101", "--consent"];
        assert_eq!(
            run_wbg_cli(cli, &cli_dir, &remove),
            json!({"deleted": true})
        );
        let after = list();
        assert_eq!(after["usage"]["channels_used"], 1);
        assert!(after["usage"]["used_bytes"].as_u64().unwrap() > 0);
        assert!(after["usage"]["used_bytes"].as_u64() < usage["used_bytes"].as_u64());
        assert_eq!(after["channels"][0]["channel_id"], "105");
        assert_eq!(
            run_wbg_cli(cli, &cli_dir, &remove),
            json!({"deleted": false})
        );
    })
    .await
    .unwrap();
    assert_eq!(api.get(channel).await.0, 404);
    let (_, results) = api.post(search, search_body(text)).await;
    assert_eq!(results["total"], 1);
    assert_eq!(results["hits"][0]["channel_id"], "105");
    restarted.shutdown().await;

    let restored = DaemonHandle::spawn(fast_daemon_config(tmp.path(), false))
        .await
        .unwrap();
    let restored_api = IpcTestClient::from_handle(&restored);
    assert_eq!(
        restored_api
            .post(
                "/api/v1/account/unlock",
                json!({
                    "passphrase": account["passphrase"],
                })
            )
            .await
            .0,
        200
    );
    let (code, reimported) = restored_api.post(route, restore(&snapshot, true)).await;
    assert_eq!(code, 200);
    assert_eq!(reimported["import_summary"]["erased_messages_skipped"], 1);
    assert_eq!(restored_api.post(open_message, message).await.0, 404);
    restored.shutdown().await;
}

#[tokio::test]
async fn daemon_keeps_its_hop_key_when_startup_rejects_an_unsafe_copy() {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TempDir::new().unwrap();
    let config = || fast_daemon_config(dir.path(), true);
    let relay = DaemonHandle::spawn(config()).await.unwrap();
    let original_spec = relay.peer_spec();
    let (_, original_public_key) = original_spec.split_once('#').unwrap();
    relay.shutdown().await;

    // A separate media disk can disappear while the router key and role
    // remain valid. Never publish a replacement or compact the wrong store.
    let blocks = dir.path().join("blocks");
    let original_blocks = dir.path().join("parked-blocks");
    let store_marker = dir.path().join("router-blockstore.id");
    let original_store = fs::read(&store_marker).unwrap();
    assert_eq!(original_store.len(), 32);
    let db = BlockStore::open_default(&blocks).unwrap();
    db.set_relay_uploads_paused(true).unwrap();
    db.set_router_draining(true).unwrap();
    drop(db);
    let reject_store = || async {
        assert!(matches!(
            DaemonHandle::spawn(config()).await,
            Err(DaemonError::InvalidRouterStore)
        ));
        assert!(matches!(
            wbg_daemon::compact_media_store(dir.path()),
            Err(DaemonError::InvalidRouterStore)
        ));
        assert_eq!(fs::read(&store_marker).unwrap(), original_store);
    };
    fs::rename(&blocks, &original_blocks).unwrap();
    reject_store().await;
    assert!(!blocks.exists());
    fs::create_dir(&blocks).unwrap();
    reject_store().await;
    assert!(fs::read_dir(&blocks).unwrap().next().is_none());
    // Even another valid database created for this public key has a
    // different store ID. A substituted disk cannot reset a drain.
    let public = config().existing_hop_public_key().unwrap().unwrap();
    let (wrong, _) = BlockStore::open_router(&blocks, 4096, 512, &public, None, true).unwrap();
    drop(wrong);
    let wrong_path = blocks.join(wbg_vault::blockstore::BLOCKS_DB_FILENAME);
    let wrong_bytes = fs::read(&wrong_path).unwrap();
    reject_store().await;
    assert!(fs::read(&wrong_path).unwrap() == wrong_bytes);
    fs::rename(&blocks, dir.path().join("substitute")).unwrap();
    fs::rename(&original_blocks, &blocks).unwrap();
    wbg_daemon::compact_media_store(dir.path()).unwrap();
    // Recover a committed binding after interruption before marker creation.
    fs::remove_file(&store_marker).unwrap();
    let restored = DaemonHandle::spawn(config()).await.unwrap();
    assert!(restored.overlay().router_draining());
    assert_eq!(fs::read(&store_marker).unwrap(), original_store);
    let api = IpcTestClient::from_handle(&restored);
    assert_eq!(
        api.get("/api/v1/status").await.1["media_storage"]["relay_uploads_paused"],
        true
    );
    restored.shutdown().await;

    let assert_rejected = || async {
        assert!(matches!(
            DaemonHandle::spawn(config()).await,
            Err(DaemonError::InvalidHopKey)
        ));
    };
    let path = dir.path().join(HOP_KEY_FILENAME);
    let original = dir.path().join("parked-hop-key");
    let marker = dir.path().join("router-identity.pub");
    assert_eq!(fs::read(&marker).unwrap(), public);
    fs::rename(&path, &original).unwrap();
    assert_rejected().await;
    assert!(!path.exists());
    let replacement = HopKeyPair::generate().unwrap();
    fs::write(&path, replacement.secret_bytes()).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_rejected().await;
    assert!(config().existing_hop_public_key().is_err());
    assert_eq!(fs::read(&marker).unwrap(), public);
    fs::remove_file(&path).unwrap();
    // Older backups may predate both markers. Leftover stores alone must
    // never authorize replacing a missing identity.
    fs::remove_file(&marker).unwrap();
    assert_rejected().await;
    fs::remove_file(dir.path().join("profile-role")).unwrap();
    assert_rejected().await;
    assert!(!path.exists() && !marker.exists());
    fs::write(&path, b"truncated").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_rejected().await;
    assert_eq!(fs::read(&path).unwrap(), b"truncated");
    fs::remove_file(&path).unwrap();

    #[cfg(unix)]
    {
        symlink(&original, &path).unwrap();
        assert_rejected().await;
        assert_eq!(fs::read_link(&path).unwrap(), original);
        fs::remove_file(&path).unwrap();
        fs::hard_link(&original, &path).unwrap();
        assert_rejected().await;
        assert_eq!(fs::metadata(&path).unwrap().len(), 32);
        fs::remove_file(&path).unwrap();
    }

    fs::rename(&original, &path).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_rejected().await;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let restarted = DaemonHandle::spawn(config()).await.unwrap();
    assert_eq!(fs::read(&marker).unwrap(), public);
    assert_eq!(
        restarted.peer_spec().split_once('#').unwrap().1,
        original_public_key
    );
    restarted.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ipc_security_gates_and_vault_restart_lock() {
    let tmp = TempDir::new().unwrap();

    // Refuse non-127.0.0.1 IPC bind addresses (`0.0.0.0`, `127.0.0.2`, `[::1]`).
    for forbidden in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    ] {
        let mut bad_cfg = DaemonConfig::new(tmp.path().join("bad"));
        bad_cfg.ipc_addr = forbidden;
        let err = DaemonHandle::spawn(bad_cfg).await.unwrap_err();
        assert!(matches!(err, DaemonError::NonLoopbackIpcBind));
    }

    let node_dir = tmp.path().join("alice");
    std::fs::create_dir(&node_dir).unwrap();
    let leftover = node_dir.join(format!(".daemon-ipc.json.tmp.{}", std::process::id()));
    std::fs::write(&leftover, b"Unrelated staging data").unwrap();
    let daemon = DaemonHandle::spawn(fast_daemon_config(&node_dir, false))
        .await
        .unwrap();

    // Verify `daemon-ipc.json` mode `0600` on Unix and valid loopback metadata.
    let ipc_disk = read_daemon_ipc_file(&node_dir).unwrap();
    assert_eq!(ipc_disk.api_url, daemon.api_url());
    assert!(ipc_disk.capability == daemon.capability());
    assert_eq!(std::fs::read(&leftover).unwrap(), b"Unrelated staging data");
    let competing_config = fast_daemon_config(&node_dir.join("."), false);
    let conflict = DaemonHandle::spawn(competing_config).await.unwrap_err();
    assert!(matches!(conflict, DaemonError::DataDirInUse));
    let ipc_after_conflict = read_daemon_ipc_file(&node_dir).unwrap();
    assert!(ipc_after_conflict.api_url == ipc_disk.api_url);
    assert!(ipc_after_conflict.capability == ipc_disk.capability);
    #[cfg(unix)]
    {
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mode = std::fs::metadata(daemon.ipc_file_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "daemon-ipc.json must be 0600");

        let vault_alias = tmp.path().join("vault alias");
        symlink(&node_dir, &vault_alias).unwrap();
        assert!(matches!(
            DaemonHandle::spawn(fast_daemon_config(&vault_alias, false)).await,
            Err(DaemonError::DataDirInUse)
        ));
        assert!(matches!(
            wbg_daemon::compact_media_store(&vault_alias),
            Err(DaemonError::DataDirInUse)
        ));

        let other_file = tmp.path().join("unrelated file");
        fs::write(&other_file, b"Unrelated data").unwrap();
        fs::set_permissions(&other_file, fs::Permissions::from_mode(0o600)).unwrap();
        let linked_vault = tmp.path().join("linked lock");
        let hardlinked_vault = tmp.path().join("hard-linked lock");
        let shared_vault = tmp.path().join("shared lock");
        let vaults = [&linked_vault, &hardlinked_vault, &shared_vault];
        for vault in vaults {
            fs::create_dir(vault).unwrap();
        }
        symlink(&other_file, linked_vault.join("daemon.lock")).unwrap();
        fs::hard_link(&other_file, hardlinked_vault.join("daemon.lock")).unwrap();
        let shared_lock = shared_vault.join("daemon.lock");
        fs::write(&shared_lock, b"").unwrap();
        fs::set_permissions(&shared_lock, fs::Permissions::from_mode(0o644)).unwrap();
        for vault in vaults {
            assert!(matches!(
                DaemonHandle::spawn(fast_daemon_config(vault, false)).await,
                Err(DaemonError::InvalidVaultLock)
            ));
            assert!(matches!(
                wbg_daemon::compact_media_store(vault),
                Err(DaemonError::InvalidVaultLock)
            ));
            assert!(!vault.join("daemon-ipc.json").exists());
            assert!(!vault.join("blocks").exists());
        }
        assert_eq!(fs::read(other_file).unwrap(), b"Unrelated data");

        let private_dir = tmp.path().join("control-file-check");
        let descriptor =
            wbg_daemon::write_daemon_ipc_file(&private_dir, daemon.ipc_info()).unwrap();
        let dir_link = tmp.path().join("link to vault directory");
        symlink(&private_dir, &dir_link).unwrap();
        assert!(read_daemon_ipc_file(&dir_link).is_ok());
        fs::set_permissions(&descriptor, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_daemon_ipc_file(&private_dir).is_err());
        fs::set_permissions(&descriptor, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = tmp.path().join("descriptor copy name");
        fs::hard_link(&descriptor, &alias).unwrap();
        assert!(read_daemon_ipc_file(&private_dir).is_err());
        fs::remove_file(&alias).unwrap();
        fs::rename(&descriptor, &alias).unwrap();
        symlink(&alias, &descriptor).unwrap();
        assert!(read_daemon_ipc_file(&private_dir).is_err());
        fs::remove_file(&descriptor).unwrap();
        fs::rename(&alias, &descriptor).unwrap();

        let mut padded = fs::read(&descriptor).unwrap();
        padded.resize(4096, b' ');
        fs::write(&descriptor, &padded).unwrap();
        assert!(read_daemon_ipc_file(&private_dir).is_ok());
        padded.push(b' ');
        fs::write(&descriptor, &padded).unwrap();
        assert!(read_daemon_ipc_file(&private_dir).is_err());
    }

    let client = IpcTestClient::from_handle(&daemon);

    // Missing capability -> 401.
    let (code_no_cap, body_no_cap) = client
        .raw_request("GET", "/api/v1/status", None, None)
        .await;
    assert_eq!(code_no_cap, 401);
    assert_eq!(body_no_cap["error"], "unauthorized");

    // Wrong capability -> 401.
    let wrong_cap = "f".repeat(64);
    let (code_bad_cap, _) = client
        .raw_request("GET", "/api/v1/status", Some(&wrong_cap), None)
        .await;
    assert_eq!(code_bad_cap, 401);

    // Query string (`?` or `%3f`) EVEN WITH valid capability -> 401!
    for bad_target in ["/api/v1/status?leak=secret", "/api/v1/status%3Fleak=secret"] {
        let (q_code, q_body) = client
            .raw_request("GET", bad_target, Some(daemon.capability()), None)
            .await;
        assert_eq!(q_code, 401);
        assert_eq!(q_body["error"], "unauthorized");
    }

    // Status works before vault creation (`unlocked: false, account: null`).
    let (st_code, st_val) = client.get("/api/v1/status").await;
    assert_eq!(st_code, 200);
    assert_eq!(st_val["unlocked"], false);
    assert!(st_val["account"].is_null());

    for path in [
        "/api/v1/backup/export",
        "/api/v1/backup/restore",
        "/api/v1/media/youtube/check",
    ] {
        let (status, body) = client.post(path, json!({})).await;
        assert_eq!(status, 404);
        assert_eq!(body["error"], "not_found");
    }
    assert!(!VaultDb::exists(&node_dir));

    // Link previews require both per-request consent and the unlocked vault.
    let (unf_no_consent, unf_err) = client
        .post(
            "/api/v1/embeds/unfurl",
            json!({ "url": "http://127.0.0.1:9/internal", "user_consented": false }),
        )
        .await;
    assert_eq!(unf_no_consent, 403);
    assert_eq!(unf_err["error"], "explicit_user_consent_required");
    let public_preview = json!({
        "url": "http://example.com/articles/wobbegong", "user_consented": true,
    });
    assert_eq!(
        client
            .post("/api/v1/embeds/unfurl", public_preview.clone())
            .await,
        (403, json!({"error": "vault_locked"}))
    );
    let (no_search_consent, _) = client
        .post(
            "/api/v1/media/commons/search",
            json!({"query": "rotation", "user_consented": false}),
        )
        .await;
    assert_eq!(no_search_consent, 403);
    let (no_download_consent, _) = client.post(
        "/api/v1/media/commons/acquire",
        json!({"contact_id": "unused", "page_id": 1, "revision": "0".repeat(40), "user_consented": false}),
    ).await;
    assert_eq!(no_download_consent, 403);
    for (endpoint, request) in [
        (
            "video/search",
            json!({"query": "rotation", "user_consented": false}),
        ),
        (
            "preview",
            json!({"contact_id": "unused", "url": "https://commons.wikimedia.org/wiki/File:Fixture.gif", "user_consented": false}),
        ),
        (
            "video/preview",
            json!({"contact_id": "unused", "url": "https://commons.wikimedia.org/wiki/File:Fixture.webm", "user_consented": false}),
        ),
        (
            "video/acquire",
            json!({"contact_id": "unused", "page_id": 1, "revision": "0".repeat(40), "user_consented": false}),
        ),
        (
            "png/preview",
            json!({"contact_id": "unused", "url": "https://commons.wikimedia.org/wiki/File:Fixture.png", "user_consented": false}),
        ),
        (
            "jpeg/acquire",
            json!({"contact_id": "unused", "page_id": 1, "revision": "0".repeat(40), "user_consented": false}),
        ),
    ] {
        let (status, error) = client
            .post(&format!("/api/v1/media/commons/{endpoint}"), request)
            .await;
        assert_eq!(status, 403);
        assert_eq!(error["error"], "explicit_user_consent_required");
    }

    let password = "correct-horse-battery-staple";
    let (cr_code, cr_val) = client
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Alice", "passphrase": password }),
        )
        .await;
    assert_eq!(cr_code, 200);
    let alice_id = cr_val["account_id"].as_str().unwrap().to_string();
    assert!(alice_id.starts_with("WBG0:"));

    let (unf_youtube, unf_error) = client
        .post(
            "/api/v1/embeds/unfurl",
            json!({"url": "https://www.youtube.com/watch?v=Fixture_001", "user_consented": true}),
        )
        .await;
    assert_eq!(unf_youtube, 403);
    assert_eq!(unf_error["error"], "forbidden");
    for ssrf_url in [
        "http://127.0.0.1:8080/admin",
        "http://localhost/secret",
        "http://169.254.169.254/latest/meta-data",
        "http://10.1.2.3/private",
        "ftp://93.184.216.34/file",
    ] {
        let (ssrf_code, _) = client
            .post(
                "/api/v1/embeds/unfurl",
                json!({ "url": ssrf_url, "user_consented": true }),
            )
            .await;
        assert_eq!(ssrf_code, 400, "SSRF URL must be blocked: {ssrf_url}");
    }

    // A consented HTTP link gets a local preview without requesting the page.
    let (unf_ok, unf_val) = client
        .post("/api/v1/embeds/unfurl", public_preview.clone())
        .await;
    assert_eq!(unf_ok, 200);
    assert_eq!(
        unf_val["embed"]["url"],
        "http://example.com/articles/wobbegong"
    );
    assert_eq!(
        unf_val["embed"]["description"],
        "HTTP link. Preview generated locally."
    );
    assert!(!unf_val["embed"]["title"].as_str().unwrap().is_empty());

    // A connection that has not finished sending headers must not hold up restart.
    let mut unfinished = TcpStream::connect(daemon.ipc_addr()).await.unwrap();
    unfinished
        .write_all(b"GET /api/v1/status HTTP/1.1\r\n")
        .await
        .unwrap();
    assert_eq!(client.get("/api/v1/status").await.0, 200);

    // Shut down daemon -> `daemon-ipc.json` removed; restart on same `data_dir` -> starts LOCKED!
    let ipc_path = daemon.ipc_file_path().to_path_buf();
    daemon.shutdown().await;
    assert!(!ipc_path.exists());
    assert!(VaultDb::exists(&node_dir));

    let restarted = DaemonHandle::spawn(fast_daemon_config(&node_dir, false))
        .await
        .unwrap();
    let client2 = IpcTestClient::from_handle(&restarted);

    let (_, st2) = client2.get("/api/v1/status").await;
    assert_eq!(st2["unlocked"], false);
    assert!(st2["account"].is_null());
    assert_eq!(
        client2.post("/api/v1/embeds/unfurl", public_preview).await,
        (403, json!({"error": "vault_locked"}))
    );

    // Locked vault rejects contacts query (`403`) and wrong passphrase (`403`).
    let (locked_code, _) = client2.get("/api/v1/contacts").await;
    assert_eq!(locked_code, 403);
    let (locked_search, _) = client2
        .post(
            "/api/v1/media/commons/search",
            json!({"query": "rotation", "user_consented": true}),
        )
        .await;
    assert_eq!(locked_search, 403);
    let (locked_video_search, error) = client2
        .post(
            "/api/v1/media/commons/video/search",
            json!({"query": "rotation", "user_consented": true}),
        )
        .await;
    assert_eq!(locked_video_search, 403);
    assert_eq!(error["error"], "vault_locked");
    let (status, error) = client2
        .post(
            "/api/v1/media/commons/preview",
            json!({"contact_id": "unused", "url": "https://commons.wikimedia.org/wiki/File:Fixture.gif", "user_consented": true}),
        )
        .await;
    assert_eq!(status, 403);
    assert_eq!(error["error"], "vault_locked");
    let (bad_pw_code, _) = client2
        .post(
            "/api/v1/account/unlock",
            json!({ "passphrase": "wrong-pw" }),
        )
        .await;
    assert_eq!(bad_pw_code, 403);

    // Unlock with right passphrase -> restores exact identity.
    let (unlock_status, unlocked_resp) = client2
        .post("/api/v1/account/unlock", json!({ "passphrase": password }))
        .await;
    assert_eq!(unlock_status, 200);
    assert_eq!(unlocked_resp["account_id"], alice_id);
    assert_eq!(unlocked_resp["alias"], "Alice");

    restarted.shutdown().await;

    // A valid database and passphrase must not activate a different identity.
    {
        let vault = VaultDb::open_existing(&node_dir, password.as_bytes()).unwrap();
        let mut local = vault.get_local_account().unwrap().unwrap();
        local.account_id = wbg_crypto::AccountId([17; 32]).to_wbg0_string();
        vault.put_local_account(&local).unwrap();
    }
    let mismatched = DaemonHandle::spawn(fast_daemon_config(&node_dir, false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&mismatched);
    let (code, error) = api
        .post("/api/v1/account/unlock", json!({"passphrase": password}))
        .await;
    assert_eq!(code, 422);
    assert_eq!(error, json!({"error": "invalid_vault"}));
    let (_, status) = api.get("/api/v1/status").await;
    assert_eq!(status["unlocked"], false);
    assert!(status["account"].is_null());
    mismatched.shutdown().await;
}

#[tokio::test]
async fn withdrawn_invite_stays_revoked_after_issuer_restart() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let issuer_dir = tmp.path().join("issuer");
    let issuer = DaemonHandle::spawn(fast_daemon_config(&issuer_dir, false))
        .await
        .unwrap();
    let recipient = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("recipient"), false))
        .await
        .unwrap();
    let issuer_api = IpcTestClient::from_handle(&issuer);
    let recipient_api = IpcTestClient::from_handle(&recipient);
    let passphrase = json!({ "passphrase": "test-invite-passphrase" });
    let limits = "/api/v1/account/request-limits";
    assert_eq!(issuer_api.get(limits).await.0, 403);
    let relay_connection = json!({ "addr": relay.peer_spec(), "relay": true });
    for (api, alias) in [(&issuer_api, "Issuer"), (&recipient_api, "Recipient")] {
        let mut account = passphrase.clone();
        account["alias"] = json!(alias);
        assert_eq!(api.post("/api/v1/account/create", account).await.0, 200);
        assert_eq!(
            api.get(limits).await.1,
            json!({"hourly":10,"daily":50,"blocked_senders":[]})
        );
        assert_eq!(
            api.post(limits, json!({"hourly":1,"daily":1001})).await.0,
            400
        );
        assert_eq!(api.post(limits, json!({"hourly":0,"daily":0})).await.0, 200);
        assert_eq!(
            api.post("/api/v1/peers/connect", relay_connection.clone())
                .await
                .0,
            200
        );
    }

    let (status, withdrawn) = issuer_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(status, 200);
    let (status, retained) = issuer_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(status, 200);
    let summary = |invite: &Value| json!({ "invite_id": invite["invite_id"], "expires_at_ms": invite["expires_at_ms"] });
    let (status, all) = issuer_api.get("/api/v1/invites").await;
    assert_eq!(status, 200);
    let all = all["invites"].as_array().unwrap();
    assert_eq!(all.len(), 2);
    assert!(all.contains(&summary(&withdrawn)));
    assert!(all.contains(&summary(&retained)));

    let revoke_request = json!({ "invite_id": withdrawn["invite_id"] });
    assert_eq!(
        issuer_api
            .post("/api/v1/invites/revoke", revoke_request.clone())
            .await
            .0,
        200
    );
    issuer.shutdown().await;

    // The signed notice is available through the relay while the issuer is down.
    let (status, rejected) = recipient_api
        .post(
            "/api/v1/invites/accept",
            json!({ "invite_code": withdrawn["invite_code"] }),
        )
        .await;
    assert_eq!(status, 410, "{rejected}");
    assert_eq!(rejected["error"], "invite_revoked");
    assert_eq!(
        recipient_api.get("/api/v1/contacts").await.1["contacts"],
        json!([])
    );

    wbg_daemon::config::write_atomic_0600(
        &issuer_dir.join("network-preferences.json"),
        br#"{"mode":"relay_only","strict":false}"#,
    )
    .unwrap();
    let issuer = DaemonHandle::spawn(fast_daemon_config(&issuer_dir, false))
        .await
        .unwrap();
    let issuer_api = IpcTestClient::from_handle(&issuer);
    assert_eq!(issuer_api.get("/api/v1/invites").await.0, 403);
    assert_eq!(
        issuer_api
            .post("/api/v1/account/unlock", passphrase)
            .await
            .0,
        200
    );
    assert_eq!(
        issuer_api.get("/api/v1/invites").await.1["invites"],
        json!([summary(&retained)])
    );
    assert_eq!(issuer_api.get(limits).await.1["hourly"], 0);
    assert_eq!(
        issuer_api
            .post("/api/v1/invites/revoke", revoke_request)
            .await
            .0,
        404
    );
    assert_eq!(
        issuer_api
            .post("/api/v1/peers/connect", relay_connection)
            .await
            .0,
        200
    );
    // A new router never received the old offers. Reconnect must send it
    // the exact withdrawal and no descriptor or payload for the active offer.
    let fresh = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("fresh"), true))
        .await
        .unwrap();
    let (status, _) = issuer_api
        .post(
            "/api/v1/peers/connect",
            json!({"addr":fresh.peer_spec(),"relay":true}),
        )
        .await;
    assert_eq!(status, 200);
    let fetch = |invite: &Value| AppCall::DhtGet {
        record_id: hex::decode(invite["invite_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        subkey: wbg_dht::INVITE_OFFER_SUBKEY,
    };
    let original = issuer
        .overlay()
        .call_direct(&relay.overlay().local_route_hop(), fetch(&withdrawn))
        .await
        .unwrap();
    assert!(matches!(
        original,
        AppReply::DhtGetResult {
            signed_subkey_cbor: Some(_),
            ..
        }
    ));
    let hop = fresh.overlay().local_route_hop();
    assert_eq!(
        issuer
            .overlay()
            .call_direct(&hop, fetch(&withdrawn))
            .await
            .unwrap(),
        original
    );
    assert!(matches!(
        issuer
            .overlay()
            .call_direct(&hop, fetch(&retained))
            .await
            .unwrap(),
        AppReply::DhtGetResult {
            signed_subkey_cbor: None,
            descriptor_cbor: None,
            ..
        }
    ));
    fresh.shutdown().await;

    // Explicit blocks take precedence. Rejecting a blocked offer must
    // not burn its one-use response or consume the recipient's prekey.
    let issuer_id = issuer_api.get("/api/v1/status").await.1["account"]["account_id"].clone();
    assert!(issuer_id.is_string());
    assert_eq!(
        recipient_api
            .post(limits, json!({"block_account":issuer_id}))
            .await
            .0,
        200
    );
    let (refused, reason) = recipient_api
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code":retained["invite_code"]}),
        )
        .await;
    assert_eq!(refused, 403);
    assert_eq!(reason["error"], "request_sender_blocked");
    assert_eq!(
        recipient_api.get("/api/v1/contacts").await.1["contacts"],
        json!([])
    );
    assert_eq!(
        recipient_api
            .post(limits, json!({"unblock_account":issuer_id}))
            .await
            .0,
        200
    );
    // Both accounts are invitation-only. The personal offer is still valid.
    let (status, outcome) = recipient_api
        .post(
            "/api/v1/invites/accept",
            json!({ "invite_code": retained["invite_code"] }),
        )
        .await;
    assert_eq!(status, 200, "{outcome}");
    wait_until(Duration::from_secs(3), || async {
        let (_, contacts) = issuer_api.get("/api/v1/contacts").await;
        contacts["contacts"]
            .as_array()
            .is_some_and(|contacts| contacts.len() == 1)
    })
    .await;

    issuer.shutdown().await;
    recipient.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test]
async fn direct_voice_needs_both_parties_and_camera_needs_verification() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let alice = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("alice"), false))
        .await
        .unwrap();
    let bob = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("bob"), false))
        .await
        .unwrap();
    let alice_api = IpcTestClient::from_handle(&alice);
    let bob_api = IpcTestClient::from_handle(&bob);
    let mut alice_events = alice_api.subscribe_ndjson().await;
    let mut bob_events = bob_api.subscribe_ndjson().await;
    for (api, alias) in [(&alice_api, "Alice"), (&bob_api, "Bob")] {
        assert_eq!(
            api.post(
                "/api/v1/server/select",
                json!({"domain": relay.peer_spec()})
            )
            .await
            .0,
            200
        );
        assert_eq!(
            api.post(
                "/api/v1/account/create",
                json!({
                    "alias": alias, "passphrase": "direct-camera-fixture",
                })
            )
            .await
            .0,
            200
        );
    }
    let (_, invite) = alice_api.post("/api/v1/invites/create", json!({})).await;
    let (status, peer) = bob_api
        .post(
            "/api/v1/invites/accept",
            json!({"invite_code": invite["invite_code"]}),
        )
        .await;
    assert_eq!(status, 200);
    let accepted = recv_matching_event(&mut alice_events, Duration::from_secs(5), |event| {
        event["event"] == "contact_updated"
    })
    .await;
    let bob_id = accepted["data"]["contact"]["contact_id"].as_str().unwrap();
    let alice_id = peer["contact_id"].as_str().unwrap();
    let alice_room = format!("dm-{bob_id}");
    let bob_room = format!("dm-{alice_id}");
    let policy = "/api/v1/account/verification-policy";
    let messages = format!("/api/v1/dms/{}/send", pct_seg(bob_id));
    assert_eq!(
        alice_api
            .post(policy, json!({"require_verified_contacts":true}))
            .await
            .0,
        200
    );
    assert_eq!(
        alice_api.get("/api/v1/status").await.1["require_verified_contacts"],
        true
    );
    assert_eq!(
        alice_api
            .post(&messages, json!({"body":"must not be sent"}))
            .await
            .0,
        403
    );
    let (status, upload) = alice_api
        .post(
            "/api/v1/media/upload",
            json!({"filename":"private.bin","mime":"application/octet-stream","data_b64":"AA=="}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        alice_api
            .post(
                &messages,
                json!({"body":"", "attachments":[upload["attachment"]]})
            )
            .await
            .0,
        403
    );
    assert_eq!(
        alice_api
            .post("/api/v1/calls/join", json!({"room_id": alice_room}))
            .await
            .0,
        403
    );
    assert_eq!(
        alice_api
            .post(policy, json!({"require_verified_contacts":false}))
            .await
            .0,
        200
    );
    assert_eq!(
        alice_api.get("/api/v1/status").await.1["dm_calls_enabled"],
        true
    );
    let pcm = STANDARD.encode(b"WBGPCM1\xe0\x2e\x02\xff\x80\x00");
    let audio = |room: &str| json!({"room_id": room, "kind": "audio", "data_b64": pcm});
    let frame = |data: &str| json!({"room_id": alice_room, "kind": "camera", "data_b64": data});
    let picture = CAMERA_FIXTURE_JPEG;
    let call = "/api/v1/calls/frame";
    assert_eq!(
        alice_api
            .post("/api/v1/calls/join", json!({"room_id": alice_room}))
            .await
            .0,
        200
    );
    recv_matching_event(&mut bob_events, Duration::from_secs(5), |event| {
        event["event"] == "call_state"
            && event["data"]["room_id"] == bob_room
            && event["data"]["participants"] == json!([alice_id])
    })
    .await;
    assert_eq!(alice_api.post(call, audio(&alice_room)).await.0, 403);
    assert_eq!(alice_api.post(call, frame(picture)).await.0, 403);
    let answer = json!({"room_id": bob_room, "answer_only": true});
    assert_eq!(
        bob_api.post("/api/v1/calls/join", answer.clone()).await.0,
        200
    );
    recv_matching_event(&mut alice_events, Duration::from_secs(5), |event| {
        event["event"] == "call_state"
            && event["data"]["participants"]
                .as_array()
                .is_some_and(|participants| participants.contains(&json!(bob_id)))
    })
    .await;
    assert_eq!(alice_api.post(call, frame(picture)).await.0, 403);
    for (sender, receiver, room, peer_room, sender_id) in [
        (
            &alice_api,
            &mut bob_events,
            &alice_room,
            &bob_room,
            alice_id,
        ),
        (&bob_api, &mut alice_events, &bob_room, &alice_room, bob_id),
    ] {
        let packet = audio(room);
        assert_eq!(sender.post(call, packet.clone()).await.0, 200);
        let heard = recv_matching_event(receiver, Duration::from_secs(5), |event| {
            event["event"] == "call_frame" && event["data"]["kind"] == "audio"
        })
        .await;
        assert_eq!(heard["data"]["sender_id"], sender_id);
        assert_eq!(heard["data"]["room_id"], *peer_room);
        assert_eq!(heard["data"]["data_b64"], packet["data_b64"]);
    }
    for (api, id) in [(&alice_api, bob_id), (&bob_api, alice_id)] {
        assert_eq!(
            api.post(
                "/api/v1/contacts/verify",
                json!({
                    "contact_id": id, "safety_code": peer["safety_code"],
                })
            )
            .await
            .0,
            200
        );
    }
    assert_eq!(alice_api.post(call, frame("AAAA")).await.0, 400);
    assert_eq!(alice_api.post(call, frame(picture)).await.0, 200);
    let received = recv_matching_event(&mut bob_events, Duration::from_secs(5), |event| {
        event["event"] == "call_frame" && event["data"]["kind"] == "camera"
    })
    .await;
    assert_eq!(received["data"]["data_b64"], picture);
    assert_eq!(received["data"]["sender_id"], alice_id);
    assert_eq!(received["data"]["room_id"], bob_room);
    let (status, report) = alice_api.post(call, frame("")).await;
    assert_eq!(status, 200);
    assert_eq!(
        report["camera_stop"],
        json!({"recipient_count": 1, "submitted_routes": 1})
    );
    assert!(report.get("screen_stop").is_none());
    let stopped = recv_matching_event(&mut bob_events, Duration::from_secs(5), |event| {
        event["event"] == "call_frame" && event["data"]["kind"] == "camera"
    })
    .await;
    assert_eq!(stopped["data"]["data_b64"], "");
    assert!(stopped["data"]["seq"].as_u64() > received["data"]["seq"].as_u64());
    assert_eq!(
        bob_api
            .post("/api/v1/calls/leave", json!({"room_id": bob_room}))
            .await
            .0,
        200
    );
    recv_matching_event(&mut alice_events, Duration::from_secs(5), |event| {
        event["event"] == "call_state" && event["data"]["participants"] == json!([])
    })
    .await;
    assert_eq!(alice_api.post(call, audio(&alice_room)).await.0, 403);
    assert_eq!(bob_api.post(call, audio(&bob_room)).await.0, 403);
    assert_eq!(alice_api.post(call, frame(picture)).await.0, 403);
    assert_eq!(
        bob_api
            .post(
                call,
                json!({
                    "room_id": bob_room, "kind": "screen", "data_b64": picture,
                })
            )
            .await
            .0,
        403
    );
    // Declining an incoming call uses leave before the recipient has joined.
    let room = json!({"room_id": alice_room});
    assert_eq!(alice_api.post("/api/v1/calls/join", room).await.0, 200);
    recv_matching_event(&mut bob_events, Duration::from_secs(5), |event| {
        event["event"] == "call_state" && event["data"]["participants"] == json!([alice_id])
    })
    .await;
    let room = json!({"room_id": bob_room});
    assert_eq!(bob_api.post("/api/v1/calls/leave", room).await.0, 200);
    recv_matching_event(&mut alice_events, Duration::from_secs(5), |event| {
        event["event"] == "call_state" && event["data"]["participants"] == json!([])
    })
    .await;
    assert_eq!(alice_api.post(call, audio(&alice_room)).await.0, 403);
    // A stale Answer action must not call back after the offer is gone.
    assert_eq!(bob_api.post("/api/v1/calls/join", answer).await.0, 409);
}

#[tokio::test]
async fn search_saved_dms_reopens_history_and_excludes_deleted_text() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let sender_config = fast_daemon_config(&tmp.path().join("sender"), false);
    let sender = DaemonHandle::spawn(sender_config.clone()).await.unwrap();
    let receiver = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("receiver"), false))
        .await
        .unwrap();
    let sender_api = IpcTestClient::from_handle(&sender);
    let receiver_api = IpcTestClient::from_handle(&receiver);
    let passphrase = "test-search-passphrase";
    for (api, alias) in [(&sender_api, "Sender"), (&receiver_api, "Receiver")] {
        assert_eq!(
            api.post(
                "/api/v1/account/create",
                json!({ "alias": alias, "passphrase": passphrase })
            )
            .await
            .0,
            200
        );
        assert_eq!(
            api.post(
                "/api/v1/peers/connect",
                json!({ "addr": relay.peer_spec(), "relay": true })
            )
            .await
            .0,
            200
        );
    }
    let (status, invite) = receiver_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(status, 200);
    let (status, contact) = sender_api
        .post(
            "/api/v1/invites/accept",
            json!({ "invite_code": invite["invite_code"] }),
        )
        .await;
    assert_eq!(status, 200);
    let contact_id = contact["contact_id"].as_str().unwrap();
    let send = format!("/api/v1/dms/{}/send", pct_seg(contact_id));
    let (status, kept) = sender_api
        .post(&send, json!({ "body": "Meet at the Café tomorrow" }))
        .await;
    assert_eq!(status, 200);
    let (status, removed) = sender_api
        .post(&send, json!({ "body": "Old Café plan" }))
        .await;
    assert_eq!(status, 200);
    let removed_id = removed["message"]["message_id"].as_str().unwrap();
    assert_eq!(
        sender_api
            .post(
                &format!("/api/v1/messages/{}/delete", pct_seg(removed_id)),
                json!({})
            )
            .await
            .0,
        200
    );
    let kept_id = kept["message"]["message_id"].as_str().unwrap();
    let local = format!("/api/v1/messages/{}/delete-for-me", pct_seg(kept_id));
    assert_eq!(sender_api.get(&local).await.0, 403);
    wait_until(Duration::from_secs(4), || async {
        receiver_api.get(&local).await.0 == 200
    })
    .await;
    let (_, review) = receiver_api.get(&local).await;
    assert_eq!(review["account_id"], contact_id);
    assert_eq!(review["contact_id"], kept["message"]["sender_id"]);
    assert_eq!(review["message_id"], kept_id);
    assert_eq!(review.as_object().unwrap().len(), 5);
    assert!(review.get("body").is_none());
    let mut request = json!({"confirm": false, "review": review});
    assert_eq!(receiver_api.post(&local, request.clone()).await.0, 403);
    request["confirm"] = json!(true);
    for field in [
        "account_id",
        "contact_id",
        "message_id",
        "created_at_ms",
        "edited_at_ms",
    ] {
        let mut stale = request.clone();
        stale["review"][field] = json!(1);
        assert_eq!(receiver_api.post(&local, stale).await.0, 409);
    }
    assert_eq!(
        receiver_api
            .post(
                &format!("/api/v1/messages/{}/delete", pct_seg(kept_id)),
                json!({})
            )
            .await
            .0,
        403
    );
    assert_eq!(
        receiver_api.post(&local, request.clone()).await,
        (
            200,
            json!({"deleted":true, "message_id":kept_id, "local_only":true})
        )
    );
    assert_eq!(receiver_api.post(&local, request).await.0, 404);
    assert_eq!(
        receiver_api
            .post("/api/v1/dms/search", json!({"query":"tomorrow"}))
            .await
            .1["matches"],
        json!([])
    );
    sender.shutdown().await;
    receiver.shutdown().await;

    let receiver = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("receiver"), false))
        .await
        .unwrap();
    let receiver_api = IpcTestClient::from_handle(&receiver);
    assert_eq!(receiver_api.get(&local).await.0, 403);
    assert_eq!(
        receiver_api
            .post("/api/v1/account/unlock", json!({"passphrase":passphrase}))
            .await
            .0,
        200
    );
    let history = format!(
        "/api/v1/dms/{}/messages",
        pct_seg(review["contact_id"].as_str().unwrap())
    );
    let (_, saved) = receiver_api.get(&history).await;
    let stub = saved["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["message_id"] == kept_id)
        .unwrap();
    assert_eq!(stub["deleted"], true);
    assert_eq!(stub["body"], "");
    assert_eq!(stub["attachments"], json!([]));
    assert_eq!(
        receiver_api
            .post("/api/v1/dms/search", json!({"query":"tomorrow"}))
            .await
            .1["matches"],
        json!([])
    );

    let second_contact = wbg_crypto::encode_wbg0_string(&[9; 32]);
    {
        let vault = VaultDb::open(&sender_config.data_dir, passphrase.as_bytes()).unwrap();
        let mut newer = vault.get_message(kept_id).unwrap().unwrap();
        newer.body = "Different topic".into();
        // Put the newest actual match beyond the first database scan page.
        for count in 0..135 {
            newer.message_id = format!("search-fixture-{count:03}");
            newer.created_at_ms += 1;
            assert!(vault.put_message(&newer).unwrap());
        }
        newer.created_at_ms += 1;
        newer.body = format!("{} The old lantern clue was here.", "İ".repeat(210));
        for count in 0..35 {
            newer.message_id = format!("search-paging-{count:02}");
            assert!(vault.put_message(&newer).unwrap());
        }
        let mut another = vault.get_contact(contact_id).unwrap().unwrap();
        another.contact_id.clone_from(&second_contact);
        another.alias = "Second conversation".into();
        vault.upsert_contact(&another).unwrap();
        newer.message_id = "search-paging-other".into();
        newer.scope_id.clone_from(&second_contact);
        assert!(vault.put_message(&newer).unwrap());
    }

    let sender = DaemonHandle::spawn(sender_config).await.unwrap();
    let sender_api = IpcTestClient::from_handle(&sender);
    let query = json!({ "query": "CAFÉ" });
    assert_eq!(
        sender_api.post("/api/v1/dms/search", query.clone()).await.0,
        403
    );
    assert_eq!(
        sender_api
            .post(
                "/api/v1/account/unlock",
                json!({ "passphrase": passphrase })
            )
            .await
            .0,
        200
    );
    let (status, results) = sender_api.post("/api/v1/dms/search", query.clone()).await;
    assert_eq!(status, 200, "{results}");
    let hits = results["matches"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["message_id"], kept_id);
    assert_eq!(hits[0]["contact_id"], contact_id);
    assert_eq!(hits[0]["excerpt"], "Meet at the Café tomorrow");
    assert!(results["next"].is_null());

    let query = "LANTERN CLUE";
    let search_path = "/api/v1/dms/search";
    let (_, all) = sender_api.post(search_path, json!({"query":query})).await;
    assert_eq!(all["matches"][0]["contact_id"], second_contact);
    let (code, first) = sender_api
        .post(search_path, json!({"query":query, "contact_id":contact_id}))
        .await;
    assert_eq!(code, 200);
    let page = first["matches"].as_array().unwrap();
    assert_eq!(page.len(), 32);
    for (hit, expected) in page.iter().zip((3..35).rev()) {
        assert_eq!(hit["message_id"], format!("search-paging-{expected:02}"));
        assert_eq!(hit["contact_id"], contact_id);
        let excerpt = hit["excerpt"].as_str().unwrap();
        assert!(excerpt.starts_with('…') && excerpt.contains("lantern clue"));
        assert!(excerpt.chars().count() <= 160);
    }
    let older = json!({"query":query, "contact_id":contact_id, "before":first["next"]});
    let (code, next) = sender_api.post(search_path, older.clone()).await;
    assert_eq!(code, 200);
    let page = next["matches"].as_array().unwrap();
    assert_eq!(page.len(), 3);
    for (hit, expected) in page.iter().zip((0..3).rev()) {
        assert_eq!(hit["message_id"], format!("search-paging-{expected:02}"));
    }
    assert!(next["next"].is_null());
    assert_eq!(
        sender_api
            .post(search_path, json!({"query":query, "before":"-1:bad"}))
            .await
            .0,
        400
    );
    assert_eq!(
        sender_api.post("/api/v1/account/lock", json!({})).await.0,
        200
    );
    assert_eq!(sender_api.post(search_path, older).await.0, 403);

    sender.shutdown().await;
    receiver.shutdown().await;
    relay.shutdown().await;
}

// -----------------------------------------------------------------------------
// 2. Full Blind-Relay E2EE Suite: Invites, DMs, Honest Receipts, Multi-Chunk
//    Media, Spaces, Threads, Reactions, Tombstones, Calls, Revocation & Backup
// -----------------------------------------------------------------------------

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn full_blind_relay_e2ee_protocol_and_revocation_flow() {
    async fn wait_for_roster(
        clients: &[&IpcTestClient],
        room: &str,
        members: &[&str],
        broadcast_members: &[&str],
    ) {
        let roster = |id: &str, ids: &[&str]| {
            let mut participants = ids.to_vec();
            participants.sort_unstable();
            json!({"room_id": id, "participants": participants})
        };
        let mut calls = Vec::new();
        if !broadcast_members.is_empty() {
            calls.push(roster(&format!("broadcast-{room}"), broadcast_members));
        }
        calls.push(roster(room, members));
        let expected = Value::Array(calls);
        wait_until(Duration::from_secs(3), || async {
            for client in clients {
                let (code, active) = client.get("/api/v1/calls/active").await;
                if code != 200 || active["calls"] != expected {
                    return false;
                }
            }
            true
        })
        .await;
    }

    async fn assert_space_media_revoked(api: &IpcTestClient, attachment: &Value) {
        for path in ["/api/v1/media/download", "/api/v1/media/local-preview"] {
            let (code, response) = api.post(path, json!({"attachment": attachment})).await;
            assert_eq!(code, 403);
            assert!(response.get("data_b64").is_none());
        }
    }

    let tmp = TempDir::new().unwrap();

    // 1. Spawn a vaultless Blind Relay (`relay_enabled = true`, NO local VaultDb!).
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let relay_spec = relay.peer_spec();
    assert!(!VaultDb::exists(&tmp.path().join("relay")));

    // 2. Spawn Alice, Bob, and Eve (`relay_enabled = false`) — NONE of them ever connect
    //    directly to each other; ALL traffic transits exclusively through `relay`!
    let mut alice = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("alice"), false))
        .await
        .unwrap();
    let bob = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("bob"), false))
        .await
        .unwrap();
    let eve = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("eve"), false))
        .await
        .unwrap();

    let alice_api = IpcTestClient::from_handle(&alice);
    let bob_api = IpcTestClient::from_handle(&bob);
    let eve_api = IpcTestClient::from_handle(&eve);

    let mut alice_events = alice_api.subscribe_ndjson().await;
    let mut bob_events = bob_api.subscribe_ndjson().await;

    // Initial NDJSON event on both streams MUST be `peer_status`.
    let init_ev = recv_matching_event(&mut alice_events, Duration::from_secs(5), |ev| {
        ev["event"] == "peer_status"
    })
    .await;
    assert_eq!(init_ev["data"]["peer_count"], 0);

    // Create accounts on Alice, Bob, and Eve.
    let (_, a_acct) = alice_api
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Alice", "passphrase": "alice-passphrase-01" }),
        )
        .await;
    let (_, b_acct) = bob_api
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Bob", "passphrase": "bob-passphrase-02" }),
        )
        .await;
    let (_, e_acct) = eve_api
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Eve", "passphrase": "eve-passphrase-03" }),
        )
        .await;

    let alice_id = a_acct["account_id"].as_str().unwrap().to_string();
    let bob_id = b_acct["account_id"].as_str().unwrap().to_string();
    let eve_id = e_acct["account_id"].as_str().unwrap().to_string();

    // Connect Alice, Bob, and Eve strictly to the Blind Relay (`relay: true`).
    for api in [&alice_api, &bob_api, &eve_api] {
        let (c_code, c_val) = api
            .post(
                "/api/v1/peers/connect",
                json!({ "addr": relay_spec, "relay": true }),
            )
            .await;
        assert_eq!(c_code, 200);
        assert_eq!(c_val["connected"], true);
    }

    // 3. 1-Shot Contact Invite (Alice -> Bob via Blind Relay) + Replay Rejection on Eve!
    let (inv_code, inv_resp) = alice_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(inv_code, 200);
    assert!(inv_resp["expires_at_ms"].as_u64().unwrap() > 0);
    let invite_token = inv_resp["invite_code"].as_str().unwrap().to_string();

    // Keep an unused code across issuer unlock, then issue an overlapping invite.
    // Completing both below exercises persisted, distinct one-time prekey reservations.
    assert_eq!(
        alice_api.post("/api/v1/account/lock", json!({})).await.0,
        200
    );
    assert_eq!(
        alice_api
            .post(
                "/api/v1/account/unlock",
                json!({ "passphrase": "alice-passphrase-01" }),
            )
            .await
            .0,
        200
    );
    let (code2, inv2) = alice_api.post("/api/v1/invites/create", json!({})).await;
    assert_eq!(code2, 200);
    let (acc_code, bob_contact_alice) = bob_api
        .post(
            "/api/v1/invites/accept",
            json!({ "invite_code": invite_token, "alias": "AlicePeer" }),
        )
        .await;
    assert_eq!(acc_code, 200);
    assert_eq!(bob_contact_alice["contact_id"], alice_id);
    let bob_safety = bob_contact_alice["safety_code"]
        .as_str()
        .unwrap()
        .to_string();

    // Eve attempts to replay the consumed 1-shot invite -> MUST fail with 409 Conflict!
    let (replay_code, _) = eve_api
        .post(
            "/api/v1/invites/accept",
            json!({ "invite_code": invite_token, "alias": "Stolen" }),
        )
        .await;
    assert_eq!(
        replay_code, 409,
        "consumed 1-shot invite must be rejected on second use"
    );

    // Wait for Alice to receive Bob's handshake over her blind-relay `PrivateRoute`.
    let alice_contact_ev = recv_matching_event(&mut alice_events, Duration::from_secs(8), |ev| {
        ev["event"] == "contact_updated" && ev["data"]["contact"]["contact_id"] == bob_id
    })
    .await;
    let alice_safety = alice_contact_ev["data"]["contact"]["safety_code"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        alice_safety, bob_safety,
        "symmetric 60-digit safety codes must match"
    );

    // Invalid input and a well-formed wrong code must leave the contact unverified.
    let wrong_code = format!(
        "{}{}",
        if bob_safety.starts_with('0') {
            '1'
        } else {
            '0'
        },
        &bob_safety[1..]
    );
    for (invalid, tag) in [
        ("", "bad_request"),
        ("00000-00000-00000", "bad_request"),
        (wrong_code.as_str(), "safety_code_mismatch"),
    ] {
        let (bad_ver, error) = alice_api
            .post(
                "/api/v1/contacts/verify",
                json!({ "contact_id": bob_id, "safety_code": invalid }),
            )
            .await;
        assert_eq!(bad_ver, 400);
        assert_eq!(error, json!({ "error": tag }));
    }
    let (_, contacts) = alice_api.get("/api/v1/contacts").await;
    assert_eq!(contacts["contacts"][0]["contact_id"], bob_id);
    assert_eq!(contacts["contacts"][0]["verified"], false);

    let (ok_ver_a, _) = alice_api
        .post(
            "/api/v1/contacts/verify",
            json!({ "contact_id": bob_id, "safety_code": bob_safety.replace('-', "") }),
        )
        .await;
    assert_eq!(ok_ver_a, 200);
    let (ok_ver_b, _) = bob_api
        .post(
            "/api/v1/contacts/verify",
            json!({ "contact_id": alice_id, "safety_code": alice_safety.replace('-', " ") }),
        )
        .await;
    assert_eq!(ok_ver_b, 200);

    // 4. Honest 4-Stage Receipts & Locked/Offline Store-and-Forward Proof!
    // Lock Bob's vault so Relay accepts & forwards the onion packet, but Bob CANNOT decrypt yet.
    let (lock_code, _) = bob_api.post("/api/v1/account/lock", json!({})).await;
    assert_eq!(lock_code, 200);

    let (dm1_code, dm1_resp) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(&bob_id)),
            json!({ "body": "Hello through a zero-knowledge blind relay!" }),
        )
        .await;
    assert_eq!(dm1_code, 200);
    assert_eq!(dm1_resp["message"]["retry_pending"], true);
    let dm1_id = dm1_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Wait briefly so Relay has completely forwarded the sealed packet while Bob is locked:
    // Alice's receipt MUST be `AcceptedByCarrier` and NEVER `DeliveredToRecipient`!
    tokio::time::sleep(Duration::from_millis(350)).await;
    let (_, alice_dms_while_bob_locked) = alice_api
        .get(&format!("/api/v1/dms/{}/messages", pct_seg(&bob_id)))
        .await;
    assert_eq!(
        alice_dms_while_bob_locked["messages"][0]["receipt_state"], "AcceptedByCarrier",
        "blind relay acceptance must NEVER masquerade as DeliveredToRecipient"
    );
    assert!(
        relay.overlay().relayed_envelopes() > 0,
        "blind relay must have forwarded opaque onion envelopes"
    );

    // Jump the persisted retry counter past the old cutoff while Bob is still locked.
    let alice_vault =
        VaultDb::open_existing(&tmp.path().join("alice"), b"alice-passphrase-01").unwrap();
    let entry_id = format!("dm:{dm1_id}");
    let mut retry = alice_vault.get_outbox_entry(&entry_id).unwrap().unwrap();
    retry.attempts = 65;
    retry.next_retry_ms = 0;
    alice_vault.enqueue_outbox(&retry).unwrap();
    wait_until(Duration::from_secs(3), || async {
        alice_vault
            .get_outbox_entry(&entry_id)
            .unwrap()
            .is_some_and(|entry| {
                entry.attempts > 65 && entry.next_retry_ms >= retry.created_at_ms + 30_000
            })
    })
    .await;

    let retry_path = format!("/api/v1/messages/{}/retry", pct_seg(&dm1_id));
    assert_eq!(bob_api.post(&retry_path, json!({})).await.0, 403);
    let current_retry = alice_vault.get_outbox_entry(&entry_id).unwrap().unwrap();
    let alice_dir = tmp.path().join("alice");
    let message_id = dm1_id.clone();
    let scheduled = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &alice_dir,
            &["dm", "retry", &message_id],
        )
    })
    .await
    .unwrap();
    assert_eq!(scheduled["retry_scheduled"], true);
    wait_until(Duration::from_secs(3), || async {
        alice_vault
            .get_outbox_entry(&entry_id)
            .unwrap()
            .is_some_and(|entry| entry.attempts > current_retry.attempts)
    })
    .await;
    let retried = alice_vault.get_outbox_entry(&entry_id).unwrap().unwrap();
    assert_eq!(retried.packet_bytes, current_retry.packet_bytes);
    assert_eq!(retried.created_at_ms, current_retry.created_at_ms);
    assert_eq!(
        alice_vault
            .get_message(&dm1_id)
            .unwrap()
            .unwrap()
            .receipt_state,
        wbg_vault::ReceiptState::AcceptedByCarrier
    );

    // Unlock Bob -> Bob replays buffered onion envelope, decrypts DM #1, and sends sealed
    // `DmReceiptAck(DeliveredToRecipient)` back through the Blind Relay!
    let (unlock_b, _) = bob_api
        .post(
            "/api/v1/account/unlock",
            json!({ "passphrase": "bob-passphrase-02" }),
        )
        .await;
    assert_eq!(unlock_b, 200);

    let bob_dm_ev = recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == dm1_id
    })
    .await;
    assert_eq!(
        bob_dm_ev["data"]["message"]["body"],
        "Hello through a zero-knowledge blind relay!"
    );

    recv_matching_event(&mut alice_events, Duration::from_secs(8), |ev| {
        ev["event"] == "dm_receipt"
            && ev["data"]["message_id"] == dm1_id
            && ev["data"]["state"] == "DeliveredToRecipient"
    })
    .await;
    assert!(!alice_vault.has_outbox_entry(&entry_id).unwrap());
    let (status, confirmed) = alice_api.post(&retry_path, json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(confirmed["retry_scheduled"], false);
    assert_eq!(bob_api.post(&retry_path, json!({})).await.0, 404);
    let (_, delivered) = bob_api
        .get(&format!("/api/v1/dms/{}/messages", pct_seg(&alice_id)))
        .await;
    assert_eq!(
        delivered["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|msg| msg["message_id"] == dm1_id)
            .count(),
        1
    );
    drop(alice_vault);

    // Bob marks DM #1 read -> Alice advances to `ReadByRecipient`!
    let (read_code, _) = bob_api
        .post(
            &format!("/api/v1/dms/{}/read", pct_seg(&alice_id)),
            json!({ "message_id": dm1_id }),
        )
        .await;
    assert_eq!(read_code, 200);

    recv_matching_event(&mut alice_events, Duration::from_secs(8), |ev| {
        ev["event"] == "dm_receipt"
            && ev["data"]["message_id"] == dm1_id
            && ev["data"]["state"] == "ReadByRecipient"
    })
    .await;

    // 5. 64 KiB Multi-Chunk Encrypt-Before-Transfer Media Upload & Download via Blind Relay!
    let raw_media: Vec<u8> = (0..150_000usize)
        .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap())
        .collect();
    let (up_code, up_resp) = bob_api
        .post(
            "/api/v1/media/upload",
            json!({
                "filename": "watch-fixture.webm",
                "mime": "video/webm",
                "data_b64": STANDARD.encode(&raw_media),
            }),
        )
        .await;
    assert_eq!(up_code, 200);
    let attachment = up_resp["attachment"].clone();
    assert_eq!(
        attachment["chunk_count"], 3,
        "150 KiB must split into 3 x <=64KiB chunks"
    );

    let (dm2_code, _) = bob_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(&alice_id)),
            json!({
                "body": "Encrypted 3-chunk file attached",
                "reply_to_id": dm1_id,
                "attachments": [attachment],
            }),
        )
        .await;
    assert_eq!(dm2_code, 200);

    let alice_dm2_ev = recv_matching_event(&mut alice_events, Duration::from_secs(8), |ev| {
        ev["event"] == "dm_message"
            && ev["data"]["message"]["body"] == "Encrypted 3-chunk file attached"
    })
    .await;
    let rx_att = alice_dm2_ev["data"]["message"]["attachments"][0].clone();

    // Alice downloads encrypted chunks from the Blind Relay's `BlockStore` and decrypts locally.
    let alice_blocks = BlockStore::open_default(&tmp.path().join("alice/blocks")).unwrap();
    let before_preview = alice_blocks.chunk_count().unwrap();
    let before_preview_bytes = alice_blocks.used_bytes().unwrap();
    let attachment_message = pct_seg(
        alice_dm2_ev["data"]["message"]["message_id"]
            .as_str()
            .unwrap(),
    );
    let attachment_route = format!("/api/v1/messages/{attachment_message}/attachments");
    let video_path = format!("/media/video/{attachment_message}/0");
    let copy_status_path = format!("{attachment_route}/0/video-copy-status");
    assert_eq!(
        alice_api
            .raw_request("GET", &copy_status_path, None, None)
            .await
            .0,
        401
    );
    assert_eq!(
        alice_api.get(&copy_status_path).await,
        (
            200,
            json!({ "saved_chunks": 0, "available_chunks": 0, "total_chunks": 3 })
        )
    );
    assert_eq!(
        alice_api
            .raw_request("GET", &video_path, None, None)
            .await
            .0,
        401
    );
    // A damaged local block must not prevent playback from a valid remote copy.
    let video_cid =
        wbg_crypto::decode_wbg0_fixed::<32>(rx_att["blob_cid"].as_str().unwrap()).unwrap();
    let bob_blocks = BlockStore::open_default(&tmp.path().join("bob/blocks")).unwrap();
    let mut damaged = bob_blocks.get_chunk(&video_cid, 0).unwrap().unwrap();
    damaged[0] ^= 1;
    alice_blocks.put_chunk(&video_cid, 0, &damaged).unwrap();
    let (headers, bytes) = alice_api
        .video_range(&video_path, "bytes=65530-65542")
        .await;
    assert!(headers.starts_with("HTTP/1.1 206 Partial Content\r\n"));
    assert!(headers.contains("Content-Range: bytes 65530-65542/150000"));
    assert_eq!(bytes, raw_media[65530..=65542]);
    assert_eq!(
        alice_blocks.get_chunk(&video_cid, 0).unwrap().as_deref(),
        Some(damaged.as_slice())
    );
    assert_eq!(
        alice_api.get(&copy_status_path).await,
        (
            200,
            json!({ "saved_chunks": 1, "available_chunks": 2, "total_chunks": 3 })
        )
    );
    let (headers, bytes) = alice_api.video_range(&video_path, "bytes=-12").await;
    assert!(headers.starts_with("HTTP/1.1 206 Partial Content\r\n"));
    assert_eq!(bytes, raw_media[raw_media.len() - 12..]);
    assert_eq!(
        alice_api.get(&copy_status_path).await,
        (
            200,
            json!({ "saved_chunks": 1, "available_chunks": 3, "total_chunks": 3 })
        )
    );
    let (headers, bytes) = alice_api.video_range(&video_path, "bytes=150000-").await;
    assert!(headers.starts_with("HTTP/1.1 416 Range Not Satisfiable\r\n"));
    assert!(bytes.is_empty());
    assert_eq!(
        alice_blocks.used_bytes().unwrap(),
        before_preview_bytes + damaged.len() as u64
    );
    let local_preview = json!({ "attachment": rx_att, "local_only": true });
    let (cache_miss, _) = alice_api
        .post("/api/v1/media/download", local_preview.clone())
        .await;
    assert_eq!(
        cache_miss, 404,
        "a local preview must never fetch from a peer"
    );
    let (preview_code, preview) = alice_api
        .post(
            "/api/v1/media/download",
            json!({ "attachment": rx_att, "cache_on_disk": false }),
        )
        .await;
    assert_eq!(preview_code, 200);
    assert_eq!(preview["data_b64"], STANDARD.encode(&raw_media));
    assert_eq!(preview["available_offline"], false);
    assert_eq!(alice_blocks.chunk_count().unwrap(), before_preview + 1);
    assert_eq!(
        alice_blocks.get_chunk(&video_cid, 0).unwrap().as_deref(),
        Some(damaged.as_slice())
    );
    let (dl_code, dl_resp) = alice_api
        .post("/api/v1/media/download", json!({ "attachment": rx_att }))
        .await;
    assert_eq!(dl_code, 200);
    assert_eq!(dl_resp["available_offline"], true);
    assert_eq!(dl_resp["cache_saved"], true);
    let downloaded = STANDARD
        .decode(dl_resp["data_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(downloaded, raw_media);
    assert_eq!(alice_blocks.chunk_count().unwrap(), before_preview + 3);
    assert_eq!(
        alice_blocks.get_chunk(&video_cid, 0).unwrap(),
        bob_blocks.get_chunk(&video_cid, 0).unwrap()
    );
    assert_eq!(
        alice_api.get(&copy_status_path).await,
        (
            200,
            json!({ "saved_chunks": 3, "available_chunks": 3, "total_chunks": 3 })
        )
    );
    let (cached_code, cached) = alice_api
        .post("/api/v1/media/download", local_preview.clone())
        .await;
    assert_eq!(cached_code, 200);
    assert_eq!(cached["data_b64"], STANDARD.encode(&raw_media));
    assert_eq!(cached["available_offline"], true);
    assert!(cached.get("cache_saved").is_none());

    let mut wrong_digest = rx_att.clone();
    wrong_digest["sha256_or_b3"] = json!("0".repeat(64));
    let (bad_digest_code, _) = alice_api
        .post(
            "/api/v1/media/download",
            json!({ "attachment": wrong_digest, "local_only": true }),
        )
        .await;
    assert_ne!(bad_digest_code, 200);

    // Tampered `media_key` MUST fail AEAD decryption!
    let mut bad_att = rx_att.clone();
    bad_att["media_key"] = json!("0".repeat(64));
    let (bad_dl_code, _) = alice_api
        .post("/api/v1/media/download", json!({ "attachment": bad_att }))
        .await;
    assert_ne!(bad_dl_code, 200);

    assert_eq!(
        alice_api.post("/api/v1/account/lock", json!({})).await.0,
        200
    );
    assert_eq!(
        alice_api
            .post(
                "/api/v1/account/unlock",
                json!({ "passphrase": "alice-passphrase-01" })
            )
            .await
            .0,
        200
    );
    let (offline_code, offline) = alice_api
        .post("/api/v1/media/download", local_preview.clone())
        .await;
    assert_eq!(offline_code, 200);
    assert_eq!(offline["data_b64"], STANDARD.encode(&raw_media));

    let (missing_index, _) = alice_api
        .post(&format!("{attachment_route}/1/remove-local"), json!({}))
        .await;
    assert_eq!(missing_index, 404);
    let remove_path = format!("{attachment_route}/0/remove-local");
    let (remove_code, removal) = alice_api.post(&remove_path, json!({})).await;
    assert_eq!(remove_code, 200);
    assert_eq!(removal["removed_chunks"], 3);
    assert_eq!(alice_blocks.chunk_count().unwrap(), before_preview);
    assert_eq!(alice_blocks.used_bytes().unwrap(), before_preview_bytes);
    assert_eq!(
        alice_api.get(&copy_status_path).await,
        (
            200,
            json!({ "saved_chunks": 0, "available_chunks": 0, "total_chunks": 3 })
        )
    );
    let (_, repeated) = alice_api.post(&remove_path, json!({})).await;
    assert_eq!(repeated["removed_chunks"], 0);
    let (local_code, _) = alice_api
        .post("/api/v1/media/download", local_preview.clone())
        .await;
    assert_eq!(local_code, 404);
    let retain_video = format!("{attachment_route}/0/video-save-while-playing");
    let enable_retention = json!({"enabled": true});
    assert_eq!(
        alice_api
            .raw_request("POST", &retain_video, None, Some(&enable_retention))
            .await
            .0,
        401
    );
    let (status, consent) = alice_api.post(&retain_video, enable_retention).await;
    assert_eq!(status, 200);
    assert_eq!(consent["saving_while_playing"], true);
    assert_eq!(consent["available_chunks"], 0);
    let (_, tail) = alice_api.video_range(&video_path, "bytes=131072-").await;
    assert_eq!(tail, raw_media[131072..]);
    let (_, partial) = alice_api.get(&copy_status_path).await;
    assert_eq!(partial["available_chunks"], 1);
    assert_eq!(partial["saved_chunks"], 0);
    assert_eq!(alice_blocks.used_bytes().unwrap(), before_preview_bytes);
    let (_, prefix) = alice_api.video_range(&video_path, "bytes=0-131071").await;
    assert_eq!(prefix, raw_media[..131072]);
    let (_, saved) = alice_api.get(&copy_status_path).await;
    assert_eq!(
        saved,
        json!({"saved_chunks":3, "available_chunks":3, "total_chunks":3})
    );
    assert_eq!(
        alice_api.post("/api/v1/account/lock", json!({})).await.0,
        200
    );
    assert_eq!(
        alice_api
            .post(&retain_video, json!({"enabled":true}))
            .await
            .0,
        403
    );
    assert_eq!(
        alice_api
            .post(
                "/api/v1/account/unlock",
                json!({"passphrase":"alice-passphrase-01"})
            )
            .await
            .0,
        200
    );
    let (replay_code, replay) = alice_api
        .post("/api/v1/media/download", local_preview)
        .await;
    assert_eq!(replay_code, 200);
    assert_eq!(replay["data_b64"], STANDARD.encode(&raw_media));
    assert_eq!(replay["available_offline"], true);

    let watch_message_id = alice_dm2_ev["data"]["message"]["message_id"]
        .as_str()
        .unwrap();
    let alice_watch_path = format!("/api/v1/dms/{}/watch-sync", pct_seg(&bob_id));
    let bob_watch_path = format!("/api/v1/dms/{}/watch-sync", pct_seg(&alice_id));
    let watch_request = json!({ "message_id": watch_message_id, "attachment_index": 0,
        "signal": { "action": "request" } });
    let (wrong_contact, _) = alice_api
        .post(
            &format!("/api/v1/dms/{}/watch-sync", pct_seg(&eve_id)),
            watch_request.clone(),
        )
        .await;
    assert_eq!(wrong_contact, 404);
    let (requested, _) = alice_api
        .post(&alice_watch_path, watch_request.clone())
        .await;
    assert_eq!(requested, 200);
    let incoming_request = recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "watch_sync" && ev["data"]["contact_id"] == alice_id
    })
    .await;
    assert_eq!(incoming_request["data"]["request"], watch_request);
    for rate in [249, 4001] {
        let invalid = json!({ "message_id": watch_message_id, "attachment_index": 0,
            "signal": { "action": "playback", "position_ms": 0, "playing": true, "rate_milli": rate } });
        assert_eq!(bob_api.post(&bob_watch_path, invalid).await.0, 400);
    }
    let mut sequence = 0;
    for signal in [
        json!({ "action": "playback", "position_ms": 2_250, "playing": true, "rate_milli": 1500 }),
        json!({ "action": "playback", "position_ms": 7_800, "playing": false }),
        json!({ "action": "stop" }),
    ] {
        let request =
            json!({ "message_id": watch_message_id, "attachment_index": 0, "signal": signal });
        let (sent, _) = bob_api.post(&bob_watch_path, request.clone()).await;
        assert_eq!(sent, 200);
        let incoming = recv_matching_event(&mut alice_events, Duration::from_secs(8), |ev| {
            ev["event"] == "watch_sync" && ev["data"]["contact_id"] == bob_id
        })
        .await;
        assert_eq!(incoming["data"]["request"], request);
        let received_sequence = incoming["data"]["sequence"].as_u64().unwrap();
        assert!(received_sequence > sequence);
        sequence = received_sequence;
    }
    let video_id = "M7lc1UVf-VE";
    let (code, hosted_message) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(&bob_id)),
            json!({ "body": "Watch (https://www.youtube.com/watch?v=M7lc1UVf-VE&si=ignored)." }),
        )
        .await;
    assert_eq!(code, 200);
    let hosted_message_id = hosted_message["message"]["message_id"].as_str().unwrap();
    recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == hosted_message_id
    })
    .await;
    let mut hosted_watch = json!({
        "message_id": hosted_message_id, "youtube_video_id": video_id,
        "signal": { "action": "playback", "position_ms": 4200, "playing": true },
    });
    let mut wrong_video = hosted_watch.clone();
    wrong_video["youtube_video_id"] = json!("WrongVideo0");
    assert_eq!(alice_api.post(&alice_watch_path, wrong_video).await.0, 404);
    let mut two_targets = hosted_watch.clone();
    two_targets["attachment_index"] = json!(0);
    assert_eq!(alice_api.post(&alice_watch_path, two_targets).await.0, 404);
    let mut hosted_rate = hosted_watch.clone();
    hosted_rate["signal"]["rate_milli"] = json!(1500);
    assert_eq!(alice_api.post(&alice_watch_path, hosted_rate).await.0, 400);
    assert_eq!(
        alice_api
            .post(&alice_watch_path, hosted_watch.clone())
            .await
            .0,
        200
    );
    let recvd = recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "watch_sync" && ev["data"]["request"]["message_id"] == hosted_message_id
    })
    .await;
    assert_eq!(recvd["data"]["contact_id"], alice_id);
    assert!(recvd["data"]["sent_at_ms"].is_u64());
    hosted_watch["attachment_index"] = json!(u32::MAX);
    assert_eq!(recvd["data"]["request"], hosted_watch);

    // 6. Serverless Spaces, Channels, Threads, Reactions, Tombstones, Calls & Epoch Revocation!
    // Establish Alice <-> Eve contact via a second 1-shot invite so Alice can invite Eve too.
    let (acc2, _) = eve_api
        .post(
            "/api/v1/invites/accept",
            json!({ "invite_code": inv2["invite_code"], "alias": "AliceHost" }),
        )
        .await;
    assert_eq!(acc2, 200);
    wait_until(Duration::from_secs(8), || async {
        let (_, c) = alice_api.get("/api/v1/contacts").await;
        c["contacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["contact_id"] == eve_id)
    })
    .await;

    // Alice re-shares Bob's attachment from the relay after removing her offline copy.
    assert_eq!(
        alice_api.post(&remove_path, json!({})).await.1["removed_chunks"],
        3
    );
    let share_path = format!("{attachment_route}/0/share-to-dm");
    assert_eq!(
        alice_api.post("/api/v1/account/lock", json!({})).await.0,
        200
    );
    assert_eq!(
        alice_api
            .post(
                &share_path,
                json!({ "contact_id": eve_id, "user_consented": true })
            )
            .await
            .0,
        403
    );
    assert_eq!(
        alice_api
            .post(
                "/api/v1/account/unlock",
                json!({ "passphrase": "alice-passphrase-01" })
            )
            .await
            .0,
        200
    );
    let used_before_share = alice_blocks.used_bytes().unwrap();
    for (contact, consent, status) in [
        (eve_id.as_str(), false, 403),
        (bob_id.as_str(), true, 400),
        ("unknown-contact", true, 404),
    ] {
        assert_eq!(
            alice_api
                .post(
                    &share_path,
                    json!({ "contact_id": contact, "user_consented": consent })
                )
                .await
                .0,
            status
        );
    }
    assert_eq!(
        eve_api
            .post(
                &share_path,
                json!({ "contact_id": alice_id, "user_consented": true })
            )
            .await
            .0,
        404
    );
    assert_eq!(alice_blocks.used_bytes().unwrap(), used_before_share);
    let mut eve_events = eve_api.subscribe_ndjson().await;
    let test_dir = tmp.path().join("alice");
    let source_id = watch_message_id.to_owned();
    let destination_id = eve_id.clone();
    let shared = tokio::task::spawn_blocking(move || {
        run_wbg_cli(
            env!("CARGO_BIN_EXE_wbg"),
            &test_dir,
            &[
                "media",
                "share-to-dm",
                &source_id,
                "0",
                &destination_id,
                "--consent",
            ],
        )
    })
    .await
    .unwrap();
    let shared_id = shared["message"]["message_id"].as_str().unwrap();
    assert_eq!(shared["message"]["scope_id"], eve_id);
    assert_eq!(shared["message"]["body"], "");
    assert_eq!(shared["replicas_stored"], 1);
    let new_attachment = &shared["message"]["attachments"][0];
    assert_ne!(new_attachment["media_key"], rx_att["media_key"]);
    assert_ne!(new_attachment["blob_cid"], rx_att["blob_cid"]);
    assert_eq!(new_attachment["sha256_or_b3"], rx_att["sha256_or_b3"]);
    assert_eq!(
        alice_blocks.used_bytes().unwrap(),
        used_before_share + 150_048
    );
    let received_share = recv_matching_event(&mut eve_events, Duration::from_secs(8), |ev| {
        ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == shared_id
    })
    .await;
    assert_eq!(received_share["data"]["message"]["scope_id"], alice_id);
    assert_eq!(
        received_share["data"]["message"]["attachments"][0],
        *new_attachment
    );
    let (code, opened_share) = eve_api
        .post(
            "/api/v1/media/download",
            json!({ "attachment": new_attachment, "cache_on_disk": false }),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(opened_share["data_b64"], STANDARD.encode(&raw_media));
    // Keep Bob's original locally again for the offline restart check below.
    let (code, original_cached) = alice_api
        .post(
            "/api/v1/media/download",
            json!({ "attachment": rx_att, "cache_on_disk": true }),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(original_cached["available_offline"], true);

    // The same share path can re-encrypt an ordinary file from a relay.
    let file_bytes = STANDARD.encode(b"Ferry schedule, rev 1\n");
    let (code, uploaded_file) = bob_api
        .post(
            "/api/v1/media/upload",
            json!({
                "filename": "ferry-schedule.txt",
                "mime": "text/plain",
                "data_b64": file_bytes,
            }),
        )
        .await;
    assert_eq!(code, 200);
    let source_file = &uploaded_file["attachment"];
    let (code, sent_file) = bob_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(&alice_id)),
            json!({"attachments": [source_file]}),
        )
        .await;
    assert_eq!(code, 200);
    let file_id = sent_file["message"]["message_id"].as_str().unwrap();
    recv_matching_event(&mut alice_events, Duration::from_secs(8), |ev| {
        ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == file_id
    })
    .await;
    let source_cid =
        wbg_crypto::decode_wbg0_fixed::<32>(source_file["blob_cid"].as_str().unwrap()).unwrap();
    assert!(alice_blocks.get_chunk(&source_cid, 0).unwrap().is_none());
    let file_share_once = format!(
        "/api/v1/messages/{}/attachments/0/share-to-dm-once",
        pct_seg(file_id)
    );
    let operation_id = "09f36e2a6b127cc8a8f07700bfd196a1";
    let share_request = json!({
        "contact_id": eve_id, "user_consented": true, "operation_id": operation_id
    });
    assert_eq!(
        alice_api
            .post(
                &file_share_once,
                json!({"contact_id": eve_id, "user_consented": true})
            )
            .await
            .0,
        400
    );
    let shared_file = tokio::task::spawn_blocking({
        let dir = tmp.path().join("alice");
        let file_id = file_id.to_owned();
        let eve_id = eve_id.clone();
        move || {
            run_wbg_cli(
                env!("CARGO_BIN_EXE_wbg"),
                &dir,
                &[
                    "media",
                    "share-to-dm",
                    &file_id,
                    "0",
                    &eve_id,
                    "--consent",
                    "--operation-id",
                    operation_id,
                ],
            )
        }
    })
    .await
    .unwrap();
    assert_eq!(shared_file["message"]["scope_id"], eve_id);
    assert_eq!(shared_file["replicas_stored"], 1);
    let used_after_share = alice_blocks.used_bytes().unwrap();
    let (code, replayed_share) = alice_api
        .post(&file_share_once, share_request.clone())
        .await;
    assert_eq!(code, 200);
    assert_eq!(
        replayed_share["message"]["message_id"],
        shared_file["message"]["message_id"]
    );
    assert_eq!(replayed_share["replayed"], true);
    assert!(replayed_share.get("replicas_stored").is_none());
    assert_eq!(alice_blocks.used_bytes().unwrap(), used_after_share);
    let mut changed = share_request.clone();
    changed["contact_id"] = json!(bob_id);
    assert_eq!(alice_api.post(&file_share_once, changed).await.0, 409);
    let mut denied = share_request.clone();
    denied["user_consented"] = json!(false);
    assert_eq!(alice_api.post(&file_share_once, denied).await.0, 403);
    let fresh_file = &shared_file["message"]["attachments"][0];
    assert_eq!(fresh_file["mime"], "text/plain");
    assert_eq!(fresh_file["filename"], "ferry-schedule.txt");
    assert_ne!(fresh_file["media_key"], source_file["media_key"]);
    assert_ne!(fresh_file["blob_cid"], source_file["blob_cid"]);
    assert!(alice_blocks.get_chunk(&source_cid, 0).unwrap().is_none());
    recv_matching_event(&mut eve_events, Duration::from_secs(8), |ev| {
        ev["event"] == "dm_message"
            && ev["data"]["message"]["message_id"] == shared_file["message"]["message_id"]
    })
    .await;
    let (code, received_file) = eve_api
        .post(
            "/api/v1/media/download",
            json!({"attachment": fresh_file, "cache_on_disk": false}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(received_file["data_b64"], file_bytes);

    // Alice creates Space + `#general` (`text`) + `#voice` (`voice`).
    let (sp_code, sp_resp) = alice_api
        .post("/api/v1/spaces", json!({ "name": "Research Guild" }))
        .await;
    assert_eq!(sp_code, 200);
    let space_id = sp_resp["space"]["space_id"].as_str().unwrap().to_string();
    assert_eq!(sp_resp["space"]["epoch"], 1);

    let (_, gen_resp) = alice_api
        .post(
            &format!("/api/v1/spaces/{}/channels", pct_seg(&space_id)),
            json!({ "name": "general", "kind": "text" }),
        )
        .await;
    let general_id = gen_resp["channel"]["channel_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (_, voice_resp) = alice_api
        .post(
            &format!("/api/v1/spaces/{}/channels", pct_seg(&space_id)),
            json!({ "name": "voice-lounge", "kind": "voice" }),
        )
        .await;
    let voice_id = voice_resp["channel"]["channel_id"]
        .as_str()
        .unwrap()
        .to_string();

    // The paired UI must review the exact contact and Space before a grant.
    let ui = alice
        .spawn_ui_gateway("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let cookie = pair_ui_gateway(&alice, ui).await;
    let post = async |path: &str, body: Value| {
        let (code, _, bytes) =
            ui_gateway_request(ui, "POST", path, Some(&cookie), Some(&body)).await;
        (
            code,
            serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
        )
    };
    let invite = format!("/api/v1/spaces/{}/invite", pct_seg(&space_id));
    let grant = format!("{invite}-reviewed");
    let recipient = json!({"contact_id": bob_id});
    assert_eq!(post(&invite, recipient.clone()).await.0, 404);
    assert_eq!(post(&grant, recipient.clone()).await.0, 400);
    let (code, details) = post(&format!("{invite}-review"), recipient).await;
    assert_eq!(code, 200);
    let reviewed = &details["review"];
    assert_eq!(reviewed["space_name"], "Research Guild");
    assert_eq!(reviewed["members"], json!([alice_id]));
    assert_eq!(reviewed["contact_id"], bob_id);
    let mut incomplete = reviewed.clone();
    incomplete.as_object_mut().unwrap().remove("legacy_record");
    assert_eq!(
        post(&grant, json!({"contact_id": bob_id, "review": incomplete}))
            .await
            .0,
        400
    );
    assert_eq!(
        post(&grant, json!({"contact_id": eve_id, "review": reviewed}))
            .await
            .0,
        409
    );
    let (code, bob_sp_inv) = post(&grant, json!({"contact_id": bob_id, "review": reviewed})).await;
    assert_eq!(code, 200);
    let revoke = format!("/api/v1/spaces/{}/revoke", pct_seg(&space_id));
    let preview = format!("{revoke}-review");
    let commit = format!("{revoke}-reviewed");
    let (code, earlier) = alice_api.post(&preview, json!({"member_id": bob_id})).await;
    assert_eq!(code, 200);
    // Direct invitations remain available to capability-authenticated host scripts.
    let (code, eve_sp_inv) = alice_api
        .post(&invite, json!({ "contact_id": eve_id }))
        .await;
    assert_eq!(code, 200);

    // Eve's invitation changes the audience without advancing the epoch.
    assert_eq!(earlier["epoch"], 1);
    assert_eq!(
        alice_api
            .post(
                &commit,
                json!({"member_id": bob_id, "review": earlier, "confirm": true})
            )
            .await
            .0,
        409
    );

    let bob_join = bob_api
        .reviewed_space_join(&bob_sp_inv["space_invite_code"])
        .await;
    let eve_join = eve_api
        .reviewed_space_join(&eve_sp_inv["space_invite_code"])
        .await;
    let rules = format!("/api/v1/spaces/{}/rules", pct_seg(&space_id));
    let messages = format!("/api/v1/channels/{}/messages", pct_seg(&general_id));
    assert_eq!(bob_api.get(&rules).await.0, 404);
    assert_eq!(bob_api.get(&messages).await.0, 404);
    for key in [
        "account_id",
        "owner_id",
        "space_id",
        "package_id",
        "rules_version",
    ] {
        let mut altered = bob_join.clone();
        altered["accept"][key] = if key == "rules_version" {
            json!(2)
        } else {
            json!("changed")
        };
        assert_eq!(bob_api.post("/api/v1/spaces/join", altered).await.0, 409);
    }
    assert_eq!(bob_api.get(&messages).await.0, 404);
    let (bj_code, _) = bob_api.post("/api/v1/spaces/join", bob_join).await;
    assert_eq!(bj_code, 200);
    let (_, accepted) = bob_api.get(&rules).await;
    assert_eq!(accepted["rules_version"], 1);
    assert!(accepted["accepted_at_ms"].is_u64());
    assert_eq!(alice_api.get(&rules).await.1["accepted_at_ms"], Value::Null);
    let (ej_code, _) = eve_api.post("/api/v1/spaces/join", eve_join.clone()).await;
    assert_eq!(ej_code, 200);

    // Alice sends root channel message; Bob sends threaded reply (`thread_root_id`).
    let (code, upload) = alice_api
        .post(
            "/api/v1/media/upload",
            json!({"filename": "welcome.txt", "mime": "text/plain", "data_b64": "SGk="}),
        )
        .await;
    assert_eq!(code, 200);
    let mut channel_file = upload["attachment"].clone();
    let (ch1_code, ch1_resp) = alice_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_seg(&general_id)),
            json!({ "body": "Welcome to Epoch 1!", "attachments": [channel_file] }),
        )
        .await;
    assert_eq!(ch1_code, 200);
    let root_msg_id = ch1_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until(Duration::from_secs(8), || async {
        let (_, b_msgs) = bob_api
            .get(&format!(
                "/api/v1/channels/{}/messages",
                pct_seg(&general_id)
            ))
            .await;
        let (_, e_msgs) = eve_api
            .get(&format!(
                "/api/v1/channels/{}/messages",
                pct_seg(&general_id)
            ))
            .await;
        b_msgs["messages"].as_array().unwrap().len() == 1
            && e_msgs["messages"].as_array().unwrap().len() == 1
            && e_msgs["messages"][0]["attachments"][0] == channel_file
    })
    .await;
    for path in ["/api/v1/media/download", "/api/v1/media/local-preview"] {
        let request = json!({"attachment": channel_file, "cache_on_disk": true});
        let (code, opened) = eve_api.post(path, request).await;
        assert_eq!(code, 200);
        assert_eq!(opened["available_offline"], true);
        assert_eq!(opened["data_b64"], "SGk=");
    }

    let (th_code, th_resp) = bob_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_seg(&general_id)),
            json!({
                "body": "Thread reply from Bob",
                "thread_root_id": root_msg_id,
                "reply_to_id": root_msg_id,
            }),
        )
        .await;
    assert_eq!(th_code, 200);
    let bob_thread_msg_id = th_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until(Duration::from_secs(8), || async {
        let (_, a_msgs) = alice_api
            .get(&format!(
                "/api/v1/channels/{}/messages",
                pct_seg(&general_id)
            ))
            .await;
        a_msgs["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["message_id"] == bob_thread_msg_id && m["thread_root_id"] == root_msg_id)
    })
    .await;

    let general_search = format!("/api/v1/channels/{}/search", pct_seg(&general_id));
    let (status, matches) = alice_api
        .post(&general_search, json!({ "query": "THREAD REPLY" }))
        .await;
    assert_eq!(status, 200);
    assert_eq!(matches["matches"].as_array().unwrap().len(), 1);
    assert_eq!(matches["matches"][0]["message_id"], bob_thread_msg_id);
    assert_eq!(matches["matches"][0]["thread_root_id"], root_msg_id);
    let voice_search = format!("/api/v1/channels/{}/search", pct_seg(&voice_id));
    let (status, other_channel) = alice_api
        .post(&voice_search, json!({ "query": "THREAD REPLY" }))
        .await;
    assert_eq!(status, 200);
    assert_eq!(other_channel["matches"], json!([]));
    let (status, voice_message) = alice_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_seg(&voice_id)),
            json!({ "body": "Thread reply discussion in the lounge" }),
        )
        .await;
    assert_eq!(status, 200);
    let voice_message_id = &voice_message["message"]["message_id"];

    let (status, other_space) = alice_api
        .post("/api/v1/spaces", json!({ "name": "Other guild" }))
        .await;
    assert_eq!(status, 200);
    let other_space_id = pct_seg(other_space["space"]["space_id"].as_str().unwrap());
    let (status, private_channel) = alice_api
        .post(
            &format!("/api/v1/spaces/{other_space_id}/channels"),
            json!({ "name": "other", "kind": "text" }),
        )
        .await;
    assert_eq!(status, 200);
    let private_channel_id = pct_seg(private_channel["channel"]["channel_id"].as_str().unwrap());
    assert_eq!(
        alice_api
            .post(
                &format!("/api/v1/channels/{private_channel_id}/send"),
                json!({ "body": "Thread reply belonging to another Space" }),
            )
            .await
            .0,
        200
    );

    let space_search = format!("/api/v1/spaces/{}/search", pct_seg(&space_id));
    let (status, across_channels) = alice_api
        .post(&space_search, json!({ "query": "THREAD REPLY" }))
        .await;
    assert_eq!(status, 200);
    let across_channels = across_channels["matches"].as_array().unwrap();
    assert_eq!(across_channels.len(), 2);
    assert!(across_channels.iter().any(|hit| {
        hit["channel_id"] == general_id
            && hit["message_id"] == bob_thread_msg_id
            && hit["thread_root_id"] == root_msg_id
    }));
    assert!(
        across_channels
            .iter()
            .any(|hit| hit["channel_id"] == voice_id && &hit["message_id"] == voice_message_id)
    );
    let (status, cached_history) = eve_api
        .post(&space_search, json!({ "query": "Welcome to Epoch 1" }))
        .await;
    assert_eq!(status, 200);
    assert_eq!(cached_history["matches"][0]["message_id"], root_msg_id);

    // Ed25519 Reactions: Bob reacts `"🔥"` to `root_msg_id` -> Alice verifies & sees it!
    let (r_code, _) = bob_api
        .post(
            &format!("/api/v1/messages/{}/react", pct_seg(&root_msg_id)),
            json!({ "emoji": "🔥", "remove": false }),
        )
        .await;
    assert_eq!(r_code, 200);

    recv_matching_event(&mut alice_events, Duration::from_secs(8), |ev| {
        ev["event"] == "reaction_update"
            && ev["data"]["message_id"] == root_msg_id
            && ev["data"]["reactions"]["🔥"][0] == bob_id
    })
    .await;

    // Unauthorized delete check: Eve (neither message author nor Space owner) CANNOT delete `root_msg_id`!
    wait_until(Duration::from_secs(8), || async {
        let (_, e_msgs) = eve_api
            .get(&format!(
                "/api/v1/channels/{}/messages",
                pct_seg(&general_id)
            ))
            .await;
        e_msgs["messages"].as_array().unwrap().len() >= 2
    })
    .await;
    let (unauth_del, _) = eve_api
        .post(
            &format!("/api/v1/messages/{}/delete", pct_seg(&root_msg_id)),
            json!({}),
        )
        .await;
    assert_eq!(unauth_del, 403);

    // Delete a separate file while both parties are still active Space members.
    let (code, upload) = alice_api
        .post(
            "/api/v1/media/upload",
            json!({"filename": "gone.txt", "mime": "text/plain", "data_b64": "R29uZQ=="}),
        )
        .await;
    assert_eq!(code, 200);
    let deleted_file = &upload["attachment"];
    assert_ne!(deleted_file["blob_cid"], channel_file["blob_cid"]);
    let (_, temp_msg) = alice_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_seg(&general_id)),
            json!({ "body": "Delete me cleanly", "attachments": [deleted_file] }),
        )
        .await;
    let del_id = temp_msg["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();
    wait_until(Duration::from_secs(8), || async {
        let (_, b_msgs) = bob_api
            .get(&format!(
                "/api/v1/channels/{}/messages",
                pct_seg(&general_id)
            ))
            .await;
        b_msgs["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["message_id"] == del_id && &m["attachments"][0] == deleted_file)
    })
    .await;
    let (code, cached) = bob_api
        .post(
            "/api/v1/media/download",
            json!({"attachment": deleted_file, "cache_on_disk": true}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(cached["available_offline"], true);
    assert_eq!(cached["data_b64"], "R29uZQ==");

    let (tombstone_code, _) = alice_api
        .post(
            &format!("/api/v1/messages/{}/delete", pct_seg(&del_id)),
            json!({}),
        )
        .await;
    assert_eq!(tombstone_code, 200);

    recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "message_deleted" && ev["data"]["message_id"] == del_id
    })
    .await;
    let (_, bob_after_del) = bob_api
        .get(&format!(
            "/api/v1/channels/{}/messages",
            pct_seg(&general_id)
        ))
        .await;
    let redacted_entry = bob_after_del["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["message_id"] == del_id)
        .unwrap();
    assert_eq!(redacted_entry["deleted"], true);
    assert_eq!(redacted_entry["body"], "");
    assert_eq!(redacted_entry["attachments"], json!([]));
    assert_space_media_revoked(&alice_api, deleted_file).await;
    assert_space_media_revoked(&bob_api, deleted_file).await;
    let (status, deleted_search) = bob_api
        .post(&general_search, json!({ "query": "delete" }))
        .await;
    assert_eq!(status, 200);
    assert!(
        deleted_search["matches"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["message_id"] != del_id)
    );

    // Encrypted Voice & Screen Call Frames in `#voice-lounge` (Epoch 1).
    // Bob's original invite predates Eve. Wait for the complete Space roster
    // before sending one-shot join controls to the other members.
    wait_until(Duration::from_secs(3), || async {
        bob_api.get("/api/v1/spaces").await.1["spaces"][0]["members"]
            .as_array()
            .is_some_and(|members| members.contains(&json!(eve_id)))
    })
    .await;
    let (alice_join_code, _) = alice_api
        .post("/api/v1/calls/join", json!({ "room_id": voice_id }))
        .await;
    let (bob_join_code, _) = bob_api
        .post("/api/v1/calls/join", json!({ "room_id": voice_id }))
        .await;
    assert_eq!(alice_join_code, 200);
    assert_eq!(bob_join_code, 200);
    let clients = [&alice_api, &bob_api, &eve_api];
    let members = [alice_id.as_str(), bob_id.as_str(), eve_id.as_str()];
    let alias = format!("channel-{voice_id}");
    let eve_room = json!({"room_id": alias});
    let (code, joined) = eve_api.post("/api/v1/calls/join", eve_room.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(joined["room_id"], voice_id);
    wait_for_roster(&clients, &voice_id, &members, &[]).await;

    let pcm_sample_b64 = STANDARD.encode(b"opus-encrypted-audio-packet-epoch-1");
    let (cf_code, _) = alice_api
        .post(
            "/api/v1/calls/frame",
            json!({
                "room_id": voice_id,
                "kind": "audio",
                "data_b64": pcm_sample_b64,
            }),
        )
        .await;
    assert_eq!(cf_code, 200);

    let bob_call_ev = recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "call_frame" && ev["data"]["room_id"] == voice_id
    })
    .await;
    assert_eq!(bob_call_ev["data"]["data_b64"], pcm_sample_b64);
    assert_eq!(bob_call_ev["data"]["sender_id"], alice_id);

    let eve_audio = json!({
        "room_id": alias, "kind": "audio", "data_b64": STANDARD.encode(b"Eve speaking")
    });
    let frame = "/api/v1/calls/frame";
    assert_eq!(eve_api.post(frame, eve_audio.clone()).await.0, 200);
    let heard = recv_matching_event(&mut alice_events, Duration::from_secs(3), |ev| {
        ev["event"] == "call_frame" && ev["data"]["sender_id"] == eve_id
    })
    .await;
    assert_eq!(heard["data"]["room_id"], voice_id);
    assert_eq!(heard["data"]["kind"], "audio");
    assert_eq!(heard["data"]["data_b64"], eve_audio["data_b64"]);

    assert_eq!(
        eve_api
            .post("/api/v1/calls/leave", eve_room.clone())
            .await
            .0,
        200
    );
    assert_eq!(eve_api.post(frame, eve_audio).await.0, 403);
    wait_for_roster(&clients[..2], &voice_id, &members[..2], &[]).await;
    assert_eq!(eve_api.post("/api/v1/calls/join", eve_room).await.0, 200);
    wait_for_roster(&clients, &voice_id, &members, &[]).await;

    // The same channel can host a regular call and a separate owner broadcast.
    // Being a speaker in the first room grants no transmit rights in the second.
    let broadcast = format!("broadcast-{voice_id}");
    let room = json!({"room_id": broadcast});
    let join = "/api/v1/calls/join";
    let leave = "/api/v1/calls/leave";
    for client in clients {
        let (code, joined) = client.post(join, room.clone()).await;
        assert_eq!(code, 200);
        assert_eq!(joined["room_id"], broadcast);
    }
    wait_for_roster(&clients, &voice_id, &members, &members).await;
    for kind in ["audio", "screen", "camera"] {
        let data = if kind == "camera" {
            CAMERA_FIXTURE_JPEG.to_owned()
        } else {
            STANDARD.encode(format!("private broadcast {kind}"))
        };
        let packet = json!({"room_id": broadcast, "kind": kind, "data_b64": data});
        for listener in [&bob_api, &eve_api] {
            assert_eq!(listener.post(frame, packet.clone()).await.0, 403);
        }
        assert_eq!(alice_api.post(frame, packet).await.0, 200);
        for events in [&mut bob_events, &mut eve_events] {
            let received = recv_matching_event(events, Duration::from_secs(3), |ev| {
                ev["event"] == "call_frame" && ev["data"]["data_b64"] == data
            })
            .await;
            assert_eq!(received["data"]["sender_id"], alice_id);
            assert_eq!(received["data"]["room_id"], broadcast);
            assert_eq!(received["data"]["kind"], kind);
        }
    }

    // Eve stays in the ordinary call. Only Bob should be a broadcast recipient.
    assert_eq!(eve_api.post(leave, room.clone()).await.0, 200);
    wait_for_roster(&clients[..2], &voice_id, &members, &members[..2]).await;
    let stop = json!({"room_id": broadcast, "kind": "screen", "data_b64": ""});
    assert_eq!(bob_api.post(frame, stop.clone()).await.0, 403);
    let (code, report) = alice_api.post(frame, stop).await;
    assert_eq!(code, 200);
    assert_eq!(
        report["screen_stop"],
        json!({"recipient_count": 1, "submitted_routes": 1})
    );
    assert_eq!(eve_api.post(join, room.clone()).await.0, 200);
    wait_for_roster(&clients, &voice_id, &members, &members).await;

    // 7. Cryptographic Member Revocation (`Epoch 1 -> Epoch 2`)!
    // Alice revokes Eve -> rotates SpaceEpochKey to Epoch 2 wrapped ONLY for `[Alice, Bob]`.
    let target = json!({"member_id": eve_id});
    assert_eq!(bob_api.post(&preview, target.clone()).await.0, 403);
    assert_eq!(post(&revoke, target.clone()).await.0, 404);
    let (code, review) = post(&preview, target).await;
    assert_eq!(code, 200);
    assert_eq!(review["member_id"], eve_id);
    assert_eq!(review["owner_id"], alice_id);
    assert_eq!(review["members"].as_array().unwrap().len(), 3);
    let removal =
        |id: &str, confirm: bool| json!({"member_id": id, "review": review, "confirm": confirm});
    assert_eq!(post(&commit, removal(&eve_id, false)).await.0, 400);
    assert_eq!(post(&commit, removal(&bob_id, true)).await.0, 409);
    let (rev_code, rev_resp) = post(&commit, removal(&eve_id, true)).await;
    assert_eq!(rev_code, 200);
    assert_eq!(rev_resp["new_epoch"], 2);

    // Bob receives Epoch 2 rotation over the Blind Relay.
    recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "space_updated"
            && ev["data"]["space"]["space_id"] == space_id
            && ev["data"]["space"]["epoch"] == 2
    })
    .await;
    wait_for_roster(&clients[..2], &voice_id, &members[..2], &members[..2]).await;

    // Alice sends post-revocation Epoch 2 channel message AND Epoch 2 screen-share frame!
    let (ep2_code, ep2_msg) = alice_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_seg(&general_id)),
            json!({ "body": "Top-secret Epoch 2 plan without Eve" }),
        )
        .await;
    assert_eq!(ep2_code, 200);
    let ep2_msg_id = ep2_msg["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ep2_screen_b64 = STANDARD.encode(b"epoch-2-screen-keyframe-without-eve");
    let (ep2_cf_code, _) = alice_api
        .post(
            "/api/v1/calls/frame",
            json!({
                "room_id": voice_id,
                "kind": "screen",
                "data_b64": ep2_screen_b64,
            }),
        )
        .await;
    assert_eq!(ep2_cf_code, 200);

    // Bob MUST decrypt both the Epoch 2 channel message and the Epoch 2 screen frame!
    recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "channel_message" && ev["data"]["message"]["message_id"] == ep2_msg_id
    })
    .await;
    let bob_ep2_screen = recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "call_frame"
            && ev["data"]["room_id"] == voice_id
            && ev["data"]["kind"] == "screen"
    })
    .await;
    assert_eq!(bob_ep2_screen["data"]["data_b64"], ep2_screen_b64);

    // Eve's earlier read populated her cache. Checking the DHT applies the
    // owner's signed exclusion and removes both past and future channel access.
    wait_until(Duration::from_secs(8), || async {
        let (status, response) = eve_api.get("/api/v1/spaces").await;
        status == 200 && response["spaces"] == json!([])
    })
    .await;
    let removed = recv_matching_event(&mut eve_events, Duration::from_secs(8), |ev| {
        ev["event"] == "space_removed" && ev["data"]["space_id"] == space_id
    })
    .await;
    assert_eq!(eve_api.post(join, room.clone()).await.0, 403);
    assert_eq!(
        eve_api.get("/api/v1/calls/active").await,
        (200, json!({"calls": []}))
    );
    for client in &clients[..2] {
        assert_eq!(client.post(leave, room.clone()).await.0, 200);
    }
    wait_for_roster(&clients[..2], &voice_id, &members[..2], &[]).await;
    assert!(
        removed["data"]["channel_ids"]
            .as_array()
            .unwrap()
            .contains(&json!(general_id))
    );
    let (history_status, _) = eve_api
        .get(&format!(
            "/api/v1/channels/{}/messages",
            pct_seg(&general_id)
        ))
        .await;
    assert_eq!(history_status, 404);
    assert_space_media_revoked(&eve_api, &channel_file).await;
    let (status, refused_search) = eve_api
        .post(&general_search, json!({ "query": "Welcome to Epoch 1" }))
        .await;
    assert_eq!(status, 404);
    assert!(refused_search.get("matches").is_none());
    let (status, refused_space_search) = eve_api
        .post(&space_search, json!({ "query": "Welcome to Epoch 1" }))
        .await;
    assert_eq!(status, 403);
    assert!(refused_space_search.get("matches").is_none());
    let (send_status, _) = eve_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_seg(&general_id)),
            json!({ "body": "Eve trying to speak from stale Epoch 1" }),
        )
        .await;
    assert_eq!(send_status, 404);

    // Reopen the encrypted vault and verify the stored epoch blocks invitation replay.
    assert_eq!(eve_api.post("/api/v1/account/lock", json!({})).await.0, 200);
    let eve_vault = VaultDb::open_existing(&tmp.path().join("eve"), b"eve-passphrase-03").unwrap();
    let removed_space = eve_vault.get_space(&space_id).unwrap().unwrap();
    assert_eq!(removed_space.epoch, 2);
    assert!(removed_space.epoch_key_bytes.is_empty());
    assert!(removed_space.dht_cap.is_empty());
    assert!(eve_vault.get_message(&root_msg_id).unwrap().is_none());
    drop(eve_vault);
    let (unlock_status, _) = eve_api
        .post(
            "/api/v1/account/unlock",
            json!({ "passphrase": "eve-passphrase-03" }),
        )
        .await;
    assert_eq!(unlock_status, 200);
    assert_eq!(eve_api.get(&rules).await.0, 403);
    let (replay_status, replay_response) = eve_api.post("/api/v1/spaces/join", eve_join).await;
    assert_eq!(replay_status, 403);
    assert_eq!(replay_response["error"], "member_not_authorized");
    // Even a re-encoded capability must stay revoked after reopening the vault.
    for field in ["blob_cid", "media_key"] {
        let bytes =
            wbg_crypto::decode_wbg0_fixed::<32>(channel_file[field].as_str().unwrap()).unwrap();
        channel_file[field] = json!(hex::encode(bytes));
    }
    assert_space_media_revoked(&eve_api, &channel_file).await;
    let reuse = json!({"body": "Old channel file", "attachments": [channel_file]});
    let dm = format!("/api/v1/dms/{}/send", pct_seg(&alice_id));
    assert_eq!(eve_api.post(&dm, reuse).await.0, 403);

    alice.shutdown().await;
    // Bob keeps his receive window open while the same sender vault restarts.
    let alice_restarted = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("alice"), false))
        .await
        .unwrap();
    let resumed_api = IpcTestClient::from_handle(&alice_restarted);
    assert_eq!(
        resumed_api
            .post(
                "/api/v1/peers/connect",
                json!({"addr": relay_spec, "relay": true})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        resumed_api
            .post(
                "/api/v1/account/unlock",
                json!({"passphrase": "alice-passphrase-01"})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        resumed_api
            .post("/api/v1/calls/join", json!({"room_id": voice_id}))
            .await
            .0,
        200
    );
    // A new vault session must confirm the audience before sharing media.
    wait_for_roster(&[&resumed_api, &bob_api], &voice_id, &members[..2], &[]).await;
    let refreshed_audio = STANDARD.encode(b"audio-frame-after-restart");
    let refreshed_screen = STANDARD.encode(b"screen-keyframe-after-restart");
    let mut last_seq = bob_ep2_screen["data"]["seq"].as_u64().unwrap();
    for (kind, data_b64) in [
        ("audio", refreshed_audio.as_str()),
        ("screen", refreshed_screen.as_str()),
        ("screen", ""),
    ] {
        let (status, report) = resumed_api
            .post(
                "/api/v1/calls/frame",
                json!({
                    "room_id": voice_id, "kind": kind, "data_b64": data_b64,
                }),
            )
            .await;
        assert_eq!(status, 200);
        if data_b64.is_empty() {
            assert_eq!(
                report["screen_stop"],
                json!({"recipient_count": 1, "submitted_routes": 1})
            );
        } else {
            assert_eq!(report, json!({"accepted": true}));
        }
        let event = recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
            ev["event"] == "call_frame"
                && ev["data"]["room_id"] == voice_id
                && ev["data"]["sender_id"] == alice_id
                && ev["data"]["kind"] == kind
                && ev["data"]["data_b64"] == data_b64
        })
        .await;
        let seq = event["data"]["seq"].as_u64().unwrap();
        assert!(seq > last_seq && seq < (1 << 53));
        last_seq = seq;
    }

    // Only the owner can review or lift an exclusion, including after restart.
    let lift = format!("/api/v1/spaces/{}/lift-revocation", pct_seg(&space_id));
    let request = json!({"member_id": eve_id, "expected_epoch": rev_resp["new_epoch"]});
    assert_eq!(bob_api.post(&lift, request).await.0, 403);
    for (api, owner) in [(&bob_api, false), (&resumed_api, true)] {
        let (code, list) = api.get("/api/v1/spaces").await;
        assert_eq!(code, 200);
        let space = list["spaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|space| space["space_id"] == space_id)
            .unwrap();
        if owner {
            assert_eq!(space["revoked_members"], json!([eve_id]));
        } else {
            assert!(space.get("revoked_members").is_none());
        }
    }
    alice_restarted.shutdown().await;
    eve.shutdown().await;
    bob.shutdown().await;
    relay.shutdown().await;

    // Reopen the recipient's account with the carrier and sender offline.
    let alice_reopened = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("alice"), false))
        .await
        .unwrap();
    let offline_api = IpcTestClient::from_handle(&alice_reopened);
    let (locked_headers, _) = offline_api.video_range(&video_path, "bytes=0-0").await;
    assert!(locked_headers.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(offline_api.get(&copy_status_path).await.0, 403);
    let (unlocked, _) = offline_api
        .post(
            "/api/v1/account/unlock",
            json!({ "passphrase": "alice-passphrase-01" }),
        )
        .await;
    assert_eq!(unlocked, 200);
    let (_, status) = offline_api.get("/api/v1/status").await;
    assert_eq!(status["peer_count"], 0);
    let before_offline_retry = alice_blocks.used_bytes().unwrap();
    assert!(alice_blocks.get_chunk(&source_cid, 0).unwrap().is_none());
    let (code, replayed_share) = offline_api.post(&file_share_once, share_request).await;
    assert_eq!(code, 200);
    assert_eq!(replayed_share["replayed"], true);
    assert_eq!(
        replayed_share["message"]["message_id"],
        shared_file["message"]["message_id"]
    );
    assert_eq!(alice_blocks.used_bytes().unwrap(), before_offline_retry);
    assert_eq!(
        offline_api
            .post("/api/v1/calls/join", json!({"room_id": voice_id}))
            .await
            .0,
        200
    );
    let (status, report) = offline_api
        .post(
            "/api/v1/calls/frame",
            json!({
                "room_id": voice_id, "kind": "screen", "data_b64": "",
            }),
        )
        .await;
    assert_eq!(status, 200);
    // This freshly unlocked sender has no confirmed audience while offline.
    // Space membership alone must never make Bob a media recipient.
    assert_eq!(
        report["screen_stop"],
        json!({"recipient_count": 0, "submitted_routes": 0})
    );
    assert_eq!(
        offline_api.get(&copy_status_path).await,
        (
            200,
            json!({ "saved_chunks": 3, "available_chunks": 3, "total_chunks": 3 })
        )
    );
    let (headers, bytes) = offline_api.video_range(&video_path, "bytes=0-7").await;
    assert!(headers.starts_with("HTTP/1.1 206 Partial Content\r\n"));
    assert_eq!(bytes, raw_media[..8]);
    let (_, history) = offline_api
        .get(&format!("/api/v1/dms/{}/messages", pct_seg(&bob_id)))
        .await;
    let cached_attachment = history["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|msg| &msg["attachments"][0])
        .find(|att| att["blob_cid"] == rx_att["blob_cid"])
        .unwrap();
    let (replay_code, replay) = offline_api
        .post(
            "/api/v1/media/download",
            json!({ "attachment": cached_attachment, "cache_on_disk": false }),
        )
        .await;
    assert_eq!(replay_code, 200);
    assert_eq!(replay["available_offline"], true);
    assert_eq!(replay["data_b64"], STANDARD.encode(&raw_media));
    alice_reopened.shutdown().await;
}

// -----------------------------------------------------------------------------
// 3. `wbgd` + `wbg` CLI Subprocess Integration (`launch.py` Spawn Contract)
// -----------------------------------------------------------------------------

fn run_wbg_cli(bin: &str, data_dir: &Path, args: &[&str]) -> Value {
    let out = Command::new(bin)
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .output()
        .expect("execute wbg CLI");
    assert!(
        out.status.success(),
        "wbg {:?} failed with code {:?}",
        args,
        out.status.code()
    );
    serde_json::from_slice(&out.stdout).expect("wbg stdout must be valid JSON")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_cli_lists_unconfirmed_direct_messages() {
    use wbg_vault::{MessageRecord, MessageScopeKind, OutboxEntry, ReceiptState};

    let temp = TempDir::new().unwrap();
    let mut daemon = DaemonHandle::spawn(fast_daemon_config(temp.path(), false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&daemon);
    let passphrase = "pending-delivery-test";
    let (status, account) = api
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Pending fixture", "passphrase": passphrase }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);
    let path = "/api/v1/dms/pending";
    assert_eq!(api.post(path, json!({})).await.0, 403);

    let created_at_ms = 1_700_000_000_000;
    let next_retry_ms = 4_000_000_000_000;
    let contact_id = "contact-a";
    let vault = VaultDb::open_existing(temp.path(), passphrase.as_bytes()).unwrap();
    let mut record = MessageRecord {
        message_id: String::new(),
        scope_kind: MessageScopeKind::Dm,
        scope_id: contact_id.into(),
        thread_root_id: None,
        reply_to_id: None,
        sender_id: account["account_id"].as_str().unwrap().to_owned(),
        sender_alias: "Pending fixture".into(),
        body: "fixture DM body".into(),
        attachments_json: "[]".into(),
        embed_json: String::new(),
        receipt_state: ReceiptState::QueuedLocal,
        deleted: false,
        edited_at_ms: None,
        created_at_ms,
    };
    for index in 0..=32 {
        record.message_id = format!("pending-{index:02}");
        record.scope_id = if index % 2 == 0 {
            contact_id
        } else {
            "contact-b"
        }
        .into();
        if index == 32 {
            record.receipt_state = ReceiptState::AcceptedByCarrier;
        }
        assert!(vault.put_message(&record).unwrap());
        if index >= 31 {
            vault
                .enqueue_outbox(&OutboxEntry {
                    entry_id: format!("dm:{}", record.message_id),
                    target_id: record.scope_id.clone(),
                    packet_bytes: vec![1],
                    attempts: 3,
                    next_retry_ms,
                    created_at_ms,
                })
                .unwrap();
        }
    }
    for (id, kind, sender, receipt, deleted) in [
        (
            "delivered",
            MessageScopeKind::Dm,
            record.sender_id.clone(),
            ReceiptState::DeliveredToRecipient,
            false,
        ),
        (
            "deleted",
            MessageScopeKind::Dm,
            record.sender_id.clone(),
            ReceiptState::QueuedLocal,
            true,
        ),
        (
            "channel",
            MessageScopeKind::Channel,
            record.sender_id.clone(),
            ReceiptState::QueuedLocal,
            false,
        ),
        (
            "incoming",
            MessageScopeKind::Dm,
            contact_id.into(),
            ReceiptState::QueuedLocal,
            false,
        ),
    ] {
        let mut excluded = record.clone();
        excluded.message_id = format!("fixture-{id}");
        excluded.scope_kind = kind;
        excluded.sender_id = sender;
        excluded.receipt_state = receipt;
        assert!(vault.put_message(&excluded).unwrap());
        if deleted {
            vault
                .apply_tombstone(
                    &excluded.message_id,
                    &excluded.sender_id,
                    created_at_ms,
                    |_, _| None,
                )
                .unwrap();
        }
    }
    drop(vault);
    assert_eq!(
        api.post(
            "/api/v1/account/unlock",
            json!({ "passphrase": passphrase })
        )
        .await
        .0,
        200
    );
    let cli = env!("CARGO_BIN_EXE_wbg");
    let page = run_wbg_cli(cli, temp.path(), &["dm", "pending"]);
    let messages = page["messages"].as_array().unwrap();
    let ids: Vec<_> = messages
        .iter()
        .map(|msg| msg["message_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        (1..=32)
            .rev()
            .map(|i| format!("pending-{i:02}"))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        messages[0],
        json!({
            "message_id": "pending-32",
            "contact_id": contact_id,
            "receipt_state": "accepted_by_carrier",
            "created_at_ms": created_at_ms,
            "retry": { "attempts": 3, "next_retry_ms": next_retry_ms }
        })
    );
    assert_eq!(messages[1]["contact_id"], "contact-b");
    assert_eq!(messages[1]["receipt_state"], "queued_local");
    assert_eq!(messages[1]["retry"]["attempts"], 3);
    assert!(messages[2]["retry"].is_null());
    let cursor = page["next_before"].as_str().unwrap();
    let older = run_wbg_cli(cli, temp.path(), &["dm", "pending", "--before", cursor]);
    assert_eq!(older["messages"].as_array().unwrap().len(), 1);
    assert_eq!(older["messages"][0]["message_id"], "pending-00");
    assert!(older["next_before"].is_null());
    assert_eq!(api.post(path, json!({ "before": "invalid" })).await.0, 400);

    let ui = daemon
        .spawn_ui_gateway("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let cookie = pair_ui_gateway(&daemon, ui).await;
    assert_eq!(
        ui_gateway_request(ui, "GET", "/api/v1/status", Some(&cookie), None)
            .await
            .0,
        200
    );
    assert_eq!(
        ui_gateway_request(ui, "POST", path, Some(&cookie), Some(&json!({})))
            .await
            .0,
        404
    );
    daemon.shutdown().await;
}

#[tokio::test]
async fn direct_message_history_pages_are_bounded_and_contact_scoped() {
    use wbg_vault::{ContactRecord, MessageRecord, MessageScopeKind, ReceiptState};

    let temp = TempDir::new().unwrap();
    let mut daemon = DaemonHandle::spawn(fast_daemon_config(temp.path(), false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&daemon);
    let passphrase = "history-page-fixture";
    let path = "/api/v1/dms/history-contact/messages";
    let unread_path = "/api/v1/dms/history-contact/first-unread";
    let (status, account) = api
        .post(
            "/api/v1/account/create",
            json!({ "alias": "History fixture", "passphrase": passphrase }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);
    assert_eq!(api.post(path, json!({})).await.0, 403);
    assert_eq!(api.get(unread_path).await.0, 403);

    let vault = VaultDb::open_existing(temp.path(), passphrase.as_bytes()).unwrap();
    vault
        .upsert_contact(&ContactRecord {
            contact_id: "history-contact".into(),
            alias: "History peer".into(),
            descriptor_cbor: Vec::new(),
            safety_code: String::new(),
            verified: false,
            route_blob: Vec::new(),
            dht_record_cap_opt: None,
            updated_at_ms: 100,
        })
        .unwrap();
    let mut record = MessageRecord {
        message_id: String::new(),
        scope_kind: MessageScopeKind::Dm,
        scope_id: "history-contact".into(),
        thread_root_id: None,
        reply_to_id: None,
        sender_id: account["account_id"].as_str().unwrap().to_owned(),
        sender_alias: "History fixture".into(),
        body: "Fixture message".into(),
        attachments_json: "[]".into(),
        embed_json: String::new(),
        receipt_state: ReceiptState::DeliveredToRecipient,
        deleted: false,
        edited_at_ms: None,
        created_at_ms: 100,
    };
    for index in (0..35).rev() {
        record.message_id = format!("history-{index:02}");
        record.sender_id = if index <= 2 || index == 34 {
            "history-contact"
        } else {
            account["account_id"].as_str().unwrap()
        }
        .to_owned();
        record.deleted = index == 1;
        record.receipt_state = if index == 0 {
            ReceiptState::ReadByRecipient
        } else {
            ReceiptState::DeliveredToRecipient
        };
        assert_eq!(vault.put_message(&record).unwrap(), !record.deleted);
    }
    record.message_id = "other-contact-message".into();
    record.scope_id = "other-contact".into();
    record.sender_id = record.scope_id.clone();
    record.receipt_state = ReceiptState::DeliveredToRecipient;
    assert!(vault.put_message(&record).unwrap());
    drop(vault);
    assert_eq!(
        api.post(
            "/api/v1/account/unlock",
            json!({ "passphrase": passphrase })
        )
        .await
        .0,
        200
    );

    let (status, page) = api.post(path, json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(page["messages"].as_array().unwrap().len(), 32);
    assert_eq!(page["messages"][0]["message_id"], "history-03");
    assert_eq!(page["messages"][31]["message_id"], "history-34");
    assert_eq!(page["next_before"], "100:history-03");

    let (status, older) = api
        .post(path, json!({ "before": page["next_before"] }))
        .await;
    assert_eq!(status, 200);
    assert_eq!(older["messages"].as_array().unwrap().len(), 3);
    assert_eq!(older["messages"][0]["message_id"], "history-00");
    assert_eq!(older["messages"][2]["message_id"], "history-02");
    assert!(older["next_before"].is_null());

    let (status, anchored) = api.post(path, json!({ "message_id": "history-01" })).await;
    assert_eq!(status, 200);
    assert_eq!(anchored["messages"].as_array().unwrap().len(), 2);
    assert_eq!(anchored["messages"][1]["message_id"], "history-01");
    assert_eq!(
        api.post(path, json!({ "message_id": "other-contact-message" }))
            .await
            .0,
        404
    );
    assert_eq!(
        api.post(
            path,
            json!({ "before": page["next_before"], "message_id": "history-01" })
        )
        .await
        .0,
        400
    );
    assert_eq!(
        api.get(path).await.1["messages"].as_array().unwrap().len(),
        35
    );
    let ui = daemon
        .spawn_ui_gateway("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(
        ui_gateway_request(ui, "POST", path, None, Some(&json!({})))
            .await
            .0,
        401
    );
    let cookie = pair_ui_gateway(&daemon, ui).await;
    let (status, _, raw) =
        ui_gateway_request(ui, "POST", path, Some(&cookie), Some(&json!({}))).await;
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap(), page);

    let (status, first_unread) = api.get(unread_path).await;
    assert_eq!(status, 200);
    assert_eq!(first_unread["start_message_id"], "history-02");
    assert_eq!(first_unread["messages"].as_array().unwrap().len(), 32);
    assert_eq!(first_unread["messages"][0]["message_id"], "history-02");
    assert_eq!(first_unread["messages"][31]["message_id"], "history-33");
    assert_eq!(first_unread["next_before"], "100:history-02");
    assert_eq!(
        api.post(path, json!({ "start_at": "other-contact-message" }))
            .await
            .0,
        404
    );
    assert_eq!(
        api.get("/api/v1/dms/other-contact/first-unread").await.1["start_message_id"],
        Value::Null
    );

    let read_path = "/api/v1/dms/history-contact/read";
    assert_eq!(
        api.post(read_path, json!({ "message_id": "history-02" }))
            .await
            .0,
        200
    );
    let (_, restored) = api.post(path, json!({ "start_at": "history-02" })).await;
    assert_eq!(restored["start_message_id"], "history-02");
    assert_eq!(restored["messages"][0]["receipt_state"], "ReadByRecipient");
    assert_eq!(
        api.get(unread_path).await.1["start_message_id"],
        "history-34"
    );
    assert_eq!(
        api.post(read_path, json!({ "message_id": "history-34" }))
            .await
            .0,
        200
    );
    assert_eq!(
        api.get(unread_path).await,
        (
            200,
            json!({ "start_message_id": null, "messages": [], "next_before": null }),
        )
    );
    daemon.shutdown().await;
}

#[tokio::test]
async fn media_compact_requires_stopped_daemon_and_preserves_retained_blocks() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("media-compact");
    let cli = env!("CARGO_BIN_EXE_wbg");
    let try_compact = |path: &Path| {
        Command::new(cli)
            .arg("--data-dir")
            .arg(path)
            .args(["media", "compact"])
            .output()
            .unwrap()
    };
    assert!(!try_compact(&dir).status.success());
    assert!(!dir.exists());

    let daemon = DaemonHandle::spawn(fast_daemon_config(&dir, true))
        .await
        .unwrap();
    let block_dir = dir.join("blocks");
    let store = BlockStore::open_default(&block_dir).unwrap();
    let retained = b"retained ciphertext";
    let retained_cid = *blake3::hash(retained).as_bytes();
    store
        .put_attachment_blob(&retained_cid, &[retained], None)
        .unwrap();
    let relay_key = [19; 32];
    let expiry = i64::MAX as u64;
    store
        .put_opaque_replica_with_deadline(&relay_key, &[retained], Some(expiry))
        .unwrap();

    let bulk = vec![vec![31; 65_536]; 8];
    let bulk_cid = blake3::hash(&bulk.concat());
    store
        .put_attachment_blob(bulk_cid.as_bytes(), &bulk, None)
        .unwrap();
    assert_eq!(
        store.delete_attachment_copy(bulk_cid.as_bytes()).unwrap(),
        bulk.len()
    );
    drop(store);
    let file = block_dir.join(wbg_vault::blockstore::BLOCKS_DB_FILENAME);
    let before = std::fs::metadata(&file).unwrap().len();
    let busy = try_compact(&dir);
    assert!(!busy.status.success());
    assert!(String::from_utf8_lossy(&busy.stderr).contains("stop Wobbegong"));
    assert_eq!(std::fs::metadata(&file).unwrap().len(), before);

    daemon.shutdown().await;
    let report = run_wbg_cli(cli, &dir, &["media", "compact"]);
    let after = std::fs::metadata(&file).unwrap().len();
    assert!(after < before);
    assert_eq!(
        report,
        json!({
            "database_bytes_before": before,
            "database_bytes_after": after,
            "database_bytes_reclaimed": before - after,
        })
    );
    let store = BlockStore::open_default(&block_dir).unwrap();
    let local = store
        .local_attachment_copy(&retained_cid, retained.len() as u64)
        .unwrap()
        .unwrap();
    assert!(!local.damaged);
    assert_eq!(
        store.get_chunk(&retained_cid, 0).unwrap().as_deref(),
        Some(retained.as_slice())
    );
    assert_eq!(
        store.opaque_replica_chunk(&relay_key, 0).unwrap(),
        Some((retained.to_vec(), Some(expiry)))
    );
    assert!(store.get_chunk(bulk_cid.as_bytes(), 0).unwrap().is_none());
}

fn run_wbg_cli_with_stdin(
    bin: &str,
    data_dir: &Path,
    args: &[&str],
    input: &[u8],
) -> std::process::Output {
    let mut child = Command::new(bin)
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("execute wbg CLI");
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[tokio::test]
async fn saved_media_limit_is_used_on_restart_unless_overridden() {
    let cli = env!("CARGO_BIN_EXE_wbg");
    let daemon = env!("CARGO_BIN_EXE_wbgd");
    let desktop = env!("CARGO_BIN_EXE_wobbegong");
    let vault = TempDir::new().unwrap();
    let mib = 1024 * 1024;
    let retained_chunk = [0x47; 65_536];
    let retained = [retained_chunk.as_slice(); 17];
    let retained_bytes = (retained_chunk.len() * retained.len()) as u64;
    let store = BlockStore::open_default(&vault.path().join("blocks")).unwrap();
    let cid = blake3::hash(&retained.concat());
    store
        .put_attachment_blob(cid.as_bytes(), &retained, None)
        .unwrap();
    drop(store);
    let mut configured = 256;
    let mut saved_relay_limit = Ok(None);
    let check_relay_limit = |storage: &Value, running, saved: Result<Option<u64>, ()>| {
        assert_eq!(storage["relay_copy_limit"].as_u64(), running);
        assert_eq!(
            storage["configured_relay_copy_limit_unavailable"].as_bool(),
            saved.is_err().then_some(true)
        );
        assert_eq!(
            storage["configured_relay_copy_limit"].as_u64(),
            saved.ok().flatten()
        );
    };

    for (binary, flags, quota, setting, relay_limit, relay_change) in [
        (daemon, &[][..], 256, Some("512"), None, Some("2")),
        (
            desktop,
            &["--no-open", "--ui-port", "0", "--media-relay-limit=0"][..],
            512,
            None,
            Some(0),
            None,
        ),
        (daemon, &[][..], 512, None, Some(2), Some("0")),
        (
            daemon,
            &["--media-quota-mib=256", "--media-relay-limit", "2"][..],
            256,
            Some("default"),
            Some(2),
            Some("corrupt fixture"),
        ),
        (
            desktop,
            &["--no-open", "--ui-port", "0"][..],
            256,
            None,
            Some(0),
            Some("default"),
        ),
        (daemon, &[][..], 256, None, None, None),
        (daemon, &["--media-quota-mib=1"][..], 1, None, None, None),
    ] {
        let child = RunningDaemon(
            Command::new(binary)
                .arg("--data-dir")
                .arg(vault.path())
                .arg("--offline")
                .args(flags)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_until(Duration::from_secs(3), || async {
            read_daemon_ipc_file(vault.path()).is_ok()
        })
        .await;
        let status = || run_wbg_cli(cli, vault.path(), &["status"]);
        let before = status();
        assert_eq!(before["media_storage"]["quota_bytes"], quota * mib);
        assert_eq!(before["media_storage"]["used_bytes"], retained_bytes);
        let over_quota = retained_bytes.saturating_sub(quota * mib);
        assert_eq!(
            before["media_storage"]["over_quota_bytes"].as_u64(),
            (over_quota > 0).then_some(over_quota)
        );
        assert_eq!(
            before["media_storage"]["available_bytes"],
            (quota * mib).saturating_sub(retained_bytes)
        );
        check_relay_limit(&before["media_storage"], relay_limit, saved_relay_limit);
        assert_eq!(
            before["media_storage"]["configured_quota_bytes"],
            configured * mib
        );
        if let Some(setting) = setting {
            let saved = run_wbg_cli(cli, vault.path(), &["media", "limit", setting]);
            assert_eq!(saved, run_wbg_cli(cli, vault.path(), &["media", "limit"]));
            assert_eq!(saved["saved_limit_mib"].as_u64(), setting.parse().ok());
            configured = setting.parse().unwrap_or(256);
            let after = status();
            assert_eq!(after["media_storage"]["quota_bytes"], quota * mib);
            assert_eq!(
                after["media_storage"]["configured_quota_bytes"],
                configured * mib
            );
        }
        if setting == Some("default") {
            std::fs::write(vault.path().join("media-limit-mib"), b"incomplete setting").unwrap();
            let invalid = status();
            assert_eq!(invalid["media_storage"]["quota_bytes"], quota * mib);
            assert_eq!(
                invalid["media_storage"]["configured_quota_unavailable"],
                true
            );
            assert!(
                invalid["media_storage"]
                    .get("configured_quota_bytes")
                    .is_none()
            );
            run_wbg_cli(cli, vault.path(), &["media", "limit", "default"]);
        }
        if let Some(change) = relay_change {
            if change == "corrupt fixture" {
                std::fs::write(vault.path().join("media-relay-limit"), b"incomplete").unwrap();
                saved_relay_limit = Err(());
            } else {
                let saved = run_wbg_cli(cli, vault.path(), &["media", "relay-limit", change]);
                assert_eq!(
                    saved,
                    run_wbg_cli(cli, vault.path(), &["media", "relay-limit"])
                );
                assert_eq!(saved["applies_on_restart"], true);
                saved_relay_limit = Ok(change.parse().ok());
                assert_eq!(
                    saved["saved_relay_copy_limit"].as_u64(),
                    saved_relay_limit.unwrap()
                );
            }
            check_relay_limit(&status()["media_storage"], relay_limit, saved_relay_limit);
        }
        drop(child);
        std::fs::remove_file(vault.path().join("daemon-ipc.json")).unwrap();
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn wbgd_and_wbg_cli_binaries_end_to_end() {
    let daemon_exe = env!("CARGO_BIN_EXE_wbgd");
    let cli_exe = env!("CARGO_BIN_EXE_wbg");
    let tmp = TempDir::new().unwrap();

    // `wbgd` MUST refuse non-127.0.0.1 `--ipc-addr` and exit nonzero immediately.
    let bad_status = Command::new(daemon_exe)
        .args([
            "--data-dir",
            tmp.path().join("bad-cli").to_str().unwrap(),
            "--ipc-addr",
            "0.0.0.0:19876",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!bad_status.success());

    // Run two personal clients and an independent, accountless router.
    let dir_a = tmp.path().join("cli-alice");
    let dir_b = tmp.path().join("cli-bob");
    let dir_router = tmp.path().join("cli-router");

    let start = |dir: &Path, options: &[&str]| {
        RunningDaemon(
            Command::new(daemon_exe)
                .arg("--data-dir")
                .arg(dir)
                .args(["--listen-addr", "127.0.0.1:0"])
                .args(options)
                .env("TOKIO_WORKER_THREADS", "2")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    let mut proc_a = start(&dir_a, &[]);
    let mut proc_b = start(&dir_b, &[]);
    let mut router = start(
        &dir_router,
        &[
            "--relay",
            "--relay-retention-hours=24",
            "--media-quota-mib=3",
            "--relay-local-reserve-mib=1",
        ],
    );

    wait_until(Duration::from_secs(10), || async {
        [&dir_a, &dir_b, &dir_router]
            .into_iter()
            .all(|dir| read_daemon_ipc_file(dir).is_ok())
    })
    .await;

    let router_status = run_wbg_cli(cli_exe, &dir_router, &["status"]);
    assert_eq!(router_status["unlocked"], false);
    assert_eq!(
        router_status["media_storage"],
        json!({
            "used_bytes": 0,
            "quota_bytes": 3145728,
            "configured_quota_bytes": 268435456,
            "available_bytes": 3145728,
            "relay_local_reserve_bytes": 1048576,
            "relay_available_bytes": 2097152,
            "relay_reserved_bytes": 0,
            "relay_free_upload_slots": 32,
            "relay_new_copy_limit_bytes": 2097152,
            "relay_uploads_paused": false,
            "relay_active_copies": 0,
            "relay_active_bytes": 0,
            "relay_expired_bytes": 0,
            "relay_retention_hours": 24
        })
    );
    let relay_api = IpcTestClient::from_data_dir(&dir_router);
    assert_eq!(
        relay_api
            .post(
                "/api/v1/account/create",
                json!({"alias": "Router", "passphrase": "router-must-refuse"}),
            )
            .await
            .0,
        403
    );
    assert_eq!(
        VaultDb::inspect_files(&dir_router),
        wbg_vault::VaultFiles::Missing
    );
    assert_eq!(
        relay_api
            .post("/api/v1/media/reclaim-expired-relay", json!({}))
            .await
            .0,
        403
    );
    assert_eq!(
        run_wbg_cli(
            cli_exe,
            &dir_router,
            &["media", "reclaim-expired-relay", "--consent"]
        ),
        json!({"replicas_removed": 0, "ciphertext_bytes_freed": 0})
    );
    let ordinary_api = IpcTestClient::from_data_dir(&dir_b);
    assert_eq!(
        ordinary_api
            .post(
                "/api/v1/media/reclaim-expired-relay",
                json!({"user_consented": true})
            )
            .await
            .0,
        403
    );
    let router_addr = router_status["listen_addr"].as_str().unwrap();

    let create_a = run_wbg_cli_with_stdin(
        cli_exe,
        &dir_a,
        &[
            "account",
            "create",
            "--alias",
            "CliAlice",
            "--passphrase-stdin",
        ],
        b" cli-pw-a \r\n",
    );
    assert!(create_a.status.success());
    let acct_a: Value = serde_json::from_slice(&create_a.stdout).unwrap();
    run_wbg_cli(cli_exe, &dir_a, &["account", "lock"]);
    let without_terminal = run_wbg_cli_with_stdin(cli_exe, &dir_a, &["account", "unlock"], b"");
    assert_eq!(without_terminal.status.code(), Some(2));
    assert!(without_terminal.stdout.is_empty());
    assert!(String::from_utf8_lossy(&without_terminal.stderr).contains("--passphrase-stdin"));
    let unlock_args = ["account", "unlock", "--passphrase-stdin"];
    let empty = run_wbg_cli_with_stdin(cli_exe, &dir_a, &unlock_args, b"");
    assert!(!empty.status.success());
    assert!(empty.stdout.is_empty());
    assert_eq!(run_wbg_cli(cli_exe, &dir_a, &["status"])["unlocked"], false);
    let unlocked = run_wbg_cli_with_stdin(cli_exe, &dir_a, &unlock_args, b" cli-pw-a \n");
    assert!(unlocked.status.success());
    let restored: Value = serde_json::from_slice(&unlocked.stdout).unwrap();
    assert_eq!(acct_a["account_id"], restored["account_id"]);
    let acct_b = run_wbg_cli(
        cli_exe,
        &dir_b,
        &[
            "account",
            "create",
            "--alias",
            "CliBob",
            "--passphrase",
            "cli-pw-b",
        ],
    );
    let alice_id = acct_a["account_id"].as_str().unwrap().to_string();
    let bob_id = acct_b["account_id"].as_str().unwrap().to_string();

    let invitation = router_status["relay_peer_spec"].as_str().unwrap();
    for group in ["router", "relay"] {
        let exported = run_wbg_cli_with_stdin(cli_exe, &dir_router, &[group, "invite"], b"");
        assert!(exported.status.success());
        assert_eq!(exported.stdout, format!("{invitation}\n").as_bytes());
    }
    let connect = |spec: &str| {
        run_wbg_cli_with_stdin(cli_exe, &dir_b, &["peers", "connect", spec, "--relay"], b"")
    };
    let unknown = connect(router_addr);
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("HOST:PORT#KEY"));
    assert!(wbg_daemon::load_saved_relays(&dir_b).is_empty());
    for dir in [&dir_a, &dir_b] {
        let connection = run_wbg_cli(cli_exe, dir, &["peers", "connect", invitation, "--relay"]);
        assert_eq!(connection["connected"], true);
    }
    let wrong = wbg_overlay::RouteHop::new(router_addr, [42; 32]).to_peer_spec();
    let mismatch = connect(&wrong);
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("Keep any saved key"));
    assert_eq!(wbg_daemon::load_saved_relays(&dir_b), [invitation]);
    assert!(connect(router_addr).status.success());

    let inv = run_wbg_cli(cli_exe, &dir_a, &["invites", "create"]);
    let code = inv["invite_code"].as_str().unwrap().to_string();
    let accepted = run_wbg_cli(cli_exe, &dir_b, &["invites", "accept", &code]);
    assert_eq!(accepted["contact_id"], alice_id);

    wait_until(Duration::from_secs(8), || async {
        let list = run_wbg_cli(cli_exe, &dir_a, &["contacts", "list"]);
        list["contacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["contact_id"] == bob_id)
    })
    .await;

    let sent = run_wbg_cli(
        cli_exe,
        &dir_b,
        &["dm", "send", &alice_id, "CLI end-to-end hello!"],
    );
    let dm_id = sent["message"]["message_id"].as_str().unwrap().to_string();

    wait_until(Duration::from_secs(8), || async {
        let msgs = run_wbg_cli(cli_exe, &dir_a, &["dm", "list", &bob_id]);
        msgs["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["message_id"] == dm_id && m["body"] == "CLI end-to-end hello!")
    })
    .await;

    // Cleanly terminate subprocesses (`SIGTERM` on Unix) and verify `daemon-ipc.json` cleanup.
    for (process, dir) in [
        (&mut proc_a, &dir_a),
        (&mut proc_b, &dir_b),
        (&mut router, &dir_router),
    ] {
        #[cfg(unix)]
        assert!(
            Command::new("kill")
                .args(["-TERM", &process.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        #[cfg(not(unix))]
        process.0.kill().unwrap();
        process.0.wait().unwrap();
        if cfg!(unix) {
            assert!(
                !dir.join("daemon-ipc.json").exists(),
                "SIGTERM clean shutdown must remove daemon-ipc.json"
            );
        }
    }
}

// -----------------------------------------------------------------------------
// 4. Turnkey `clients/wobbegong-secure/launch.py` <-> Real `wbgd` Integration
// -----------------------------------------------------------------------------

async fn ui_gateway_request(
    ui_addr: SocketAddr,
    method: &str,
    path: &str,
    cookie_opt: Option<&str>,
    body_opt: Option<&Value>,
) -> (u16, String, Vec<u8>) {
    let headers = cookie_opt.map_or_else(String::new, |cookie| {
        format!("Cookie: {cookie}\r\nX-Wbg-Ui-Request: 1\r\n")
    });
    ui_gateway_with_headers(ui_addr, method, path, &headers, body_opt).await
}

async fn ui_gateway_with_headers(
    ui_addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &str,
    body_opt: Option<&Value>,
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(ui_addr).await.unwrap();
    let body_bytes = body_opt.map(|v| serde_json::to_vec(v).unwrap());
    let mut raw_req =
        format!("{method} {path} HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n");
    raw_req.push_str(headers);
    if let Some(b) = &body_bytes {
        let _ = write!(
            raw_req,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        );
    }
    raw_req.push_str("\r\n");
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    if let Some(b) = &body_bytes {
        stream.write_all(b).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let hdr_text = std::str::from_utf8(&resp[..split]).unwrap().to_string();
    let first_line = hdr_text.lines().next().unwrap();
    let status = first_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, hdr_text, resp[split + 4..].to_vec())
}

async fn pair_ui_gateway(daemon: &DaemonHandle, ui_addr: SocketAddr) -> String {
    let (status, headers, body) = ui_gateway_request(ui_addr, "GET", "/", None, None).await;
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("Connect this browser"));
    assert!(!headers.to_ascii_lowercase().contains("set-cookie:"));
    assert_eq!(
        ui_gateway_request(ui_addr, "GET", "/api/v1/status", None, None)
            .await
            .0,
        401
    );

    let owner = IpcTestClient::from_handle(daemon);
    let (status, issued) = owner.post("/api/v1/ui/access-code", json!({})).await;
    assert_eq!(status, 200);
    let code = issued["code"].as_str().unwrap();
    let form = format!("code={code}");
    let mut stream = TcpStream::connect(ui_addr).await.unwrap();
    let request = format!(
        "POST /pair HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{form}",
        form.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    let cookie = response
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .and_then(|line| line.split(';').next())
        .unwrap();
    let proof = response
        .split_once(r#"name="wbg-origin-proof" content=""#)
        .and_then(|(_, body)| body.split_once('"'))
        .unwrap()
        .0;
    format!("{cookie}\r\nX-Wbg-Ui-Session: {proof}")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn turnkey_launch_py_gateway_with_real_wbgd() {
    let daemon_exe = env!("CARGO_BIN_EXE_wbgd");
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let launch_py = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("clients/wobbegong-secure/launch.py");
    assert!(launch_py.is_file(), "launch.py must exist");

    let tmp = TempDir::new().unwrap();
    let ui_data_dir = tmp.path().join("ui-node");

    let mut gateway_child = Command::new("python3")
        .args([
            launch_py.to_str().unwrap(),
            "--data-dir",
            ui_data_dir.to_str().unwrap(),
            "--ui-port",
            "0",
            "--daemon-bin",
            daemon_exe,
            "--listen-addr",
            "127.0.0.1:0",
            "--no-browser",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = gateway_child.stdout.take().unwrap();
    let banner = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || {
            use std::io::BufRead as _;
            let mut std_reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            std_reader.read_line(&mut line).unwrap();
            line
        }),
    )
    .await
    .expect("launch.py banner timeout")
    .expect("launch.py banner join");
    assert!(
        banner.contains("http://127.0.0.1:"),
        "unexpected launch.py banner: {banner}"
    );
    let url_part = banner
        .split_whitespace()
        .find(|tok| tok.starts_with("http://127.0.0.1:"))
        .unwrap();
    let ui_addr: SocketAddr = url_part
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .parse()
        .unwrap();

    // 1. Fetch `/` from `launch.py` to obtain the HttpOnly `wbg_ui_session` cookie.
    let (index_code, index_hdrs, index_body) =
        ui_gateway_request(ui_addr, "GET", "/", None, None).await;
    assert_eq!(index_code, 200);
    assert!(
        std::str::from_utf8(&index_body)
            .unwrap()
            .contains("Wobbegong")
    );
    let session_cookie = index_hdrs
        .lines()
        .find_map(|line| {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("set-cookie:") {
                let raw = line.split_once(':')?.1.trim();
                Some(raw.split(';').next()?.trim().to_string())
            } else {
                None
            }
        })
        .expect("Set-Cookie wbg_ui_session header");

    // 2. Proxy `GET /api/v1/status` through `launch.py` -> real `wbgd`.
    let (status_code, _, status_bytes) = ui_gateway_request(
        ui_addr,
        "GET",
        "/api/v1/status",
        Some(&session_cookie),
        None,
    )
    .await;
    assert_eq!(status_code, 200);
    let status_payload: Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_payload["unlocked"], false);

    // 3. Open browser-style NDJSON stream (`POST /api/v1/events`) through `launch.py`!
    let mut ev_stream = TcpStream::connect(ui_addr).await.unwrap();
    let ev_req = format!(
        "POST /api/v1/events HTTP/1.1\r\nHost: {ui_addr}\r\nCookie: {session_cookie}\r\nX-Wbg-Ui-Request: 1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{{}}"
    );
    ev_stream.write_all(ev_req.as_bytes()).await.unwrap();
    ev_stream.flush().await.unwrap();
    let mut ev_reader = BufReader::new(ev_stream);
    let mut status_hdr = String::new();
    ev_reader.read_line(&mut status_hdr).await.unwrap();
    assert!(status_hdr.contains("200"), "NDJSON stream must return 200");
    loop {
        let mut h = String::new();
        ev_reader.read_line(&mut h).await.unwrap();
        if h == "\r\n" {
            break;
        }
    }
    // Read initial chunk (`peer_status`).
    let mut chunk_sz_line = String::new();
    ev_reader.read_line(&mut chunk_sz_line).await.unwrap();
    let first_sz = usize::from_str_radix(chunk_sz_line.trim(), 16).unwrap();
    let mut first_chunk = vec![0u8; first_sz];
    ev_reader.read_exact(&mut first_chunk).await.unwrap();
    let first_ev: Value = serde_json::from_slice(
        std::str::from_utf8(&first_chunk)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(first_ev["event"], "peer_status");

    // 4. Create account + Space + Channel + Message through `launch.py` proxy!
    let (acc_code, _, acc_bytes) = ui_gateway_request(
        ui_addr,
        "POST",
        "/api/v1/account/create",
        Some(&session_cookie),
        Some(&json!({ "alias": "BrowserUser", "passphrase": "ui-gateway-passphrase" })),
    )
    .await;
    assert_eq!(acc_code, 200);
    let acc_json: Value = serde_json::from_slice(&acc_bytes).unwrap();
    assert_eq!(acc_json["alias"], "BrowserUser");

    let (space_code, _, space_bytes) = ui_gateway_request(
        ui_addr,
        "POST",
        "/api/v1/spaces",
        Some(&session_cookie),
        Some(&json!({ "name": "Gateway Guild" })),
    )
    .await;
    assert_eq!(space_code, 200);
    let space_payload: Value = serde_json::from_slice(&space_bytes).unwrap();
    let space_id = space_payload["space"]["space_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (chan_code, _, chan_bytes) = ui_gateway_request(
        ui_addr,
        "POST",
        &format!("/api/v1/spaces/{}/channels", pct_seg(&space_id)),
        Some(&session_cookie),
        Some(&json!({ "name": "general", "kind": "text" })),
    )
    .await;
    assert_eq!(chan_code, 200);
    let chan_payload: Value = serde_json::from_slice(&chan_bytes).unwrap();
    let general_chan = chan_payload["channel"]["channel_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (msg_code, _, _) = ui_gateway_request(
        ui_addr,
        "POST",
        &format!("/api/v1/channels/{}/send", pct_seg(&general_chan)),
        Some(&session_cookie),
        Some(&json!({ "body": "Sent through launch.py gateway!" })),
    )
    .await;
    assert_eq!(msg_code, 200);

    drop(ev_reader);
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &gateway_child.id().to_string()])
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = gateway_child.kill();
    }
    let _ = tokio::task::spawn_blocking(move || gateway_child.wait()).await;
}

// -----------------------------------------------------------------------------
// 5. Handle Registration (`user@domain`), FirstClaimant Anti-Hijack, Direct X3DH
//    Resolution & Vaultless Relay DHT Persistence Across Restart
// -----------------------------------------------------------------------------

#[tokio::test]
async fn public_handle_directory_requires_explicit_opt_in() {
    let tmp = TempDir::new().unwrap();
    let relay = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay"), true))
        .await
        .unwrap();
    let relay_addr = relay.overlay().listen_addr_string();
    let private = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("private"), false))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&private);
    let (create_code, create_body) = api
        .post(
            "/api/v1/account/create",
            json!({
                "alias": "PrivateAlice",
                "passphrase": "private-alice-passphrase",
                "home_domain": relay_addr,
            }),
        )
        .await;
    assert_eq!(create_code, 200);
    assert!(create_body["address"].is_null());
    let (_, status) = api.get("/api/v1/status").await;
    assert_eq!(status["public_handle_publication_enabled"], false);
    assert!(status["account"]["address"].is_null());
    let cap =
        wbg_dht::derive_handle_lookup_capability(&format!("privatealice@{relay_addr}")).unwrap();
    let relay_hop = private.overlay().relay_peers().await[0].clone();
    let get = || {
        private.overlay().call_direct(
            &relay_hop,
            wbg_overlay::AppCall::DhtGet {
                record_id: cap.record_id.to_bytes(),
                subkey: wbg_dht::HANDLE_DIRECTORY_SUBKEY,
            },
        )
    };
    assert!(matches!(
        get().await.unwrap(),
        wbg_overlay::AppReply::DhtGetResult {
            signed_subkey_cbor: None,
            ..
        }
    ));
    assert_eq!(api.post("/api/v1/account/lock", json!({})).await.0, 200);
    assert_eq!(
        api.post(
            "/api/v1/account/unlock",
            json!({ "passphrase": "private-alice-passphrase" }),
        )
        .await
        .0,
        200
    );
    assert!(matches!(
        get().await.unwrap(),
        wbg_overlay::AppReply::DhtGetResult {
            signed_subkey_cbor: None,
            ..
        }
    ));
    private.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn private_default_does_not_republish_cached_public_handle_to_new_relay() {
    let tmp = TempDir::new().unwrap();
    let relay_one = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay-one"), true))
        .await
        .unwrap();
    let relay_one_addr = relay_one.overlay().listen_addr_string();
    let account_dir = tmp.path().join("account");
    let public = DaemonHandle::spawn(public_handle_daemon_config(&account_dir))
        .await
        .unwrap();
    let public_api = IpcTestClient::from_handle(&public);
    // Pin a working route without selecting a public directory.
    let pin = relay_one.peer_spec();
    assert_eq!(
        public_api
            .post("/api/v1/peers/connect", json!({"addr": pin, "relay": true}))
            .await
            .0,
        200
    );
    let address = format!("alice@{relay_one_addr}");
    let cap = wbg_dht::derive_handle_lookup_capability(&address).unwrap();
    let relay_one_hop = public.overlay().relay_peers().await[0].clone();
    let handle_path = "/api/v1/account/public-handle";
    let lookup = || {
        public.overlay().call_direct(
            &relay_one_hop,
            AppCall::DhtGet {
                record_id: cap.record_id.to_bytes(),
                subkey: wbg_dht::HANDLE_DIRECTORY_SUBKEY,
            },
        )
    };
    for (path, request) in [
        (
            "/api/v1/account/create",
            json!({"alias": "Alice", "passphrase": "alice-handle-passphrase"}),
        ),
        (
            "/api/v1/account/unlock",
            json!({"passphrase": "alice-handle-passphrase"}),
        ),
    ] {
        let (code, account) = public_api.post(path, request).await;
        assert_eq!(code, 200);
        assert!(account["address"].is_null());
        let (_, status) = public_api.get("/api/v1/status").await;
        assert_eq!(status["relay_addr"], relay_one_addr);
        assert!(status["account"]["address"].is_null());
        let (code, settings) = public_api.get(handle_path).await;
        assert_eq!(code, 200);
        assert_eq!(settings["launch_enabled"], true);
        assert_eq!(settings["home_selected"], false);
        assert_eq!(settings["publishing"], false);
        assert_eq!(settings["tracked_destinations"], 0);
        if path == "/api/v1/account/create" {
            assert_eq!(
                public_api.post("/api/v1/account/lock", json!({})).await.0,
                200
            );
        }
    }
    assert_eq!(
        public_api
            .post(handle_path, json!({"action":"publish"}))
            .await
            .0,
        409
    );
    assert_eq!(
        public_api.get(handle_path).await.1["tracked_destinations"],
        0
    );
    assert!(matches!(
        lookup().await.unwrap(),
        AppReply::DhtGetResult {
            signed_subkey_cbor: None,
            ..
        }
    ));

    let (code, selected) = public_api
        .post("/api/v1/server/select", json!({"domain": pin}))
        .await;
    assert_eq!(code, 200);
    assert_eq!(selected["account"]["address"], address);
    let (_, settings) = public_api.get(handle_path).await;
    assert_eq!(settings["home_selected"], true);
    assert_eq!(settings["publishing"], true);
    assert_eq!(settings["tracked_destinations"], 1);
    let AppReply::DhtGetResult {
        signed_subkey_cbor: Some(original),
        ..
    } = lookup().await.unwrap()
    else {
        panic!("missing public card")
    };
    public.shutdown().await;
    relay_one.shutdown().await;

    let relay_two = DaemonHandle::spawn(fast_daemon_config(&tmp.path().join("relay-two"), true))
        .await
        .unwrap();
    let relay_two_addr = relay_two.overlay().listen_addr_string();
    let private = DaemonHandle::spawn(fast_daemon_config(&account_dir, false))
        .await
        .unwrap();
    let private_api = IpcTestClient::from_handle(&private);
    assert_eq!(
        private_api
            .post(
                "/api/v1/account/unlock",
                json!({ "passphrase": "alice-handle-passphrase" })
            )
            .await
            .0,
        200
    );
    assert_eq!(
        private_api
            .post(
                "/api/v1/peers/connect",
                json!({ "addr": relay_two_addr, "relay": true })
            )
            .await
            .0,
        200
    );
    let relay_two_hop = private.overlay().relay_peers().await[0].clone();
    let (code, pending) = private_api
        .post(handle_path, json!({"action":"withdraw"}))
        .await;
    assert_eq!(code, 200);
    assert_eq!(pending["pending_withdrawals"], 1);
    assert_eq!(
        private_api
            .post(handle_path, json!({"action":"publish"}))
            .await
            .0,
        403
    );
    assert!(matches!(
        private
            .overlay()
            .call_direct(
                &relay_two_hop,
                wbg_overlay::AppCall::DhtGet {
                    record_id: cap.record_id.to_bytes(),
                    subkey: wbg_dht::HANDLE_DIRECTORY_SUBKEY,
                }
            )
            .await
            .unwrap(),
        wbg_overlay::AppReply::DhtGetResult {
            signed_subkey_cbor: None,
            ..
        }
    ));
    private.shutdown().await;
    relay_two.shutdown().await;

    // A restart with the original launch flag must not undo a withdrawal.
    let renewed = DaemonHandle::spawn(public_handle_daemon_config(&account_dir))
        .await
        .unwrap();
    let api = IpcTestClient::from_handle(&renewed);
    let (code, account) = api
        .post(
            "/api/v1/account/unlock",
            json!({
                "passphrase":"alice-handle-passphrase"
            }),
        )
        .await;
    assert_eq!(code, 200);
    assert!(account["address"].is_null());
    assert_eq!(api.get(handle_path).await.1["pending_withdrawals"], 1);
    let mut config = fast_daemon_config(&tmp.path().join("relay-one"), true);
    config.listen_addr = relay_one_addr.parse().unwrap();
    let relay_one = DaemonHandle::spawn(config).await.unwrap();
    relay_one.overlay().set_router_draining(true);
    assert_eq!(
        api.post(
            "/api/v1/peers/reconnect",
            json!({"peer_spec":relay_one.peer_spec()})
        )
        .await
        .0,
        200
    );
    let (code, status) = api.post(handle_path, json!({"action":"retry"})).await;
    assert_eq!(code, 200);
    assert_eq!(status["withdrawn"], true);
    assert_eq!(status["publishing"], false);
    assert_eq!(status["pending_withdrawals"], 0);
    let fresh = wbg_dht::derive_handle_lookup_capability("new@draining.example").unwrap();
    assert!(matches!(
        renewed
            .overlay()
            .call_direct(
                &relay_one_hop,
                wbg_overlay::AppCall::DhtRegister {
                    owner_pk: fresh.owner_pk,
                    schema_cbor: fresh.schema.to_canonical_cbor().unwrap(),
                },
            )
            .await
            .unwrap(),
        wbg_overlay::AppReply::DhtRegistered { error: Some(_), .. }
    ));
    let wbg_overlay::AppReply::DhtGetResult {
        signed_subkey_cbor: Some(replacement),
        ..
    } = renewed
        .overlay()
        .call_direct(
            &relay_one_hop,
            wbg_overlay::AppCall::DhtGet {
                record_id: cap.record_id.to_bytes(),
                subkey: wbg_dht::HANDLE_DIRECTORY_SUBKEY,
            },
        )
        .await
        .unwrap()
    else {
        panic!("missing signed withdrawal")
    };
    let before = wbg_dht::SignedSubkey::from_cbor_bytes(&original).unwrap();
    let after = wbg_dht::SignedSubkey::from_cbor_bytes(&replacement).unwrap();
    assert!(after.seq > before.seq);
    assert_eq!(after.writer_pk, before.writer_pk);
    let plain = cap.open_subkey(&after).unwrap();
    let card: wbg_daemon::types::HandleDirectoryCard =
        ciborium::from_reader(plain.as_slice()).unwrap();
    assert!(
        card.alias.is_empty()
            && card.route_bytes.is_empty()
            && card.prekey_bundle_bytes.is_empty()
            && card.relay_hints.is_empty()
    );
    let replay = renewed
        .overlay()
        .call_direct(
            &relay_one_hop,
            wbg_overlay::AppCall::DhtPut {
                record_id: cap.record_id.to_bytes(),
                subkey: before.subkey,
                seq: before.seq,
                signed_subkey_cbor: original,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        replay,
        wbg_overlay::AppReply::DhtPutAck {
            accepted: false,
            ..
        }
    ));
    assert_eq!(
        api.post(
            "/api/v1/contacts/resolve",
            json!({"address":format!("alice@{relay_one_addr}")})
        )
        .await
        .0,
        404
    );
    renewed.shutdown().await;
    relay_one.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn handle_directory_anti_hijack_direct_x3dh_and_vaultless_relay_persistence() {
    let tmp = TempDir::new().unwrap();
    let relay_dir = tmp.path().join("relay");
    let alice_dir = tmp.path().join("alice");
    let impostor_dir = tmp.path().join("impostor");
    let bob_dir = tmp.path().join("bob");
    let dave_dir = tmp.path().join("dave");

    let relay = DaemonHandle::spawn(fast_daemon_config(&relay_dir, true))
        .await
        .unwrap();
    let relay_client = IpcTestClient::from_handle(&relay);
    let (_, relay_st) = relay_client.get("/api/v1/status").await;
    let relay_addr = relay_st["listen_addr"].as_str().unwrap().to_string();
    let relay_sock: SocketAddr = relay_addr.parse().unwrap();

    // Vaultless relay has NO `vault.sqlite`, only `relay-dht/dht.sqlite`.
    assert!(!relay_dir.join("vault.sqlite").exists());
    assert!(relay_dir.join("relay-dht").join("dht.sqlite").is_file());

    let alice = DaemonHandle::spawn(public_handle_daemon_config(&alice_dir))
        .await
        .unwrap();
    let impostor = DaemonHandle::spawn(public_handle_daemon_config(&impostor_dir))
        .await
        .unwrap();
    let bob = DaemonHandle::spawn(public_handle_daemon_config(&bob_dir))
        .await
        .unwrap();
    let dave = DaemonHandle::spawn(fast_daemon_config(&dave_dir, false))
        .await
        .unwrap();

    let alice_c = IpcTestClient::from_handle(&alice);
    let impostor_c = IpcTestClient::from_handle(&impostor);
    let bob_c = IpcTestClient::from_handle(&bob);
    let dave_c = IpcTestClient::from_handle(&dave);

    // 1. Alice creates her account with `home_domain = relay_addr` (`127.0.0.1:<port>`).
    let expected_alice_handle = format!("alice@{relay_addr}");
    let (ac_code, ac_body) = alice_c
        .post(
            "/api/v1/account/create",
            json!({
                "alias": "Alice",
                "passphrase": "alice-secret-pass-canary",
                "home_domain": relay_addr,
            }),
        )
        .await;
    assert_eq!(ac_code, 200);
    let alice_id = ac_body["account_id"].as_str().unwrap().to_string();
    assert_eq!(ac_body["address"], expected_alice_handle);

    let (_, alice_status) = alice_c.get("/api/v1/status").await;
    assert_eq!(alice_status["home_domain"], relay_addr);
    assert_eq!(alice_status["relay_addr"], relay_addr);
    assert_eq!(alice_status["account"]["address"], expected_alice_handle);

    // 2. Impostor connects to the same relay and creates an account with the SAME alias `"Alice"`.
    //    `DhtSchema::FirstClaimant` on the relay MUST pin slot 0 to real Alice's `writer_pk`!
    let (sel_code, _) = impostor_c
        .post("/api/v1/server/select", json!({ "domain": relay_addr }))
        .await;
    assert_eq!(sel_code, 200);
    let (imp_code, imp_body) = impostor_c
        .post(
            "/api/v1/account/create",
            json!({
                "alias": "Alice",
                "passphrase": "impostor-passphrase",
                "home_domain": relay_addr,
            }),
        )
        .await;
    assert_eq!(imp_code, 200);
    let impostor_id = imp_body["account_id"].as_str().unwrap().to_string();
    assert_ne!(impostor_id, alice_id);

    // 3. Shut down the vaultless relay, verify zero plaintext handle/passphrase leaks on disk,
    //    and restart the vaultless relay on the exact same `listen_addr` & `relay_dir`!
    relay.shutdown().await;

    for entry in std::fs::read_dir(relay_dir.join("relay-dht")).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            let bytes = std::fs::read(&p).unwrap();
            for canary in [
                b"alice-secret-pass-canary".as_slice(),
                expected_alice_handle.as_bytes(),
            ] {
                assert!(
                    !bytes.windows(canary.len()).any(|w| w == canary),
                    "plaintext canary leaked into vaultless relay-dht file {}",
                    p.display()
                );
            }
        }
    }

    let mut restarted_relay_cfg = fast_daemon_config(&relay_dir, true);
    restarted_relay_cfg.listen_addr = relay_sock;
    let relay_restarted = DaemonHandle::spawn(restarted_relay_cfg).await.unwrap();

    // 4. BEFORE Alice reconnects or republishes anything, Dave resolves `alice@127.0.0.1:<port>`
    //    strictly from the restarted relay's reloaded `relay-dht/dht.sqlite`!
    let (dave_ac_code, _) = dave_c
        .post(
            "/api/v1/account/create",
            json!({
                "alias": "Dave",
                "passphrase": "dave-passphrase",
                "home_domain": relay_addr,
            }),
        )
        .await;
    assert_eq!(dave_ac_code, 200);

    let (res_code, res_contact) = dave_c
        .post(
            "/api/v1/contacts/resolve",
            json!({ "address": expected_alice_handle }),
        )
        .await;
    assert_eq!(res_code, 200);
    assert_eq!(
        res_contact["contact_id"], alice_id,
        "FirstClaimant pinning must resolve real Alice, never the impostor!"
    );

    // 5. Bob creates his account (`bob@127.0.0.1:<port>`). Before Alice and Bob have any
    //    contact or session, Impostor sends a forged `DirectX3dhEnvelope` claiming Alice's
    //    public `IdentityDescriptor` from DHT with an attacker-encrypted `RatchetMessage`
    //    (invalid AEAD tag under real X3DH `shared_root`) AND a second forged envelope with
    //    `one_time_prekey_id: Some(1)`. Neither may create contact/session state on Bob or
    //    block real Alice's subsequent Direct X3DH DM!
    let (bob_ac_code, bob_account) = bob_c
        .post(
            "/api/v1/account/create",
            json!({
                "alias": "Bob",
                "passphrase": "bob-handle-passphrase",
                "home_domain": relay_addr,
            }),
        )
        .await;
    assert_eq!(bob_ac_code, 200);
    let bob_id = bob_account["account_id"].as_str().unwrap().to_string();
    let expected_bob_handle = format!("bob@{relay_addr}");

    let (imp_re_code, _) = impostor_c
        .post("/api/v1/server/select", json!({ "domain": relay_addr }))
        .await;
    assert_eq!(imp_re_code, 200);

    let relay_hop = impostor.overlay().peers().await[0].to_route_hop();
    let fetch_card = |canonical: &str| {
        let overlay = impostor.overlay().clone();
        let hop = relay_hop.clone();
        let addr = canonical.to_string();
        async move {
            let cap = wbg_dht::derive_handle_lookup_capability(&addr).unwrap();
            let wbg_overlay::AppReply::DhtGetResult {
                signed_subkey_cbor: Some(cbor),
                ..
            } = overlay
                .call_direct(
                    &hop,
                    wbg_overlay::AppCall::DhtGet {
                        record_id: cap.record_id.to_bytes(),
                        subkey: wbg_dht::HANDLE_DIRECTORY_SUBKEY,
                    },
                )
                .await
                .unwrap()
            else {
                panic!("expected handle directory card on relay for {addr}");
            };
            let entry = wbg_dht::SignedSubkey::from_cbor_bytes(&cbor).unwrap();
            let plain = cap.open_subkey(&entry).unwrap();
            ciborium::from_reader::<wbg_daemon::types::HandleDirectoryCard, _>(plain.as_slice())
                .unwrap()
        }
    };

    let alice_card = fetch_card(&expected_alice_handle).await;
    let bob_card = fetch_card(&expected_bob_handle).await;
    let alice_desc =
        wbg_crypto::IdentityDescriptor::from_bytes(&alice_card.descriptor_bytes).unwrap();
    let bob_desc = wbg_crypto::IdentityDescriptor::from_bytes(&bob_card.descriptor_bytes).unwrap();
    let bob_bundle = wbg_crypto::PreKeyBundle::from_bytes(&bob_card.prekey_bundle_bytes).unwrap();
    let bob_route = wbg_overlay::PrivateRoute::from_bytes(&bob_card.route_bytes).unwrap();

    // Attacker crafts a syntactically valid RatchetMessage using an attacker identity keypair,
    // then swaps `sender_identity` + `initiator_descriptor_bytes` to claim victim Alice!
    let attacker_kp = wbg_crypto::IdentityKeyPair::generate().unwrap();
    let (fake_root, mut forged_hdr) = wbg_crypto::x3dh_initiate(&attacker_kp, &bob_bundle).unwrap();
    forged_hdr.sender_identity = alice_desc.clone();
    let mut fake_sess = wbg_crypto::DoubleRatchetSession::new_initiator_for_pair(
        &fake_root,
        bob_bundle.signed_prekey_x25519,
        alice_desc.account_id(),
        bob_desc.account_id(),
    )
    .unwrap();
    let mut fake_wire = Vec::new();
    ciborium::into_writer(
        &wbg_daemon::types::DmWirePayload::Chat {
            message_id: "forged-x3dh-dm".to_string(),
            sender_alias: "SpoofedAlice".to_string(),
            body: "poison attempt".to_string(),
            reply_to_id: None,
            attachments: Vec::new(),
            embed: None,
            created_at_ms: 1_700_000_000_000,
            receipt_key: None,
            sender_route_bytes: bob_card.route_bytes.clone(),
        },
        &mut fake_wire,
    )
    .unwrap();
    let forged_ratchet_bytes = fake_sess.encrypt(&fake_wire).unwrap().to_bytes().unwrap();

    for opk_id in [None, Some(1_u32)] {
        let mut hdr = forged_hdr.clone();
        hdr.one_time_prekey_id = opk_id;
        let forged_env = wbg_daemon::types::DirectX3dhEnvelope {
            bootstrap: wbg_daemon::types::DirectX3dhBootstrap {
                x3dh_header: hdr,
                initiator_alias: "SpoofedAlice".to_string(),
                initiator_descriptor_bytes: alice_card.descriptor_bytes.clone(),
                initiator_route_bytes: bob_card.route_bytes.clone(),
                relay_hints: Vec::new(),
            },
            ratchet_bytes: forged_ratchet_bytes.clone(),
        };
        let mut raw_payload = b"WBG0X3DH".to_vec();
        ciborium::into_writer(&forged_env, &mut raw_payload).unwrap();
        let send_res = impostor
            .overlay()
            .send_message_route(
                None,
                &bob_route,
                wbg_overlay::AppMessage::DmRatchetFrame {
                    sender_id: alice_desc.account_id().to_bytes(),
                    recipient_id: bob_desc.account_id().to_bytes(),
                    msg_id: "forged-x3dh-dm".to_string(),
                    payload: raw_payload,
                },
            )
            .await;
        assert!(
            send_res.is_ok(),
            "carrier must deliver forged SealedEnvelope to Bob so Bob's inbound handler exercises rejection (opk={opk_id:?})"
        );
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (bob_contacts_code, bob_contacts) = bob_c.get("/api/v1/contacts").await;
    assert_eq!(bob_contacts_code, 200);
    assert!(
        bob_contacts["contacts"].as_array().unwrap().is_empty(),
        "forged DirectX3dhEnvelope must leave zero contacts on Bob"
    );

    // Lock Bob briefly and inspect SQLite directly to prove zero poisoned `dm_sessions` or
    // consumed OPKs were committed!
    let (lock_code, _) = bob_c.post("/api/v1/account/lock", json!({})).await;
    assert_eq!(lock_code, 200);
    {
        let bob_vault = VaultDb::open(&bob_dir, b"bob-handle-passphrase").unwrap();
        assert!(bob_vault.list_contacts().unwrap().is_empty());
        assert!(bob_vault.get_dm_session(&alice_id).unwrap().is_none());
        assert!(
            bob_vault
                .get_prekey(wbg_vault::PreKeyKind::OneTime, 1)
                .unwrap()
                .is_some(),
            "forged DirectX3dhEnvelope must not burn Bob's one-time prekey"
        );
    }
    let (unlock_code, _) = bob_c
        .post(
            "/api/v1/account/unlock",
            json!({ "passphrase": "bob-handle-passphrase" }),
        )
        .await;
    assert_eq!(unlock_code, 200);

    // 6. Reconnect real Alice's live tunnel, resolve `bob@127.0.0.1:<port>`, and verify real
    //    Alice's Direct X3DH DM to Bob succeeds cleanly!
    let mut alice_events = alice_c.subscribe_ndjson().await;
    let mut bob_events = bob_c.subscribe_ndjson().await;
    let (re_sel_code, _) = alice_c
        .post("/api/v1/server/select", json!({ "domain": relay_addr }))
        .await;
    assert_eq!(re_sel_code, 200);

    let (alice_res_code, alice_res_bob) = alice_c
        .post(
            "/api/v1/contacts/resolve",
            json!({ "address": expected_bob_handle }),
        )
        .await;
    assert_eq!(alice_res_code, 200);
    assert_eq!(alice_res_bob["contact_id"], bob_id);

    let dm_canary = "Direct X3DH bootstrap DM without manual invite codes!";
    let (dm_code, _) = alice_c
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(&bob_id)),
            json!({ "body": dm_canary }),
        )
        .await;
    assert_eq!(dm_code, 200);

    let contact_ev = recv_matching_event(&mut bob_events, Duration::from_secs(10), |ev| {
        ev["event"] == "contact_updated" && ev["data"]["contact"]["contact_id"] == alice_id
    })
    .await;
    assert_eq!(contact_ev["data"]["contact"]["alias"], "Alice");

    let dm_ev = recv_matching_event(&mut bob_events, Duration::from_secs(10), |ev| {
        ev["event"] == "dm_message" && ev["data"]["message"]["body"] == dm_canary
    })
    .await;
    assert_eq!(dm_ev["data"]["contact_id"], alice_id);

    // Bob replies back over the newly bootstrapped 2-way Double Ratchet session!
    let reply_text = "Two-way Double Ratchet confirmed!";
    let (reply_code, _) = bob_c
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(&alice_id)),
            json!({ "body": reply_text }),
        )
        .await;
    assert_eq!(reply_code, 200);
    let _ = recv_matching_event(&mut alice_events, Duration::from_secs(10), |ev| {
        ev["event"] == "dm_message" && ev["data"]["message"]["body"] == reply_text
    })
    .await;

    // 7. Verify `@` delegation in `POST /api/v1/invites/accept`!
    let (acc_del_code, acc_del_body) = dave_c
        .post(
            "/api/v1/invites/accept",
            json!({ "invite_code": expected_bob_handle }),
        )
        .await;
    assert_eq!(acc_del_code, 200);
    assert_eq!(acc_del_body["contact_id"], bob_id);

    dave.shutdown().await;
    bob.shutdown().await;
    impostor.shutdown().await;
    alice.shutdown().await;
    relay_restarted.shutdown().await;
}

// -----------------------------------------------------------------------------
// 6. Late-Joiner Space History Sync, Author-Verified Message Editing & Ephemeral Typing
// -----------------------------------------------------------------------------

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn space_history_sync_message_editing_and_ephemeral_typing() {
    let tmp = TempDir::new().unwrap();
    let relay_dir = tmp.path().join("relay");
    let alice_dir = tmp.path().join("alice");
    let bob_dir = tmp.path().join("bob");
    let charlie_dir = tmp.path().join("charlie");

    let relay = DaemonHandle::spawn(fast_daemon_config(&relay_dir, true))
        .await
        .unwrap();
    let (_, relay_st) = IpcTestClient::from_handle(&relay)
        .get("/api/v1/status")
        .await;
    let relay_addr = relay_st["listen_addr"].as_str().unwrap().to_string();

    let alice = DaemonHandle::spawn(public_handle_daemon_config(&alice_dir))
        .await
        .unwrap();
    let bob = DaemonHandle::spawn(public_handle_daemon_config(&bob_dir))
        .await
        .unwrap();
    let charlie = DaemonHandle::spawn(public_handle_daemon_config(&charlie_dir))
        .await
        .unwrap();

    let alice_c = IpcTestClient::from_handle(&alice);
    let bob_c = IpcTestClient::from_handle(&bob);
    let charlie_c = IpcTestClient::from_handle(&charlie);

    let (_, ac_a) = alice_c
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Alice", "passphrase": "alice-qol-pass", "home_domain": relay_addr }),
        )
        .await;
    let alice_id = ac_a["account_id"].as_str().unwrap().to_string();

    let (_, ac_b) = bob_c
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Bob", "passphrase": "bob-qol-pass", "home_domain": relay_addr }),
        )
        .await;
    let bob_id = ac_b["account_id"].as_str().unwrap().to_string();

    let (_, ac_c) = charlie_c
        .post(
            "/api/v1/account/create",
            json!({ "alias": "Charlie", "passphrase": "charlie-qol-pass", "home_domain": relay_addr }),
        )
        .await;
    let charlie_id = ac_c["account_id"].as_str().unwrap().to_string();

    let mut alice_events = alice_c.subscribe_ndjson().await;
    let mut bob_events = bob_c.subscribe_ndjson().await;

    // Pair Alice <-> Bob and Alice <-> Charlie via self-certifying handles!
    let (r1, _) = alice_c
        .post(
            "/api/v1/contacts/resolve",
            json!({ "address": format!("bob@{relay_addr}") }),
        )
        .await;
    assert_eq!(r1, 200);
    let (r2, _) = alice_c
        .post(
            "/api/v1/contacts/resolve",
            json!({ "address": format!("charlie@{relay_addr}") }),
        )
        .await;
    assert_eq!(r2, 200);

    // 1. Ephemeral DM Typing Indicator (Alice -> Bob): triggers `typing` event & stores ZERO messages!
    let (typ_dm_code, typ_dm_resp) = alice_c
        .post(
            "/api/v1/typing",
            json!({ "scope_kind": "dm", "scope_id": bob_id }),
        )
        .await;
    assert_eq!(typ_dm_code, 200);
    assert_eq!(typ_dm_resp["sent"], true);

    let dm_typ_ev = recv_matching_event(&mut bob_events, Duration::from_secs(10), |ev| {
        ev["event"] == "typing" && ev["data"]["scope_kind"] == "dm"
    })
    .await;
    assert_eq!(dm_typ_ev["data"]["scope_id"], alice_id);
    assert_eq!(dm_typ_ev["data"]["sender_id"], alice_id);
    assert_eq!(dm_typ_ev["data"]["sender_alias"], "Alice");

    let (_, bob_dm_list_after_typing) = bob_c
        .get(&format!("/api/v1/dms/{}/messages", pct_seg(&alice_id)))
        .await;
    assert_eq!(
        bob_dm_list_after_typing["messages"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "ephemeral typing indicator must never create rows in messages"
    );

    // 2. Author-Verified DM Message Editing & Authorization Gates (`403` non-author, `409` deleted).
    let (dm_send_code, dm_send_body) = alice_c
        .post(
            &format!("/api/v1/dms/{}/send", pct_seg(&bob_id)),
            json!({ "body": "Initial DM with typo" }),
        )
        .await;
    assert_eq!(dm_send_code, 200);
    let dm_msg_id = dm_send_body["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(dm_send_body["message"]["edited_at_ms"].is_null());

    let _ = recv_matching_event(&mut bob_events, Duration::from_secs(10), |ev| {
        ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == dm_msg_id
    })
    .await;

    // Bob (non-author) tries to edit Alice's DM -> 403 Forbidden!
    let (forbid_code, _) = bob_c
        .post(
            &format!("/api/v1/messages/{}/edit", pct_seg(&dm_msg_id)),
            json!({ "body": "Forged edit by Bob" }),
        )
        .await;
    assert_eq!(forbid_code, 403);

    // Alice (original author) edits `dm_msg_id` -> 200 + `message_edited` on both Alice and Bob!
    let (edit_dm_code, edit_dm_body) = alice_c
        .post(
            &format!("/api/v1/messages/{}/edit", pct_seg(&dm_msg_id)),
            json!({ "body": "Author-edited DM body" }),
        )
        .await;
    assert_eq!(edit_dm_code, 200);
    assert_eq!(edit_dm_body["message"]["body"], "Author-edited DM body");
    let dm_edited_ts = edit_dm_body["message"]["edited_at_ms"].as_u64().unwrap();
    assert!(dm_edited_ts > 0);

    let bob_edit_ev = recv_matching_event(&mut bob_events, Duration::from_secs(10), |ev| {
        ev["event"] == "message_edited" && ev["data"]["message_id"] == dm_msg_id
    })
    .await;
    assert_eq!(bob_edit_ev["data"]["body"], "Author-edited DM body");
    assert_eq!(bob_edit_ev["data"]["edited_at_ms"], dm_edited_ts);
    assert_eq!(bob_edit_ev["data"]["scope_id"], alice_id);

    // Delete `dm_msg_id` and confirm editing a tombstoned message returns 409 Conflict!
    let (del_dm_code, _) = alice_c
        .post(
            &format!("/api/v1/messages/{}/delete", pct_seg(&dm_msg_id)),
            json!({}),
        )
        .await;
    assert_eq!(del_dm_code, 200);
    let (conflict_code, _) = alice_c
        .post(
            &format!("/api/v1/messages/{}/edit", pct_seg(&dm_msg_id)),
            json!({ "body": "Cannot resurrect tombstone" }),
        )
        .await;
    assert_eq!(conflict_code, 409);

    // 3. Space `#general` Channel History Sync for Late-Joiner Charlie + Channel Edit & Typing!
    let (_, sp_resp) = alice_c
        .post("/api/v1/spaces", json!({ "name": "Reef History Guild" }))
        .await;
    let space_id = sp_resp["space"]["space_id"].as_str().unwrap().to_string();

    let (_, ch_resp) = alice_c
        .post(
            &format!("/api/v1/spaces/{}/channels", pct_seg(&space_id)),
            json!({ "name": "general", "kind": "text" }),
        )
        .await;
    let general_id = ch_resp["channel"]["channel_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Invite Bob first (Charlie is NOT invited yet!).
    let (_, inv_bob) = alice_c
        .post(
            &format!("/api/v1/spaces/{}/invite", pct_seg(&space_id)),
            json!({ "contact_id": bob_id }),
        )
        .await;
    let (join_bob_code, _) = bob_c
        .post(
            "/api/v1/spaces/join",
            bob_c
                .reviewed_space_join(&inv_bob["space_invite_code"])
                .await,
        )
        .await;
    assert_eq!(join_bob_code, 200);

    let (status, upload) = alice_c
        .post(
            "/api/v1/media/upload",
            json!({
                "filename": "space.gif", "mime": "image/gif",
                "data_b64": "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
            }),
        )
        .await;
    assert_eq!(status, 200);
    let mut attachment = upload["attachment"].clone();
    attachment["alt_text"] = json!("A tiny light at the entrance.");
    // Alice posts and edits a channel message before Charlie joins.
    let (status, first_msg_resp) = alice_c
        .post(
            &format!("/api/v1/channels/{}/send", pct_seg(&general_id)),
            json!({ "body": "Early message before Charlie joined (v1)", "attachments": [attachment] }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(first_msg_resp["message"]["post_verified"], true);
    let ch_msg_1 = first_msg_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let received = recv_matching_event(&mut bob_events, Duration::from_secs(10), |ev| {
        ev["event"] == "channel_message" && ev["data"]["message"]["message_id"] == ch_msg_1
    })
    .await;
    assert_eq!(received["data"]["message"]["attachments"][0], attachment);
    assert_eq!(received["data"]["message"]["post_verified"], true);

    let (ch_edit_code, ch_edit_resp) = alice_c
        .post(
            &format!("/api/v1/messages/{}/edit", pct_seg(&ch_msg_1)),
            json!({ "body": "Early message synced & edited for Charlie (v2)" }),
        )
        .await;
    assert_eq!(ch_edit_code, 200);
    assert_eq!(ch_edit_resp["message"]["edit_verified"], true);
    assert!(ch_edit_resp["message"].get("post_verified").is_none());
    let ch1_edit_ts = ch_edit_resp["message"]["edited_at_ms"].as_u64().unwrap();

    let bob_ch_edit_ev = recv_matching_event(&mut bob_events, Duration::from_secs(10), |ev| {
        ev["event"] == "message_edited" && ev["data"]["message_id"] == ch_msg_1
    })
    .await;
    assert_eq!(
        bob_ch_edit_ev["data"]["body"],
        "Early message synced & edited for Charlie (v2)"
    );
    assert_eq!(bob_ch_edit_ev["data"]["scope_id"], general_id);
    assert_eq!(bob_ch_edit_ev["data"]["edit_verified"], true);
    assert!(bob_ch_edit_ev["data"].get("post_verified").is_none());

    let (react_code, _) = bob_c
        .post(
            &format!("/api/v1/messages/{}/react", pct_seg(&ch_msg_1)),
            json!({ "emoji": "🦈", "remove": false }),
        )
        .await;
    assert_eq!(react_code, 200);

    // Keep one original from another author in the snapshot Charlie will replay.
    let original_text = "Unchanged post before Charlie joined";
    let (status, original) = bob_c
        .post(
            &format!("/api/v1/channels/{}/send", pct_seg(&general_id)),
            json!({ "body": original_text }),
        )
        .await;
    assert_eq!(status, 200);
    let original = &original["message"];
    assert_eq!(original["post_verified"], true);
    let received = recv_matching_event(&mut alice_events, Duration::from_secs(10), |ev| {
        ev["event"] == "channel_message"
            && ev["data"]["message"]["message_id"] == original["message_id"]
    })
    .await;
    assert_eq!(received["data"]["message"]["body"], original_text);
    assert_eq!(received["data"]["message"]["post_verified"], true);

    let (_, second_msg_resp) = bob_c
        .post(
            &format!("/api/v1/channels/{}/send", pct_seg(&general_id)),
            json!({ "body": "https://www.youtube.com/watch?v=M7lc1UVf-VE", "attachments": [attachment] }),
        )
        .await;
    let ch_msg_2 = second_msg_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = recv_matching_event(&mut alice_events, Duration::from_secs(10), |ev| {
        ev["event"] == "channel_message" && ev["data"]["message"]["message_id"] == ch_msg_2
    })
    .await;

    // Only the original poster can drive playback, even when the viewer owns the Space.
    let watch = format!("/api/v1/channels/{}/watch-sync", pct_seg(&general_id));
    let request = json!({
        "message_id": ch_msg_2, "youtube_video_id": "M7lc1UVf-VE",
        "signal": { "action": "request" },
    });
    let mut wrong_link = request.clone();
    wrong_link["youtube_video_id"] = json!("WrongVideo0");
    assert_eq!(alice_c.post(&watch, wrong_link).await.0, 404);
    let mut playback = request.clone();
    playback["signal"] = json!({ "action": "playback", "position_ms": 4200, "playing": true });
    assert_eq!(bob_c.post(&watch, playback.clone()).await.1["sent"], false);
    assert_eq!(alice_c.post(&watch, request.clone()).await.0, 200);
    let incoming = recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "watch_sync" && ev["data"]["channel_id"] == general_id
    })
    .await;
    assert_eq!(incoming["data"]["sender_id"], alice_id);
    assert_eq!(incoming["data"]["request"]["signal"], request["signal"]);
    assert_eq!(alice_c.post(&watch, playback.clone()).await.0, 403);
    assert_eq!(bob_c.post(&watch, playback.clone()).await.0, 200);
    let incoming = recv_matching_event(&mut alice_events, Duration::from_secs(8), |ev| {
        ev["event"] == "watch_sync" && ev["data"]["channel_id"] == general_id
    })
    .await;
    assert_eq!(incoming["data"]["sender_id"], bob_id);
    assert!(incoming["data"]["sequence"].as_u64().unwrap() > 0);
    assert!(incoming["data"]["sent_at_ms"].is_u64());
    playback["attachment_index"] = json!(u32::MAX);
    assert_eq!(incoming["data"]["request"], playback);
    let mut stop = request.clone();
    stop["signal"] = json!({ "action": "stop" });
    assert_eq!(alice_c.post(&watch, stop).await.1["sent"], true);
    recv_matching_event(&mut bob_events, Duration::from_secs(8), |ev| {
        ev["event"] == "watch_sync" && ev["data"]["request"]["signal"]["action"] == "stop"
    })
    .await;
    assert_eq!(bob_c.post(&watch, playback).await.1["sent"], false);

    let (del_ch2_code, _) = alice_c
        .post(
            &format!("/api/v1/messages/{}/delete", pct_seg(&ch_msg_2)),
            json!({}),
        )
        .await;
    assert_eq!(del_ch2_code, 200);
    assert_eq!(alice_c.post(&watch, request).await.0, 404);

    let mine = format!("/api/v1/spaces/{}/export-mine", pct_seg(&space_id));
    let consent = json!({"user_consented": true});
    assert_eq!(alice_c.post(&mine, json!({})).await.0, 403);
    let stale = json!({"user_consented": true, "selection": "0".repeat(64)});
    assert_eq!(alice_c.post(&mine, stale).await.0, 409);
    assert_eq!(charlie_c.post(&mine, consent.clone()).await.0, 404);

    // Ephemeral Channel Typing Indicator (Bob -> Alice).
    let (typ_ch_code, _) = bob_c
        .post(
            "/api/v1/typing",
            json!({ "scope_kind": "channel", "scope_id": general_id }),
        )
        .await;
    assert_eq!(typ_ch_code, 200);
    let ch_typ_ev = recv_matching_event(&mut alice_events, Duration::from_secs(10), |ev| {
        ev["event"] == "typing" && ev["data"]["scope_kind"] == "channel"
    })
    .await;
    assert_eq!(ch_typ_ev["data"]["scope_id"], general_id);
    assert_eq!(ch_typ_ev["data"]["sender_id"], bob_id);

    // 4. Leave the signed deletion pointer on the router, but withdraw the
    // snapshot bytes. Charlie must neither replay old frames nor replace the
    // unseen deletion with an incomplete snapshot when sending a new post.
    let host = IpcTestClient::from_handle(&relay);
    let drain = "/api/v1/host/router-drain";
    assert_eq!(host.post(drain, json!({"draining":true})).await.0, 200);
    let (status, removed) = host
        .post(
            "/api/v1/host/router-withdraw",
            json!({"user_consented":true}),
        )
        .await;
    assert_eq!(status, 200);
    assert!(removed["replicas_removed"].as_u64().unwrap() > 0);
    assert_eq!(removed["remaining_copies"], 0);
    assert_eq!(host.post(drain, json!({"draining":false})).await.0, 200);

    let (_, inv_charlie) = alice_c
        .post(
            &format!("/api/v1/spaces/{}/invite", pct_seg(&space_id)),
            json!({ "contact_id": charlie_id }),
        )
        .await;
    let (join_c_code, _) = charlie_c
        .post(
            "/api/v1/spaces/join",
            charlie_c
                .reviewed_space_join(&inv_charlie["space_invite_code"])
                .await,
        )
        .await;
    assert_eq!(join_c_code, 200);

    let history = format!("/api/v1/channels/{}/messages", pct_seg(&general_id));
    assert_eq!(charlie_c.get(&history).await.1["messages"], json!([]));
    let (code, own) = charlie_c
        .post(
            &format!("/api/v1/channels/{}/send", pct_seg(&general_id)),
            json!({"body":"New post during the outage"}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(host.get(drain).await.1["hosted_media_copies"], 0);
    let pending = charlie_c.get(&history).await.1;
    assert_eq!(pending["messages"].as_array().unwrap().len(), 1);
    assert_eq!(pending["messages"][0]["body"], "New post during the outage");

    // Alice still has the merged snapshot. A new authorized action restores
    // history, including the independent grant on the surviving post.
    let (status, _) = alice_c
        .post(
            &format!("/api/v1/messages/{}/react", pct_seg(&ch_msg_1)),
            json!({"emoji":"✅","remove":false}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(host.get(drain).await.1["hosted_media_copies"], 1);
    let (c_list_code, c_list) = charlie_c.get(&history).await;
    assert_eq!(c_list_code, 200);
    let c_msgs = c_list["messages"].as_array().unwrap();
    assert_eq!(c_msgs.len(), 4);

    let synced_original = c_msgs
        .iter()
        .find(|m| m["message_id"] == original["message_id"])
        .expect("Charlie must sync Bob's original post");
    assert_eq!(synced_original["body"], original_text);
    assert_eq!(synced_original["post_verified"], true);
    assert!(synced_original.get("edit_verified").is_none());

    let synced_1 = c_msgs
        .iter()
        .find(|m| m["message_id"] == ch_msg_1)
        .expect("Charlie must sync ch_msg_1");
    assert_eq!(
        synced_1["body"],
        "Early message synced & edited for Charlie (v2)"
    );
    assert_eq!(synced_1["edited_at_ms"], ch1_edit_ts);
    assert_eq!(synced_1["edit_verified"], true);
    assert!(synced_1.get("post_verified").is_none());
    assert!(synced_1.get("edit_proof").is_none());
    assert_eq!(synced_1["reactions"]["🦈"], json!([bob_id]));
    assert_eq!(synced_1["attachments"][0], attachment);

    let synced_2 = c_msgs
        .iter()
        .find(|m| m["message_id"] == ch_msg_2)
        .expect("Charlie must sync tombstoned ch_msg_2");
    assert_eq!(synced_2["deleted"], true);
    assert_eq!(synced_2["body"], "");
    assert_eq!(synced_2["attachments"], json!([]));
    assert!(synced_2["edited_at_ms"].is_null());
    assert!(synced_2.get("edit_verified").is_none());
    assert!(synced_2.get("post_verified").is_none());

    // Only Alice's local text survives this export. No reaction, earlier
    // version, attachment key, deleted post or late joiner's copy belongs.
    let expected = json!({
        "format": "wobbegong-space-posts", "version": 1, "omitted_unconfirmed": 0,
        "posts": [{"created_at_ms":first_msg_resp["message"]["created_at_ms"],
                   "edited_at_ms": ch1_edit_ts, "text": "Early message synced & edited for Charlie (v2)"}],
    });
    assert_eq!(
        alice_c.post(&mine, consent.clone()).await,
        (200, expected.clone())
    );
    let (code, export) = bob_c.post(&mine, consent.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(
        export["posts"],
        json!([{
            "created_at_ms": original["created_at_ms"], "edited_at_ms": null,
            "text": original_text
        }])
    );
    let (code, export) = charlie_c.post(&mine, consent.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(
        export["posts"],
        json!([{
            "created_at_ms": own["message"]["created_at_ms"], "edited_at_ms": null,
            "text": "New post during the outage"
        }])
    );
    let output = tmp.path().join("posts.json");
    let data = alice_dir.clone();
    let sid = space_id.clone();
    tokio::task::spawn_blocking(move || {
        let cli = env!("CARGO_BIN_EXE_wbg");
        let args = [
            "spaces",
            "export-mine",
            &sid,
            "--output",
            output.to_str().unwrap(),
            "--consent",
        ];
        assert_eq!(
            run_wbg_cli(cli, &data, &args),
            json!({"exported":1,"omitted_unconfirmed":0})
        );
        let bytes = std::fs::read(&output).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
        let retry = Command::new(cli)
            .arg("--data-dir")
            .arg(&data)
            .args(args)
            .output()
            .unwrap();
        assert!(!retry.status.success());
        assert_eq!(std::fs::read(output).unwrap(), bytes);
    })
    .await
    .unwrap();

    // 5. Shut down Alice & Relay so delivery is unreachable, send typing from Bob, then inspect
    //    Bob's encrypted SQLCipher vault directly to prove ZERO typing rows exist in `outbox_journal`!
    charlie.shutdown().await;
    alice.shutdown().await;
    relay.shutdown().await;

    let (offline_typ_code, _) = bob_c
        .post(
            "/api/v1/typing",
            json!({ "scope_kind": "channel", "scope_id": general_id }),
        )
        .await;
    assert_eq!(offline_typ_code, 200);

    bob.shutdown().await;
    let bob_vault = VaultDb::open(&bob_dir, b"bob-qol-pass").unwrap();
    let bob_outbox = bob_vault.list_outbox_entries().unwrap();
    assert!(
        !bob_outbox.iter().any(|e| e.entry_id.contains("type")),
        "typing indicators must never be persisted to outbox_journal"
    );
    drop(bob_vault);
}
