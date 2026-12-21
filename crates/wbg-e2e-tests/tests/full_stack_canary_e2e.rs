//! Full-stack 5-node E2EE integration, on-disk/blind-relay canary leak audit, wire ingress
//! rejection, and live `clients/wobbegong-secure/launch.py` + `wbgd`/`wbg` cluster proof.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use wbg_daemon::{DaemonHandle, read_daemon_ipc_file};
use wbg_e2e_tests::{
    IpcTestClient, build_multichunk_gif_fixture, build_multichunk_mp4_fixture,
    build_multichunk_png_fixture, pct_encode_segment, scan_path_for_canaries, test_daemon_config,
};
use wbg_vault::VaultDb;

// -----------------------------------------------------------------------------
// Async Test Synchronization & Subprocess Helpers
// -----------------------------------------------------------------------------

async fn reviewed_space_join(api: &IpcTestClient, code: &Value) -> Value {
    let mut request = json!({ "space_invite_code": code });
    let (status, preview) = api
        .post("/api/v1/spaces/join-review", &request)
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(preview["review"]["rules_version"], 1);
    request["accept"] = preview["review"].clone();
    request
}

async fn wait_until<F, Fut>(timeout: Duration, label: &str, mut cond: F)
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
            "timed out after {timeout:?} waiting for: {label}"
        );
        tokio::time::sleep(Duration::from_millis(45)).await;
    }
}

async fn recv_matching_event<P>(
    rx: &mut mpsc::UnboundedReceiver<Value>,
    timeout: Duration,
    label: &str,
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
            "timed out after {timeout:?} waiting for NDJSON event: {label}"
        );
        let ev = tokio::time::timeout(rem, rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timeout waiting for NDJSON event: {label}"))
            .unwrap_or_else(|| panic!("NDJSON stream closed while waiting for: {label}"));
        if pred(&ev) {
            return ev;
        }
    }
}

struct ExpectedCallFrames<'a> {
    room_id: &'a str,
    sender_id: &'a str,
    audio_b64: &'a str,
    screen_b64: &'a str,
}

struct ExpectedChannelMessage<'a> {
    id: &'a str,
    body: &'a str,
}

async fn observe_event_window(
    rx: &mut mpsc::UnboundedReceiver<Value>,
    window: Duration,
    mut check: impl FnMut(&Value) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let deadline = tokio::time::sleep(window);
    tokio::pin!(deadline);
    loop {
        let event = tokio::select! {
            biased;
            () = &mut deadline => break,
            event = rx.recv() => event.ok_or("NDJSON stream closed during observation")?,
        };
        check(&event)?;
    }

    // Check the backlog at the deadline poll. Snapshot its size so continuing
    // arrivals cannot extend the window indefinitely.
    for _ in 0..rx.len() {
        let event = rx
            .try_recv()
            .map_err(|_| "NDJSON stream could not drain its queued events")?;
        check(&event)?;
    }
    // Closure has no timestamp, so require a live stream at the final check.
    if rx.is_closed() {
        return Err("NDJSON stream closed during observation");
    }
    Ok(())
}

async fn collect_canary_call_events(
    rx: &mut mpsc::UnboundedReceiver<Value>,
    window: Duration,
    frames: &ExpectedCallFrames<'_>,
    message: Option<&ExpectedChannelMessage<'_>>,
) -> Result<(), &'static str> {
    let mut audio_seen = false;
    let mut screen_seen = false;
    let mut message_seen = false;

    observe_event_window(rx, window, |event| {
        match event["event"].as_str() {
            Some("call_frame") => {
                let frame = &event["data"];
                if frame["room_id"] != frames.room_id {
                    return Err("unexpected call frame room");
                }
                if frame["sender_id"] != frames.sender_id {
                    return Err("unexpected call frame sender");
                }
                let (seen, expected_payload) = match frame["kind"].as_str() {
                    Some("audio") => (&mut audio_seen, frames.audio_b64),
                    Some("screen") => (&mut screen_seen, frames.screen_b64),
                    _ => return Err("unexpected call frame kind"),
                };
                if frame["data_b64"] != expected_payload {
                    return Err("unexpected call frame payload");
                }
                if *seen {
                    return Err("duplicate call frame kind");
                }
                *seen = true;
            }
            Some("channel_message") => {
                let Some(expected) = message else {
                    return Ok(());
                };
                let received = &event["data"]["message"];
                if received["message_id"] != expected.id {
                    return Ok(());
                }
                if received["body"] != expected.body {
                    return Err("unexpected channel message body");
                }
                if message_seen {
                    return Err("duplicate channel message");
                }
                message_seen = true;
            }
            _ => {}
        }
        Ok(())
    })
    .await?;

    if !audio_seen {
        return Err("missing audio call frame");
    }
    if !screen_seen {
        return Err("missing screen call frame");
    }
    if message.is_some() && !message_seen {
        return Err("missing channel message");
    }
    Ok(())
}

#[cfg(test)]
mod canary_call_collection_tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Waker};

    const SHORT_WINDOW: Duration = Duration::from_millis(25);
    const OPEN_WINDOW: Duration = Duration::from_secs(10);
    const PROMPT_RESULT: Duration = Duration::from_secs(2);
    const FRAMES: ExpectedCallFrames<'_> = ExpectedCallFrames {
        room_id: "voice-room",
        sender_id: "alice",
        audio_b64: "YXVkaW8=",
        screen_b64: "c2NyZWVu",
    };
    const MESSAGE: ExpectedChannelMessage<'_> = ExpectedChannelMessage {
        id: "epoch-2-message",
        body: "epoch 2 canary",
    };

    fn call_frame(kind: &str, data_b64: &str) -> Value {
        json!({
            "event": "call_frame",
            "data": {
                "room_id": FRAMES.room_id,
                "sender_id": FRAMES.sender_id,
                "kind": kind,
                "data_b64": data_b64,
            },
        })
    }

    fn audio() -> Value {
        call_frame("audio", FRAMES.audio_b64)
    }

    fn screen() -> Value {
        call_frame("screen", FRAMES.screen_b64)
    }

    fn channel_message(id: &str, body: &str) -> Value {
        json!({
            "event": "channel_message",
            "data": { "message": { "message_id": id, "body": body } },
        })
    }

    async fn collect(
        events: impl IntoIterator<Item = Value>,
        message: Option<&ExpectedChannelMessage<'_>>,
    ) -> Result<(), &'static str> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        for event in events {
            tx.send(event).unwrap();
        }
        collect_canary_call_events(&mut rx, SHORT_WINDOW, &FRAMES, message).await
    }

    fn assert_pending(future: Pin<&mut impl Future>) {
        assert!(
            future
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
            "observer returned before the window elapsed"
        );
    }

    #[tokio::test]
    async fn accepts_audio_and_screen_in_either_order() {
        assert_eq!(collect([audio(), screen()], None).await, Ok(()));
        assert_eq!(collect([screen(), audio()], None).await, Ok(()));
    }

    #[tokio::test]
    async fn collects_epoch_two_message_and_frames_in_any_order() {
        let events = [audio(), screen(), channel_message(MESSAGE.id, MESSAGE.body)];
        for [first, second, third] in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            assert_eq!(
                collect(
                    [
                        events[first].clone(),
                        channel_message("unrelated-message", "unrelated body"),
                        events[second].clone(),
                        json!({ "event": "call_state" }),
                        events[third].clone(),
                    ],
                    Some(&MESSAGE),
                )
                .await,
                Ok(()),
                "event order {first}, {second}, {third}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_missing_frames_and_message() {
        assert_eq!(
            collect([screen()], None).await,
            Err("missing audio call frame")
        );
        assert_eq!(
            collect([audio()], None).await,
            Err("missing screen call frame")
        );
        assert_eq!(
            collect(
                [
                    audio(),
                    screen(),
                    channel_message("unrelated-message", MESSAGE.body),
                ],
                Some(&MESSAGE),
            )
            .await,
            Err("missing channel message")
        );
    }

    #[tokio::test]
    async fn rejects_duplicate_frames_before_and_after_the_pair() {
        for events in [[audio(), audio(), screen()], [screen(), audio(), screen()]] {
            assert_eq!(
                collect(events, None).await,
                Err("duplicate call frame kind")
            );
        }
    }

    #[tokio::test]
    async fn rejects_delayed_duplicate_after_the_queue_empties() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tx.send(audio()).unwrap();
        tx.send(screen()).unwrap();
        let collector = collect_canary_call_events(&mut rx, OPEN_WINDOW, &FRAMES, None);
        tokio::pin!(collector);
        assert_pending(collector.as_mut());

        tx.send(audio()).unwrap();
        assert_eq!(
            tokio::time::timeout(PROMPT_RESULT, collector).await,
            Ok(Err("duplicate call frame kind"))
        );
    }

    #[tokio::test]
    async fn rejects_duplicate_and_invalid_backlog_when_deadline_is_ready() {
        let message = channel_message(MESSAGE.id, MESSAGE.body);
        let mut backlog = vec![
            (audio(), "duplicate call frame kind"),
            (message.clone(), "duplicate channel message"),
            (
                channel_message(MESSAGE.id, "wrong body"),
                "unexpected channel message body",
            ),
        ];
        for (field, value, error) in [
            ("room_id", "other-room", "unexpected call frame room"),
            ("sender_id", "eve", "unexpected call frame sender"),
            ("kind", "video", "unexpected call frame kind"),
            ("data_b64", "wrong payload", "unexpected call frame payload"),
        ] {
            let mut wrong = audio();
            wrong["data"][field] = json!(value);
            backlog.push((wrong, error));
        }

        for (event, error) in backlog {
            let (tx, mut rx) = mpsc::unbounded_channel();
            for expected in [audio(), screen(), message.clone()] {
                tx.send(expected).unwrap();
            }
            let collector =
                collect_canary_call_events(&mut rx, SHORT_WINDOW, &FRAMES, Some(&MESSAGE));
            tokio::pin!(collector);
            assert_pending(collector.as_mut());

            tx.send(json!({ "event": "call_state" })).unwrap();
            tx.send(event).unwrap();
            // Let the clock run without polling the collector so both the
            // queued events and the deadline are ready at its next poll.
            tokio::time::sleep(SHORT_WINDOW).await;
            assert_eq!(collector.await, Err(error));
        }
    }

    #[tokio::test]
    async fn rejects_eof_after_and_before_the_expected_set() {
        for events in [vec![audio(), screen()], vec![audio()]] {
            let (tx, mut rx) = mpsc::unbounded_channel();
            for event in events {
                tx.send(event).unwrap();
            }
            let collector = collect_canary_call_events(&mut rx, OPEN_WINDOW, &FRAMES, None);
            tokio::pin!(collector);
            assert_pending(collector.as_mut());

            drop(tx);
            assert_eq!(
                tokio::time::timeout(PROMPT_RESULT, collector).await,
                Ok(Err("NDJSON stream closed during observation"))
            );
        }
    }

    #[tokio::test]
    async fn rejects_queued_eof_when_deadline_is_ready() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tx.send(audio()).unwrap();
        tx.send(screen()).unwrap();
        let collector = collect_canary_call_events(&mut rx, SHORT_WINDOW, &FRAMES, None);
        tokio::pin!(collector);
        assert_pending(collector.as_mut());

        drop(tx);
        tokio::time::sleep(SHORT_WINDOW).await;
        assert_eq!(
            collector.await,
            Err("NDJSON stream closed during observation")
        );
    }

    #[tokio::test]
    async fn absence_check_accepts_benign_event_on_live_stream() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tx.send(json!({ "event": "call_state" })).unwrap();
        let mut checked_benign = false;
        tokio::time::timeout(
            PROMPT_RESULT,
            assert_no_matching_event(&mut rx, SHORT_WINDOW, "revoked recipient", |event| {
                checked_benign = event["event"] == "call_state";
                event["event"] == "call_frame"
            }),
        )
        .await
        .expect("the observation window must end while the stream stays open");
        assert!(checked_benign);
        assert!(!rx.is_closed());
    }

    #[tokio::test]
    #[should_panic(expected = "forbidden NDJSON event observed (revoked recipient)")]
    async fn absence_check_rejects_forbidden_backlog_when_deadline_is_ready() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let observer =
            assert_no_matching_event(&mut rx, SHORT_WINDOW, "revoked recipient", |event| {
                event["event"] == "call_frame"
            });
        tokio::pin!(observer);
        assert_pending(observer.as_mut());

        tx.send(json!({ "event": "call_state" })).unwrap();
        tx.send(audio()).unwrap();
        // Leave both events queued while the deadline becomes ready.
        tokio::time::sleep(SHORT_WINDOW).await;
        observer.await;
    }

    #[tokio::test]
    #[should_panic(expected = "NDJSON stream closed during observation (revoked recipient)")]
    async fn absence_check_refuses_eof() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let observer =
            assert_no_matching_event(&mut rx, OPEN_WINDOW, "revoked recipient", |event| {
                event["event"] == "call_frame"
            });
        tokio::pin!(observer);
        assert_pending(observer.as_mut());

        tx.send(json!({ "event": "call_state" })).unwrap();
        drop(tx);
        tokio::time::timeout(PROMPT_RESULT, observer)
            .await
            .expect("the observer must report stream closure promptly");
    }

    #[tokio::test]
    async fn rejects_wrong_frame_fields_even_with_both_valid_frames() {
        for (field, value, error) in [
            ("room_id", "other-room", "unexpected call frame room"),
            ("sender_id", "eve", "unexpected call frame sender"),
            ("kind", "video", "unexpected call frame kind"),
            (
                "data_b64",
                FRAMES.screen_b64,
                "unexpected call frame payload",
            ),
        ] {
            let mut wrong = audio();
            wrong["data"][field] = json!(value);
            assert_eq!(collect([audio(), screen(), wrong], None).await, Err(error));
        }
    }

    #[tokio::test]
    async fn rejects_wrong_or_duplicate_epoch_two_message() {
        assert_eq!(
            collect(
                [screen(), channel_message(MESSAGE.id, "wrong body"), audio()],
                Some(&MESSAGE),
            )
            .await,
            Err("unexpected channel message body")
        );
        let message = channel_message(MESSAGE.id, MESSAGE.body);
        assert_eq!(
            collect(
                [message.clone(), screen(), audio(), message],
                Some(&MESSAGE),
            )
            .await,
            Err("duplicate channel message")
        );
    }

    #[tokio::test]
    async fn checks_complete_and_incomplete_open_streams_at_deadline() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tokio::time::timeout(PROMPT_RESULT, async {
            tx.send(audio()).unwrap();
            assert_eq!(
                collect_canary_call_events(&mut rx, SHORT_WINDOW, &FRAMES, None).await,
                Err("missing screen call frame")
            );

            tx.send(screen()).unwrap();
            tx.send(audio()).unwrap();
            assert_eq!(
                collect_canary_call_events(&mut rx, SHORT_WINDOW, &FRAMES, None).await,
                Ok(())
            );
        })
        .await
        .expect("both collection windows must end while the stream stays open");
    }
}

async fn assert_no_matching_event<P>(
    rx: &mut mpsc::UnboundedReceiver<Value>,
    window: Duration,
    label: &str,
    mut forbidden_pred: P,
) where
    P: FnMut(&Value) -> bool,
{
    observe_event_window(rx, window, |event| {
        if forbidden_pred(event) {
            return Err("forbidden NDJSON event observed");
        }
        Ok(())
    })
    .await
    .unwrap_or_else(|error| panic!("{error} ({label})"));
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn locate_or_build_daemon_bin(bin_name: &str) -> PathBuf {
    let exe_name = if cfg!(windows) {
        format!("{bin_name}.exe")
    } else {
        bin_name.to_string()
    };

    if let Ok(current) = std::env::current_exe()
        && let Some(deps_dir) = current.parent()
        && let Some(profile_dir) = deps_dir.parent()
    {
        let sibling = profile_dir.join(&exe_name);
        if sibling.is_file() {
            return sibling;
        }
    }

    let root = workspace_root();
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| root.join("target"), |dir| root.join(dir));
    let fallback = target_dir.join("debug").join(&exe_name);
    if fallback.is_file() {
        return fallback;
    }

    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let status = Command::new(cargo)
        .current_dir(&root)
        .args(["build", "--bins", "--locked", "-p", "wbg-daemon"])
        .status()
        .expect("invoke cargo build for wbg-daemon binaries");
    assert!(status.success(), "cargo build --bins -p wbg-daemon failed");
    assert!(fallback.is_file(), "expected compiled binary {exe_name}");
    fallback
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    const fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn terminate(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        #[cfg(unix)]
        {
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
        }
        #[cfg(not(unix))]
        {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

async fn send_raw_length_prefixed_frame(addr: SocketAddr, payload: &[u8]) {
    if let Ok(mut stream) = TcpStream::connect(addr).await {
        let len_u32 = u32::try_from(payload.len()).expect("frame fits u32");
        let _ = stream.write_all(&len_u32.to_be_bytes()).await;
        let _ = stream.write_all(payload).await;
        let _ = stream.flush().await;
    }
}

// -----------------------------------------------------------------------------
// Four-node encrypted mesh, disk and relay leak scan, and wire rejection
// -----------------------------------------------------------------------------

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn four_node_encrypted_mesh_and_disk_leak_scan() {
    // Distinct high-entropy canary markers planted across every protocol layer.
    const CANARY_PW_ALICE: &str = "CANARY_VAULT_PW_ALICE_9f8e7d6c5b4a";
    const CANARY_PW_BOB: &str = "CANARY_VAULT_PW_BOB_1a2b3c4d5e6f";
    const CANARY_PW_EVE: &str = "CANARY_VAULT_PW_EVE_778899aabbcc";
    const CANARY_DM_FOUR_STAGE: &str = "CANARY_DM_4STAGE_BODY_314159265358";
    const CANARY_DM_RESTART: &str = "CANARY_DM_OFFLINE_RESTART_271828182845";
    const CANARY_DM_POST_INGRESS: &str = "CANARY_DM_POST_INGRESS_161803398874";
    const CANARY_SPACE_EP1_ROOT: &str = "CANARY_SPACE_EP1_ROOT_MSG_cafebabe0001";
    const CANARY_SPACE_THREAD: &str = "CANARY_SPACE_THREAD_REPLY_cafebabe0002";
    const CANARY_SPACE_EVE_REPLY: &str = "CANARY_SPACE_EVE_REPLY_cafebabe0003";
    const CANARY_TOMBSTONE_SECRET: &str = "CANARY_TOMBSTONED_EPHEMERAL_dead10cc9999";
    const CANARY_SPACE_EP2_SECRET: &str = "CANARY_SPACE_EP2_POST_REVOKE_feedface8888";
    const CANARY_PNG_BYTES: &[u8] = b"CANARY_MEDIA_PNG_CHUNK_PAYLOAD_a1a2a3a4a5";
    const CANARY_GIF_BYTES: &[u8] = b"CANARY_MEDIA_GIF_CHUNK_PAYLOAD_b1b2b3b4b5";
    const CANARY_MP4_BYTES: &[u8] = b"CANARY_MEDIA_MP4_CHUNK_PAYLOAD_c1c2c3c4c5";
    const CANARY_PNG_FILENAME: &str = "canary-diagram-secret.png";
    const CANARY_GIF_FILENAME: &str = "canary-animation-secret.gif";
    const CANARY_MP4_FILENAME: &str = "canary-recording-secret.mp4";
    const CANARY_CALL_AUDIO_EP1: &[u8] = b"CANARY_VOICE_AUDIO_FRAME_EP1_55667788";
    const CANARY_CALL_SCREEN_EP1: &[u8] = b"CANARY_VOICE_SCREEN_FRAME_EP1_99aabbcc";
    const CANARY_CALL_AUDIO_EP2: &[u8] = b"CANARY_VOICE_AUDIO_FRAME_EP2_ddeeff11";
    const CANARY_CALL_SCREEN_EP2: &[u8] = b"CANARY_VOICE_SCREEN_FRAME_EP2_22334455";

    let all_canaries: &[(&str, &[u8])] = &[
        ("pw_alice", CANARY_PW_ALICE.as_bytes()),
        ("pw_bob", CANARY_PW_BOB.as_bytes()),
        ("pw_eve", CANARY_PW_EVE.as_bytes()),
        ("dm_four_stage", CANARY_DM_FOUR_STAGE.as_bytes()),
        ("dm_restart", CANARY_DM_RESTART.as_bytes()),
        ("dm_post_ingress", CANARY_DM_POST_INGRESS.as_bytes()),
        ("space_ep1_root", CANARY_SPACE_EP1_ROOT.as_bytes()),
        ("space_thread", CANARY_SPACE_THREAD.as_bytes()),
        ("space_eve_reply", CANARY_SPACE_EVE_REPLY.as_bytes()),
        ("tombstone_secret", CANARY_TOMBSTONE_SECRET.as_bytes()),
        ("space_ep2_secret", CANARY_SPACE_EP2_SECRET.as_bytes()),
        ("png_payload", CANARY_PNG_BYTES),
        ("gif_payload", CANARY_GIF_BYTES),
        ("mp4_payload", CANARY_MP4_BYTES),
        ("png_filename", CANARY_PNG_FILENAME.as_bytes()),
        ("gif_filename", CANARY_GIF_FILENAME.as_bytes()),
        ("mp4_filename", CANARY_MP4_FILENAME.as_bytes()),
        ("call_audio_ep1", CANARY_CALL_AUDIO_EP1),
        ("call_screen_ep1", CANARY_CALL_SCREEN_EP1),
        ("call_audio_ep2", CANARY_CALL_AUDIO_EP2),
        ("call_screen_ep2", CANARY_CALL_SCREEN_EP2),
    ];

    let tmp = TempDir::new().unwrap();
    let blind_relay_dir = tmp.path().join("blind-relay");
    let alice_dir = tmp.path().join("alice");
    let bob_dir = tmp.path().join("bob");
    let eve_dir = tmp.path().join("eve");

    // Spawn the Vaultless Blind Relay (`relay_enabled = true`, zero local `VaultDb`).
    let blind_relay = DaemonHandle::spawn(test_daemon_config(&blind_relay_dir, true))
        .await
        .unwrap();
    let blind_relay_addr = blind_relay.listen_addr();
    let blind_relay_spec = blind_relay.peer_spec();
    let blind_relay_addr_str = blind_relay.listen_addr_string();
    assert!(
        !VaultDb::exists(&blind_relay_dir),
        "vaultless blind relay must never create VaultDb"
    );

    // Spawn Alice, Bob, and Eve (`relay_enabled = false`) — zero direct peer connections!
    let alice = DaemonHandle::spawn(test_daemon_config(&alice_dir, false))
        .await
        .unwrap();
    let bob = DaemonHandle::spawn(test_daemon_config(&bob_dir, false))
        .await
        .unwrap();
    let eve = DaemonHandle::spawn(test_daemon_config(&eve_dir, false))
        .await
        .unwrap();

    let alice_api = IpcTestClient::from_handle(&alice);
    let bob_api = IpcTestClient::from_handle(&bob);
    let eve_api = IpcTestClient::from_handle(&eve);

    let mut alice_events = alice_api.subscribe_events().await.unwrap();
    let mut bob_events = bob_api.subscribe_events().await.unwrap();
    let mut eve_events = eve_api.subscribe_events().await.unwrap();

    for rx in [&mut alice_events, &mut bob_events, &mut eve_events] {
        let init_ev = recv_matching_event(rx, Duration::from_secs(5), "initial peer_status", |e| {
            e["event"] == "peer_status"
        })
        .await;
        assert_eq!(init_ev["data"]["peer_count"], 0);
    }

    // Create pseudonymous accounts on Alice, Bob, and Eve.
    let (a_code, a_acct) = alice_api
        .post(
            "/api/v1/account/create",
            &json!({ "alias": "Alice", "passphrase": CANARY_PW_ALICE }),
        )
        .await
        .unwrap();
    let (b_code, b_acct) = bob_api
        .post(
            "/api/v1/account/create",
            &json!({ "alias": "Bob", "passphrase": CANARY_PW_BOB }),
        )
        .await
        .unwrap();
    let (e_code, e_acct) = eve_api
        .post(
            "/api/v1/account/create",
            &json!({ "alias": "Eve", "passphrase": CANARY_PW_EVE }),
        )
        .await
        .unwrap();
    assert_eq!((a_code, b_code, e_code), (200, 200, 200));

    let alice_id = a_acct["account_id"].as_str().unwrap().to_string();
    let bob_id = b_acct["account_id"].as_str().unwrap().to_string();
    let eve_id = e_acct["account_id"].as_str().unwrap().to_string();

    // Connect Alice, Bob, and Eve ONLY to the Vaultless Blind Relay (`relay: true`).
    for api in [&alice_api, &bob_api, &eve_api] {
        let (code, resp) = api
            .post(
                "/api/v1/peers/connect",
                &json!({ "addr": blind_relay_spec, "relay": true }),
            )
            .await
            .unwrap();
        assert_eq!(code, 200);
        assert_eq!(resp["connected"], true);
    }

    // Verify zero direct Alice<->Bob<->Eve sockets: every user node knows ONLY `blind_relay`!
    for handle in [&alice, &bob, &eve] {
        let peers = handle.overlay().peers().await;
        assert_eq!(
            peers.len(),
            1,
            "user node must connect exclusively to the Vaultless Blind Relay"
        );
        assert_eq!(peers[0].addr, blind_relay_addr_str);
    }

    // -------------------------------------------------------------------------
    // Phase A: 1-Shot Invite + Anti-Replay (409) + 60-Digit SafetyCode
    // -------------------------------------------------------------------------
    let (inv_status, inv_resp) = alice_api
        .post("/api/v1/invites/create", &json!({}))
        .await
        .unwrap();
    assert_eq!(inv_status, 200);
    let invite_1 = inv_resp["invite_code"].as_str().unwrap().to_string();

    let (acc_status, bob_alice_contact) = bob_api
        .post(
            "/api/v1/invites/accept",
            &json!({ "invite_code": invite_1, "alias": "AliceVerified" }),
        )
        .await
        .unwrap();
    assert_eq!(acc_status, 200);
    assert_eq!(bob_alice_contact["contact_id"], alice_id);
    let bob_safety_code = bob_alice_contact["safety_code"]
        .as_str()
        .unwrap()
        .to_string();
    let digit_count = bob_safety_code.chars().filter(char::is_ascii_digit).count();
    assert_eq!(digit_count, 60, "SafetyCode must carry 60 decimal digits");

    // Eve replays the consumed 1-shot invite -> MUST fail with `409 Conflict`!
    let (replay_status, _) = eve_api
        .post(
            "/api/v1/invites/accept",
            &json!({ "invite_code": invite_1, "alias": "ReplayAttempt" }),
        )
        .await
        .unwrap();
    assert_eq!(
        replay_status, 409,
        "replayed 1-shot invite must be rejected with 409 Conflict"
    );

    let alice_bob_ev = recv_matching_event(
        &mut alice_events,
        Duration::from_secs(8),
        "Alice contact_updated for Bob",
        |ev| ev["event"] == "contact_updated" && ev["data"]["contact"]["contact_id"] == bob_id,
    )
    .await;
    let alice_safety_code = alice_bob_ev["data"]["contact"]["safety_code"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(alice_safety_code, bob_safety_code);

    // Wrong SafetyCode rejected (`400`); matching 60-digit SafetyCode verified (`200`).
    let (wrong_verify, _) = alice_api
        .post(
            "/api/v1/contacts/verify",
            &json!({ "contact_id": bob_id, "safety_code": "11111 22222 33333" }),
        )
        .await
        .unwrap();
    assert_eq!(wrong_verify, 400);

    let (alice_ver_ok, alice_ver_body) = alice_api
        .post(
            "/api/v1/contacts/verify",
            &json!({ "contact_id": bob_id, "safety_code": alice_safety_code }),
        )
        .await
        .unwrap();
    let (bob_ver_ok, bob_ver_body) = bob_api
        .post(
            "/api/v1/contacts/verify",
            &json!({ "contact_id": alice_id, "safety_code": bob_safety_code }),
        )
        .await
        .unwrap();
    assert_eq!((alice_ver_ok, bob_ver_ok), (200, 200));
    assert_eq!(alice_ver_body["verified"], true);
    assert_eq!(bob_ver_body["verified"], true);

    // -------------------------------------------------------------------------
    // Phase B: Honest 4-Stage ReceiptState (`QueuedLocal` -> `AcceptedByCarrier`
    //          -> `DeliveredToRecipient` -> `ReadByRecipient`) + Lock & Restart
    // -------------------------------------------------------------------------
    // 1) Lock Bob's vault AND temporarily take `blind_relay` offline so Alice has no carrier hop.
    let (bob_lock_status, _) = bob_api
        .post("/api/v1/account/lock", &json!({}))
        .await
        .unwrap();
    assert_eq!(bob_lock_status, 200);
    blind_relay.shutdown().await;

    let (dm1_status, dm1_env) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_encode_segment(&bob_id)),
            &json!({ "body": CANARY_DM_FOUR_STAGE }),
        )
        .await
        .unwrap();
    assert_eq!(dm1_status, 200);
    let dm1_id = dm1_env["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        dm1_env["message"]["receipt_state"], "QueuedLocal",
        "Stage 1: DM sent while blind relay is unreachable must stay QueuedLocal"
    );

    // 2) Bring `blind_relay` back online on its persisted `hop.key` & `listen_addr` while Bob's
    //    vault remains LOCKED -> Alice's outbox delivers the onion packet to `blind_relay` and
    //    advances ONLY to `AcceptedByCarrier`!
    let mut restarted_relay_cfg = test_daemon_config(&blind_relay_dir, true);
    restarted_relay_cfg.listen_addr = blind_relay_addr;
    let blind_relay = DaemonHandle::spawn(restarted_relay_cfg).await.unwrap();
    assert_eq!(blind_relay.peer_spec(), blind_relay_spec);

    for api in [&alice_api, &eve_api] {
        let (c_status, _) = api
            .post(
                "/api/v1/peers/connect",
                &json!({ "addr": blind_relay_spec, "relay": true }),
            )
            .await
            .unwrap();
        assert_eq!(c_status, 200);
    }

    for handle in [&alice, &bob, &eve] {
        let peers = handle.overlay().peers().await;
        assert_eq!(
            peers.len(),
            1,
            "user node must connect exclusively to the Vaultless Blind Relay"
        );
        assert_eq!(peers[0].addr, blind_relay_addr_str);
    }

    recv_matching_event(
        &mut alice_events,
        Duration::from_secs(8),
        "Stage 2: AcceptedByCarrier on BlindRelay",
        |ev| {
            ev["event"] == "dm_receipt"
                && ev["data"]["message_id"] == dm1_id
                && ev["data"]["state"] == "AcceptedByCarrier"
        },
    )
    .await;

    tokio::time::sleep(Duration::from_millis(250)).await;
    let (_, alice_dm_check) = alice_api
        .get(&format!(
            "/api/v1/dms/{}/messages",
            pct_encode_segment(&bob_id)
        ))
        .await
        .unwrap();
    assert_eq!(
        alice_dm_check["messages"][0]["receipt_state"], "AcceptedByCarrier",
        "carrier acceptance while recipient vault is locked must NEVER claim DeliveredToRecipient"
    );
    assert!(blind_relay.overlay().relayed_envelopes() > 0);

    // 3) Unlock Bob & re-sync DHT with `blind_relay` -> Bob decrypts buffered onion envelope &
    //    returns `DeliveredToRecipient`!
    let (bob_unlock_status, _) = bob_api
        .post(
            "/api/v1/account/unlock",
            &json!({ "passphrase": CANARY_PW_BOB }),
        )
        .await
        .unwrap();
    assert_eq!(bob_unlock_status, 200);
    let _ = bob_api
        .post(
            "/api/v1/peers/connect",
            &json!({ "addr": blind_relay_spec, "relay": true }),
        )
        .await
        .unwrap();

    let bob_dm1_ev = recv_matching_event(
        &mut bob_events,
        Duration::from_secs(8),
        "Bob dm_message #1",
        |ev| ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == dm1_id,
    )
    .await;
    assert_eq!(bob_dm1_ev["data"]["message"]["body"], CANARY_DM_FOUR_STAGE);

    recv_matching_event(
        &mut alice_events,
        Duration::from_secs(8),
        "Stage 3: DeliveredToRecipient",
        |ev| {
            ev["event"] == "dm_receipt"
                && ev["data"]["message_id"] == dm1_id
                && ev["data"]["state"] == "DeliveredToRecipient"
        },
    )
    .await;

    // 4) Bob marks DM #1 read -> Alice advances to `ReadByRecipient`!
    let (read_status, _) = bob_api
        .post(
            &format!("/api/v1/dms/{}/read", pct_encode_segment(&alice_id)),
            &json!({ "message_id": dm1_id }),
        )
        .await
        .unwrap();
    assert_eq!(read_status, 200);

    recv_matching_event(
        &mut alice_events,
        Duration::from_secs(8),
        "Stage 4: ReadByRecipient",
        |ev| {
            ev["event"] == "dm_receipt"
                && ev["data"]["message_id"] == dm1_id
                && ev["data"]["state"] == "ReadByRecipient"
        },
    )
    .await;

    // 5) Full Daemon Shutdown & Restart Store-and-Forward Proof:
    //    Shut Bob down completely, send DM #2 from Alice, respawn Bob on his persisted `data_dir`
    //    & `listen_addr`, verify Bob starts locked, unlock & reconnect to BlindRelay, and confirm
    //    automatic outbox store-and-forward delivery!
    let bob_listen_addr = bob.listen_addr();
    drop(bob_events);
    bob.shutdown().await;

    let (dm2_status, dm2_env) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_encode_segment(&bob_id)),
            &json!({ "body": CANARY_DM_RESTART, "reply_to_id": dm1_id }),
        )
        .await
        .unwrap();
    assert_eq!(dm2_status, 200);
    let dm2_id = dm2_env["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(dm2_env["message"]["receipt_state"], "AcceptedByCarrier");

    let mut restarted_bob_cfg = test_daemon_config(&bob_dir, false);
    restarted_bob_cfg.listen_addr = bob_listen_addr;
    let bob = DaemonHandle::spawn(restarted_bob_cfg).await.unwrap();
    let bob_api = IpcTestClient::from_handle(&bob);
    let mut bob_events = bob_api.subscribe_events().await.unwrap();

    let (_, bob_restart_status) = bob_api.get("/api/v1/status").await.unwrap();
    assert_eq!(
        bob_restart_status["unlocked"], false,
        "restarted daemon must start with VaultDb locked"
    );

    let (reunlock_b, _) = bob_api
        .post(
            "/api/v1/account/unlock",
            &json!({ "passphrase": CANARY_PW_BOB }),
        )
        .await
        .unwrap();
    assert_eq!(reunlock_b, 200);
    let (reconn_b, _) = bob_api
        .post(
            "/api/v1/peers/connect",
            &json!({ "addr": blind_relay_spec, "relay": true }),
        )
        .await
        .unwrap();
    assert_eq!(reconn_b, 200);
    assert_eq!(bob.overlay().peers().await.len(), 1);

    let bob_dm2_ev = recv_matching_event(
        &mut bob_events,
        Duration::from_secs(10),
        "Bob receives offline DM #2 after full daemon restart",
        |ev| ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == dm2_id,
    )
    .await;
    assert_eq!(bob_dm2_ev["data"]["message"]["body"], CANARY_DM_RESTART);
    assert_eq!(bob_dm2_ev["data"]["message"]["reply_to_id"], dm1_id);

    recv_matching_event(
        &mut alice_events,
        Duration::from_secs(10),
        "Alice DeliveredToRecipient for offline DM #2",
        |ev| {
            ev["event"] == "dm_receipt"
                && ev["data"]["message_id"] == dm2_id
                && ev["data"]["state"] == "DeliveredToRecipient"
        },
    )
    .await;

    // -------------------------------------------------------------------------
    // Phase C: Multi-Chunk (> 150 KiB, 3x 64 KiB) Encrypt-Before-Transfer Media
    //          (Static PNG, Animated GIF, MP4 Video) via Blind Relay BlockStore
    // -------------------------------------------------------------------------
    let png_bytes = build_multichunk_png_fixture(CANARY_PNG_BYTES, 165_000);
    let gif_bytes = build_multichunk_gif_fixture(CANARY_GIF_BYTES, 166_500);
    let mp4_bytes = build_multichunk_mp4_fixture(CANARY_MP4_BYTES, 170_000);

    let mut uploaded_attachments = Vec::new();
    for (filename, mime, raw_bytes) in [
        (CANARY_PNG_FILENAME, "image/png", &png_bytes),
        (CANARY_GIF_FILENAME, "image/gif", &gif_bytes),
        (CANARY_MP4_FILENAME, "video/mp4", &mp4_bytes),
    ] {
        let (up_status, up_val) = alice_api
            .post(
                "/api/v1/media/upload",
                &json!({
                    "filename": filename,
                    "mime": mime,
                    "data_b64": STANDARD.encode(raw_bytes),
                }),
            )
            .await
            .unwrap();
        assert_eq!(up_status, 200);
        let att = up_val["attachment"].clone();
        assert_eq!(
            att["chunk_count"], 3,
            "{filename} (> 150 KiB) must span 3 x <= 64 KiB encrypted chunks"
        );
        uploaded_attachments.push(att);
    }

    // -------------------------------------------------------------------------
    // Phase D: Serverless Space (`#general`, `#media`, `voice`), Threads, Replies,
    //          Ed25519 Reactions, Delete Tombstones (Anti-Resurrection),
    //          Voice/Screen Call Frames & Cryptographic Member Revocation!
    // -------------------------------------------------------------------------
    // Pair Alice <-> Eve via a second 1-shot invite over `blind_relay`.
    let (_, inv2) = alice_api
        .post("/api/v1/invites/create", &json!({}))
        .await
        .unwrap();
    let (eve_acc_code, _) = eve_api
        .post(
            "/api/v1/invites/accept",
            &json!({ "invite_code": inv2["invite_code"], "alias": "AliceSpaceOwner" }),
        )
        .await
        .unwrap();
    assert_eq!(eve_acc_code, 200);
    wait_until(
        Duration::from_secs(8),
        "Alice receives Eve contact",
        || async {
            let (_, list) = alice_api.get("/api/v1/contacts").await.unwrap();
            list["contacts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["contact_id"] == eve_id)
        },
    )
    .await;

    // Alice creates Space + `#general` (`text`), `#media` (`media`), and `voice` (`voice`).
    let (sp_status, sp_val) = alice_api
        .post(
            "/api/v1/spaces",
            &json!({ "name": "Wobbegong Alpha Space" }),
        )
        .await
        .unwrap();
    assert_eq!(sp_status, 200);
    let space_id = sp_val["space"]["space_id"].as_str().unwrap().to_string();
    assert_eq!(sp_val["space"]["epoch"], 1);

    let (_, gen_val) = alice_api
        .post(
            &format!("/api/v1/spaces/{}/channels", pct_encode_segment(&space_id)),
            &json!({ "name": "general", "kind": "text" }),
        )
        .await
        .unwrap();
    let general_id = gen_val["channel"]["channel_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (_, med_val) = alice_api
        .post(
            &format!("/api/v1/spaces/{}/channels", pct_encode_segment(&space_id)),
            &json!({ "name": "media", "kind": "media" }),
        )
        .await
        .unwrap();
    let media_chan_id = med_val["channel"]["channel_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (_, voice_val) = alice_api
        .post(
            &format!("/api/v1/spaces/{}/channels", pct_encode_segment(&space_id)),
            &json!({ "name": "voice", "kind": "voice" }),
        )
        .await
        .unwrap();
    let voice_chan_id = voice_val["channel"]["channel_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Alice invites Bob and Eve (`Epoch 1`), and both join.
    let (_, bob_sp_inv) = alice_api
        .post(
            &format!("/api/v1/spaces/{}/invite", pct_encode_segment(&space_id)),
            &json!({ "contact_id": bob_id }),
        )
        .await
        .unwrap();
    let (_, eve_sp_inv) = alice_api
        .post(
            &format!("/api/v1/spaces/{}/invite", pct_encode_segment(&space_id)),
            &json!({ "contact_id": eve_id }),
        )
        .await
        .unwrap();

    let (bj_status, _) = bob_api
        .post(
            "/api/v1/spaces/join",
            &reviewed_space_join(&bob_api, &bob_sp_inv["space_invite_code"]).await,
        )
        .await
        .unwrap();
    let (ej_status, _) = eve_api
        .post(
            "/api/v1/spaces/join",
            &reviewed_space_join(&eve_api, &eve_sp_inv["space_invite_code"]).await,
        )
        .await
        .unwrap();
    assert_eq!((bj_status, ej_status), (200, 200));

    // Alice posts the 3 multi-chunk attachments (`PNG`, `GIF`, `MP4`) to `#media`!
    let (med_send_status, med_msg_val) = alice_api
        .post(
            &format!(
                "/api/v1/channels/{}/send",
                pct_encode_segment(&media_chan_id)
            ),
            &json!({
                "body": "Encrypted media gallery",
                "attachments": uploaded_attachments,
            }),
        )
        .await
        .unwrap();
    assert_eq!(med_send_status, 200);
    let media_msg_id = med_msg_val["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let bob_media_ev = recv_matching_event(
        &mut bob_events,
        Duration::from_secs(8),
        "Bob receives #media message",
        |ev| {
            ev["event"] == "channel_message" && ev["data"]["message"]["message_id"] == media_msg_id
        },
    )
    .await;
    let rx_atts = bob_media_ev["data"]["message"]["attachments"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(rx_atts.len(), 3);

    // Lock Alice while Bob downloads all 3 attachments so Bob is proven to fetch all 9 chunks
    // (`3 x 3 x 64 KiB`) exclusively from the Blind Relay's `BlockStore`!
    let _ = alice_api
        .post("/api/v1/account/lock", &json!({}))
        .await
        .unwrap();
    for (att, expected_plain) in rx_atts.iter().zip([&png_bytes, &gif_bytes, &mp4_bytes]) {
        let (dl_status, dl_val) = bob_api
            .post("/api/v1/media/download", &json!({ "attachment": att }))
            .await
            .unwrap();
        assert_eq!(dl_status, 200);
        let decoded = STANDARD
            .decode(dl_val["data_b64"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            &decoded, expected_plain,
            "Bob's decrypted multi-chunk download from Blind Relay must match byte-for-byte"
        );
    }
    let (reunlock_a, _) = alice_api
        .post(
            "/api/v1/account/unlock",
            &json!({ "passphrase": CANARY_PW_ALICE }),
        )
        .await
        .unwrap();
    assert_eq!(reunlock_a, 200);

    // `#general` root message -> Bob thread (`thread_root_id`) -> Eve reply (`reply_to_id`).
    let (_, root_env) = alice_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_encode_segment(&general_id)),
            &json!({ "body": CANARY_SPACE_EP1_ROOT }),
        )
        .await
        .unwrap();
    let root_msg_id = root_env["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until(
        Duration::from_secs(8),
        "Bob and Eve receive #general root message",
        || async {
            let (_, bm) = bob_api
                .get(&format!(
                    "/api/v1/channels/{}/messages",
                    pct_encode_segment(&general_id)
                ))
                .await
                .unwrap();
            let (_, em) = eve_api
                .get(&format!(
                    "/api/v1/channels/{}/messages",
                    pct_encode_segment(&general_id)
                ))
                .await
                .unwrap();
            bm["messages"].as_array().unwrap().len() == 1
                && em["messages"].as_array().unwrap().len() == 1
        },
    )
    .await;

    let (th_status, th_env) = bob_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_encode_segment(&general_id)),
            &json!({
                "body": CANARY_SPACE_THREAD,
                "thread_root_id": root_msg_id,
                "reply_to_id": root_msg_id,
            }),
        )
        .await
        .unwrap();
    assert_eq!(th_status, 200);
    let thread_msg_id = th_env["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (eve_reply_status, rep_env) = eve_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_encode_segment(&general_id)),
            &json!({
                "body": CANARY_SPACE_EVE_REPLY,
                "thread_root_id": root_msg_id,
                "reply_to_id": thread_msg_id,
            }),
        )
        .await
        .unwrap();
    assert_eq!(eve_reply_status, 200);
    let eve_reply_id = rep_env["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until(
        Duration::from_secs(8),
        "Alice sees Bob thread and Eve reply",
        || async {
            let (_, am) = alice_api
                .get(&format!(
                    "/api/v1/channels/{}/messages",
                    pct_encode_segment(&general_id)
                ))
                .await
                .unwrap();
            let arr = am["messages"].as_array().unwrap();
            arr.iter()
                .any(|m| m["message_id"] == thread_msg_id && m["thread_root_id"] == root_msg_id)
                && arr
                    .iter()
                    .any(|m| m["message_id"] == eve_reply_id && m["reply_to_id"] == thread_msg_id)
        },
    )
    .await;

    // Ed25519 Reactions (`🚀`).
    let (react_status, _) = bob_api
        .post(
            &format!(
                "/api/v1/messages/{}/react",
                pct_encode_segment(&root_msg_id)
            ),
            &json!({ "emoji": "🚀", "remove": false }),
        )
        .await
        .unwrap();
    assert_eq!(react_status, 200);

    recv_matching_event(
        &mut alice_events,
        Duration::from_secs(8),
        "Alice receives verified Ed25519 reaction_update",
        |ev| {
            ev["event"] == "reaction_update"
                && ev["data"]["message_id"] == root_msg_id
                && ev["data"]["reactions"]["🚀"][0] == bob_id
        },
    )
    .await;

    // Delete Tombstones & Anti-Resurrection:
    // Unauthorized delete by Eve (`403`), authorized delete by Alice (`200`), redaction on Bob & Eve,
    // and `409 Conflict` when attempting to react to a tombstoned message!
    let (unauth_del, _) = eve_api
        .post(
            &format!(
                "/api/v1/messages/{}/delete",
                pct_encode_segment(&root_msg_id)
            ),
            &json!({}),
        )
        .await
        .unwrap();
    assert_eq!(unauth_del, 403);

    let (_, eph_env) = alice_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_encode_segment(&general_id)),
            &json!({ "body": CANARY_TOMBSTONE_SECRET }),
        )
        .await
        .unwrap();
    let tombstoned_msg_id = eph_env["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until(
        Duration::from_secs(8),
        "Bob receives ephemeral message before tombstone",
        || async {
            let (_, bm) = bob_api
                .get(&format!(
                    "/api/v1/channels/{}/messages",
                    pct_encode_segment(&general_id)
                ))
                .await
                .unwrap();
            bm["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["message_id"] == tombstoned_msg_id)
        },
    )
    .await;

    let (del_status, _) = alice_api
        .post(
            &format!(
                "/api/v1/messages/{}/delete",
                pct_encode_segment(&tombstoned_msg_id)
            ),
            &json!({}),
        )
        .await
        .unwrap();
    assert_eq!(del_status, 200);

    recv_matching_event(
        &mut bob_events,
        Duration::from_secs(8),
        "Bob receives message_deleted tombstone",
        |ev| ev["event"] == "message_deleted" && ev["data"]["message_id"] == tombstoned_msg_id,
    )
    .await;

    let (react_tomb_code, _) = bob_api
        .post(
            &format!(
                "/api/v1/messages/{}/react",
                pct_encode_segment(&tombstoned_msg_id)
            ),
            &json!({ "emoji": "👻", "remove": false }),
        )
        .await
        .unwrap();
    assert_eq!(
        react_tomb_code, 409,
        "reacting to a tombstoned message must fail with 409 Conflict"
    );

    // Encrypted `VoiceCallFrame` Audio & Screen in `voice` (`Epoch 1`) across Alice, Bob & Eve!
    for api in [&alice_api, &bob_api, &eve_api] {
        let (j_code, _) = api
            .post("/api/v1/calls/join", &json!({ "room_id": voice_chan_id }))
            .await
            .unwrap();
        assert_eq!(j_code, 200);
    }

    let ep1_audio_b64 = STANDARD.encode(CANARY_CALL_AUDIO_EP1);
    let ep1_screen_b64 = STANDARD.encode(CANARY_CALL_SCREEN_EP1);
    for (kind, data_b64) in [("audio", &ep1_audio_b64), ("screen", &ep1_screen_b64)] {
        let (cf_code, _) = alice_api
            .post(
                "/api/v1/calls/frame",
                &json!({
                    "room_id": voice_chan_id,
                    "kind": kind,
                    "data_b64": data_b64,
                }),
            )
            .await
            .unwrap();
        assert_eq!(cf_code, 200);
    }

    let ep1_frames = ExpectedCallFrames {
        room_id: &voice_chan_id,
        sender_id: &alice_id,
        audio_b64: &ep1_audio_b64,
        screen_b64: &ep1_screen_b64,
    };
    let call_event_window = Duration::from_secs(8);
    let (bob_frames, eve_frames) = tokio::join!(
        collect_canary_call_events(&mut bob_events, call_event_window, &ep1_frames, None),
        collect_canary_call_events(&mut eve_events, call_event_window, &ep1_frames, None),
    );
    bob_frames.expect("Bob Epoch 1 call frames");
    eve_frames.expect("Eve Epoch 1 call frames");

    // **Cryptographic Member Revocation (`Epoch 1 -> Epoch 2`)**:
    // Alice revokes Eve -> rotates SpaceEpochKey to Epoch 2 wrapped ONLY for `[Alice, Bob]`.
    let (revoke_status, rev_val) = alice_api
        .post(
            &format!("/api/v1/spaces/{}/revoke", pct_encode_segment(&space_id)),
            &json!({ "member_id": eve_id }),
        )
        .await
        .unwrap();
    assert_eq!(revoke_status, 200);
    assert_eq!(rev_val["new_epoch"], 2);

    recv_matching_event(
        &mut bob_events,
        Duration::from_secs(8),
        "Bob receives Epoch 2 space_updated",
        |ev| {
            ev["event"] == "space_updated"
                && ev["data"]["space"]["space_id"] == space_id
                && ev["data"]["space"]["epoch"] == 2
        },
    )
    .await;

    // Alice sends Epoch 2 `#general` message + Epoch 2 `audio` & `screen` call frames!
    let (ep2_msg_code, ep2_msg_env) = alice_api
        .post(
            &format!("/api/v1/channels/{}/send", pct_encode_segment(&general_id)),
            &json!({ "body": CANARY_SPACE_EP2_SECRET }),
        )
        .await
        .unwrap();
    assert_eq!(ep2_msg_code, 200);
    let ep2_msg_id = ep2_msg_env["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ep2_audio_b64 = STANDARD.encode(CANARY_CALL_AUDIO_EP2);
    let ep2_screen_b64 = STANDARD.encode(CANARY_CALL_SCREEN_EP2);
    for (kind, b64) in [("audio", &ep2_audio_b64), ("screen", &ep2_screen_b64)] {
        let (c_code, _) = alice_api
            .post(
                "/api/v1/calls/frame",
                &json!({
                    "room_id": voice_chan_id,
                    "kind": kind,
                    "data_b64": b64,
                }),
            )
            .await
            .unwrap();
        assert_eq!(c_code, 200);
    }

    // The Epoch 2 channel message and call frames share one stream and can interleave.
    collect_canary_call_events(
        &mut bob_events,
        call_event_window,
        &ExpectedCallFrames {
            room_id: &voice_chan_id,
            sender_id: &alice_id,
            audio_b64: &ep2_audio_b64,
            screen_b64: &ep2_screen_b64,
        },
        Some(&ExpectedChannelMessage {
            id: &ep2_msg_id,
            body: CANARY_SPACE_EP2_SECRET,
        }),
    )
    .await
    .expect("Bob Epoch 2 channel message and call frames");

    // Eve MUST receive/decrypt ZERO Epoch 2 channel messages or Epoch 2 call frames!
    assert_no_matching_event(
        &mut eve_events,
        Duration::from_millis(550),
        "revoked Eve must receive zero Epoch 2 messages or call frames",
        |ev| {
            (ev["event"] == "channel_message" && ev["data"]["message"]["message_id"] == ep2_msg_id)
                || (ev["event"] == "call_frame"
                    && (ev["data"]["data_b64"] == ep2_audio_b64
                        || ev["data"]["data_b64"] == ep2_screen_b64))
                || (ev["event"] == "space_updated" && ev["data"]["space"]["epoch"] == 2)
        },
    )
    .await;

    wait_until(
        Duration::from_secs(8),
        "Eve applies the signed removal",
        || async {
            eve_api
                .get("/api/v1/spaces")
                .await
                .is_ok_and(|(status, body)| status == 200 && body["spaces"] == json!([]))
        },
    )
    .await;
    let (history_status, _) = eve_api
        .get(&format!(
            "/api/v1/channels/{}/messages",
            pct_encode_segment(&general_id)
        ))
        .await
        .unwrap();
    assert_eq!(
        history_status, 404,
        "the removed channel must be unavailable"
    );

    //--------------------------------------------------------------------------
    // Phase E: Adversarial Non-Envelope TCP Garbage Injection on Blind Relay
    //--------------------------------------------------------------------------
    let relay_p2p_addr = blind_relay.listen_addr();
    let before_drops = blind_relay.overlay().dropped_invalid_frames();

    // 1) Unbucketed 42-byte non-envelope TCP garbage.
    send_raw_length_prefixed_frame(relay_p2p_addr, &[0xDE; 42]).await;
    // 2) Bucket-sized (1024 B) frame with wrong magic (`HTTP` instead of `WBG0`).
    let mut bad_magic = vec![0u8; 1024];
    bad_magic[..4].copy_from_slice(b"HTTP");
    send_raw_length_prefixed_frame(relay_p2p_addr, &bad_magic).await;
    // 3) Bucket-sized (1024 B) frame with `WBG0` magic + forged AEAD tag.
    let mut bad_aead = vec![0xA5u8; 1024];
    bad_aead[..4].copy_from_slice(b"WBG0");
    bad_aead[4] = 0;
    send_raw_length_prefixed_frame(relay_p2p_addr, &bad_aead).await;

    wait_until(
        Duration::from_secs(5),
        "BlindRelay increments dropped_invalid_frames >= 3",
        || async { blind_relay.overlay().dropped_invalid_frames() >= before_drops + 3 },
    )
    .await;

    // Verify Alice can still reach Bob over the relay after the invalid ingress.
    let (post_dm_code, post_dm_env) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_encode_segment(&bob_id)),
            &json!({ "body": CANARY_DM_POST_INGRESS }),
        )
        .await
        .unwrap();
    assert_eq!(post_dm_code, 200);
    let post_dm_id = post_dm_env["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let bob_post_ev = recv_matching_event(
        &mut bob_events,
        Duration::from_secs(8),
        "Bob receives Alice's DM after relay rejects invalid ingress",
        |ev| ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == post_dm_id,
    )
    .await;
    assert_eq!(
        bob_post_ev["data"]["message"]["body"],
        CANARY_DM_POST_INGRESS
    );

    // -------------------------------------------------------------------------
    // Phase F: Full Canary Disk & Blind-Relay Leak Scan (Live + Post-Shutdown)
    // -------------------------------------------------------------------------
    // Scan while all nodes are live and again after clean shutdown.
    for (node_label, path) in [
        ("alice (live)", alice_dir.as_path()),
        ("bob (live)", bob_dir.as_path()),
        ("eve (live)", eve_dir.as_path()),
        ("blind_relay (live)", blind_relay_dir.as_path()),
    ] {
        let hits = scan_path_for_canaries(path, all_canaries).unwrap();
        assert!(
            hits.is_empty(),
            "plaintext canary leaked on disk in {node_label}: {hits:?}"
        );
    }

    drop(alice_events);
    drop(bob_events);
    drop(eve_events);
    alice.shutdown().await;
    eve.shutdown().await;
    bob.shutdown().await;
    blind_relay.shutdown().await;

    assert!(
        !VaultDb::exists(&blind_relay_dir),
        "vaultless blind relay must still have zero VaultDb files after shutdown"
    );

    for (node_label, path) in [
        ("alice", alice_dir.as_path()),
        ("bob", bob_dir.as_path()),
        ("eve", eve_dir.as_path()),
        ("blind_relay", blind_relay_dir.as_path()),
    ] {
        let hits = scan_path_for_canaries(path, all_canaries).unwrap();
        assert!(
            hits.is_empty(),
            "post-shutdown plaintext canary leaked on disk in {node_label}: {hits:?}"
        );
    }
}

// -----------------------------------------------------------------------------
// 3. Live Turnkey Client Gateway (`clients/wobbegong-secure/launch.py`) +
//    Real `wbgd` + `wbg` Multi-Node Cluster Smoke
// -----------------------------------------------------------------------------

async fn gateway_http_request(
    ui_addr: SocketAddr,
    method: &str,
    target: &str,
    cookie_opt: Option<&str>,
    include_csrf: bool,
    body_opt: Option<&Value>,
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(ui_addr).await.unwrap();
    let body_bytes = body_opt.map(|v| serde_json::to_vec(v).unwrap());
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n");
    if let Some(cookie) = cookie_opt {
        let _ = write!(req, "Cookie: {cookie}\r\n");
    }
    if include_csrf {
        req.push_str("X-Wbg-Ui-Request: 1\r\n");
    }
    if let Some(b) = &body_bytes {
        let _ = write!(
            req,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        );
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.unwrap();
    if let Some(b) = &body_bytes {
        stream.write_all(b).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw_resp = Vec::new();
    stream.read_to_end(&mut raw_resp).await.unwrap();
    let split = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let headers = std::str::from_utf8(&raw_resp[..split]).unwrap().to_string();
    let code = headers
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (code, headers, raw_resp[split + 4..].to_vec())
}

async fn subscribe_gateway_ndjson(
    ui_addr: SocketAddr,
    session_cookie: &str,
) -> mpsc::UnboundedReceiver<Value> {
    let mut stream = TcpStream::connect(ui_addr).await.unwrap();
    let req = format!(
        "POST /api/v1/events HTTP/1.1\r\n\
         Host: {ui_addr}\r\n\
         Cookie: {session_cookie}\r\n\
         X-Wbg-Ui-Request: 1\r\n\
         Content-Type: application/json\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{{}}"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        if reader.read_line(&mut status_line).await.unwrap_or(0) == 0
            || !status_line.contains("200")
        {
            return;
        }
        loop {
            let mut hdr = String::new();
            if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                break;
            }
        }
        loop {
            let mut sz_line = String::new();
            if reader.read_line(&mut sz_line).await.unwrap_or(0) == 0 {
                break;
            }
            let Ok(chunk_len) = usize::from_str_radix(sz_line.trim(), 16) else {
                break;
            };
            if chunk_len == 0 {
                break;
            }
            let mut chunk_buf = vec![0u8; chunk_len + 2];
            if reader.read_exact(&mut chunk_buf).await.is_err() {
                break;
            }
            for line in chunk_buf[..chunk_len].split(|&b| b == b'\n') {
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                if let Ok(parsed) = serde_json::from_slice::<Value>(line)
                    && tx.send(parsed).is_err()
                {
                    return;
                }
            }
        }
    });
    rx
}

fn run_wbg_json(wbg_bin: &Path, data_dir: &Path, args: &[&str]) -> Value {
    let out = Command::new(wbg_bin)
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .output()
        .expect("run wbg CLI");
    assert!(
        out.status.success(),
        "wbg {:?} exited with {:?}",
        args,
        out.status.code()
    );
    serde_json::from_slice(&out.stdout).expect("wbg stdout JSON")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn turnkey_launch_py_cluster_with_real_wbgd_and_wbg_cli() {
    let daemon_exe = locate_or_build_daemon_bin("wbgd");
    let cli_exe = locate_or_build_daemon_bin("wbg");
    let launch_py = workspace_root().join("clients/wobbegong-secure/launch.py");
    assert!(
        launch_py.is_file(),
        "clients/wobbegong-secure/launch.py missing"
    );

    let tmp = TempDir::new().unwrap();
    let relay_dir = tmp.path().join("cluster-relay");
    let alice_ui_dir = tmp.path().join("cluster-alice-ui");
    let bob_peer_dir = tmp.path().join("cluster-bob-peer");

    // 1. Spawn a real `wbgd --relay` process as the Vaultless Blind Relay.
    let mut relay_guard = ChildGuard::new(
        Command::new(&daemon_exe)
            .args([
                "--data-dir",
                relay_dir.to_str().unwrap(),
                "--listen-addr",
                "127.0.0.1:0",
                "--relay",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn relay wbgd"),
    );

    // 2. Spawn peer `wbgd` process for Bob (`--listen-addr 127.0.0.1:0`).
    let mut bob_guard = ChildGuard::new(
        Command::new(&daemon_exe)
            .args([
                "--data-dir",
                bob_peer_dir.to_str().unwrap(),
                "--listen-addr",
                "127.0.0.1:0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn peer wbgd"),
    );

    // 3. Spawn turnkey `launch.py` gateway for Alice (which spawns real `wbgd` for Alice!).
    let mut gateway_child = Command::new("python3")
        .args([
            launch_py.to_str().unwrap(),
            "--data-dir",
            alice_ui_dir.to_str().unwrap(),
            "--ui-port",
            "0",
            "--daemon-bin",
            daemon_exe.to_str().unwrap(),
            "--listen-addr",
            "127.0.0.1:0",
            "--no-browser",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn launch.py gateway");

    let gateway_stdout = gateway_child.stdout.take().unwrap();
    let mut alice_gateway_guard = ChildGuard::new(gateway_child);

    let banner = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || {
            use std::io::BufRead as _;
            let mut reader = std::io::BufReader::new(gateway_stdout);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            line
        }),
    )
    .await
    .expect("launch.py startup banner timeout")
    .expect("launch.py banner read");

    let ui_url = banner
        .split_whitespace()
        .find(|t| t.starts_with("http://127.0.0.1:"))
        .expect("127.0.0.1 URL in launch.py banner");
    let ui_addr: SocketAddr = ui_url
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .parse()
        .unwrap();

    wait_until(
        Duration::from_secs(10),
        "relay and bob wbgd write daemon-ipc.json",
        || async {
            read_daemon_ipc_file(&relay_dir).is_ok()
                && read_daemon_ipc_file(&bob_peer_dir).is_ok()
                && read_daemon_ipc_file(&alice_ui_dir).is_ok()
        },
    )
    .await;

    // Verify static UI assets, CSP header, HttpOnly session cookie, query gate, and CSRF gate!
    let (idx_code, idx_hdrs, idx_body) =
        gateway_http_request(ui_addr, "GET", "/", None, false, None).await;
    assert_eq!(idx_code, 200);
    assert!(
        std::str::from_utf8(&idx_body)
            .unwrap()
            .contains("Wobbegong")
    );
    assert!(
        idx_hdrs
            .to_ascii_lowercase()
            .contains("content-security-policy:")
    );

    let session_cookie = idx_hdrs
        .lines()
        .find_map(|line| {
            if line.to_ascii_lowercase().starts_with("set-cookie:") {
                let val = line.split_once(':')?.1.trim();
                Some(val.split(';').next()?.trim().to_string())
            } else {
                None
            }
        })
        .expect("wbg_ui_session Set-Cookie");

    let (js_code, _, js_body) = gateway_http_request(
        ui_addr,
        "GET",
        "/app.js",
        Some(&session_cookie),
        false,
        None,
    )
    .await;
    assert_eq!(js_code, 200);
    assert!(!js_body.is_empty());

    // Query string on `launch.py` MUST return 401 Unauthorized.
    let (q_code, _, _) = gateway_http_request(
        ui_addr,
        "GET",
        "/api/v1/status?token=secret",
        Some(&session_cookie),
        true,
        None,
    )
    .await;
    assert_eq!(q_code, 401);

    // Missing `X-Wbg-Ui-Request: 1` CSRF header on cookie-authenticated API call MUST fail!
    let (no_csrf_code, _, _) = gateway_http_request(
        ui_addr,
        "GET",
        "/api/v1/status",
        Some(&session_cookie),
        false,
        None,
    )
    .await;
    assert_ne!(no_csrf_code, 200);

    // Subscribe to live chunked `/api/v1/events` NDJSON through `launch.py`!
    let mut alice_ui_events = subscribe_gateway_ndjson(ui_addr, &session_cookie).await;
    let first_ev = recv_matching_event(
        &mut alice_ui_events,
        Duration::from_secs(8),
        "launch.py NDJSON initial peer_status",
        |ev| ev["event"] == "peer_status",
    )
    .await;
    assert_eq!(first_ev["data"]["peer_count"], 0);

    // Discover Blind Relay listen_addr via `wbg status`.
    let relay_status = run_wbg_json(&cli_exe, &relay_dir, &["status"]);
    let relay_addr = relay_status["listen_addr"].as_str().unwrap().to_string();

    // Create Alice account via `launch.py` HTTP gateway & Bob account via `wbg` CLI + `IpcTestClient`!
    let (a_cr_code, _, a_cr_bytes) = gateway_http_request(
        ui_addr,
        "POST",
        "/api/v1/account/create",
        Some(&session_cookie),
        true,
        Some(&json!({ "alias": "GatewayAlice", "passphrase": "gateway-alice-passphrase" })),
    )
    .await;
    assert_eq!(a_cr_code, 200);
    let a_cr_val: Value = serde_json::from_slice(&a_cr_bytes).unwrap();
    let alice_id = a_cr_val["account_id"].as_str().unwrap().to_string();

    let bob_acct = run_wbg_json(
        &cli_exe,
        &bob_peer_dir,
        &[
            "account",
            "create",
            "--alias",
            "PeerBob",
            "--passphrase",
            "peer-bob-passphrase",
        ],
    );
    let bob_id = bob_acct["account_id"].as_str().unwrap().to_string();

    let bob_ipc = IpcTestClient::from_ipc_file(&read_daemon_ipc_file(&bob_peer_dir).unwrap())
        .expect("valid Bob daemon-ipc.json");
    let mut bob_events = bob_ipc.subscribe_events().await.unwrap();

    // Connect both Alice (via `launch.py`) and Bob (via `wbg` CLI) to the Blind Relay (`--relay`).
    let (a_conn_code, _, _) = gateway_http_request(
        ui_addr,
        "POST",
        "/api/v1/peers/connect",
        Some(&session_cookie),
        true,
        Some(&json!({ "addr": relay_addr, "relay": true })),
    )
    .await;
    assert_eq!(a_conn_code, 200);

    let relay_pin = relay_status["relay_peer_spec"].as_str().unwrap();
    let b_conn = run_wbg_json(
        &cli_exe,
        &bob_peer_dir,
        &["peers", "connect", relay_pin, "--relay"],
    );
    assert_eq!(b_conn["connected"], true);

    // Alice creates a 1-shot invite via `launch.py`; Bob accepts via `wbg` CLI!
    let (inv_code, _, inv_bytes) = gateway_http_request(
        ui_addr,
        "POST",
        "/api/v1/invites/create",
        Some(&session_cookie),
        true,
        Some(&json!({})),
    )
    .await;
    assert_eq!(inv_code, 200);
    let inv_json: Value = serde_json::from_slice(&inv_bytes).unwrap();
    let invite_token = inv_json["invite_code"].as_str().unwrap().to_string();

    let bob_accepted = run_wbg_json(
        &cli_exe,
        &bob_peer_dir,
        &[
            "invites",
            "accept",
            &invite_token,
            "--alias",
            "GatewayAlice",
        ],
    );
    assert_eq!(bob_accepted["contact_id"], alice_id);

    // Alice's browser NDJSON stream through `launch.py` receives `contact_updated` in real time!
    let contact_ev = recv_matching_event(
        &mut alice_ui_events,
        Duration::from_secs(10),
        "launch.py NDJSON contact_updated",
        |ev| ev["event"] == "contact_updated" && ev["data"]["contact"]["contact_id"] == bob_id,
    )
    .await;
    let safety_code = contact_ev["data"]["contact"]["safety_code"]
        .as_str()
        .unwrap()
        .to_string();

    let (ver_code, _, _) = gateway_http_request(
        ui_addr,
        "POST",
        "/api/v1/contacts/verify",
        Some(&session_cookie),
        true,
        Some(&json!({ "contact_id": bob_id, "safety_code": safety_code })),
    )
    .await;
    assert_eq!(ver_code, 200);

    // Bob sends an E2EE DM via `wbg` CLI -> arrives on Alice's `launch.py` NDJSON stream!
    let sent_dm = run_wbg_json(
        &cli_exe,
        &bob_peer_dir,
        &[
            "dm",
            "send",
            &alice_id,
            "Live cluster hello from peer wbgd to launch.py!",
        ],
    );
    let cluster_dm_id = sent_dm["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let alice_rx_dm = recv_matching_event(
        &mut alice_ui_events,
        Duration::from_secs(10),
        "launch.py NDJSON dm_message from peer wbgd",
        |ev| ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == cluster_dm_id,
    )
    .await;
    assert_eq!(
        alice_rx_dm["data"]["message"]["body"],
        "Live cluster hello from peer wbgd to launch.py!"
    );

    // Alice replies through `launch.py` HTTP gateway -> arrives on Bob's peer `wbgd` NDJSON stream!
    let (reply_code, _, reply_bytes) = gateway_http_request(
        ui_addr,
        "POST",
        &format!("/api/v1/dms/{}/send", pct_encode_segment(&bob_id)),
        Some(&session_cookie),
        true,
        Some(&json!({
            "body": "Reply from Discord-by-Signal UI gateway!",
            "reply_to_id": cluster_dm_id,
        })),
    )
    .await;
    assert_eq!(reply_code, 200);
    let reply_json: Value = serde_json::from_slice(&reply_bytes).unwrap();
    let reply_id = reply_json["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let bob_rx_reply = recv_matching_event(
        &mut bob_events,
        Duration::from_secs(10),
        "Bob peer wbgd receives reply from launch.py",
        |ev| ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == reply_id,
    )
    .await;
    assert_eq!(
        bob_rx_reply["data"]["message"]["body"],
        "Reply from Discord-by-Signal UI gateway!"
    );

    // Cleanly shut down all 3 cluster processes and verify `daemon-ipc.json` removal.
    drop(alice_ui_events);
    drop(bob_events);
    alice_gateway_guard.terminate();
    bob_guard.terminate();
    relay_guard.terminate();

    #[cfg(unix)]
    {
        wait_until(
            Duration::from_secs(5),
            "SIGTERM removes daemon-ipc.json files",
            || async {
                !alice_ui_dir.join("daemon-ipc.json").exists()
                    && !bob_peer_dir.join("daemon-ipc.json").exists()
                    && !relay_dir.join("daemon-ipc.json").exists()
            },
        )
        .await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn handle_directory_edits_space_history_and_persistent_relay_restart_canary() {
    let temp = TempDir::new().expect("tempdir");
    let relay_dir = temp.path().join("blind-relay");
    let alice_dir = temp.path().join("alice");
    let bob_dir = temp.path().join("bob");
    let carol_dir = temp.path().join("carol");
    let dave_dir = temp.path().join("dave");

    let relay = DaemonHandle::spawn(test_daemon_config(&relay_dir, true))
        .await
        .expect("spawn blind relay");
    let relay_sock = relay.listen_addr();
    let relay_addr = relay.listen_addr_string();

    // Vaultless relay must create `relay-dht/dht.sqlite` and `mailboxes/` with zero `vault.db`.
    assert!(!relay_dir.join("vault.db").exists());
    assert!(!relay_dir.join("vault.sqlite").exists());
    assert!(relay_dir.join("relay-dht").join("dht.sqlite").is_file());
    assert!(relay_dir.join("mailboxes").is_dir());

    let alice = DaemonHandle::spawn(test_daemon_config(&alice_dir, false))
        .await
        .expect("spawn alice");
    let bob = DaemonHandle::spawn(test_daemon_config(&bob_dir, false))
        .await
        .expect("spawn bob");
    let carol = DaemonHandle::spawn(test_daemon_config(&carol_dir, false))
        .await
        .expect("spawn carol");

    let alice_api = IpcTestClient::from_handle(&alice);
    let bob_api = IpcTestClient::from_handle(&bob);
    let carol_api = IpcTestClient::from_handle(&carol);

    let mut alice_events = alice_api.subscribe_events().await.unwrap();
    let mut bob_events = bob_api.subscribe_events().await.unwrap();

    // (a) `user@domain` handle claim + `resolve_contact_handle` + zero-invite Direct X3DH DM + 2-way ratchet reply
    let alice_pass = "CANARY_ALICE_PASS_WAVE2_991";
    let bob_pass = "CANARY_BOB_PASS_WAVE2_992";
    let carol_pass = "CANARY_CAROL_PASS_WAVE2_993";

    let alice_handle = format!("kestrel@{relay_addr}");
    let bob_handle = format!("marlin@{relay_addr}");
    let carol_handle = format!("osprey@{relay_addr}");

    let (ac_code, ac_body) = alice_api
        .post(
            "/api/v1/account/create",
            &json!({
                "alias": "Kestrel",
                "passphrase": alice_pass,
                "home_domain": relay_addr,
            }),
        )
        .await
        .unwrap();
    assert_eq!(ac_code, 200);
    let alice_id = ac_body["account_id"].as_str().unwrap().to_string();
    assert_eq!(ac_body["address"], alice_handle);

    let (bc_code, bc_body) = bob_api
        .post(
            "/api/v1/account/create",
            &json!({
                "alias": "Marlin",
                "passphrase": bob_pass,
                "home_domain": relay_addr,
            }),
        )
        .await
        .unwrap();
    assert_eq!(bc_code, 200);
    let bob_id = bc_body["account_id"].as_str().unwrap().to_string();
    assert_eq!(bc_body["address"], bob_handle);

    // Bob resolves Alice solely by `kestrel@<relay_addr>` without any `WBG0:` invite blob.
    let (res_code, res_contact) = bob_api
        .post(
            "/api/v1/contacts/resolve",
            &json!({ "address": alice_handle }),
        )
        .await
        .unwrap();
    assert_eq!(res_code, 200);
    assert_eq!(res_contact["contact_id"], alice_id);

    let direct_dm_canary = "CANARY_DIRECT_X3DH_DM_WAVE2_PAYLOAD";
    let (dm1_code, dm1_resp) = bob_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_encode_segment(&alice_id)),
            &json!({ "body": direct_dm_canary }),
        )
        .await
        .unwrap();
    assert_eq!(dm1_code, 200);
    let dm1_id = dm1_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let alice_rx_dm1 = recv_matching_event(
        &mut alice_events,
        Duration::from_secs(10),
        "Alice receives zero-invite Direct X3DH DM",
        |ev| ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == dm1_id,
    )
    .await;
    assert_eq!(alice_rx_dm1["data"]["message"]["body"], direct_dm_canary);

    let direct_reply_canary = "CANARY_DIRECT_X3DH_REPLY_WAVE2_ORIG";
    let (reply_status, reply_resp) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_encode_segment(&bob_id)),
            &json!({ "body": direct_reply_canary, "reply_to_id": dm1_id }),
        )
        .await
        .unwrap();
    assert_eq!(reply_status, 200);
    let reply_msg_id = reply_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let bob_rx_reply = recv_matching_event(
        &mut bob_events,
        Duration::from_secs(10),
        "Bob receives 2-way Double Ratchet reply",
        |ev| ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == reply_msg_id,
    )
    .await;
    assert_eq!(bob_rx_reply["data"]["message"]["body"], direct_reply_canary);

    // (b) Ephemeral typing indicator + author-signed message edit (and non-author 403 rejection)
    let (typ_code, typ_resp) = alice_api
        .post(
            "/api/v1/typing",
            &json!({ "scope_kind": "dm", "scope_id": bob_id }),
        )
        .await
        .unwrap();
    assert_eq!(typ_code, 200);
    assert_eq!(typ_resp["sent"], true);

    let bob_typing_ev = recv_matching_event(
        &mut bob_events,
        Duration::from_secs(10),
        "Bob receives ephemeral typing event",
        |ev| ev["event"] == "typing" && ev["data"]["sender_id"] == alice_id,
    )
    .await;
    assert_eq!(bob_typing_ev["data"]["scope_kind"], "dm");

    // Non-author Bob attempting to edit Alice's message must fail with 403.
    let (forged_edit_code, _) = bob_api
        .post(
            &format!(
                "/api/v1/messages/{}/edit",
                pct_encode_segment(&reply_msg_id)
            ),
            &json!({ "body": "CANARY_FORGED_BY_BOB" }),
        )
        .await
        .unwrap();
    assert_eq!(forged_edit_code, 403);

    let edited_dm_canary = "CANARY_EDITED_DM_BODY_WAVE2_VERIFIED";
    let (edit_code, edit_resp) = alice_api
        .post(
            &format!(
                "/api/v1/messages/{}/edit",
                pct_encode_segment(&reply_msg_id)
            ),
            &json!({ "body": edited_dm_canary }),
        )
        .await
        .unwrap();
    assert_eq!(edit_code, 200);
    assert_eq!(edit_resp["message"]["body"], edited_dm_canary);
    assert!(edit_resp["message"]["edited_at_ms"].as_u64().is_some());

    let bob_edit_ev = recv_matching_event(
        &mut bob_events,
        Duration::from_secs(10),
        "Bob receives author-signed message_edited event",
        |ev| ev["event"] == "message_edited" && ev["data"]["message_id"] == reply_msg_id,
    )
    .await;
    assert_eq!(bob_edit_ev["data"]["body"], edited_dm_canary);
    assert!(bob_edit_ev["data"]["edited_at_ms"].as_u64().is_some());

    // (c) Encrypted Space `#channel` history snapshot sync for a newly invited late joiner (Carol)
    let space_name_canary = "CANARY_WAVE2_SPACE_ARCHIVE";
    let (sp_code, sp_resp) = alice_api
        .post("/api/v1/spaces", &json!({ "name": space_name_canary }))
        .await
        .unwrap();
    assert_eq!(sp_code, 200);
    let space_id = sp_resp["space"]["space_id"].as_str().unwrap().to_string();

    let (ch_code, ch_resp) = alice_api
        .post(
            &format!("/api/v1/spaces/{}/channels", pct_encode_segment(&space_id)),
            &json!({ "name": "ops", "kind": "text" }),
        )
        .await
        .unwrap();
    assert_eq!(ch_code, 200);
    let ops_channel_id = ch_resp["channel"]["channel_id"]
        .as_str()
        .unwrap()
        .to_string();

    let space_hist_orig = "CANARY_SPACE_HISTORY_BEFORE_JOIN_ORIG";
    let space_hist_edited = "CANARY_SPACE_HISTORY_BEFORE_JOIN_EDITED";
    let (hist_send_status, hist_send_resp) = alice_api
        .post(
            &format!(
                "/api/v1/channels/{}/send",
                pct_encode_segment(&ops_channel_id)
            ),
            &json!({ "body": space_hist_orig }),
        )
        .await
        .unwrap();
    assert_eq!(hist_send_status, 200);
    let hist_msg_id = hist_send_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (hist_edit_status, _) = alice_api
        .post(
            &format!("/api/v1/messages/{}/edit", pct_encode_segment(&hist_msg_id)),
            &json!({ "body": space_hist_edited }),
        )
        .await
        .unwrap();
    assert_eq!(hist_edit_status, 200);

    let (hist_react_status, _) = alice_api
        .post(
            &format!(
                "/api/v1/messages/{}/react",
                pct_encode_segment(&hist_msg_id)
            ),
            &json!({ "emoji": "🔥" }),
        )
        .await
        .unwrap();
    assert_eq!(hist_react_status, 200);

    // Carol onboards AFTER the `#ops` history was already written, edited, and reacted to!
    let (carol_create_status, carol_create_body) = carol_api
        .post(
            "/api/v1/account/create",
            &json!({
                "alias": "Osprey",
                "passphrase": carol_pass,
                "home_domain": relay_addr,
            }),
        )
        .await
        .unwrap();
    assert_eq!(carol_create_status, 200);
    let carol_id = carol_create_body["account_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(carol_create_body["address"], carol_handle);

    let (ares_carol_code, _) = alice_api
        .post(
            "/api/v1/contacts/resolve",
            &json!({ "address": carol_handle }),
        )
        .await
        .unwrap();
    assert_eq!(ares_carol_code, 200);

    let (inv_carol_code, inv_carol_resp) = alice_api
        .post(
            &format!("/api/v1/spaces/{}/invite", pct_encode_segment(&space_id)),
            &json!({ "contact_id": carol_id }),
        )
        .await
        .unwrap();
    assert_eq!(inv_carol_code, 200);
    let (join_code, _) = carol_api
        .post(
            "/api/v1/spaces/join",
            &reviewed_space_join(&carol_api, &inv_carol_resp["space_invite_code"]).await,
        )
        .await
        .unwrap();
    assert_eq!(join_code, 200);

    wait_until(
        Duration::from_secs(10),
        "Late-joiner Carol syncs encrypted Space channel history snapshot",
        || async {
            let (code, list) = carol_api
                .get(&format!(
                    "/api/v1/channels/{}/messages",
                    pct_encode_segment(&ops_channel_id)
                ))
                .await
                .unwrap();
            if code != 200 {
                return false;
            }
            list["messages"].as_array().is_some_and(|arr| {
                arr.iter().any(|m| {
                    m["message_id"] == hist_msg_id
                        && m["body"] == space_hist_edited
                        && m["edited_at_ms"].as_u64().is_some()
                        && m["reactions"]["🔥"] == json!([alice_id])
                })
            })
        },
    )
    .await;

    // (d) Full relay `shutdown()` + restart on the same port:
    //     1) Take Bob offline, send DM from Alice -> queued into `<relay_dir>/mailboxes/`.
    drop(bob_events);
    bob.shutdown().await;

    let offline_mailbox_canary = "CANARY_OFFLINE_MAILBOX_PERSISTED_ACROSS_RELAY_RESTART";
    let (off_dm_code, off_dm_resp) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_encode_segment(&bob_id)),
            &json!({ "body": offline_mailbox_canary }),
        )
        .await
        .unwrap();
    assert_eq!(off_dm_code, 200);
    let off_dm_id = off_dm_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until(
        Duration::from_secs(5),
        "Relay persists Bob's offline SealedEnvelope mailbox file to disk",
        || async {
            std::fs::read_dir(relay_dir.join("mailboxes"))
                .ok()
                .is_some_and(|entries| {
                    entries.filter_map(Result::ok).any(|e| {
                        e.file_name().to_str().is_some_and(|name| {
                            name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
                        }) && e.metadata().is_ok_and(|m| m.is_file() && m.len() > 0)
                    })
                })
        },
    )
    .await;

    //     2) Shut down the blind relay completely and scan `relay_dir` for zero canary leaks!
    let alice_epoch_before_restart = alice.overlay().tunnel_bind_epoch();
    relay.shutdown().await;

    let mut all_canaries: Vec<(&str, &[u8])> = vec![
        ("alice_pass", alice_pass.as_bytes()),
        ("bob_pass", bob_pass.as_bytes()),
        ("carol_pass", carol_pass.as_bytes()),
        ("alice_handle", alice_handle.as_bytes()),
        ("bob_handle", bob_handle.as_bytes()),
        ("carol_handle", carol_handle.as_bytes()),
        ("direct_dm", direct_dm_canary.as_bytes()),
        ("direct_reply", direct_reply_canary.as_bytes()),
        ("edited_dm", edited_dm_canary.as_bytes()),
        ("space_name", space_name_canary.as_bytes()),
        ("space_hist_orig", space_hist_orig.as_bytes()),
        ("space_hist_edited", space_hist_edited.as_bytes()),
        ("offline_mailbox", offline_mailbox_canary.as_bytes()),
    ];
    let pre_restart_leaks =
        scan_path_for_canaries(&relay_dir, &all_canaries).expect("scan relay_dir pre-restart");
    assert!(
        pre_restart_leaks.is_empty(),
        "Plaintext canary leaked into relay data_dir: {pre_restart_leaks:?}"
    );

    //     3) While the relay is DOWN, Alice queues a second DM into her local SQLCipher outbox!
    let outbox_resync_canary = "CANARY_OUTBOX_AUTO_FLUSHED_ON_TUNNEL_REBIND";
    let (q_dm_code, q_dm_resp) = alice_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_encode_segment(&bob_id)),
            &json!({ "body": outbox_resync_canary }),
        )
        .await
        .unwrap();
    assert_eq!(q_dm_code, 200);
    let q_dm_id = q_dm_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    //     4) Restart the blind relay on the EXACT same `listen_addr` (`relay_sock`) and `relay_dir`.
    let mut restarted_relay_cfg = test_daemon_config(&relay_dir, true);
    restarted_relay_cfg.listen_addr = relay_sock;
    let relay_restarted = DaemonHandle::spawn(restarted_relay_cfg)
        .await
        .expect("restart blind relay on same port");
    assert_eq!(relay_restarted.listen_addr(), relay_sock);
    assert!(!relay_dir.join("vault.db").exists());

    //     5) Verify Alice's `subscribe_tunnel_binds` watcher auto-reconnects, increments epoch,
    //        re-syncs DHT claims, and flushes `q_dm_id` without any manual reconnect call!
    wait_until(
        Duration::from_secs(10),
        "Alice tunnel auto-rebinds after relay restart",
        || async { alice.overlay().tunnel_bind_epoch() > alice_epoch_before_restart },
    )
    .await;

    // Fresh client Dave connects to restarted relay and resolves Alice's persisted/resynced handle!
    let dave = DaemonHandle::spawn(test_daemon_config(&dave_dir, false))
        .await
        .expect("spawn dave");
    let dave_api = IpcTestClient::from_handle(&dave);
    let (dc_code, _) = dave_api
        .post(
            "/api/v1/account/create",
            &json!({
                "alias": "Pelican",
                "passphrase": "dave-passphrase-wave2",
                "home_domain": relay_addr,
            }),
        )
        .await
        .unwrap();
    assert_eq!(dc_code, 200);
    let (dres_code, dres_body) = dave_api
        .post(
            "/api/v1/contacts/resolve",
            &json!({ "address": alice_handle }),
        )
        .await
        .unwrap();
    assert_eq!(dres_code, 200);
    assert_eq!(dres_body["contact_id"], alice_id);

    //     6) Restart Bob, unlock vault, connect to restarted relay -> BOTH persisted offline
    //        mailbox DM and Alice's post-restart outbox DM arrive and decrypt cleanly!
    let bob_restarted = DaemonHandle::spawn(test_daemon_config(&bob_dir, false))
        .await
        .expect("restart bob");
    let bob_re_api = IpcTestClient::from_handle(&bob_restarted);
    let (bob_unlock_status, _) = bob_re_api
        .post("/api/v1/account/unlock", &json!({ "passphrase": bob_pass }))
        .await
        .unwrap();
    assert_eq!(bob_unlock_status, 200);
    let (bconn_code, _) = bob_re_api
        .post("/api/v1/server/select", &json!({ "domain": relay_addr }))
        .await
        .unwrap();
    assert_eq!(bconn_code, 200);

    wait_until(
        Duration::from_secs(10),
        "Bob receives both disk-persisted mailbox DM and tunnel-rebind outbox DM",
        || async {
            let (code, msgs) = bob_re_api
                .get(&format!(
                    "/api/v1/dms/{}/messages",
                    pct_encode_segment(&alice_id)
                ))
                .await
                .unwrap();
            if code != 200 {
                return false;
            }
            let Some(arr) = msgs["messages"].as_array() else {
                return false;
            };
            let has_persisted = arr
                .iter()
                .any(|m| m["message_id"] == off_dm_id && m["body"] == offline_mailbox_canary);
            let has_outbox = arr
                .iter()
                .any(|m| m["message_id"] == q_dm_id && m["body"] == outbox_resync_canary);
            has_persisted && has_outbox
        },
    )
    .await;

    all_canaries.push(("outbox_resync", outbox_resync_canary.as_bytes()));
    let post_restart_leaks =
        scan_path_for_canaries(&relay_dir, &all_canaries).expect("scan relay_dir post-restart");
    assert!(
        post_restart_leaks.is_empty(),
        "Plaintext canary leaked into relay data_dir post-restart: {post_restart_leaks:?}"
    );

    drop(alice_events);
    dave.shutdown().await;
    carol.shutdown().await;
    bob_restarted.shutdown().await;
    alice.shutdown().await;
    relay_restarted.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn multi_relay_mesh_gossip_and_two_hop_split_trust_tunnel_routing() {
    let temp = TempDir::new().expect("tempdir");
    let first_relay_dir = temp.path().join("relay-first");
    let second_relay_dir = temp.path().join("relay-second");
    let client_one_dir = temp.path().join("client-one");
    let client_two_dir = temp.path().join("client-two");

    let first_relay = DaemonHandle::spawn(test_daemon_config(&first_relay_dir, true))
        .await
        .expect("spawn first relay");
    let second_relay = DaemonHandle::spawn(test_daemon_config(&second_relay_dir, true))
        .await
        .expect("spawn second relay");

    let first_relay_addr = first_relay.listen_addr_string();
    let second_relay_addr = second_relay.listen_addr_string();
    let first_relay_spec = first_relay.peer_spec();

    // Federate Second Relay <-> First Relay so both relays exchange authenticated self-announcements.
    let second_relay_api = IpcTestClient::from_handle(&second_relay);
    let (fed_code, _) = second_relay_api
        .post(
            "/api/v1/peers/connect",
            &json!({ "addr": first_relay_spec, "relay": true }),
        )
        .await
        .unwrap();
    assert_eq!(fed_code, 200);

    wait_until(
        Duration::from_secs(5),
        "First and Second relays exchange known_relay_specs gossip",
        || async {
            let first_known = first_relay.overlay().known_relay_specs().await;
            let second_known = second_relay.overlay().known_relay_specs().await;
            first_known
                .iter()
                .any(|s| s.starts_with(&second_relay_addr))
                && second_known
                    .iter()
                    .any(|s| s.starts_with(&first_relay_addr))
        },
    )
    .await;

    let client_one = DaemonHandle::spawn(test_daemon_config(&client_one_dir, false))
        .await
        .expect("spawn client one");
    let client_two = DaemonHandle::spawn(test_daemon_config(&client_two_dir, false))
        .await
        .expect("spawn client two");

    let one_api = IpcTestClient::from_handle(&client_one);
    let two_api = IpcTestClient::from_handle(&client_two);
    let mut one_events = one_api.subscribe_events().await.unwrap();
    let mut two_events = two_api.subscribe_events().await.unwrap();

    // Client One onboards ONLY onto First Relay; Client Two onboards ONLY onto Second Relay.
    let one_handle = format!("kestrel@{first_relay_addr}");
    let two_handle = format!("marlin@{second_relay_addr}");

    let (one_create, one_acc) = one_api
        .post(
            "/api/v1/account/create",
            &json!({
                "alias": "Kestrel",
                "passphrase": "CANARY_SPLIT_C1_PASS",
                "home_domain": first_relay_addr,
            }),
        )
        .await
        .unwrap();
    assert_eq!(one_create, 200);
    let one_id = one_acc["account_id"].as_str().unwrap().to_string();
    assert_eq!(one_acc["address"], one_handle);

    let (two_create, two_acc) = two_api
        .post(
            "/api/v1/account/create",
            &json!({
                "alias": "Marlin",
                "passphrase": "CANARY_SPLIT_C2_PASS",
                "home_domain": second_relay_addr,
            }),
        )
        .await
        .unwrap();
    assert_eq!(two_create, 200);
    let two_id = two_acc["account_id"].as_str().unwrap().to_string();
    assert_eq!(two_acc["address"], two_handle);

    // Both clients auto-discover the second mesh relay via `discover_mesh_relays`, while keeping
    // their own primary `relay_addr` pinned to their respective home server!
    wait_until(
        Duration::from_secs(10),
        "Both clients auto-discover and connect to both First and Second relays",
        || async {
            let (_, st_one) = one_api.get("/api/v1/status").await.unwrap();
            let (_, st_two) = two_api.get("/api/v1/status").await.unwrap();
            st_one["peer_count"].as_u64().unwrap_or(0) >= 2
                && st_two["peer_count"].as_u64().unwrap_or(0) >= 2
                && st_one["relay_addr"] == first_relay_addr
                && st_two["relay_addr"] == second_relay_addr
        },
    )
    .await;

    // Client One resolves `marlin@<second_relay_addr>` via zero-knowledge handle directory.
    let (res_code, res_body) = one_api
        .post(
            "/api/v1/contacts/resolve",
            &json!({ "address": two_handle }),
        )
        .await
        .unwrap();
    assert_eq!(res_code, 200);
    assert_eq!(res_body["contact_id"], two_id);

    // Wait briefly for initial session prime frame (if any) to settle before snapshotting relay counters.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let first_before_fwd = first_relay.overlay().relayed_envelopes();
    let second_before_fwd = second_relay.overlay().relayed_envelopes();

    let fwd_canary = "CANARY_2HOP_SPLIT_TRUST_FORWARD_A_TO_B";
    let (send_fwd_code, send_fwd_resp) = one_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_encode_segment(&two_id)),
            &json!({ "body": fwd_canary }),
        )
        .await
        .unwrap();
    assert_eq!(send_fwd_code, 200);
    let fwd_msg_id = send_fwd_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let two_rx = recv_matching_event(
        &mut two_events,
        Duration::from_secs(10),
        "Client Two receives 2-hop split-trust DM across First Relay -> Second Relay -> tunnel://",
        |ev| ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == fwd_msg_id,
    )
    .await;
    assert_eq!(two_rx["data"]["message"]["body"], fwd_canary);

    // Both First Relay (SafetyRoute) and Second Relay (PrivateRoute tunnel entry) MUST have forwarded the frame!
    assert!(
        first_relay.overlay().relayed_envelopes() > first_before_fwd,
        "First relay must forward outbound SafetyRoute hop"
    );
    assert!(
        second_relay.overlay().relayed_envelopes() > second_before_fwd,
        "Second relay must forward inbound PrivateRoute tunnel hop"
    );

    // Reverse direction: Client Two -> Second Relay (SafetyRoute) -> First Relay (PrivateRoute tunnel) -> Client One!
    tokio::time::sleep(Duration::from_millis(100)).await;
    let first_before_rev = first_relay.overlay().relayed_envelopes();
    let second_before_rev = second_relay.overlay().relayed_envelopes();

    let rev_canary = "CANARY_2HOP_SPLIT_TRUST_REVERSE_B_TO_A";
    let (send_rev_code, send_rev_resp) = two_api
        .post(
            &format!("/api/v1/dms/{}/send", pct_encode_segment(&one_id)),
            &json!({ "body": rev_canary }),
        )
        .await
        .unwrap();
    assert_eq!(send_rev_code, 200);
    let rev_msg_id = send_rev_resp["message"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let one_rx = recv_matching_event(
        &mut one_events,
        Duration::from_secs(10),
        "Client One receives 2-hop split-trust reply across Second Relay -> First Relay -> tunnel://",
        |ev| ev["event"] == "dm_message" && ev["data"]["message"]["message_id"] == rev_msg_id,
    )
    .await;
    assert_eq!(one_rx["data"]["message"]["body"], rev_canary);

    assert!(
        second_relay.overlay().relayed_envelopes() > second_before_rev,
        "Second relay must forward Client Two's outbound SafetyRoute hop"
    );
    assert!(
        first_relay.overlay().relayed_envelopes() > first_before_rev,
        "First relay must forward Client One's inbound PrivateRoute tunnel hop"
    );

    let split_canaries: Vec<(&str, &[u8])> = vec![
        ("one_pass", b"CANARY_SPLIT_C1_PASS"),
        ("two_pass", b"CANARY_SPLIT_C2_PASS"),
        ("one_handle", one_handle.as_bytes()),
        ("two_handle", two_handle.as_bytes()),
        ("fwd_dm", fwd_canary.as_bytes()),
        ("rev_dm", rev_canary.as_bytes()),
    ];
    assert!(
        scan_path_for_canaries(&first_relay_dir, &split_canaries)
            .unwrap()
            .is_empty()
    );
    assert!(
        scan_path_for_canaries(&second_relay_dir, &split_canaries)
            .unwrap()
            .is_empty()
    );

    drop(one_events);
    drop(two_events);
    client_one.shutdown().await;
    client_two.shutdown().await;
    second_relay.shutdown().await;
    first_relay.shutdown().await;
}
