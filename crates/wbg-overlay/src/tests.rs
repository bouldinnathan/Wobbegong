//! Unit, live multi-node async, blind relay, 64 KiB chunk, QUIC, and adversarial ingress tests.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::node::{MAX_DISCOVERED_RELAY_TUNNELS, MAX_OUTBOUND_RELAY_TUNNELS, RouterTraffic};
use crate::{
    AppCall, AppMessage, AppReply, ENVELOPE_AEAD_TAG_LEN, ENVELOPE_BUCKETS, ENVELOPE_HEADER_LEN,
    HopKeyPair, MAX_ENVELOPE_PAYLOAD_LEN, NodePublicDescriptor, OverlayConfig, OverlayError,
    OverlayNode, OverlayPacket, PeelOutcome, PeerEntry, PrivateRoute, QUIC_CARRIER_SNI, ReplyRoute,
    RouteHop, SUITE_TAG, SafetyRoute, SealedEnvelope, bind_quic_endpoint, build_onion_envelope,
    build_private_route_envelope, format_tunnel_addr, is_valid_bucket_len, peel_onion_layer,
    seal_tunnel_bind,
};

type MockDhtMap = HashMap<([u8; 32], u16), (u64, Vec<u8>)>;
type MockBlockMap = HashMap<([u8; 32], u32), Vec<u8>>;

#[tokio::test]
async fn outbound_relay_limits_leave_slots_for_saved_and_manual_connections() {
    let client = OverlayNode::bind_loopback(false).await.unwrap();
    let mut relays = Vec::new();
    for _ in 0..=MAX_OUTBOUND_RELAY_TUNNELS {
        relays.push(OverlayNode::bind_loopback(true).await.unwrap());
    }
    let mut discovery = JoinSet::new();
    for (index, relay) in relays
        .iter()
        .take(MAX_DISCOVERED_RELAY_TUNNELS + 1)
        .enumerate()
    {
        let client = client.clone();
        let spec = relay.peer_spec();
        discovery.spawn(async move { (index, client.connect_discovered_relay(&spec).await) });
    }
    let mut refused = Vec::new();
    while let Some(result) = discovery.join_next().await {
        let (index, connection) = result.unwrap();
        match connection {
            Ok(_) => {}
            Err(OverlayError::OutboundRelayLimit) => refused.push(index),
            Err(error) => panic!("unexpected discovery error: {error}"),
        }
    }
    assert_eq!(refused.len(), 1);
    assert_eq!(
        client.relay_peers().await.len(),
        MAX_DISCOVERED_RELAY_TUNNELS
    );

    let saved = &relays[refused[0]];
    let attempts = saved.bootstrap_handshakes();
    assert!(matches!(
        client.connect_discovered_relay(&saved.peer_spec()).await,
        Err(OverlayError::OutboundRelayLimit)
    ));
    assert_eq!(saved.bootstrap_handshakes(), attempts);
    client
        .connect_saved_relay_checked(&saved.peer_spec(), |_| Ok::<_, OverlayError>(()))
        .await
        .unwrap();

    let original_index = MAX_OUTBOUND_RELAY_TUNNELS - 1;
    let original = &relays[original_index];
    let endpoint_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = endpoint_listener.local_addr().unwrap().to_string();
    let (switch, target) = watch::channel(original.local_addr());
    let proxy = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            let (mut stream, _) = endpoint_listener.accept().await.unwrap();
            let backend = *target.borrow();
            connections.spawn(async move {
                let mut relay = TcpStream::connect(backend).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut relay).await;
            });
        }
    });
    let original_key = original.hop_public_key();
    let original_spec = RouteHop::new(&endpoint, original_key).to_peer_spec();

    let mut manual = JoinSet::new();
    for relay in &relays[MAX_DISCOVERED_RELAY_TUNNELS + 1..MAX_OUTBOUND_RELAY_TUNNELS] {
        let client = client.clone();
        let spec = if relay.local_addr() == original.local_addr() {
            original_spec.clone()
        } else {
            relay.peer_spec()
        };
        manual.spawn(async move { client.connect_relay(&spec).await });
    }
    while let Some(result) = manual.join_next().await {
        result.unwrap().unwrap();
    }
    assert_eq!(client.relay_peers().await.len(), MAX_OUTBOUND_RELAY_TUNNELS);
    let extra = relays.last().unwrap();
    assert!(matches!(
        client
            .connect_peer_checked(&extra.peer_spec(), true, |_| -> Result<(), OverlayError> {
                panic!("a refused relay must not run the local registration check");
            })
            .await,
        Err(OverlayError::OutboundRelayLimit)
    ));
    client.connect_relay(&saved.peer_spec()).await.unwrap();
    assert_eq!(client.relay_peers().await.len(), MAX_OUTBOUND_RELAY_TUNNELS);

    switch.send_replace(extra.local_addr());
    let replacement_key = extra.hop_public_key();
    let replacement_spec = RouteHop::new(&endpoint, replacement_key).to_peer_spec();
    assert!(matches!(
        client
            .select_peer_checked(&endpoint, true, |_| -> Result<(), OverlayError> {
                panic!("an unpinned key must not borrow a slot");
            })
            .await,
        Err(OverlayError::OutboundRelayLimit)
    ));
    assert!(matches!(
        client
            .select_peer_checked(&replacement_spec, true, |peer| {
                assert_eq!(peer.hop_x25519_pk, replacement_key);
                Err(OverlayError::Transport("fixture pin write refused"))
            })
            .await,
        Err(OverlayError::Transport("fixture pin write refused"))
    ));
    let peers = client.relay_peers().await;
    assert_eq!(peers.len(), MAX_OUTBOUND_RELAY_TUNNELS);
    assert!(peers.iter().any(|peer| peer.hop_pk == original_key));
    assert!(!peers.iter().any(|peer| peer.hop_pk == replacement_key));

    client
        .select_peer_checked(&replacement_spec, true, |_| Ok::<_, OverlayError>(()))
        .await
        .unwrap();
    let peers = client.relay_peers().await;
    assert_eq!(peers.len(), MAX_OUTBOUND_RELAY_TUNNELS);
    assert!(
        peers
            .iter()
            .any(|peer| peer.hop_pk == replacement_key && peer.addr == endpoint)
    );
    assert!(!peers.iter().any(|peer| peer.hop_pk == original_key));
    assert!(
        peers
            .iter()
            .any(|peer| peer.hop_pk == saved.hop_public_key())
    );

    let mut discovered = relays[..=MAX_DISCOVERED_RELAY_TUNNELS]
        .iter()
        .filter(|relay| relay.hop_public_key() != saved.hop_public_key());
    let unreachable = discovered.next().unwrap();
    let saved_while_connected = discovered.next().unwrap();
    let unreachable_key = unreachable.hop_public_key();
    let retained_key = saved_while_connected.hop_public_key();
    client
        .keep_relay_for_reconnect(
            &saved_while_connected.local_addr().to_string(),
            retained_key,
        )
        .await;
    let mut losses = client.subscribe_tunnel_losses();
    unreachable.shutdown();
    saved_while_connected.shutdown();
    timeout(Duration::from_secs(4), async {
        while client
            .peers()
            .await
            .iter()
            .any(|peer| peer.hop_x25519_pk == unreachable_key)
        {
            losses.changed().await.unwrap();
        }
    })
    .await
    .expect("an unreachable discovery-only relay must release its slot");
    let next = OverlayNode::bind_loopback(true).await.unwrap();
    client
        .connect_discovered_relay(&next.peer_spec())
        .await
        .unwrap();
    let peers = client.peers().await;
    assert_eq!(peers.len(), MAX_OUTBOUND_RELAY_TUNNELS);
    assert!(peers.iter().any(|peer| peer.hop_x25519_pk == retained_key));

    client.shutdown();
    next.shutdown();
    proxy.abort();
    let _ = proxy.await;
    for relay in relays {
        relay.shutdown();
    }
}

#[test]
fn replica_staging_remains_compatible_with_older_relays_and_senders() {
    #[derive(serde::Serialize, serde::Deserialize)]
    enum LegacyCall {
        ReplicaStageChunk {
            handle: [u8; 32],
            chunk_index: u32,
            ciphertext_bytes: u64,
            #[serde(with = "crate::byte_serde")]
            data: Vec<u8>,
        },
    }

    #[derive(serde::Serialize, serde::Deserialize)]
    enum LegacyReply {
        ReplicaStageChunkAck { accepted: bool },
    }

    let mut wire = Vec::new();
    ciborium::into_writer(
        &LegacyCall::ReplicaStageChunk {
            handle: [0; 32],
            chunk_index: 0,
            ciphertext_bytes: 17,
            data: vec![1; 17],
        },
        &mut wire,
    )
    .unwrap();
    let mut call: AppCall = ciborium::from_reader(wire.as_slice()).unwrap();
    let AppCall::ReplicaStageChunk {
        ref mut accept_expiring,
        ref mut part_hashes,
        ref data,
        ..
    } = call
    else {
        panic!("expected a staging call");
    };
    assert!(!*accept_expiring);
    assert!(part_hashes.is_empty());
    *accept_expiring = true;
    part_hashes.extend_from_slice(blake3::hash(data).as_bytes());
    wire.clear();
    ciborium::into_writer(&call, &mut wire).unwrap();
    assert_eq!(
        ciborium::from_reader::<AppCall, _>(wire.as_slice()).unwrap(),
        call
    );
    assert!(matches!(
        ciborium::from_reader::<LegacyCall, _>(wire.as_slice()).unwrap(),
        LegacyCall::ReplicaStageChunk {
            ciphertext_bytes: 17,
            data,
            ..
        } if data == [1; 17]
    ));
    wire.clear();
    ciborium::into_writer(
        &LegacyReply::ReplicaStageChunkAck { accepted: true },
        &mut wire,
    )
    .unwrap();
    assert_eq!(
        ciborium::from_reader::<AppReply, _>(wire.as_slice()).unwrap(),
        AppReply::ReplicaStageChunkAck {
            accepted: true,
            refusal: None,
            uploads_paused: false,
            expires_at_ms: None,
            verified_complete: None,
        }
    );
    wire.clear();
    ciborium::into_writer(
        &AppReply::ReplicaStageChunkAck {
            accepted: false,
            refusal: Some(crate::ReplicaStageRefusal::StorageQuota),
            uploads_paused: false,
            expires_at_ms: None,
            verified_complete: None,
        },
        &mut wire,
    )
    .unwrap();
    assert!(matches!(
        ciborium::from_reader::<LegacyReply, _>(wire.as_slice()).unwrap(),
        LegacyReply::ReplicaStageChunkAck { accepted: false }
    ));
    #[derive(serde::Deserialize)]
    enum PriorReply {
        ReplicaStageChunkAck {
            accepted: bool,
            refusal: Option<crate::ReplicaStageRefusal>,
        },
    }
    wire.clear();
    let paused = AppReply::ReplicaStageChunkAck {
        accepted: false,
        refusal: Some(crate::ReplicaStageRefusal::Rejected),
        uploads_paused: true,
        expires_at_ms: None,
        verified_complete: None,
    };
    ciborium::into_writer(&paused, &mut wire).unwrap();
    assert_eq!(
        ciborium::from_reader::<AppReply, _>(wire.as_slice()).unwrap(),
        paused
    );
    assert!(matches!(
        ciborium::from_reader::<PriorReply, _>(wire.as_slice()).unwrap(),
        PriorReply::ReplicaStageChunkAck {
            accepted: false,
            refusal: Some(crate::ReplicaStageRefusal::Rejected)
        }
    ));
    assert!(matches!(
        ciborium::from_reader::<LegacyReply, _>(wire.as_slice()).unwrap(),
        LegacyReply::ReplicaStageChunkAck { accepted: false }
    ));
    for complete in [false, true] {
        let ack = AppReply::ReplicaStageChunkAck {
            accepted: true,
            refusal: None,
            uploads_paused: false,
            expires_at_ms: complete.then_some(2_000),
            verified_complete: Some(complete),
        };
        wire.clear();
        ciborium::into_writer(&ack, &mut wire).unwrap();
        assert_eq!(
            ciborium::from_reader::<AppReply, _>(wire.as_slice()).unwrap(),
            ack
        );
        assert!(matches!(
            ciborium::from_reader::<LegacyReply, _>(wire.as_slice()).unwrap(),
            LegacyReply::ReplicaStageChunkAck { accepted: true }
        ));
    }
}

#[tokio::test]
async fn loopback_policy_applies_to_explicit_routes_and_direct_rpcs() {
    let node = OverlayNode::bind(OverlayConfig {
        loopback_only: true,
        ..OverlayConfig::default()
    })
    .await
    .unwrap();
    let peer = OverlayNode::bind_loopback(false).await.unwrap();
    node.connect_peer(&peer.peer_spec()).await.unwrap();
    let hop = RouteHop::new("127.0.0.2:9", peer.hop_public_key());
    let request = AppCall::BlockGetChunk {
        blob_cid: [0; 32],
        chunk_index: 0,
    };
    assert!(matches!(
        node.call_direct(&hop, request).await,
        Err(OverlayError::InvalidPeerAddress)
    ));
    let message = AppMessage::PresenceTypingFrame {
        scope_id: "local-test".to_string(),
        sender_id: [0; 32],
        typing: true,
    };
    assert!(matches!(
        node.send_message_hops(&[hop], message).await,
        Err(OverlayError::InvalidPeerAddress)
    ));
    assert!(matches!(
        node.connect_peer("localhost:9").await,
        Err(OverlayError::InvalidPeerAddress)
    ));
    node.shutdown();
    peer.shutdown();
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn make_encrypted_64kib_chunk(seed_offset: usize) -> ([u8; 32], Vec<u8>) {
    let chunk: Vec<u8> = (0..(65_536 + 16))
        .map(|i| u8::try_from(((i + seed_offset) * 31 + 17) & 0xFF).unwrap_or(0))
        .collect();
    let cid = *blake3::hash(&chunk).as_bytes();
    (cid, chunk)
}

async fn install_mock_blockstore_handler(node: &OverlayNode) {
    let blocks: Arc<Mutex<MockBlockMap>> = Arc::new(Mutex::new(HashMap::new()));
    node.set_sync_call_handler(move |call| match call {
        AppCall::BlockPutChunk {
            blob_cid,
            chunk_index,
            data,
        } => {
            blocks
                .lock()
                .expect("lock")
                .insert((blob_cid, chunk_index), data);
            AppReply::BlockPutChunkAck {
                blob_cid,
                chunk_index,
                stored: true,
                error: None,
            }
        }
        AppCall::BlockGetChunk {
            blob_cid,
            chunk_index,
        } => {
            let data = blocks
                .lock()
                .expect("lock")
                .get(&(blob_cid, chunk_index))
                .cloned();
            AppReply::BlockGetChunkResult {
                blob_cid,
                chunk_index,
                data,
            }
        }
        _ => AppReply::Error {
            message: "unexpected call".to_string(),
        },
    })
    .await;
}

#[test]
fn envelope_buckets_exact_contract() {
    assert_eq!(ENVELOPE_BUCKETS, [1024, 4096, 16_384, 65_536, 131_072]);
    assert!(ENVELOPE_BUCKETS.windows(2).all(|w| w[0] < w[1]));
    for &b in &ENVELOPE_BUCKETS {
        assert!(is_valid_bucket_len(b));
    }
    assert!(!is_valid_bucket_len(0));
    assert!(!is_valid_bucket_len(512));
    assert!(!is_valid_bucket_len(65_537));
}

#[test]
fn sealed_envelope_wire_layout_all_buckets_and_rejection() {
    let recipient = HopKeyPair::generate().expect("keypair");
    let cases = [
        (32usize, 0u8, 1024usize),
        (1200usize, 1u8, 4096usize),
        (5000usize, 2u8, 16_384usize),
        (20_000usize, 3u8, 65_536usize),
        (70_000usize, 4u8, 131_072usize),
    ];

    for (len, expected_code, expected_bucket) in cases {
        let payload = vec![0x5Au8; len];
        let env = SealedEnvelope::seal_to_x25519(&recipient.public_key(), &payload).expect("seal");
        assert_eq!(env.bucket_code(), expected_code);
        assert_eq!(env.bucket_size(), expected_bucket);
        assert_eq!(&env.as_wire_bytes()[0..4], b"WBG0");

        let reparsed =
            SealedEnvelope::from_wire_bytes(env.as_wire_bytes().to_vec()).expect("reparse");
        let opened = reparsed
            .open_with_x25519(recipient.secret_bytes())
            .expect("open");
        assert_eq!(opened, payload);
    }

    let too_big = vec![0u8; MAX_ENVELOPE_PAYLOAD_LEN + 1];
    assert!(matches!(
        SealedEnvelope::seal_to_x25519(&recipient.public_key(), &too_big),
        Err(OverlayError::PayloadTooLarge(_))
    ));

    assert!(matches!(
        SealedEnvelope::seal_to_x25519(&[0u8; 32], b"test"),
        Err(OverlayError::NonContributoryKeyAgreement)
    ));
}

#[test]
fn inner_non_zero_padding_and_oversized_length_rejected() {
    let sym_key = [0x42u8; 32];
    let nonce = [0x11u8; 24];
    let mut header = [0u8; ENVELOPE_HEADER_LEN];
    header[0..4].copy_from_slice(&SUITE_TAG);
    header[4] = 0;
    header[5..37].copy_from_slice(&[0x22u8; 32]);
    header[37..61].copy_from_slice(&nonce);

    let inner_len = 1024 - ENVELOPE_HEADER_LEN - ENVELOPE_AEAD_TAG_LEN;
    let mut plain = vec![0u8; inner_len];
    plain[0..4].copy_from_slice(&5u32.to_be_bytes());
    plain[4..9].copy_from_slice(b"hello");
    plain[inner_len - 1] = 0x01;

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&sym_key));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &header,
            },
        )
        .expect("encrypt");
    let mut wire = header.to_vec();
    wire.extend_from_slice(&ct);
    let env = SealedEnvelope::from_wire_bytes(wire).expect("valid outer header");
    assert!(matches!(
        env.open_with_symmetric_key(&sym_key),
        Err(OverlayError::MalformedInnerFraming)
    ));

    let mut plain2 = vec![0u8; inner_len];
    plain2[0..4].copy_from_slice(&99_999u32.to_be_bytes());
    let ct2 = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain2,
                aad: &header,
            },
        )
        .expect("encrypt");
    let mut wire2 = header.to_vec();
    wire2.extend_from_slice(&ct2);
    let env2 = SealedEnvelope::from_wire_bytes(wire2).expect("valid outer header");
    assert!(matches!(
        env2.open_with_symmetric_key(&sym_key),
        Err(OverlayError::MalformedInnerFraming)
    ));
}

#[test]
fn concentric_four_hop_onion_peel_hides_payload_and_identities() {
    let guard = HopKeyPair::generate().expect("guard");
    let relay1 = HopKeyPair::generate().expect("relay1");
    let relay2 = HopKeyPair::generate().expect("relay2");
    let bob = HopKeyPair::generate().expect("bob");

    let safety = SafetyRoute::new(vec![
        RouteHop::new("10.0.0.1:7001", guard.public_key()),
        RouteHop::new("10.0.0.2:7002", relay1.public_key()),
    ]);
    let private = PrivateRoute::with_relays(
        vec![RouteHop::new("10.0.0.3:7003", relay2.public_key())],
        RouteHop::new("10.0.0.4:7004", bob.public_key()),
    )
    .expect("private route");

    let route_bytes = private.to_bytes().expect("to_bytes");
    assert_eq!(
        PrivateRoute::from_bytes(&route_bytes).expect("from_bytes"),
        private
    );
    let route_token = private.to_token().expect("to_token");
    assert!(route_token.starts_with("WBG0:"));
    assert_eq!(
        PrivateRoute::from_token(&route_token).expect("from_token"),
        private
    );

    let canary = b"ULTRA_SECRET_DM_BODY_CANARY_DO_NOT_EXPOSE";
    let (entry_addr, env0) =
        build_private_route_envelope(Some(&safety), &private, canary).expect("build onion");
    assert_eq!(entry_addr, "10.0.0.1:7001");
    assert!(is_valid_bucket_len(env0.bucket_size()));
    assert!(!contains_subslice(env0.as_wire_bytes(), canary));
    assert!(!contains_subslice(env0.as_wire_bytes(), b"10.0.0.4:7004"));
    assert!(!contains_subslice(env0.as_wire_bytes(), &private.route_id));

    let PeelOutcome::Forward {
        next_addr: addr1,
        next_hop_pk: key1,
        envelope: env1,
        storage: None,
    } = peel_onion_layer(guard.secret_bytes(), &env0).expect("guard peel")
    else {
        panic!("expected Forward at guard");
    };
    assert_eq!(addr1, "10.0.0.2:7002");
    assert_eq!(key1, Some(relay1.public_key()));
    assert!(!contains_subslice(env1.as_wire_bytes(), canary));
    assert!(!contains_subslice(env1.as_wire_bytes(), b"10.0.0.4:7004"));
    assert!(peel_onion_layer(guard.secret_bytes(), &env1).is_err());

    let PeelOutcome::Forward {
        next_addr: addr2,
        next_hop_pk: key2,
        envelope: env2,
        storage: None,
    } = peel_onion_layer(relay1.secret_bytes(), &env1).expect("relay1 peel")
    else {
        panic!("expected Forward at relay1");
    };
    assert_eq!(addr2, "10.0.0.3:7003");
    assert_eq!(key2, Some(relay2.public_key()));
    assert!(!contains_subslice(env2.as_wire_bytes(), canary));
    assert!(peel_onion_layer(relay1.secret_bytes(), &env2).is_err());

    let PeelOutcome::Forward {
        next_addr: addr3,
        next_hop_pk: key3,
        envelope: env3,
        storage: None,
    } = peel_onion_layer(relay2.secret_bytes(), &env2).expect("relay2 peel")
    else {
        panic!("expected Forward at relay2");
    };
    assert_eq!(addr3, "10.0.0.4:7004");
    assert_eq!(key3, Some(bob.public_key()));
    assert!(!contains_subslice(env3.as_wire_bytes(), canary));
    assert!(peel_onion_layer(relay2.secret_bytes(), &env3).is_err());

    let PeelOutcome::DeliverLocal { route_id, payload } =
        peel_onion_layer(bob.secret_bytes(), &env3).expect("bob peel")
    else {
        panic!("expected DeliverLocal at bob");
    };
    assert_eq!(route_id, Some(private.route_id));
    assert_eq!(payload, canary);
}

#[test]
fn debug_redacts_secrets_routes_identities_and_payloads() {
    let kp = HopKeyPair::from_secret_bytes([0xAB; 32]);
    let pk_hex = hex::encode(kp.public_key());
    let sk_hex = hex::encode(kp.secret_bytes());

    let hop = RouteHop::new("192.0.2.99:4444", kp.public_key());
    let private = PrivateRoute {
        hops: vec![hop.clone()],
        target_pk: kp.public_key(),
        route_id: [0xCD; 16],
    };
    let safety = SafetyRoute::new(vec![hop.clone()]);
    let env = SealedEnvelope::seal_to_x25519(&kp.public_key(), b"TOP_SECRET_MSG").expect("env");
    let msg = AppMessage::DmRatchetFrame {
        sender_id: [0xEE; 32],
        recipient_id: [0xFF; 32],
        msg_id: "MSG_SECRET_ID_777".to_string(),
        payload: b"CANARY_RATCHET_BYTES".to_vec(),
    };
    let call = AppCall::BlockPutChunk {
        blob_cid: [0x77; 32],
        chunk_index: 3,
        data: b"CANARY_CHUNK".to_vec(),
    };
    let reply = AppReply::BlockGetChunkResult {
        blob_cid: [0x77; 32],
        chunk_index: 3,
        data: Some(b"CANARY_CHUNK".to_vec()),
    };
    let pkt = OverlayPacket::Message {
        return_route: Some(ReplyRoute::Private(private.clone())),
        message: msg.clone(),
    };
    let peer_entry = PeerEntry {
        addr: "192.0.2.99:4444".to_string(),
        hop_x25519_pk: kp.public_key(),
        relay_capable: true,
    };
    let cfg = OverlayConfig {
        mailbox_dir: Some(std::path::PathBuf::from("/secret/state/path/mailboxes")),
        hop_keypair: Some(kp.clone()),
        ..OverlayConfig::default()
    };
    let boot_reply = crate::BootstrapReply {
        descriptor: NodePublicDescriptor {
            hop_x25519_pk: kp.public_key(),
            relay_capable: true,
        },
        challenge: [0x99; 16],
        hop_proof: [0; 32],
        relay_bind_challenge: Some([0xfe; 16]),
        submission_challenge: None,
        managed_mesh: false,
        mailbox_receipts: true,
        known_relays: vec!["198.51.100.77:8080#SECRET_RELAY_SPEC".to_string()],
    };
    let dir_outcome = PeelOutcome::RelayDirectoryReply {
        nonce: [0x66; 16],
        relay_specs: vec!["198.51.100.88:8080#SECRET_GOSSIP".to_string()],
    };

    let formatted = format!(
        "{kp:?} {hop:?} {private:?} {safety:?} {env:?} {msg:?} {call:?} {reply:?} {pkt:?} {peer_entry:?} {cfg:?} {boot_reply:?} {dir_outcome:?}"
    );
    assert!(formatted.contains("[REDACTED]"));
    for forbidden in [
        pk_hex.as_str(),
        sk_hex.as_str(),
        "192.0.2.99:4444",
        "198.51.100.77",
        "198.51.100.88",
        "SECRET_RELAY_SPEC",
        "SECRET_GOSSIP",
        "/secret/state/path",
        "cdcdcdcd",
        "eeeeeeee",
        "MSG_SECRET_ID_777",
        "CANARY_RATCHET_BYTES",
        "CANARY_CHUNK",
        "TOP_SECRET_MSG",
    ] {
        assert!(
            !formatted.to_lowercase().contains(&forbidden.to_lowercase()),
            "Debug leaked forbidden substring: {forbidden}"
        );
    }
}

#[test]
fn bootstrap_reply_rejects_a_forged_hop_key_and_relay_role() {
    let initiator = HopKeyPair::from_secret_bytes([0x31; 32]);
    let attacker = HopKeyPair::from_secret_bytes([0x41; 32]);
    let victim = HopKeyPair::from_secret_bytes([0x51; 32]);
    let challenge = [0x61; 16];
    let mut reply = crate::BootstrapReply {
        descriptor: NodePublicDescriptor {
            hop_x25519_pk: attacker.public_key(),
            relay_capable: false,
        },
        challenge,
        hop_proof: [0; 32],
        relay_bind_challenge: None,
        submission_challenge: None,
        managed_mesh: false,
        mailbox_receipts: false,
        known_relays: Vec::new(),
    };
    reply
        .prove_hop_key(&attacker, &initiator.public_key())
        .expect("prove actual hop key");
    let honest = SealedEnvelope::seal_bootstrap_reply(&initiator.public_key(), &reply)
        .expect("seal honest reply");
    assert!(
        honest
            .open_bootstrap_reply_full(initiator.secret_bytes(), &challenge)
            .is_ok()
    );

    reply.descriptor.hop_x25519_pk = victim.public_key();
    let forged_key = SealedEnvelope::seal_bootstrap_reply(&initiator.public_key(), &reply)
        .expect("seal forged key");
    assert!(matches!(
        forged_key.open_bootstrap_reply_full(initiator.secret_bytes(), &challenge),
        Err(OverlayError::BootstrapVerificationFailed)
    ));

    reply.descriptor.hop_x25519_pk = attacker.public_key();
    reply.descriptor.relay_capable = true;
    let forged_role = SealedEnvelope::seal_bootstrap_reply(&initiator.public_key(), &reply)
        .expect("seal forged role");
    assert!(matches!(
        forged_role.open_bootstrap_reply_full(initiator.secret_bytes(), &challenge),
        Err(OverlayError::BootstrapVerificationFailed)
    ));

    reply.descriptor.relay_capable = false;
    reply.managed_mesh = true;
    let forged_mesh = SealedEnvelope::seal_bootstrap_reply(&initiator.public_key(), &reply)
        .expect("seal forged mesh mode");
    assert!(matches!(
        forged_mesh.open_bootstrap_reply_full(initiator.secret_bytes(), &challenge),
        Err(OverlayError::BootstrapVerificationFailed)
    ));
    reply.managed_mesh = false;
    reply.known_relays.push("127.0.0.1:45000#forged".into());
    let forged_gossip = SealedEnvelope::seal_bootstrap_reply(&initiator.public_key(), &reply)
        .expect("seal forged gossip");
    assert!(matches!(
        forged_gossip.open_bootstrap_reply_full(initiator.secret_bytes(), &challenge),
        Err(OverlayError::BootstrapVerificationFailed)
    ));
}

#[tokio::test]
async fn sealed_bootstrap_discovery_and_pinned_key_mismatch_rejection() {
    let relay = OverlayNode::bind_loopback(true).await.expect("bind relay");
    let alice = OverlayNode::bind_loopback(false).await.expect("bind alice");
    let bob = OverlayNode::bind_loopback(false).await.expect("bind bob");

    let unpinned = alice
        .connect_peer(&relay.listen_addr_string())
        .await
        .expect("unpinned bootstrap");
    assert_eq!(unpinned.hop_x25519_pk, relay.hop_public_key());
    assert!(unpinned.relay_capable);

    let pinned = bob
        .connect_peer(&relay.peer_spec())
        .await
        .expect("pinned bootstrap");
    assert_eq!(pinned.hop_x25519_pk, relay.hop_public_key());
    assert_eq!(relay.bootstrap_handshakes(), 2);

    let wrong_kp = HopKeyPair::generate().expect("wrong kp");
    let bad_spec = NodePublicDescriptor {
        hop_x25519_pk: wrong_kp.public_key(),
        relay_capable: true,
    }
    .format_peer_spec(&relay.listen_addr_string());
    assert!(matches!(
        alice.connect_peer(&bad_spec).await,
        Err(OverlayError::BootstrapVerificationFailed)
    ));

    // Query strings in peer URIs must be rejected.
    assert!(matches!(
        alice
            .connect_peer(&format!("{}?token=secret", relay.listen_addr_string()))
            .await,
        Err(OverlayError::InvalidPeerAddress)
    ));

    alice.shutdown();
    bob.shutdown();
    relay.shutdown();
}

fn sample_all_app_messages() -> Vec<AppMessage> {
    vec![
        AppMessage::InviteHandshake {
            record_id: [1u8; 32],
            payload: b"x3dh-invite-handshake".to_vec(),
        },
        AppMessage::DmRatchetFrame {
            sender_id: [2u8; 32],
            recipient_id: [3u8; 32],
            msg_id: "dm-001".to_string(),
            payload: b"double-ratchet-ciphertext".to_vec(),
        },
        AppMessage::DmReceiptAck {
            sender_id: [3u8; 32],
            msg_id: "dm-001".to_string(),
            state: 3,
            proof: vec![22; 32],
        },
        AppMessage::SpaceInviteFrame {
            payload: b"space-epoch-invite".to_vec(),
        },
        AppMessage::ChannelSenderKeyFrame {
            space_id: "space-alpha".to_string(),
            channel_id: "chan-general".to_string(),
            epoch: 2,
            msg_id: "ch-msg-01".to_string(),
            payload: b"sender-key-frame".to_vec(),
        },
        AppMessage::ReactionFrame {
            scope_kind: "channel".to_string(),
            scope_id: "chan-general".to_string(),
            msg_id: "ch-msg-01".to_string(),
            sender_id: [2u8; 32],
            emoji: "+1".to_string(),
            remove: false,
            sig: vec![0x99; 64],
        },
        AppMessage::DeleteTombstoneFrame {
            scope_kind: "dm".to_string(),
            scope_id: "dm-scope".to_string(),
            msg_id: "dm-001".to_string(),
            sender_id: [2u8; 32],
            sig: vec![0x88; 64],
        },
        AppMessage::PresenceTypingFrame {
            scope_id: "chan-general".to_string(),
            sender_id: [2u8; 32],
            typing: true,
        },
        AppMessage::VoiceCallFrame {
            room_id: "voice-lobby".to_string(),
            epoch: 2,
            sender_id: [2u8; 32],
            kind: "audio".to_string(),
            seq: 42,
            encrypted_frame: vec![0x77; 240],
        },
    ]
}

async fn install_mock_dht_handler(node: &OverlayNode) {
    let store: Arc<Mutex<MockDhtMap>> = Arc::new(Mutex::new(HashMap::new()));
    node.set_sync_call_handler(move |call| match call {
        AppCall::Ping { nonce } => AppReply::Pong {
            nonce,
            relay_capable: false,
        },
        AppCall::DhtRegister { owner_pk, .. } => AppReply::DhtRegistered {
            record_id: owner_pk,
            error: None,
        },
        AppCall::DhtPut {
            record_id,
            subkey,
            seq,
            signed_subkey_cbor,
        } => {
            store
                .lock()
                .expect("lock")
                .insert((record_id, subkey), (seq, signed_subkey_cbor));
            AppReply::DhtPutAck {
                accepted: true,
                error: None,
            }
        }
        AppCall::DhtGet { record_id, subkey } => {
            let found = store
                .lock()
                .expect("lock")
                .get(&(record_id, subkey))
                .map(|(_, b)| b.clone());
            AppReply::DhtGetResult {
                record_id,
                subkey,
                signed_subkey_cbor: found,
                descriptor_cbor: None,
            }
        }
        AppCall::DhtGetSince {
            record_id,
            since_seq,
        } => {
            let entries: Vec<Vec<u8>> = store
                .lock()
                .expect("lock")
                .iter()
                .filter(|((rid, _), (seq, _))| *rid == record_id && *seq > since_seq)
                .map(|(_, (_, b))| b.clone())
                .collect();
            AppReply::DhtGetSinceResult {
                record_id,
                entries_cbor: entries,
            }
        }
        _ => AppReply::Error {
            message: "unsupported".to_string(),
        },
    })
    .await;
}

#[tokio::test]
async fn three_node_alice_blind_relay_bob_all_app_messages_without_direct_link() {
    let relay = OverlayNode::bind_loopback(true).await.expect("bind relay");
    let alice = OverlayNode::bind_loopback(false).await.expect("bind alice");
    let bob = OverlayNode::bind_loopback(false).await.expect("bind bob");

    alice
        .connect_peer(&relay.listen_addr_string())
        .await
        .expect("alice->relay");
    bob.connect_peer(&relay.peer_spec())
        .await
        .expect("bob->relay");
    assert_eq!(alice.peer_count().await, 1);
    assert_eq!(bob.peer_count().await, 1);

    alice
        .set_default_safety_route(Some(SafetyRoute::new(alice.relay_peers().await)))
        .await;
    let bob_route = bob
        .allocate_private_route(bob.relay_peers().await)
        .await
        .expect("bob private route");

    let messages = sample_all_app_messages();
    for msg in &messages {
        alice
            .send_message_route(None, &bob_route, msg.clone())
            .await
            .expect("send AppMessage");
    }

    for expected in &messages {
        let inbound = bob
            .recv_message_timeout(Duration::from_secs(3))
            .await
            .expect("bob recv AppMessage");
        assert_eq!(inbound.route_id, Some(bob_route.route_id));
        assert!(bob.has_local_route_id(&bob_route.route_id).await);
        assert_eq!(&inbound.message, expected);
    }

    assert_eq!(relay.delivered_local_envelopes(), 0);
    assert_eq!(relay.relayed_envelopes(), 9);
    assert!(
        relay
            .recv_message_timeout(Duration::from_millis(30))
            .await
            .is_err()
    );

    alice.shutdown();
    bob.shutdown();
    relay.shutdown();
}

async fn call_via_relay(
    caller: &OverlayNode,
    dest: &PrivateRoute,
    reply_priv: &PrivateRoute,
    req: AppCall,
) -> AppReply {
    caller
        .call_route(None, dest, ReplyRoute::Private(reply_priv.clone()), req)
        .await
        .expect("multi-hop call_route")
}

async fn setup_relayed_pair() -> (
    OverlayNode,
    OverlayNode,
    OverlayNode,
    PrivateRoute,
    PrivateRoute,
) {
    let relay = OverlayNode::bind_loopback(true).await.expect("bind relay");
    let alice = OverlayNode::bind_loopback(false).await.expect("bind alice");
    let bob = OverlayNode::bind(OverlayConfig {
        allow_routed_rpc_replies: true,
        ..OverlayConfig::default()
    })
    .await
    .expect("bind bob");

    alice
        .connect_peer(&relay.listen_addr_string())
        .await
        .expect("alice->relay");
    bob.connect_peer(&relay.peer_spec())
        .await
        .expect("bob->relay");
    alice
        .set_default_safety_route(Some(SafetyRoute::new(alice.relay_peers().await)))
        .await;
    bob.set_default_safety_route(Some(SafetyRoute::new(bob.relay_peers().await)))
        .await;

    let bob_route = bob
        .allocate_private_route(bob.relay_peers().await)
        .await
        .expect("bob route");
    let alice_reply = alice
        .allocate_private_route(alice.relay_peers().await)
        .await
        .expect("alice reply route");
    (relay, alice, bob, bob_route, alice_reply)
}

#[tokio::test]
async fn three_node_alice_blind_relay_bob_correlated_app_call_and_reply() {
    let (relay, alice, bob, bob_route, alice_reply) = setup_relayed_pair().await;
    install_mock_dht_handler(&bob).await;

    let pong = call_via_relay(
        &alice,
        &bob_route,
        &alice_reply,
        AppCall::Ping {
            nonce: 0xCAFE_BABE_1234_5678,
        },
    )
    .await;
    assert_eq!(
        pong,
        AppReply::Pong {
            nonce: 0xCAFE_BABE_1234_5678,
            relay_capable: false
        }
    );

    let rec_id = [0x55u8; 32];
    let reg = call_via_relay(
        &alice,
        &bob_route,
        &alice_reply,
        AppCall::DhtRegister {
            owner_pk: rec_id,
            schema_cbor: b"schema".to_vec(),
        },
    )
    .await;
    assert_eq!(
        reg,
        AppReply::DhtRegistered {
            record_id: rec_id,
            error: None
        }
    );

    let put = call_via_relay(
        &alice,
        &bob_route,
        &alice_reply,
        AppCall::DhtPut {
            record_id: rec_id,
            subkey: 0,
            seq: 1,
            signed_subkey_cbor: b"opaque-subkey".to_vec(),
        },
    )
    .await;
    assert_eq!(
        put,
        AppReply::DhtPutAck {
            accepted: true,
            error: None
        }
    );

    let get = call_via_relay(
        &alice,
        &bob_route,
        &alice_reply,
        AppCall::DhtGet {
            record_id: rec_id,
            subkey: 0,
        },
    )
    .await;
    assert_eq!(
        get,
        AppReply::DhtGetResult {
            record_id: rec_id,
            subkey: 0,
            signed_subkey_cbor: Some(b"opaque-subkey".to_vec()),
            descriptor_cbor: None,
        }
    );

    let since = call_via_relay(
        &alice,
        &bob_route,
        &alice_reply,
        AppCall::DhtGetSince {
            record_id: rec_id,
            since_seq: 0,
        },
    )
    .await;
    assert_eq!(
        since,
        AppReply::DhtGetSinceResult {
            record_id: rec_id,
            entries_cbor: vec![b"opaque-subkey".to_vec()],
        }
    );

    assert_eq!(relay.delivered_local_envelopes(), 0);
    assert_eq!(relay.relayed_envelopes(), 10);
    assert_eq!(alice.peer_count().await, 1);
    assert_eq!(bob.peer_count().await, 1);

    alice.shutdown();
    bob.shutdown();
    relay.shutdown();
}

#[tokio::test]
async fn non_relay_node_refuses_blind_forwarding() {
    let non_relay = OverlayNode::bind_loopback(false)
        .await
        .expect("bind non-relay");
    let alice = OverlayNode::bind_loopback(false).await.expect("bind alice");
    let bob = OverlayNode::bind_loopback(false).await.expect("bind bob");

    let hops = vec![non_relay.local_route_hop(), bob.local_route_hop()];
    alice
        .send_message_hops(
            &hops,
            AppMessage::SpaceInviteFrame {
                payload: b"should-not-forward".to_vec(),
            },
        )
        .await
        .expect("tcp write to first hop");

    assert!(
        bob.recv_message_timeout(Duration::from_millis(120))
            .await
            .is_err(),
        "non-relay must never forward onion envelopes"
    );
    assert_eq!(non_relay.dropped_disallowed_relays(), 1);
    assert_eq!(non_relay.relayed_envelopes(), 0);

    alice.shutdown();
    bob.shutdown();
    non_relay.shutdown();
}

async fn send_adversarial_bytes_and_expect_disconnect(addr: SocketAddr, raw: &[u8]) {
    let mut sock = TcpStream::connect(addr).await.expect("connect raw tcp");
    let _ = sock.write_all(raw).await;
    let _ = sock.flush().await;

    let mut probe = [0u8; 16];
    let read_result = timeout(Duration::from_secs(2), sock.read(&mut probe))
        .await
        .expect("overlay node failed to disconnect adversarial socket promptly");
    match read_result {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("overlay node wrote {n} unexpected bytes to adversarial client"),
    }
}

#[tokio::test]
async fn adversarial_socket_ingress_drops_plaintext_malformed_and_tampered_frames() {
    let node = OverlayNode::bind_loopback(true).await.expect("bind node");
    let addr = node.local_addr();

    // 1. Plaintext HTTP GET request.
    send_adversarial_bytes_and_expect_disconnect(
        addr,
        b"GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    assert_eq!(node.dropped_invalid_frames(), 1);

    // 2. Plaintext JSON payload.
    send_adversarial_bytes_and_expect_disconnect(
        addr,
        b"{\"hello\":\"world\",\"capability\":\"leak\"}\n",
    )
    .await;
    assert_eq!(node.dropped_invalid_frames(), 2);

    // 3. Truncated 2-byte length prefix (half-closed stream + stalled slowloris stream).
    let mut short_sock = TcpStream::connect(addr).await.expect("connect short");
    short_sock.write_all(&[0x00, 0x04]).await.expect("write 2B");
    short_sock.shutdown().await.expect("half-close write");
    let mut probe = [0u8; 8];
    assert_eq!(
        timeout(Duration::from_secs(1), short_sock.read(&mut probe))
            .await
            .expect("prompt disconnect")
            .unwrap_or(0),
        0
    );
    for _ in 0..20 {
        if node.dropped_invalid_frames() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(node.dropped_invalid_frames(), 3);

    // 4. Wrong-sized frame (2048 bytes — not in ENVELOPE_BUCKETS).
    let mut wrong_size_frame = Vec::with_capacity(4 + 2048);
    wrong_size_frame.extend_from_slice(&2048u32.to_be_bytes());
    wrong_size_frame.extend_from_slice(b"WBG0");
    wrong_size_frame.resize(4 + 2048, 0xAA);
    send_adversarial_bytes_and_expect_disconnect(addr, &wrong_size_frame).await;
    assert_eq!(node.dropped_invalid_frames(), 4);

    // 5. Bucket-sized frame (1024 B) with bad magic ("HTTP" != "WBG0").
    let mut bad_magic = Vec::with_capacity(4 + 1024);
    bad_magic.extend_from_slice(&1024u32.to_be_bytes());
    bad_magic.extend_from_slice(b"HTTP");
    bad_magic.resize(4 + 1024, 0x11);
    send_adversarial_bytes_and_expect_disconnect(addr, &bad_magic).await;
    assert_eq!(node.dropped_invalid_frames(), 5);

    // 6. Bucket-sized frame (1024 B) with "WBG0" magic but mismatched bucket_code (3 != 0).
    let mut bad_bucket_code = Vec::with_capacity(4 + 1024);
    bad_bucket_code.extend_from_slice(&1024u32.to_be_bytes());
    bad_bucket_code.extend_from_slice(b"WBG0");
    bad_bucket_code.push(3u8);
    bad_bucket_code.resize(4 + 1024, 0x22);
    send_adversarial_bytes_and_expect_disconnect(addr, &bad_bucket_code).await;
    assert_eq!(node.dropped_invalid_frames(), 6);

    // 7. Valid 1024 B SealedEnvelope with 1 bit flipped in the XChaCha20-Poly1305 AEAD tag.
    let valid_env =
        build_onion_envelope(&[node.local_route_hop()], b"valid-inner").expect("build valid");
    let mut flipped_tag = Vec::with_capacity(4 + 1024);
    flipped_tag.extend_from_slice(&1024u32.to_be_bytes());
    flipped_tag.extend_from_slice(valid_env.as_wire_bytes());
    let last_idx = flipped_tag.len() - 1;
    flipped_tag[last_idx] ^= 0x01;
    send_adversarial_bytes_and_expect_disconnect(addr, &flipped_tag).await;
    assert_eq!(node.dropped_invalid_frames(), 7);

    // 8. Valid 1024 B SealedEnvelope with 1 bit flipped in the outer header nonce (AAD tamper).
    let mut flipped_header = Vec::with_capacity(4 + 1024);
    flipped_header.extend_from_slice(&1024u32.to_be_bytes());
    flipped_header.extend_from_slice(valid_env.as_wire_bytes());
    flipped_header[4 + 40] ^= 0x80;
    send_adversarial_bytes_and_expect_disconnect(addr, &flipped_header).await;
    assert_eq!(node.dropped_invalid_frames(), 8);

    // Honest peer remains unaffected after adversarial storm.
    let honest = OverlayNode::bind_loopback(false)
        .await
        .expect("bind honest");
    let peer = honest
        .connect_peer(&node.listen_addr_string())
        .await
        .expect("honest bootstrap");
    let pong = honest
        .call_direct(&peer.to_route_hop(), AppCall::Ping { nonce: 77 })
        .await
        .expect("honest ping");
    assert_eq!(
        pong,
        AppReply::Pong {
            nonce: 77,
            relay_capable: true
        }
    );

    honest.shutdown();
    node.shutdown();
}

#[tokio::test]
async fn encrypted_64kib_chunk_transfer_direct_in_single_131072_bucket() {
    let storage = OverlayNode::bind_loopback(false)
        .await
        .expect("bind storage");
    let alice = OverlayNode::bind_loopback(false).await.expect("bind alice");
    install_mock_blockstore_handler(&storage).await;

    let (blob_cid, encrypted_chunk) = make_encrypted_64kib_chunk(0);

    let sample_packet = OverlayPacket::Call {
        call_id: 1,
        reply_to: Some(ReplyRoute::StreamEphemeral {
            reply_pk: [0x11; 32],
        }),
        request: AppCall::BlockPutChunk {
            blob_cid,
            chunk_index: 0,
            data: encrypted_chunk.clone(),
        },
    };
    let sample_env = build_onion_envelope(
        &[storage.local_route_hop()],
        &sample_packet.to_bytes().expect("cbor"),
    )
    .expect("fits in 131_072 bucket");
    assert_eq!(sample_env.bucket_size(), 131_072);
    assert_eq!(sample_env.bucket_code(), 4);

    let put_ack = alice
        .call_direct(
            &storage.local_route_hop(),
            AppCall::BlockPutChunk {
                blob_cid,
                chunk_index: 0,
                data: encrypted_chunk.clone(),
            },
        )
        .await
        .expect("direct 64KiB BlockPutChunk");
    assert_eq!(
        put_ack,
        AppReply::BlockPutChunkAck {
            blob_cid,
            chunk_index: 0,
            stored: true,
            error: None,
        }
    );

    let get_res = alice
        .call_direct(
            &storage.local_route_hop(),
            AppCall::BlockGetChunk {
                blob_cid,
                chunk_index: 0,
            },
        )
        .await
        .expect("direct 64KiB BlockGetChunk");
    assert_eq!(
        get_res,
        AppReply::BlockGetChunkResult {
            blob_cid,
            chunk_index: 0,
            data: Some(encrypted_chunk),
        }
    );
    assert_eq!(storage.delivered_local_envelopes(), 2);

    alice.shutdown();
    storage.shutdown();
}

#[tokio::test]
async fn router_read_budget_is_shared_across_clients_and_keeps_ping_responsive() {
    let relay = OverlayNode::bind(OverlayConfig {
        relay_enabled: true,
        relay_serve_bytes_per_sec: Some(128 * 1024),
        ..OverlayConfig::default()
    })
    .await
    .unwrap();
    let alice = OverlayNode::bind_loopback(false).await.unwrap();
    let bob = OverlayNode::bind_loopback(false).await.unwrap();
    let (handle, chunk) = make_encrypted_64kib_chunk(0);
    let expected = AppReply::ReplicaGetChunkResult {
        chunk_index: 0,
        data: Some(chunk),
    };
    let sample = OverlayPacket::Reply {
        call_id: 1,
        response: expected.clone(),
    };
    let sealed =
        SealedEnvelope::seal_to_x25519(&alice.hop_public_key(), &sample.to_bytes().unwrap())
            .unwrap();
    let frame_bytes = u32::try_from(sealed.bucket_size() + 4).unwrap();
    assert_eq!(frame_bytes, 131_076);
    let refill = Duration::from_secs(1) * frame_bytes / (128 * 1024);

    // Both independent streams must reach the router before either read can reply.
    let ready = Arc::new(tokio::sync::Barrier::new(2));
    let reply = expected.clone();
    relay
        .set_call_handler(Arc::new(move |request| {
            let ready = Arc::clone(&ready);
            let reply = reply.clone();
            Box::pin(async move {
                match request {
                    AppCall::ReplicaGetChunk { .. } => {
                        ready.wait().await;
                        reply
                    }
                    AppCall::Ping { nonce } => AppReply::Pong {
                        nonce,
                        relay_capable: true,
                    },
                    _ => unreachable!(),
                }
            })
        }))
        .await;

    let started = tokio::time::Instant::now();
    let mut reads = JoinSet::new();
    for client in [alice.clone(), bob.clone()] {
        let hop = relay.local_route_hop();
        reads.spawn(async move {
            let get = AppCall::ReplicaGetChunk {
                handle,
                chunk_index: 0,
            };
            client.call_direct(&hop, get).await.unwrap()
        });
    }
    let first = timeout(Duration::from_millis(750), reads.join_next())
        .await
        .expect("one full framed reply must fit the initial burst")
        .unwrap()
        .unwrap();
    assert_eq!(first, expected);
    let hop = relay.local_route_hop();
    let pong = timeout(
        Duration::from_millis(500),
        alice.call_direct(&hop, AppCall::Ping { nonce: 71 }),
    )
    .await
    .expect("a queued media read must not block control traffic")
    .unwrap();
    assert!(matches!(pong, AppReply::Pong { nonce: 71, .. }));
    assert!(
        reads.try_join_next().is_none(),
        "ping must beat the second read"
    );
    let second = timeout(Duration::from_secs(2), reads.join_next())
        .await
        .expect("the waiting read must complete when the budget refills")
        .unwrap()
        .unwrap();
    assert!(started.elapsed() >= refill, "both streams share one budget");
    assert_eq!(second, expected);
    alice.shutdown();
    bob.shutdown();
    relay.shutdown();
}

#[tokio::test]
async fn encrypted_64kib_chunk_transfer_across_multihop_blind_relay() {
    let relay = OverlayNode::bind_loopback(true).await.expect("bind relay");
    let storage = OverlayNode::bind(OverlayConfig {
        allow_routed_rpc_replies: true,
        ..OverlayConfig::default()
    })
    .await
    .expect("bind storage");
    let alice = OverlayNode::bind_loopback(false).await.expect("bind alice");
    install_mock_blockstore_handler(&storage).await;

    alice
        .connect_peer(&relay.listen_addr_string())
        .await
        .expect("alice->relay");
    storage
        .connect_peer(&relay.listen_addr_string())
        .await
        .expect("storage->relay");

    let storage_priv = storage
        .allocate_private_route(storage.relay_peers().await)
        .await
        .expect("storage priv route");
    let alice_priv = alice
        .allocate_private_route(alice.relay_peers().await)
        .await
        .expect("alice priv route");

    let (blob_cid, encrypted_chunk) = make_encrypted_64kib_chunk(9);

    let put_mh = alice
        .call_route(
            None,
            &storage_priv,
            ReplyRoute::Private(alice_priv.clone()),
            AppCall::BlockPutChunk {
                blob_cid,
                chunk_index: 1,
                data: encrypted_chunk.clone(),
            },
        )
        .await
        .expect("multihop 64KiB BlockPutChunk");
    assert_eq!(
        put_mh,
        AppReply::BlockPutChunkAck {
            blob_cid,
            chunk_index: 1,
            stored: true,
            error: None,
        }
    );

    let get_mh = alice
        .call_route(
            None,
            &storage_priv,
            ReplyRoute::Private(alice_priv),
            AppCall::BlockGetChunk {
                blob_cid,
                chunk_index: 1,
            },
        )
        .await
        .expect("multihop 64KiB BlockGetChunk");
    assert_eq!(
        get_mh,
        AppReply::BlockGetChunkResult {
            blob_cid,
            chunk_index: 1,
            data: Some(encrypted_chunk),
        }
    );
    assert_eq!(relay.delivered_local_envelopes(), 0);
    assert!(relay.relayed_envelopes() >= 4);

    alice.shutdown();
    storage.shutdown();
    relay.shutdown();
}

#[tokio::test]
async fn quic_transport_sealed_bootstrap_delivery_and_ingress_gate() {
    let server = OverlayNode::bind(OverlayConfig {
        enable_quic: true,
        relay_enabled: true,
        ..OverlayConfig::default()
    })
    .await
    .expect("bind quic server");
    let client = OverlayNode::bind(OverlayConfig {
        enable_quic: true,
        ..OverlayConfig::default()
    })
    .await
    .expect("bind quic client");

    let server_quic_addr = server.quic_addr().expect("quic addr");
    let peer = client
        .connect_peer_quic(&server_quic_addr.to_string())
        .await
        .expect("quic bootstrap");
    assert_eq!(peer.hop_x25519_pk, server.hop_public_key());
    assert!(peer.relay_capable);

    let pkt = OverlayPacket::Message {
        return_route: None,
        message: AppMessage::SpaceInviteFrame {
            payload: b"quic-sealed-space-invite".to_vec(),
        },
    };
    let env = build_onion_envelope(
        &[RouteHop::new(
            server_quic_addr.to_string(),
            server.hop_public_key(),
        )],
        &pkt.to_bytes().expect("cbor"),
    )
    .expect("onion");
    client
        .send_raw_envelope_quic(server_quic_addr, &env)
        .await
        .expect("send over quic");

    let received = server
        .recv_message_timeout(Duration::from_secs(3))
        .await
        .expect("recv quic message");
    assert_eq!(
        received.message,
        AppMessage::SpaceInviteFrame {
            payload: b"quic-sealed-space-invite".to_vec(),
        }
    );

    let rogue_ep = bind_quic_endpoint(SocketAddr::from(([127, 0, 0, 1], 0))).expect("rogue quic");
    let conn = rogue_ep
        .connect(server_quic_addr, QUIC_CARRIER_SNI)
        .expect("connect init")
        .await
        .expect("quic handshake");
    let (mut send, _recv) = conn.open_bi().await.expect("open_bi");
    send.write_all(b"POST /plaintext HTTP/1.1\r\n\r\n")
        .await
        .expect("write rogue bytes");
    let _ = send.finish();

    for _ in 0..40 {
        if server.dropped_invalid_frames() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(server.dropped_invalid_frames(), 1);

    rogue_ep.close(0u32.into(), b"done");
    client.shutdown();
    server.shutdown();
}

#[tokio::test]
async fn slowloris_stalled_partial_frame_times_out_and_increments_dropped_counter() {
    let node = OverlayNode::bind(OverlayConfig {
        io_timeout: Duration::from_millis(80),
        ..OverlayConfig::default()
    })
    .await
    .expect("bind fast-timeout node");

    let mut stalled = TcpStream::connect(node.local_addr())
        .await
        .expect("connect stalled");
    stalled.write_all(&[0x00, 0x04]).await.expect("write 2B");
    stalled.flush().await.expect("flush");
    // Intentionally do NOT close write side; server must enforce io_timeout and disconnect.
    let mut probe = [0u8; 8];
    let read_res = timeout(Duration::from_secs(1), stalled.read(&mut probe))
        .await
        .expect("server enforced io_timeout disconnect");
    assert!(matches!(read_res, Ok(0) | Err(_)));
    assert_eq!(node.dropped_invalid_frames(), 1);

    node.shutdown();
}

#[tokio::test]
async fn malformed_fragments_and_broadcast_subscribers_behave_safely() {
    let receiver = OverlayNode::bind_loopback(false)
        .await
        .expect("bind receiver");
    let sender = OverlayNode::bind_loopback(false)
        .await
        .expect("bind sender");

    let mut sub1 = receiver.subscribe_messages();
    let mut sub2 = receiver.subscribe_messages();

    // Out-of-bounds total_fragments (99 > MAX_PACKET_FRAGMENTS) and nested Fragment must be ignored.
    let bad_frag = OverlayPacket::Fragment {
        transfer_id: [0x11; 16],
        fragment_index: 0,
        total_fragments: 99,
        chunk: vec![1, 2, 3],
    };
    let bad_env = build_onion_envelope(
        &[receiver.local_route_hop()],
        &bad_frag.to_bytes().expect("cbor"),
    )
    .expect("onion");
    sender
        .send_raw_envelope(&receiver.listen_addr_string(), &bad_env)
        .await
        .expect("send bad frag");

    // Follow with a valid AppMessage and confirm both broadcast subscribers + queue receive ONLY the valid message.
    sender
        .send_message_hops(
            &[receiver.local_route_hop()],
            AppMessage::PresenceTypingFrame {
                scope_id: "dm-check".to_string(),
                sender_id: [0x33; 32],
                typing: true,
            },
        )
        .await
        .expect("send valid typing");

    let q_msg = receiver
        .recv_message_timeout(Duration::from_secs(2))
        .await
        .expect("queue recv");
    let b1 = timeout(Duration::from_secs(2), sub1.recv())
        .await
        .expect("sub1 timeout")
        .expect("sub1 msg");
    let b2 = timeout(Duration::from_secs(2), sub2.recv())
        .await
        .expect("sub2 timeout")
        .expect("sub2 msg");

    assert_eq!(q_msg.message, b1.message);
    assert_eq!(q_msg.message, b2.message);
    assert!(matches!(
        q_msg.message,
        AppMessage::PresenceTypingFrame { typing: true, .. }
    ));

    sender.shutdown();
    receiver.shutdown();
}

#[tokio::test]
async fn nat_outbound_relay_tunnel_hides_local_ip_rejects_spoofed_bind_and_flushes_mailbox() {
    let relay = OverlayNode::bind_loopback(true).await.expect("bind relay");
    let sender = OverlayNode::bind_loopback(false)
        .await
        .expect("bind sender");
    let nat_client_kp = HopKeyPair::generate().expect("nat client kp");
    let nat_client_pk = nat_client_kp.public_key();

    sender
        .connect_peer(&relay.peer_spec())
        .await
        .expect("sender->relay");

    // 1. Forged TunnelBind claiming nat_client_pk signed by an attacker's secret key must be dropped!
    let attacker_kp = HopKeyPair::generate().expect("attacker kp");
    let spoofed_bind = seal_tunnel_bind(
        attacker_kp.secret_bytes(),
        &nat_client_pk,
        &relay.hop_public_key(),
        &[0x44; 16],
        &[0x55; 16],
        false,
    )
    .expect("seal spoofed bind");
    let mut spoofed_frame = Vec::with_capacity(4 + spoofed_bind.as_wire_bytes().len());
    spoofed_frame.extend_from_slice(
        &u32::try_from(spoofed_bind.as_wire_bytes().len())
            .expect("u32")
            .to_be_bytes(),
    );
    spoofed_frame.extend_from_slice(spoofed_bind.as_wire_bytes());
    send_adversarial_bytes_and_expect_disconnect(relay.local_addr(), &spoofed_frame).await;
    assert_eq!(relay.dropped_invalid_frames(), 1);

    // 2. Pre-construct a tunnel:// PrivateRoute for nat_client BEFORE nat_client even comes online!
    let offline_tunnel_route = PrivateRoute::with_relays(
        vec![relay.local_route_hop()],
        RouteHop::new(format_tunnel_addr(&nat_client_pk), nat_client_pk),
    )
    .expect("offline tunnel route");

    // Send a message while nat_client is completely offline — relay buffers in tunnel_mailboxes.
    sender
        .send_message_route(
            None,
            &offline_tunnel_route,
            AppMessage::DmRatchetFrame {
                sender_id: [0xAA; 32],
                recipient_id: [0xBB; 32],
                msg_id: "queued-over-nat-01".to_string(),
                payload: b"buffered-while-reconnecting".to_vec(),
            },
        )
        .await
        .expect("send to offline tunnel route");

    for _ in 0..30 {
        if relay.relayed_envelopes() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.relayed_envelopes(), 1);

    // 3. Bring nat_client online with nat_client_kp and connect outbound to relay.
    let nat_client = OverlayNode::bind(OverlayConfig {
        hop_keypair: Some(nat_client_kp),
        ..OverlayConfig::default()
    })
    .await
    .expect("bind nat_client");
    nat_client
        .connect_peer(&relay.peer_spec())
        .await
        .expect("nat_client->relay");

    // Allocated PrivateRoute must use tunnel:// and never embed nat_client's local TCP address!
    let allocated = nat_client
        .allocate_private_route(nat_client.relay_peers().await)
        .await
        .expect("allocate tunnel route");
    assert_eq!(
        allocated.hops.last().map(|h| h.addr.as_str()),
        Some(format_tunnel_addr(&nat_client_pk).as_str())
    );
    assert!(
        !contains_subslice(
            &allocated.to_bytes().expect("route bytes"),
            nat_client.listen_addr_string().as_bytes()
        ),
        "NAT PrivateRoute leaked local listen_addr!"
    );

    // Queued message must flush immediately over the newly bound outbound TCP tunnel!
    let flushed = nat_client
        .recv_message_timeout(Duration::from_secs(3))
        .await
        .expect("flushed mailbox message");
    assert!(matches!(
        flushed.message,
        AppMessage::DmRatchetFrame { ref msg_id, .. } if msg_id == "queued-over-nat-01"
    ));

    sender.shutdown();
    nat_client.shutdown();
    relay.shutdown();
}

async fn queue_and_verify_persisted_bob_mailbox(
    sender: &OverlayNode,
    relay: &OverlayNode,
    bob_pk: &[u8; 32],
    mailbox_path: &std::path::Path,
) -> std::path::PathBuf {
    let bob_offline_route = PrivateRoute::with_relays(
        vec![relay.local_route_hop()],
        RouteHop::new(format_tunnel_addr(bob_pk), *bob_pk),
    )
    .expect("bob offline route");

    for (id, secret_body) in [
        (
            "offline-disk-01",
            b"CANARY_PLAINTEXT_SHIPS_IN_NIGHT_01".as_slice(),
        ),
        (
            "offline-disk-02",
            b"CANARY_PLAINTEXT_SHIPS_IN_NIGHT_02".as_slice(),
        ),
    ] {
        sender
            .send_message_route(
                None,
                &bob_offline_route,
                AppMessage::DmRatchetFrame {
                    sender_id: [0x11; 32],
                    recipient_id: [0x22; 32],
                    msg_id: id.to_string(),
                    payload: secret_body.to_vec(),
                },
            )
            .await
            .expect("send offline message to bob");
    }

    for _ in 0..50 {
        if relay.mailbox_stats(bob_pk).await.0 == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.mailbox_stats(bob_pk).await, (2, 2048));
    assert_eq!(
        relay.router_traffic(),
        RouterTraffic {
            accepted: 2,
            ..RouterTraffic::default()
        }
    );

    let bob_mailbox_file = mailbox_path.join(hex::encode(bob_pk));
    let persisted_raw = std::fs::read(&bob_mailbox_file).expect("read persisted mailbox file");
    assert_eq!(persisted_raw.len(), 2048);
    assert!(!contains_subslice(
        &persisted_raw,
        b"CANARY_PLAINTEXT_SHIPS_IN_NIGHT"
    ));
    assert!(!contains_subslice(&persisted_raw, b"offline-disk-"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(mailbox_path)
            .expect("mailbox_dir metadata")
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700, "mailbox_dir must be 0700 on Unix");
        let fmode = std::fs::metadata(&bob_mailbox_file)
            .expect("bob mailbox metadata")
            .permissions()
            .mode();
        assert_eq!(
            fmode & 0o777,
            0o600,
            "persisted hop mailbox file must be 0600"
        );
    }

    bob_mailbox_file
}

async fn verify_bob_offline_flush_and_cleanup(
    bob_kp: HopKeyPair,
    bob_pk: &[u8; 32],
    relay_spec: &str,
    relay_v2: &OverlayNode,
    bob_mailbox_file: &std::path::Path,
) {
    let bob = OverlayNode::bind(OverlayConfig {
        hop_keypair: Some(bob_kp),
        ..OverlayConfig::default()
    })
    .await
    .expect("bind bob");
    bob.connect_peer(relay_spec).await.expect("bob->relay_v2");
    assert_eq!(bob.tunnel_bind_epoch(), 1);

    let m1 = bob
        .recv_message_timeout(Duration::from_secs(3))
        .await
        .expect("bob offline msg 1");
    let m2 = bob
        .recv_message_timeout(Duration::from_secs(3))
        .await
        .expect("bob offline msg 2");
    assert!(matches!(
        m1.message,
        AppMessage::DmRatchetFrame { ref msg_id, ref payload, .. }
            if msg_id == "offline-disk-01" && payload == b"CANARY_PLAINTEXT_SHIPS_IN_NIGHT_01"
    ));
    assert!(matches!(
        m2.message,
        AppMessage::DmRatchetFrame { ref msg_id, ref payload, .. }
            if msg_id == "offline-disk-02" && payload == b"CANARY_PLAINTEXT_SHIPS_IN_NIGHT_02"
    ));

    // The local overlay queue and the relay's receipt handling run independently.
    timeout(Duration::from_millis(500), async {
        while bob_mailbox_file.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("relay reclaimed the acknowledged batch");
    assert_eq!(relay_v2.mailbox_stats(bob_pk).await, (0, 0));
    // Both stored frames were written twice and confirmed by one batch receipt.
    assert_eq!(
        relay_v2.router_traffic(),
        RouterTraffic {
            accepted: 1,
            forwarded: 5,
            forwarded_bytes: 5 * 1024,
            mailbox_written: 4,
            mailbox_collected: 2,
            ..RouterTraffic::default()
        }
    );
    bob.shutdown();
}

async fn restart_relay_after_corrupt_tail(
    relay_v1: OverlayNode,
    relay_addr: SocketAddr,
    relay_kp: &HopKeyPair,
    mailbox_path: &std::path::Path,
    bob_mailbox_file: &std::path::Path,
    bob_pk: &[u8; 32],
) -> OverlayNode {
    assert_eq!(relay_v1.mailbox_incomplete_queues_at_startup(), 0);
    relay_v1.shutdown();
    drop(relay_v1);
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(bob_mailbox_file)
            .expect("open for trailing corruption test");
        f.write_all(b"TRUNCATED_CORRUPT_TAIL")
            .expect("append corrupt tail");
    }
    // A failed startup must not compact the only evidence of a damaged tail.
    let busy = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let before = std::fs::read(bob_mailbox_file).unwrap();
    let failed = OverlayNode::bind(OverlayConfig {
        listen_addr: busy.local_addr().unwrap(),
        relay_enabled: true,
        hop_keypair: Some(relay_kp.clone()),
        mailbox_dir: Some(mailbox_path.to_path_buf()),
        ..OverlayConfig::default()
    })
    .await;
    assert!(failed.is_err());
    assert!(std::fs::read(bob_mailbox_file).unwrap() == before);
    drop(busy);

    let mut relay_v2_opt = None;
    for _ in 0..25 {
        if let Ok(rebound) = OverlayNode::bind(OverlayConfig {
            listen_addr: relay_addr,
            relay_enabled: true,
            allow_mailbox_checks: true,
            router_draining: true,
            relay_serve_bytes_per_sec: Some(128 * 1024),
            hop_keypair: Some(relay_kp.clone()),
            mailbox_dir: Some(mailbox_path.to_path_buf()),
            ..OverlayConfig::default()
        })
        .await
        {
            relay_v2_opt = Some(rebound);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let relay_v2 = relay_v2_opt.expect("re-bind relay_v2 on same port");
    assert_eq!(relay_v2.local_addr(), relay_addr);
    assert_eq!(relay_v2.mailbox_incomplete_queues_at_startup(), 1);
    assert_eq!(relay_v2.mailbox_stats(bob_pk).await, (2, 2048));
    assert_eq!(
        std::fs::metadata(bob_mailbox_file)
            .expect("compacted metadata")
            .len(),
        2048
    );
    relay_v2
}

async fn verify_draining_mailbox(sender: &OverlayNode, relay: &OverlayNode, bob_pk: [u8; 32]) {
    assert!(relay.router_draining());
    let route = PrivateRoute::with_relays(
        vec![relay.local_route_hop()],
        RouteHop::new(format_tunnel_addr(&bob_pk), bob_pk),
    )
    .unwrap();
    let refused = relay.dropped_disallowed_relays();
    let stored = sender
        .send_message_route_report(
            None,
            &route,
            AppMessage::DmRatchetFrame {
                sender_id: [0x11; 32],
                recipient_id: [0x22; 32],
                msg_id: "refused-during-drain".into(),
                payload: b"sealed DM".to_vec(),
            },
        )
        .await
        .unwrap();
    assert!(!stored);
    assert_eq!(relay.dropped_disallowed_relays(), refused + 1);
    assert_eq!(relay.active_forwards(), 0);
    assert_eq!(relay.mailbox_stats(&bob_pk).await, (2, 2048));
    // The previous boot's backlog, control frames and refused new submission
    // have not generated any new accepted or forwarded traffic.
    assert_eq!(relay.router_traffic(), RouterTraffic::default());
}

#[tokio::test]
async fn persistent_disk_mailbox_survives_relay_restart_reconnect_epoch_and_flushes_offline_delivery()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let mailbox_path = dir.path().join("relay-mailboxes");
    let relay_kp = HopKeyPair::generate().expect("relay kp");
    let alice_kp = HopKeyPair::generate().expect("alice kp");
    let bob_kp = HopKeyPair::generate().expect("bob kp");
    let bob_pk = bob_kp.public_key();

    let relay_v1 = OverlayNode::bind(OverlayConfig {
        relay_enabled: true,
        hop_keypair: Some(relay_kp.clone()),
        mailbox_dir: Some(mailbox_path.clone()),
        ..OverlayConfig::default()
    })
    .await
    .expect("bind relay_v1");
    let relay_addr = relay_v1.local_addr();
    let relay_spec = relay_v1.peer_spec();

    let sender = OverlayNode::bind_loopback(false)
        .await
        .expect("bind sender");
    sender
        .connect_peer(&relay_spec)
        .await
        .expect("sender->relay_v1");

    // Alice connects before restart so we verify automatic tunnel reconnect + epoch watcher.
    let alice = OverlayNode::bind(OverlayConfig {
        hop_keypair: Some(alice_kp),
        ..OverlayConfig::default()
    })
    .await
    .expect("bind alice");
    assert_eq!(alice.tunnel_bind_epoch(), 0);
    let mut alice_bind_rx = alice.subscribe_tunnel_binds();
    assert_eq!(*alice_bind_rx.borrow_and_update(), 0);

    alice
        .connect_peer(&relay_spec)
        .await
        .expect("alice->relay_v1");
    assert_eq!(alice.tunnel_bind_epoch(), 1);
    assert_eq!(*alice_bind_rx.borrow_and_update(), 1);
    let alice_route = alice
        .allocate_private_route(alice.relay_peers().await)
        .await
        .expect("alice tunnel route");

    // Bob is completely offline ("ships in the night"). Queue two sealed envelopes to Bob.
    let bob_mailbox_file =
        queue_and_verify_persisted_bob_mailbox(&sender, &relay_v1, &bob_pk, &mailbox_path).await;

    use crate::node::check_mailbox_activity;
    let router = RouteHop::from_peer_spec(&relay_spec).unwrap();
    // The default router refuses. The client never falls back to a bind.
    assert!(
        check_mailbox_activity(&router, &bob_kp, false)
            .await
            .is_err()
    );
    assert_eq!(relay_v1.mailbox_stats(&bob_pk).await, (2, 2048));

    let relay_v2 = restart_relay_after_corrupt_tail(
        relay_v1,
        relay_addr,
        &relay_kp,
        &mailbox_path,
        &bob_mailbox_file,
        &bob_pk,
    )
    .await;

    // Alice's outbound tunnel must automatically reconnect and bump subscribe_tunnel_binds() -> 2!
    timeout(Duration::from_secs(5), async {
        while *alice_bind_rx.borrow_and_update() < 2 {
            alice_bind_rx.changed().await.expect("bind watch open");
        }
    })
    .await
    .expect("alice auto-reconnected to restarted relay");
    assert!(alice.tunnel_bind_epoch() >= 2);

    let wrong = RouteHop::new(&router.addr, alice.hop_public_key());
    assert!(matches!(
        check_mailbox_activity(&wrong, &bob_kp, false).await,
        Err(OverlayError::BootstrapVerificationFailed)
    ));
    let before = std::fs::read(&bob_mailbox_file).unwrap();
    for _ in 0..2 {
        assert!(
            check_mailbox_activity(&router, &bob_kp, false)
                .await
                .unwrap()
        );
    }
    assert_eq!(relay_v2.mailbox_stats(&bob_pk).await, (2, 2048));
    assert!(std::fs::read(&bob_mailbox_file).unwrap() == before);
    // An incomplete recovery cannot justify a definite negative.
    assert!(
        check_mailbox_activity(&router, &HopKeyPair::generate().unwrap(), false)
            .await
            .is_err()
    );

    verify_draining_mailbox(&sender, &relay_v2, bob_pk).await;
    relay_v2.set_router_draining(false);
    assert!(!relay_v2.router_draining());
    sender
        .send_message_route(
            None,
            &alice_route,
            AppMessage::DmReceiptAck {
                sender_id: [0x33; 32],
                msg_id: "post-restart-live".to_string(),
                state: 2,
                proof: vec![22; 32],
            },
        )
        .await
        .expect("send to reconnected alice");
    let alice_rx = alice
        .recv_message_timeout(Duration::from_secs(3))
        .await
        .expect("alice recv post-restart");
    assert!(matches!(
        alice_rx.message,
        AppMessage::DmReceiptAck { ref msg_id, state: 2, .. } if msg_id == "post-restart-live"
    ));

    // Old mail remains collectable during drain, even across an interrupted receipt.
    relay_v2.set_router_draining(true);
    sender.shutdown();
    // TCP carried the complete batch, but the receiving tunnel closed before
    // its receipt. Closing it must leave the original disk queue available.
    relay_v2
        .interrupt_mailbox_transfer(&bob_kp, 2)
        .await
        .unwrap();
    assert_eq!(relay_v2.mailbox_stats(&bob_pk).await, (2, 2048));
    assert_eq!(std::fs::metadata(&bob_mailbox_file).unwrap().len(), 2048);
    assert_eq!(
        relay_v2.router_traffic(),
        RouterTraffic {
            accepted: 1,
            forwarded: 3,
            forwarded_bytes: 3 * 1024,
            mailbox_written: 2,
            ..RouterTraffic::default()
        }
    );
    verify_bob_offline_flush_and_cleanup(
        bob_kp,
        &bob_pk,
        &relay_spec,
        &relay_v2,
        &bob_mailbox_file,
    )
    .await;

    alice.shutdown();
    relay_v2.shutdown();
}

#[test]
fn mailbox_per_hop_512_cap_and_64mib_fifo_eviction_bounds() {
    use crate::mailbox::{
        MAX_TUNNEL_MAILBOX_DISK_BYTES, MAX_TUNNEL_MAILBOX_FRAMES, TunnelMailboxStore,
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let alpha_kp = HopKeyPair::generate().expect("alpha");
    let beta_kp = HopKeyPair::generate().expect("beta");
    let alpha_pk = alpha_kp.public_key();
    let beta_pk = beta_kp.public_key();

    // 1. Verify 512 per-hop frame cap with FIFO eviction and reload parity.
    let cap_dir = dir.path().join("per-hop-cap");
    let mut store = TunnelMailboxStore::open(Some(cap_dir.clone()), true).expect("open store");
    for seq in 0u32..520u32 {
        let env = SealedEnvelope::seal_to_x25519(&alpha_pk, &seq.to_be_bytes())
            .expect("seal small frame");
        store.enqueue(alpha_pk, env);
    }
    assert_eq!(store.hop_len(&alpha_pk), MAX_TUNNEL_MAILBOX_FRAMES);
    assert_eq!(store.total_bytes(), MAX_TUNNEL_MAILBOX_FRAMES * 1024);
    let now = std::time::SystemTime::now();
    assert_eq!(store.maintenance(now), (512, 8, 0));

    drop(store);
    let mut reloaded =
        TunnelMailboxStore::open(Some(cap_dir.clone()), true).expect("reload capped mailbox");
    assert_eq!(reloaded.hop_len(&alpha_pk), MAX_TUNNEL_MAILBOX_FRAMES);
    assert_eq!(reloaded.incomplete_queues_at_startup, 0);
    let end = reloaded.batch_end(&alpha_pk).unwrap();
    let drained = reloaded.batch_window(&alpha_pk, 0, end, MAX_TUNNEL_MAILBOX_FRAMES);
    assert_eq!(drained.len(), MAX_TUNNEL_MAILBOX_FRAMES);
    let first_plain = drained[0]
        .1
        .open_with_x25519(alpha_kp.secret_bytes())
        .expect("open oldest retained");
    let last_plain = drained[MAX_TUNNEL_MAILBOX_FRAMES - 1]
        .1
        .open_with_x25519(alpha_kp.secret_bytes())
        .expect("open newest retained");
    assert_eq!(first_plain, 8u32.to_be_bytes());
    assert_eq!(last_plain, 519u32.to_be_bytes());
    let later = SealedEnvelope::seal_to_x25519(&alpha_pk, &520u32.to_be_bytes()).unwrap();
    reloaded.enqueue(alpha_pk, later.clone());
    // A later arrival evicted one frame while the receipt was outstanding.
    assert_eq!(reloaded.acknowledge_through(&alpha_pk, end), 511);
    assert_eq!(reloaded.acknowledge_through(&alpha_pk, end), 0);
    assert_eq!(reloaded.hop_len(&alpha_pk), 1);
    assert_eq!(
        std::fs::read(cap_dir.join(hex::encode(alpha_pk))).unwrap(),
        later.as_wire_bytes()
    );
    drop(reloaded);
    let path = cap_dir.join(hex::encode(alpha_pk));
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(now - std::time::Duration::from_secs(31 * 86_400))
        .unwrap();
    let mut expired = TunnelMailboxStore::open(Some(cap_dir), true).unwrap();
    assert_eq!(expired.maintenance(now), (0, 0, 1));
    assert_eq!(expired.incomplete_queues_at_startup, 0);
    assert!(expired.batch_end(&alpha_pk).is_none());
    assert!(!path.exists());

    // 2. Verify global 64 MiB disk ceiling evicts oldest frames FIFO across hops.
    let ceiling_dir = dir.path().join("disk-ceiling");
    let mut ceiling_store =
        TunnelMailboxStore::open(Some(ceiling_dir.clone()), true).expect("open ceiling store");
    let alpha_large =
        SealedEnvelope::seal_to_x25519(&alpha_pk, &vec![0xA5u8; 70_000]).expect("128KiB alpha");
    let beta_large =
        SealedEnvelope::seal_to_x25519(&beta_pk, &vec![0x5Au8; 70_000]).expect("128KiB beta");
    assert_eq!(alpha_large.bucket_size(), 131_072);

    // 300 * 128 KiB (37.5 MiB) for alpha, then 250 * 128 KiB (31.25 MiB) for beta = 68.75 MiB > 64 MiB (512 * 128 KiB).
    for _ in 0..300 {
        ceiling_store.enqueue(alpha_pk, alpha_large.clone());
    }
    for _ in 0..250 {
        ceiling_store.enqueue(beta_pk, beta_large.clone());
    }

    assert_eq!(ceiling_store.total_bytes(), MAX_TUNNEL_MAILBOX_DISK_BYTES);
    assert_eq!(ceiling_store.hop_len(&beta_pk), 250);
    assert_eq!(ceiling_store.hop_len(&alpha_pk), 512 - 250);

    let disk_sum: u64 = std::fs::read_dir(&ceiling_dir)
        .expect("read ceiling_dir")
        .filter_map(std::result::Result::ok)
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum();
    assert_eq!(
        usize::try_from(disk_sum).expect("usize"),
        MAX_TUNNEL_MAILBOX_DISK_BYTES
    );
}

#[test]
fn relay_advertisement_uses_the_connected_interface_and_listener_port() {
    use crate::node::relay_advertisement_addr;

    let outbound = "192.0.2.15:52100".parse().unwrap();
    let wildcard_v4 = "0.0.0.0:8080".parse().unwrap();
    let wildcard_v6 = "[::]:8080".parse().unwrap();
    let specific = "192.0.2.42:8090".parse().unwrap();

    assert_eq!(
        relay_advertisement_addr(wildcard_v4, outbound),
        Some("192.0.2.15:8080".parse().unwrap())
    );
    assert_eq!(relay_advertisement_addr(wildcard_v6, outbound), None);
    assert_eq!(relay_advertisement_addr(specific, outbound), Some(specific));
    assert_eq!(
        relay_advertisement_addr(wildcard_v6, "[2001:db8::1]:52100".parse().unwrap()),
        Some("[2001:db8::1]:8080".parse().unwrap())
    );
}

#[test]
fn router_compatibility_preserves_legacy_forward_checks_and_replies() {
    use crate::ForwardingStatus;

    #[derive(serde::Serialize, serde::Deserialize)]
    enum LegacyCall {
        RelayForwardCheck { next_hop: RouteHop },
    }
    #[derive(serde::Serialize, serde::Deserialize)]
    enum LegacyReply {
        RelayForwardStatus { available: bool },
    }

    fn transcode<T: serde::de::DeserializeOwned>(value: &impl serde::Serialize) -> T {
        let mut wire = Vec::new();
        ciborium::into_writer(value, &mut wire).unwrap();
        ciborium::from_reader(wire.as_slice()).unwrap()
    }

    let hop = RouteHop::new("127.0.0.1:19410", [4; 32]);
    let old = LegacyCall::RelayForwardCheck {
        next_hop: hop.clone(),
    };
    assert_eq!(
        transcode::<AppCall>(&old),
        AppCall::RelayForwardCheck {
            next_hop: hop.clone(),
            wait: false,
        }
    );
    let LegacyCall::RelayForwardCheck { next_hop } = transcode(&AppCall::RelayForwardCheck {
        next_hop: hop.clone(),
        wait: true,
    });
    assert_eq!(next_hop, hop);
    for (available, status) in [
        (true, ForwardingStatus::Available),
        (false, ForwardingStatus::UpdateRemote),
    ] {
        assert_eq!(
            transcode::<AppReply>(&LegacyReply::RelayForwardStatus { available }),
            AppReply::RelayForwardStatus {
                available,
                status: None,
            }
        );
        let LegacyReply::RelayForwardStatus { available: old_bit } =
            transcode(&AppReply::RelayForwardStatus {
                available,
                status: Some(status),
            });
        assert_eq!(old_bit, available);
    }
}

#[tokio::test]
async fn router_compatibility_keeps_legacy_outbound_only_until_role_is_bound() {
    use crate::ForwardingStatus;

    let hub = OverlayNode::bind_loopback(true).await.unwrap();
    let leaf = OverlayNode::bind_loopback(true).await.unwrap();
    let alice = OverlayNode::bind_loopback(false).await.unwrap();
    let bob = OverlayNode::bind_loopback(false).await.unwrap();
    let upstream = hub.local_route_hop();
    let downstream = leaf.local_route_hop();
    // An unpinned dial uses the legacy announcement with an independent
    // nonce. Even a saved approval cannot grant that stream a return path.
    hub.set_inbound_router_pins(vec![downstream.clone()]).await;
    leaf.connect_relay(&hub.listen_addr_string()).await.unwrap();
    alice.connect_relay(&hub.peer_spec()).await.unwrap();
    bob.connect_relay(&leaf.peer_spec()).await.unwrap();
    assert_eq!(hub.legacy_router_links().await, [downstream.clone()]);
    assert!(hub.inbound_router_links().await.is_empty());
    assert_eq!(
        alice
            .relay_forward_status(&upstream, &downstream, false)
            .await,
        ForwardingStatus::UpdateRemote
    );
    assert!(!alice.relay_can_forward(&upstream, &downstream).await);
    assert!(bob.relay_can_forward(&downstream, &upstream).await);
    assert!(
        !alice
            .relay_can_forward(&upstream, &downstream.router_session())
            .await
    );
    assert!(
        !bob.relay_can_forward(&downstream, &upstream.router_session())
            .await
    );

    let destination = alice.allocate_private_route(vec![upstream]).await.unwrap();
    let message = AppMessage::DmRatchetFrame {
        sender_id: [2; 32],
        recipient_id: [1; 32],
        msg_id: "legacy-outbound".into(),
        payload: b"sealed DM".to_vec(),
    };
    bob.send_message_route(
        Some(&SafetyRoute::new(vec![downstream])),
        &destination,
        message.clone(),
    )
    .await
    .unwrap();
    let delivered = alice
        .recv_message_timeout(Duration::from_secs(1))
        .await
        .expect("the established outbound forwarding direction must remain usable");
    assert_eq!(delivered.message, message);
    assert_eq!(leaf.relayed_envelopes(), 1);
    assert_eq!(hub.relayed_envelopes(), 1);
    for node in [hub, leaf, alice, bob] {
        node.shutdown();
    }
}

async fn assert_router_session_delivery(
    sender: &OverlayNode,
    recipient: &OverlayNode,
    safety: RouteHop,
) {
    let mut destination = recipient
        .allocate_private_route(recipient.relay_peers().await)
        .await
        .unwrap();
    let entry = destination.hops[0].router_session();
    assert_eq!(entry.addr, "router://bound");
    assert_eq!(entry.hop_pk, destination.hops[0].hop_pk);
    assert!(sender.relay_can_forward(&safety, &entry).await);
    destination.hops[0] = entry;
    let message = AppMessage::DmRatchetFrame {
        sender_id: sender.hop_public_key(),
        recipient_id: recipient.hop_public_key(),
        msg_id: "bound-session".into(),
        payload: b"sealed DM".to_vec(),
    };
    // A session selector is meaningful only after an actual first router.
    assert!(
        sender
            .send_message_route(Some(&SafetyRoute::empty()), &destination, message.clone())
            .await
            .is_err()
    );
    sender
        .send_message_route(
            Some(&SafetyRoute::new(vec![safety])),
            &destination,
            message.clone(),
        )
        .await
        .unwrap();
    let received = recipient
        .recv_message_timeout(Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(received.route_id, Some(destination.route_id));
    assert_eq!(received.message, message);
}

#[tokio::test]
async fn incoming_router_link_discovery_does_not_authorize_session_forwarding() {
    let hub = OverlayNode::bind_loopback(true).await.unwrap();
    let leaf = OverlayNode::bind_loopback(true).await.unwrap();
    let client = OverlayNode::bind_loopback(false).await.unwrap();
    let upstream = hub.local_route_hop();
    let downstream = leaf.local_route_hop();
    hub.set_inbound_router_pins(vec![downstream.clone()]).await;
    leaf.connect_discovered_relay(&hub.peer_spec())
        .await
        .unwrap();
    assert!(
        !client
            .relay_can_forward(&downstream, &upstream.router_session())
            .await
    );
    assert!(
        !client
            .relay_can_forward(&upstream, &downstream.router_session())
            .await
    );
    for node in [hub, leaf, client] {
        node.shutdown();
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn incoming_router_link_carries_a_dm_back_to_its_initiator() {
    let hub = OverlayNode::bind_loopback(true).await.unwrap();
    // Model a NAT boundary. The approved address is unreachable from the
    // hub and does not match the TCP source. No socket should dial it.
    let leaf = OverlayNode::bind(OverlayConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        loopback_only: false,
        relay_enabled: true,
        relay_advertise_addr: Some("192.0.2.20:19410".parse().unwrap()),
        ..OverlayConfig::default()
    })
    .await
    .unwrap();
    let alice = OverlayNode::bind_loopback(false).await.unwrap();
    let bob = OverlayNode::bind_loopback(false).await.unwrap();
    // Bob's router connects to a pinned hostname and forwarded port. Alice
    // knows only the hub's internal address. Allow exactly one upstream TCP link.
    let external = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = format!("localhost:{}", external.local_addr().unwrap().port());
    let public_hop = RouteHop::new(public_addr, hub.hop_public_key());
    let internal = hub.local_addr();
    let proxy = tokio::spawn(async move {
        let (mut front, _) = external.accept().await.unwrap();
        drop(external);
        let mut back = TcpStream::connect(internal).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut front, &mut back).await;
    });
    leaf.connect_peer(&public_hop.to_peer_spec()).await.unwrap();
    alice.connect_peer(&hub.peer_spec()).await.unwrap();
    bob.connect_peer(&leaf.local_route_hop().to_peer_spec())
        .await
        .unwrap();
    let safety = hub.local_route_hop();
    let entry = RouteHop::from_peer_spec(&leaf.peer_spec()).unwrap();
    let leaf_local = leaf.local_route_hop();
    assert!(!hub.known_relay_specs().await.contains(&leaf.peer_spec()));
    assert!(!alice.relay_can_forward(&safety, &entry).await);
    assert!(
        !alice
            .relay_can_forward(&safety, &entry.router_session())
            .await
    );
    hub.set_inbound_router_pins(vec![entry.clone(), alice.local_route_hop()])
        .await;
    assert!(alice.relay_can_forward(&safety, &entry).await);
    hub.set_router_draining(true);
    assert_eq!(
        alice.relay_forward_status(&safety, &entry, true).await,
        crate::ForwardingStatus::NoRoute
    );
    hub.set_router_draining(false);
    assert!(alice.relay_can_forward(&safety, &entry).await);
    assert!(!bob.relay_can_forward(&leaf_local, &safety).await);
    assert!(!alice.relay_can_forward(&safety, &leaf_local).await);
    for invalid in [alice.local_route_hop(), bob.local_route_hop()] {
        assert!(
            !alice
                .relay_can_forward(&safety, &invalid.router_session())
                .await
        );
    }
    assert!(
        !alice
            .relay_can_forward(&safety, &alice.local_route_hop())
            .await
    );
    assert!(
        !alice
            .relay_can_forward(
                &safety,
                &RouteHop::new(entry.addr.clone(), bob.hop_public_key())
            )
            .await
    );
    assert!(
        !alice
            .relay_can_forward(
                &safety,
                &RouteHop::new(bob.listen_addr_string(), entry.hop_pk)
            )
            .await
    );
    let destination = bob
        .allocate_private_route(vec![entry.clone()])
        .await
        .unwrap();
    let route = SafetyRoute::new(vec![hub.local_route_hop()]);
    alice
        .send_message_route(
            Some(&route),
            &destination,
            AppMessage::DmRatchetFrame {
                sender_id: [1; 32],
                recipient_id: [2; 32],
                msg_id: "return-path".into(),
                payload: b"sealed DM".to_vec(),
            },
        )
        .await
        .unwrap();
    let received = bob
        .recv_message_timeout(Duration::from_millis(750))
        .await
        .expect("DM should reach Bob over the existing leaf-to-hub link");
    assert!(
        matches!(received.message, AppMessage::DmRatchetFrame { msg_id, .. } if msg_id == "return-path")
    );
    assert_router_session_delivery(&alice, &bob, safety.clone()).await;
    assert_router_session_delivery(&bob, &alice, leaf_local).await;
    // Each router sent one sealed envelope per DM. The two transit directions
    // carry a larger bucket than the terminal client writes. Probes are excluded.
    for (router, forwarded_bytes) in [(&hub, 2 * 4096 + 1024), (&leaf, 4096 + 2 * 1024)] {
        assert_eq!(
            router.router_traffic(),
            RouterTraffic {
                accepted: 3,
                forwarded: 3,
                forwarded_bytes,
                ..RouterTraffic::default()
            }
        );
    }
    assert_eq!(alice.peer_count().await, 1);
    assert_eq!(bob.peer_count().await, 1);
    hub.set_inbound_router_pins(Vec::new()).await;
    assert!(!alice.relay_can_forward(&safety, &entry).await);
    assert!(
        !alice
            .relay_can_forward(&safety, &entry.router_session())
            .await
    );
    proxy.abort();
    let _ = proxy.await;
    for node in [hub, leaf, alice, bob] {
        node.shutdown();
    }
}

#[tokio::test]
async fn cyclic_mesh_rejects_repeated_routers_and_replays_but_forwards_fresh_traffic() {
    let a = OverlayNode::bind_loopback(true).await.unwrap();
    let b = OverlayNode::bind_loopback(true).await.unwrap();
    let c = OverlayNode::bind_loopback(true).await.unwrap();
    let sender = OverlayNode::bind_loopback(false).await.unwrap();
    let recipient = OverlayNode::bind_loopback(false).await.unwrap();
    for (from, to) in [(&a, &b), (&b, &c), (&c, &a)] {
        to.set_inbound_router_pins(vec![from.local_route_hop()])
            .await;
        from.connect_relay(&to.peer_spec()).await.unwrap();
    }
    recipient.connect_relay(&c.peer_spec()).await.unwrap();
    let target = recipient.hop_public_key();
    let path = [
        a.local_route_hop(),
        b.local_route_hop().router_session(),
        c.local_route_hop().router_session(),
        RouteHop::new(format_tunnel_addr(&target), target),
    ];
    // A cycle in the physical links is fine. An onion must never revisit A,
    // even if the second reference names a session instead of its IP address.
    for repeated in [path[0].clone(), path[0].router_session()] {
        let mut cycle = path.to_vec();
        cycle.insert(3, repeated);
        assert!(matches!(
            build_onion_envelope(&cycle, &[]),
            Err(OverlayError::InvalidPeerAddress)
        ));
    }

    for (id, copies) in [("first", 2), ("fresh", 1)] {
        let packet = OverlayPacket::Message {
            return_route: None,
            message: AppMessage::DmRatchetFrame {
                sender_id: sender.hop_public_key(),
                recipient_id: target,
                msg_id: id.into(),
                payload: vec![7; 32],
            },
        };
        let sealed = build_onion_envelope(&path, &packet.to_bytes().unwrap()).unwrap();
        for _ in 0..copies {
            sender
                .send_raw_envelope(&path[0].addr, &sealed)
                .await
                .unwrap();
        }
        let received = recipient
            .recv_message_timeout(Duration::from_secs(2))
            .await
            .unwrap();
        assert!(
            matches!(received.message, AppMessage::DmRatchetFrame { msg_id, .. } if msg_id == id)
        );
        if copies > 1 {
            // Wait for the second TCP submission before testing fresh traffic.
            timeout(Duration::from_secs(1), async {
                while a.dropped_rate_limited() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the entry router must count the replay");
        }
    }
    assert_eq!(a.dropped_rate_limited(), 1);
    for router in [&a, &b, &c] {
        assert_eq!(router.relayed_envelopes(), 2);
        assert_eq!(router.delivered_local_envelopes(), 0);
    }
    for node in [a, b, c, sender, recipient] {
        node.shutdown();
    }
}

#[tokio::test]
async fn private_router_directory_keeps_links_out_of_bootstrap_and_queries() {
    let upstream = OverlayNode::bind_loopback(true).await.unwrap();
    let private = OverlayNode::bind(OverlayConfig {
        relay_enabled: true,
        private_router_directory: true,
        ..OverlayConfig::default()
    })
    .await
    .unwrap();
    let downstream = OverlayNode::bind_loopback(true).await.unwrap();
    let client = OverlayNode::bind_loopback(false).await.unwrap();

    // Give the upstream a real directory entry before the private router binds.
    upstream
        .connect_relay(&downstream.peer_spec())
        .await
        .unwrap();
    private.connect_relay(&upstream.peer_spec()).await.unwrap();
    downstream
        .connect_relay(&private.peer_spec())
        .await
        .unwrap();
    client.connect_relay(&private.peer_spec()).await.unwrap();

    // The operator still sees live links for approval in either direction.
    assert_eq!(
        private.relay_peers().await,
        vec![upstream.local_route_hop()]
    );
    assert_eq!(
        upstream.inbound_router_links().await,
        vec![private.local_route_hop()]
    );
    assert_eq!(
        private.inbound_router_links().await,
        vec![downstream.local_route_hop()]
    );
    assert!(private.known_relay_specs().await.is_empty());
    assert!(private.discover_mesh_relays().await.is_empty());

    // An ordinary client knows only the private router it explicitly dialed.
    assert_eq!(client.known_relay_specs().await, vec![private.peer_spec()]);
    assert_eq!(
        client.discover_mesh_relays().await,
        vec![private.peer_spec()]
    );
    for node in [upstream, private, downstream, client] {
        node.shutdown();
    }
}

#[tokio::test]
async fn known_relays_gossip_across_three_nodes_and_adversarial_sanitization() {
    use crate::MAX_GOSSIPED_RELAYS;
    use crate::node::sanitize_relay_spec;

    let relay1 = OverlayNode::bind_loopback(true).await.expect("relay1");
    let relay2 = OverlayNode::bind(OverlayConfig {
        relay_enabled: true,
        max_inbound_connections: 2,
        ..OverlayConfig::default()
    })
    .await
    .expect("relay2");
    let relay3 = OverlayNode::bind_loopback(true).await.expect("relay3");
    let client = OverlayNode::bind_loopback(false).await.expect("client");
    let recipient = OverlayNode::bind_loopback(false).await.expect("recipient");

    // 1. Relay 1 connects to Relay 2; then Client connects to Relay 1 -> learns Relay 2 in 0 extra RTTs!
    relay1
        .connect_peer(&relay2.peer_spec())
        .await
        .expect("relay1->relay2");
    client
        .connect_peer(&relay1.peer_spec())
        .await
        .expect("client->relay1");

    let client_known = client.known_relay_specs().await;
    assert!(client_known.contains(&relay1.peer_spec()));
    assert!(client_known.contains(&relay2.peer_spec()));

    // Relay 2 has two slots, filled by Relay 1 and the recipient. The split
    // path can only work by reusing Relay 1's authenticated tunnel.
    recipient
        .connect_peer(&relay2.peer_spec())
        .await
        .expect("recipient->relay2");
    let recip_route = recipient
        .allocate_private_route(recipient.relay_peers().await)
        .await
        .expect("recip route via relay2");
    let safety_via_r1 = SafetyRoute::new(vec![relay1.local_route_hop()]);
    let safety = relay1.local_route_hop();
    let linked = relay2.local_route_hop();
    assert!(client.relay_can_forward(&safety, &linked).await);
    let unlinked = RouteHop::new(relay3.listen_addr_string(), linked.hop_pk);
    assert!(!client.relay_can_forward(&safety, &unlinked).await);
    let wrong_key = RouteHop::new(linked.addr.clone(), relay3.hop_public_key());
    assert!(!client.relay_can_forward(&safety, &wrong_key).await);
    let rejected = relay1.dropped_disallowed_relays();
    client
        .send_message_hops(
            &[safety, wrong_key],
            AppMessage::SpaceInviteFrame {
                payload: b"unlinked test hop".to_vec(),
            },
        )
        .await
        .unwrap();
    timeout(Duration::from_millis(500), async {
        while relay1.dropped_disallowed_relays() == rejected {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("wrong key stops at the safety relay");

    client
        .send_message_route(
            Some(&safety_via_r1),
            &recip_route,
            AppMessage::DmRatchetFrame {
                sender_id: [0x44; 32],
                recipient_id: [0x55; 32],
                msg_id: "split-trust-mesh-01".to_string(),
                payload: b"gossiped-multirelay-ok".to_vec(),
            },
        )
        .await
        .expect("send across gossiped split-trust relays");

    let delivered = recipient
        .recv_message_timeout(Duration::from_secs(3))
        .await
        .expect("recipient recv via relay1->relay2");
    assert!(matches!(
        delivered.message,
        AppMessage::DmRatchetFrame { ref msg_id, .. } if msg_id == "split-trust-mesh-01"
    ));

    // 2. Relay 3 connects AFTER Client already bootstrapped; discover_mesh_relays() discovers Relay 3 live!
    relay3
        .connect_peer(&relay1.peer_spec())
        .await
        .expect("relay3->relay1");
    let mesh_specs = client.discover_mesh_relays().await;
    assert!(mesh_specs.contains(&relay1.peer_spec()));
    assert!(mesh_specs.contains(&relay2.peer_spec()));
    assert!(mesh_specs.contains(&relay3.peer_spec()));
    assert!(mesh_specs.len() <= MAX_GOSSIPED_RELAYS);

    // 3. Adversarial relay spec sanitization (loopback exclusion on public relays, self-exclusion, tunnel/query rejection).
    let self_pk = relay1.hop_public_key();
    let other_pk = relay2.hop_public_key();
    let other_b64 =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, other_pk);
    let self_b64 =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, self_pk);

    assert!(sanitize_relay_spec(&format!("127.0.0.1:9000#{other_b64}"), false, &self_pk).is_none());
    assert!(sanitize_relay_spec(&format!("[::1]:9000#{other_b64}"), false, &self_pk).is_none());
    assert!(
        sanitize_relay_spec(
            &format!("[::ffff:127.0.0.1]:9000#{other_b64}"),
            false,
            &self_pk
        )
        .is_none()
    );
    assert!(sanitize_relay_spec(&format!("localhost:9000#{other_b64}"), false, &self_pk).is_none());
    assert!(sanitize_relay_spec(&format!("0.0.0.0:9000#{other_b64}"), true, &self_pk).is_none());
    assert!(sanitize_relay_spec(&format!("198.51.100.8:0#{other_b64}"), false, &self_pk).is_none());
    assert!(
        sanitize_relay_spec(&format!("198.51.100.8:8080#{self_b64}"), false, &self_pk).is_none()
    );
    assert!(
        sanitize_relay_spec(
            &format!("198.51.100.8:8080?tok=1#{other_b64}"),
            false,
            &self_pk
        )
        .is_none()
    );
    assert!(
        sanitize_relay_spec(&format!("198.51.100.8:8080#{other_b64}"), false, &self_pk).is_some()
    );
    for unpublishable in [
        "operator@relay.example:8080",
        "relay.example/private:8080",
        "https://relay.example:8080",
        "relay..example:8080",
        "relay.LOCALHOST.:8080",
    ] {
        assert!(
            sanitize_relay_spec(&format!("{unpublishable}#{other_b64}"), false, &self_pk).is_none()
        );
    }
    let named = sanitize_relay_spec(
        &format!("RELAY-2.example.:8080#{other_b64}"),
        false,
        &self_pk,
    )
    .expect("ordinary relay hostname");
    assert_eq!(named.addr, "relay-2.example.:8080");

    client.shutdown();
    recipient.shutdown();
    relay3.shutdown();
    relay2.shutdown();
    relay1.shutdown();
}

#[tokio::test]
async fn non_loopback_per_ip_connection_cap_raii_guard_and_per_conn_frame_rate_limit() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use crate::BootstrapHello;
    use crate::node::IpConnLimiter;

    // 1. Shared and per-IP connection budgets release their slots on drop.
    let limiter = IpConnLimiter::new(5, 3);
    let attacker_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    let attacker_v4_mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x642a));
    let honest_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let loopback_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let loopback_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);

    let g1 = limiter.try_acquire(attacker_v4).expect("slot 1");
    let g2 = limiter.try_acquire(attacker_v4).expect("slot 2");
    let g3 = limiter.try_acquire(attacker_v4_mapped).expect("slot 3");
    assert_eq!(limiter.active_for_ip(attacker_v4), 3);
    assert!(limiter.try_acquire(attacker_v4).is_none());
    assert!(limiter.try_acquire(attacker_v4_mapped).is_none());

    // Honest distinct non-loopback IP is unaffected.
    let honest_guard = limiter.try_acquire(honest_peer).expect("honest peer slot");
    assert_eq!(limiter.active_for_ip(honest_peer), 1);
    assert_eq!(limiter.tracked_ip_entries(), 2);

    let local_guard = limiter.try_acquire(loopback_v4).expect("last shared slot");
    let third_peer = "192.0.2.12".parse().unwrap();
    assert!(limiter.try_acquire(loopback_v6).is_none());
    assert!(limiter.try_acquire(third_peer).is_none());
    assert_eq!(limiter.tracked_ip_entries(), 2);

    drop(local_guard);
    let extra_peer_guard = limiter
        .try_acquire(third_peer)
        .expect("slot freed by local peer");
    drop(extra_peer_guard);
    let local_guard = limiter
        .try_acquire(loopback_v6)
        .expect("slot freed by remote peer");

    // Debug formatting must never leak tracked IP addresses.
    let debug_text = format!("{limiter:?} {g1:?}");
    assert!(!debug_text.contains("198.51.100.42"));
    assert!(!debug_text.contains("203.0.113.9"));

    // Dropping one RAII guard immediately frees a slot; dropping all purges map entries to 0.
    drop(g2);
    assert_eq!(limiter.active_for_ip(attacker_v4), 2);
    let g4 = limiter
        .try_acquire(attacker_v4)
        .expect("slot freed after drop");
    drop((g1, g3, g4, honest_guard, local_guard));
    assert_eq!(limiter.active_for_ip(attacker_v4), 0);
    assert_eq!(limiter.tracked_ip_entries(), 0);

    // 2. Live inbound per-connection frame rate limit disconnects flooding stream cleanly.
    let rate_limited_relay = OverlayNode::bind(OverlayConfig {
        relay_enabled: true,
        max_frames_per_sec_per_conn: 4,
        ..OverlayConfig::default()
    })
    .await
    .expect("bind rate-limited relay");

    let mut flood_stream = TcpStream::connect(rate_limited_relay.local_addr())
        .await
        .expect("connect flood stream");
    let eph = HopKeyPair::generate().expect("eph");
    let hello_env = SealedEnvelope::seal_bootstrap_hello(&BootstrapHello {
        reply_ephemeral_pk: eph.public_key(),
        challenge: [0x77; 16],
        managed_mesh: false,
    })
    .expect("seal hello");
    let mut framed = Vec::with_capacity(4 + hello_env.as_wire_bytes().len());
    framed.extend_from_slice(
        &u32::try_from(hello_env.as_wire_bytes().len())
            .expect("u32")
            .to_be_bytes(),
    );
    framed.extend_from_slice(hello_env.as_wire_bytes());

    for _ in 0..4 {
        flood_stream
            .write_all(&framed)
            .await
            .expect("write allowed frame");
        let mut resp_len = [0u8; 4];
        flood_stream
            .read_exact(&mut resp_len)
            .await
            .expect("read allowed reply len");
        let mut resp_body = vec![0u8; u32::from_be_bytes(resp_len) as usize];
        flood_stream
            .read_exact(&mut resp_body)
            .await
            .expect("read allowed reply body");
    }

    // 5th frame in the same 1-second window must trip max_frames_per_sec_per_conn and close socket!
    let _ = flood_stream.write_all(&framed).await;
    let _ = flood_stream.flush().await;
    let mut eof_probe = [0u8; 8];
    let closed = timeout(Duration::from_secs(2), flood_stream.read(&mut eof_probe))
        .await
        .expect("disconnect timeout");
    assert!(matches!(closed, Ok(0) | Err(_)));
    assert!(rate_limited_relay.dropped_rate_limited() >= 1);
    assert_eq!(rate_limited_relay.dropped_invalid_frames(), 0);

    rate_limited_relay.shutdown();
}

#[tokio::test]
async fn idle_tcp_connection_releases_the_inbound_slot() {
    let node = OverlayNode::bind(OverlayConfig {
        max_inbound_connections: 1,
        io_timeout: Duration::from_millis(500),
        ..OverlayConfig::default()
    })
    .await
    .expect("bind node");
    let mut idle = TcpStream::connect(node.local_addr())
        .await
        .expect("first socket");
    let mut excess = TcpStream::connect(node.local_addr())
        .await
        .expect("second socket");
    let mut byte = [0];
    let closed = timeout(Duration::from_secs(2), excess.read(&mut byte))
        .await
        .expect("second socket closes on admission");
    assert!(matches!(closed, Ok(0) | Err(_)));
    assert_eq!(node.dropped_rate_limited(), 1);
    assert_eq!(
        timeout(Duration::from_secs(2), idle.read(&mut byte))
            .await
            .expect("silent connection closes before sending a frame")
            .expect("read EOF"),
        0
    );
    assert_eq!(node.dropped_invalid_frames(), 0);

    let peer = OverlayNode::bind_loopback(false).await.expect("bind peer");
    peer.connect_peer(&node.peer_spec())
        .await
        .expect("released slot admits a sealed handshake");
    peer.shutdown();
    node.shutdown();
}

#[tokio::test]
async fn bound_relay_tunnel_outlasts_the_unbound_ingress_deadline() {
    let relay = OverlayNode::bind(OverlayConfig {
        relay_enabled: true,
        max_inbound_connections: 2,
        io_timeout: Duration::from_millis(300),
        ..OverlayConfig::default()
    })
    .await
    .expect("bind relay");
    let peer = OverlayNode::bind_loopback(false).await.expect("bind peer");
    peer.connect_relay(&relay.peer_spec())
        .await
        .expect("establish pinned tunnel");
    let route = peer
        .allocate_private_route(peer.relay_peers().await)
        .await
        .expect("allocate route through the tunnel");

    let mut idle = TcpStream::connect(relay.local_addr())
        .await
        .expect("unbound socket");
    assert_eq!(
        timeout(Duration::from_secs(2), idle.read(&mut [0]))
            .await
            .expect("unbound deadline")
            .expect("read EOF"),
        0
    );
    relay
        .send_message_route(
            None,
            &route,
            AppMessage::SpaceInviteFrame {
                payload: b"live tunnel".to_vec(),
            },
        )
        .await
        .expect("send across the tunnel");
    let received = peer
        .recv_message_timeout(Duration::from_secs(2))
        .await
        .expect("bound tunnel remains usable");
    assert!(matches!(
        received.message,
        AppMessage::SpaceInviteFrame { payload } if payload == b"live tunnel"
    ));
    assert_eq!(peer.tunnel_bind_epoch(), 1);
    peer.shutdown();
    relay.shutdown();
}

#[test]
fn relay_forward_destinations_use_only_numeric_unicast_or_tunnels() {
    use crate::node::RelayDestination;

    let addr = "192.0.2.1:39200".parse().unwrap();
    for accepted in ["192.0.2.1:39200", "[::ffff:192.0.2.1]:39200"] {
        assert!(
            matches!(RelayDestination::parse(accepted), Some(RelayDestination::Tcp(got)) if got == addr)
        );
    }
    let hop = [7; 32];
    assert!(matches!(
        RelayDestination::parse(&format_tunnel_addr(&hop)),
        Some(RelayDestination::Tunnel(got)) if got == hop
    ));
    for rejected in [
        "relay.example:39200",
        "0.0.0.0:39200",
        "255.255.255.255:39200",
        "[ff02::1]:39200",
        "[fe80::1%2]:39200",
        "192.0.2.1:0",
        "tunnel://invalid",
    ] {
        assert!(RelayDestination::parse(rejected).is_none());
    }
}

#[tokio::test]
async fn default_rpc_replies_stay_on_the_request_stream() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let server = OverlayNode::bind_loopback(true).await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let handled = Arc::clone(&calls);
    server
        .set_sync_call_handler(move |_| {
            handled.fetch_add(1, Ordering::SeqCst);
            AppReply::Pong {
                nonce: 9,
                relay_capable: true,
            }
        })
        .await;
    let caller = OverlayNode::bind(OverlayConfig {
        rpc_timeout: Duration::from_millis(200),
        ..OverlayConfig::default()
    })
    .await
    .unwrap();
    let caller_route = caller.allocate_private_route(Vec::new()).await.unwrap();
    let target = [server.local_route_hop()];
    let direct_reply = caller.call_hops(
        &target,
        ReplyRoute::Direct(caller.local_route_hop()),
        AppCall::Ping { nonce: 1 },
    );
    let private_reply = caller.call_hops(
        &target,
        ReplyRoute::Private(caller_route),
        AppCall::Ping { nonce: 2 },
    );
    let (direct, private) = tokio::join!(direct_reply, private_reply);
    assert!(matches!(direct, Err(OverlayError::RpcTimeout)));
    assert!(matches!(private, Err(OverlayError::RpcTimeout)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        caller
            .call_direct(&target[0], AppCall::Ping { nonce: 9 })
            .await
            .unwrap(),
        AppReply::Pong {
            nonce: 9,
            relay_capable: true
        }
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    caller.shutdown();
    server.shutdown();
}
