//! Comprehensive functional and adversarial test suite for `wbg-crypto` (`WBG0`).

use wbg_crypto::{
    AccountId, AttachmentCapability, BlobCid, ChannelCiphertext, CryptoError, CryptoTyped,
    DoubleRatchetSession, IdentityDescriptor, IdentityKeyPair, MAX_SKIPPED_MESSAGE_KEYS,
    MAX_SKIPPED_SENDER_KEYS, MEDIA_CHUNK_BYTES, MediaKey, OneTimePreKeyPair, PreKeyBundle,
    RatchetMessage, SUITE_TAG, SenderKeyDistribution, SenderKeyRecipientState, SenderKeyState,
    SharedRootKey, SignedPreKeyPair, SpaceEpochBundle, SpaceEpochKey, VaultKdfParams, X3dhHeader,
    X3dhRecipientKeys, decrypt_call_frame, decrypt_media, derive_vault_key,
    derive_vault_key_with_params, encrypt_call_frame, encrypt_media, encrypt_media_with_key,
    reconstruct_encrypted_chunks, safety_code, verify_safety_code, x3dh_initiate, x3dh_respond,
};

#[test]
fn debug_formatting_redacts_all_secret_types() {
    let canary = [0x42u8; 32];
    let canary_hex = hex::encode(canary);

    let id = IdentityKeyPair::from_secret_bytes(&[0x42u8; 64]);
    let signed_pk = SignedPreKeyPair::from_secret_bytes(&id, 1, canary);
    let onetime_pk = OneTimePreKeyPair::from_secret_bytes(2, canary);
    let root = SharedRootKey::from_bytes(canary);
    let epoch_key = SpaceEpochKey::from_bytes(5, canary);
    let media_key = MediaKey::from_bytes(canary);
    let (_, cap) = encrypt_media_with_key(b"secret attachment", "text/plain", media_key.clone())
        .expect("encrypt_media_with_key");
    let vault_key =
        derive_vault_key_with_params(b"hunter2", &[0x11; 16], VaultKdfParams::fast_test_only())
            .expect("derive_vault_key_with_params");

    let peer = IdentityKeyPair::generate().expect("peer");
    let peer_signed_pk = SignedPreKeyPair::generate(&peer, 10).expect("peer spk");
    let mut dr = DoubleRatchetSession::new_initiator_for_pair(
        &root,
        peer_signed_pk.public_bytes(),
        id.account_id(),
        peer.account_id(),
    )
    .expect("dr initiator");
    let _ = dr.encrypt(b"hello").expect("encrypt");

    let sk_state =
        SenderKeyState::generate("space-1", "general", 1, id.account_id()).expect("sk_state");
    let sk_dist = sk_state.export_distribution();
    let sk_recv = SenderKeyRecipientState::from_distribution(&sk_dist).expect("sk_recv");

    let recip_keys = X3dhRecipientKeys {
        identity: &id,
        signed_prekey: &signed_pk,
        one_time_prekey: Some(&onetime_pk),
    };

    let debug_outputs = [
        format!("{id:?}"),
        format!("{signed_pk:?}"),
        format!("{onetime_pk:?}"),
        format!("{recip_keys:?}"),
        format!("{root:?}"),
        format!("{epoch_key:?}"),
        format!("{media_key:?}"),
        format!("{cap:?}"),
        format!("{vault_key:?}"),
        format!("{dr:?}"),
        format!("{sk_state:?}"),
        format!("{sk_dist:?}"),
        format!("{sk_recv:?}"),
    ];

    for rendered in &debug_outputs {
        assert!(
            rendered.contains("[REDACTED]"),
            "Debug output missing [REDACTED] marker: {rendered}"
        );
        assert!(
            !rendered.contains(&canary_hex),
            "Debug output leaked canary secret hex: {rendered}"
        );
    }
}

#[test]
fn self_certifying_identity_and_symmetric_safety_codes() {
    let seed_a = [0xA1u8; 32];
    let alice_1 = IdentityKeyPair::from_seed(&seed_a);
    let alice_2 = IdentityKeyPair::from_seed(&seed_a);
    assert_eq!(alice_1.account_id(), alice_2.account_id());
    assert_eq!(alice_1.descriptor(), alice_2.descriptor());

    let bob = IdentityKeyPair::generate().expect("bob generate");
    let carol = IdentityKeyPair::generate().expect("carol generate");

    let alice_desc = alice_1.descriptor();
    let bob_desc = bob.descriptor();
    alice_desc.verify().expect("alice verify");
    bob_desc.verify().expect("bob verify");

    let acct_str = alice_1.account_id().to_string();
    assert!(acct_str.starts_with("WBG0:"));
    assert_eq!(
        acct_str.parse::<AccountId>().expect("parse AccountId"),
        alice_1.account_id()
    );

    let mut expected_material = [0u8; 64];
    expected_material[..32].copy_from_slice(&alice_desc.ed25519_pk);
    expected_material[32..].copy_from_slice(&alice_desc.x25519_pk);
    assert_eq!(
        alice_1.account_id().to_bytes(),
        blake3::derive_key("wbg.v0.account-id", &expected_material)
    );

    let desc_bytes = alice_desc.to_bytes().expect("to_bytes");
    assert_eq!(
        IdentityDescriptor::from_bytes(&desc_bytes).expect("from_bytes"),
        alice_desc
    );
    let desc_str = alice_desc.to_wbg0_string().expect("to_wbg0_string");
    assert_eq!(
        IdentityDescriptor::from_wbg0_string(&desc_str).expect("from_wbg0_string"),
        alice_desc
    );

    let mut bad_suite = alice_desc.clone();
    bad_suite.suite = *b"WBG1";
    assert_eq!(bad_suite.verify(), Err(CryptoError::InvalidSuitePrefix));

    let mut bad_dh = alice_desc.clone();
    bad_dh.x25519_pk[0] ^= 0x01;
    assert_eq!(
        bad_dh.verify(),
        Err(CryptoError::SignatureVerificationFailed)
    );

    let mut zero_ed = alice_desc.clone();
    zero_ed.ed25519_pk = [0u8; 32];
    assert_eq!(zero_ed.verify(), Err(CryptoError::InvalidPublicKey));

    let code_ab = safety_code(&alice_desc, &bob_desc);
    let code_ba = safety_code(&bob_desc, &alice_desc);
    assert_eq!(code_ab, code_ba);
    assert_eq!(code_ab.len(), 71);
    let groups: Vec<&str> = code_ab.split('-').collect();
    assert_eq!(groups.len(), 12);
    for grp in &groups {
        assert_eq!(grp.len(), 5);
        assert!(grp.chars().all(|ch| ch.is_ascii_digit()));
    }

    assert_ne!(code_ab, safety_code(&alice_desc, &carol.descriptor()));
    assert!(verify_safety_code(&alice_desc, &bob_desc, &code_ab).expect("verify ok"));
    let mut wrong_code = code_ab.clone();
    let replacement = if wrong_code.ends_with('0') { '1' } else { '0' };
    wrong_code.pop();
    wrong_code.push(replacement);
    assert!(!verify_safety_code(&alice_desc, &bob_desc, &wrong_code).expect("verify mismatch"));
}

#[test]
fn x25519_rejects_zero_and_low_order_points() {
    let alice = IdentityKeyPair::generate().expect("alice");
    assert_eq!(
        alice.diffie_hellman(&[0u8; 32]),
        Err(CryptoError::InvalidPublicKey)
    );

    // Known Curve25519 small-order point (u = 1 yields shared secret 0 after clamping).
    let mut order_two_point = [0u8; 32];
    order_two_point[0] = 1;
    assert_eq!(
        alice.diffie_hellman(&order_two_point),
        Err(CryptoError::NonContributoryKeyAgreement)
    );
}

#[test]
fn x3dh_three_dh_and_four_dh_plus_adversarial_rejections() {
    let alice = IdentityKeyPair::generate().expect("alice");
    let bob = IdentityKeyPair::generate().expect("bob");
    let mallory = IdentityKeyPair::generate().expect("mallory");

    let signed_prekey = SignedPreKeyPair::generate(&bob, 100).expect("bob spk");
    let onetime_prekey = OneTimePreKeyPair::generate(500).expect("bob opk");

    let bundle_4dh = PreKeyBundle::new(bob.descriptor(), &signed_prekey, Some(&onetime_prekey));
    let encoded_bundle = bundle_4dh.to_wbg0_string().expect("encode bundle");
    let parsed_bundle = PreKeyBundle::from_wbg0_string(&encoded_bundle).expect("decode bundle");
    assert_eq!(parsed_bundle, bundle_4dh);

    let (alice_root_4, hdr_4) = x3dh_initiate(&alice, &parsed_bundle).expect("initiate 4dh");
    assert_eq!(hdr_4.one_time_prekey_id, Some(500));
    let hdr_bytes = hdr_4.to_bytes().expect("hdr bytes");
    let parsed_hdr = X3dhHeader::from_bytes(&hdr_bytes).expect("parse hdr");

    let bob_root_4 = x3dh_respond(
        &X3dhRecipientKeys {
            identity: &bob,
            signed_prekey: &signed_prekey,
            one_time_prekey: Some(&onetime_prekey),
        },
        &alice.descriptor(),
        &parsed_hdr,
    )
    .expect("respond 4dh");
    assert_eq!(alice_root_4, bob_root_4);

    let bundle_3dh = PreKeyBundle::new(bob.descriptor(), &signed_prekey, None);
    let (alice_root_3, hdr_3) = x3dh_initiate(&alice, &bundle_3dh).expect("initiate 3dh");
    assert_eq!(hdr_3.one_time_prekey_id, None);
    let bob_root_3 = x3dh_respond(
        &X3dhRecipientKeys {
            identity: &bob,
            signed_prekey: &signed_prekey,
            one_time_prekey: None,
        },
        &alice.descriptor(),
        &hdr_3,
    )
    .expect("respond 3dh");
    assert_eq!(alice_root_3, bob_root_3);
    assert_ne!(alice_root_3, alice_root_4);

    let mut forged_bundle = bundle_4dh;
    forged_bundle.signed_prekey_x25519[3] ^= 0x80;
    assert_eq!(
        x3dh_initiate(&alice, &forged_bundle),
        Err(CryptoError::SignatureVerificationFailed)
    );

    assert_eq!(
        x3dh_respond(
            &X3dhRecipientKeys {
                identity: &bob,
                signed_prekey: &signed_prekey,
                one_time_prekey: None,
            },
            &alice.descriptor(),
            &hdr_4,
        ),
        Err(CryptoError::PreKeyMismatch)
    );

    assert_eq!(
        x3dh_respond(
            &X3dhRecipientKeys {
                identity: &bob,
                signed_prekey: &signed_prekey,
                one_time_prekey: Some(&onetime_prekey),
            },
            &mallory.descriptor(),
            &hdr_4,
        ),
        Err(CryptoError::PreKeyMismatch)
    );
}

#[test]
fn double_ratchet_bidirectional_out_of_order_replay_persistence_and_atomicity() {
    let alice_id = IdentityKeyPair::generate().expect("alice");
    let bob_id = IdentityKeyPair::generate().expect("bob");
    let signed_prekey = SignedPreKeyPair::generate(&bob_id, 1).expect("bob spk");
    let onetime_prekey = OneTimePreKeyPair::generate(2).expect("bob opk");
    let bundle = PreKeyBundle::new(bob_id.descriptor(), &signed_prekey, Some(&onetime_prekey));

    let (root_a, x3dh_hdr) = x3dh_initiate(&alice_id, &bundle).expect("x3dh_initiate");
    let root_b = x3dh_respond(
        &X3dhRecipientKeys {
            identity: &bob_id,
            signed_prekey: &signed_prekey,
            one_time_prekey: Some(&onetime_prekey),
        },
        &alice_id.descriptor(),
        &x3dh_hdr,
    )
    .expect("x3dh_respond");

    let mut alice = DoubleRatchetSession::new_initiator_for_pair(
        &root_a,
        bundle.signed_prekey_x25519,
        alice_id.account_id(),
        bob_id.account_id(),
    )
    .expect("alice dr");
    let mut bob = DoubleRatchetSession::new_responder_for_pair(
        &root_b,
        &signed_prekey,
        bob_id.account_id(),
        alice_id.account_id(),
    );

    assert_eq!(
        bob.encrypt(b"premature"),
        Err(CryptoError::MissingSendingChain)
    );

    let mut batch1 = Vec::new();
    for idx in 0..5 {
        let msg = alice
            .encrypt(format!("alice-wave1-{idx}").as_bytes())
            .expect("alice encrypt");
        let wire = msg.to_bytes().expect("wire encode");
        batch1.push(RatchetMessage::from_bytes(&wire).expect("wire decode"));
    }

    assert_eq!(bob.decrypt(&batch1[4]).unwrap(), b"alice-wave1-4");
    assert_eq!(bob.decrypt(&batch1[1]).unwrap(), b"alice-wave1-1");
    assert_eq!(bob.decrypt(&batch1[3]).unwrap(), b"alice-wave1-3");
    assert_eq!(bob.skipped_key_count(), 2);

    assert_eq!(
        bob.decrypt(&batch1[4]),
        Err(CryptoError::DuplicateOrReplayMessage)
    );
    assert_eq!(
        bob.decrypt(&batch1[1]),
        Err(CryptoError::DuplicateOrReplayMessage)
    );

    let bob_reply_0 = bob.encrypt(b"bob-wave1-0").expect("bob encrypt 0");
    let bob_reply_1 = bob.encrypt(b"bob-wave1-1").expect("bob encrypt 1");
    assert_eq!(alice.decrypt(&bob_reply_1).unwrap(), b"bob-wave1-1");
    assert_eq!(alice.decrypt(&bob_reply_0).unwrap(), b"bob-wave1-0");

    let alice_wave2_0 = alice.encrypt(b"alice-wave2-0").expect("alice wave2 0");
    let alice_wave2_1 = alice.encrypt(b"alice-wave2-1").expect("alice wave2 1");

    let cbor_1 = bob.to_bytes().expect("to_bytes 1");
    let cbor_2 = bob.to_bytes().expect("to_bytes 2");
    assert_eq!(cbor_1, cbor_2, "CBOR serialization must be deterministic");
    let json_1 = bob.to_json().expect("to_json 1");
    let json_2 = bob.to_json().expect("to_json 2");
    assert_eq!(json_1, json_2, "JSON serialization must be deterministic");

    let mut bob_from_cbor = DoubleRatchetSession::from_bytes(&cbor_1).expect("from_bytes");
    let mut bob_from_json = DoubleRatchetSession::from_json(&json_1).expect("from_json");

    for restored in [&mut bob_from_cbor, &mut bob_from_json] {
        assert_eq!(restored.decrypt(&alice_wave2_1).unwrap(), b"alice-wave2-1");
        assert_eq!(restored.decrypt(&batch1[0]).unwrap(), b"alice-wave1-0");
        assert_eq!(restored.decrypt(&alice_wave2_0).unwrap(), b"alice-wave2-0");
        assert_eq!(restored.decrypt(&batch1[2]).unwrap(), b"alice-wave1-2");
        assert_eq!(restored.skipped_key_count(), 0);
        assert_eq!(
            restored.decrypt(&batch1[0]),
            Err(CryptoError::DuplicateOrReplayMessage)
        );
    }

    let valid_next = alice.encrypt(b"post-tamper-clean").expect("valid_next");
    let mut tampered_ct = valid_next.clone();
    tampered_ct.ciphertext[0] ^= 0xFF;
    assert_eq!(
        bob_from_cbor.decrypt(&tampered_ct),
        Err(CryptoError::AeadFailed)
    );

    let mut tampered_hdr = valid_next.clone();
    tampered_hdr.header.msg_num += 5;
    assert_eq!(
        bob_from_cbor.decrypt(&tampered_hdr),
        Err(CryptoError::AeadFailed)
    );

    assert_eq!(
        bob_from_cbor.decrypt(&valid_next).unwrap(),
        b"post-tamper-clean"
    );
}

#[test]
fn double_ratchet_enforces_256_skipped_message_bound_and_fifo_ring() {
    let root = SharedRootKey::from_bytes([0x33; 32]);
    let bob_id = IdentityKeyPair::generate().expect("bob");
    let signed_prekey = SignedPreKeyPair::generate(&bob_id, 9).expect("spk");

    let mut alice =
        DoubleRatchetSession::new_initiator(&root, signed_prekey.public_bytes(), b"ctx".to_vec())
            .expect("alice");
    let mut bob = DoubleRatchetSession::new_responder(&root, &signed_prekey, b"ctx".to_vec());

    let m0 = alice.encrypt(b"m0").expect("m0");
    assert_eq!(bob.decrypt(&m0).unwrap(), b"m0");

    let mut msgs = Vec::with_capacity(300);
    for i in 1..=300 {
        msgs.push(alice.encrypt(format!("m{i}").as_bytes()).expect("enc"));
    }

    // Jumping 257 messages at once fails without mutating state.
    assert_eq!(
        bob.decrypt(&msgs[257]),
        Err(CryptoError::TooManySkippedMessages {
            requested: 257,
            max: MAX_SKIPPED_MESSAGE_KEYS,
        })
    );
    assert_eq!(bob.skipped_key_count(), 0);

    // Skipping 256 messages (m1..=m256) succeeds.
    assert_eq!(bob.decrypt(&msgs[256]).unwrap(), b"m257");
    assert_eq!(bob.skipped_key_count(), 256);

    // Skipping 10 more messages later (m258..=m267) evicts oldest 10 FIFO keys (m1..=m10),
    // keeping skipped_key_count strictly capped at 256.
    assert_eq!(bob.decrypt(&msgs[267]).unwrap(), b"m268");
    assert_eq!(bob.skipped_key_count(), 256);
    assert_eq!(
        bob.decrypt(&msgs[0]),
        Err(CryptoError::DuplicateOrReplayMessage)
    );
    assert_eq!(bob.decrypt(&msgs[10]).unwrap(), b"m11");
}

#[test]
fn sender_keys_channel_out_of_order_replay_and_tamper_resistance() {
    let alice = IdentityKeyPair::generate().expect("alice");
    let epoch1_key = SpaceEpochKey::generate(1).expect("epoch1");

    let mut alice_sk =
        SenderKeyState::generate("space-ungovernable", "general", 1, alice.account_id())
            .expect("alice_sk");
    let sk_saved = alice_sk.to_bytes().expect("sk save");
    alice_sk = SenderKeyState::from_bytes(&sk_saved).expect("sk restore");

    let sealed_dist = alice_sk
        .export_distribution()
        .seal_with_epoch_key(&epoch1_key)
        .expect("seal dist");
    let opened_dist =
        SenderKeyDistribution::open_with_epoch_key(&sealed_dist, &epoch1_key).expect("open dist");
    let mut bob_recv = SenderKeyRecipientState::from_distribution(&opened_dist).expect("bob_recv");

    let c0 = alice_sk.encrypt(b"hello-0").expect("c0");
    let c1 = alice_sk.encrypt(b"hello-1").expect("c1");
    let c2 = alice_sk.encrypt(b"hello-2").expect("c2");

    // Tampered ciphertext is caught by Ed25519 signature BEFORE touching chain state.
    let mut forged_sig = c2.clone();
    forged_sig.ciphertext[0] ^= 0x01;
    assert_eq!(
        bob_recv.decrypt(&forged_sig),
        Err(CryptoError::SignatureVerificationFailed)
    );

    // Wrong channel context rejected.
    let mut wrong_chan = c2.clone();
    wrong_chan.channel_id = "off-topic".to_owned();
    assert_eq!(
        bob_recv.decrypt(&wrong_chan),
        Err(CryptoError::ContextMismatch)
    );

    // Out-of-order channel decryption + persistence roundtrip.
    let wire_c2 = ChannelCiphertext::from_bytes(&c2.to_bytes().unwrap()).unwrap();
    assert_eq!(bob_recv.decrypt(&wire_c2).unwrap(), b"hello-2");
    let recv_saved = bob_recv.to_bytes().expect("save bob_recv");
    let mut bob_recv_restored =
        SenderKeyRecipientState::from_bytes(&recv_saved).expect("restore bob_recv");
    assert_eq!(bob_recv_restored.decrypt(&c0).unwrap(), b"hello-0");
    assert_eq!(bob_recv_restored.decrypt(&c1).unwrap(), b"hello-1");
    assert_eq!(
        bob_recv_restored.decrypt(&c1),
        Err(CryptoError::DuplicateOrReplayMessage)
    );

    // Jump > 256 rejected cleanly.
    let mut far_msg = None;
    for _ in 0..=MAX_SKIPPED_SENDER_KEYS + 1 {
        far_msg = Some(alice_sk.encrypt(b"jump").expect("jump"));
    }
    assert_eq!(
        bob_recv_restored.decrypt(&far_msg.unwrap()),
        Err(CryptoError::TooManySkippedMessages {
            requested: MAX_SKIPPED_SENDER_KEYS + 1,
            max: MAX_SKIPPED_SENDER_KEYS,
        })
    );
}

#[test]
fn space_epoch_bundle_member_revocation() {
    let alice = IdentityKeyPair::generate().expect("alice");
    let bob = IdentityKeyPair::generate().expect("bob");
    let mallory = IdentityKeyPair::generate().expect("mallory");

    let epoch1_key = SpaceEpochKey::generate(1).expect("epoch1");
    let bundle_ep1 = SpaceEpochBundle::seal(
        &alice,
        "space-ungovernable",
        &epoch1_key,
        &[alice.descriptor(), bob.descriptor(), mallory.descriptor()],
    )
    .expect("seal epoch 1");
    let parsed_ep1 =
        SpaceEpochBundle::from_bytes(&bundle_ep1.to_bytes().expect("bytes")).expect("parse ep1");

    assert_eq!(parsed_ep1.open(&alice).unwrap(), epoch1_key);
    assert_eq!(parsed_ep1.open(&bob).unwrap(), epoch1_key);
    assert_eq!(parsed_ep1.open(&mallory).unwrap(), epoch1_key);
    assert!(
        serde_json::to_value(&parsed_ep1)
            .unwrap()
            .get("house_rules_v1_digest")
            .is_none()
    );

    // Existing clients ignore unknown fields. Only the original terms can
    // accompany the issuer's signature, including when there were no rules.
    let digest = [42; 32];
    let mut altered = parsed_ep1.clone();
    altered.house_rules_v1_digest = Some(digest);
    assert_eq!(
        altered.verify(),
        Err(CryptoError::SignatureVerificationFailed)
    );
    let with_rules = SpaceEpochBundle::seal_with_house_rules(
        &alice,
        &parsed_ep1.space_id,
        &epoch1_key,
        &[alice.descriptor(), bob.descriptor()],
        digest,
    )
    .unwrap();
    let mut parsed = SpaceEpochBundle::from_bytes(&with_rules.to_bytes().unwrap()).unwrap();
    assert_eq!(parsed.house_rules_v1_digest, Some(digest));
    assert_eq!(parsed.open(&bob).unwrap(), epoch1_key);
    for terms in [None, Some([43; 32])] {
        parsed.house_rules_v1_digest = terms;
        assert_eq!(
            parsed.verify(),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }

    // Rotate to Epoch 2, revoking Mallory.
    let (epoch2_key, bundle_ep2) = SpaceEpochBundle::rotate_epoch(
        &alice,
        "space-ungovernable",
        1,
        &[alice.descriptor(), bob.descriptor()],
    )
    .expect("rotate_epoch");
    assert_eq!(epoch2_key.epoch(), 2);
    assert_eq!(bundle_ep2.open(&alice).unwrap(), epoch2_key);
    assert_eq!(bundle_ep2.open(&bob).unwrap(), epoch2_key);
    assert_eq!(
        bundle_ep2.open(&mallory),
        Err(CryptoError::MemberNotAuthorized)
    );

    let mut spliced_bundle = bundle_ep2;
    spliced_bundle.entries[0].recipient_id = mallory.account_id();
    assert_eq!(
        spliced_bundle.open(&mallory),
        Err(CryptoError::SignatureVerificationFailed)
    );

    // Mallory cannot decrypt Epoch 2 SenderKey distributions or Voice/Screen Call Frames.
    let alice_sk_ep2 =
        SenderKeyState::generate("space-ungovernable", "general", 2, alice.account_id())
            .expect("sk ep2");
    let sealed_dist_ep2 = alice_sk_ep2
        .export_distribution()
        .seal_with_epoch_key(&epoch2_key)
        .expect("seal ep2");
    assert_eq!(
        SenderKeyDistribution::open_with_epoch_key(&sealed_dist_ep2, &epoch1_key),
        Err(CryptoError::EpochMismatch {
            expected: 1,
            actual: 2
        })
    );
}

#[test]
fn encrypted_voice_and_screen_call_frames_bind_epoch_room_sender_and_seq() {
    let alice = IdentityKeyPair::generate().expect("alice");
    let bob = IdentityKeyPair::generate().expect("bob");
    let epoch1_key = SpaceEpochKey::generate(1).expect("epoch1");
    let epoch2_key = SpaceEpochKey::generate(2).expect("epoch2");

    let opus_packet = b"\xF8\xFF\xFEencrypted-opus-frame-48khz";
    let call_frame = encrypt_call_frame(
        &epoch2_key,
        "voice-room-alpha",
        &alice.account_id(),
        42,
        opus_packet,
    )
    .expect("encrypt_call_frame");

    assert_eq!(
        decrypt_call_frame(
            &epoch2_key,
            "voice-room-alpha",
            &alice.account_id(),
            42,
            &call_frame,
        )
        .unwrap(),
        opus_packet
    );
    assert_eq!(
        decrypt_call_frame(
            &epoch1_key,
            "voice-room-alpha",
            &alice.account_id(),
            42,
            &call_frame,
        ),
        Err(CryptoError::EpochMismatch {
            expected: 1,
            actual: 2
        })
    );
    assert_eq!(
        decrypt_call_frame(
            &epoch2_key,
            "wrong-room",
            &alice.account_id(),
            42,
            &call_frame
        ),
        Err(CryptoError::AeadFailed)
    );
    assert_eq!(
        decrypt_call_frame(
            &epoch2_key,
            "voice-room-alpha",
            &bob.account_id(),
            42,
            &call_frame
        ),
        Err(CryptoError::AeadFailed)
    );
    assert_eq!(
        decrypt_call_frame(
            &epoch2_key,
            "voice-room-alpha",
            &alice.account_id(),
            43,
            &call_frame
        ),
        Err(CryptoError::AeadFailed)
    );
}

#[test]
fn argon2id_vault_kdf_production_and_param_validation() {
    let salt = [0xA5u8; 16];
    let k1 = derive_vault_key(b"correct horse battery staple", &salt);
    let k2 = derive_vault_key(b"correct horse battery staple", &salt);
    let k_diff_pass = derive_vault_key(b"correct horse battery staplf", &salt);
    let mut salt2 = salt;
    salt2[15] ^= 1;
    let k_diff_salt = derive_vault_key(b"correct horse battery staple", &salt2);

    assert_eq!(*k1, *k2);
    assert_ne!(*k1, [0u8; 32]);
    assert_ne!(*k1, *k_diff_pass);
    assert_ne!(*k1, *k_diff_salt);

    let typed_prod = derive_vault_key_with_params(
        b"correct horse battery staple",
        &salt,
        VaultKdfParams::production(),
    )
    .expect("typed prod");
    assert_eq!(typed_prod.as_bytes(), &*k1);

    assert_eq!(
        derive_vault_key_with_params(
            b"pw",
            &salt,
            VaultKdfParams {
                m_cost_kib: 0,
                t_cost: 0,
                p_cost: 0,
            }
        ),
        Err(CryptoError::InvalidKdfParams)
    );
}

#[test]
fn media_chunker_roundtrips_and_adversarial_tamper_rejection() {
    for len in [0usize, 1, MEDIA_CHUNK_BYTES, MEDIA_CHUNK_BYTES + 1, 200_000] {
        let mut plain = vec![0u8; len];
        for (idx, byte) in plain.iter_mut().enumerate() {
            *byte = u8::try_from((idx * 31 + 17) % 251).unwrap();
        }
        let (chunks, cap) = encrypt_media(&plain, "video/mp4").expect("encrypt_media");
        let expected_chunks = if len == 0 {
            1
        } else {
            len.div_ceil(MEDIA_CHUNK_BYTES)
        };
        assert_eq!(chunks.len(), expected_chunks);
        for (i, ch) in chunks.iter().enumerate() {
            assert!(ch.ciphertext.len() <= MEDIA_CHUNK_BYTES + 16);
            assert_eq!(ch.is_final, i + 1 == chunks.len());
            let start = i * MEDIA_CHUNK_BYTES;
            let end = (start + MEDIA_CHUNK_BYTES).min(plain.len());
            assert_eq!(
                wbg_crypto::decrypt_media_chunk(&cap, ch.chunk_index, &ch.ciphertext).unwrap(),
                plain[start..end]
            );
        }

        let mut hasher = blake3::Hasher::new();
        for ch in &chunks {
            hasher.update(&ch.ciphertext);
        }
        assert_eq!(cap.blob_cid, BlobCid(*hasher.finalize().as_bytes()));

        let cap_decoded =
            AttachmentCapability::from_wbg0_string(&cap.to_wbg0_string().unwrap()).unwrap();
        assert_eq!(decrypt_media(&chunks, &cap_decoded).unwrap(), plain);

        let raw_cts: Vec<Vec<u8>> = chunks.iter().map(|c| c.ciphertext.clone()).collect();
        let rebuilt = reconstruct_encrypted_chunks(&raw_cts, &cap_decoded).expect("reconstruct");
        assert_eq!(decrypt_media(&rebuilt, &cap_decoded).unwrap(), plain);
    }

    let big_plain = vec![0x7Eu8; 150_000];
    let (chunks, cap) = encrypt_media(&big_plain, "image/gif").expect("encrypt multi");
    assert_eq!(chunks.len(), 3);
    assert!(wbg_crypto::decrypt_media_chunk(&cap, 0, &chunks[1].ciphertext).is_err());
    let mut tampered = chunks[0].ciphertext.clone();
    tampered[0] ^= 1;
    assert!(wbg_crypto::decrypt_media_chunk(&cap, 0, &tampered).is_err());

    let mut swapped = chunks.clone();
    swapped.swap(0, 1);
    assert!(matches!(
        decrypt_media(&swapped, &cap),
        Err(CryptoError::InvalidMediaChunk { .. })
    ));

    let mut forged_swap = chunks.clone();
    forged_swap[0].ciphertext = chunks[1].ciphertext.clone();
    forged_swap[1].ciphertext = chunks[0].ciphertext.clone();
    let mut forged_hasher = blake3::Hasher::new();
    for ch in &forged_swap {
        forged_hasher.update(&ch.ciphertext);
    }
    let mut forged_cap = cap.clone();
    forged_cap.blob_cid = BlobCid(*forged_hasher.finalize().as_bytes());
    assert_eq!(
        decrypt_media(&forged_swap, &forged_cap),
        Err(CryptoError::AeadFailed)
    );

    let mut bitflip = chunks.clone();
    bitflip[2].ciphertext[5] ^= 0x01;
    assert!(matches!(
        decrypt_media(&bitflip, &cap),
        Err(CryptoError::InvalidMediaChunk { .. })
    ));
    assert!(matches!(
        decrypt_media(&chunks[..2], &cap),
        Err(CryptoError::InvalidMediaChunk { .. })
    ));

    let mut wrong_suite_cap = cap;
    wrong_suite_cap.suite = *b"WBG9";
    assert_eq!(
        decrypt_media(&chunks, &wrong_suite_cap),
        Err(CryptoError::InvalidSuitePrefix)
    );

    let typed_cid = CryptoTyped::new(BlobCid([0xEE; 32]));
    let json = serde_json::to_string(&typed_cid).unwrap();
    let from_json: CryptoTyped<BlobCid> = serde_json::from_str(&json).unwrap();
    assert_eq!(typed_cid, from_json);
    assert_eq!(from_json.suite, SUITE_TAG);
}
