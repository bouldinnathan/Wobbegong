//! Unit and adversarial security tests for `wbg-dht`.

use std::thread;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroize;

use crate::*;

fn deterministic_signing_key(seed_byte: u8) -> SigningKey {
    let mut seed = [0u8; 32];
    for (idx, b) in seed.iter_mut().enumerate() {
        *b = seed_byte.wrapping_add(u8::try_from(idx).unwrap_or(0));
    }
    SigningKey::from_bytes(&seed)
}

#[test]
fn dht_constants_and_suite_tag_smoke() {
    assert_eq!(&SUITE_TAG, b"WBG0");
    assert_eq!(SUITE_PREFIX, "WBG0:");
    assert_eq!(MAX_SUBKEY_CIPHERTEXT_BYTES, 32_768);
    assert_eq!(MAX_SUBKEY_PLAINTEXT_BYTES, 32_752);
}

#[test]
fn opaque_record_id_derivation_and_wbg0_encoding_roundtrip() {
    let owner_signer = deterministic_signing_key(0x10);
    let owner_pk = owner_signer.verifying_key().to_bytes();
    let schema = DhtSchema::SingleOwner { subkey_count: 8 };

    let id1 = OpaqueRecordId::derive(&owner_pk, &schema).expect("derive record id");
    let id2 = OpaqueRecordId::derive(&owner_pk, &schema).expect("derive deterministic");
    assert_eq!(id1, id2);
    assert_eq!(OpaqueRecordId::from_bytes(id1.to_bytes()), id1);

    // Verify exact domain formula: BLAKE3::derive_key("wbg.v0.dht-id", owner_pk || schema_cbor)
    let schema_cbor = schema.to_canonical_cbor().expect("canonical schema cbor");
    let mut manual_input = Vec::new();
    manual_input.extend_from_slice(&owner_pk);
    manual_input.extend_from_slice(&schema_cbor);
    let expected = blake3::derive_key("wbg.v0.dht-id", &manual_input);
    assert_eq!(id1.as_bytes(), &expected);

    let other_schema = DhtSchema::SingleOwner { subkey_count: 9 };
    assert_ne!(
        id1,
        OpaqueRecordId::derive(&owner_pk, &other_schema).expect("other schema")
    );

    let other_owner = deterministic_signing_key(0x20).verifying_key().to_bytes();
    assert_ne!(
        id1,
        OpaqueRecordId::derive(&other_owner, &schema).expect("other owner")
    );

    let text = id1.to_string();
    assert!(text.starts_with("WBG0:"));
    assert_eq!(text.len(), 5 + 43);
    let parsed: OpaqueRecordId = text.parse().expect("parse WBG0 OpaqueRecordId");
    assert_eq!(parsed, id1);

    assert_eq!(
        "VLD0:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".parse::<OpaqueRecordId>(),
        Err(DhtError::InvalidSuitePrefix)
    );
    assert!(matches!(
        "WBG0:short".parse::<OpaqueRecordId>(),
        Err(DhtError::InvalidEncoding(_))
    ));
    assert!(matches!(
        "WBG0:!!!invalid_base64_chars_43_length_string!!!".parse::<OpaqueRecordId>(),
        Err(DhtError::InvalidEncoding(_))
    ));
}

#[test]
fn redacted_debug_and_zeroize_hygiene() {
    let canary_secret_bytes = *b"SUPER_SECRET_RECORD_KEY_32_BYTES";
    let canary_writer_bytes = *b"DELEGATED_WRITER_SECRET_32_BYTES";

    let mut secret = RecordSecret::from_bytes(canary_secret_bytes);
    let secret_dbg = format!("{secret:?}");
    assert_eq!(secret_dbg, "RecordSecret([REDACTED])");
    assert!(!secret_dbg.contains("SUPER_SECRET"));
    assert!(!secret_dbg.contains(&hex::encode(canary_secret_bytes)));
    assert!(!secret_dbg.contains(&URL_SAFE_NO_PAD.encode(canary_secret_bytes)));

    let owner_pk = deterministic_signing_key(0x31).verifying_key().to_bytes();
    let schema = DhtSchema::SingleOwner { subkey_count: 4 };
    let mut cap =
        RecordCapability::new(owner_pk, schema, secret.clone(), Some(canary_writer_bytes))
            .expect("new capability");

    let cap_dbg = format!("{cap:?}");
    assert!(cap_dbg.contains("[REDACTED]"));
    assert!(!cap_dbg.contains("SUPER_SECRET"));
    assert!(!cap_dbg.contains("DELEGATED_WRITER"));
    assert!(!cap_dbg.contains(&hex::encode(canary_secret_bytes)));
    assert!(!cap_dbg.contains(&hex::encode(canary_writer_bytes)));
    assert!(!cap_dbg.contains(&URL_SAFE_NO_PAD.encode(canary_secret_bytes)));
    assert!(!cap_dbg.contains(&URL_SAFE_NO_PAD.encode(canary_writer_bytes)));

    let stripped = cap.without_writer_secret();
    assert!(stripped.writer_secret.is_none());
    assert_eq!(
        stripped.seal_delegated_subkey(0, 1, b"nope"),
        Err(DhtError::MissingWriterSecret)
    );

    secret.zeroize();
    assert_eq!(secret.as_bytes(), &[0u8; 32]);

    cap.zeroize();
    assert_eq!(cap.secret.as_bytes(), &[0u8; 32]);
    assert!(cap.writer_secret.is_none());
}

#[test]
fn capability_token_roundtrip_and_tamper_rejection() {
    let owner_signer = deterministic_signing_key(0x41);
    let delegated_signer = deterministic_signing_key(0x42);
    let schema = DhtSchema::SlotRoster {
        owner_slots: 1,
        member_writers: vec![delegated_signer.verifying_key().to_bytes()],
    };
    let secret = RecordSecret::from_bytes([0x55; 32]);
    let cap = RecordCapability::new(
        owner_signer.verifying_key().to_bytes(),
        schema,
        secret,
        Some(delegated_signer.to_bytes()),
    )
    .expect("create capability");

    let token = cap.encode_token().expect("encode token");
    assert!(token.starts_with("WBG0:"));
    let decoded = RecordCapability::decode_token(&token).expect("decode token");
    assert_eq!(decoded, cap);

    // Type-confusion check: OpaqueRecordId string must NOT parse as a RecordCapability
    let id_str = cap.record_id.to_string();
    assert!(matches!(
        RecordCapability::decode_token(&id_str),
        Err(DhtError::InvalidEncoding(_))
    ));

    // Tampered record_id inside capability CBOR must fail DescriptorMismatch
    let mut tampered = cap.clone();
    tampered.record_id = OpaqueRecordId([0xAA; 32]);
    assert_eq!(
        tampered.encode_token(),
        Err(DhtError::DescriptorMismatch {
            record_id: OpaqueRecordId([0xAA; 32])
        })
    );

    let mut raw = Vec::from(b"WBG0CAP\0".as_slice());
    ciborium::into_writer(&tampered, &mut raw).expect("cbor write tampered");
    let forged_token = format!("WBG0:{}", URL_SAFE_NO_PAD.encode(&raw));
    assert_eq!(
        RecordCapability::decode_token(&forged_token),
        Err(DhtError::DescriptorMismatch {
            record_id: OpaqueRecordId([0xAA; 32])
        })
    );

    // Trailing byte injection must fail
    let mut raw_valid = Vec::from(b"WBG0CAP\0".as_slice());
    ciborium::into_writer(&cap, &mut raw_valid).expect("cbor write valid");
    raw_valid.push(0x00);
    let trailing_token = format!("WBG0:{}", URL_SAFE_NO_PAD.encode(&raw_valid));
    assert!(matches!(
        RecordCapability::decode_token(&trailing_token),
        Err(DhtError::InvalidEncoding(_))
    ));
}

#[test]
fn schema_bounds_and_overflow_rejection() {
    assert!(matches!(
        (DhtSchema::SingleOwner { subkey_count: 0 }).validate(),
        Err(DhtError::InvalidSchema(_))
    ));
    assert!(matches!(
        (DhtSchema::SlotRoster {
            owner_slots: 0,
            member_writers: vec![]
        })
        .validate(),
        Err(DhtError::InvalidSchema(_))
    ));

    assert_eq!(
        (DhtSchema::SingleOwner {
            subkey_count: MAX_SCHEMA_SUBKEYS + 1
        })
        .validate(),
        Err(DhtError::SchemaTooLarge {
            total_subkeys: usize::from(MAX_SCHEMA_SUBKEYS) + 1,
            max_subkeys: MAX_SCHEMA_SUBKEYS,
        })
    );

    // u16::MAX + member_writers must not wrap around u16!
    assert_eq!(
        (DhtSchema::SlotRoster {
            owner_slots: u16::MAX,
            member_writers: vec![[0x11; 32]],
        })
        .validate(),
        Err(DhtError::SchemaTooLarge {
            total_subkeys: usize::from(u16::MAX) + 1,
            max_subkeys: MAX_SCHEMA_SUBKEYS,
        })
    );

    let first_writer = [0xAA; 32];
    let second_writer = [0xBB; 32];
    let roster = DhtSchema::SlotRoster {
        owner_slots: 2,
        member_writers: vec![first_writer, second_writer],
    };
    let cbor = roster.to_canonical_cbor().expect("encode cbor");
    let decoded = DhtSchema::from_canonical_cbor(&cbor).expect("decode cbor");
    assert_eq!(decoded, roster);
    assert_eq!(roster.member_subkey_index(&first_writer), Some(2));
    assert_eq!(roster.member_subkey_index(&second_writer), Some(3));
    assert_eq!(roster.member_subkey_index(&[0xCC; 32]), None);

    let mut with_trailing = cbor;
    with_trailing.push(0xFF);
    assert!(matches!(
        DhtSchema::from_canonical_cbor(&with_trailing),
        Err(DhtError::InvalidEncoding(_))
    ));
}

#[test]
fn subkey_seal_open_kdf_and_size_boundaries() {
    let owner_signer = deterministic_signing_key(0x50);
    let owner_pk = owner_signer.verifying_key().to_bytes();
    let slot_signer = deterministic_signing_key(0x51);
    let member_pk = slot_signer.verifying_key().to_bytes();

    let schema = DhtSchema::SlotRoster {
        owner_slots: 1,
        member_writers: vec![member_pk],
    };
    let record_id = OpaqueRecordId::derive(&owner_pk, &schema).expect("record id");
    let secret = RecordSecret::from_bytes([0x77; 32]);

    // Verify per-subkey KDF formula: BLAKE3::derive_key("wbg.v0.dht-subkey", secret || subkey_be)
    let mut kdf_in = Vec::new();
    kdf_in.extend_from_slice(secret.as_bytes());
    kdf_in.extend_from_slice(&1u16.to_be_bytes());
    let expected_kdf = blake3::derive_key("wbg.v0.dht-subkey", &kdf_in);
    assert_eq!(&*derive_subkey_aead_key(&secret, 1), &expected_kdf);
    assert_ne!(
        &*derive_subkey_aead_key(&secret, 0),
        &*derive_subkey_aead_key(&secret, 1)
    );

    let empty_sealed =
        seal_subkey(record_id, &secret, 0, 1, &owner_signer, b"").expect("seal empty subkey");
    assert_eq!(
        open_subkey(&empty_sealed, &secret, (&owner_pk, &schema)).expect("open empty"),
        b""
    );

    let max_plain = vec![0x42u8; MAX_SUBKEY_PLAINTEXT_BYTES];
    let max_sealed = seal_subkey(record_id, &secret, 1, 1, &slot_signer, &max_plain)
        .expect("seal max plaintext");
    assert_eq!(max_sealed.ciphertext.len(), MAX_SUBKEY_CIPHERTEXT_BYTES);
    assert_eq!(
        open_subkey(&max_sealed, &secret, (&owner_pk, &schema)).expect("open max"),
        max_plain
    );

    let oversized = vec![0u8; MAX_SUBKEY_PLAINTEXT_BYTES + 1];
    assert_eq!(
        seal_subkey(record_id, &secret, 0, 2, &owner_signer, &oversized),
        Err(DhtError::PayloadTooLarge {
            size: MAX_SUBKEY_CIPHERTEXT_BYTES + 1,
            max_size: MAX_SUBKEY_CIPHERTEXT_BYTES,
        })
    );

    let cbor_bytes = max_sealed.to_cbor_bytes().expect("signed subkey cbor");
    let from_cbor = SignedSubkey::from_cbor_bytes(&cbor_bytes).expect("decode signed subkey");
    assert_eq!(from_cbor, max_sealed);
    let json_text = serde_json::to_string(&empty_sealed).expect("json encode signed subkey");
    let from_json: SignedSubkey = serde_json::from_str(&json_text).expect("json decode");
    assert_eq!(from_json, empty_sealed);
}

#[test]
fn subkey_adversarial_tamper_and_weak_key_rejection() {
    let owner_signer = deterministic_signing_key(0x54);
    let owner_pk = owner_signer.verifying_key().to_bytes();
    let slot_signer = deterministic_signing_key(0x55);
    let attacker_signer = deterministic_signing_key(0x56);

    let schema = DhtSchema::SlotRoster {
        owner_slots: 1,
        member_writers: vec![slot_signer.verifying_key().to_bytes()],
    };
    let record_id = OpaqueRecordId::derive(&owner_pk, &schema).expect("record id");
    let secret = RecordSecret::from_bytes([0x79; 32]);

    let valid = seal_subkey(
        record_id,
        &secret,
        1,
        7,
        &slot_signer,
        b"classified payload",
    )
    .expect("seal member slot");

    // 1. Tamper ciphertext without re-signing -> InvalidSignature
    let mut bad_ct = valid.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert_eq!(
        open_subkey(&bad_ct, &secret, (&owner_pk, &schema)),
        Err(DhtError::InvalidSignature)
    );

    // 2. Tamper ciphertext AND re-sign with authorized writer -> DecryptionFailed
    let transcript = build_signing_transcript(
        bad_ct.record_id,
        bad_ct.subkey,
        bad_ct.seq,
        &bad_ct.nonce,
        &bad_ct.ciphertext,
    );
    bad_ct.signature = slot_signer.sign(&transcript).to_bytes();
    assert_eq!(
        open_subkey(&bad_ct, &secret, (&owner_pk, &schema)),
        Err(DhtError::DecryptionFailed)
    );

    // 3. Tamper nonce AND re-sign -> DecryptionFailed
    let mut bad_nonce = valid.clone();
    bad_nonce.nonce[23] ^= 0x80;
    let transcript = build_signing_transcript(
        bad_nonce.record_id,
        bad_nonce.subkey,
        bad_nonce.seq,
        &bad_nonce.nonce,
        &bad_nonce.ciphertext,
    );
    bad_nonce.signature = slot_signer.sign(&transcript).to_bytes();
    assert_eq!(
        open_subkey(&bad_nonce, &secret, (&owner_pk, &schema)),
        Err(DhtError::DecryptionFailed)
    );

    // 4. Tamper seq AND re-sign (AAD binds seq!) -> DecryptionFailed
    let mut bad_seq = valid.clone();
    bad_seq.seq = 8;
    let transcript = build_signing_transcript(
        bad_seq.record_id,
        bad_seq.subkey,
        bad_seq.seq,
        &bad_seq.nonce,
        &bad_seq.ciphertext,
    );
    bad_seq.signature = slot_signer.sign(&transcript).to_bytes();
    assert_eq!(
        open_subkey(&bad_seq, &secret, (&owner_pk, &schema)),
        Err(DhtError::DecryptionFailed)
    );

    // 5. Wrong RecordSecret & unauthorized writer
    let wrong_secret = RecordSecret::from_bytes([0x88; 32]);
    assert_eq!(
        open_subkey(&valid, &wrong_secret, (&owner_pk, &schema)),
        Err(DhtError::DecryptionFailed)
    );
    let forged =
        seal_subkey(record_id, &secret, 1, 9, &attacker_signer, b"forged").expect("seal forged");
    assert_eq!(
        open_subkey(&forged, &secret, (&owner_pk, &schema)),
        Err(DhtError::UnauthorizedWriter { subkey: 1 })
    );

    // 6. Weak small-order Ed25519 public key ([1, 0, ..., 0] identity torsion point) MUST fail!
    let mut torsion_pk = [0u8; 32];
    torsion_pk[0] = 1;
    let torsion_schema = DhtSchema::SingleOwner { subkey_count: 1 };
    let torsion_id = OpaqueRecordId::derive(&torsion_pk, &torsion_schema).expect("torsion id");
    let weak_forged = SignedSubkey {
        record_id: torsion_id,
        subkey: 0,
        seq: 1,
        writer_pk: torsion_pk,
        nonce: [0u8; 24],
        ciphertext: vec![0u8; AEAD_TAG_BYTES],
        signature: [0u8; 64],
    };
    assert_eq!(
        verify_subkey_signature(&weak_forged),
        Err(DhtError::InvalidSignature)
    );
}

#[test]
fn cross_subkey_and_cross_record_aad_splice_rejection() {
    let owner_signer = deterministic_signing_key(0x58);
    let owner_pk = owner_signer.verifying_key().to_bytes();
    let schema_a = DhtSchema::SingleOwner { subkey_count: 4 };
    let schema_b = DhtSchema::SingleOwner { subkey_count: 8 };
    let secret = RecordSecret::from_bytes([0x66; 32]);

    let record_a = OpaqueRecordId::derive(&owner_pk, &schema_a).expect("record a");
    let record_b = OpaqueRecordId::derive(&owner_pk, &schema_b).expect("record b");

    let entry_s0 =
        seal_subkey(record_a, &secret, 0, 1, &owner_signer, b"slot0-only").expect("seal s0");

    // Same owner re-signing slot 0 ciphertext as slot 1 must fail AEAD open (subkey KDF + AAD)
    let mut spliced_subkey = entry_s0.clone();
    spliced_subkey.subkey = 1;
    let transcript_subkey = build_signing_transcript(
        spliced_subkey.record_id,
        spliced_subkey.subkey,
        spliced_subkey.seq,
        &spliced_subkey.nonce,
        &spliced_subkey.ciphertext,
    );
    spliced_subkey.signature = owner_signer.sign(&transcript_subkey).to_bytes();
    assert_eq!(
        open_subkey(&spliced_subkey, &secret, (&owner_pk, &schema_a)),
        Err(DhtError::DecryptionFailed)
    );

    // Same owner re-signing Record A ciphertext under Record B's ID must fail AEAD open (record_id AAD)
    let mut spliced_record = entry_s0;
    spliced_record.record_id = record_b;
    let transcript_rec = build_signing_transcript(
        spliced_record.record_id,
        spliced_record.subkey,
        spliced_record.seq,
        &spliced_record.nonce,
        &spliced_record.ciphertext,
    );
    spliced_record.signature = owner_signer.sign(&transcript_rec).to_bytes();
    assert_eq!(
        open_subkey(&spliced_record, &secret, (&owner_pk, &schema_b)),
        Err(DhtError::DecryptionFailed)
    );
}

#[test]
fn zero_knowledge_engine_registration_and_rollback_rejection() {
    let owner_signer = deterministic_signing_key(0x60);
    let owner_pk = owner_signer.verifying_key().to_bytes();
    let schema = DhtSchema::SingleOwner { subkey_count: 2 };
    let secret = RecordSecret::from_bytes([0x99; 32]);
    let record_id = OpaqueRecordId::derive(&owner_pk, &schema).expect("derive id");

    // Blind relay DhtEngine NEVER receives `secret`!
    let relay_dht = DhtEngine::new();
    assert!(!relay_dht.has_record(record_id));

    let canary_plaintext = b"TOP_SECRET_ENDPOINT_MESSAGE_CANARY";
    let slot0_seq5 =
        seal_subkey(record_id, &secret, 0, 5, &owner_signer, canary_plaintext).expect("seal s0");
    assert_eq!(
        relay_dht.put_subkey(slot0_seq5.clone()),
        Err(DhtError::RecordNotFound(record_id))
    );

    let registered_id = relay_dht
        .register_record(owner_pk, schema.clone())
        .expect("register");
    assert_eq!(registered_id, record_id);
    assert!(relay_dht.has_record(record_id));
    assert_eq!(relay_dht.record_count(), 1);
    assert_eq!(
        relay_dht.get_record_descriptor(record_id),
        Some((owner_pk, schema.clone()))
    );

    let alt_schema = DhtSchema::SingleOwner { subkey_count: 3 };
    assert_eq!(
        relay_dht.register_record_with_id(record_id, owner_pk, alt_schema),
        Err(DhtError::DescriptorMismatch { record_id })
    );

    relay_dht
        .put_subkey(slot0_seq5.clone())
        .expect("accept initial seq 5");
    assert_eq!(
        relay_dht
            .register_record(owner_pk, schema.clone())
            .expect("idempotent re-register"),
        record_id
    );
    assert_eq!(relay_dht.get_subkey(record_id, 0), Some(slot0_seq5));

    // Zero-knowledge check: exported snapshot bytes contain zero plaintext canary bytes!
    let snapshot_bytes = relay_dht.export_snapshot().expect("export snapshot");
    assert!(
        !snapshot_bytes
            .windows(canary_plaintext.len())
            .any(|w| w == canary_plaintext)
    );

    // Strict monotonic rollback rejection: seq == 5 AND seq < 5 MUST return RollbackRejected!
    for bad_attempt in [5u64, 4, 1, 0] {
        let candidate = seal_subkey(record_id, &secret, 0, bad_attempt, &owner_signer, b"stale")
            .expect("seal stale");
        assert_eq!(
            relay_dht.put_subkey(candidate),
            Err(DhtError::RollbackRejected {
                current_seq: 5,
                attempted_seq: bad_attempt,
            })
        );
    }

    assert_eq!(
        open_subkey(
            &relay_dht.get_subkey(record_id, 0).expect("s0"),
            &secret,
            (&owner_pk, &schema)
        )
        .expect("open s0"),
        canary_plaintext
    );

    // u64::MAX boundary check: repeating u64::MAX must reject cleanly without overflow
    let max_seq_entry =
        seal_subkey(record_id, &secret, 1, u64::MAX, &owner_signer, b"ceiling").expect("seal max");
    relay_dht
        .put_subkey(max_seq_entry.clone())
        .expect("accept u64::MAX");
    assert_eq!(
        relay_dht.put_subkey(max_seq_entry),
        Err(DhtError::RollbackRejected {
            current_seq: u64::MAX,
            attempted_seq: u64::MAX,
        })
    );
}

#[test]
fn zero_knowledge_engine_slot_isolation_and_delta_queries() {
    let owner_signer = deterministic_signing_key(0x64);
    let owner_pk = owner_signer.verifying_key().to_bytes();
    let first_member_signer = deterministic_signing_key(0x65);
    let second_member_signer = deterministic_signing_key(0x66);
    let outsider_signer = deterministic_signing_key(0x67);

    let schema = DhtSchema::SlotRoster {
        owner_slots: 1,
        member_writers: vec![
            first_member_signer.verifying_key().to_bytes(),
            second_member_signer.verifying_key().to_bytes(),
        ],
    };
    let secret = RecordSecret::from_bytes([0x9A; 32]);
    let relay_dht = DhtEngine::new();
    let record_id = relay_dht.register_record(owner_pk, schema).expect("reg");

    // Owner CANNOT write member slot 1
    let owner_on_slot1 =
        seal_subkey(record_id, &secret, 1, 1, &owner_signer, b"owner overreach").expect("seal");
    assert_eq!(
        relay_dht.put_subkey(owner_on_slot1),
        Err(DhtError::UnauthorizedWriter { subkey: 1 })
    );

    // First member CANNOT write owner slot 0 or second member's slot 2
    let first_on_slot0 =
        seal_subkey(record_id, &secret, 0, 10, &first_member_signer, b"hijack").expect("seal");
    assert_eq!(
        relay_dht.put_subkey(first_on_slot0),
        Err(DhtError::UnauthorizedWriter { subkey: 0 })
    );
    let first_on_slot2 =
        seal_subkey(record_id, &secret, 2, 10, &first_member_signer, b"hijack b").expect("seal");
    assert_eq!(
        relay_dht.put_subkey(first_on_slot2),
        Err(DhtError::UnauthorizedWriter { subkey: 2 })
    );

    // Outsider CANNOT write any slot; out-of-bounds subkey 3 rejected
    let outsider_entry =
        seal_subkey(record_id, &secret, 1, 10, &outsider_signer, b"outsider").expect("seal");
    assert_eq!(
        relay_dht.put_subkey(outsider_entry),
        Err(DhtError::UnauthorizedWriter { subkey: 1 })
    );
    let oob_entry = seal_subkey(record_id, &secret, 3, 1, &owner_signer, b"oob").expect("seal");
    assert_eq!(
        relay_dht.put_subkey(oob_entry),
        Err(DhtError::SubkeyOutOfBounds {
            subkey: 3,
            subkey_count: 3,
        })
    );

    relay_dht
        .put_subkey(seal_subkey(record_id, &secret, 0, 5, &owner_signer, b"s0").expect("s0"))
        .expect("put s0");
    relay_dht
        .put_subkey(seal_subkey(record_id, &secret, 1, 2, &first_member_signer, b"s1").expect("s1"))
        .expect("put s1");
    relay_dht
        .put_subkey(
            seal_subkey(record_id, &secret, 2, 9, &second_member_signer, b"s2").expect("s2"),
        )
        .expect("put s2");
    assert_eq!(relay_dht.get_all_subkeys(record_id).len(), 3);

    let since_4 = relay_dht.get_subkeys_since(record_id, 4);
    assert_eq!(since_4.len(), 2);
    assert_eq!(since_4[0].subkey, 0);
    assert_eq!(since_4[0].seq, 5);
    assert_eq!(since_4[1].subkey, 2);
    assert_eq!(since_4[1].seq, 9);
}

#[tokio::test]
async fn watch_record_broadcast_and_snapshot_sync() {
    let owner_signer = deterministic_signing_key(0x70);
    let owner_pk = owner_signer.verifying_key().to_bytes();
    let schema = DhtSchema::SingleOwner { subkey_count: 4 };
    let secret = RecordSecret::from_bytes([0xAB; 32]);
    let record_id = OpaqueRecordId::derive(&owner_pk, &schema).expect("id");

    let engine = DhtEngine::new();
    // Subscribe BEFORE register_record to prove early watchers wake cleanly!
    let mut rx_early = engine.watch_record(record_id);

    engine.register_record(owner_pk, schema).expect("register");
    let mut rx_late = engine.watch_record(record_id);

    let s0_v1 = seal_subkey(record_id, &secret, 0, 1, &owner_signer, b"v1").expect("seal v1");
    engine.put_subkey(s0_v1).expect("put v1");

    let expected_ev1 = WatchEvent {
        record_id,
        subkey: 0,
        seq: 1,
        writer_pk: owner_pk,
    };
    assert_eq!(rx_early.recv().await.expect("early ev1"), expected_ev1);
    assert_eq!(rx_late.recv().await.expect("late ev1"), expected_ev1);

    // Rejected rollback write MUST NOT emit any WatchEvent
    let s0_dup = seal_subkey(record_id, &secret, 0, 1, &owner_signer, b"dup").expect("seal dup");
    assert!(matches!(
        engine.put_subkey(s0_dup),
        Err(DhtError::RollbackRejected { .. })
    ));
    assert!(rx_early.try_recv().is_err());

    let peer_engine = DhtEngine::new();
    let mut peer_rx = peer_engine.watch_record(record_id);

    let snap1 = engine.export_snapshot().expect("export snap1");
    assert_eq!(peer_engine.import_snapshot(&snap1).expect("import"), 1);
    assert_eq!(peer_rx.recv().await.expect("peer watch ev"), expected_ev1);
    assert_eq!(peer_engine.import_snapshot(&snap1).expect("re-import"), 0);
    assert!(peer_rx.try_recv().is_err());

    let restored = DhtEngine::from_snapshot(&snap1).expect("from_snapshot");
    assert_eq!(restored.get_subkey(record_id, 0).expect("s0").seq, 1);

    let s1_v3 = seal_subkey(record_id, &secret, 1, 3, &owner_signer, b"slot1-v3").expect("seal");
    engine.put_subkey(s1_v3).expect("put s1_v3");
    let mut corrupted_snap = engine.export_snapshot().expect("export snap2");
    let last_idx = corrupted_snap.len() - 3;
    corrupted_snap[last_idx] ^= 0xFF;

    let fresh = DhtEngine::new();
    assert!(fresh.import_snapshot(&corrupted_snap).is_err());
    assert_eq!(fresh.record_count(), 0);
}

#[test]
fn concurrent_multithreaded_monotonic_writes_preserve_highest_seq() {
    let owner_signer = deterministic_signing_key(0x80);
    let owner_pk = owner_signer.verifying_key().to_bytes();
    let schema = DhtSchema::SingleOwner { subkey_count: 2 };
    let secret = RecordSecret::from_bytes([0xCD; 32]);

    let engine = DhtEngine::new();
    let record_id = engine.register_record(owner_pk, schema).expect("register");

    let entries: Vec<SignedSubkey> = (1u64..=32)
        .map(|seq| {
            seal_subkey(
                record_id,
                &secret,
                0,
                seq,
                &owner_signer,
                format!("seq-{seq}").as_bytes(),
            )
            .expect("seal")
        })
        .collect();

    thread::scope(|scope| {
        for chunk in entries.chunks(8) {
            let dht = engine.clone();
            scope.spawn(move || {
                for entry in chunk.iter().rev() {
                    let res = dht.put_subkey(entry.clone());
                    assert!(
                        res.is_ok() || matches!(res, Err(DhtError::RollbackRejected { .. })),
                        "unexpected concurrent put result: {res:?}"
                    );
                }
            });
        }
    });

    let final_entry = engine.get_subkey(record_id, 0).expect("final entry");
    assert_eq!(final_entry.seq, 32);
}

#[tokio::test]
async fn contact_invite_helper_end_to_end_flow() {
    let alice_signer = deterministic_signing_key(0x90);
    let alice_pk = alice_signer.verifying_key().to_bytes();

    let invite = create_contact_invite(alice_pk).expect("create contact invite");
    let relay = DhtEngine::new();
    relay
        .register_record(alice_pk, invite.schema.clone())
        .expect("register invite on relay");
    let mut alice_watch = relay.watch_record(invite.record_id);

    let offer_entry = invite
        .seal_offer(&alice_signer, 1, b"alice-x3dh-bundle-and-private-route")
        .expect("seal alice offer");
    relay.put_subkey(offer_entry).expect("relay stores offer");
    assert_eq!(alice_watch.recv().await.expect("offer watch").subkey, 0);

    let invite_token = invite
        .invitee_capability
        .encode_token()
        .expect("encode invite token");
    let bob_cap = RecordCapability::decode_token(&invite_token).expect("bob decodes token");

    let fetched_offer = relay
        .get_subkey(bob_cap.record_id, INVITE_OFFER_SUBKEY)
        .expect("fetch offer");
    assert_eq!(
        open_invite_offer(&bob_cap, &fetched_offer).expect("bob opens offer"),
        b"alice-x3dh-bundle-and-private-route"
    );

    // Bob CANNOT overwrite Alice's slot 0 offer using the delegated invite writer key!
    assert_eq!(
        bob_cap.seal_delegated_subkey(INVITE_OFFER_SUBKEY, 2, b"overwrite-attempt"),
        Err(DhtError::UnauthorizedWriter { subkey: 0 })
    );

    let response_entry =
        seal_invite_response(&bob_cap, 1, b"bob-x3dh-handshake-and-route").expect("bob seals");
    relay
        .put_subkey(response_entry)
        .expect("relay accepts bob response");

    let resp_event = alice_watch.recv().await.expect("alice wakes on slot 1");
    assert_eq!(resp_event.subkey, INVITE_RESPONSE_SUBKEY);
    let fetched_resp = relay
        .get_subkey(invite.record_id, INVITE_RESPONSE_SUBKEY)
        .expect("fetch resp");
    assert_eq!(
        invite
            .open_response(&fetched_resp)
            .expect("alice opens bob response"),
        b"bob-x3dh-handshake-and-route"
    );
}

#[test]
fn directory_and_space_manifest_helpers_end_to_end_flow() {
    let alice_signer = deterministic_signing_key(0x94);
    let alice_pk = alice_signer.verifying_key().to_bytes();
    let relay = DhtEngine::new();

    // SingleOwner Contact/Prekey Directory flow
    let dir_cap =
        create_contact_directory(alice_pk, DEFAULT_DIRECTORY_SUBKEY_COUNT).expect("dir cap");
    relay
        .register_record(alice_pk, dir_cap.schema.clone())
        .expect("register directory");
    let desc_entry = dir_cap
        .seal_subkey(
            DIRECTORY_DESCRIPTOR_SUBKEY,
            1,
            &alice_signer,
            b"alice-dir-v1",
        )
        .expect("seal dir");
    relay.put_subkey(desc_entry).expect("put dir");
    assert_eq!(
        dir_cap
            .open_subkey(&relay.get_subkey(dir_cap.record_id, 0).expect("get dir"))
            .expect("open dir"),
        b"alice-dir-v1"
    );

    // SlotRoster Space/Channel Manifest flow
    let carol_signer = deterministic_signing_key(0x95);
    let dave_signer = deterministic_signing_key(0x96);
    let carol_pk = carol_signer.verifying_key().to_bytes();
    let dave_pk = dave_signer.verifying_key().to_bytes();

    assert!(matches!(
        space_manifest_schema(0, vec![carol_pk]),
        Err(DhtError::InvalidSchema(_))
    ));

    let space = create_space_manifest(alice_pk, DEFAULT_SPACE_OWNER_SLOTS, vec![carol_pk, dave_pk])
        .expect("create space manifest");
    assert_eq!(space.member_slot(&carol_pk), Some(2));
    assert_eq!(space.member_slot(&dave_pk), Some(3));

    relay
        .register_record(alice_pk, space.schema.clone())
        .expect("register space");
    relay
        .put_subkey(
            space
                .owner_capability
                .seal_subkey(
                    SPACE_METADATA_SUBKEY,
                    1,
                    &alice_signer,
                    b"space:wobbegong:e1",
                )
                .expect("seal space meta"),
        )
        .expect("put meta");
    relay
        .put_subkey(
            space
                .owner_capability
                .seal_subkey(SPACE_EPOCH_BUNDLE_SUBKEY, 1, &alice_signer, b"kem-epoch-1")
                .expect("seal space epoch"),
        )
        .expect("put epoch");

    let carol_cap_token = space
        .member_capability(Some(carol_signer.to_bytes()))
        .encode_token()
        .expect("carol space invite token");
    let carol_cap = RecordCapability::decode_token(&carol_cap_token).expect("decode carol cap");
    let carol_slot = space.member_slot(&carol_pk).expect("carol slot");
    relay
        .put_subkey(
            carol_cap
                .seal_delegated_subkey(carol_slot, 1, b"carol-sender-key-dist")
                .expect("carol seals own slot"),
        )
        .expect("relay accepts carol slot");

    // Carol cannot write Dave's slot (3) or owner epoch slot (1)
    assert_eq!(
        carol_cap.seal_delegated_subkey(3, 1, b"spoof-dave"),
        Err(DhtError::UnauthorizedWriter { subkey: 3 })
    );
    assert_eq!(
        carol_cap.seal_delegated_subkey(SPACE_EPOCH_BUNDLE_SUBKEY, 2, b"spoof-epoch"),
        Err(DhtError::UnauthorizedWriter { subkey: 1 })
    );
}

#[test]
fn first_claimant_handle_directory_pinning_blocks_hijack() {
    let alice_signer = deterministic_signing_key(0xA1);
    let alice_pk = alice_signer.verifying_key().to_bytes();
    let mallory_signer = deterministic_signing_key(0xA2);

    let alice_cap =
        derive_handle_lookup_capability("alice@thedead.dog").expect("derive handle lookup cap");
    let resolver_cap =
        derive_handle_lookup_capability("alice@thedead.dog").expect("resolver derives same cap");
    assert_eq!(alice_cap.record_id, resolver_cap.record_id);
    assert_eq!(alice_cap.owner_pk, resolver_cap.owner_pk);
    assert_eq!(
        alice_cap.schema,
        DhtSchema::FirstClaimant { subkey_count: 1 }
    );
    assert!(matches!(
        derive_handle_lookup_capability(""),
        Err(DhtError::InvalidSchema(_))
    ));

    let relay = DhtEngine::new();
    relay
        .register_record(alice_cap.owner_pk, alice_cap.schema.clone())
        .expect("register handle record");

    // Alice claims slot 0 at seq 1 signed with Alice's real Ed25519 key (not owner_pk!)
    let claim_v1 = alice_cap
        .seal_subkey(HANDLE_DIRECTORY_SUBKEY, 1, &alice_signer, b"alice-card-v1")
        .expect("alice seals v1");
    assert_eq!(claim_v1.writer_pk, alice_pk);
    assert_ne!(claim_v1.writer_pk, alice_cap.owner_pk);
    relay.put_subkey(claim_v1).expect("relay accepts claim v1");

    // Resolver opens slot 0 knowing only "alice@thedead.dog"
    let fetched_v1 = relay
        .get_subkey(resolver_cap.record_id, HANDLE_DIRECTORY_SUBKEY)
        .expect("fetch v1");
    assert_eq!(fetched_v1.writer_pk, alice_pk);
    assert_eq!(
        resolver_cap.open_subkey(&fetched_v1).expect("open v1"),
        b"alice-card-v1"
    );

    // Mallory tries to hijack "alice@thedead.dog" at higher seq 999 -> MUST fail UnauthorizedWriter!
    let hijack = resolver_cap
        .seal_subkey(
            HANDLE_DIRECTORY_SUBKEY,
            999,
            &mallory_signer,
            b"mallory-hijack-card",
        )
        .expect("mallory seals");
    assert_eq!(
        relay.put_subkey(hijack.clone()),
        Err(DhtError::UnauthorizedWriter { subkey: 0 })
    );

    // Mallory also cannot bypass pinning via import_snapshot!
    let evil_engine = DhtEngine::new();
    evil_engine
        .register_record(resolver_cap.owner_pk, resolver_cap.schema.clone())
        .expect("register on evil engine");
    evil_engine.put_subkey(hijack).expect("put on empty evil");
    let evil_snap = evil_engine.export_snapshot().expect("export evil snap");
    assert_eq!(
        relay.import_snapshot(&evil_snap),
        Err(DhtError::UnauthorizedWriter { subkey: 0 })
    );

    // Original claimant Alice CAN update her own card at seq 2
    let claim_v2 = alice_cap
        .seal_subkey(HANDLE_DIRECTORY_SUBKEY, 2, &alice_signer, b"alice-card-v2")
        .expect("alice seals v2");
    relay.put_subkey(claim_v2).expect("relay accepts alice v2");
    assert_eq!(
        resolver_cap
            .open_subkey(&relay.get_subkey(resolver_cap.record_id, 0).expect("get v2"))
            .expect("open v2"),
        b"alice-card-v2"
    );

    // Export + import onto fresh restarted relay preserves FirstClaimant pinning!
    let snap = relay.export_snapshot().expect("export relay snap");
    let restarted = DhtEngine::from_snapshot(&snap).expect("restore relay");
    let hijack_after_restart = resolver_cap
        .seal_subkey(
            HANDLE_DIRECTORY_SUBKEY,
            1000,
            &mallory_signer,
            b"mallory-post-restart",
        )
        .expect("seal post-restart");
    assert_eq!(
        restarted.put_subkey(hijack_after_restart),
        Err(DhtError::UnauthorizedWriter { subkey: 0 })
    );
}
