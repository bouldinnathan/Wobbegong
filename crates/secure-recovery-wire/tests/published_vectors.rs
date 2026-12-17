use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use wobbegong_secure_identity::{
    DeviceCredential, DeviceId, DeviceManifest, DevicePublicKeys, DeviceTransition, IdentityRoot,
    RecoveryAuthority, TransitionAction, verify_device_authorization,
};
use wobbegong_secure_identity_wire::{CanonicalIdentityHistoryV1, encode_identity_history_v1};
use wobbegong_secure_recovery_wire::{
    CanonicalRecoveryOfferV1, CanonicalRecoveryPayloadV1, CanonicalRecoverySelectionV1,
    CanonicalRecoveryTransferChunkV1, DecodeLimits, MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1,
    MAX_RECOVERY_CONTACT_HISTORIES_V1, MAX_RECOVERY_CONVERSATIONS_V1,
    MAX_RECOVERY_PAYLOAD_BYTES_V1, MAX_RECOVERY_PAYLOAD_ITEMS_V1,
    MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1, RECOVERY_CHUNK_AEAD_TAG_BYTES_V1, RecoveryLiveItemV1,
    RecoveryOfferV1, RecoveryPayloadItemV1, RecoveryPayloadV1, RecoverySelectionV1,
    RecoveryTombstoneItemV1, RecoveryTransferChunkHeaderV1, RecoveryTransferChunkV1,
    RecoveryWireError, RecoveryWireErrorCode, chunk_range_v1, decode_canonical_recovery_offer_v1,
    decode_canonical_recovery_payload_v1, decode_canonical_recovery_selection_v1,
    decode_canonical_recovery_transfer_chunk_v1, encode_recovery_offer_v1,
    encode_recovery_payload_v1, encode_recovery_selection_v1, encode_recovery_transfer_chunk_v1,
    recovery_chunk_count_v1, recovery_claim_v1, recovery_hpke_aad_v1, recovery_hpke_info_v1,
    recovery_offer_authorization_statement_v1, recovery_payload_authorization_statement_v1,
};

const CREDENTIAL_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-credential\0";
const GENESIS_DOMAIN: &[u8] = b"wobbegong.secure-v1.identity-genesis\0";
const TRANSITION_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-transition\0";
const TARGET_STORE_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-target-store\0";
const DM_AUTHORIZATION_DOMAIN: &[u8] = b"wobbegong.secure-v1.dm-text-authorization\0";
const POSITIVE_VECTORS: &str =
    include_str!("../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
const NEGATIVE_VECTORS: &str =
    include_str!("../../../docs/schemas/secure-v1/vectors/negative-v1.txt");

fn signing(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    signing(seed).verifying_key().to_bytes()
}

fn append_keys(bytes: &mut Vec<u8>, keys: &DevicePublicKeys) {
    bytes.extend_from_slice(&keys.authorization_ed25519());
    bytes.extend_from_slice(&keys.olm_curve25519());
    bytes.extend_from_slice(&keys.olm_ed25519());
    bytes.extend_from_slice(&keys.mls_ed25519());
    bytes.extend_from_slice(&keys.route_prekey_x25519());
}

fn append_credential(bytes: &mut Vec<u8>, credential: &DeviceCredential) {
    bytes.extend_from_slice(&credential.device_id().to_bytes());
    append_keys(bytes, credential.keys());
    bytes.extend_from_slice(&credential.proof_of_possession());
}

fn credential_statement(device_id: DeviceId, keys: &DevicePublicKeys) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(CREDENTIAL_DOMAIN);
    bytes.extend_from_slice(&device_id.to_bytes());
    append_keys(&mut bytes, keys);
    bytes
}

fn credential(device: u8, authorization_seed: u8) -> DeviceCredential {
    let device_id = DeviceId::from_bytes([device; 32]);
    let keys = DevicePublicKeys::from_bytes(
        public(authorization_seed),
        [authorization_seed.wrapping_add(1); 32],
        public(authorization_seed.wrapping_add(2)),
        public(authorization_seed.wrapping_add(3)),
        [authorization_seed.wrapping_add(4); 32],
    )
    .expect("fixture role keys");
    let proof = signing(authorization_seed)
        .sign(&credential_statement(device_id, &keys))
        .to_bytes();
    DeviceCredential::from_signed_parts(device_id, keys, proof).expect("fixture credential")
}

fn genesis_statement(recovery: RecoveryAuthority, first: &DeviceCredential) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(GENESIS_DOMAIN);
    bytes.extend_from_slice(&recovery.to_bytes());
    append_credential(&mut bytes, first);
    bytes.push(1);
    bytes
}

fn genesis(root_seed: u8, recovery_seed: u8, device: u8, authorization_seed: u8) -> DeviceManifest {
    let first = credential(device, authorization_seed);
    let root = IdentityRoot::from_bytes(public(root_seed)).expect("fixture root");
    let recovery = RecoveryAuthority::from_bytes(public(recovery_seed)).expect("fixture recovery");
    let signature = signing(root_seed)
        .sign(&genesis_statement(recovery, &first))
        .to_bytes();
    DeviceManifest::from_genesis_parts(root, recovery, first, signature).expect("fixture genesis")
}

fn append_transition_action(bytes: &mut Vec<u8>, action: &TransitionAction) {
    match action {
        TransitionAction::Enroll(credential) => {
            bytes.push(1);
            append_credential(bytes, credential);
        }
        TransitionAction::Revoke(device_id) => {
            bytes.push(2);
            bytes.extend_from_slice(&device_id.to_bytes());
        }
        TransitionAction::SetRecoveryCapable { device_id, capable } => {
            bytes.push(3);
            bytes.extend_from_slice(&device_id.to_bytes());
            bytes.push(u8::from(*capable));
        }
    }
}

fn enrollment_transition(
    manifest: &DeviceManifest,
    recovery_seed: u8,
    authorizer: DeviceId,
    pending: DeviceCredential,
) -> DeviceTransition {
    let generation = manifest.generation().checked_add(1).expect("fixture bound");
    let predecessor = manifest.manifest_hash();
    let action = TransitionAction::Enroll(Box::new(pending));
    let mut statement = Vec::new();
    statement.extend_from_slice(TRANSITION_DOMAIN);
    statement.extend_from_slice(&manifest.identity_root().to_bytes());
    statement.extend_from_slice(&generation.to_be_bytes());
    statement.extend_from_slice(&predecessor.to_bytes());
    statement.extend_from_slice(&authorizer.to_bytes());
    append_transition_action(&mut statement, &action);
    let signature = signing(recovery_seed).sign(&statement).to_bytes();
    DeviceTransition::from_signed_parts(
        manifest.identity_root(),
        generation,
        predecessor,
        authorizer,
        action,
        signature,
    )
}

fn canonical_offer_with_store(store: [u8; 32]) -> CanonicalRecoveryOfferV1 {
    let pending = credential(8, 30);
    let statement =
        recovery_offer_authorization_statement_v1(&pending, [31; 32], [32; 32], store, 500)
            .expect("offer statement");
    let signature = signing(30).sign(&statement).to_bytes();
    let offer =
        RecoveryOfferV1::from_signed_parts(pending, [31; 32], [32; 32], store, 500, signature)
            .expect("offer verifies");
    encode_recovery_offer_v1(&offer).expect("offer encodes")
}

fn target_store_material() -> ([u8; 16], Vec<u8>, [u8; 32]) {
    let writer_epoch = [0x02; 16];
    let mut preimage = Vec::with_capacity(122);
    preimage.extend_from_slice(TARGET_STORE_DOMAIN);
    preimage.extend_from_slice(&writer_epoch);
    preimage.extend_from_slice(&[0x1f; 32]);
    preimage.extend_from_slice(&[0x20; 32]);
    assert_eq!(preimage.len(), 122);
    let commitment = Sha256::digest(&preimage).into();
    (writer_epoch, preimage, commitment)
}

fn canonical_offer() -> CanonicalRecoveryOfferV1 {
    canonical_offer_with_store(target_store_material().2)
}

fn successor_history() -> CanonicalIdentityHistoryV1 {
    let source = genesis(1, 2, 7, 20);
    let transition =
        enrollment_transition(&source, 2, DeviceId::from_bytes([7; 32]), credential(8, 30));
    encode_identity_history_v1(&source, &[transition]).expect("successor history")
}

fn contact_history(
    root_seed: u8,
    recovery_seed: u8,
    device: u8,
    authorization_seed: u8,
) -> CanonicalIdentityHistoryV1 {
    encode_identity_history_v1(
        &genesis(root_seed, recovery_seed, device, authorization_seed),
        &[],
    )
    .expect("contact history")
}

fn selection(offer: &CanonicalRecoveryOfferV1) -> CanonicalRecoverySelectionV1 {
    let semantic = RecoverySelectionV1::new(
        recovery_claim_v1(offer).expect("claim"),
        vec![[9; 32]],
        10,
        20,
    )
    .expect("selection");
    encode_recovery_selection_v1(&semantic).expect("selection encodes")
}

fn selected_items(contact_root: IdentityRoot) -> Vec<RecoveryPayloadItemV1> {
    let canonical_dm = expand_record(POSITIVE_VECTORS, "DM-TEXT-POSITIVE-001", "segments");
    vec![
        RecoveryPayloadItemV1::Live(
            RecoveryLiveItemV1::new(
                [10; 32],
                11,
                [9; 32],
                [12; 32],
                canonical_dm,
                Some([13; 32]),
            )
            .expect("live item"),
        ),
        RecoveryPayloadItemV1::Tombstone(
            RecoveryTombstoneItemV1::new(
                [14; 32],
                12,
                [9; 32],
                [15; 32],
                contact_root,
                [16; 32],
                [17; 32],
                None,
            )
            .expect("tombstone"),
        ),
    ]
}

fn canonical_payload(
    offer: &CanonicalRecoveryOfferV1,
) -> (
    CanonicalRecoveryPayloadV1,
    CanonicalRecoverySelectionV1,
    CanonicalIdentityHistoryV1,
    Vec<CanonicalIdentityHistoryV1>,
) {
    let selection = selection(offer);
    let successor = successor_history();
    let contacts = vec![contact_history(3, 4, 9, 40)];
    let items = selected_items(contacts[0].current_manifest().identity_root());
    let authorizer = DeviceId::from_bytes([7; 32]);
    let statement = recovery_payload_authorization_statement_v1(
        offer, &selection, &successor, &contacts, authorizer, &items,
    )
    .expect("payload statement");
    let signature = signing(20).sign(&statement).to_bytes();
    let payload = RecoveryPayloadV1::from_signed_parts(
        offer,
        selection.clone(),
        successor.clone(),
        contacts.clone(),
        authorizer,
        items,
        signature,
    )
    .expect("payload verifies");
    (
        encode_recovery_payload_v1(offer, &payload).expect("payload encodes"),
        selection,
        successor,
        contacts,
    )
}

#[allow(clippy::needless_pass_by_value)]
fn code<T>(result: Result<T, RecoveryWireError>) -> RecoveryWireErrorCode {
    match result {
        Ok(_) => panic!("expected bounded recovery-wire error"),
        Err(error) => error.code(),
    }
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("fixture contains exact byte sequence")
}

fn record_field<'a>(source: &'a str, vector: &str, field: &str) -> &'a str {
    let marker = format!("vector={vector}");
    let prefix = format!("{field}=");
    let mut found = false;
    for line in source.lines() {
        if line == marker {
            found = true;
            continue;
        }
        if found {
            if line.is_empty() {
                break;
            }
            if let Some(value) = line.strip_prefix(&prefix) {
                return value;
            }
        }
    }
    panic!("missing published recovery vector field {vector}/{field}");
}

fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0, "hex contains complete octets");
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]))
        .collect()
}

fn hex_nibble(value: u8) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        _ => panic!("published recovery vectors use lowercase hexadecimal"),
    }
}

fn split_segments(value: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut depth = 0_u8;
    let mut start = 0;
    for (index, character) in value.char_indices() {
        match character {
            '(' => depth = depth.checked_add(1).expect("bounded segment depth"),
            ')' => depth = depth.checked_sub(1).expect("balanced segment syntax"),
            ',' if depth == 0 => {
                result.push(value[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    assert_eq!(depth, 0, "balanced segment syntax");
    result.push(value[start..].trim());
    result
}

fn expand_segments(value: &str) -> Vec<u8> {
    let mut result = Vec::new();
    for segment in split_segments(value) {
        if let Some(hex) = segment
            .strip_prefix("HEX(")
            .and_then(|value| value.strip_suffix(')'))
        {
            result.extend_from_slice(&decode_hex(hex));
        } else if let Some(repeat) = segment
            .strip_prefix("REPEAT(")
            .and_then(|value| value.strip_suffix(')'))
        {
            let (octet, count) = repeat.split_once(',').expect("repeat shape");
            let octet = decode_hex(octet);
            assert_eq!(octet.len(), 1, "repeat requires one octet");
            let count: usize = count.parse().expect("decimal repeat count");
            assert!(
                count <= MAX_RECOVERY_PAYLOAD_BYTES_V1,
                "bounded vector expansion"
            );
            result.extend(std::iter::repeat_n(octet[0], count));
        } else {
            panic!("unsupported recovery vector segment");
        }
        assert!(
            result.len() <= MAX_RECOVERY_PAYLOAD_BYTES_V1,
            "bounded vector expansion"
        );
    }
    result
}

fn expand_record(source: &str, vector: &str, field: &str) -> Vec<u8> {
    expand_segments(record_field(source, vector, field))
}

fn replace_dm_field(bytes: &mut [u8], expected: &[u8; 32], replacement: [u8; 32]) {
    let start = find_bytes(bytes, expected);
    bytes[start..start + 32].copy_from_slice(&replacement);
}

fn dm_text_with(
    author_identity: [u8; 32],
    conversation_id: [u8; 32],
    event_id: [u8; 32],
) -> Vec<u8> {
    let mut bytes = expand_record(POSITIVE_VECTORS, "DM-TEXT-POSITIVE-001", "segments");
    replace_dm_field(&mut bytes, &[12; 32], event_id);
    replace_dm_field(&mut bytes, &public(1), author_identity);
    replace_dm_field(&mut bytes, &[9; 32], conversation_id);
    bytes
}

fn dm_text_with_body(body: &[u8]) -> Vec<u8> {
    let mut bytes = expand_record(POSITIVE_VECTORS, "DM-TEXT-POSITIVE-001", "segments");
    let field = find_bytes(&bytes, &[0x07, 0x62, b'h', b'i', 0x08]);
    let mut replacement = Vec::with_capacity(body.len() + 4);
    replacement.push(0x07);
    match body.len() {
        length @ 0..=23 => replacement.push(0x60 | u8::try_from(length).expect("short text")),
        length @ 24..=0xff => {
            replacement.extend_from_slice(&[0x78, u8::try_from(length).expect("u8 text")]);
        }
        length @ 0x100..=0xffff => {
            replacement.push(0x79);
            replacement.extend_from_slice(&u16::try_from(length).expect("u16 text").to_be_bytes());
        }
        _ => panic!("test helper only constructs bounded schema-10 text"),
    }
    replacement.extend_from_slice(body);
    replacement.push(0x08);
    bytes.splice(field..field + 5, replacement);
    bytes
}

fn live_item(
    target_handle: [u8; 32],
    event_id: [u8; 32],
    author_identity: [u8; 32],
    owned: bool,
) -> RecoveryPayloadItemV1 {
    RecoveryPayloadItemV1::Live(
        RecoveryLiveItemV1::new(
            target_handle,
            11,
            [9; 32],
            event_id,
            dm_text_with(author_identity, [9; 32], event_id),
            owned.then_some([0x7d; 32]),
        )
        .expect("structurally valid live fixture"),
    )
}

fn tombstone_item(
    target_handle: [u8; 32],
    target_event_id: [u8; 32],
    delete_event_id: [u8; 32],
    author_identity: [u8; 32],
    owned: bool,
) -> RecoveryPayloadItemV1 {
    RecoveryPayloadItemV1::Tombstone(
        RecoveryTombstoneItemV1::new(
            target_handle,
            11,
            [9; 32],
            target_event_id,
            IdentityRoot::from_bytes(author_identity).expect("valid author root"),
            delete_event_id,
            [0x7e; 32],
            owned.then_some([0x7f; 32]),
        )
        .expect("structurally valid tombstone fixture"),
    )
}

struct PublishedFixture {
    offer: CanonicalRecoveryOfferV1,
    selection: CanonicalRecoverySelectionV1,
    payload: CanonicalRecoveryPayloadV1,
    chunk: CanonicalRecoveryTransferChunkV1,
    offer_statement: Vec<u8>,
    payload_statement: Vec<u8>,
    payload_digest: [u8; 32],
    hpke_info: Vec<u8>,
    hpke_aad: Vec<u8>,
}

fn published_fixture() -> PublishedFixture {
    let offer = canonical_offer();
    let (payload, selection, _, _) = canonical_payload(&offer);
    let offer_statement = recovery_offer_authorization_statement_v1(
        offer.offer().pending_credential(),
        offer.offer().recipient_x25519(),
        offer.offer().challenge(),
        offer.offer().target_store_commitment(),
        offer.offer().expiry(),
    )
    .expect("offer statement");
    let payload_statement = recovery_payload_authorization_statement_v1(
        &offer,
        payload.payload().selection(),
        payload.payload().successor_identity_history(),
        payload.payload().contact_histories(),
        payload.payload().source_authorizing_device(),
        payload.payload().items(),
    )
    .expect("payload statement");
    let payload_digest: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
    let payload_len = u32::try_from(payload.as_bytes().len()).expect("payload length");
    let header = RecoveryTransferChunkHeaderV1::new(&offer, 0, 1, payload_len, payload_digest)
        .expect("header");
    let hpke_info = recovery_hpke_info_v1(&header);
    let hpke_aad = recovery_hpke_aad_v1(&header);
    let range = chunk_range_v1(payload_len, 0, 1).expect("range");
    let chunk = RecoveryTransferChunkV1::new(
        header,
        [34; 32],
        vec![0x55; range.len() + RECOVERY_CHUNK_AEAD_TAG_BYTES_V1],
    )
    .expect("chunk");
    let chunk = encode_recovery_transfer_chunk_v1(&offer, &chunk).expect("chunk encodes");
    PublishedFixture {
        offer,
        selection,
        payload,
        chunk,
        offer_statement,
        payload_statement,
        payload_digest,
        hpke_info,
        hpke_aad,
    }
}

fn assert_fixture_digests(fixture: &PublishedFixture) {
    let payload_len = u32::try_from(fixture.payload.as_bytes().len()).expect("payload length");
    assert_eq!(fixture.offer.as_bytes().len(), 467);
    assert_eq!(
        lower_hex(&<[u8; 32]>::from(Sha256::digest(fixture.offer.as_bytes()))),
        "7d61eb3260517c375498dad512c26094c2f3aa619366b66fccc5959f8a8bbdfd"
    );
    assert_eq!(
        lower_hex(&<[u8; 32]>::from(Sha256::digest(&fixture.offer_statement))),
        "3a9ac0014ae775c47bd7c9fec248861522d0cd70dbcbb374edd074296ffaf503"
    );
    assert_eq!(
        lower_hex(&recovery_claim_v1(&fixture.offer).expect("claim")),
        "7e64a6de438cc383b157fa45f9a2ce540a0b7301ce9145cd49d01bf82c0cfed9"
    );
    assert_eq!(fixture.selection.as_bytes().len(), 80);
    assert_eq!(
        lower_hex(fixture.selection.as_bytes()),
        "a6001401050258207e64a6de438cc383b157fa45f9a2ce540a0b7301ce9145cd49d01bf82c0cfed9038158200909090909090909090909090909090909090909090909090909090909090909040a0514"
    );
    assert_eq!(payload_len, 2_231);
    assert_eq!(
        lower_hex(&fixture.payload_digest),
        "9e75aaa22f9a01f689f87fe72e484a1f0e1f7f2168a9022d851ffe987050470a"
    );
    assert_eq!(
        lower_hex(&<[u8; 32]>::from(Sha256::digest(
            &fixture.payload_statement
        ))),
        "f25eb24c86d3372273ff60e8b0a9761ba96ac58292832dddb5f8a857cd84eccd"
    );
    assert_eq!(
        lower_hex(&<[u8; 32]>::from(Sha256::digest(&fixture.hpke_info))),
        "aa8d4bbd6d7ee36578efba0657c990c1e5f3e9737e5a0949943b56187ba2276a"
    );
    assert_eq!(
        lower_hex(&<[u8; 32]>::from(Sha256::digest(&fixture.hpke_aad))),
        "12a0977bd234e97570724d8cf7e0711429275493d68167b20233dd53606b8833"
    );
}

fn assert_target_store_record() {
    let (writer_epoch, target_store_preimage, target_store_commitment) = target_store_material();
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-OFFER-POSITIVE-001",
            "target_store_writer_epoch",
        ),
        writer_epoch
    );
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-OFFER-POSITIVE-001",
            "target_store_commitment_preimage",
        ),
        target_store_preimage
    );
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-OFFER-POSITIVE-001",
            "target_store_commitment_sha256",
        ),
        target_store_commitment
    );
}

fn assert_positive_records(fixture: &PublishedFixture) {
    assert_eq!(
        expand_record(POSITIVE_VECTORS, "RECOVERY-OFFER-POSITIVE-001", "segments",),
        fixture.offer.as_bytes()
    );
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-OFFER-POSITIVE-001",
            "signature_preimage",
        ),
        fixture.offer_statement
    );
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-OFFER-POSITIVE-001",
            "recovery_claim",
        ),
        recovery_claim_v1(&fixture.offer).expect("claim")
    );
    assert_target_store_record();
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-SELECTION-POSITIVE-001",
            "segments",
        ),
        fixture.selection.as_bytes()
    );
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-PAYLOAD-POSITIVE-001",
            "segments",
        ),
        fixture.payload.as_bytes()
    );
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-PAYLOAD-POSITIVE-001",
            "signature_preimage",
        ),
        fixture.payload_statement
    );
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-PAYLOAD-POSITIVE-001",
            "payload_sha256",
        ),
        fixture.payload_digest
    );
    let published_chunk = expand_record(
        POSITIVE_VECTORS,
        "RECOVERY-TRANSFER-CHUNK-POSITIVE-001",
        "segments",
    );
    assert_eq!(
        published_chunk.len(),
        fixture.chunk.as_bytes().len(),
        "published chunk length"
    );
    assert_eq!(published_chunk, fixture.chunk.as_bytes());
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-TRANSFER-CHUNK-POSITIVE-001",
            "hpke_info",
        ),
        fixture.hpke_info
    );
    assert_eq!(
        expand_record(
            POSITIVE_VECTORS,
            "RECOVERY-TRANSFER-CHUNK-POSITIVE-001",
            "hpke_aad",
        ),
        fixture.hpke_aad
    );
}

fn assert_negative_records() {
    let nonminimal_offer = expand_record(
        NEGATIVE_VECTORS,
        "RECOVERY-OFFER-NONMINIMAL-SCHEMA-001",
        "segments",
    );
    assert_eq!(
        record_field(
            NEGATIVE_VECTORS,
            "RECOVERY-OFFER-NONMINIMAL-SCHEMA-001",
            "expect",
        ),
        "reject:E_NONCANONICAL"
    );
    assert_eq!(
        code(decode_canonical_recovery_offer_v1(
            &nonminimal_offer,
            DecodeLimits::default(),
        )),
        RecoveryWireErrorCode::NonCanonical
    );
    let reordered_selection = expand_record(
        NEGATIVE_VECTORS,
        "RECOVERY-SELECTION-REORDERED-001",
        "segments",
    );
    assert_eq!(
        record_field(
            NEGATIVE_VECTORS,
            "RECOVERY-SELECTION-REORDERED-001",
            "expect",
        ),
        "reject:E_NONCANONICAL"
    );
    assert_eq!(
        code(decode_canonical_recovery_selection_v1(
            &reordered_selection,
            DecodeLimits::default(),
        )),
        RecoveryWireErrorCode::NonCanonical
    );
}

#[test]
fn published_vectors_match_crypto_valid_deterministic_fixtures() {
    let fixture = published_fixture();
    assert_fixture_digests(&fixture);
    assert_positive_records(&fixture);
    assert_negative_records();
}

#[test]
fn target_store_commitment_and_offer_are_deterministic() {
    let (writer_epoch, preimage, commitment) = target_store_material();
    assert_eq!(writer_epoch, [0x02; 16]);
    assert_eq!(preimage.len(), 122);
    assert!(preimage.starts_with(TARGET_STORE_DOMAIN));
    assert_eq!(
        lower_hex(&commitment),
        "cb4f0d47b6a13121bf158ff343b362a2e3bc7782139f7d090b8e60c5a39e5db8"
    );
    let offer = canonical_offer();
    assert_eq!(offer.offer().target_store_commitment(), commitment);
    assert_eq!(
        lower_hex(&offer.offer().pending_device_signature()),
        "c0a29affad6d65de784f80482649d6854621f108f08f5b83ba77fe30073910699641c04cd7a2dbaafabaf77214c98634aba6ee53088b607a35c3c78867600b01"
    );
    assert_eq!(
        lower_hex(&recovery_claim_v1(&offer).expect("claim")),
        "7e64a6de438cc383b157fa45f9a2ce540a0b7301ce9145cd49d01bf82c0cfed9"
    );
}

#[test]
fn published_dm_text_is_structurally_bound_and_cryptographically_valid() {
    let canonical_dm = expand_record(POSITIVE_VECTORS, "DM-TEXT-POSITIVE-001", "segments");
    let signature_preimage = expand_record(
        POSITIVE_VECTORS,
        "DM-TEXT-POSITIVE-001",
        "signature_preimage",
    );
    assert_eq!(canonical_dm.len(), 218);
    let signature_field = find_bytes(&canonical_dm, &[0x08, 0x58, 0x40]);
    assert_eq!(signature_field + 67, canonical_dm.len());
    let signature: [u8; 64] = canonical_dm[signature_field + 3..]
        .try_into()
        .expect("published signature");
    let mut unsigned_map = canonical_dm[..signature_field].to_vec();
    unsigned_map[0] = 0xa8;
    let mut reconstructed_preimage = Vec::with_capacity(DM_AUTHORIZATION_DOMAIN.len() + 151);
    reconstructed_preimage.extend_from_slice(DM_AUTHORIZATION_DOMAIN);
    reconstructed_preimage.extend_from_slice(&unsigned_map);
    assert_eq!(signature_preimage, reconstructed_preimage);
    let successor = successor_history();
    let source_manifest = successor.genesis_manifest();
    assert_eq!(
        source_manifest.identity_root().to_bytes(),
        public(1),
        "published DM author is the recovering source identity"
    );
    verify_device_authorization(
        source_manifest,
        DeviceId::from_bytes([7; 32]),
        &reconstructed_preimage,
        signature,
    )
    .expect("published DM signature verifies at its declared generation");
    RecoveryLiveItemV1::new(
        [10; 32],
        11,
        [9; 32],
        [12; 32],
        canonical_dm,
        Some([13; 32]),
    )
    .expect("published DM is accepted structurally");
}

#[test]
fn nested_dm_text_rejects_malformed_noncanonical_and_mismatched_fields() {
    let rejected = |canonical_dm_bytes: Vec<u8>, conversation_id, event_id| {
        code(RecoveryLiveItemV1::new(
            [10; 32],
            11,
            conversation_id,
            event_id,
            canonical_dm_bytes,
            Some([13; 32]),
        ))
    };
    let published = expand_record(POSITIVE_VECTORS, "DM-TEXT-POSITIVE-001", "segments");

    let mut nonminimal_schema = published.clone();
    nonminimal_schema.splice(2..3, [0x18, 0x0a]);
    assert_eq!(
        rejected(nonminimal_schema, [9; 32], [12; 32]),
        RecoveryWireErrorCode::NonCanonical
    );

    let mut duplicate_key = published.clone();
    let signature_field = find_bytes(&duplicate_key, &[0x08, 0x58, 0x40]);
    duplicate_key[signature_field] = 7;
    assert_eq!(
        rejected(duplicate_key, [9; 32], [12; 32]),
        RecoveryWireErrorCode::UnexpectedKey
    );

    let mut trailing = published.clone();
    trailing.push(0);
    assert_eq!(
        rejected(trailing, [9; 32], [12; 32]),
        RecoveryWireErrorCode::TrailingBytes
    );

    let mut wrong_schema = published.clone();
    wrong_schema[2] = 11;
    assert_eq!(
        rejected(wrong_schema, [9; 32], [12; 32]),
        RecoveryWireErrorCode::UnsupportedSchema
    );
    let mut wrong_profile = published.clone();
    wrong_profile[4] = 3;
    assert_eq!(
        rejected(wrong_profile, [9; 32], [12; 32]),
        RecoveryWireErrorCode::UnsupportedProfile
    );

    let mut zero_generation = published.clone();
    let generation_field = find_bytes(&zero_generation, &[0x06, 0x01, 0x07]);
    zero_generation[generation_field + 1] = 0;
    assert_eq!(
        rejected(zero_generation, [9; 32], [12; 32]),
        RecoveryWireErrorCode::ZeroValue
    );

    let mut short_event = published.clone();
    let event_field = find_bytes(&short_event, &[0x02, 0x58, 0x20]);
    short_event[event_field + 2] = 0x1f;
    short_event.remove(event_field + 3 + 31);
    assert_eq!(
        rejected(short_event, [9; 32], [12; 32]),
        RecoveryWireErrorCode::FieldLimit
    );

    let mut short_signature = published.clone();
    let signature_field = find_bytes(&short_signature, &[0x08, 0x58, 0x40]);
    short_signature[signature_field + 2] = 0x3f;
    short_signature.pop();
    assert_eq!(
        rejected(short_signature, [9; 32], [12; 32]),
        RecoveryWireErrorCode::FieldLimit
    );

    assert_eq!(
        rejected(dm_text_with_body(&[]), [9; 32], [12; 32]),
        RecoveryWireErrorCode::FieldLimit
    );
    assert_eq!(
        rejected(dm_text_with_body(&[0xff]), [9; 32], [12; 32]),
        RecoveryWireErrorCode::FieldLimit
    );
    RecoveryLiveItemV1::new(
        [10; 32],
        11,
        [9; 32],
        [12; 32],
        dm_text_with_body(&vec![b'x'; 8_192]),
        Some([13; 32]),
    )
    .expect("maximum UTF-8 body is accepted");
    assert_eq!(
        rejected(dm_text_with_body(&vec![b'x'; 8_193]), [9; 32], [12; 32]),
        RecoveryWireErrorCode::FieldLimit
    );

    assert_eq!(
        rejected(published.clone(), [8; 32], [12; 32]),
        RecoveryWireErrorCode::SelectionMismatch
    );
    assert_eq!(
        rejected(published, [9; 32], [13; 32]),
        RecoveryWireErrorCode::SelectionMismatch
    );
}

#[test]
fn deterministic_offer_selection_payload_and_chunk_round_trip() {
    let offer = canonical_offer_with_store([33; 32]);
    assert!(offer.as_bytes().len() <= 512);
    assert_eq!(
        decode_canonical_recovery_offer_v1(offer.as_bytes(), DecodeLimits::default())
            .expect("offer decodes"),
        offer
    );

    let (payload, selection, _, _) = canonical_payload(&offer);
    assert_eq!(
        decode_canonical_recovery_selection_v1(selection.as_bytes(), DecodeLimits::default())
            .expect("selection decodes"),
        selection
    );
    assert_eq!(
        decode_canonical_recovery_payload_v1(payload.as_bytes(), &offer, DecodeLimits::default(),)
            .expect("payload decodes"),
        payload
    );

    let payload_len = u32::try_from(payload.as_bytes().len()).expect("bounded payload");
    let digest: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
    let header = RecoveryTransferChunkHeaderV1::new(&offer, 0, 1, payload_len, digest)
        .expect("one chunk fixture");
    let range = chunk_range_v1(payload_len, 0, 1).expect("chunk range");
    let chunk = RecoveryTransferChunkV1::new(
        header,
        [34; 32],
        vec![0x55; range.len() + RECOVERY_CHUNK_AEAD_TAG_BYTES_V1],
    )
    .expect("chunk");
    let canonical = encode_recovery_transfer_chunk_v1(&offer, &chunk).expect("chunk encodes");
    assert_eq!(
        decode_canonical_recovery_transfer_chunk_v1(
            canonical.as_bytes(),
            &offer,
            DecodeLimits::default(),
        )
        .expect("chunk decodes"),
        canonical
    );
}

#[test]
fn exact_authorization_and_hpke_domains_are_version_bound() {
    let offer = canonical_offer_with_store([33; 32]);
    let offer_statement = recovery_offer_authorization_statement_v1(
        offer.offer().pending_credential(),
        offer.offer().recipient_x25519(),
        offer.offer().challenge(),
        offer.offer().target_store_commitment(),
        offer.offer().expiry(),
    )
    .expect("statement");
    assert!(offer_statement.starts_with(b"wobbegong.secure-v1.recovery-offer\0\0\x13\0\x05"));

    let header = RecoveryTransferChunkHeaderV1::new(&offer, 0, 1, 1, [44; 32]).expect("header");
    let info = recovery_hpke_info_v1(&header);
    let aad = recovery_hpke_aad_v1(&header);
    assert!(info.starts_with(
        b"wobbegong.secure-v1.recovery-hpke-info\0\0\x15\0\x05\0\x20\0\x01\0\x01\x01"
    ));
    assert!(aad.starts_with(b"wobbegong.secure-v1.recovery-hpke-aad\0\0\x15\0\x05"));
    assert!(info.windows(32).any(|window| window == [33; 32]));
    assert!(aad.windows(32).any(|window| window == [33; 32]));
}

#[test]
fn offer_signature_and_target_store_binding_fail_closed() {
    let pending = credential(8, 30);
    let statement =
        recovery_offer_authorization_statement_v1(&pending, [31; 32], [32; 32], [33; 32], 500)
            .expect("statement");
    let signature = signing(30).sign(&statement).to_bytes();
    assert_eq!(
        code(RecoveryOfferV1::from_signed_parts(
            pending.clone(),
            [31; 32],
            [32; 32],
            [34; 32],
            500,
            signature,
        )),
        RecoveryWireErrorCode::SignatureRejected
    );
    assert_eq!(
        code(RecoveryOfferV1::from_signed_parts(
            pending, [0; 32], [32; 32], [33; 32], 500, [1; 64],
        )),
        RecoveryWireErrorCode::ZeroValue
    );
}

#[test]
fn selection_is_sorted_unique_nonzero_and_inclusive() {
    let offer = canonical_offer_with_store([33; 32]);
    let claim = recovery_claim_v1(&offer).expect("claim");
    let selection = RecoverySelectionV1::new(claim, vec![[2; 32], [1; 32]], 1, 1)
        .expect("constructor canonicalizes order");
    assert_eq!(selection.conversations(), &[[1; 32], [2; 32]]);
    assert_eq!(
        code(RecoverySelectionV1::new(
            claim,
            vec![[1; 32], [1; 32]],
            1,
            1,
        )),
        RecoveryWireErrorCode::DuplicateValue
    );
    assert_eq!(
        code(RecoverySelectionV1::new(claim, vec![[0; 32]], 1, 1)),
        RecoveryWireErrorCode::ZeroValue
    );
    assert_eq!(
        code(RecoverySelectionV1::new(claim, vec![[1; 32]], 2, 1)),
        RecoveryWireErrorCode::RangeInvalid
    );
    assert_eq!(
        code(RecoverySelectionV1::new(
            claim,
            vec![[1; 32]; MAX_RECOVERY_CONVERSATIONS_V1 + 1],
            1,
            1,
        )),
        RecoveryWireErrorCode::ConversationLimit
    );
}

#[test]
fn deterministic_chunk_ranges_cover_the_complete_payload_once() {
    assert_eq!(recovery_chunk_count_v1(1).expect("one byte"), 1);
    assert_eq!(
        recovery_chunk_count_v1(u32::try_from(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1).expect("u32"))
            .expect("exact chunk"),
        1
    );
    assert_eq!(
        recovery_chunk_count_v1(
            u32::try_from(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1 + 1).expect("u32")
        )
        .expect("two chunks"),
        2
    );
    let maximum = u32::try_from(MAX_RECOVERY_PAYLOAD_BYTES_V1).expect("u32");
    let count = recovery_chunk_count_v1(maximum).expect("maximum chunks");
    assert_eq!(usize::from(count), 16);
    let mut cursor = 0;
    for index in 0..count {
        let range = chunk_range_v1(maximum, index, count).expect("range");
        assert_eq!(range.start, cursor);
        assert!(range.len() <= MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1);
        cursor = range.end;
    }
    assert_eq!(cursor, MAX_RECOVERY_PAYLOAD_BYTES_V1);
    assert_eq!(
        code(recovery_chunk_count_v1(0)),
        RecoveryWireErrorCode::ObjectLimit
    );
    assert_eq!(
        code(chunk_range_v1(maximum, count, count)),
        RecoveryWireErrorCode::ChunkMismatch
    );
}

#[test]
fn maximum_chunk_fits_registered_whole_object_bound() {
    let offer = canonical_offer_with_store([33; 32]);
    let payload_len = u32::try_from(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1).expect("u32");
    let header =
        RecoveryTransferChunkHeaderV1::new(&offer, 0, 1, payload_len, [44; 32]).expect("header");
    let chunk = RecoveryTransferChunkV1::new(
        header,
        [45; 32],
        vec![0x55; MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1 + RECOVERY_CHUNK_AEAD_TAG_BYTES_V1],
    )
    .expect("maximum chunk");
    let canonical = encode_recovery_transfer_chunk_v1(&offer, &chunk).expect("encodes");
    assert!(canonical.as_bytes().len() <= MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1);
    assert_eq!(
        code(RecoveryTransferChunkV1::new(
            chunk.header().clone(),
            [45; 32],
            vec![0x55; MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1],
        )),
        RecoveryWireErrorCode::ChunkMismatch
    );
}

#[test]
fn exact_schema_maximum_encodings_fit_registered_bounds() {
    let pending = credential(8, 30);
    let statement =
        recovery_offer_authorization_statement_v1(&pending, [31; 32], [32; 32], [33; 32], u64::MAX)
            .expect("maximum-expiry statement");
    let offer = RecoveryOfferV1::from_signed_parts(
        pending,
        [31; 32],
        [32; 32],
        [33; 32],
        u64::MAX,
        signing(30).sign(&statement).to_bytes(),
    )
    .expect("maximum-expiry offer");
    let offer = encode_recovery_offer_v1(&offer).expect("offer encodes");
    assert_eq!(offer.as_bytes().len(), 473);

    let conversations = (1_u8..=32).map(|value| [value; 32]).collect();
    let selection = RecoverySelectionV1::new(
        recovery_claim_v1(&offer).expect("claim"),
        conversations,
        u64::MAX,
        u64::MAX,
    )
    .expect("maximum selection");
    let selection = encode_recovery_selection_v1(&selection).expect("selection encodes");
    assert_eq!(selection.as_bytes().len(), 1_151);

    let payload_len = u32::try_from(MAX_RECOVERY_PAYLOAD_BYTES_V1).expect("u32");
    let count = recovery_chunk_count_v1(payload_len).expect("chunk count");
    let header = RecoveryTransferChunkHeaderV1::new(&offer, 0, count, payload_len, [44; 32])
        .expect("maximum header");
    let range = chunk_range_v1(payload_len, 0, count).expect("first range");
    let chunk = RecoveryTransferChunkV1::new(
        header,
        [45; 32],
        vec![0x55; range.len() + RECOVERY_CHUNK_AEAD_TAG_BYTES_V1],
    )
    .expect("maximum chunk");
    let chunk = encode_recovery_transfer_chunk_v1(&offer, &chunk).expect("chunk encodes");
    assert_eq!(chunk.as_bytes().len(), 65_415);
    assert!(chunk.as_bytes().len() <= MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1);
}

#[test]
fn chunk_repeated_fields_are_bound_to_the_authenticated_offer() {
    let offer = canonical_offer_with_store([33; 32]);
    let other_offer = canonical_offer_with_store([34; 32]);
    let header = RecoveryTransferChunkHeaderV1::new(&offer, 0, 1, 1, [44; 32]).expect("header");
    let chunk = RecoveryTransferChunkV1::new(header, [45; 32], vec![0x55; 17]).expect("chunk");
    let canonical = encode_recovery_transfer_chunk_v1(&offer, &chunk).expect("encodes");
    assert_eq!(
        code(decode_canonical_recovery_transfer_chunk_v1(
            canonical.as_bytes(),
            &other_offer,
            DecodeLimits::default(),
        )),
        RecoveryWireErrorCode::ClaimMismatch
    );
}

#[test]
fn payload_requires_final_offer_enrollment_and_source_signature() {
    let offer = canonical_offer_with_store([33; 32]);
    let signed_selection = selection(&offer);
    let source_only =
        encode_identity_history_v1(&genesis(1, 2, 7, 20), &[]).expect("source-only history");
    let contacts = vec![contact_history(3, 4, 9, 40)];
    let items = selected_items(contacts[0].current_manifest().identity_root());
    let authorizer = DeviceId::from_bytes([7; 32]);
    assert_eq!(
        code(recovery_payload_authorization_statement_v1(
            &offer,
            &signed_selection,
            &source_only,
            &contacts,
            authorizer,
            &items,
        )),
        RecoveryWireErrorCode::HistoryMismatch
    );

    let successor = successor_history();
    assert_eq!(
        code(RecoveryPayloadV1::from_signed_parts(
            &offer,
            signed_selection,
            successor,
            contacts,
            authorizer,
            items,
            [1; 64],
        )),
        RecoveryWireErrorCode::SignatureRejected
    );

    let source = genesis(1, 2, 7, 20);
    let wrong_transition = enrollment_transition(
        &source,
        2,
        DeviceId::from_bytes([7; 32]),
        credential(11, 60),
    );
    let wrong_successor = encode_identity_history_v1(&source, &[wrong_transition])
        .expect("cryptographically valid wrong enrollment");
    let selection = selection(&offer);
    let contacts = vec![contact_history(3, 4, 9, 40)];
    let items = selected_items(contacts[0].current_manifest().identity_root());
    assert_eq!(
        code(recovery_payload_authorization_statement_v1(
            &offer,
            &selection,
            &wrong_successor,
            &contacts,
            DeviceId::from_bytes([7; 32]),
            &items,
        )),
        RecoveryWireErrorCode::HistoryMismatch
    );
    assert_eq!(
        code(recovery_payload_authorization_statement_v1(
            &offer,
            &selection,
            &successor_history(),
            &contacts,
            DeviceId::from_bytes([8; 32]),
            &items,
        )),
        RecoveryWireErrorCode::HistoryMismatch
    );
}

#[test]
fn payload_rejects_out_of_selection_and_duplicate_effects() {
    let offer = canonical_offer_with_store([33; 32]);
    let selection = selection(&offer);
    let successor = successor_history();
    let contacts = vec![contact_history(3, 4, 9, 40)];
    let authorizer = DeviceId::from_bytes([7; 32]);
    let outside = vec![RecoveryPayloadItemV1::Live(
        RecoveryLiveItemV1::new(
            [10; 32],
            21,
            [9; 32],
            [12; 32],
            dm_text_with(public(1), [9; 32], [12; 32]),
            Some([13; 32]),
        )
        .expect("item shape"),
    )];
    assert_eq!(
        code(recovery_payload_authorization_statement_v1(
            &offer, &selection, &successor, &contacts, authorizer, &outside,
        )),
        RecoveryWireErrorCode::SelectionMismatch
    );

    let duplicate = live_item([10; 32], [19; 32], public(1), true);
    let mut items = selected_items(contacts[0].current_manifest().identity_root());
    items.push(duplicate);
    assert_eq!(
        code(recovery_payload_authorization_statement_v1(
            &offer, &selection, &successor, &contacts, authorizer, &items,
        )),
        RecoveryWireErrorCode::DuplicateValue
    );
}

#[test]
fn payload_event_ids_are_globally_unique_across_live_and_tombstone_items() {
    let offer = canonical_offer();
    let selection = selection(&offer);
    let successor = successor_history();
    let authorizer = DeviceId::from_bytes([7; 32]);
    let source = public(1);
    let collisions = [
        vec![
            live_item([10; 32], [41; 32], source, true),
            live_item([11; 32], [41; 32], source, true),
        ],
        vec![
            live_item([10; 32], [41; 32], source, true),
            tombstone_item([11; 32], [41; 32], [42; 32], source, true),
        ],
        vec![
            live_item([10; 32], [41; 32], source, true),
            tombstone_item([11; 32], [42; 32], [41; 32], source, true),
        ],
        vec![
            tombstone_item([10; 32], [41; 32], [42; 32], source, true),
            tombstone_item([11; 32], [41; 32], [43; 32], source, true),
        ],
        vec![
            tombstone_item([10; 32], [41; 32], [42; 32], source, true),
            tombstone_item([11; 32], [43; 32], [41; 32], source, true),
        ],
        vec![
            tombstone_item([10; 32], [41; 32], [42; 32], source, true),
            tombstone_item([11; 32], [43; 32], [42; 32], source, true),
        ],
        vec![tombstone_item([10; 32], [41; 32], [41; 32], source, true)],
    ];
    for items in collisions {
        assert_eq!(
            code(recovery_payload_authorization_statement_v1(
                &offer,
                &selection,
                &successor,
                &[],
                authorizer,
                &items,
            )),
            RecoveryWireErrorCode::DuplicateValue
        );
    }
}

#[test]
fn payload_authors_require_pinned_histories_and_exact_owned_capability_direction() {
    let offer = canonical_offer();
    let selection = selection(&offer);
    let successor = successor_history();
    let contact = contact_history(3, 4, 9, 40);
    let contacts = [contact];
    let authorizer = DeviceId::from_bytes([7; 32]);
    let source = public(1);
    let contact_root = public(3);
    let unknown = public(5);

    let invalid_items = [
        live_item([10; 32], [41; 32], source, false),
        live_item([10; 32], [41; 32], contact_root, true),
        tombstone_item([10; 32], [41; 32], [42; 32], source, false),
        tombstone_item([10; 32], [41; 32], [42; 32], contact_root, true),
        live_item([10; 32], [41; 32], unknown, false),
        tombstone_item([10; 32], [41; 32], [42; 32], unknown, false),
    ];
    for item in invalid_items {
        assert_eq!(
            code(recovery_payload_authorization_statement_v1(
                &offer,
                &selection,
                &successor,
                &contacts,
                authorizer,
                &[item],
            )),
            RecoveryWireErrorCode::HistoryMismatch
        );
    }

    let valid_items = [
        live_item([10; 32], [41; 32], source, true),
        live_item([11; 32], [42; 32], contact_root, false),
        tombstone_item([12; 32], [43; 32], [44; 32], source, true),
        tombstone_item([13; 32], [45; 32], [46; 32], contact_root, false),
    ];
    recovery_payload_authorization_statement_v1(
        &offer,
        &selection,
        &successor,
        &contacts,
        authorizer,
        &valid_items,
    )
    .expect("recovering and pinned-contact authors with directional capabilities are accepted");
}

#[test]
fn contact_histories_are_sorted_unique_and_exclude_recovering_account() {
    let offer = canonical_offer_with_store([33; 32]);
    let selection = selection(&offer);
    let successor = successor_history();
    let first = contact_history(3, 4, 9, 40);
    let second = contact_history(5, 6, 10, 50);
    let items = selected_items(first.current_manifest().identity_root());
    let authorizer = DeviceId::from_bytes([7; 32]);
    assert_eq!(
        code(recovery_payload_authorization_statement_v1(
            &offer,
            &selection,
            &successor,
            &[first.clone(), first],
            authorizer,
            &items,
        )),
        RecoveryWireErrorCode::DuplicateValue
    );
    assert_eq!(
        code(recovery_payload_authorization_statement_v1(
            &offer,
            &selection,
            &successor,
            std::slice::from_ref(&successor),
            authorizer,
            &items,
        )),
        RecoveryWireErrorCode::HistoryMismatch
    );
    let statement_a = recovery_payload_authorization_statement_v1(
        &offer,
        &selection,
        &successor,
        &[second.clone(), contact_history(3, 4, 9, 40)],
        authorizer,
        &items,
    )
    .expect("contacts canonicalize");
    let statement_b = recovery_payload_authorization_statement_v1(
        &offer,
        &selection,
        &successor,
        &[contact_history(3, 4, 9, 40), second],
        authorizer,
        &items,
    )
    .expect("same contacts canonicalize");
    assert_eq!(statement_a, statement_b);
}

#[test]
fn semantic_bounds_reject_zero_and_excessive_values() {
    assert_eq!(
        code(RecoveryLiveItemV1::new(
            [0; 32],
            1,
            [1; 32],
            [2; 32],
            vec![1],
            None,
        )),
        RecoveryWireErrorCode::ZeroValue
    );
    assert_eq!(
        code(RecoveryTombstoneItemV1::new(
            [1; 32],
            1,
            [2; 32],
            [3; 32],
            IdentityRoot::from_bytes(public(3)).expect("root"),
            [4; 32],
            [5; 32],
            Some([0; 32]),
        )),
        RecoveryWireErrorCode::ZeroValue
    );
    assert_eq!(
        code(DecodeLimits::new(
            MAX_RECOVERY_PAYLOAD_BYTES_V1,
            4,
            32_768,
            MAX_RECOVERY_CONVERSATIONS_V1,
            MAX_RECOVERY_PAYLOAD_ITEMS_V1,
            17,
        )),
        RecoveryWireErrorCode::InvalidLimits
    );
    let offer = canonical_offer_with_store([33; 32]);
    let selection = selection(&offer);
    let successor = successor_history();
    let contacts = (0..=MAX_RECOVERY_CONTACT_HISTORIES_V1)
        .map(|index| {
            let offset = u8::try_from(index).expect("bounded contact count");
            contact_history(60 + offset, 100 + offset, 100, 150)
        })
        .collect::<Vec<_>>();
    let items = selected_items(
        contact_history(3, 4, 9, 40)
            .current_manifest()
            .identity_root(),
    );
    assert_eq!(
        code(recovery_payload_authorization_statement_v1(
            &offer,
            &selection,
            &successor,
            &contacts,
            DeviceId::from_bytes([7; 32]),
            &items,
        )),
        RecoveryWireErrorCode::ContactHistoryLimit
    );

    let bounded_contacts = vec![contact_history(3, 4, 9, 40)];
    let too_many_items = (0..=MAX_RECOVERY_PAYLOAD_ITEMS_V1)
        .map(|index| {
            let value = u8::try_from(index + 1).expect("bounded item count");
            live_item([value; 32], [value.wrapping_add(100); 32], public(1), true)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        code(recovery_payload_authorization_statement_v1(
            &offer,
            &selection,
            &successor,
            &bounded_contacts,
            DeviceId::from_bytes([7; 32]),
            &too_many_items,
        )),
        RecoveryWireErrorCode::PayloadItemLimit
    );
}

#[test]
fn deterministic_cbor_rejects_nonminimal_trailing_and_caller_limits() {
    let offer = canonical_offer_with_store([33; 32]);
    let mut nonminimal_schema = offer.as_bytes().to_vec();
    nonminimal_schema.splice(2..3, [0x18, 0x13]);
    assert_eq!(
        code(decode_canonical_recovery_offer_v1(
            &nonminimal_schema,
            DecodeLimits::default(),
        )),
        RecoveryWireErrorCode::NonCanonical
    );
    let mut trailing = offer.as_bytes().to_vec();
    trailing.push(0);
    assert_eq!(
        code(decode_canonical_recovery_offer_v1(
            &trailing,
            DecodeLimits::default(),
        )),
        RecoveryWireErrorCode::TrailingBytes
    );
    let small = DecodeLimits::new(offer.as_bytes().len() - 1, 4, 32_768, 32, 96, 16)
        .expect("smaller caller limit");
    assert_eq!(
        code(decode_canonical_recovery_offer_v1(offer.as_bytes(), small,)),
        RecoveryWireErrorCode::ObjectLimit
    );
    let selection = selection(&offer);
    let shallow = DecodeLimits::new(1_000_000, 1, 32_768, 32, 96, 16).expect("shallow limit");
    assert_eq!(
        code(decode_canonical_recovery_selection_v1(
            selection.as_bytes(),
            shallow,
        )),
        RecoveryWireErrorCode::DepthLimit
    );

    let claim = recovery_claim_v1(&offer).expect("claim");
    let two =
        RecoverySelectionV1::new(claim, vec![[1; 32], [2; 32]], 1, 2).expect("two conversations");
    let two = encode_recovery_selection_v1(&two).expect("encodes");
    let first = find_bytes(two.as_bytes(), &[1; 32]);
    let second = find_bytes(two.as_bytes(), &[2; 32]);
    let mut reordered = two.as_bytes().to_vec();
    let first_value = reordered[first..first + 32].to_vec();
    let second_value = reordered[second..second + 32].to_vec();
    reordered[first..first + 32].copy_from_slice(&second_value);
    reordered[second..second + 32].copy_from_slice(&first_value);
    assert_eq!(
        code(decode_canonical_recovery_selection_v1(
            &reordered,
            DecodeLimits::default(),
        )),
        RecoveryWireErrorCode::NonCanonical
    );

    let mut duplicate_key = offer.as_bytes().to_vec();
    let signature_header = duplicate_key
        .windows(2)
        .rposition(|window| window == [0x58, 0x40])
        .expect("outer signature header");
    duplicate_key[signature_header - 1] = 6;
    assert_eq!(
        code(decode_canonical_recovery_offer_v1(
            &duplicate_key,
            DecodeLimits::default(),
        )),
        RecoveryWireErrorCode::UnexpectedKey
    );
}

#[test]
fn outer_and_embedded_decoder_limits_are_independent_and_bounded() {
    let offer = canonical_offer_with_store([33; 32]);
    let embedded_too_small =
        DecodeLimits::new(512, 1, 18, 32, 96, 16).expect("outer offer fits the caller ceiling");
    assert_eq!(
        code(decode_canonical_recovery_offer_v1(
            offer.as_bytes(),
            embedded_too_small,
        )),
        RecoveryWireErrorCode::IdentityRejected
    );
    let exact_credential_items =
        DecodeLimits::new(512, 1, 19, 32, 96, 16).expect("exact credential item ceiling");
    decode_canonical_recovery_offer_v1(offer.as_bytes(), exact_credential_items)
        .expect("outer and embedded objects each fit");

    let (payload, _, _, _) = canonical_payload(&offer);
    let outer_depth_only =
        DecodeLimits::new(1_000_000, 3, 32_768, 32, 96, 16).expect("payload outer depth");
    decode_canonical_recovery_payload_v1(payload.as_bytes(), &offer, outer_depth_only)
        .expect("embedded schema-18 retains its independent depth-five ceiling");
    assert_eq!(
        code(DecodeLimits::new(1_000_000, 4, 32_769, 32, 96, 16)),
        RecoveryWireErrorCode::InvalidLimits
    );
}

#[test]
fn per_schema_caller_cardinality_limits_fail_before_returning_state() {
    let offer = canonical_offer_with_store([33; 32]);
    let claim = recovery_claim_v1(&offer).expect("claim");
    let selection =
        RecoverySelectionV1::new(claim, vec![[1; 32], [2; 32]], 1, 2).expect("selection");
    let selection = encode_recovery_selection_v1(&selection).expect("encodes");
    let one_conversation =
        DecodeLimits::new(1_000_000, 4, 32_768, 1, 96, 16).expect("caller limit");
    assert_eq!(
        code(decode_canonical_recovery_selection_v1(
            selection.as_bytes(),
            one_conversation,
        )),
        RecoveryWireErrorCode::ConversationLimit
    );

    let (payload, _, _, _) = canonical_payload(&offer);
    let one_payload_item =
        DecodeLimits::new(1_000_000, 4, 32_768, 32, 1, 16).expect("caller limit");
    assert_eq!(
        code(decode_canonical_recovery_payload_v1(
            payload.as_bytes(),
            &offer,
            one_payload_item,
        )),
        RecoveryWireErrorCode::PayloadItemLimit
    );

    let payload_len = u32::try_from(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1 + 1).expect("u32");
    let header = RecoveryTransferChunkHeaderV1::new(&offer, 0, 2, payload_len, [44; 32])
        .expect("two-chunk header");
    let range = chunk_range_v1(payload_len, 0, 2).expect("range");
    let chunk = RecoveryTransferChunkV1::new(
        header,
        [45; 32],
        vec![0x55; range.len() + RECOVERY_CHUNK_AEAD_TAG_BYTES_V1],
    )
    .expect("chunk");
    let chunk = encode_recovery_transfer_chunk_v1(&offer, &chunk).expect("encodes");
    let one_chunk = DecodeLimits::new(1_000_000, 4, 32_768, 32, 96, 1).expect("caller limit");
    assert_eq!(
        code(decode_canonical_recovery_transfer_chunk_v1(
            chunk.as_bytes(),
            &offer,
            one_chunk,
        )),
        RecoveryWireErrorCode::ChunkLimit
    );
}

#[test]
fn embedded_history_corruption_fails_before_payload_authentication() {
    let offer = canonical_offer_with_store([33; 32]);
    let (payload, _, successor, _) = canonical_payload(&offer);
    let start = find_bytes(payload.as_bytes(), successor.as_bytes());
    let mut corrupted = payload.as_bytes().to_vec();
    let committed_hash_last = start + successor.as_bytes().len() - 1;
    corrupted[committed_hash_last] ^= 1;
    assert_eq!(
        code(decode_canonical_recovery_payload_v1(
            &corrupted,
            &offer,
            DecodeLimits::default(),
        )),
        RecoveryWireErrorCode::IdentityRejected
    );
}

#[test]
fn debug_output_is_bounded_and_redacted() {
    let offer = canonical_offer_with_store([33; 32]);
    let (payload, selection, _, _) = canonical_payload(&offer);
    let payload_len = u32::try_from(payload.as_bytes().len()).expect("payload length");
    let payload_digest: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
    let header = RecoveryTransferChunkHeaderV1::new(&offer, 0, 1, payload_len, payload_digest)
        .expect("header");
    let range = chunk_range_v1(payload_len, 0, 1).expect("range");
    let chunk = RecoveryTransferChunkV1::new(
        header.clone(),
        [34; 32],
        vec![0x55; range.len() + RECOVERY_CHUNK_AEAD_TAG_BYTES_V1],
    )
    .expect("chunk");
    let rendered = format!(
        "{offer:?} {:?} {selection:?} {:?} {payload:?} {:?} {:?} {header:?} {chunk:?}",
        offer.offer(),
        selection.selection(),
        payload.payload(),
        payload.payload().items(),
    );
    assert!(rendered.contains("[redacted]"));
    assert!(rendered.contains("bucket_range"));
    assert!(!rendered.contains("first_bucket"));
    assert!(!rendered.contains("last_bucket"));
    assert!(!rendered.contains("timestamp_bucket"));
    assert!(!rendered.contains("expiry"));
    for sensitive in [
        format!("{:?}", offer.offer().recipient_x25519()),
        format!("{:?}", offer.offer().challenge()),
        format!("{:?}", offer.offer().target_store_commitment()),
        format!("{:?}", selection.selection().offer_claim()),
        format!("{:?}", selection.selection().conversations()[0]),
        format!("{payload_digest:?}"),
        format!("{:?}", chunk.encapsulated_x25519()),
    ] {
        assert!(!rendered.contains(&sensitive));
    }
    assert!(rendered.len() < 2_048);
}
