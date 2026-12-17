//! Fixed public recovery fixtures; the bounded Python runner supervises children.
//! Payload event signatures remain shape fixtures, not full import acceptance.
use super::*;
use ed25519_dalek::SigningKey;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use wobbegong_secure_recovery_wire as wire;

const VECTORS: &str = include_str!("../../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
const PRIVATE: &str = "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8";

fn hex(value: &str) -> Vec<u8> {
    assert!(value.len() <= 128 * 1024 && value.len().is_multiple_of(2));
    assert!(
        value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
            digit(pair[0]) * 16 + digit(pair[1])
        })
        .collect()
}
fn vector(name: &str) -> Vec<u8> {
    let marker = format!("vector={name}\n");
    let (_, body) = VECTORS.split_once(&marker).unwrap();
    let line = body
        .lines()
        .find(|line| line.starts_with("segments="))
        .unwrap();
    hex(line
        .strip_prefix("segments=HEX(")
        .unwrap()
        .strip_suffix(')')
        .unwrap())
}
fn fixture() -> (
    CanonicalRegisteredRecoveryOfferV1,
    CanonicalRegisteredRecoveryPayloadV1,
    RecoveryRecipientSecretV1,
) {
    let old_offer = wire::decode_canonical_recovery_offer_v1(
        &vector("RECOVERY-OFFER-POSITIVE-001"),
        RecoveryWireDecodeLimits::default(),
    )
    .unwrap();
    let old = decode_canonical_recovery_payload_v1(
        &vector("RECOVERY-PAYLOAD-POSITIVE-001"),
        &old_offer,
        RecoveryWireDecodeLimits::default(),
    )
    .unwrap();
    let private_key = <RouteKem as KemTrait>::PrivateKey::from_bytes(&hex(PRIVATE)).unwrap();
    let public_key: [u8; 32] = RouteKem::sk_to_pk(&private_key)
        .to_bytes()
        .as_slice()
        .try_into()
        .unwrap();
    let original = old_offer.offer();
    let statement = wire::recovery_offer_authorization_statement_v1(
        original.pending_credential(),
        public_key,
        original.challenge(),
        original.target_store_commitment(),
        original.expiry(),
    )
    .unwrap();
    let changed = wire::RecoveryOfferV1::from_signed_parts(
        original.pending_credential().clone(),
        public_key,
        original.challenge(),
        original.target_store_commitment(),
        original.expiry(),
        SigningKey::from_bytes(&[30; 32])
            .sign(&statement)
            .to_bytes(),
    )
    .unwrap();
    let offer = wire::encode_recovery_offer_v1(&changed).unwrap();
    let selection = wire::encode_recovery_selection_v1(
        &wire::RecoverySelectionV1::new(recovery_claim_v1(&offer).unwrap(), vec![[9; 32]], 10, 20)
            .unwrap(),
    )
    .unwrap();
    let p = old.payload();
    let message = recovery_payload_authorization_statement_v1(
        &offer,
        &selection,
        p.successor_identity_history(),
        p.contact_histories(),
        p.source_authorizing_device(),
        p.items(),
    )
    .unwrap();
    let payload = RegisteredRecoveryPayloadV1::from_signed_parts(
        &offer,
        selection,
        p.successor_identity_history().clone(),
        p.contact_histories().to_vec(),
        p.source_authorizing_device(),
        p.items().to_vec(),
        SigningKey::from_bytes(&[20; 32]).sign(&message).to_bytes(),
    )
    .unwrap();
    let payload = encode_recovery_payload_v1(&offer, &payload).unwrap();
    let recipient = RecoveryRecipientSecretV1 {
        private_key,
        public_key,
        challenge: original.challenge(),
    };
    (offer, payload, recipient)
}
fn binding(h: &RecoveryTransferChunkHeaderV1) -> Vec<u8> {
    let mut result = Vec::with_capacity(180);
    result.extend_from_slice(&h.claim());
    for value in [
        u32::from(h.chunk_index()),
        u32::from(h.chunk_count()),
        h.complete_payload_len(),
    ] {
        result.extend_from_slice(&value.to_be_bytes());
    }
    for bytes in [
        h.complete_payload_sha256(),
        h.recipient_x25519(),
        h.challenge(),
        h.target_store_commitment(),
    ] {
        result.extend_from_slice(&bytes);
    }
    result.extend_from_slice(&h.expiry().to_be_bytes());
    assert_eq!(result.len(), 180);
    result
}
fn exchange(driver: &Path, mode: &str, input: &[u8], maximum: usize) -> Vec<u8> {
    assert!(input.len() <= 65_388 && maximum <= 65_208);
    let mut child = Command::new(driver)
        .arg(mode)
        .env_clear()
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let mut result = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(u64::try_from(maximum + 1).unwrap())
        .read_to_end(&mut result)
        .unwrap();
    if result.len() > maximum {
        let _ = child.kill();
        let _ = child.wait();
        panic!("fixture output exceeded limit");
    }
    assert!(child.wait().unwrap().success(), "fixture refused exchange");
    result
}
fn open_raw(
    recipient: &RecoveryRecipientSecretV1,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> bool {
    let Ok(enc) = <RouteKem as KemTrait>::EncappedKey::from_bytes(enc) else {
        return false;
    };
    single_shot_open::<RouteAead, RouteKdf, RouteKem>(
        &OpModeR::Base,
        &recipient.private_key,
        &enc,
        info,
        ct,
        aad,
    )
    .is_ok()
}
fn reject_context_mutations(
    recipient: &RecoveryRecipientSecretV1,
    chunk: &RecoveryTransferChunkV1,
) -> usize {
    let mut info = recovery_hpke_info_v1(chunk.header());
    let mut aad = recovery_hpke_aad_v1(chunk.header());
    let mut enc = chunk.encapsulated_x25519();
    let mut ct = chunk.ciphertext().to_vec();
    let mut count = 0;
    for i in 0..info.len() {
        info[i] ^= 1;
        assert!(!open_raw(recipient, &enc, &info, &aad, &ct));
        info[i] ^= 1;
        count += 1;
    }
    for i in 0..aad.len() {
        aad[i] ^= 1;
        assert!(!open_raw(recipient, &enc, &info, &aad, &ct));
        aad[i] ^= 1;
        count += 1;
    }
    for i in 0..enc.len() {
        enc[i] ^= 1;
        assert!(!open_raw(recipient, &enc, &info, &aad, &ct));
        enc[i] ^= 1;
        count += 1;
    }
    let plain_len = ct.len() - 16;
    for i in std::iter::once(0)
        .chain(std::iter::once(plain_len - 1))
        .chain(plain_len..ct.len())
    {
        ct[i] ^= 1;
        assert!(!open_raw(recipient, &enc, &info, &aad, &ct));
        ct[i] ^= 1;
        count += 1;
    }
    assert!(!open_raw(recipient, &enc, &info, &aad, &ct[..ct.len() - 1]));
    count += 1;
    ct.push(0);
    assert!(!open_raw(recipient, &enc, &info, &aad, &ct));
    count += 1;
    ct.pop();
    let wrong = RecoveryRecipientSecretV1 {
        private_key: <RouteKem as KemTrait>::PrivateKey::from_bytes(&[0x72; 32]).unwrap(),
        public_key: recipient.public_key,
        challenge: recipient.challenge,
    };
    assert!(!open_raw(&wrong, &enc, &info, &aad, &ct));
    count += 1;
    count
}
#[test]
fn fixed_recovery_fixture_uses_valid_new_offer_and_source_signatures() {
    let (offer, payload, _) = fixture();
    assert_ne!(offer.as_bytes(), vector("RECOVERY-OFFER-POSITIVE-001"));
    assert_ne!(payload.as_bytes(), vector("RECOVERY-PAYLOAD-POSITIVE-001"));
    assert_eq!(
        decode_canonical_recovery_payload_v1(
            payload.as_bytes(),
            &offer,
            RecoveryWireDecodeLimits::default()
        )
        .unwrap(),
        payload
    );
}
#[test]
#[ignore = "requires bounded recovery HPKE runner and fixed public OpenSSL helper"]
fn openssl_legacy_recovery_endpoint_exchange() {
    let driver =
        std::env::var_os("WOBBEGONG_RECOVERY_LEGACY_HPKE_DRIVER").expect("native fixture required");
    let driver = Path::new(&driver);
    assert!(driver.is_absolute() && driver.is_file() && !driver.is_symlink());
    let (offer, payload, recipient) = fixture();
    let chunks = seal_registered_recovery_chunks(&offer, &payload).unwrap();
    assert_eq!(chunks.len(), 1);
    let chunk = chunks[0].chunk();
    let bind = binding(chunk.header());
    let mut expected_context = recovery_hpke_info_v1(chunk.header());
    expected_context.extend_from_slice(&recovery_hpke_aad_v1(chunk.header()));
    assert_eq!(exchange(driver, "context", &bind, 452), expected_context);
    let mut input = bind.clone();
    input.extend_from_slice(&chunk.encapsulated_x25519());
    input.extend_from_slice(chunk.ciphertext());
    assert_eq!(
        exchange(driver, "open", &input, payload.as_bytes().len()),
        payload.as_bytes()
    );
    input = bind;
    input.extend_from_slice(payload.as_bytes());
    let sealed = exchange(driver, "seal", &input, payload.as_bytes().len() + 48);
    let from_openssl = RecoveryTransferChunkV1::new(
        chunk.header().clone(),
        sealed[..32].try_into().unwrap(),
        sealed[32..].to_vec(),
    )
    .unwrap();
    assert_eq!(reject_context_mutations(&recipient, &from_openssl), 505);
    let canonical = encode_recovery_transfer_chunk_v1(&offer, &from_openssl).unwrap();
    let decoded = decode_canonical_recovery_transfer_chunk_v1(
        canonical.as_bytes(),
        &offer,
        RecoveryWireDecodeLimits::default(),
    )
    .unwrap();
    assert_eq!(
        open_registered_recovery_chunks(&recipient, &[decoded])
            .unwrap()
            .as_slice(),
        payload.as_bytes()
    );
    // Exercise the real opening path on authenticated-shape but corrupted ciphertext.
    let mut bad = from_openssl.ciphertext().to_vec();
    bad[0] ^= 1;
    let bad = RecoveryTransferChunkV1::new(
        from_openssl.header().clone(),
        from_openssl.encapsulated_x25519(),
        bad,
    )
    .unwrap();
    let bad = encode_recovery_transfer_chunk_v1(&offer, &bad).unwrap();
    assert!(open_registered_recovery_chunks(&recipient, &[bad]).is_err());
    let alternate = wire::device_bound::RecoveryTransferChunkHeaderV2::new(
        &offer,
        0,
        1,
        chunk.header().complete_payload_len(),
        chunk.header().complete_payload_sha256(),
    )
    .unwrap();
    assert!(!open_raw(
        &recipient,
        &from_openssl.encapsulated_x25519(),
        &wire::device_bound::recovery_hpke_info_v2(&alternate),
        &wire::device_bound::recovery_hpke_aad_v2(&alternate),
        from_openssl.ciphertext()
    ));
    let strong_driver =
        std::env::var_os("WOBBEGONG_RECOVERY_HPKE_DRIVER").expect("strong helper required");
    let strong_driver = Path::new(&strong_driver);
    assert!(strong_driver.is_absolute() && strong_driver.is_file() && !strong_driver.is_symlink());
    let mut strong_input = binding(chunk.header());
    strong_input.extend_from_slice(payload.as_bytes());
    let strong_ciphertext = exchange(
        strong_driver,
        "seal",
        &strong_input,
        payload.as_bytes().len() + 48,
    );
    assert!(!open_raw(
        &recipient,
        &strong_ciphertext[..32],
        &recovery_hpke_info_v1(chunk.header()),
        &recovery_hpke_aad_v1(chunk.header()),
        &strong_ciphertext[32..]
    ));
    println!("wobbegong-recovery-legacy-hpke-interop-v1:1:505:505:2");
}
