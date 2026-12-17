//! Pure checks of private fixture records, not a public bootstrap wire profile.
//! Genuine portable signatures; envelope payloads are opaque shape fixtures only.

use super::*;
use ed25519_dalek::Signer;
use wobbegong_secure_identity::expiring_contact_invite_statement_v1;
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

const PUBLIC_HEADER: usize = 76;
const SEALED_HEADER: usize = 44;

fn peer(expiry: u64) -> PublicPeer {
    let owner = portable_owner();
    let held = owner.unlocked.as_ref().unwrap();
    let history = held.history.clone();
    let manifest = history.current_manifest().manifest();
    let root = manifest.identity_root();
    let device = held.roles.device;
    let material = [0x71; 32];
    let statement = checked(expiring_contact_invite_statement_v1(
        root,
        material,
        900,
        InviteDirectionV1::Offer,
    ));
    let invite = checked(ExpiringContactInviteV1::from_signed_parts(
        root,
        material,
        900,
        InviteDirectionV1::Offer,
        held.roles.root.sign(&statement).to_bytes(),
    ));
    let contact = checked(verify_expiring_contact_v1(
        root,
        root.safety_code(),
        &invite,
        InviteDirectionV1::Offer,
        500,
    ));
    let expiry = checked(ExpiryBucket::new(expiry));
    let identity_key = held.roles.olm.curve25519_key().to_bytes();
    let prekey_statement = checked(
        crate::integration_evidence::olm_one_time_prekey_authorization_statement(
            root,
            device,
            manifest.generation(),
            manifest.manifest_hash(),
            identity_key,
            [7; 32],
            expiry,
        ),
    );
    let bundle = checked(OlmOneTimePrekeyBundleV1::from_signed_parts(
        root,
        device,
        manifest.generation(),
        manifest.manifest_hash(),
        identity_key,
        [7; 32],
        expiry,
        held.roles.authorization.sign(&prekey_statement).to_bytes(),
    ));
    PublicPeer {
        history,
        device,
        contact,
        invite,
        bundle,
    }
}

fn projection(peer: &PublicPeer, invite: &[u8], bundle: &[u8]) -> Vec<u8> {
    let mut bytes = b"WBGPUB02".to_vec();
    bytes.extend_from_slice(&peer.contact.identity_root().to_bytes());
    bytes.extend_from_slice(&peer.device.to_bytes());
    bytes.extend_from_slice(&checked(u32::try_from(peer.history.as_bytes().len())).to_be_bytes());
    bytes.extend_from_slice(peer.history.as_bytes());
    for object in [invite, bundle] {
        bytes.extend_from_slice(&checked(u16::try_from(object.len())).to_be_bytes());
        bytes.extend_from_slice(object);
    }
    bytes
}

fn public_refused(bytes: &[u8], root: [u8; 32]) {
    assert!(
        PublicPeer::decode(bytes, root).is_err(),
        "public fixture accepted invalid input"
    );
}

fn wire(payload_bytes: usize) -> Vec<u8> {
    checked(encode_v1(&checked(CarrierEnvelopeV1::new(
        WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
        wobbegong_secure_wire::Lane::Standard,
        900,
        [0x35; 32],
        vec![0x91; payload_bytes],
    ))))
    .into_bytes()
}

fn envelope(payload_bytes: usize) -> Envelope {
    Envelope {
        operation: checked(DurableOperationId::from_opaque_bytes([0x36; 32])),
        bytes: wire(payload_bytes),
    }
}

#[test]
fn public_record_roundtrip_has_independently_pinned_projection() {
    let original = peer(900);
    let root = original.contact.identity_root().to_bytes();
    let encoded = original.encode();
    // Dedicated codec tests independently pin the canonical object contents;
    // this projection pins only this private record's framing and ordering.
    let invite = encode_canonical_contact_invite_v1(&original.invite);
    let bundle = checked(encode_canonical_olm_one_time_prekey_v1(&original.bundle));
    let expected = projection(&original, invite.as_bytes(), bundle.as_bytes());
    assert!(encoded == expected, "public fixture projection changed");
    assert_eq!(
        encoded.len(),
        PUBLIC_HEADER
            + original.history.as_bytes().len()
            + 4
            + invite.as_bytes().len()
            + bundle.as_bytes().len()
    );
    assert_eq!(MAX_PUBLIC, 144 * 1024 + 1104);
    let decoded = checked(PublicPeer::decode(&encoded, root));
    assert!(
        decoded.history == original.history,
        "fixture history changed"
    );
    assert!(decoded.device == original.device, "fixture device changed");
    assert!(
        decoded.contact == original.contact,
        "fixture contact changed"
    );
    assert!(decoded.invite == original.invite, "fixture invite changed");
    assert!(decoded.bundle == original.bundle, "fixture bundle changed");
    assert!(decoded.encode() == encoded, "fixture record changed");
}

#[test]
fn public_record_rejects_every_truncation_and_trailing_byte() {
    let original = peer(900);
    let root = original.contact.identity_root().to_bytes();
    let encoded = original.encode();
    for end in 0..encoded.len() {
        public_refused(&encoded[..end], root);
    }
    for tail in [0, 1, 0xff] {
        let mut extra = encoded.clone();
        extra.push(tail);
        public_refused(&extra, root);
    }
    assert!(PublicPeer::decode(&encoded, root).is_ok());
}

#[test]
fn public_record_refuses_magic_lengths_and_outer_overflow() {
    let original = peer(900);
    let root = original.contact.identity_root().to_bytes();
    let encoded = original.encode();
    for index in 0..8 {
        let mut changed = encoded.clone();
        changed[index] ^= 1;
        public_refused(&changed, root);
    }
    let mut old_magic = encoded.clone();
    old_magic[..8].copy_from_slice(b"WBGPUB01");
    public_refused(&old_magic, root);
    let length = checked(u32::try_from(original.history.as_bytes().len()));
    for value in [0, 1, length - 1, length + 1, 147_457, u32::MAX] {
        let mut changed = encoded.clone();
        changed[72..PUBLIC_HEADER].copy_from_slice(&value.to_be_bytes());
        public_refused(&changed, root);
    }
    let invite = encode_canonical_contact_invite_v1(&original.invite);
    let bundle = checked(encode_canonical_olm_one_time_prekey_v1(&original.bundle));
    let tail = PUBLIC_HEADER + original.history.as_bytes().len();
    for (offset, actual) in [
        (tail, invite.as_bytes().len()),
        (tail + 2 + invite.as_bytes().len(), bundle.as_bytes().len()),
    ] {
        let length = checked(u16::try_from(actual));
        for value in [0, 1, length - 1, length + 1, 513, u16::MAX] {
            let mut changed = encoded.clone();
            changed[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
            public_refused(&changed, root);
        }
    }
    public_refused(&vec![0; MAX_PUBLIC + 1], root);
    assert!(PublicPeer::decode(&encoded, root).is_ok());
}

#[test]
fn public_record_requires_expected_root_and_the_historys_selected_device() {
    let original = peer(900);
    let other = peer(900);
    let root = original.contact.identity_root().to_bytes();
    let other_root = other.contact.identity_root().to_bytes();
    assert!(root != other_root, "fixture reused identity");
    let encoded = original.encode();
    public_refused(&encoded, other_root);
    for device in [[0; 32], other.device.to_bytes()] {
        let mut changed = encoded.clone();
        changed[40..72].copy_from_slice(&device);
        public_refused(&changed, root);
    }
    // The replacement root and invite are genuinely valid together. The old
    // history remains foreign, independently of invite-signature rejection.
    let other_invite = encode_canonical_contact_invite_v1(&other.invite);
    let bundle = checked(encode_canonical_olm_one_time_prekey_v1(&original.bundle));
    let mut mixed = projection(&original, other_invite.as_bytes(), bundle.as_bytes());
    mixed[8..40].copy_from_slice(&other_root);
    public_refused(&mixed, other_root);
    assert!(PublicPeer::decode(&other.encode(), other_root).is_ok());
    assert!(PublicPeer::decode(&encoded, root).is_ok());
}

#[test]
fn public_record_authenticates_every_invite_and_prekey_signature_byte() {
    let original = peer(900);
    let root = original.contact.identity_root().to_bytes();
    let encoded = original.encode();
    let tail = PUBLIC_HEADER + original.history.as_bytes().len();
    let invite = encode_canonical_contact_invite_v1(&original.invite);
    let bundle = checked(encode_canonical_olm_one_time_prekey_v1(&original.bundle));
    assert_eq!(
        encoded.len() - tail,
        4 + invite.as_bytes().len() + bundle.as_bytes().len()
    );
    // Includes both length prefixes, canonical keys, material, every signature
    // byte and every explicitly encoded prekey binding and expiry field.
    for index in tail..encoded.len() {
        let mut changed = encoded.clone();
        changed[index] ^= 1;
        public_refused(&changed, root);
    }
    assert!(PublicPeer::decode(&encoded, root).is_ok());
}

#[test]
fn public_record_refuses_genuinely_signed_nonfixture_expiries() {
    for expiry in [1, 899, 901, u64::MAX] {
        let original = peer(expiry);
        let root = original.contact.identity_root().to_bytes();
        public_refused(&original.encode(), root);
    }
    let original = peer(900);
    let root = original.contact.identity_root().to_bytes();
    let invite = encode_canonical_contact_invite_v1(&original.invite);
    let bundle = checked(encode_canonical_olm_one_time_prekey_v1(&original.bundle));
    let mut zero_bundle = bundle.as_bytes().to_vec();
    // Locate key8's canonical 900 immediately before key9's fixed signature,
    // replacing it by canonical zero and recomputing the outer length prefix.
    let signature_bytes = original.bundle.authorization_signature().len();
    let expiry_end = zero_bundle.len() - (1 + 2 + signature_bytes);
    let expiry_start = expiry_end - 4;
    assert_eq!(&zero_bundle[expiry_start..expiry_end], &[8, 0x19, 3, 0x84]);
    assert_eq!(&zero_bundle[expiry_end..expiry_end + 3], &[9, 0x58, 0x40]);
    zero_bundle.splice(expiry_start..expiry_end, [8, 0]);
    let zero = projection(&original, invite.as_bytes(), &zero_bundle);
    public_refused(&zero, root);
    assert!(PublicPeer::decode(&original.encode(), root).is_ok());
}

#[test]
fn public_record_does_not_promote_valid_legacy_history() {
    let original = peer(900);
    let root = original.contact.identity_root().to_bytes();
    let legacy = checked(wobbegong_secure_identity_wire::encode_identity_history_v1(
        original.history.genesis_manifest(),
        &[],
    ));
    assert!(
        wobbegong_secure_identity_wire::decode_canonical_identity_history_v1(
            legacy.as_bytes(),
            wobbegong_secure_identity_wire::DecodeLimits::default(),
        )
        .is_ok()
    );
    let encoded = original.encode();
    let tail = PUBLIC_HEADER + original.history.as_bytes().len();
    let mut changed = encoded[..72].to_vec();
    changed.extend_from_slice(&checked(u32::try_from(legacy.as_bytes().len())).to_be_bytes());
    changed.extend_from_slice(legacy.as_bytes());
    changed.extend_from_slice(&encoded[tail..]);
    public_refused(&changed, root);
    assert!(PublicPeer::decode(&encoded, root).is_ok());
}

#[test]
fn sealed_record_roundtrip_preserves_exact_canonical_submission() {
    assert_eq!(MAX_SEALED, 64 * 1024 + SEALED_HEADER);
    for size in [32, 65_000] {
        let original = envelope(size);
        let encoded = original.encode();
        assert_eq!(&encoded[..8], b"WBGSEA01");
        assert_eq!(&encoded[8..40], &[0x36; 32]);
        assert_eq!(
            &encoded[40..SEALED_HEADER],
            &checked(u32::try_from(original.bytes.len())).to_be_bytes()
        );
        assert!(
            encoded[SEALED_HEADER..] == original.bytes,
            "fixture wire changed"
        );
        if size == 65_000 {
            assert_eq!(encoded.len(), MAX_SEALED);
        }
        let decoded = checked(Envelope::decode(&encoded));
        assert!(decoded.encode() == encoded, "fixture record changed");
        let submission = decoded.submission();
        assert!(
            submission.durable_operation_id() == original.operation,
            "fixture operation changed"
        );
        assert_eq!(submission.opaque_route_handle().as_bytes(), [0x35; 32]);
        assert_eq!(submission.expiry().unix_ms_bucket(), 900);
        assert_eq!(submission.lane(), wobbegong_carrier_api::Lane::Standard);
        assert!(
            submission.ciphertext().as_bytes() == original.bytes,
            "fixture wire changed"
        );
        assert!(
            Envelope::from_submission(&submission).encode() == encoded,
            "fixture record changed"
        );
    }
}

#[test]
fn sealed_record_rejects_every_truncation_and_trailing_byte() {
    let encoded = envelope(32).encode();
    for end in 0..encoded.len() {
        assert!(Envelope::decode(&encoded[..end]).is_err());
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(Envelope::decode(&trailing).is_err());
    assert!(Envelope::decode(&encoded).is_ok());
}

#[test]
fn sealed_record_refuses_magic_zero_operation_and_invalid_lengths() {
    let encoded = envelope(32).encode();
    for index in 0..8 {
        let mut changed = encoded.clone();
        changed[index] ^= 1;
        assert!(Envelope::decode(&changed).is_err());
    }
    let mut zero = encoded.clone();
    zero[8..40].fill(0);
    assert!(Envelope::decode(&zero).is_err());
    for length in [0_u32, 1, 1023, 1025, 65_537, u32::MAX] {
        let mut changed = encoded.clone();
        changed[40..SEALED_HEADER].copy_from_slice(&length.to_be_bytes());
        assert!(Envelope::decode(&changed).is_err());
    }
    assert!(Envelope::decode(&vec![0; MAX_SEALED + 1]).is_err());
    assert!(Envelope::decode(&encoded).is_ok());
}

#[test]
fn sealed_record_requires_canonical_inner_wire_without_normalization() {
    let original = envelope(32);
    let mut invalid = original.bytes.clone();
    invalid[0] ^= 1; // Wrong CBOR map shape, with unchanged padding class.
    let mut padding = original.bytes.clone();
    *padding.last_mut().unwrap() = 1;
    let mut nonminimal = original.bytes.clone();
    assert_eq!(&nonminimal[..3], &[0xa7, 0, 1]);
    nonminimal.splice(2..3, [0x18, 1]);
    let mut truncated = original.bytes.clone();
    truncated.pop();
    for bytes in [invalid, padding, nonminimal, truncated, Vec::new()] {
        let record = Envelope {
            operation: original.operation,
            bytes,
        };
        assert!(Envelope::decode(&record.encode()).is_err());
    }
    assert!(Envelope::decode(&original.encode()).is_ok());
}
