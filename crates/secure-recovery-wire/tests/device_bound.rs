//! Fixed public-key fixtures for the additive strong recovery wire format.
//! Ciphertext and nested DM signatures are shape fixtures, not HPKE/DM acceptance.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceCredential, DeviceId, DeviceManifest, DevicePublicKeys,
    DeviceTransition, DeviceTransitionV3, IdentityRoot, RecoveryAuthority, TransitionAction,
    apply_device_transition_v3, device_transition_author_signing_bytes_v3,
    device_transition_recovery_signing_bytes_v3,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, encode_identity_history_v2,
};
use wobbegong_secure_identity_wire::encode_identity_history_v1;
use wobbegong_secure_recovery_wire::authority::{
    MAX_RECOVERY_AUTHORITY_OFFER_BYTES_V1, RecoveryAuthorityOfferV1,
    decode_canonical_recovery_authority_offer_v1, verify_recovery_authority_successor_v1,
};
use wobbegong_secure_recovery_wire::device_bound::*;
use wobbegong_secure_recovery_wire::{
    CanonicalRecoveryOfferV1, CanonicalRecoveryPayloadV1, CanonicalRecoverySelectionV1,
    DecodeLimits, RecoveryLiveItemV1, RecoveryOfferV1, RecoveryPayloadItemV1, RecoveryPayloadV1,
    RecoverySelectionV1, RecoveryTombstoneItemV1, RecoveryTransferChunkHeaderV1,
    RecoveryTransferChunkV1, RecoveryWireError, RecoveryWireErrorCode,
    decode_canonical_recovery_offer_v1, decode_canonical_recovery_payload_v1,
    decode_canonical_recovery_selection_v1, decode_canonical_recovery_transfer_chunk_v1,
    encode_recovery_offer_v1, encode_recovery_payload_v1, encode_recovery_selection_v1,
    encode_recovery_transfer_chunk_v1, recovery_claim_v1, recovery_hpke_aad_v1,
    recovery_hpke_info_v1, recovery_offer_authorization_statement_v1,
    recovery_payload_authorization_statement_v1,
};
use zeroize::{Zeroize, Zeroizing};

fn signing(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    signing(seed).verifying_key().to_bytes()
}

fn device(value: u8) -> DeviceId {
    DeviceId::from_bytes([value; 32])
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

fn credential(id: u8, seed: u8) -> DeviceCredential {
    let keys = DevicePublicKeys::from_bytes(
        public(seed),
        [seed + 1; 32],
        public(seed + 2),
        public(seed + 3),
        [seed + 4; 32],
    )
    .unwrap();
    let mut statement = b"wobbegong.secure-v1.device-credential\0".to_vec();
    statement.extend_from_slice(&device(id).to_bytes());
    append_keys(&mut statement, &keys);
    DeviceCredential::from_signed_parts(device(id), keys, signing(seed).sign(&statement).to_bytes())
        .unwrap()
}

fn genesis(root_seed: u8, recovery_seed: u8, id: u8, authorization_seed: u8) -> DeviceManifest {
    let first = credential(id, authorization_seed);
    let recovery = RecoveryAuthority::from_bytes(public(recovery_seed)).unwrap();
    let mut statement = b"wobbegong.secure-v1.identity-genesis\0".to_vec();
    statement.extend_from_slice(&recovery.to_bytes());
    append_credential(&mut statement, &first);
    statement.push(1);
    DeviceManifest::from_genesis_parts(
        IdentityRoot::from_bytes(public(root_seed)).unwrap(),
        recovery,
        first,
        signing(root_seed).sign(&statement).to_bytes(),
    )
    .unwrap()
}

fn strong_genesis() -> DeviceBoundManifestV1 {
    DeviceBoundManifestV1::from_genesis(&genesis(1, 2, 7, 20)).unwrap()
}

fn transition(current: &DeviceBoundManifestV1, action: &TransitionAction) -> DeviceTransitionV3 {
    let make = |recovery, author| {
        DeviceTransitionV3::from_signed_parts(
            current.manifest().identity_root(),
            current.manifest().generation() + 1,
            current.manifest().manifest_hash(),
            device(7),
            action.clone(),
            recovery,
            author,
        )
    };
    let recovery = signing(2)
        .sign(&device_transition_recovery_signing_bytes_v3(&make(
            [0; 64], [0; 64],
        )))
        .to_bytes();
    let author = signing(20)
        .sign(&device_transition_author_signing_bytes_v3(&make(
            recovery, [0; 64],
        )))
        .to_bytes();
    make(recovery, author)
}

fn history(actions: &[TransitionAction]) -> CanonicalIdentityHistoryV2 {
    let first = strong_genesis();
    let mut current = first.clone();
    let mut transitions = Vec::new();
    for action in actions {
        let next = transition(&current, action);
        current = apply_device_transition_v3(&current, &next).unwrap();
        transitions.push(next);
    }
    encode_identity_history_v2(&first, &transitions).unwrap()
}

fn contact(root: u8, recovery: u8, id: u8, author: u8) -> CanonicalIdentityHistoryV2 {
    let first = DeviceBoundManifestV1::from_genesis(&genesis(root, recovery, id, author)).unwrap();
    encode_identity_history_v2(&first, &[]).unwrap()
}

#[test]
fn authority_offer_binds_an_active_enrolled_device_to_one_fresh_history() {
    let enrolled = TransitionAction::Enroll(Box::new(credential(8, 30)));
    let base = history(&[enrolled.clone()]);
    let fields =
        RecoveryAuthorityOfferV1::for_device(&base, device(8), [71; 32], [72; 32], 500, 503)
            .unwrap();
    let signature = signing(30).sign(&fields.signing_bytes()).to_bytes();
    let offer = fields.authenticate(signature, &base, 500).unwrap();
    assert_eq!(
        decode_canonical_recovery_authority_offer_v1(
            offer.as_bytes(),
            &base,
            502,
            DecodeLimits::default(),
        )
        .unwrap(),
        offer
    );
    for (wrong_history, current) in [
        (&base, 503),
        (&base, 499),
        (&history(&[]), 500),
        (&contact(99, 98, 8, 30), 500),
        (
            &history(&[enrolled, TransitionAction::Revoke(device(8))]),
            500,
        ),
    ] {
        assert!(
            decode_canonical_recovery_authority_offer_v1(
                offer.as_bytes(),
                wrong_history,
                current,
                DecodeLimits::default(),
            )
            .is_err()
        );
    }
    let mut tampered = offer.as_bytes().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(
        decode_canonical_recovery_authority_offer_v1(
            &tampered,
            &base,
            500,
            DecodeLimits::default(),
        )
        .unwrap_err()
        .code(),
        RecoveryWireErrorCode::SignatureRejected
    );
    for (target, key, challenge) in [
        (device(7), [71; 32], [72; 32]),
        (device(19), [71; 32], [72; 32]),
        (device(8), [0; 32], [72; 32]),
        (device(8), [24; 32], [72; 32]),
        (device(8), [31; 32], [72; 32]),
        (device(8), [71; 32], [0; 32]),
    ] {
        assert!(
            RecoveryAuthorityOfferV1::for_device(&base, target, key, challenge, 500, 503).is_err()
        );
    }
    let boundary = RecoveryAuthorityOfferV1::for_device(
        &base,
        device(8),
        [71; 32],
        [72; 32],
        u64::MAX - 2,
        u64::MAX,
    )
    .unwrap();
    let signature = signing(30).sign(&boundary.signing_bytes()).to_bytes();
    let boundary = boundary
        .authenticate(signature, &base, u64::MAX - 2)
        .unwrap();
    assert_eq!(
        boundary.as_bytes().len(),
        MAX_RECOVERY_AUTHORITY_OFFER_BYTES_V1
    );
    assert!(
        decode_canonical_recovery_authority_offer_v1(
            boundary.as_bytes(),
            &base,
            u64::MAX - 1,
            DecodeLimits::default(),
        )
        .is_ok()
    );
}

#[test]
fn authority_offer_accepts_only_its_exact_signed_recovery_grant() {
    let enrolled = TransitionAction::Enroll(Box::new(credential(8, 30)));
    let base = history(&[enrolled.clone()]);
    let target = device(8);
    let fields =
        RecoveryAuthorityOfferV1::for_device(&base, target, [71; 32], [72; 32], 500, 503).unwrap();
    let signature = signing(30).sign(&fields.signing_bytes()).to_bytes();
    let offer = fields.authenticate(signature, &base, 500).unwrap();
    let grant = TransitionAction::SetRecoveryCapable {
        device_id: target,
        capable: true,
    };
    let successor = history(&[enrolled.clone(), grant.clone()]);
    assert_eq!(
        verify_recovery_authority_successor_v1(&offer, &base, &successor, 502).unwrap(),
        device(7)
    );
    for invalid in [
        base.clone(),
        history(&[enrolled.clone(), TransitionAction::Revoke(target)]),
        history(&[
            enrolled.clone(),
            TransitionAction::Enroll(Box::new(credential(9, 40))),
            grant.clone(),
        ]),
        history(&[
            enrolled,
            TransitionAction::SetRecoveryCapable {
                device_id: device(7),
                capable: true,
            },
        ]),
        history(&[TransitionAction::Enroll(Box::new(credential(8, 50))), grant]),
    ] {
        assert!(verify_recovery_authority_successor_v1(&offer, &base, &invalid, 501).is_err());
    }
}

fn offer_with(
    recipient: [u8; 32],
    challenge: [u8; 32],
    store: [u8; 32],
    expiry: u64,
) -> CanonicalRecoveryOfferV1 {
    let pending = credential(8, 30);
    let statement =
        recovery_offer_authorization_statement_v1(&pending, recipient, challenge, store, expiry)
            .unwrap();
    encode_recovery_offer_v1(
        &RecoveryOfferV1::from_signed_parts(
            pending,
            recipient,
            challenge,
            store,
            expiry,
            signing(30).sign(&statement).to_bytes(),
        )
        .unwrap(),
    )
    .unwrap()
}

fn offer() -> CanonicalRecoveryOfferV1 {
    offer_with([31; 32], [32; 32], [33; 32], 500)
}

fn selection(
    offer: &CanonicalRecoveryOfferV1,
    conversations: Vec<[u8; 32]>,
    first: u64,
    last: u64,
) -> CanonicalRecoverySelectionV1 {
    encode_recovery_selection_v1(
        &RecoverySelectionV1::new(
            recovery_claim_v1(offer).unwrap(),
            conversations,
            first,
            last,
        )
        .unwrap(),
    )
    .unwrap()
}

// Independent shortest-width CBOR projection; deliberately able to represent
// invalid map keys/order so negative fixtures do not depend on production codecs.
#[derive(Clone)]
enum Cbor {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(Vec<u8>),
    Array(Vec<Self>),
    Map(Vec<(u64, Self)>),
}

fn head(major: u8, value: u64, bytes: &mut Vec<u8>) {
    match value {
        0..=23 => bytes.push((major << 5) | u8::try_from(value).unwrap()),
        24..=255 => bytes.extend_from_slice(&[(major << 5) | 0x18, u8::try_from(value).unwrap()]),
        256..=65535 => {
            bytes.push((major << 5) | 0x19);
            bytes.extend_from_slice(&u16::try_from(value).unwrap().to_be_bytes());
        }
        65536..=0xffff_ffff => {
            bytes.push((major << 5) | 0x1a);
            bytes.extend_from_slice(&u32::try_from(value).unwrap().to_be_bytes());
        }
        _ => {
            bytes.push((major << 5) | 0x1b);
            bytes.extend_from_slice(&value.to_be_bytes());
        }
    }
}

impl Cbor {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self {
            Self::Uint(value) => head(0, *value, &mut bytes),
            Self::Bytes(value) | Self::Text(value) => {
                head(
                    if matches!(self, Self::Bytes(_)) { 2 } else { 3 },
                    u64::try_from(value.len()).unwrap(),
                    &mut bytes,
                );
                bytes.extend_from_slice(value);
            }
            Self::Array(values) => {
                head(4, u64::try_from(values.len()).unwrap(), &mut bytes);
                for value in values {
                    bytes.extend_from_slice(&value.encode());
                }
            }
            Self::Map(fields) => {
                head(5, u64::try_from(fields.len()).unwrap(), &mut bytes);
                for (key, value) in fields {
                    head(0, *key, &mut bytes);
                    bytes.extend_from_slice(&value.encode());
                }
            }
        }
        bytes
    }

    fn replacing(&self, key: u64, value: Self) -> Self {
        let Self::Map(fields) = self else {
            panic!("fixed map fixture")
        };
        let mut fields = fields.clone();
        fields
            .iter_mut()
            .find(|(candidate, _)| *candidate == key)
            .unwrap()
            .1 = value;
        Self::Map(fields)
    }
}

fn b(bytes: impl AsRef<[u8]>) -> Cbor {
    Cbor::Bytes(bytes.as_ref().to_vec())
}
fn u(value: u64) -> Cbor {
    Cbor::Uint(value)
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn live(author: [u8; 32], owned: bool) -> RecoveryPayloadItemV1 {
    let dm = Cbor::Map(vec![
        (0, u(10)),
        (1, u(2)),
        (2, b([12; 32])),
        (3, b(author)),
        (4, b([7; 32])),
        (5, b([9; 32])),
        (6, u(1)),
        (7, Cbor::Text(b"public fixture".to_vec())),
        (8, b([88; 64])),
    ])
    .encode();
    RecoveryPayloadItemV1::Live(
        RecoveryLiveItemV1::new(
            [10; 32],
            11,
            [9; 32],
            [12; 32],
            dm,
            owned.then_some([13; 32]),
        )
        .unwrap(),
    )
}

fn tombstone(id: u8, author: [u8; 32], owned: bool, bucket: u64) -> RecoveryPayloadItemV1 {
    RecoveryPayloadItemV1::Tombstone(
        RecoveryTombstoneItemV1::new(
            [id; 32],
            bucket,
            [9; 32],
            [id.wrapping_add(1); 32],
            IdentityRoot::from_bytes(author).unwrap(),
            [id.wrapping_add(2); 32],
            [17; 32],
            owned.then_some([18; 32]),
        )
        .unwrap(),
    )
}

fn item_node(item: &RecoveryPayloadItemV1) -> Cbor {
    match item {
        RecoveryPayloadItemV1::Live(item) => Cbor::Map(vec![
            (0, u(1)),
            (1, b(item.target_handle())),
            (2, u(item.timestamp_bucket())),
            (3, b(item.conversation_id())),
            (4, b(item.event_id())),
            (5, b(item.canonical_dm_bytes())),
            (
                6,
                b(item
                    .owned_deletion_capability()
                    .map_or_else(Vec::new, |value| value.to_vec())),
            ),
        ]),
        RecoveryPayloadItemV1::Tombstone(item) => Cbor::Map(vec![
            (0, u(2)),
            (1, b(item.target_handle())),
            (2, u(item.timestamp_bucket())),
            (3, b(item.conversation_id())),
            (4, b(item.target_event_id())),
            (5, b(item.author_identity().to_bytes())),
            (6, b(item.delete_event_id())),
            (7, b(item.deletion_capability_commitment())),
            (
                8,
                b(item
                    .owned_deletion_capability()
                    .map_or_else(Vec::new, |value| value.to_vec())),
            ),
        ]),
    }
}

#[derive(Clone)]
struct Fixture {
    offer: CanonicalRecoveryOfferV1,
    selection: CanonicalRecoverySelectionV1,
    successor: CanonicalIdentityHistoryV2,
    contacts: Vec<CanonicalIdentityHistoryV2>,
    author: DeviceId,
    items: Vec<RecoveryPayloadItemV1>,
}

impl Fixture {
    fn new() -> Self {
        let offer = offer();
        Self {
            selection: selection(&offer, vec![[9; 32]], 10, 20),
            offer,
            successor: history(&[TransitionAction::Enroll(Box::new(credential(8, 30)))]),
            contacts: vec![contact(3, 4, 9, 40)],
            author: device(7),
            items: vec![live(public(1), true), tombstone(14, public(3), false, 12)],
        }
    }

    fn statement(&self) -> Result<Vec<u8>, RecoveryWireError> {
        recovery_payload_authorization_statement_v2(
            &self.offer,
            Some(&self.selection),
            &self.successor,
            &self.contacts,
            self.author,
            &self.items,
        )
    }

    fn with_signature(&self, signature: [u8; 64]) -> Result<RecoveryPayloadV2, RecoveryWireError> {
        RecoveryPayloadV2::from_signed_parts(
            &self.offer,
            Some(self.selection.clone()),
            self.successor.clone(),
            self.contacts.clone(),
            self.author,
            self.items.clone(),
            signature,
        )
    }

    fn payload(&self) -> CanonicalRecoveryPayloadV2 {
        let signature = signing(20).sign(&self.statement().unwrap()).to_bytes();
        encode_recovery_payload_v2(&self.offer, &self.with_signature(signature).unwrap()).unwrap()
    }

    fn contacts_node(&self) -> Cbor {
        let mut histories = self.contacts.iter().collect::<Vec<_>>();
        histories.sort_by_key(|history| {
            history
                .current_manifest()
                .manifest()
                .identity_root()
                .to_bytes()
        });
        Cbor::Array(
            histories
                .iter()
                .map(|history| b(history.as_bytes()))
                .collect(),
        )
    }

    fn items_node(&self) -> Cbor {
        Cbor::Array(self.items.iter().map(item_node).collect())
    }

    fn node(&self, signature: [u8; 64]) -> Cbor {
        Cbor::Map(vec![
            (0, u(27)),
            (1, u(7)),
            (2, b(recovery_claim_v1(&self.offer).unwrap())),
            (3, b(self.selection.as_bytes())),
            (4, b(self.successor.as_bytes())),
            (5, b(self.author.to_bytes())),
            (6, self.contacts_node()),
            (7, self.items_node()),
            (8, b(signature)),
        ])
    }
}

fn code<T>(result: &Result<T, RecoveryWireError>) -> RecoveryWireErrorCode {
    result.as_ref().err().expect("bounded refusal").code()
}

fn decode(
    bytes: &[u8],
    offer: &CanonicalRecoveryOfferV1,
) -> Result<CanonicalRecoveryPayloadV2, RecoveryWireError> {
    decode_canonical_recovery_payload_v2(bytes, offer, DecodeLimits::default())
}

fn legacy_payload(fixture: &Fixture) -> CanonicalRecoveryPayloadV1 {
    let first = genesis(1, 2, 7, 20);
    let pending = credential(8, 30);
    let mut statement = b"wobbegong.secure-v1.device-transition\0".to_vec();
    statement.extend_from_slice(&first.identity_root().to_bytes());
    statement.extend_from_slice(&2_u64.to_be_bytes());
    statement.extend_from_slice(&first.manifest_hash().to_bytes());
    statement.extend_from_slice(&device(7).to_bytes());
    statement.push(1);
    append_credential(&mut statement, &pending);
    let transition = DeviceTransition::from_signed_parts(
        first.identity_root(),
        2,
        first.manifest_hash(),
        device(7),
        TransitionAction::Enroll(Box::new(pending)),
        signing(2).sign(&statement).to_bytes(),
    );
    let successor = encode_identity_history_v1(&first, &[transition]).unwrap();
    let contacts = vec![encode_identity_history_v1(&genesis(3, 4, 9, 40), &[]).unwrap()];
    let statement = recovery_payload_authorization_statement_v1(
        &fixture.offer,
        &fixture.selection,
        &successor,
        &contacts,
        device(7),
        &fixture.items,
    )
    .unwrap();
    let payload = RecoveryPayloadV1::from_signed_parts(
        &fixture.offer,
        fixture.selection.clone(),
        successor,
        contacts,
        device(7),
        fixture.items.clone(),
        signing(20).sign(&statement).to_bytes(),
    )
    .unwrap();
    encode_recovery_payload_v1(&fixture.offer, &payload).unwrap()
}

#[test]
fn signed_strong_payload_and_reused_offer_selection_round_trip() {
    let fixture = Fixture::new();
    let payload = fixture.payload();
    assert_eq!(decode(payload.as_bytes(), &fixture.offer).unwrap(), payload);
    assert_eq!(
        decode_canonical_recovery_offer_v1(fixture.offer.as_bytes(), DecodeLimits::default())
            .unwrap(),
        fixture.offer
    );
    assert_eq!(
        decode_canonical_recovery_selection_v1(
            fixture.selection.as_bytes(),
            DecodeLimits::default()
        )
        .unwrap(),
        fixture.selection
    );
    let semantic = payload.payload();
    assert_eq!(semantic.claim(), recovery_claim_v1(&fixture.offer).unwrap());
    assert_eq!(semantic.selection(), Some(&fixture.selection));
    assert_eq!(semantic.successor_identity_history(), &fixture.successor);
    assert_eq!(semantic.contact_histories(), fixture.contacts);
    assert_eq!(semantic.source_authorizing_device(), device(7));
    assert_eq!(semantic.items(), fixture.items);
    assert_eq!(
        semantic
            .successor_identity_history()
            .current_manifest()
            .manifest()
            .generation(),
        2
    );
    assert_eq!(payload.clone().into_bytes().as_slice(), payload.as_bytes());
}

// These public API tests observe live owned buffers only. They do not inspect
// freed memory or claim physical erasure of allocator, stack or caller copies.
fn erase_extracted_copy(mut extracted: Zeroizing<Vec<u8>>, expected: &[u8]) {
    assert_eq!(extracted.as_slice(), expected);
    assert!(!std::ptr::eq(extracted.as_ptr(), expected.as_ptr()));
    let independent: Zeroizing<Vec<u8>> = extracted.clone();
    assert!(!std::ptr::eq(extracted.as_ptr(), independent.as_ptr()));
    assert_eq!(independent.as_slice(), expected);

    let length = extracted.len();
    assert!(length > 0);
    extracted.as_mut_slice().zeroize();
    assert_eq!(extracted.len(), length);
    assert!(extracted.iter().all(|byte| *byte == 0));
    assert_eq!(independent.as_slice(), expected);
    extracted.zeroize();
    assert!(extracted.is_empty());
    assert_eq!(independent.as_slice(), expected);
}

#[test]
fn legacy_payload_extraction_is_protected_exact_and_independent_of_retained_owner() {
    let fixture = Fixture::new();
    let original = legacy_payload(&fixture);
    let retained = original.clone();
    assert!(!std::ptr::eq(
        original.as_bytes().as_ptr(),
        retained.as_bytes().as_ptr()
    ));
    let extracted: Zeroizing<Vec<u8>> = original.into_bytes();
    assert_eq!(
        decode_canonical_recovery_payload_v1(
            extracted.as_slice(),
            &fixture.offer,
            DecodeLimits::default(),
        )
        .unwrap(),
        retained
    );
    erase_extracted_copy(extracted, retained.as_bytes());
    assert_eq!(retained.payload().items(), fixture.items.as_slice());
    assert_eq!(
        retained.as_bytes(),
        legacy_payload(&fixture).as_bytes(),
        "clearing the extracted copy must not change retained wire bytes"
    );
}

#[test]
fn strong_payload_extraction_is_protected_exact_and_independent_of_retained_owner() {
    let fixture = Fixture::new();
    let original = fixture.payload();
    let retained = original.clone();
    assert!(!std::ptr::eq(
        original.as_bytes().as_ptr(),
        retained.as_bytes().as_ptr()
    ));
    let extracted: Zeroizing<Vec<u8>> = original.into_bytes();
    assert_eq!(
        decode(extracted.as_slice(), &fixture.offer).unwrap(),
        retained
    );
    erase_extracted_copy(extracted, retained.as_bytes());
    assert_eq!(retained.payload().items(), fixture.items.as_slice());
    assert_eq!(
        retained.as_bytes(),
        fixture
            .node(retained.payload().source_device_signature())
            .encode(),
        "independent CBOR projection must remain byte-identical"
    );
}

#[test]
fn live_capability_is_borrowed_and_live_message_and_capability_clones_are_independent() {
    let getter: fn(&RecoveryLiveItemV1) -> Option<&[u8; 32]> =
        RecoveryLiveItemV1::owned_deletion_capability;
    for owned in [false, true] {
        let RecoveryPayloadItemV1::Live(original) = live(public(1), owned) else {
            panic!("fixed live fixture");
        };
        let cloned = original.clone();
        let capability: Option<&[u8; 32]> = getter(&original);
        assert_eq!(capability, owned.then_some(&[13; 32]));
        assert_eq!(getter(&cloned), capability);
        assert_eq!(cloned.canonical_dm_bytes(), original.canonical_dm_bytes());
        assert!(!std::ptr::eq(
            cloned.canonical_dm_bytes().as_ptr(),
            original.canonical_dm_bytes().as_ptr()
        ));
        if let (Some(first), Some(second)) = (capability, getter(&cloned)) {
            assert!(!std::ptr::eq(first, second));
        }
        let expected_dm = Zeroizing::new(original.canonical_dm_bytes().to_vec());
        drop(original);
        assert_eq!(cloned.canonical_dm_bytes(), expected_dm.as_slice());
        assert_eq!(getter(&cloned), owned.then_some(&[13; 32]));
    }
}

#[test]
fn tombstone_capability_is_borrowed_and_cloned_owner_survives_original_drop() {
    let getter: fn(&RecoveryTombstoneItemV1) -> Option<&[u8; 32]> =
        RecoveryTombstoneItemV1::owned_deletion_capability;
    for owned in [false, true] {
        let RecoveryPayloadItemV1::Tombstone(original) = tombstone(14, public(1), owned, 12) else {
            panic!("fixed tombstone fixture");
        };
        let cloned = original.clone();
        let capability: Option<&[u8; 32]> = getter(&original);
        assert_eq!(capability, owned.then_some(&[18; 32]));
        assert_eq!(getter(&cloned), capability);
        if let (Some(first), Some(second)) = (capability, getter(&cloned)) {
            assert!(!std::ptr::eq(first, second));
        }
        assert_eq!(
            cloned.deletion_capability_commitment(),
            original.deletion_capability_commitment()
        );
        drop(original);
        assert_eq!(getter(&cloned), owned.then_some(&[18; 32]));
        assert_eq!(cloned.deletion_capability_commitment(), [17; 32]);
    }
}

#[test]
fn semantic_payload_clones_survive_canonical_extraction_and_explicit_clearing() {
    let mut fixture = Fixture::new();
    fixture.items[1] = tombstone(14, public(1), true, 12);
    let old = legacy_payload(&fixture);
    let strong = fixture.payload();
    let old_semantic = old.payload().clone();
    let strong_semantic = strong.payload().clone();
    let mut old_bytes: Zeroizing<Vec<u8>> = old.into_bytes();
    let mut strong_bytes: Zeroizing<Vec<u8>> = strong.into_bytes();
    old_bytes.zeroize();
    strong_bytes.zeroize();
    assert!(old_bytes.is_empty() && strong_bytes.is_empty());
    assert_eq!(old_semantic.items(), fixture.items.as_slice());
    assert_eq!(strong_semantic.items(), fixture.items.as_slice());
    let restored_old = encode_recovery_payload_v1(&fixture.offer, &old_semantic).unwrap();
    let restored_strong = encode_recovery_payload_v2(&fixture.offer, &strong_semantic).unwrap();
    assert_eq!(restored_old, legacy_payload(&fixture));
    assert_eq!(restored_strong, fixture.payload());
}

#[test]
fn protected_payload_and_owned_item_debug_remain_bounded_and_redacted() {
    let mut fixture = Fixture::new();
    fixture.items[1] = tombstone(14, public(1), true, 12);
    let old = legacy_payload(&fixture);
    let strong = fixture.payload();
    let mut diagnostics = vec![
        format!("{old:?}"),
        format!("{:?}", old.payload()),
        format!("{strong:?}"),
        format!("{:?}", strong.payload()),
    ];
    diagnostics.extend(fixture.items.iter().map(|item| format!("{item:?}")));
    for diagnostic in diagnostics {
        assert!(diagnostic.len() < 1200);
        assert!(diagnostic.contains("redacted"));
        for private_fixture_value in [
            "public fixture".to_owned(),
            format!("{:?}", [13; 32]),
            format!("{:?}", [18; 32]),
            hex(&[13; 32]),
            hex(&[18; 32]),
        ] {
            assert!(!diagnostic.contains(&private_fixture_value));
        }
    }
}

#[test]
fn independent_cbor_and_authorization_transcript_match_exactly() {
    let fixture = Fixture::new();
    let mut expected = b"wobbegong.secure-v1.recovery-v2.payload-authorization\0".to_vec();
    for value in [27_u16, 7, 26, 6] {
        expected.extend_from_slice(&value.to_be_bytes());
    }
    expected.extend_from_slice(&recovery_claim_v1(&fixture.offer).unwrap());
    expected.extend_from_slice(&hash(fixture.selection.as_bytes()));
    expected.extend_from_slice(&hash(fixture.successor.as_bytes()));
    expected.extend_from_slice(&hash(&fixture.contacts_node().encode()));
    expected.extend_from_slice(&fixture.author.to_bytes());
    expected.extend_from_slice(&hash(&fixture.items_node().encode()));
    assert_eq!(fixture.statement().unwrap(), expected);
    let signature = signing(20).sign(&expected).to_bytes();
    let payload = fixture.payload();
    assert_eq!(payload.payload().source_device_signature(), signature);
    assert_eq!(payload.as_bytes(), fixture.node(signature).encode());
    assert_eq!(&payload.as_bytes()[..6], &[0xa9, 0, 0x18, 27, 1, 7]);
}

#[test]
fn valid_legacy_and_strong_payloads_refuse_each_others_decoders() {
    let fixture = Fixture::new();
    let old = legacy_payload(&fixture);
    let new = fixture.payload();
    assert_eq!(
        decode_canonical_recovery_payload_v1(
            old.as_bytes(),
            &fixture.offer,
            DecodeLimits::default()
        )
        .unwrap(),
        old
    );
    assert_eq!(decode(new.as_bytes(), &fixture.offer).unwrap(), new);
    assert_eq!(
        code(&decode(old.as_bytes(), &fixture.offer)),
        RecoveryWireErrorCode::UnsupportedSchema
    );
    assert_eq!(
        code(&decode_canonical_recovery_payload_v1(
            new.as_bytes(),
            &fixture.offer,
            DecodeLimits::default()
        )),
        RecoveryWireErrorCode::UnsupportedSchema
    );
    assert_eq!(
        code(&fixture.with_signature(old.payload().source_device_signature())),
        RecoveryWireErrorCode::SignatureRejected
    );
}

#[test]
fn legacy_or_mixed_embedded_histories_are_not_promoted() {
    let fixture = Fixture::new();
    let old = legacy_payload(&fixture);
    let node = fixture.node(fixture.payload().payload().source_device_signature());
    for altered in [
        node.replacing(4, b(old.payload().successor_identity_history().as_bytes())),
        node.replacing(
            6,
            Cbor::Array(vec![b(old.payload().contact_histories()[0].as_bytes())]),
        ),
    ] {
        assert_eq!(
            code(&decode(&altered.encode(), &fixture.offer)),
            RecoveryWireErrorCode::IdentityRejected
        );
    }
    for offset in [3, 5] {
        // schema26/profile6 canonical prefix: a6 00 18 1a 01 06
        let mut history = fixture.successor.as_bytes().to_vec();
        history[offset] ^= 1;
        assert_eq!(
            code(&decode(
                &node.replacing(4, b(history)).encode(),
                &fixture.offer
            )),
            RecoveryWireErrorCode::IdentityRejected
        );
    }
}

#[test]
fn source_signature_rejects_wrong_key_corruption_and_valid_changed_projection() {
    let fixture = Fixture::new();
    let signature = fixture.payload().payload().source_device_signature();
    for seed in [1, 2, 30] {
        assert_eq!(
            code(
                &fixture
                    .with_signature(signing(seed).sign(&fixture.statement().unwrap()).to_bytes())
            ),
            RecoveryWireErrorCode::SignatureRejected
        );
    }
    for offset in [0, 31, 32, 63] {
        let mut bad = signature;
        bad[offset] ^= 1;
        assert_eq!(
            code(&fixture.with_signature(bad)),
            RecoveryWireErrorCode::SignatureRejected
        );
    }
    let mut changed = fixture.clone();
    changed.selection = selection(&fixture.offer, vec![[9; 32]], 9, 21);
    assert_ne!(changed.statement().unwrap(), fixture.statement().unwrap());
    assert_eq!(
        code(&changed.with_signature(signature)),
        RecoveryWireErrorCode::SignatureRejected
    );
    changed.payload(); // same changed projection with its correct signature is valid
    changed = fixture.clone();
    changed.items = vec![tombstone(50, public(1), true, 11)];
    assert_eq!(
        code(&changed.with_signature(signature)),
        RecoveryWireErrorCode::SignatureRejected
    );
    changed.payload();
    changed = fixture.clone();
    changed.contacts.push(contact(5, 6, 10, 50));
    assert_eq!(
        code(&changed.with_signature(signature)),
        RecoveryWireErrorCode::SignatureRejected
    );
    changed.payload();
}

#[test]
fn final_offered_enrollment_and_prefix_author_are_required() {
    let fixture = Fixture::new();
    for successor in [
        history(&[]),
        history(&[TransitionAction::Enroll(Box::new(credential(9, 40)))]),
        history(&[
            TransitionAction::Enroll(Box::new(credential(8, 30))),
            TransitionAction::SetRecoveryCapable {
                device_id: device(8),
                capable: true,
            },
        ]),
    ] {
        let changed = Fixture {
            successor,
            ..fixture.clone()
        };
        assert_eq!(
            code(&changed.statement()),
            RecoveryWireErrorCode::HistoryMismatch
        );
    }
    for author in [device(8), device(99)] {
        assert_eq!(
            code(
                &Fixture {
                    author,
                    ..fixture.clone()
                }
                .statement()
            ),
            RecoveryWireErrorCode::HistoryMismatch
        );
    }
    assert_eq!(
        code(
            &Fixture {
                author: device(0),
                ..fixture.clone()
            }
            .statement()
        ),
        RecoveryWireErrorCode::ZeroValue
    );
    let successor = history(&[
        TransitionAction::Enroll(Box::new(credential(9, 40))),
        TransitionAction::SetRecoveryCapable {
            device_id: device(9),
            capable: true,
        },
        TransitionAction::Enroll(Box::new(credential(8, 30))),
    ]);
    let extended = Fixture {
        successor,
        ..fixture
    };
    let payload = extended.payload();
    assert_eq!(
        decode(payload.as_bytes(), &extended.offer).unwrap(),
        payload
    );
}

#[test]
fn offer_claim_and_selection_are_exactly_bound() {
    let fixture = Fixture::new();
    let payload = fixture.payload();
    let changed_offer = offer_with([31; 32], [32; 32], [34; 32], 500);
    assert!(decode(payload.as_bytes(), &changed_offer).is_err());
    assert_eq!(
        code(
            &Fixture {
                offer: changed_offer.clone(),
                ..fixture.clone()
            }
            .statement()
        ),
        RecoveryWireErrorCode::ClaimMismatch
    );
    let changed = Fixture {
        selection: selection(&changed_offer, vec![[9; 32]], 10, 20),
        offer: changed_offer,
        ..fixture.clone()
    };
    assert_eq!(
        code(&changed.with_signature(payload.payload().source_device_signature())),
        RecoveryWireErrorCode::SignatureRejected
    );
    changed.payload();
    for selection in [
        selection(&fixture.offer, vec![[8; 32]], 10, 20),
        selection(&fixture.offer, vec![[9; 32]], 12, 20),
    ] {
        assert_eq!(
            code(
                &Fixture {
                    selection,
                    ..fixture.clone()
                }
                .statement()
            ),
            RecoveryWireErrorCode::SelectionMismatch
        );
    }
    let changed = Fixture {
        items: vec![
            tombstone(50, public(1), true, 10),
            tombstone(60, public(1), true, 20),
        ],
        ..fixture
    };
    changed.payload(); // both inclusive boundaries are accepted
}

#[test]
fn contact_roots_are_sorted_unique_and_exclude_the_recovering_identity() {
    let fixture = Fixture::new();
    for contacts in [
        vec![fixture.contacts[0].clone(), fixture.contacts[0].clone()],
        vec![history(&[])],
    ] {
        let changed = Fixture {
            contacts,
            ..fixture.clone()
        };
        assert!(matches!(
            code(&changed.statement()),
            RecoveryWireErrorCode::DuplicateValue | RecoveryWireErrorCode::HistoryMismatch
        ));
    }
    let mut changed = fixture.clone();
    changed.contacts.push(contact(5, 6, 10, 50));
    let ordered = changed.payload();
    changed.contacts.reverse();
    assert_eq!(changed.payload(), ordered);
    let payload = ordered.payload();
    let mut reverse = payload
        .contact_histories()
        .iter()
        .map(|history| b(history.as_bytes()))
        .collect::<Vec<_>>();
    reverse.reverse();
    let altered = changed
        .node(payload.source_device_signature())
        .replacing(6, Cbor::Array(reverse));
    assert_eq!(
        code(&decode(&altered.encode(), &fixture.offer)),
        RecoveryWireErrorCode::NonCanonical
    );
}

#[test]
fn author_histories_and_owned_capability_direction_are_enforced() {
    let fixture = Fixture::new();
    for items in [
        vec![live(public(1), false)],
        vec![live(public(3), true)],
        vec![live(public(5), false)],
        vec![tombstone(50, public(1), false, 11)],
        vec![tombstone(50, public(3), true, 11)],
        vec![tombstone(50, public(5), false, 11)],
    ] {
        assert_eq!(
            code(
                &Fixture {
                    items,
                    ..fixture.clone()
                }
                .statement()
            ),
            RecoveryWireErrorCode::HistoryMismatch
        );
    }
    for items in [
        vec![live(public(3), false)],
        vec![tombstone(50, public(1), true, 11)],
    ] {
        Fixture {
            items,
            ..fixture.clone()
        }
        .payload();
    }
    assert_eq!(
        code(
            &Fixture {
                contacts: vec![],
                ..fixture
            }
            .statement()
        ),
        RecoveryWireErrorCode::HistoryMismatch
    );
}

#[test]
fn duplicate_live_tombstone_effects_and_cardinality_are_refused() {
    let fixture = Fixture::new();
    for items in [
        vec![fixture.items[0].clone(), fixture.items[0].clone()],
        vec![fixture.items[0].clone(), tombstone(11, public(1), true, 11)], // target event12 collides
        vec![fixture.items[0].clone(), tombstone(10, public(1), true, 11)], // handle10 collides
    ] {
        assert_eq!(
            code(
                &Fixture {
                    items,
                    ..fixture.clone()
                }
                .statement()
            ),
            RecoveryWireErrorCode::DuplicateValue
        );
    }
    for count in [0, 97] {
        assert_eq!(
            code(
                &Fixture {
                    items: vec![fixture.items[0].clone(); count],
                    ..fixture.clone()
                }
                .statement()
            ),
            RecoveryWireErrorCode::PayloadItemLimit
        );
    }
    assert_eq!(
        code(
            &Fixture {
                contacts: vec![fixture.contacts[0].clone(); 33],
                ..fixture
            }
            .statement()
        ),
        RecoveryWireErrorCode::ContactHistoryLimit
    );
}

#[test]
fn account_only_payload_authenticates_without_contact_histories_or_items() {
    let fixture = Fixture::new();
    let statement = recovery_payload_authorization_statement_v2(
        &fixture.offer,
        None,
        &fixture.successor,
        &[],
        fixture.author,
        &[],
    )
    .unwrap();
    let signature = signing(20).sign(&statement).to_bytes();
    let account_only = RecoveryPayloadV2::from_signed_parts(
        &fixture.offer,
        None,
        fixture.successor.clone(),
        vec![],
        fixture.author,
        vec![],
        signature,
    )
    .unwrap();
    let encoded = encode_recovery_payload_v2(&fixture.offer, &account_only).unwrap();
    assert_eq!(decode(encoded.as_bytes(), &fixture.offer).unwrap(), encoded);
    assert!(encoded.payload().selection().is_none());
    assert!(encoded.payload().contact_histories().is_empty());
    assert!(encoded.payload().items().is_empty());

    let node = fixture
        .node(signature)
        .replacing(3, b(b""))
        .replacing(6, Cbor::Array(vec![]))
        .replacing(7, Cbor::Array(vec![]));
    assert_eq!(node.encode(), encoded.as_bytes());
    for changed in [
        node.replacing(3, b(fixture.selection.as_bytes())),
        node.replacing(6, fixture.contacts_node()),
        node.replacing(7, fixture.items_node()),
        node.replacing(8, b(fixture.payload().payload().source_device_signature())),
    ] {
        assert!(decode(&changed.encode(), &fixture.offer).is_err());
    }
}

#[test]
fn payload_decoder_refuses_noncanonical_fields_types_trailing_and_all_truncations() {
    let fixture = Fixture::new();
    let payload = fixture.payload();
    let node = fixture.node(payload.payload().source_device_signature());
    for altered in [
        node.replacing(0, u(28)),
        node.replacing(1, u(5)),
        node.replacing(1, u(6)),
        node.replacing(2, u(1)),
        node.replacing(5, b([0; 32])),
        node.replacing(8, b([1; 63])),
        node.replacing(7, Cbor::Array(vec![])),
    ] {
        assert!(decode(&altered.encode(), &fixture.offer).is_err());
    }
    let Cbor::Map(fields) = node else {
        unreachable!()
    };
    let mut duplicate = fields.clone();
    duplicate[8].0 = 7;
    let mut extra = fields.clone();
    extra.push((9, u(1)));
    let mut reordered = fields;
    reordered.swap(2, 3);
    for fields in [duplicate, extra, reordered] {
        assert!(decode(&Cbor::Map(fields).encode(), &fixture.offer).is_err());
    }
    let mut nonminimal = payload.as_bytes().to_vec();
    nonminimal.splice(2..4, [0x19, 0, 27]);
    assert_eq!(
        code(&decode(&nonminimal, &fixture.offer)),
        RecoveryWireErrorCode::NonCanonical
    );
    let mut trailing = payload.as_bytes().to_vec();
    trailing.push(0);
    assert!(decode(&trailing, &fixture.offer).is_err());
    for end in 0..payload.as_bytes().len() {
        assert!(
            decode(&payload.as_bytes()[..end], &fixture.offer).is_err(),
            "truncation {end}"
        );
    }
}

#[test]
fn outer_and_new_embedded_history_bounds_remain_independent() {
    let fixture = Fixture::new();
    let payload = fixture.payload();
    assert_eq!(MAX_RECOVERY_PAYLOAD_BYTES_V2, 1_000_000);
    assert_eq!(
        code(&decode(&vec![0; 1_000_001], &fixture.offer)),
        RecoveryWireErrorCode::ObjectLimit
    );
    let limits = DecodeLimits::new(payload.as_bytes().len() - 1, 4, 32_768, 32, 96, 16).unwrap();
    assert_eq!(
        code(&decode_canonical_recovery_payload_v2(
            payload.as_bytes(),
            &fixture.offer,
            limits
        )),
        RecoveryWireErrorCode::ObjectLimit
    );
    let outer_depth = DecodeLimits::new(1_000_000, 3, 32_768, 32, 96, 16).unwrap();
    assert_eq!(
        decode_canonical_recovery_payload_v2(payload.as_bytes(), &fixture.offer, outer_depth)
            .unwrap(),
        payload
    );
    for (limits, expected) in [
        (
            DecodeLimits::new(1_000_000, 2, 32_768, 32, 96, 16).unwrap(),
            RecoveryWireErrorCode::DepthLimit,
        ),
        (
            DecodeLimits::new(1_000_000, 4, 18, 32, 96, 16).unwrap(),
            RecoveryWireErrorCode::ItemLimit,
        ),
    ] {
        assert_eq!(
            code(&decode_canonical_recovery_payload_v2(
                payload.as_bytes(),
                &fixture.offer,
                limits
            )),
            expected
        );
    }
    let one_item = DecodeLimits::new(1_000_000, 4, 32_768, 32, 1, 16).unwrap();
    assert_eq!(
        code(&decode_canonical_recovery_payload_v2(
            payload.as_bytes(),
            &fixture.offer,
            one_item
        )),
        RecoveryWireErrorCode::PayloadItemLimit
    );
    let node = fixture.node(payload.payload().source_device_signature());
    // Passing the outer bstr admission is not cryptographic history acceptance.
    assert_eq!(
        code(&decode(
            &node.replacing(4, b(vec![0; 131_073])).encode(),
            &fixture.offer
        )),
        RecoveryWireErrorCode::IdentityRejected
    );
    assert_eq!(
        code(&decode(
            &node.replacing(4, b(vec![0; 147_457])).encode(),
            &fixture.offer
        )),
        RecoveryWireErrorCode::FieldLimit
    );
}

fn chunk_binding(header: &RecoveryTransferChunkHeaderV2) -> Vec<u8> {
    let mut bytes = header.claim().to_vec();
    for value in [
        u32::from(header.chunk_index()),
        u32::from(header.chunk_count()),
        header.complete_payload_len(),
    ] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.extend_from_slice(&header.complete_payload_sha256());
    bytes.extend_from_slice(&header.recipient_x25519());
    bytes.extend_from_slice(&header.challenge());
    bytes.extend_from_slice(&header.target_store_commitment());
    bytes.extend_from_slice(&header.expiry().to_be_bytes());
    bytes
}

fn chunk_node(header: &RecoveryTransferChunkHeaderV2, enc: [u8; 32], ciphertext: &[u8]) -> Cbor {
    Cbor::Map(vec![
        (0, u(28)),
        (1, u(7)),
        (2, b(header.claim())),
        (3, u(u64::from(header.chunk_index()))),
        (4, u(u64::from(header.chunk_count()))),
        (5, u(u64::from(header.complete_payload_len()))),
        (6, b(header.complete_payload_sha256())),
        (7, b(header.recipient_x25519())),
        (8, b(header.challenge())),
        (9, b(header.target_store_commitment())),
        (10, u(header.expiry())),
        (11, b(enc)),
        (12, b(ciphertext)),
    ])
}

fn expected_hpke_transcripts(header: &RecoveryTransferChunkHeaderV2) -> (Vec<u8>, Vec<u8>) {
    let mut ids = Vec::new();
    for value in [28_u16, 7, 27, 7, 26, 6] {
        ids.extend_from_slice(&value.to_be_bytes());
    }
    let mut info = b"wobbegong.secure-v1.recovery-v2.hpke-info\0".to_vec();
    info.extend_from_slice(&ids);
    for value in [0x20_u16, 1, 1] {
        info.extend_from_slice(&value.to_be_bytes());
    }
    info.push(1);
    info.extend_from_slice(&chunk_binding(header));
    let mut aad = b"wobbegong.secure-v1.recovery-v2.hpke-aad\0".to_vec();
    aad.extend_from_slice(&ids);
    aad.extend_from_slice(&chunk_binding(header));
    (info, aad)
}

#[test]
fn hpke_transcripts_bind_both_outer_formats_and_strong_history_profile_exactly() {
    let offer = offer();
    let header = RecoveryTransferChunkHeaderV2::new(&offer, 1, 2, 65_160, [44; 32]).unwrap();
    let (info, aad) = expected_hpke_transcripts(&header);
    assert_eq!(recovery_hpke_info_v2(&header), info);
    assert_eq!(recovery_hpke_aad_v2(&header), aad);
    assert_ne!(info, aad);
    let old = RecoveryTransferChunkHeaderV1::new(&offer, 0, 1, 65_160, [44; 32]).unwrap();
    assert_ne!(recovery_hpke_info_v1(&old), info);
    assert_ne!(recovery_hpke_aad_v1(&old), aad);
    assert_eq!(header.claim(), recovery_claim_v1(&offer).unwrap());
    assert_eq!(header.recipient_x25519(), offer.offer().recipient_x25519());
    assert_eq!(header.challenge(), offer.offer().challenge());
    assert_eq!(
        header.target_store_commitment(),
        offer.offer().target_store_commitment()
    );
    assert_eq!(header.expiry(), offer.offer().expiry());
}

#[test]
fn every_chunk_context_field_changes_the_hpke_projection() {
    let offer = offer();
    let base = RecoveryTransferChunkHeaderV2::new(&offer, 0, 2, 65_160, [44; 32]).unwrap();
    let mut alternatives = vec![
        RecoveryTransferChunkHeaderV2::new(&offer, 1, 2, 65_160, [44; 32]).unwrap(),
        RecoveryTransferChunkHeaderV2::new(&offer, 0, 3, 130_319, [44; 32]).unwrap(),
        RecoveryTransferChunkHeaderV2::new(&offer, 0, 2, 65_161, [44; 32]).unwrap(),
        RecoveryTransferChunkHeaderV2::new(&offer, 0, 2, 65_160, [45; 32]).unwrap(),
    ];
    for different in [
        offer_with([34; 32], [32; 32], [33; 32], 500),
        offer_with([31; 32], [34; 32], [33; 32], 500),
        offer_with([31; 32], [32; 32], [34; 32], 500),
        offer_with([31; 32], [32; 32], [33; 32], 501),
    ] {
        alternatives
            .push(RecoveryTransferChunkHeaderV2::new(&different, 0, 2, 65_160, [44; 32]).unwrap());
    }
    for other in alternatives {
        // Full independent reconstruction prevents the changed offer claim
        // from masking an omitted repeated field in the actual projection.
        let (expected_info, expected_aad) = expected_hpke_transcripts(&other);
        assert_eq!(recovery_hpke_info_v2(&other), expected_info);
        assert_eq!(recovery_hpke_aad_v2(&other), expected_aad);
        assert_ne!(recovery_hpke_info_v2(&base), recovery_hpke_info_v2(&other));
        assert_ne!(recovery_hpke_aad_v2(&base), recovery_hpke_aad_v2(&other));
    }
}

#[test]
fn deterministic_split_covers_boundaries_once_and_rejects_noncanonical_counts() {
    assert_eq!(RECOVERY_HPKE_PROFILE_ID_V2, 7);
    assert_eq!(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V2, 65_159);
    assert_eq!(MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2, 65_423);
    for length in [
        1, 23, 24, 255, 256, 65_158, 65_159, 65_160, 65_535, 65_536, 130_318, 130_319, 1_000_000,
    ] {
        let count = recovery_chunk_count_v2(length).unwrap();
        let mut end = 0;
        for index in 0..count {
            let range = chunk_range_v2(length, index, count).unwrap();
            assert_eq!(range.start, end);
            assert!((1..=65_159).contains(&range.len()));
            end = range.end;
        }
        assert_eq!(end, usize::try_from(length).unwrap());
        assert!(chunk_range_v2(length, count, count).is_err());
        assert!(chunk_range_v2(length, 0, count + 1).is_err());
    }
    assert_eq!(recovery_chunk_count_v2(65_159).unwrap(), 1);
    assert_eq!(recovery_chunk_count_v2(65_160).unwrap(), 2);
    assert_eq!(recovery_chunk_count_v2(1_000_000).unwrap(), 16);
    for length in [0, 1_000_001, u32::MAX] {
        assert_eq!(
            code(&recovery_chunk_count_v2(length)),
            RecoveryWireErrorCode::ObjectLimit
        );
    }
}

#[test]
fn chunk_shape_round_trip_exact_encoding_and_maximum_widths() {
    let offer = offer_with([31; 32], [32; 32], [33; 32], u64::MAX);
    for length in [1, 65_159, 65_160, 1_000_000] {
        let count = recovery_chunk_count_v2(length).unwrap();
        let header =
            RecoveryTransferChunkHeaderV2::new(&offer, 0, count, length, [44; 32]).unwrap();
        let ciphertext = vec![0x55; chunk_range_v2(length, 0, count).unwrap().len() + 16];
        let chunk =
            RecoveryTransferChunkV2::new(header.clone(), [45; 32], ciphertext.clone()).unwrap();
        let canonical = encode_recovery_transfer_chunk_v2(&offer, &chunk).unwrap();
        assert_eq!(
            canonical.as_bytes(),
            chunk_node(&header, [45; 32], &ciphertext).encode()
        );
        assert_eq!(canonical.chunk().header(), &header);
        assert_eq!(canonical.chunk().encapsulated_x25519(), [45; 32]);
        assert_eq!(canonical.chunk().ciphertext(), ciphertext);
        assert_eq!(
            decode_canonical_recovery_transfer_chunk_v2(
                canonical.as_bytes(),
                &offer,
                DecodeLimits::default()
            )
            .unwrap(),
            canonical
        );
        assert_eq!(canonical.clone().into_bytes(), canonical.as_bytes());
        assert!(canonical.as_bytes().len() <= 65_423);
        if length == 1_000_000 {
            assert_eq!(canonical.as_bytes().len(), 65_415);
        }
    }
}

#[test]
fn valid_legacy_and_strong_chunks_are_not_cross_decoded() {
    let offer = offer();
    let old_header = RecoveryTransferChunkHeaderV1::new(&offer, 0, 1, 1, [44; 32]).unwrap();
    let old = encode_recovery_transfer_chunk_v1(
        &offer,
        &RecoveryTransferChunkV1::new(old_header, [45; 32], vec![0x55; 17]).unwrap(),
    )
    .unwrap();
    let header = RecoveryTransferChunkHeaderV2::new(&offer, 0, 1, 1, [44; 32]).unwrap();
    let new = encode_recovery_transfer_chunk_v2(
        &offer,
        &RecoveryTransferChunkV2::new(header, [45; 32], vec![0x55; 17]).unwrap(),
    )
    .unwrap();
    assert_eq!(
        decode_canonical_recovery_transfer_chunk_v1(
            old.as_bytes(),
            &offer,
            DecodeLimits::default()
        )
        .unwrap(),
        old
    );
    assert_eq!(
        decode_canonical_recovery_transfer_chunk_v2(
            new.as_bytes(),
            &offer,
            DecodeLimits::default()
        )
        .unwrap(),
        new
    );
    assert_eq!(
        code(&decode_canonical_recovery_transfer_chunk_v2(
            old.as_bytes(),
            &offer,
            DecodeLimits::default()
        )),
        RecoveryWireErrorCode::UnsupportedSchema
    );
    assert_eq!(
        code(&decode_canonical_recovery_transfer_chunk_v1(
            new.as_bytes(),
            &offer,
            DecodeLimits::default()
        )),
        RecoveryWireErrorCode::UnsupportedSchema
    );
}

#[test]
fn chunk_offer_repetition_ciphertext_lengths_and_hostile_wire_fail_closed() {
    let offer = offer();
    let header = RecoveryTransferChunkHeaderV2::new(&offer, 0, 1, 1, [44; 32]).unwrap();
    for length in [0, 16, 18, 65_176] {
        assert_eq!(
            code(&RecoveryTransferChunkV2::new(
                header.clone(),
                [45; 32],
                vec![0x55; length]
            )),
            RecoveryWireErrorCode::ChunkMismatch
        );
    }
    assert_eq!(
        code(&RecoveryTransferChunkV2::new(
            header.clone(),
            [0; 32],
            vec![0x55; 17]
        )),
        RecoveryWireErrorCode::ZeroValue
    );
    assert_eq!(
        code(&RecoveryTransferChunkHeaderV2::new(
            &offer, 0, 1, 1, [0; 32]
        )),
        RecoveryWireErrorCode::ZeroValue
    );
    let node = chunk_node(&header, [45; 32], &[0x55; 17]);
    let bytes = node.encode();
    for (key, value) in [
        (0, u(21)),
        (1, u(5)),
        (1, u(6)),
        (2, b([46; 32])),
        (3, u(1)),
        (4, u(0)),
        (4, u(17)),
        (5, u(0)),
        (5, u(u64::MAX)),
        (6, b([0; 32])),
        (7, b([46; 32])),
        (8, b([46; 32])),
        (9, b([46; 32])),
        (10, u(501)),
        (11, b([0; 32])),
        (12, b([0x55; 18])),
    ] {
        assert!(
            decode_canonical_recovery_transfer_chunk_v2(
                &node.replacing(key, value).encode(),
                &offer,
                DecodeLimits::default()
            )
            .is_err(),
            "field {key}"
        );
    }
    for end in 0..bytes.len() {
        assert!(
            decode_canonical_recovery_transfer_chunk_v2(
                &bytes[..end],
                &offer,
                DecodeLimits::default()
            )
            .is_err()
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(
        decode_canonical_recovery_transfer_chunk_v2(&trailing, &offer, DecodeLimits::default())
            .is_err()
    );
    let different = offer_with([31; 32], [32; 32], [34; 32], 500);
    let chunk = RecoveryTransferChunkV2::new(header, [45; 32], vec![0x55; 17]).unwrap();
    assert_eq!(
        code(&encode_recovery_transfer_chunk_v2(&different, &chunk)),
        RecoveryWireErrorCode::ClaimMismatch
    );
    assert!(
        decode_canonical_recovery_transfer_chunk_v2(&bytes, &different, DecodeLimits::default())
            .is_err()
    );
}

#[test]
fn caller_chunk_limit_is_not_bypassed_by_valid_shape() {
    let offer = offer();
    let header = RecoveryTransferChunkHeaderV2::new(&offer, 1, 2, 65_160, [44; 32]).unwrap();
    let chunk = RecoveryTransferChunkV2::new(header, [45; 32], vec![0x55; 17]).unwrap();
    let canonical = encode_recovery_transfer_chunk_v2(&offer, &chunk).unwrap();
    let one = DecodeLimits::new(1_000_000, 4, 32_768, 32, 96, 1).unwrap();
    assert_eq!(
        code(&decode_canonical_recovery_transfer_chunk_v2(
            canonical.as_bytes(),
            &offer,
            one
        )),
        RecoveryWireErrorCode::ChunkLimit
    );
    assert_eq!(
        decode_canonical_recovery_transfer_chunk_v2(
            canonical.as_bytes(),
            &offer,
            DecodeLimits::default()
        )
        .unwrap(),
        canonical
    );
}

#[test]
fn chunk_parser_enforces_whole_object_item_and_canonical_map_bounds() {
    let offer = offer();
    let header = RecoveryTransferChunkHeaderV2::new(&offer, 0, 1, 1, [44; 32]).unwrap();
    let node = chunk_node(&header, [45; 32], &[0x55; 17]);
    let bytes = node.encode();
    decode_canonical_recovery_transfer_chunk_v2(&bytes, &offer, DecodeLimits::default()).unwrap();
    assert_eq!(
        code(&decode_canonical_recovery_transfer_chunk_v2(
            &vec![0; 65_424],
            &offer,
            DecodeLimits::default()
        )),
        RecoveryWireErrorCode::ObjectLimit
    );
    let items = DecodeLimits::new(1_000_000, 4, 26, 32, 96, 16).unwrap();
    assert_eq!(
        code(&decode_canonical_recovery_transfer_chunk_v2(
            &bytes, &offer, items
        )),
        RecoveryWireErrorCode::ItemLimit
    );
    let Cbor::Map(fields) = node else {
        unreachable!()
    };
    let mut duplicate = fields.clone();
    duplicate[12].0 = 11;
    let mut missing = fields.clone();
    missing.pop();
    let mut extra = fields.clone();
    extra.push((13, u(1)));
    let mut reordered = fields;
    reordered.swap(2, 3);
    for malformed in [duplicate, missing, extra, reordered] {
        assert!(
            decode_canonical_recovery_transfer_chunk_v2(
                &Cbor::Map(malformed).encode(),
                &offer,
                DecodeLimits::default()
            )
            .is_err()
        );
    }
    let mut nonminimal = bytes;
    nonminimal.splice(2..4, [0x19, 0, 28]);
    assert_eq!(
        code(&decode_canonical_recovery_transfer_chunk_v2(
            &nonminimal,
            &offer,
            DecodeLimits::default()
        )),
        RecoveryWireErrorCode::NonCanonical
    );
}

#[test]
fn debug_is_bounded_and_does_not_expose_fixture_values() {
    let fixture = Fixture::new();
    let payload = fixture.payload();
    let header = RecoveryTransferChunkHeaderV2::new(&fixture.offer, 0, 1, 1, [44; 32]).unwrap();
    let chunk = RecoveryTransferChunkV2::new(header.clone(), [45; 32], vec![0x55; 17]).unwrap();
    let canonical = encode_recovery_transfer_chunk_v2(&fixture.offer, &chunk).unwrap();
    for debug in [
        format!("{payload:?}"),
        format!("{:?}", payload.payload()),
        format!("{header:?}"),
        format!("{chunk:?}"),
        format!("{canonical:?}"),
    ] {
        assert!(debug.len() < 1200);
        assert!(debug.contains("redacted"));
        for value in [
            format!("{:?}", public(1)),
            format!("{:?}", [33; 32]),
            format!("{:?}", [44; 32]),
            format!("{:?}", payload.payload().source_device_signature()),
            "public fixture".to_owned(),
        ] {
            assert!(!debug.contains(&value));
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

fn vector_record(output: &mut String, name: &str, schema: &str, expectation: &str, bytes: &[u8]) {
    writeln!(
        output,
        "\nvector={name}\nschema={schema}\nexpect={expectation}\nsegments=HEX({})",
        hex(bytes)
    )
    .unwrap();
}

// Expected text is generated only from fixed disposable fixtures. Returning
// strings does not publish files or authorize production use of these objects.
fn published_vector_texts() -> (String, String) {
    let fixture = Fixture::new();
    let payload = fixture.payload();
    let statement = fixture.statement().unwrap();
    let payload_node = fixture.node(payload.payload().source_device_signature());
    assert_eq!(payload_node.encode(), payload.as_bytes());
    assert_eq!(decode(payload.as_bytes(), &fixture.offer).unwrap(), payload);
    let length = u32::try_from(payload.as_bytes().len()).unwrap();
    let header =
        RecoveryTransferChunkHeaderV2::new(&fixture.offer, 0, 1, length, hash(payload.as_bytes()))
            .unwrap();
    let ciphertext = vec![0x55; payload.as_bytes().len() + 16];
    let chunk = encode_recovery_transfer_chunk_v2(
        &fixture.offer,
        &RecoveryTransferChunkV2::new(header.clone(), [45; 32], ciphertext.clone()).unwrap(),
    )
    .unwrap();
    let chunk_projection = chunk_node(&header, [45; 32], &ciphertext);
    assert_eq!(chunk_projection.encode(), chunk.as_bytes());

    let mut positive = String::from(
        "# Fixed public disposable fixtures; no production keys or recovery authority.\n# Offer, strong histories and payload source signature are authenticated by Rust.\n# Chunk ciphertext and nested DM signature are shape fixtures, not HPKE/DM evidence.\n",
    );
    vector_record(
        &mut positive,
        "DBR-OFFER-POSITIVE-001",
        "recovery-offer-v1",
        "accept",
        fixture.offer.as_bytes(),
    );
    let offer_statement = recovery_offer_authorization_statement_v1(
        fixture.offer.offer().pending_credential(),
        fixture.offer.offer().recipient_x25519(),
        fixture.offer.offer().challenge(),
        fixture.offer.offer().target_store_commitment(),
        fixture.offer.offer().expiry(),
    )
    .unwrap();
    writeln!(
        &mut positive,
        "signature_preimage=HEX({})",
        hex(&offer_statement)
    )
    .unwrap();
    vector_record(
        &mut positive,
        "DBR-SELECTION-POSITIVE-001",
        "recovery-selection-v1",
        "accept",
        fixture.selection.as_bytes(),
    );
    vector_record(
        &mut positive,
        "DBR-PAYLOAD-POSITIVE-001",
        "recovery-payload-v2",
        "accept",
        payload.as_bytes(),
    );
    writeln!(
        &mut positive,
        "source_preimage=HEX({})\npayload_sha256=HEX({})",
        hex(&statement),
        hex(&hash(payload.as_bytes()))
    )
    .unwrap();
    vector_record(
        &mut positive,
        "DBR-CHUNK-POSITIVE-001",
        "recovery-transfer-chunk-v2",
        "accept",
        chunk.as_bytes(),
    );
    writeln!(
        &mut positive,
        "hpke_info=HEX({})\nhpke_aad=HEX({})",
        hex(&recovery_hpke_info_v2(&header)),
        hex(&recovery_hpke_aad_v2(&header))
    )
    .unwrap();

    let negative = negative_vector_text(&fixture, &payload, &chunk_projection, &ciphertext);
    (positive, negative)
}

fn negative_vector_text(
    fixture: &Fixture,
    payload: &CanonicalRecoveryPayloadV2,
    chunk_projection: &Cbor,
    ciphertext: &[u8],
) -> String {
    let payload_node = fixture.node(payload.payload().source_device_signature());
    let old = legacy_payload(fixture);
    let mut nonminimal = payload.as_bytes().to_vec();
    nonminimal.splice(2..4, [0x19, 0, 27]);
    let mut trailing = payload.as_bytes().to_vec();
    trailing.push(0);
    let payload_negatives = [
        (
            "DBR-PAYLOAD-WRONG-PROFILE",
            "E_PROFILE",
            RecoveryWireErrorCode::UnsupportedProfile,
            payload_node.replacing(1, u(5)).encode(),
        ),
        (
            "DBR-PAYLOAD-LEGACY-HISTORY",
            "E_IDENTITY_REJECTED",
            RecoveryWireErrorCode::IdentityRejected,
            payload_node
                .replacing(4, b(old.payload().successor_identity_history().as_bytes()))
                .encode(),
        ),
        (
            "DBR-PAYLOAD-NONMINIMAL",
            "E_NONCANONICAL",
            RecoveryWireErrorCode::NonCanonical,
            nonminimal,
        ),
        (
            "DBR-PAYLOAD-TRAILING",
            "E_TRAILING_BYTES",
            RecoveryWireErrorCode::TrailingBytes,
            trailing,
        ),
    ];
    let chunk_negatives = [
        (
            "DBR-CHUNK-WRONG-PROFILE",
            "E_PROFILE",
            RecoveryWireErrorCode::UnsupportedProfile,
            chunk_projection.replacing(1, u(5)).encode(),
        ),
        (
            "DBR-CHUNK-COUNT-MISMATCH",
            "E_CHUNK_MISMATCH",
            RecoveryWireErrorCode::ChunkMismatch,
            chunk_projection.replacing(4, u(2)).encode(),
        ),
        (
            "DBR-CHUNK-SHORT-CIPHERTEXT",
            "E_CHUNK_MISMATCH",
            RecoveryWireErrorCode::ChunkMismatch,
            chunk_projection
                .replacing(12, b(&ciphertext[..ciphertext.len() - 1]))
                .encode(),
        ),
    ];
    let mut negative = String::from(
        "# Concrete structural mutations of the fixed public positive fixtures.\n# Rejections are structural categories, not independent cryptographic verification.\n",
    );
    for (name, label, rust_code, bytes) in payload_negatives {
        assert_eq!(code(&decode(&bytes, &fixture.offer)), rust_code);
        vector_record(
            &mut negative,
            name,
            "recovery-payload-v2",
            &format!("reject:{label}"),
            &bytes,
        );
    }
    for (name, label, rust_code, bytes) in chunk_negatives {
        assert_eq!(
            code(&decode_canonical_recovery_transfer_chunk_v2(
                &bytes,
                &fixture.offer,
                DecodeLimits::default()
            )),
            rust_code
        );
        vector_record(
            &mut negative,
            name,
            "recovery-transfer-chunk-v2",
            &format!("reject:{label}"),
            &bytes,
        );
    }
    negative
}

#[test]
#[ignore = "explicit stdout-only emission of fixed public fixture vectors"]
fn emit_device_bound_recovery_vectors() {
    let (positive, negative) = published_vector_texts();
    println!(
        "\nBEGIN device-bound-recovery-positive-v1.txt\n{positive}END device-bound-recovery-positive-v1.txt"
    );
    println!(
        "BEGIN device-bound-recovery-negative-v1.txt\n{negative}END device-bound-recovery-negative-v1.txt"
    );
}

#[test]
fn published_device_bound_recovery_vectors_match_exact_fixed_fixtures() {
    let (positive, negative) = published_vector_texts();
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/schemas/secure-v1/vectors");
    for (filename, expected, count) in [
        ("device-bound-recovery-positive-v1.txt", positive, 4),
        ("device-bound-recovery-negative-v1.txt", negative, 7),
    ] {
        let supplied = std::fs::read_to_string(directory.join(filename))
            .expect("fixed published recovery vector file must exist");
        assert!(supplied.len() < 128 * 1024);
        assert!(!supplied.contains('\r'));
        let records = |text: &str| {
            text.lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            supplied
                .lines()
                .filter(|line| line.starts_with("vector="))
                .count(),
            count
        );
        assert_eq!(
            records(&supplied),
            records(&expected),
            "published fixed fixture drift"
        );
    }
}
