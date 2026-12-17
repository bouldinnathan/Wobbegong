//! Safe ownership/drop-contract checks; never inspect released memory.

use super::*;
use zeroize::{Zeroize, ZeroizeOnDrop};

fn protected<T: ZeroizeOnDrop>(_: &T) {}

fn identity() -> IdentityRoot {
    IdentityRoot::from_bytes(
        ed25519_dalek::SigningKey::from_bytes(&[4; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap()
}

fn live() -> RecoveryLiveItemV1 {
    // Direct private construction isolates ownership from codec authentication.
    // These are fixed public fixture bytes, not a valid authenticated DM.
    RecoveryLiveItemV1 {
        target_handle: [1; 32],
        timestamp_bucket: 300,
        conversation_id: [2; 32],
        event_id: [3; 32],
        author_identity: identity(),
        canonical_dm_bytes: Zeroizing::new(vec![0x61; 8_192]),
        owned_deletion_capability: Zeroizing::new(Some([0x62; 32])),
    }
}

#[test]
fn live_message_and_capability_fields_have_zeroizing_drop_contracts() {
    let mut item = live();
    protected(&item.canonical_dm_bytes);
    protected(&item.owned_deletion_capability);
    let cloned = item.clone();
    assert_ne!(
        item.canonical_dm_bytes.as_ptr(),
        cloned.canonical_dm_bytes.as_ptr()
    );
    item.canonical_dm_bytes.zeroize();
    item.owned_deletion_capability.zeroize();
    assert!(item.canonical_dm_bytes.is_empty());
    assert!(item.owned_deletion_capability().is_none());
    assert_eq!(cloned.canonical_dm_bytes(), &[0x61; 8_192]);
    assert_eq!(cloned.owned_deletion_capability(), Some(&[0x62; 32]));
}

#[test]
fn tombstone_capability_is_borrowed_and_zeroizing() {
    let mut item = RecoveryTombstoneItemV1::new(
        [1; 32],
        300,
        [2; 32],
        [3; 32],
        identity(),
        [5; 32],
        [6; 32],
        Some([7; 32]),
    )
    .unwrap();
    protected(&item.owned_deletion_capability);
    let cloned = item.clone();
    let borrowed: Option<&[u8; 32]> = item.owned_deletion_capability();
    assert_eq!(borrowed, Some(&[7; 32]));
    item.owned_deletion_capability.zeroize();
    assert!(item.owned_deletion_capability().is_none());
    assert_eq!(cloned.owned_deletion_capability(), Some(&[7; 32]));
}

#[test]
fn both_canonical_payload_fields_require_zeroizing_owners_at_compile_time() {
    fn v1(value: &CanonicalRecoveryPayloadV1) {
        protected(&value.bytes);
    }
    fn v2(value: &device_bound::CanonicalRecoveryPayloadV2) {
        // Public extraction must preserve its zeroizing ownership type.
        let bytes: Zeroizing<Vec<u8>> = value.clone().into_bytes();
        protected(&bytes);
    }
    let _: fn(&CanonicalRecoveryPayloadV1) = v1;
    let _: fn(&device_bound::CanonicalRecoveryPayloadV2) = v2;
}

#[test]
fn signature_scratch_is_exactly_preallocated_and_wire_identical() {
    let items = vec![RecoveryPayloadItemV1::Live(live()); 16];
    let exact_len = encoded_payload_items_array_len(&items).unwrap();
    let mut output = Vec::with_capacity(exact_len);
    encode_payload_items_array(&items, &mut output);
    let mut guarded = encode_protected_payload_items_array(&items).unwrap();
    protected(&guarded);
    assert_eq!(guarded.as_slice(), output);
    assert_eq!(guarded.len(), exact_len);
    assert_eq!(guarded.capacity(), exact_len);
    guarded.zeroize();
    assert!(guarded.is_empty());
}

#[test]
fn capability_decode_retains_guard_across_validation_and_truncation() {
    for length in 0..=33 {
        let mut bytes = Vec::new();
        encode_bytes(&vec![1; length], &mut bytes);
        let mut decoder = Decoder::new(&bytes, DecodeLimits::default());
        match length {
            0 | 32 => {
                let mut value = decode_optional_capability(&mut decoder).unwrap();
                protected(&value);
                assert_eq!(value.is_some(), length == 32);
                value.zeroize();
                assert!(value.is_none());
            }
            _ => assert!(decode_optional_capability(&mut decoder).is_err()),
        }
    }
    let mut zero = Vec::new();
    encode_bytes(&[0; 32], &mut zero);
    assert!(decode_optional_capability(&mut Decoder::new(&zero, DecodeLimits::default())).is_err());
}

#[test]
fn malformed_live_projection_refuses_without_returning_owned_plaintext() {
    assert!(
        RecoveryLiveItemV1::new(
            [1; 32],
            300,
            [2; 32],
            [3; 32],
            vec![0x61; 32],
            Some([7; 32]),
        )
        .is_err()
    );
    for timestamp in [0, 300] {
        assert!(
            RecoveryTombstoneItemV1::new(
                [1; 32],
                timestamp,
                [2; 32],
                [3; 32],
                identity(),
                [5; 32],
                [6; 32],
                Some([0; 32]),
            )
            .is_err()
        );
    }
}
