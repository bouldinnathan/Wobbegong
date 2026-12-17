use super::*;

#[test]
fn comparison_preserves_canonical_models_and_rejects_each_changed_byte() {
    for source in [
        model(),
        account_model(),
        without_account(&account_model()),
        incoming_model(true),
        incoming_model(false),
    ] {
        let encoded = encode_snapshot_v1(&source).unwrap();
        let reopened = decode_snapshot_v1(encoded.as_bytes(), source.profile()).unwrap();
        assert_eq!(encode_snapshot_v1(&reopened).unwrap(), encoded);
        for index in 0..encoded.len() {
            let mut changed = encoded.as_bytes().to_vec();
            changed[index] ^= 1;
            let mut comparison = Encoder::comparing(&changed, MAX_ENCODED_SNAPSHOT_BYTES).unwrap();
            assert!(
                write_snapshot(&mut comparison, &source).is_err(),
                "byte {index}"
            );
            assert!(comparison.finish_comparison().is_err());
        }
    }
}

#[test]
fn empty_optional_extension_remains_noncanonical() {
    let source = model();
    let mut output = Encoder::with_limit(MAX_ENCODED_SNAPSHOT_BYTES);
    write_snapshot(&mut output, &source).unwrap();
    output.u8(2).unwrap();
    encode_v2_extension(&mut output, &source).unwrap();
    let bytes = output.finish();
    assert!(matches!(
        decode_snapshot_v1(&bytes, source.profile()),
        Err(RepositoryError::InvalidSnapshotEncoding)
    ));
}

#[test]
fn canonical_field_stream_does_not_replace_snapshot_state_validation() {
    let mut source = account_model();
    source.state_aead_nonces.clear();
    let mut output = Encoder::with_limit(MAX_ENCODED_SNAPSHOT_BYTES);
    write_snapshot(&mut output, &source).unwrap();
    let bytes = output.finish();
    let mut comparison = Encoder::comparing(&bytes, MAX_ENCODED_SNAPSHOT_BYTES).unwrap();
    write_snapshot(&mut comparison, &source).unwrap();
    comparison.finish_comparison().unwrap();
    assert!(matches!(
        decode_snapshot_v1(&bytes, source.profile()),
        Err(RepositoryError::InvalidSnapshotEncoding)
    ));
}

#[test]
fn snapshot_canonicality_is_not_payload_authentication() {
    let mut source = model();
    source.reassembly.insert(handle(81), sealed(82));
    let encoded = encode_snapshot_v1(&source).unwrap();
    let mut changed = encoded.as_bytes().to_vec();
    let payload = changed
        .windows(32)
        .position(|value| value == [82; 32])
        .unwrap();
    changed[payload] ^= 1;
    // A different opaque payload is still canonical. Authentication belongs to
    // the existing encrypted storage boundary, not this byte-format check.
    let reopened = decode_snapshot_v1(&changed, source.profile()).unwrap();
    assert_eq!(encode_snapshot_v1(&reopened).unwrap().as_bytes(), changed);
    assert_ne!(changed, encoded.as_bytes());
}

#[test]
fn exact_64_mib_snapshot_decodes_and_oversize_input_refuses() {
    let source = super::streaming_tests::full_snapshot(0);
    let encoded = encode_snapshot_v1(&source).unwrap();
    assert_eq!(encoded.len(), MAX_ENCODED_SNAPSHOT_BYTES);
    let reopened = decode_snapshot_v1(encoded.as_bytes(), source.profile()).unwrap();
    assert_eq!(reopened.anchor(), source.anchor());
    assert_eq!(reopened.reassembly, source.reassembly);
    let mut comparison =
        Encoder::comparing(encoded.as_bytes(), MAX_ENCODED_SNAPSHOT_BYTES).unwrap();
    write_snapshot(&mut comparison, &reopened).unwrap();
    comparison.finish_comparison().unwrap();
    let mut oversized = encoded.0;
    oversized.push(0);
    assert!(matches!(
        decode_snapshot_v1(&oversized, source.profile()),
        Err(RepositoryError::InvalidSnapshotEncoding)
    ));
    assert!(decode_snapshot_v1(&[], source.profile()).is_err());
}
