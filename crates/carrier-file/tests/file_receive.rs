use wobbegong_carrier_api::{
    CarrierAdapterV1, CarrierError, DurableOperationId, ExactCiphertext, Expiry, Lane,
    OpaqueRouteHandle, SealedSubmission,
};
use wobbegong_carrier_file::{FileBundleAdapter, FileCarrierError, MAX_BUNDLE_ENTRIES};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn operation(value: u8) -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([value; 32]).unwrap()
}

fn item(value: u8, expiry: u64) -> SealedSubmission {
    let bytes = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            expiry,
            [value; 32],
            vec![value; 16],
        )
        .unwrap(),
    )
    .unwrap();
    SealedSubmission::new(
        operation(value),
        OpaqueRouteHandle::from_opaque_bytes([value; 32]).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(expiry).unwrap(),
        ExactCiphertext::from_canonical_bytes(bytes.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn open_adapter() -> FileBundleAdapter {
    let mut adapter = FileBundleAdapter::new().unwrap();
    adapter.open().unwrap();
    adapter
}

fn stage(adapter: &mut FileBundleAdapter, first: u8, last: u8, now_ms: u64) {
    let values: Vec<_> = (first..=last).map(|value| item(value, 10_000)).collect();
    assert_eq!(
        adapter.stage_untrusted_inbound(&values, now_ms).unwrap(),
        vec![wobbegong_carrier_file::ImportDisposition::Imported; values.len()]
    );
}

#[test]
fn selects_nonprefix_items_above_ipc_batch_size_in_requested_order() {
    let mut adapter = open_adapter();
    stage(&mut adapter, 1, 12, 800);
    let ids = [operation(2), operation(7), operation(12)];
    assert_eq!(
        adapter.receive_selected(&ids, 800).unwrap(),
        vec![item(2, 10_000), item(7, 10_000), item(12, 10_000)]
    );
    assert_eq!(
        adapter.receive_selected(&ids, 800).unwrap(),
        vec![item(2, 10_000), item(7, 10_000), item(12, 10_000)]
    );
    assert_eq!(
        adapter.query_reconcile(operation(2), 800).unwrap(),
        wobbegong_carrier_api::Reconciliation::Unknown
    );
}

#[test]
fn missing_or_expired_last_selection_is_atomic() {
    let mut adapter = open_adapter();
    stage(&mut adapter, 1, 2, 800);
    assert_eq!(
        adapter.receive_selected(&[operation(1), operation(2), operation(9)], 800),
        Err(FileCarrierError::InvalidImportSelection)
    );
    assert_eq!(
        adapter
            .receive_selected(&[operation(1), operation(2)], 800)
            .unwrap()
            .len(),
        2
    );

    let mut expiring = open_adapter();
    let values = vec![item(1, 10_000), item(2, 1_000)];
    assert_eq!(
        expiring.stage_untrusted_inbound(&values, 800).unwrap(),
        vec![wobbegong_carrier_file::ImportDisposition::Imported; 2]
    );
    assert_eq!(
        expiring.receive_selected(&[operation(1), operation(2)], 1_000),
        Err(FileCarrierError::Expired)
    );
    assert_eq!(
        expiring.receive_selected(&[operation(1)], 800).unwrap(),
        vec![item(1, 10_000)]
    );
}

#[test]
fn selection_requires_open_nonempty_bounded_ordered_unique_ids() {
    let closed = FileBundleAdapter::new().unwrap();
    assert_eq!(
        closed.receive_selected(&[operation(1)], 800),
        Err(FileCarrierError::Carrier(CarrierError::Closed))
    );

    let mut adapter = open_adapter();
    stage(&mut adapter, 1, 3, 800);
    assert_eq!(
        adapter.receive_selected(&[], 800),
        Err(FileCarrierError::EntryCount)
    );
    assert_eq!(
        adapter.receive_selected(&[operation(2), operation(1)], 800),
        Err(FileCarrierError::NonCanonicalOrder)
    );
    assert_eq!(
        adapter.receive_selected(&[operation(1), operation(1)], 800),
        Err(FileCarrierError::NonCanonicalOrder)
    );
    let too_many: Vec<_> = (1..=u8::try_from(MAX_BUNDLE_ENTRIES).unwrap())
        .map(operation)
        .collect();
    let mut too_many = too_many;
    too_many.push(operation(1));
    assert_eq!(
        adapter.receive_selected(&too_many, 800),
        Err(FileCarrierError::EntryCount)
    );
}

#[test]
fn selected_submissions_preserve_canonical_routes_and_no_outbound_receipts() {
    let mut adapter = open_adapter();
    stage(&mut adapter, 1, 4, 800);
    let selected = adapter
        .receive_selected(&[operation(1), operation(3)], 800)
        .unwrap();
    for submission in &selected {
        assert_eq!(
            submission.opaque_route_handle(),
            OpaqueRouteHandle::from_opaque_bytes(
                [submission.durable_operation_id().as_bytes()[0]; 32]
            )
            .unwrap()
        );
        assert_eq!(
            adapter
                .query_reconcile(submission.durable_operation_id(), 800)
                .unwrap(),
            wobbegong_carrier_api::Reconciliation::Unknown
        );
    }
    assert!(adapter.export_candidates(800).is_err());
}
