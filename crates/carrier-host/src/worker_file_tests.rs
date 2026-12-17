use super::*;
use wobbegong_carrier_api::{ExactCiphertext, Expiry, Lane, OpaqueRouteHandle};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn operation(value: u8) -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([value; 32]).unwrap()
}

fn submission(value: u8, expiry: u64, payload_len: usize) -> SealedSubmission {
    let route = [value.wrapping_add(1); 32];
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            expiry,
            route,
            vec![value; payload_len],
        )
        .unwrap(),
    )
    .unwrap();
    SealedSubmission::new(
        operation(value),
        OpaqueRouteHandle::from_opaque_bytes(route).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(expiry).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn small_submission(value: u8) -> SealedSubmission {
    submission(value, 10_000, 16)
}

fn export_request() -> WorkerRequestV1 {
    WorkerRequestV1::FileExport {
        operation_ids: vec![operation(1), operation(2)],
        now_ms: 800,
    }
}

fn import_request() -> WorkerRequestV1 {
    WorkerRequestV1::FileImport {
        candidates: vec![small_submission(1), small_submission(2)],
        now_ms: 800,
    }
}

fn selected_receive_request() -> WorkerRequestV1 {
    WorkerRequestV1::FileReceive {
        operation_ids: vec![operation(1), operation(2)],
        now_ms: 800,
    }
}

// Independent fixed layout projection, not the codec's put_submission helper.
fn raw_submission(item: &SealedSubmission) -> Vec<u8> {
    let mut bytes = item.durable_operation_id().as_bytes().to_vec();
    bytes.extend(item.opaque_route_handle().as_bytes());
    bytes.push(item.lane() as u8);
    bytes.extend(item.expiry().unix_ms_bucket().to_be_bytes());
    bytes.extend(
        u32::try_from(item.ciphertext().len())
            .unwrap()
            .to_be_bytes(),
    );
    bytes.extend(item.ciphertext().as_bytes());
    bytes
}

fn raw_selection(tag: u8, ids: &[DurableOperationId], now: u64) -> Vec<u8> {
    let mut bytes = vec![tag];
    bytes.extend(now.to_be_bytes());
    bytes.extend(u16::try_from(ids.len()).unwrap().to_be_bytes());
    for id in ids {
        bytes.extend(id.as_bytes());
    }
    bytes
}

fn raw_received(items: &[SealedSubmission]) -> Vec<u8> {
    let mut bytes = vec![11, 0];
    bytes.extend(u16::try_from(items.len()).unwrap().to_be_bytes());
    for item in items {
        bytes.extend(raw_submission(item));
    }
    bytes
}

#[test]
fn file_export_and_import_requests_roundtrip_with_exact_shapes() {
    for request in [export_request(), import_request()] {
        let bytes = encode_request(&request).unwrap();
        assert_eq!(decode_request(&bytes).unwrap(), request);
    }
    let export = export_request();
    let expected = Expected::new(&export);
    let reply = WorkerReplyV1::FileExported(vec![small_submission(1), small_submission(2)]);
    let bytes = encode_reply(&expected, &reply).unwrap();
    assert_eq!(decode_reply(&expected, &bytes).unwrap(), reply);

    let import = import_request();
    let expected = Expected::new(&import);
    let reply = WorkerReplyV1::FileImported(vec![
        ImportDisposition::Imported,
        ImportDisposition::ExactDuplicate,
    ]);
    let bytes = encode_reply(&expected, &reply).unwrap();
    assert_eq!(decode_reply(&expected, &bytes).unwrap(), reply);
}

#[test]
fn file_request_truncation_trailing_and_count_bounds_fail_closed() {
    for request in [export_request(), import_request()] {
        let bytes = encode_request(&request).unwrap();
        for length in 0..bytes.len() {
            assert!(decode_request(&bytes[..length]).is_err(), "offset {length}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_request(&trailing).is_err());
    }
    for tag in [9_u8, 10] {
        for count in [0_u16, MAX_WORKER_RECEIVE_ITEMS_V1 + 1] {
            let mut bytes = vec![tag];
            bytes.extend(800_u64.to_be_bytes());
            bytes.extend(count.to_be_bytes());
            assert!(decode_request(&bytes).is_err());
        }
    }
    let mut duplicate = vec![9];
    duplicate.extend(800_u64.to_be_bytes());
    duplicate.extend(2_u16.to_be_bytes());
    duplicate.extend(operation(1).as_bytes());
    duplicate.extend(operation(1).as_bytes());
    assert!(decode_request(&duplicate).is_err());
    let mut unsorted = vec![9];
    unsorted.extend(800_u64.to_be_bytes());
    unsorted.extend(2_u16.to_be_bytes());
    unsorted.extend(operation(2).as_bytes());
    unsorted.extend(operation(1).as_bytes());
    assert!(decode_request(&unsorted).is_err());
}

#[test]
fn file_reply_truncation_trailing_and_disposition_bounds_fail_closed() {
    let export = export_request();
    let expected = Expected::new(&export);
    let export_bytes = encode_reply(
        &expected,
        &WorkerReplyV1::FileExported(vec![small_submission(1), small_submission(2)]),
    )
    .unwrap();
    for length in 0..export_bytes.len() {
        assert!(decode_reply(&expected, &export_bytes[..length]).is_err());
    }
    let mut trailing = export_bytes.clone();
    trailing.push(0);
    assert!(decode_reply(&expected, &trailing).is_err());

    let import = import_request();
    let expected = Expected::new(&import);
    let import_bytes = encode_reply(
        &expected,
        &WorkerReplyV1::FileImported(vec![
            ImportDisposition::Imported,
            ImportDisposition::ExactDuplicate,
        ]),
    )
    .unwrap();
    for length in 0..import_bytes.len() {
        assert!(decode_reply(&expected, &import_bytes[..length]).is_err());
    }
    let mut bad_disposition = import_bytes.clone();
    *bad_disposition.last_mut().unwrap() = 2;
    assert!(decode_reply(&expected, &bad_disposition).is_err());
    let mut bad_count = import_bytes.clone();
    bad_count[2..4].copy_from_slice(&1_u16.to_be_bytes());
    assert!(decode_reply(&expected, &bad_count).is_err());
}

#[test]
fn file_reply_correlation_rejects_count_id_and_expiry_mismatches() {
    let request = export_request();
    let expected = Expected::new(&request);
    assert!(
        encode_reply(
            &expected,
            &WorkerReplyV1::FileExported(vec![small_submission(1)])
        )
        .is_err()
    );
    assert!(
        encode_reply(
            &expected,
            &WorkerReplyV1::FileExported(vec![small_submission(1), small_submission(3)])
        )
        .is_err()
    );
    assert!(
        encode_reply(
            &expected,
            &WorkerReplyV1::FileExported(vec![small_submission(1), submission(2, 800, 16)])
        )
        .is_err()
    );

    let import = import_request();
    let expected = Expected::new(&import);
    assert!(
        encode_reply(
            &expected,
            &WorkerReplyV1::FileImported(vec![ImportDisposition::Imported])
        )
        .is_err()
    );
}

#[test]
fn maximum_import_body_is_exactly_bounded_and_one_over_is_rejected() {
    let candidates: Vec<_> = (1..=8)
        .map(|value| submission(value, 10_000, 65_400))
        .collect();
    assert!(
        candidates
            .iter()
            .all(|item| item.ciphertext().len() == MAX_WHOLE_WIRE_BYTES_V1)
    );
    let request = WorkerRequestV1::FileImport {
        candidates,
        now_ms: 800,
    };
    let bytes = encode_request(&request).unwrap();
    assert_eq!(bytes.len(), MAX_BODY_BYTES);
    assert!(Reader::new(&bytes).is_ok());
    let mut over = bytes;
    over.push(0);
    assert!(Reader::new(&over).is_err());
    assert!(
        encode_request(&WorkerRequestV1::FileImport {
            candidates: vec![small_submission(1); 9],
            now_ms: 800,
        })
        .is_err()
    );
}

#[test]
fn legacy_health_and_close_request_reply_bytes_remain_unchanged() {
    for (request, expected_bytes, reply, reply_bytes) in [
        (
            WorkerRequestV1::Health,
            vec![7],
            WorkerReplyV1::Health(CarrierHealth::Ready),
            vec![7, 0, 1],
        ),
        (
            WorkerRequestV1::Close,
            vec![8],
            WorkerReplyV1::Closed,
            vec![8, 0],
        ),
    ] {
        assert_eq!(encode_request(&request).unwrap(), expected_bytes);
        let expected = Expected::new(&request);
        assert_eq!(encode_reply(&expected, &reply).unwrap(), reply_bytes);
        assert_eq!(decode_request(&expected_bytes).unwrap(), request);
        assert_eq!(decode_reply(&expected, &reply_bytes).unwrap(), reply);
    }
}

#[test]
fn untrusted_file_import_body_rejects_order_and_embedded_field_substitution() {
    for items in [
        vec![small_submission(2), small_submission(1)],
        vec![small_submission(1), small_submission(1)],
    ] {
        let mut raw = vec![10];
        raw.extend(800_u64.to_be_bytes());
        raw.extend(2_u16.to_be_bytes());
        for item in &items {
            put_submission(&mut raw, item).unwrap();
        }
        assert!(decode_request(&raw).is_err());
    }
    let original = encode_request(&import_request()).unwrap();
    // Fixed request prefix 11; per-entry metadata 77. Mutating these outer
    // fields cannot change the corresponding canonical inner envelope.
    for (offset, replacement) in [
        (11, vec![0; 32]),
        (11 + 32, vec![99; 32]),
        (11 + 64, vec![1]),
        (11 + 65, vec![0; 8]),
        (11 + 73, u32::MAX.to_be_bytes().to_vec()),
        (11 + 77, vec![0]),
    ] {
        let mut changed = original.clone();
        changed[offset..offset + replacement.len()].copy_from_slice(&replacement);
        assert!(decode_request(&changed).is_err());
    }
}

#[test]
fn peer_supplied_export_replies_are_bound_without_using_trusted_encoder() {
    let expected = Expected::new(&export_request());
    for items in [
        vec![small_submission(1)],
        vec![small_submission(1), small_submission(3)],
        vec![small_submission(2), small_submission(1)],
        vec![small_submission(1), small_submission(1)],
        vec![small_submission(1), submission(2, 800, 16)],
    ] {
        let mut raw = vec![9, 0];
        raw.extend(u16::try_from(items.len()).unwrap().to_be_bytes());
        for item in &items {
            put_submission(&mut raw, item).unwrap();
        }
        assert!(decode_reply(&expected, &raw).is_err());
    }
    let expected = Expected::new(&import_request());
    for raw in [
        vec![10, 0, 0, 0],
        vec![10, 0, 0, 9],
        vec![10, 0, 0, 2, 0, 1, 0],
    ] {
        assert!(decode_reply(&expected, &raw).is_err());
    }
}

#[test]
fn selected_receive_has_exact_additive_tag_eleven_request_and_reply() {
    let request = selected_receive_request();
    let raw = raw_selection(11, &[operation(1), operation(2)], 800);
    assert_eq!(encode_request(&request).unwrap(), raw);
    assert_eq!(decode_request(&raw).unwrap(), request);
    let expected = Expected::new(&request);
    let items = vec![small_submission(1), small_submission(2)];
    let raw = raw_received(&items);
    let reply = WorkerReplyV1::FileReceived(items);
    assert_eq!(encode_reply(&expected, &reply).unwrap(), raw);
    assert_eq!(decode_reply(&expected, &raw).unwrap(), reply);

    for now_ms in [0, u64::MAX] {
        let request = WorkerRequestV1::FileReceive {
            operation_ids: vec![operation(1)],
            now_ms,
        };
        let raw = raw_selection(11, &[operation(1)], now_ms);
        assert_eq!(encode_request(&request).unwrap(), raw);
        assert_eq!(decode_request(&raw).unwrap(), request);
    }
}

#[test]
fn selected_receive_raw_request_rejects_every_truncation_and_invalid_selection() {
    let raw = raw_selection(11, &[operation(1), operation(2)], 800);
    for length in 0..raw.len() {
        assert!(decode_request(&raw[..length]).is_err());
    }
    for ids in [
        vec![],
        vec![operation(2), operation(1)],
        vec![operation(1); 2],
    ] {
        let request = WorkerRequestV1::FileReceive {
            operation_ids: ids.clone(),
            now_ms: 800,
        };
        assert!(encode_request(&request).is_err());
        assert!(decode_request(&raw_selection(11, &ids, 800)).is_err());
    }
    let ids: Vec<_> = (1..=9).map(operation).collect();
    assert!(decode_request(&raw_selection(11, &ids, 800)).is_err());
    assert!(
        encode_request(&WorkerRequestV1::FileReceive {
            operation_ids: ids,
            now_ms: 800,
        })
        .is_err()
    );
    for count in [0_u16, 9, u16::MAX] {
        let mut changed = raw.clone();
        changed[9..11].copy_from_slice(&count.to_be_bytes());
        assert!(decode_request(&changed).is_err());
    }
    let mut zero = raw.clone();
    zero[11..43].fill(0);
    assert!(decode_request(&zero).is_err());
    let mut trailing = raw;
    trailing.push(0);
    assert!(decode_request(&trailing).is_err());
}

#[test]
fn peer_supplied_selected_receive_reply_rejects_substitution_and_wrong_correlation() {
    let expected = Expected::new(&selected_receive_request());
    let items = vec![small_submission(1), small_submission(2)];
    let valid = raw_received(&items);
    assert!(decode_reply(&expected, &valid).is_ok());
    for length in 0..valid.len() {
        assert!(decode_reply(&expected, &valid[..length]).is_err());
    }
    for items in [
        vec![],
        vec![small_submission(1)],
        vec![small_submission(1), small_submission(3)],
        vec![small_submission(2), small_submission(1)],
        vec![small_submission(1), small_submission(1)],
        vec![small_submission(1), submission(2, 800, 16)],
        (1..=9).map(small_submission).collect(),
    ] {
        assert!(decode_reply(&expected, &raw_received(&items)).is_err());
        assert!(encode_reply(&expected, &WorkerReplyV1::FileReceived(items)).is_err());
    }
    // Reply prefix is tag + success + count = four bytes. These mutations
    // cannot update the independently encoded canonical envelope inside it.
    for (offset, replacement) in [
        (1, vec![2]),
        (2, u16::MAX.to_be_bytes().to_vec()),
        (4, vec![0; 32]),
        (4 + 32, vec![99; 32]),
        (4 + 64, vec![255]),
        (4 + 65, vec![0; 8]),
        (4 + 73, u32::MAX.to_be_bytes().to_vec()),
        (4 + 77, vec![0]),
    ] {
        let mut changed = valid.clone();
        changed[offset..offset + replacement.len()].copy_from_slice(&replacement);
        assert!(decode_reply(&expected, &changed).is_err());
    }
    let mut trailing = valid.clone();
    trailing.push(0);
    assert!(decode_reply(&expected, &trailing).is_err());
    let mut reflected_export = valid.clone();
    reflected_export[0] = 9;
    let export = Expected::new(&export_request());
    assert!(decode_reply(&export, &reflected_export).is_ok());
    assert!(decode_reply(&expected, &reflected_export).is_err());
    assert!(decode_reply(&export, &valid).is_err());
}

#[test]
fn maximum_selected_receive_reply_fits_the_unchanged_frame_ceiling() {
    let items: Vec<_> = (1..=8).map(|id| submission(id, 10_000, 65_400)).collect();
    assert!(items.iter().all(|item| item.ciphertext().len() == 65_536));
    let request = WorkerRequestV1::FileReceive {
        operation_ids: (1..=8).map(operation).collect(),
        now_ms: 800,
    };
    let expected = Expected::new(&request);
    let raw = raw_received(&items);
    assert_eq!(MAX_WORKER_FRAME_BYTES_V1, 524_968);
    assert_eq!(raw.len(), MAX_BODY_BYTES - 7);
    let reply = WorkerReplyV1::FileReceived(items);
    assert_eq!(encode_reply(&expected, &reply).unwrap(), raw);
    assert_eq!(decode_reply(&expected, &raw).unwrap(), reply);
    let mut trailing = raw;
    trailing.push(0);
    assert!(decode_reply(&expected, &trailing).is_err());
}

#[test]
fn all_ten_preexisting_request_tags_keep_their_independent_byte_projections() {
    let item = small_submission(1);
    let now = 800_u64.to_be_bytes();
    let op = operation(1);
    let capability = OpaqueDeleteCapability::from_opaque_bytes([0x51; 32]).unwrap();
    let mut submit = vec![1];
    submit.extend(now);
    submit.extend(raw_submission(&item));
    let mut cancel = vec![2];
    cancel.extend(op.as_bytes());
    let mut reconcile = vec![3];
    reconcile.extend(op.as_bytes());
    reconcile.extend(now);
    let mut receive = vec![4];
    receive.extend(8_u16.to_be_bytes());
    receive.extend(now);
    let mut probe = vec![5];
    probe.extend(item.opaque_route_handle().as_bytes());
    probe.extend(now);
    let mut delete = vec![6];
    delete.extend(op.as_bytes());
    delete.extend(capability.as_bytes());
    let mut import = vec![10];
    import.extend(now);
    import.extend(1_u16.to_be_bytes());
    import.extend(raw_submission(&item));
    for (request, raw) in [
        (
            WorkerRequestV1::Submit {
                submission: item.clone(),
                now_ms: 800,
            },
            submit,
        ),
        (WorkerRequestV1::Cancel(op), cancel),
        (
            WorkerRequestV1::Reconcile {
                operation_id: op,
                now_ms: 800,
            },
            reconcile,
        ),
        (
            WorkerRequestV1::Receive {
                max_items: 8,
                now_ms: 800,
            },
            receive,
        ),
        (
            WorkerRequestV1::Probe {
                route: item.opaque_route_handle(),
                now_ms: 800,
            },
            probe,
        ),
        (
            WorkerRequestV1::AckDelete(AckDeleteRequest::new(op, capability)),
            delete,
        ),
        (WorkerRequestV1::Health, vec![7]),
        (WorkerRequestV1::Close, vec![8]),
        (
            WorkerRequestV1::FileExport {
                operation_ids: vec![op],
                now_ms: 800,
            },
            raw_selection(9, &[op], 800),
        ),
        (
            WorkerRequestV1::FileImport {
                candidates: vec![item],
                now_ms: 800,
            },
            import,
        ),
    ] {
        assert_eq!(encode_request(&request).unwrap(), raw);
        assert_eq!(decode_request(&raw).unwrap(), request);
    }
}
