#![cfg(feature = "worker-evidence")]

use wobbegong_carrier_api::{
    CarrierAdapterV1, CarrierEvidence, CarrierHealth, DurableOperationId, ExactCiphertext, Expiry,
    Lane, OpaqueRouteHandle, Reconciliation, SealedSubmission,
};
use wobbegong_carrier_file::FileBundleAdapter;
use wobbegong_carrier_host::{
    MAX_WORKER_RECEIVE_ITEMS_V1, WORKER_BOOTSTRAP_BYTES_V1, WorkerClientV1, WorkerFrameV1,
    WorkerIpcError, WorkerReplyV1, WorkerRequestV1, WorkerServerV1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn operation(value: u8) -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([value; 32]).unwrap()
}

fn submission(value: u8) -> SealedSubmission {
    let expiry = 10_000;
    let route = [value.wrapping_add(1); 32];
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            expiry,
            route,
            vec![value; 16],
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

struct Session {
    client: WorkerClientV1,
    server: WorkerServerV1,
    adapter: FileBundleAdapter,
}

fn session() -> Session {
    let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
    assert_eq!(bootstrap.as_bytes().len(), WORKER_BOOTSTRAP_BYTES_V1);
    let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
    let mut adapter = FileBundleAdapter::new().unwrap();
    let ready = server.ready(&mut adapter).unwrap();
    client.accept_ready(ready.as_bytes()).unwrap();
    Session {
        client,
        server,
        adapter,
    }
}

fn roundtrip(session: &mut Session, request: &WorkerRequestV1) -> WorkerReplyV1 {
    let request_frame = session.client.request(request).unwrap();
    let reply_frame = session
        .server
        .handle(request_frame.as_bytes(), &mut session.adapter)
        .unwrap();
    session.client.accept_reply(reply_frame.as_bytes()).unwrap()
}

#[test]
fn submit_reconcile_cancel_and_close_use_real_file_adapter() {
    let mut s = session();
    let item = submission(7);
    let reply = roundtrip(
        &mut s,
        &WorkerRequestV1::Submit {
            submission: item.clone(),
            now_ms: 800,
        },
    );
    let WorkerReplyV1::Submitted(receipt) = reply else {
        panic!("unexpected reply");
    };
    assert_eq!(receipt.operation_id(), operation(7));
    assert_eq!(receipt.evidence(), CarrierEvidence::Accepted);
    assert_eq!(
        roundtrip(
            &mut s,
            &WorkerRequestV1::Reconcile {
                operation_id: operation(7),
                now_ms: 800
            }
        ),
        WorkerReplyV1::Reconciled(Reconciliation::Accepted(receipt))
    );
    assert!(matches!(
        roundtrip(&mut s, &WorkerRequestV1::Cancel(operation(7))),
        WorkerReplyV1::Cancelled(_)
    ));
    assert_eq!(
        roundtrip(&mut s, &WorkerRequestV1::Close),
        WorkerReplyV1::Closed
    );
    assert!(s.client.is_closed());
    assert!(s.server.is_closed());
}

#[test]
fn pending_request_refuses_second_request_until_reply() {
    let mut s = session();
    let first = s.client.request(&WorkerRequestV1::Health).unwrap();
    assert!(s.client.request(&WorkerRequestV1::Health).is_err());
    assert!(s.client.is_closed());
    assert!(s.server.handle(first.as_bytes(), &mut s.adapter).is_ok());
}

#[test]
fn tampered_replayed_reflected_and_cross_session_frames_poison_sessions() {
    let mut s = session();
    let request = s.client.request(&WorkerRequestV1::Health).unwrap();
    let mut tampered = request.as_bytes().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(s.server.handle(&tampered, &mut s.adapter).is_err());
    assert!(s.server.is_closed());

    let mut a = session();
    let mut b = session();
    let frame = a.client.request(&WorkerRequestV1::Health).unwrap();
    assert!(b.server.handle(frame.as_bytes(), &mut b.adapter).is_err());
    assert!(b.server.is_closed());

    let reply = a.server.handle(frame.as_bytes(), &mut a.adapter).unwrap();
    assert_eq!(
        a.client.accept_reply(reply.as_bytes()),
        Ok(WorkerReplyV1::Health(CarrierHealth::Ready))
    );
    assert_eq!(a.client.accept_reply(reply.as_bytes()), Err(WorkerIpcError));
    assert!(a.client.is_closed());

    let mut c = session();
    let reflected = c.client.request(&WorkerRequestV1::Health).unwrap();
    assert_eq!(
        c.client.accept_reply(reflected.as_bytes()),
        Err(WorkerIpcError)
    );
    assert!(c.client.is_closed());
}

#[test]
fn request_replay_and_every_authenticated_header_or_body_mutation_poison_without_submit() {
    let header_ranges = [
        (0, 1),
        (4, 5),
        (12, 13),
        (13, 14),
        (29, 30),
        (37, 38),
        (usize::MAX, usize::MAX),
    ];
    for (start, end) in header_ranges {
        let mut s = session();
        let frame = s
            .client
            .request(&WorkerRequestV1::Submit {
                submission: submission(21),
                now_ms: 800,
            })
            .unwrap();
        let mut bytes = frame.as_bytes().to_vec();
        if start == usize::MAX {
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
        } else {
            let replacement = bytes[start] ^ 1;
            bytes[start..end].fill(replacement);
        }
        assert!(s.server.handle(&bytes, &mut s.adapter).is_err());
        assert!(matches!(
            s.adapter.query_reconcile(operation(21), 800),
            Ok(Reconciliation::Unknown)
        ));
    }
    let mut s = session();
    let frame = s
        .client
        .request(&WorkerRequestV1::Submit {
            submission: submission(22),
            now_ms: 800,
        })
        .unwrap();
    assert!(s.server.handle(frame.as_bytes(), &mut s.adapter).is_ok());
    assert!(s.server.handle(frame.as_bytes(), &mut s.adapter).is_err());
    assert!(matches!(
        s.adapter.query_reconcile(operation(22), 800),
        Ok(Reconciliation::Accepted(_))
    ));
    assert!(s.client.accept_reply(&[0]).is_err());
}

#[test]
fn every_submit_frame_truncation_and_one_byte_extension_is_terminal_and_side_effect_free() {
    let mut probe = session();
    let request = probe
        .client
        .request(&WorkerRequestV1::Submit {
            submission: submission(23),
            now_ms: 800,
        })
        .unwrap();
    for length in 0..request.as_bytes().len() {
        let mut s = session();
        let frame = s
            .client
            .request(&WorkerRequestV1::Submit {
                submission: submission(23),
                now_ms: 800,
            })
            .unwrap();
        assert!(
            s.server
                .handle(&frame.as_bytes()[..length], &mut s.adapter)
                .is_err()
        );
        assert!(matches!(
            s.adapter.query_reconcile(operation(23), 800),
            Ok(Reconciliation::Unknown)
        ));
    }
    let mut s = session();
    let frame = s
        .client
        .request(&WorkerRequestV1::Submit {
            submission: submission(23),
            now_ms: 800,
        })
        .unwrap();
    let mut extended = frame.as_bytes().to_vec();
    extended.push(0);
    assert!(s.server.handle(&extended, &mut s.adapter).is_err());
    assert!(matches!(
        s.adapter.query_reconcile(operation(23), 800),
        Ok(Reconciliation::Unknown)
    ));
}

#[test]
fn request_budget_and_receive_limits_are_strict() {
    let mut s = session();
    for _ in 0..1024 {
        assert!(matches!(
            roundtrip(&mut s, &WorkerRequestV1::Health),
            WorkerReplyV1::Health(CarrierHealth::Ready)
        ));
    }
    assert!(s.client.is_closed());
    assert!(s.server.is_closed());
    assert!(s.client.request(&WorkerRequestV1::Health).is_err());

    let mut s = session();
    assert_eq!(
        roundtrip(
            &mut s,
            &WorkerRequestV1::Receive {
                max_items: 8,
                now_ms: 800
            }
        ),
        WorkerReplyV1::Received(Vec::new())
    );
    let mut s = session();
    assert!(
        s.client
            .request(&WorkerRequestV1::Receive {
                max_items: 9,
                now_ms: 800
            })
            .is_err()
    );
    assert!(s.client.is_closed());
    let mut s = session();
    assert!(
        s.client
            .request(&WorkerRequestV1::Receive {
                max_items: 0,
                now_ms: 800
            })
            .is_err()
    );
    assert!(s.client.is_closed());
}

#[test]
fn malformed_bootstrap_and_frames_are_rejected_and_debug_is_redacted() {
    let mut bad = vec![0; WORKER_BOOTSTRAP_BYTES_V1];
    assert!(WorkerServerV1::from_bootstrap(&bad).is_err());
    let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
    let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
    assert!(WorkerFrameV1::from_untrusted_bytes(&[0; 37]).is_err());
    let mut adapter = FileBundleAdapter::new().unwrap();
    let frame = server.ready(&mut adapter).unwrap();
    let debug = format!(
        "{:?} {:?} {:?} {:?} {:?} {:?}",
        client,
        bootstrap,
        server,
        frame,
        WorkerRequestV1::Health,
        WorkerReplyV1::Health(CarrierHealth::Ready)
    );
    assert_eq!(
        debug,
        "WorkerClientV1([REDACTED]) WorkerBootstrapV1([REDACTED]) WorkerServerV1([REDACTED]) WorkerFrameV1([REDACTED]) WorkerRequestV1([REDACTED]) WorkerReplyV1([REDACTED])"
    );
    bad = bootstrap.as_bytes().to_vec();
    let first = bad[24..56].to_vec();
    bad[56..88].copy_from_slice(&first);
    assert!(WorkerServerV1::from_bootstrap(&bad).is_err());
    assert!(client.accept_ready(&[0; 37]).is_err());
}

#[test]
fn bootstrap_rejects_every_truncation_trailing_and_reserved_key_shape() {
    let (_, bootstrap) = WorkerClientV1::generate().unwrap();
    for length in 0..WORKER_BOOTSTRAP_BYTES_V1 {
        assert!(WorkerServerV1::from_bootstrap(&bootstrap.as_bytes()[..length]).is_err());
    }
    let mut trailing = bootstrap.as_bytes().to_vec();
    trailing.push(0);
    assert!(WorkerServerV1::from_bootstrap(&trailing).is_err());
    for range in [(8, 24), (24, 56), (56, 88)] {
        let mut value = bootstrap.as_bytes().to_vec();
        value[range.0..range.1].fill(0);
        assert!(WorkerServerV1::from_bootstrap(&value).is_err());
    }
    let mut equal = bootstrap.as_bytes().to_vec();
    let first = equal[24..56].to_vec();
    equal[56..88].copy_from_slice(&first);
    assert!(WorkerServerV1::from_bootstrap(&equal).is_err());
}

#[test]
fn server_startup_and_ready_are_single_use_and_wrong_ready_poison_client() {
    let (_client, bootstrap) = WorkerClientV1::generate().unwrap();
    let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
    let mut adapter = FileBundleAdapter::new().unwrap();
    assert!(server.handle(&[], &mut adapter).is_err());
    assert!(server.is_closed());

    let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
    let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
    let mut adapter = FileBundleAdapter::new().unwrap();
    let ready = server.ready(&mut adapter).unwrap();
    client.accept_ready(ready.as_bytes()).unwrap();
    assert!(client.accept_ready(ready.as_bytes()).is_err());
    assert!(client.is_closed());
    assert!(server.ready(&mut adapter).is_err());
    assert!(server.is_closed());

    let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
    let mut other_server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
    let mut other_adapter = FileBundleAdapter::new().unwrap();
    let other_ready = other_server.ready(&mut other_adapter).unwrap();
    let (mut wrong_client, wrong_bootstrap) = WorkerClientV1::generate().unwrap();
    let mut wrong_server = WorkerServerV1::from_bootstrap(wrong_bootstrap.as_bytes()).unwrap();
    let mut wrong_adapter = FileBundleAdapter::new().unwrap();
    let wrong_ready = wrong_server.ready(&mut wrong_adapter).unwrap();
    assert!(client.accept_ready(wrong_ready.as_bytes()).is_err());
    assert!(client.is_closed());
    assert!(wrong_client.accept_ready(other_ready.as_bytes()).is_err());
}

#[test]
fn receive_bound_is_published_and_invalid_request_never_reaches_adapter() {
    assert_eq!(MAX_WORKER_RECEIVE_ITEMS_V1, 8);
    let mut s = session();
    let frame = s.client.request(&WorkerRequestV1::Receive {
        max_items: 0,
        now_ms: 800,
    });
    assert!(frame.is_err());
    assert!(s.client.is_closed());
}
