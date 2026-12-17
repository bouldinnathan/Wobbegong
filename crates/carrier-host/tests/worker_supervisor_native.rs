#![cfg(all(target_os = "linux", feature = "worker-supervisor-evidence"))]
//! Fixed local Linux profile acceptance, not production admission or peer exchange.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use wobbegong_carrier_api::{
    CancelOutcome, CarrierEvidence, DurableOperationId, ExactCiphertext, Expiry, Lane,
    OpaqueRouteHandle, Reconciliation, SealedSubmission,
};
use wobbegong_carrier_host::{
    WorkerDeadlinesV1, WorkerReplyV1, WorkerRequestV1, WorkerRuntimeV1, WorkerStopObservationV1,
    WorkerSupervisorV1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

const WORKER: &str = env!("CARGO_BIN_EXE_wobbegong-carrier-worker-evidence");
// Independently selected existing local test runtime, not metadata from a download.
// Other Bubblewrap builds need separate local authorization/acceptance work.
const BWRAP_SHA256: [u8; 32] = [
    0x7c, 0x44, 0xfa, 0x8e, 0x73, 0x26, 0xe6, 0x2e, 0x81, 0xab, 0x3f, 0x70, 0xff, 0x68, 0x2b, 0xfc,
    0x0e, 0xb3, 0xb4, 0x47, 0xb3, 0x9c, 0xf9, 0xfb, 0xb7, 0x79, 0xa3, 0x19, 0x48, 0x36, 0x47, 0x62,
];

fn own_build_digest() -> [u8; 32] {
    let mut file = File::open(WORKER).unwrap();
    let mut digest = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = file.read(&mut buffer).unwrap();
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    digest.finalize().into()
}

fn submission() -> SealedSubmission {
    let route = [0x49; 32];
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            route,
            vec![0x65; 60_000],
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(wire.as_bytes().len(), 65_536);
    SealedSubmission::new(
        DurableOperationId::from_opaque_bytes([0x58; 32]).unwrap(),
        OpaqueRouteHandle::from_opaque_bytes(route).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(10_000).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap()
}

#[test]
fn native_supervised_memfd_namespace_exchange_and_reap() {
    if std::env::var_os("WOBBEGONG_RUN_SUPERVISOR_SANDBOX_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    // Synchronous artifact admission precedes entering the async executor.
    let admitted = WorkerRuntimeV1::stage_authorized_local_build(
        File::open(WORKER).unwrap(),
        own_build_digest(),
        File::open("/usr/bin/bwrap").unwrap(),
        BWRAP_SHA256,
    )
    .unwrap();
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    executor.block_on(async {
        let mut owner = WorkerSupervisorV1::spawn(admitted, WorkerDeadlinesV1::default()).unwrap();
        owner.start().await.unwrap();
        let submission = submission();
        let operation_id = submission.durable_operation_id();
        let WorkerReplyV1::Submitted(receipt) = owner
            .request(&WorkerRequestV1::Submit {
                submission,
                now_ms: 800,
            })
            .await
            .unwrap()
        else {
            panic!("fixed submit result rejected");
        };
        assert_eq!(receipt.operation_id(), operation_id);
        assert_eq!(receipt.evidence(), CarrierEvidence::Accepted);
        assert_eq!(
            owner
                .request(&WorkerRequestV1::Reconcile {
                    operation_id,
                    now_ms: 800
                })
                .await
                .unwrap(),
            WorkerReplyV1::Reconciled(Reconciliation::Accepted(receipt))
        );
        assert_eq!(
            owner
                .request(&WorkerRequestV1::Cancel(operation_id))
                .await
                .unwrap(),
            WorkerReplyV1::Cancelled(CancelOutcome::Cancelled)
        );
        assert_eq!(
            owner
                .request(&WorkerRequestV1::Reconcile {
                    operation_id,
                    now_ms: 800
                })
                .await
                .unwrap(),
            WorkerReplyV1::Reconciled(Reconciliation::Cancelled)
        );
        assert_eq!(
            owner.request(&WorkerRequestV1::Close).await.unwrap(),
            WorkerReplyV1::Closed
        );
        assert!(owner.is_terminal() && owner.direct_child_reaped());
        assert_eq!(
            owner.shutdown().await,
            WorkerStopObservationV1::DirectChildReaped
        );
    });
}
