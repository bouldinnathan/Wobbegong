#![cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
//! Explicit native core proxy evidence; no keyring/store or product endpoint use.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::time::Duration;
use wobbegong_carrier_api::{
    CancelOutcome, CarrierError, CarrierEvidence, DurableOperationId, ExactCiphertext, Expiry,
    Lane, OpaqueRouteHandle, Reconciliation, SealedSubmission,
};
use wobbegong_carrier_host::{WorkerDeadlinesV1, WorkerRuntimeV1, WorkerStopObservationV1};
use wobbegong_secure_endpoint::integration_evidence::{
    ManagedCarrierCleanupStateV1, ManagedCarrierProxyV1, SupervisedCarrierProxyV1,
    TrustedCarrierCallV1, TrustedCarrierProxyV1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

#[path = "../../carrier-host/src/bin/carrier-worker-sandbox-fixture/processes.rs"]
mod processes;

const BWRAP_SHA256: [u8; 32] = [
    0x7c, 0x44, 0xfa, 0x8e, 0x73, 0x26, 0xe6, 0x2e, 0x81, 0xab, 0x3f, 0x70, 0xff, 0x68, 0x2b, 0xfc,
    0x0e, 0xb3, 0xb4, 0x47, 0xb3, 0x9c, 0xf9, 0xfb, 0xb7, 0x79, 0xa3, 0x19, 0x48, 0x36, 0x47, 0x62,
];

fn check(value: bool) -> Result<(), ()> {
    if value { Ok(()) } else { Err(()) }
}

fn runtime(fixture: bool) -> Result<WorkerRuntimeV1, ()> {
    let path = std::env::var_os(if fixture {
        "WOBBEGONG_PROXY_CANARY_ARTIFACT"
    } else {
        "WOBBEGONG_PROXY_WORKER_ARTIFACT"
    })
    .ok_or(())?;
    let mut source = File::open(&path).map_err(|_| ())?;
    check((64..=64 * 1024 * 1024).contains(&source.metadata().map_err(|_| ())?.len()))?;
    let mut hash = Sha256::new();
    let mut bytes = [0; 16 * 1024];
    loop {
        let count = source.read(&mut bytes).map_err(|_| ())?;
        if count == 0 {
            break;
        }
        hash.update(&bytes[..count]);
    }
    // The explicit test runner selects only its current independently admitted
    // own-build artifacts. Hashing a download is not production authorization.
    WorkerRuntimeV1::stage_authorized_local_build(
        File::open(&path).map_err(|_| ())?,
        hash.finalize().into(),
        File::open("/usr/bin/bwrap").map_err(|_| ())?,
        BWRAP_SHA256,
    )
    .map_err(|_| ())
}

fn submission() -> SealedSubmission {
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            [0x49; 32],
            vec![0x65; 60_000],
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(wire.as_bytes().len(), 65_536);
    SealedSubmission::new(
        DurableOperationId::from_opaque_bytes([0x58; 32]).unwrap(),
        OpaqueRouteHandle::from_opaque_bytes([0x49; 32]).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(10_000).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap()
}

async fn roundtrip(
    proxy: &mut SupervisedCarrierProxyV1,
    sealed: &SealedSubmission,
) -> Result<(), ()> {
    proxy.start().await.map_err(|_| ())?;
    let TrustedCarrierCallV1::Completed(Ok(receipt)) = proxy.submit(sealed, 800).await else {
        return Err(());
    };
    check(
        receipt.operation_id() == sealed.durable_operation_id()
            && receipt.evidence() == CarrierEvidence::Accepted,
    )?;
    check(
        matches!(proxy.reconcile(sealed.durable_operation_id(), 800).await,
        TrustedCarrierCallV1::Completed(Ok(Reconciliation::Accepted(value))) if value == receipt),
    )?;
    check(matches!(
        proxy.cancel(sealed.durable_operation_id()).await,
        TrustedCarrierCallV1::Completed(Ok(CancelOutcome::Cancelled))
    ))?;
    check(matches!(
        proxy.reconcile(sealed.durable_operation_id(), 800).await,
        TrustedCarrierCallV1::Completed(Ok(Reconciliation::Cancelled))
    ))?;
    proxy.close().await.map_err(|_| ())?;
    check(proxy.direct_child_reaped())
}

async fn exercise(
    mode: &str,
    proxy: &mut SupervisedCarrierProxyV1,
    sealed: &SealedSubmission,
) -> Result<(), ()> {
    if mode == "roundtrip" {
        return roundtrip(proxy, sealed).await;
    }
    if mode == "unstarted" {
        return check(matches!(
            proxy.submit(sealed, 800).await,
            TrustedCarrierCallV1::Unresolved
        ));
    }
    if mode == "drop-startup" {
        check(
            tokio::time::timeout(Duration::from_millis(5), proxy.start())
                .await
                .is_err(),
        )?;
        return check(proxy.is_terminal());
    }
    proxy.start().await.map_err(|_| ())?;
    if mode == "typed-error" {
        check(matches!(
            proxy.submit(sealed, 10_000).await,
            TrustedCarrierCallV1::Completed(Err(CarrierError::Expired))
        ))?;
        check(!proxy.is_terminal())?;
        return check(matches!(
            proxy.reconcile(sealed.durable_operation_id(), 10_000).await,
            TrustedCarrierCallV1::Completed(Ok(Reconciliation::Unknown))
        ));
    }
    if mode == "abort" {
        proxy.abort();
        check(proxy.shutdown().await == WorkerStopObservationV1::DirectChildReaped)?;
    } else {
        check(processes::observe()?.grandchild == 1)?;
        if mode == "drop-call" {
            check(
                tokio::time::timeout(Duration::from_millis(40), proxy.submit(sealed, 800))
                    .await
                    .is_err(),
            )?;
        } else if mode == "deadline" {
            check(matches!(
                proxy.submit(sealed, 800).await,
                TrustedCarrierCallV1::Unresolved
            ))?;
            check(proxy.direct_child_reaped())?;
        } else {
            return Err(());
        }
    }
    check(proxy.is_terminal())?;
    check(matches!(
        proxy.submit(sealed, 800).await,
        TrustedCarrierCallV1::Unresolved
    ))?;
    check(matches!(
        proxy.cancel(sealed.durable_operation_id()).await,
        TrustedCarrierCallV1::Unresolved
    ))?;
    check(matches!(
        proxy.reconcile(sealed.durable_operation_id(), 800).await,
        TrustedCarrierCallV1::Unresolved
    ))
}

#[test]
fn native_supervised_proxy_preserves_completion_uncertainty() {
    if std::env::var_os("WOBBEGONG_RUN_SUPERVISED_PROXY_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    assert!(
        processes::observe().is_ok_and(|value| value.total == 0),
        "prepared fixed-process scope required"
    );
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for mode in [
        "roundtrip",
        "typed-error",
        "unstarted",
        "abort",
        "drop-startup",
        "drop-call",
        "deadline",
    ] {
        let artifact = runtime(matches!(mode, "drop-startup" | "drop-call" | "deadline"))
            .unwrap_or_else(|()| panic!("fixed runtime admission refused"));
        let sealed = submission();
        executor.block_on(async {
            let deadlines = WorkerDeadlinesV1::new(
                Duration::from_secs(3),
                if mode == "deadline" {
                    Duration::from_millis(30)
                } else {
                    Duration::from_secs(2)
                },
                Duration::from_secs(2),
            )
            .unwrap();
            let mut proxy = SupervisedCarrierProxyV1::spawn(artifact, deadlines)
                .unwrap_or_else(|_| panic!("fixed proxy launch refused"));
            // Defer test assertions until after retained process cleanup.
            let result = if format!("{proxy:?}") == "SupervisedCarrierProxyV1([REDACTED])" {
                exercise(mode, &mut proxy, &sealed).await
            } else {
                Err(())
            };
            if proxy.shutdown().await == WorkerStopObservationV1::CleanupPending {
                println!("WBG_PROXY_CLEANUP_PENDING");
                while proxy.shutdown().await == WorkerStopObservationV1::CleanupPending {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                processes::observe().is_ok_and(|value| value.total == 0),
                "fixed proxy process survived: {mode}"
            );
            assert!(result.is_ok(), "fixed proxy case refused: {mode}");
            println!("WBG_PROXY_PASS {mode}");
        });
    }
}

async fn managed_exercise(
    mode: &str,
    mut proxy: ManagedCarrierProxyV1,
    sealed: SealedSubmission,
) -> Result<(), ()> {
    if mode == "abort-startup-task" {
        let task = tokio::task::spawn_local(async move {
            let result = proxy.start().await;
            (proxy, result)
        });
        tokio::time::sleep(Duration::from_millis(5)).await;
        task.abort();
        return check(task.await.is_err_and(|error| error.is_cancelled()));
    }
    proxy.start().await.map_err(|_| ())?;
    if mode == "roundtrip" {
        let TrustedCarrierCallV1::Completed(Ok(receipt)) = proxy.submit(&sealed, 800).await else {
            return Err(());
        };
        check(
            receipt.operation_id() == sealed.durable_operation_id()
                && receipt.evidence() == CarrierEvidence::Accepted,
        )?;
        check(
            matches!(proxy.reconcile(sealed.durable_operation_id(), 800).await,
            TrustedCarrierCallV1::Completed(Ok(Reconciliation::Accepted(value))) if value == receipt),
        )?;
        check(matches!(
            proxy.cancel(sealed.durable_operation_id()).await,
            TrustedCarrierCallV1::Completed(Ok(CancelOutcome::Cancelled))
        ))?;
        return proxy.close().await.map_err(|_| ());
    }
    check(processes::observe()?.grandchild == 1)?;
    if mode == "drop-handle" {
        drop(proxy);
        return Ok(());
    }
    if mode == "abort-request-task" {
        let (entered, ready) = tokio::sync::oneshot::channel();
        let task = tokio::task::spawn_local(async move {
            let _ = entered.send(());
            let result = proxy.submit(&sealed, 800).await;
            (proxy, result)
        });
        // The same task poll proceeds into submit before this waiter resumes.
        // If it unexpectedly finished, the cancellation assertion below refuses.
        let entered = ready.await.is_ok();
        tokio::time::sleep(Duration::from_millis(40)).await;
        task.abort();
        return check(task.await.is_err_and(|error| error.is_cancelled()) && entered);
    }
    if mode == "drop-request-future" {
        check(
            tokio::time::timeout(Duration::from_millis(40), proxy.submit(&sealed, 800))
                .await
                .is_err(),
        )?;
        check(proxy.is_terminal())?;
        return check(matches!(
            proxy.reconcile(sealed.durable_operation_id(), 800).await,
            TrustedCarrierCallV1::Unresolved
        ));
    }
    Err(())
}

#[test]
fn native_managed_proxy_retains_cleanup_after_requester_loss() {
    if std::env::var_os("WOBBEGONG_RUN_MANAGED_PROXY_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    assert!(
        processes::observe().is_ok_and(|value| value.total == 0),
        "prepared fixed-process scope required"
    );
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    for mode in [
        "roundtrip",
        "abort-startup-task",
        "drop-handle",
        "abort-request-task",
        "drop-request-future",
    ] {
        let artifact = runtime(mode != "roundtrip")
            .unwrap_or_else(|()| panic!("fixed runtime admission refused"));
        let sealed = submission();
        local.block_on(&executor, async {
            let deadlines = WorkerDeadlinesV1::new(
                Duration::from_secs(3),
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .unwrap();
            let (proxy, mut observer) =
                ManagedCarrierProxyV1::spawn_in(&local, artifact, deadlines)
                    .unwrap_or_else(|_| panic!("fixed managed proxy launch refused"));
            // The separate LocalSet keeps driving cleanup after the caller task
            // or its entire proxy disappears. Never abort this outer owner.
            let result = managed_exercise(mode, proxy, sealed).await;
            let mut cancelled_wait = observer.clone();
            // This future may complete before the timeout on a responsive host;
            // deterministic wait-cancellation is separately covered by fake tests.
            let _ = tokio::time::timeout(
                Duration::from_millis(1),
                cancelled_wait.wait(Duration::from_secs(1)),
            )
            .await;
            drop(cancelled_wait);
            loop {
                match observer.wait(Duration::from_secs(2)).await.unwrap() {
                    ManagedCarrierCleanupStateV1::DirectChildReaped => break,
                    ManagedCarrierCleanupStateV1::OwnerLost => panic!("managed cleanup owner lost"),
                    _ => println!("WBG_MANAGED_CLEANUP_PENDING"),
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                processes::observe().is_ok_and(|value| value.total == 0),
                "fixed managed process survived: {mode}"
            );
            assert!(result.is_ok(), "fixed managed case refused: {mode}");
            println!("WBG_MANAGED_PASS {mode}");
        });
    }
}
