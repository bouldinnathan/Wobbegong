#![cfg(all(target_os = "linux", feature = "worker-supervisor-test-fixture"))]

use std::fs::File;
use std::future::poll_fn;
use std::io::Write;
use std::task::Poll;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::time::timeout;
use wobbegong_carrier_api::CarrierHealth;
use wobbegong_carrier_host::{
    MAX_WORKER_FRAME_BYTES_V1, WorkerBootstrapV1, WorkerClientV1, WorkerFrameV1, WorkerReplyV1,
    WorkerRequestV1, WorkerServerV1,
};

#[path = "../src/worker_artifact.rs"]
pub mod worker_artifact;
#[path = "../src/worker_supervisor.rs"]
pub mod worker_supervisor;

use worker_artifact::WorkerRuntimeV1;
use worker_supervisor::{WorkerDeadlinesV1, WorkerStopObservationV1, WorkerSupervisorV1};

fn fixture_path() -> &'static str {
    env!("CARGO_BIN_EXE_wobbegong-carrier-worker-supervisor-fixture")
}

fn fixture_digest() -> [u8; 32] {
    let mut file = File::open(fixture_path()).unwrap();
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = std::io::Read::read(&mut file, &mut buffer).unwrap();
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    digest.finalize().into()
}

fn deadlines() -> WorkerDeadlinesV1 {
    WorkerDeadlinesV1::new(
        Duration::from_secs(2),
        Duration::from_millis(100),
        Duration::from_secs(1),
    )
    .unwrap()
}

async fn launch(
    mode: &str,
) -> Result<WorkerSupervisorV1, worker_supervisor::WorkerSupervisorError> {
    let mut owner = spawn(mode);
    owner.start().await?;
    Ok(owner)
}

fn spawn(mode: &str) -> WorkerSupervisorV1 {
    WorkerSupervisorV1::spawn_test_fixture(
        File::open(fixture_path()).unwrap(),
        fixture_digest(),
        mode,
        deadlines(),
    )
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn real_fixture_health_close_reaps_direct_child() {
    let mut owner = launch("real").await.unwrap();
    assert_eq!(
        owner.request(&WorkerRequestV1::Health).await.unwrap(),
        WorkerReplyV1::Health(CarrierHealth::Ready)
    );
    assert_eq!(
        owner.request(&WorkerRequestV1::Close).await.unwrap(),
        WorkerReplyV1::Closed
    );
    assert!(owner.is_terminal());
    assert!(owner.direct_child_reaped());
}

#[tokio::test(flavor = "current_thread")]
async fn startup_faults_refuse_and_bad_budgets_are_rejected() {
    for mode in ["startup-hang", "ready-tamper", "ready-stderr"] {
        let mut owner = spawn(mode);
        assert!(owner.start().await.is_err());
        assert!(owner.is_terminal());
        assert!(owner.start().await.is_err());
        assert_eq!(
            owner.shutdown().await,
            WorkerStopObservationV1::DirectChildReaped
        );
    }
    for values in [
        (
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(1),
        ),
        (
            Duration::from_secs(61),
            Duration::from_secs(1),
            Duration::from_secs(1),
        ),
        (
            Duration::from_secs(1),
            Duration::ZERO,
            Duration::from_secs(1),
        ),
        (
            Duration::from_secs(1),
            Duration::from_secs(61),
            Duration::from_secs(1),
        ),
        (
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::ZERO,
        ),
        (
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(61),
        ),
    ] {
        assert!(WorkerDeadlinesV1::new(values.0, values.1, values.2).is_err());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_startup_retains_terminal_owner_for_cleanup() {
    let mut owner = spawn("startup-hang");
    assert!(
        timeout(Duration::from_millis(40), owner.start())
            .await
            .is_err()
    );
    assert!(owner.is_terminal());
    assert!(!owner.direct_child_reaped());
    assert!(owner.start().await.is_err());
    assert!(owner.request(&WorkerRequestV1::Health).await.is_err());
    assert_eq!(
        owner.shutdown().await,
        WorkerStopObservationV1::DirectChildReaped
    );
}

#[tokio::test(flavor = "current_thread")]
async fn premature_requests_duplicate_start_and_late_start_are_terminal() {
    let mut owner = spawn("real");
    assert!(owner.request(&WorkerRequestV1::Health).await.is_err());
    assert!(owner.start().await.is_err());
    assert_eq!(
        owner.shutdown().await,
        WorkerStopObservationV1::DirectChildReaped
    );

    let mut owner = launch("real").await.unwrap();
    assert!(owner.start().await.is_err());
    assert!(owner.is_terminal());
    assert_eq!(
        owner.shutdown().await,
        WorkerStopObservationV1::DirectChildReaped
    );

    let limited = WorkerDeadlinesV1::new(
        Duration::from_millis(10),
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .unwrap();
    let mut owner = WorkerSupervisorV1::spawn_test_fixture(
        File::open(fixture_path()).unwrap(),
        fixture_digest(),
        "real",
        limited,
    )
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(owner.start().await.is_err());
    assert!(owner.is_terminal());
    assert_eq!(
        owner.shutdown().await,
        WorkerStopObservationV1::DirectChildReaped
    );
}

#[tokio::test(flavor = "current_thread")]
async fn reply_faults_are_terminal_and_shutdown_reaps_direct_child() {
    for mode in [
        "partial-header",
        "oversized",
        "reply-tamper",
        "reply-stderr",
        "abrupt-exit",
    ] {
        let mut owner = launch(mode).await.unwrap();
        assert!(owner.request(&WorkerRequestV1::Health).await.is_err());
        assert!(owner.is_terminal());
        assert!(owner.request(&WorkerRequestV1::Health).await.is_err());
        assert_eq!(
            owner.shutdown().await,
            WorkerStopObservationV1::DirectChildReaped
        );
        assert!(owner.direct_child_reaped());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn reply_wait_observer_tracks_only_an_outstanding_reply_read() {
    let mut owner = spawn("real");
    let observer = owner.test_reply_wait_observer();
    let waiting_before_start = observer.is_waiting();
    drop(observer.clone());
    let stopped = owner.shutdown().await;
    assert!(!waiting_before_start && !observer.is_waiting());
    assert_eq!(stopped, WorkerStopObservationV1::DirectChildReaped);

    let mut owner = spawn("reply-hang");
    let started = owner.start().await;
    let observer = owner.test_reply_wait_observer();
    let idle_waiting = observer.is_waiting();
    let mut request = Box::pin(owner.request(&WorkerRequestV1::Health));
    let saw_wait = timeout(
        Duration::from_secs(1),
        poll_fn(|cx| match request.as_mut().poll(cx) {
            Poll::Ready(_) => Poll::Ready(false),
            Poll::Pending if observer.is_waiting() => Poll::Ready(true),
            Poll::Pending => Poll::Pending,
        }),
    )
    .await;
    let retained = observer.clone();
    drop(retained);
    let still_waiting = observer.is_waiting();
    drop(request);
    let terminal = owner.is_terminal();
    let cleared_on_drop = !observer.is_waiting();
    let stopped = owner.shutdown().await;
    assert!(started.is_ok());
    assert!(!idle_waiting && matches!(saw_wait, Ok(true)) && still_waiting);
    assert!(terminal && cleared_on_drop);
    assert_eq!(stopped, WorkerStopObservationV1::DirectChildReaped);
    assert!(!observer.is_waiting());
}

#[tokio::test(flavor = "current_thread")]
async fn reply_wait_observer_clears_on_protocol_error_and_success() {
    for mode in ["reply-tamper", "real"] {
        let mut owner = spawn(mode);
        let started = owner.start().await;
        let observer = owner.test_reply_wait_observer();
        let idle_waiting = observer.is_waiting();
        let result = owner.request(&WorkerRequestV1::Health).await;
        let cleared = !observer.is_waiting();
        let stopped = owner.shutdown().await;
        assert!(started.is_ok() && !idle_waiting && cleared && !observer.is_waiting());
        assert_eq!(stopped, WorkerStopObservationV1::DirectChildReaped);
        if mode == "real" {
            assert_eq!(result.unwrap(), WorkerReplyV1::Health(CarrierHealth::Ready));
        } else {
            assert!(result.is_err());
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn ready_wait_observer_covers_pending_startup_and_clears_on_all_outcomes() {
    let mut owner = spawn("startup-hang");
    let observer = owner.test_ready_wait_observer();
    let reply = owner.test_reply_wait_observer();
    let initially_idle = !observer.is_waiting() && !reply.is_waiting();
    let mut start = Box::pin(owner.start());
    let saw_wait = timeout(
        Duration::from_secs(1),
        poll_fn(|cx| match start.as_mut().poll(cx) {
            Poll::Ready(_) => Poll::Ready(false),
            Poll::Pending if observer.is_waiting() => Poll::Ready(true),
            Poll::Pending => Poll::Pending,
        }),
    )
    .await;
    let only_startup_waiting = observer.is_waiting() && !reply.is_waiting();
    drop(start);
    let terminal = owner.is_terminal();
    let cleared = !observer.is_waiting();
    let stopped = owner.shutdown().await;
    assert!(
        initially_idle
            && only_startup_waiting
            && matches!(saw_wait, Ok(true))
            && terminal
            && cleared
    );
    assert_eq!(stopped, WorkerStopObservationV1::DirectChildReaped);
    assert!(!observer.is_waiting());

    for mode in ["ready-tamper", "real"] {
        let mut owner = spawn(mode);
        let result = owner.start().await;
        let observer = owner.test_ready_wait_observer();
        let waiting = observer.is_waiting();
        let stopped = owner.shutdown().await;
        assert!(!waiting && !observer.is_waiting());
        assert_eq!(stopped, WorkerStopObservationV1::DirectChildReaped);
        if mode == "real" {
            assert!(result.is_ok());
            let request = owner.request(&WorkerRequestV1::Health).await;
            assert!(request.is_err());
        } else {
            assert!(result.is_err());
        }
    }

    let mut owner = spawn("reply-hang");
    let started = owner.start().await;
    let observer = owner.test_ready_wait_observer();
    let reply = owner.test_reply_wait_observer();
    let mut request = Box::pin(owner.request(&WorkerRequestV1::Health));
    let saw_reply = timeout(
        Duration::from_secs(1),
        poll_fn(|cx| match request.as_mut().poll(cx) {
            Poll::Ready(_) => Poll::Ready(false),
            Poll::Pending if reply.is_waiting() => Poll::Ready(true),
            Poll::Pending => Poll::Pending,
        }),
    )
    .await;
    let only_request_waiting = reply.is_waiting() && !observer.is_waiting();
    drop(request);
    let stopped = owner.shutdown().await;
    assert!(started.is_ok() && matches!(saw_reply, Ok(true)) && only_request_waiting);
    assert!(!observer.is_waiting() && !reply.is_waiting());
    assert_eq!(stopped, WorkerStopObservationV1::DirectChildReaped);
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_polled_request_poisoned_then_bounded_shutdown() {
    let mut owner = launch("reply-hang").await.unwrap();
    let result = timeout(
        Duration::from_millis(40),
        owner.request(&WorkerRequestV1::Health),
    )
    .await;
    assert!(result.is_err());
    assert!(owner.is_terminal());
    assert!(owner.request(&WorkerRequestV1::Health).await.is_err());
    assert_eq!(
        owner.shutdown().await,
        WorkerStopObservationV1::DirectChildReaped
    );
}

#[tokio::test(flavor = "current_thread")]
async fn close_faults_are_terminal_and_debug_is_exactly_redacted() {
    for mode in ["trailing-close", "close-hang", "nonzero-close"] {
        let mut owner = launch(mode).await.unwrap();
        assert!(owner.request(&WorkerRequestV1::Close).await.is_err());
        assert!(owner.is_terminal());
        assert!(owner.request(&WorkerRequestV1::Health).await.is_err());
        assert_eq!(
            owner.shutdown().await,
            WorkerStopObservationV1::DirectChildReaped
        );
        assert_eq!(format!("{owner:?}"), "WorkerSupervisorV1([REDACTED])");
    }
}

#[test]
fn authorized_artifact_staging_rejects_digest_shape_and_size_failures() {
    let digest = fixture_digest();
    let worker = File::open(fixture_path()).unwrap();
    let bubblewrap = File::open(fixture_path()).unwrap();
    assert!(
        WorkerRuntimeV1::stage_authorized_local_build(worker, digest, bubblewrap, digest).is_ok()
    );
    let wrong = [0; 32];
    assert!(
        WorkerRuntimeV1::stage_authorized_local_build(
            File::open(fixture_path()).unwrap(),
            wrong,
            File::open(fixture_path()).unwrap(),
            digest,
        )
        .is_err()
    );
    // Authorization of the worker does not authorize a different launcher.
    assert!(
        WorkerRuntimeV1::stage_authorized_local_build(
            File::open(fixture_path()).unwrap(),
            digest,
            File::open(fixture_path()).unwrap(),
            wrong,
        )
        .is_err()
    );
    let directory = File::open(std::path::Path::new(fixture_path()).parent().unwrap()).unwrap();
    assert!(
        WorkerRuntimeV1::stage_authorized_local_build(
            directory,
            digest,
            File::open(fixture_path()).unwrap(),
            digest,
        )
        .is_err()
    );

    // Anonymous handles only: never truncate or delete a shared /tmp filename.
    let mut short = File::from(
        rustix::fs::memfd_create("wbg-short-test", rustix::fs::MemfdFlags::CLOEXEC).unwrap(),
    );
    short.write_all(b"short").unwrap();
    assert!(
        WorkerRuntimeV1::stage_authorized_local_build(
            short,
            digest,
            File::open(fixture_path()).unwrap(),
            digest,
        )
        .is_err()
    );

    let oversized = File::from(
        rustix::fs::memfd_create("wbg-oversized-test", rustix::fs::MemfdFlags::CLOEXEC).unwrap(),
    );
    oversized.set_len(64 * 1024 * 1024 + 1).unwrap();
    assert!(
        WorkerRuntimeV1::stage_authorized_local_build(
            oversized,
            digest,
            File::open(fixture_path()).unwrap(),
            digest,
        )
        .is_err()
    );
}

#[test]
fn public_wire_types_remain_constructible_and_frame_ceiling_is_bounded() {
    let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
    assert_eq!(bootstrap.as_bytes().len(), 88);
    let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
    let mut adapter = wobbegong_carrier_file::FileBundleAdapter::new().unwrap();
    client
        .accept_ready(server.ready(&mut adapter).unwrap().as_bytes())
        .unwrap();
    let frame = client.request(&WorkerRequestV1::Health).unwrap();
    assert!(frame.as_bytes().len() < MAX_WORKER_FRAME_BYTES_V1);
    assert!(WorkerFrameV1::from_untrusted_bytes(&[]).is_err());
}
