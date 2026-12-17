#![cfg(feature = "worker-evidence")]
//! Fixed own-build process evidence, not a production supervisor or sandbox policy.
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use wobbegong_carrier_api::{
    CancelOutcome, CarrierEvidence, CarrierHealth, DurableOperationId, ExactCiphertext, Expiry,
    Lane, OpaqueRouteHandle, Reconciliation, SealedSubmission,
};
use wobbegong_carrier_host::{
    MAX_WORKER_FRAME_BYTES_V1, WorkerClientV1, WorkerReplyV1, WorkerRequestV1,
    read_worker_frame_v1, write_worker_frame_v1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

const BINARY: &str = env!("CARGO_BIN_EXE_wobbegong-carrier-worker-evidence");
const DEADLINE: Duration = Duration::from_secs(15);

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        // Exactly this trusted fixed child, never a reused numeric process group.
        // This guard is not arbitrary-descendant quiescence evidence.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(sandbox: bool) -> Command {
    if sandbox {
        let mut command = Command::new("/usr/bin/bwrap");
        command.args([
            "--die-with-parent",
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--assert-userns-disabled",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
            BINARY,
            "/worker",
            "--chdir",
            "/",
            "--",
            "/worker",
            "--worker-v1",
        ]);
        command
    } else {
        let mut command = Command::new(BINARY);
        command.arg("--worker-v1");
        command
    }
}

fn run_case(
    sandbox: bool,
    success: bool,
    action: impl FnOnce(ChildStdin, ChildStdout) + Send + 'static,
) {
    let mut command = command(sandbox);
    let mut child = OwnedChild(
        command
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("fixed worker starts"),
    );
    let stdin = child.0.stdin.take().unwrap();
    let stdout = child.0.stdout.take().unwrap();
    let stderr = child.0.stderr.take().unwrap();
    let (done, complete) = mpsc::sync_channel(1);
    let io_worker = thread::spawn(move || {
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(stdin, stdout)));
        let _ = done.send(result.is_ok());
    });
    let (error_done, error_complete) = mpsc::sync_channel(1);
    let error_worker = thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = stderr.take(513).read_to_end(&mut bytes);
        // Never publish unexpected daemon/worker output.
        let _ = error_done.send(result.is_ok() && bytes.is_empty());
    });
    let deadline = Instant::now() + DEADLINE;
    let io_ok = complete.recv_timeout(DEADLINE).ok() == Some(true);
    if !io_ok {
        let _ = child.0.kill();
    }
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("fixed child wait") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.0.kill();
            let _ = child.0.wait();
            panic!("fixed worker exceeded its deadline");
        }
        thread::sleep(Duration::from_millis(5));
    };
    let stderr_ok = error_complete.recv_timeout(Duration::from_secs(2)).ok() == Some(true);
    // Bounded joins only after completion; inherited-pipe hangs must fail, not
    // silently claim production descendant supervision.
    let join_deadline = Instant::now() + Duration::from_secs(2);
    while (!io_worker.is_finished() || !error_worker.is_finished())
        && Instant::now() < join_deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        io_worker.is_finished() && error_worker.is_finished(),
        "fixed pipe worker did not finish"
    );
    io_worker.join().unwrap();
    error_worker.join().unwrap();
    assert!(io_ok, "fixed worker exchange failed");
    assert!(stderr_ok, "fixed worker emitted unexpected diagnostics");
    assert_eq!(status.success(), success, "fixed worker exit mismatch");
}

fn startup(input: &mut ChildStdin, output: &mut ChildStdout) -> WorkerClientV1 {
    let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
    input.write_all(bootstrap.as_bytes()).unwrap();
    input.flush().unwrap();
    drop(bootstrap);
    let ready = read_worker_frame_v1(output).unwrap().unwrap();
    client.accept_ready(ready.as_bytes()).unwrap();
    client
}
fn exchange(
    client: &mut WorkerClientV1,
    input: &mut ChildStdin,
    output: &mut ChildStdout,
    request: &WorkerRequestV1,
) -> WorkerReplyV1 {
    let frame = client.request(request).unwrap();
    write_worker_frame_v1(input, &frame).unwrap();
    let response = read_worker_frame_v1(output).unwrap().unwrap();
    client.accept_reply(response.as_bytes()).unwrap()
}
fn max_submission() -> SealedSubmission {
    let route = [0x39; 32];
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            route,
            vec![0x72; 60_000],
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(wire.as_bytes().len(), 65_536);
    SealedSubmission::new(
        DurableOperationId::from_opaque_bytes([0x38; 32]).unwrap(),
        OpaqueRouteHandle::from_opaque_bytes(route).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(10_000).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn real_exchange(mut input: ChildStdin, mut output: ChildStdout) {
    let mut client = startup(&mut input, &mut output);
    let submission = max_submission();
    let operation_id = submission.durable_operation_id();
    let request = WorkerRequestV1::Submit {
        submission,
        now_ms: 800,
    };
    let WorkerReplyV1::Submitted(receipt) =
        exchange(&mut client, &mut input, &mut output, &request)
    else {
        panic!("fixed submit did not produce carrier evidence");
    };
    assert_eq!(receipt.operation_id(), operation_id);
    assert_eq!(receipt.evidence(), CarrierEvidence::Accepted);
    assert_eq!(
        exchange(
            &mut client,
            &mut input,
            &mut output,
            &WorkerRequestV1::Reconcile {
                operation_id,
                now_ms: 800
            }
        ),
        WorkerReplyV1::Reconciled(Reconciliation::Accepted(receipt))
    );
    assert_eq!(
        exchange(
            &mut client,
            &mut input,
            &mut output,
            &WorkerRequestV1::Cancel(operation_id)
        ),
        WorkerReplyV1::Cancelled(CancelOutcome::Cancelled)
    );
    assert_eq!(
        exchange(
            &mut client,
            &mut input,
            &mut output,
            &WorkerRequestV1::Reconcile {
                operation_id,
                now_ms: 800
            }
        ),
        WorkerReplyV1::Reconciled(Reconciliation::Cancelled)
    );
    assert_eq!(
        exchange(
            &mut client,
            &mut input,
            &mut output,
            &WorkerRequestV1::Receive {
                max_items: 8,
                now_ms: 800
            }
        ),
        WorkerReplyV1::Received(vec![])
    );
    assert_eq!(
        exchange(
            &mut client,
            &mut input,
            &mut output,
            &WorkerRequestV1::Health
        ),
        WorkerReplyV1::Health(CarrierHealth::Ready)
    );
    assert_eq!(
        exchange(
            &mut client,
            &mut input,
            &mut output,
            &WorkerRequestV1::Close
        ),
        WorkerReplyV1::Closed
    );
    assert!(client.is_closed());
    drop(input);
    assert!(read_worker_frame_v1(&mut output).unwrap().is_none());
}

#[test]
fn actual_process_maximum_sealed_submit_reconcile_cancel_and_close() {
    run_case(false, true, real_exchange);
}

#[test]
fn actual_process_rejects_tamper_and_emits_no_reply_or_diagnostics() {
    for offset in [12, 13, 29, 37] {
        run_case(false, false, move |mut input, mut output| {
            let mut client = startup(&mut input, &mut output);
            let frame = client.request(&WorkerRequestV1::Health).unwrap();
            let mut bytes = frame.as_bytes().to_vec();
            bytes[offset] ^= 1;
            input.write_all(&bytes).unwrap();
            drop(input);
            assert!(read_worker_frame_v1(&mut output).unwrap().is_none());
            client.abort();
        });
    }
}

#[test]
fn actual_process_refuses_short_bootstrap_and_partial_or_oversized_frames() {
    for length in [0, 7, 8, 23, 55, 87] {
        run_case(false, false, move |mut input, mut output| {
            let (_, bootstrap) = WorkerClientV1::generate().unwrap();
            input.write_all(&bootstrap.as_bytes()[..length]).unwrap();
            drop(input);
            assert!(read_worker_frame_v1(&mut output).unwrap().is_none());
        });
    }
    for bytes in [
        vec![0, 0, 0],
        u32::MAX.to_be_bytes().to_vec(),
        vec![0, 0, 0, 54, 1],
    ] {
        run_case(false, false, move |mut input, mut output| {
            let mut client = startup(&mut input, &mut output);
            input.write_all(&bytes).unwrap();
            drop(input);
            assert!(read_worker_frame_v1(&mut output).unwrap().is_none());
            client.abort();
        });
    }
}

#[test]
fn stream_bound_is_checked_before_reading_body_or_allocating_it() {
    struct HeaderOnly {
        bytes: std::io::Cursor<Vec<u8>>,
        read: usize,
    }
    impl Read for HeaderOnly {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            assert!(self.read < 4, "rejected length requested a body");
            let count = self.bytes.read(buffer)?;
            self.read += count;
            Ok(count)
        }
    }
    for size in [
        0,
        49,
        u32::try_from(MAX_WORKER_FRAME_BYTES_V1).unwrap(),
        u32::MAX,
    ] {
        let mut input = HeaderOnly {
            bytes: std::io::Cursor::new(size.to_be_bytes().to_vec()),
            read: 0,
        };
        assert!(read_worker_frame_v1(&mut input).is_err());
        assert_eq!(input.read, 4);
    }
}

/// Fixed Manjaro/Arch-style runtime profile only; explicitly opted in because
/// a private user/PID/mount/network namespace is unavailable in many sandboxes.
#[cfg(target_os = "linux")]
#[test]
fn native_bubblewrap_worker_encrypted_exchange() {
    if std::env::var_os("WOBBEGONG_RUN_WORKER_SANDBOX_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    run_case(true, true, real_exchange);
}
