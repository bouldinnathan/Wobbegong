#![cfg(all(target_os = "linux", feature = "worker-supervisor-test-fixture"))]
//! Explicit native fixture campaign, not native endpoint or production approval.
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

const FIXTURE: &str = env!("CARGO_BIN_EXE_wobbegong-carrier-worker-sandbox-fixture");
const WORKER: &str = env!("CARGO_BIN_EXE_wobbegong-carrier-worker-evidence");

#[path = "../src/bin/carrier-worker-sandbox-fixture/canary.rs"]
mod canary;
#[path = "../src/bin/carrier-worker-sandbox-fixture/processes.rs"]
pub mod processes;

fn no_experiment_processes() -> bool {
    processes::observe().is_ok_and(|observation| observation.total == 0)
}

async fn eof(stream: &mut (impl AsyncRead + Unpin)) -> Result<(), ()> {
    let mut byte = [0];
    match stream.read(&mut byte).await {
        Ok(0) => Ok(()),
        _ => Err(()),
    }
}

#[test]
fn native_supervisor_canaries_and_detached_descendants() {
    if std::env::var_os("WOBBEGONG_RUN_SUPERVISOR_CANARY_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    assert!(
        no_experiment_processes(),
        "prepared fixed-process scope required"
    );
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    executor.block_on(async {
        for mode in [
            "--parent-inherited-fd-v1",
            "--parent-close-v1",
            "--parent-abort-v1",
            "--parent-drop-request-v1",
            "--parent-drop-startup-v1",
            "--parent-drop-owner-v1",
        ] {
            let mut canary = canary::PrivateCanary::create().unwrap();
            let mut child = tokio::process::Command::new(FIXTURE)
                .arg(mode)
                .env_clear()
                .env("WBG_PUBLIC_CANARY_ENV", "synthetic")
                .env("WBG_PUBLIC_CANARY_DIR", canary.path().unwrap())
                .env("WBG_PUBLIC_WORKER_ARTIFACT", WORKER)
                .current_dir("/")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .process_group(0)
                .spawn()
                .unwrap();
            let mut output = child.stdout.take().unwrap();
            let mut errors = child.stderr.take().unwrap();
            let result = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::try_join!(
                    async { child.wait().await.map_err(|_| ()) },
                    eof(&mut output),
                    eof(&mut errors)
                )
            })
            .await;
            let failure_phase = match &result {
                Ok(Ok((status, (), ()))) => status.code(),
                _ => None,
            };
            if !matches!(result, Ok(Ok((status, (), ()))) if status.success()) {
                let _ = child.start_kill();
                if !matches!(
                    tokio::time::timeout(Duration::from_secs(2), child.wait()).await,
                    Ok(Ok(_))
                ) {
                    // Keep the exact native test invocation live and the child
                    // owner retained if the OS cannot complete bounded cleanup.
                    println!("WBG_CANARY_CLEANUP_PENDING");
                    while child.wait().await.is_err() {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
                panic!("fixed native canary case refused: {mode}, phase {failure_phase:?}");
            }
            // Known fixture descendants sleep 30 seconds; don't wait that out and
            // mislabel natural exit as prompt cleanup. No raw cmdlines are printed.
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                no_experiment_processes(),
                "fixed fixture process survived: {mode}"
            );
            canary::verify(canary.path().unwrap()).unwrap();
            canary.remove().unwrap();
            println!("WBG_CANARY_PASS {mode}");
        }
    });
}
