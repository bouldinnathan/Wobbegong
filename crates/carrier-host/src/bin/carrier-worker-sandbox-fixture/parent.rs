//! Dedicated single-thread native test parent; never native endpoint authority.
use super::{fixture, processes};
use rustix::fs::{MemfdFlags, memfd_create};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;
use wobbegong_carrier_api::CarrierHealth;
use wobbegong_carrier_host::{
    WorkerDeadlinesV1, WorkerReplyV1, WorkerRequestV1, WorkerRuntimeV1, WorkerStopObservationV1,
    WorkerSupervisorV1,
};

const BWRAP_SHA256: [u8; 32] = [
    0x7c, 0x44, 0xfa, 0x8e, 0x73, 0x26, 0xe6, 0x2e, 0x81, 0xab, 0x3f, 0x70, 0xff, 0x68, 0x2b, 0xfc,
    0x0e, 0xb3, 0xb4, 0x47, 0xb3, 0x9c, 0xf9, 0xfb, 0xb7, 0x79, 0xa3, 0x19, 0x48, 0x36, 0x47, 0x62,
];
const CANARY: &[u8] = b"public synthetic fixture canary v1\n";
static PHASE: AtomicU8 = AtomicU8::new(61);
pub(super) fn failure_code() -> u8 {
    PHASE.load(Ordering::Relaxed)
}
fn phase(value: u8) {
    PHASE.store(value, Ordering::Relaxed);
}

fn digest(mut file: File) -> Result<[u8; 32], ()> {
    let mut digest = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let size = file.read(&mut buffer).map_err(|_| ())?;
        if size == 0 {
            break;
        }
        digest.update(&buffer[..size]);
    }
    Ok(digest.finalize().into())
}

fn admit_runtime(mode: &str) -> Result<WorkerRuntimeV1, ()> {
    if std::env::var_os("WBG_PUBLIC_CANARY_ENV").as_deref()
        != Some(std::ffi::OsStr::new("synthetic"))
        || !fixture::unshare_control()?
    {
        return Err(());
    }
    // Only the regression uses the Cargo-selected ordinary own-build worker.
    // Its engine has no canary checks that could mask missing launcher admission.
    let worker = if mode == "--parent-inherited-fd-v1" {
        PathBuf::from(std::env::var_os("WBG_PUBLIC_WORKER_ARTIFACT").ok_or(())?)
    } else {
        PathBuf::from("/proc/self/exe")
    };
    WorkerRuntimeV1::stage_authorized_local_build(
        File::open(&worker).map_err(|_| ())?,
        digest(File::open(&worker).map_err(|_| ())?)?,
        File::open("/usr/bin/bwrap").map_err(|_| ())?,
        BWRAP_SHA256,
    )
    .map_err(|_| ())
}

fn descriptor_canary(inherit: bool) -> Result<std::os::fd::OwnedFd, ()> {
    let mut public_file =
        File::from(memfd_create("wbg-public-canary", MemfdFlags::CLOEXEC).map_err(|_| ())?);
    public_file.write_all(CANARY).map_err(|_| ())?;
    // Deliberate public non-CLOEXEC canary, created only in this dedicated parent
    // before an executor exists. No native key/state/credential descriptor is used.
    let inherited = rustix::io::fcntl_dupfd_cloexec(&public_file, 64).map_err(|_| ())?;
    if inherit {
        rustix::io::fcntl_setfd(&inherited, rustix::io::FdFlags::empty()).map_err(|_| ())?;
    }
    if rustix::io::fcntl_getfd(&inherited)
        .map_err(|_| ())?
        .contains(rustix::io::FdFlags::CLOEXEC)
        == inherit
    {
        return Err(());
    }
    Ok(inherited)
}

fn verify_canary(canary: &std::path::Path) -> Result<(), ()> {
    let mut bytes = Vec::new();
    File::open(canary.join("canary.v1"))
        .map_err(|_| ())?
        .take(64)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes != CANARY {
        return Err(());
    }
    Ok(())
}

pub(super) fn run(mode: &str) -> Result<(), ()> {
    phase(61);
    let runtime = admit_runtime(mode)?;
    phase(62);
    let canary = PathBuf::from(std::env::var_os("WBG_PUBLIC_CANARY_DIR").ok_or(())?);
    let inherited = descriptor_canary(mode == "--parent-inherited-fd-v1")?;
    verify_canary(&canary)?;
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    let result = executor.block_on(exercise(mode, runtime));
    let operation_phase = failure_code();
    // Observe before parent exit can independently activate --die-with-parent.
    // The runtime remains alive here, including for the whole-owner-drop case.
    executor.block_on(async {
        tokio::time::sleep(Duration::from_millis(50)).await;
    });
    phase(69);
    let stopped = processes::observe()?.total == 0;
    drop(inherited);
    phase(70);
    verify_canary(&canary)?;
    if !stopped {
        phase(69);
        return Err(());
    }
    phase(operation_phase);
    result
}

async fn exercise(mode: &str, runtime: WorkerRuntimeV1) -> Result<(), ()> {
    let deadlines = WorkerDeadlinesV1::new(
        Duration::from_secs(3),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .map_err(|_| ())?;
    phase(63);
    let mut owner = WorkerSupervisorV1::spawn(runtime, deadlines).map_err(|_| ())?;
    if mode == "--parent-inherited-fd-v1" {
        let refused = owner.start().await.is_err() && owner.is_terminal();
        let stopped = owner.shutdown().await == WorkerStopObservationV1::DirectChildReaped;
        return if refused && stopped { Ok(()) } else { Err(()) };
    }
    if mode == "--parent-drop-startup-v1" {
        phase(64);
        if tokio::time::timeout(Duration::from_millis(5), owner.start())
            .await
            .is_ok()
            || !owner.is_terminal()
        {
            return Err(());
        }
    } else {
        phase(65);
        if owner.start().await.is_err() {
            let _ = owner.shutdown().await;
            return Err(());
        }
        phase(66);
        if processes::observe()?.grandchild != 1 {
            let _ = owner.shutdown().await;
            return Err(());
        }
        phase(67);
        match mode {
            "--parent-close-v1" => {
                if owner
                    .request(&WorkerRequestV1::Health)
                    .await
                    .map_err(|_| ())?
                    != WorkerReplyV1::Health(CarrierHealth::Ready)
                    || owner
                        .request(&WorkerRequestV1::Close)
                        .await
                        .map_err(|_| ())?
                        != WorkerReplyV1::Closed
                    || !owner.direct_child_reaped()
                {
                    return Err(());
                }
            }
            "--parent-abort-v1" => owner.abort(),
            "--parent-drop-request-v1" => {
                if tokio::time::timeout(
                    Duration::from_millis(40),
                    owner.request(&WorkerRequestV1::Health),
                )
                .await
                .is_ok()
                    || !owner.is_terminal()
                {
                    return Err(());
                }
            }
            "--parent-drop-owner-v1" => {
                drop(owner);
                // Evidence only of this responsive live-runtime interval.
                tokio::time::sleep(Duration::from_millis(200)).await;
                return Ok(());
            }
            _ => return Err(()),
        }
    }
    phase(68);
    if owner.shutdown().await != WorkerStopObservationV1::DirectChildReaped {
        return Err(());
    }
    Ok(())
}
