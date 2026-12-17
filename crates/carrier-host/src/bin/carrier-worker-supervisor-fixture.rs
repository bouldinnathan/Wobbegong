//! Explicit test fixture, excluded from ordinary worker and supervisor features.
//! Synthetic failure modes only; never a production worker or launch permit.
use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::Duration;
use wobbegong_carrier_file::FileBundleAdapter;
use wobbegong_carrier_host::{
    WORKER_BOOTSTRAP_BYTES_V1, WorkerIpcError, WorkerServerV1, read_worker_frame_v1,
    write_worker_frame_v1,
};
use zeroize::Zeroizing;

fn stall() {
    std::thread::sleep(Duration::from_secs(30));
}

fn run(mode: &str) -> Result<bool, WorkerIpcError> {
    if !matches!(
        mode,
        "real"
            | "startup-hang"
            | "ready-tamper"
            | "ready-stderr"
            | "reply-hang"
            | "partial-header"
            | "oversized"
            | "reply-tamper"
            | "reply-stderr"
            | "abrupt-exit"
            | "trailing-close"
            | "close-hang"
            | "nonzero-close"
    ) {
        return Err(WorkerIpcError);
    }
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let mut bootstrap = Zeroizing::new([0; WORKER_BOOTSTRAP_BYTES_V1]);
    input
        .read_exact(bootstrap.as_mut())
        .map_err(|_| WorkerIpcError)?;
    if mode == "startup-hang" {
        stall();
        return Err(WorkerIpcError);
    }
    let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_ref())?;
    drop(bootstrap);
    let mut adapter = FileBundleAdapter::new().map_err(|_| WorkerIpcError)?;
    let ready = server.ready(&mut adapter)?;
    if mode == "ready-tamper" {
        let mut bytes = ready.as_bytes().to_vec();
        *bytes.last_mut().ok_or(WorkerIpcError)? ^= 1;
        output.write_all(&bytes).map_err(|_| WorkerIpcError)?;
        return Err(WorkerIpcError);
    }
    if mode == "ready-stderr" {
        std::io::stderr()
            .write_all(b"x")
            .map_err(|_| WorkerIpcError)?;
    }
    write_worker_frame_v1(&mut output, &ready)?;
    while !server.is_closed() {
        let request = read_worker_frame_v1(&mut input)?.ok_or(WorkerIpcError)?;
        // Genuine adapter dispatch may have happened before a hostile reply.
        let reply = server.handle(request.as_bytes(), &mut adapter)?;
        match mode {
            "reply-hang" => {
                stall();
                return Err(WorkerIpcError);
            }
            "partial-header" => {
                output.write_all(&[0, 0]).map_err(|_| WorkerIpcError)?;
                return Err(WorkerIpcError);
            }
            "oversized" => {
                output
                    .write_all(&u32::MAX.to_be_bytes())
                    .map_err(|_| WorkerIpcError)?;
                return Err(WorkerIpcError);
            }
            "reply-tamper" => {
                let mut bytes = reply.as_bytes().to_vec();
                *bytes.last_mut().ok_or(WorkerIpcError)? ^= 1;
                output.write_all(&bytes).map_err(|_| WorkerIpcError)?;
                return Err(WorkerIpcError);
            }
            "reply-stderr" => {
                std::io::stderr()
                    .write_all(b"x")
                    .map_err(|_| WorkerIpcError)?;
            }
            "abrupt-exit" => {
                return Err(WorkerIpcError);
            }
            _ => {}
        }
        write_worker_frame_v1(&mut output, &reply)?;
        if server.is_closed() {
            match mode {
                "trailing-close" => {
                    output.write_all(&[0]).map_err(|_| WorkerIpcError)?;
                }
                "close-hang" => stall(),
                "nonzero-close" => return Ok(false),
                _ => {}
            }
        }
    }
    Ok(true)
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 3 || args[1] != "--supervisor-fixture" {
        return ExitCode::FAILURE;
    }
    let Some(mode) = args[2].to_str() else {
        return ExitCode::FAILURE;
    };
    if matches!(run(mode), Ok(true)) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
