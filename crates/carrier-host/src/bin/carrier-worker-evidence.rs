//! Explicitly built evidence executable, never an ordinary product launcher.
use std::process::ExitCode;
use wobbegong_carrier_file::FileBundleAdapter;
use wobbegong_carrier_host::serve_file_worker_v1;

#[cfg(all(target_os = "linux", feature = "worker-supervisor-evidence"))]
#[path = "carrier-worker-evidence/launcher.rs"]
mod launcher;

fn main() -> ExitCode {
    // Worker stderr/crash output must not become a payload or secret oracle.
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(all(target_os = "linux", feature = "worker-supervisor-evidence"))]
    if std::env::args_os().len() == 2
        && std::env::args_os().nth(1).as_deref()
            == Some(std::ffi::OsStr::new("--sandbox-launch-v1"))
    {
        return launcher::run();
    }
    if std::env::args_os().len() != 2
        || std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new("--worker-v1"))
    {
        return ExitCode::FAILURE;
    }
    let Ok(mut adapter) = FileBundleAdapter::new() else {
        return ExitCode::FAILURE;
    };
    match serve_file_worker_v1(
        &mut std::io::stdin().lock(),
        &mut std::io::stdout().lock(),
        &mut adapter,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
