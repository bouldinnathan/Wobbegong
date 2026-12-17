#![forbid(unsafe_code)]

use std::io::{stdin, stdout};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut arguments = std::env::args_os();
    let _program = arguments.next();
    let protocol = arguments.next();
    if arguments.next().is_some() {
        return ExitCode::FAILURE;
    }

    let mut input = stdin().lock();
    let mut output = stdout().lock();
    let result = match protocol.as_deref() {
        Some(value) if value == std::ffi::OsStr::new("--stdio-protocol-v1") => {
            wobbegong_client_core_stdio_host::run_stdio_host(&mut input, &mut output)
        }
        Some(value) if value == std::ffi::OsStr::new("--stdio-protocol-v2") => {
            wobbegong_client_core_stdio_host::run_stdio_host_v2(&mut input, &mut output)
        }
        Some(value) if value == std::ffi::OsStr::new("--stdio-protocol-v3") => {
            wobbegong_client_core_stdio_host::run_stdio_host_v3(&mut input, &mut output)
        }
        #[cfg(feature = "response-lifetime-evidence")]
        Some(value) if value == std::ffi::OsStr::new("--stdio-protocol-v4") => {
            wobbegong_client_core_stdio_host::run_stdio_host_v4(&mut input, &mut output)
        }
        _ => return ExitCode::FAILURE,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
