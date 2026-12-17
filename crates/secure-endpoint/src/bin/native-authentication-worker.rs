//! No argv/environment, stdin bootstrap only; never a prompt or CLI authenticator.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
fn main() {
    wobbegong_secure_endpoint::integration_evidence::run_native_authentication_worker_v1();
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
