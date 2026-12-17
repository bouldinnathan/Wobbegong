//! Opt-in false abandonment consent; never PAM, human or production evidence.
#![forbid(unsafe_code)]
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(target_os = "linux")]
    let code = match std::panic::catch_unwind(
        wobbegong_secure_endpoint::integration_evidence::run_abandonment_peer_fixture,
    ) {
        Ok(Ok(())) => 0,
        _ => 71,
    };
    #[cfg(not(target_os = "linux"))]
    let code = 78;
    std::process::exit(code);
}
