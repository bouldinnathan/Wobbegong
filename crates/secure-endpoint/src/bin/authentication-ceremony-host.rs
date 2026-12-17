//! Explicit inherited credential host. No installation, fixture mode or native custody.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
fn run() -> Result<(), ()> {
    use std::{
        thread,
        time::{Duration, Instant},
    };
    use wobbegong_secure_endpoint::integration_evidence::NativeAuthenticationHostEntryV1;
    let mut entry = NativeAuthenticationHostEntryV1::from_inherited_bootstrap().map_err(|_| ())?;
    let result = loop {
        match entry.poll_once() {
            Ok(true) => break Ok(()),
            Ok(false) => thread::sleep(Duration::from_millis(5)),
            Err(_) => break Err(()),
        }
    };
    entry.cancel();
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(2))
        .ok_or(())?;
    loop {
        match entry.poll_cleanup() {
            Ok((true, false)) => return result,
            Ok((_, true)) | Err(_) => return Err(()),
            Ok((false, false)) => (),
        }
        if Instant::now() >= deadline {
            return Err(());
        }
        thread::sleep(Duration::from_millis(1));
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(target_os = "linux")]
    let code = match std::panic::catch_unwind(run) {
        Ok(Ok(())) => 0,
        _ => 71,
    };
    #[cfg(not(target_os = "linux"))]
    let code = 78;
    std::process::exit(code);
}
