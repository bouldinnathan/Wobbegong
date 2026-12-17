//! Opt-in process-protocol fixture: automatic completion is not human comparison.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
fn run() -> Result<(), i32> {
    use std::time::Duration;
    use wobbegong_secure_endpoint::integration_evidence::NativeContactPromptEntryV1;
    let mut entry = NativeContactPromptEntryV1::from_inherited_bootstrap().map_err(|_| 81)?;
    while !entry.poll_startup().map_err(|_| 82)? {
        std::thread::sleep(Duration::from_millis(1));
    }
    // No UI or human action: this fixture validates protocol/process ownership only.
    let view = entry.comparison_view().map_err(|_| 83)?;
    if view.safety_code() == &[0; 32] {
        return Err(84);
    }
    entry.confirm_matching_codes().map_err(|_| 85)?;
    while !entry.poll_completion().map_err(|_| 86)? {
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(target_os = "linux")]
    let code = match std::panic::catch_unwind(run) {
        Ok(Ok(())) => 0,
        Ok(Err(code)) => code,
        Err(_) => 89,
    };
    #[cfg(not(target_os = "linux"))]
    let code = 78;
    // Fixed fixture stages only. No payloads, runtime paths or identifiers.
    std::process::exit(code);
}
