//! Dedicated inherited comparison UI. No fixture switch, CLI input or contact permit.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
fn run() -> Result<(), ()> {
    use endpoint::integration_evidence::NativeContactPromptEntryV1;
    use std::time::Duration;
    use wobbegong_secure_client_gtk_control::GtkContactComparisonPromptV1;
    let mut entry = NativeContactPromptEntryV1::from_inherited_bootstrap().map_err(|_| ())?;
    while !entry.poll_startup().map_err(|_| ())? {
        std::thread::sleep(Duration::from_millis(1));
    }
    let prompt = GtkContactComparisonPromptV1::open(entry).map_err(|_| ())?;
    let context = gtk::glib::MainContext::default();
    let _guard = context.acquire().map_err(|_| ())?;
    prompt.present().map_err(|_| ())?;
    while !prompt.is_finished() {
        prompt.poll().map_err(|_| ())?;
        for _ in 0..64 {
            if !context.pending() || prompt.is_finished() {
                break;
            }
            context.iteration(false);
            prompt.poll().map_err(|_| ())?;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    prompt.finish().map_err(|_| ())
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(target_os = "linux")]
    let success = std::panic::catch_unwind(run).is_ok_and(|r| r.is_ok());
    #[cfg(not(target_os = "linux"))]
    let success = false;
    std::process::exit(if success { 0 } else { 78 });
}
