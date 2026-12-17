//! Mapped synthetic comparison fixture. Automatic matching is not human evidence.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
fn phase(value: &'static str) -> Result<(), ()> {
    if option_env!("WOBBEGONG_CONTACT_PROMPT_CASE") == Some("joined-contact")
        && std::fs::read("/native-case").map_err(|_| ())? == b"native-unlock-gtk-contact-send"
    {
        std::fs::write("/native-peer-phase", value).map_err(|_| ())?;
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn joined_fixture(selected: &str) -> Result<Option<(&'static str, std::path::PathBuf)>, ()> {
    Ok(if selected == "joined-contact" {
        let case = std::fs::read("/native-case").map_err(|_| ())?;
        let action = match case.as_slice() {
            b"native-unlock-gtk-contact"
            | b"native-unlock-gtk-contact-source"
            | b"native-unlock-gtk-contact-display-stepped"
            | b"native-unlock-gtk-contact-send" => "match",
            b"native-unlock-gtk-contact-cancel" => "cancel",
            _ => return Err(()),
        };
        let round = std::fs::read("/contact-round").map_err(|_| ())?;
        let path = match round.as_slice() {
            b"first" => "/tmp/contact-first.png",
            b"second" if action == "match" => "/tmp/contact-second.png",
            _ => return Err(()),
        };
        Some((action, std::path::PathBuf::from(path)))
    } else {
        None
    })
}
#[cfg(target_os = "linux")]
fn run() -> Result<(), ()> {
    use endpoint::integration_evidence::NativeContactPromptEntryV1;
    use std::time::{Duration, Instant};
    use wobbegong_secure_client_gtk_control::GtkContactComparisonPromptV1;
    // The native entry performs fresh process/namespace/root checks on every
    // poll. Keep UI/event latency below one display frame without busy polling.
    const POLL_INTERVAL: Duration = Duration::from_millis(8);
    phase("gtk-confirm-bootstrap")?;
    let mut entry = NativeContactPromptEntryV1::from_inherited_bootstrap().map_err(|_| ())?;
    phase("gtk-confirm-startup")?;
    while !entry.poll_startup().map_err(|_| ())? {
        std::thread::sleep(POLL_INTERVAL);
    }
    // Explicit private fixture desktop only; the retained artifact contains dummy data.
    let selected = option_env!("WOBBEGONG_CONTACT_PROMPT_CASE").unwrap_or("match");
    let joined = joined_fixture(selected)?;
    let joined_case = joined.is_some();
    let case = joined.as_ref().map_or(selected, |(action, _)| *action);
    if !matches!(
        case,
        "match" | "cancel" | "alter-code" | "detach-code" | "hide-code" | "display-close"
    ) {
        return Err(());
    }
    let updating = entry.comparison_view().map_err(|_| ())?.is_history_update();
    let artifact = if let Some((_, path)) = joined {
        path
    } else {
        std::path::Path::new(entry.desktop().socket_path())
            .parent()
            .ok_or(())?
            .join(format!(
                "contact-comparison-{case}-{}.png",
                if updating { "update" } else { "new" }
            ))
    };
    phase("gtk-confirm-open")?;
    let prompt = GtkContactComparisonPromptV1::open(entry).map_err(|_| ())?;
    let context = gtk::glib::MainContext::default();
    let _guard = context.acquire().map_err(|_| ())?;
    phase("gtk-confirm-present")?;
    prompt.present().map_err(|_| ())?;
    phase("gtk-confirm-poll")?;
    let shown = Instant::now();
    let mut acted = false;
    while !prompt.is_finished() {
        prompt.poll().map_err(|_| ())?;
        for _ in 0..64 {
            if !context.pending() || prompt.is_finished() {
                break;
            }
            context.iteration(false);
            prompt.poll().map_err(|_| ())?;
        }
        if !acted && shown.elapsed() >= Duration::from_millis(200) {
            phase("gtk-confirm-snapshot")?;
            prompt.fixture_snapshot(&artifact).map_err(|_| ())?;
            if joined_case && case == "cancel" {
                // Observe the healthy mapped prompt before requesting refusal.
                // Keep polling its original entry clock while the parent drives
                // the supervisor; no post-SIGKILL child marker is required.
                std::fs::write("/native-peer-step", b"contact-cancel-ready\n").map_err(|_| ())?;
                while std::fs::read("/prompt-release").map_err(|_| ())? != b"cancel-contact\n" {
                    prompt.poll().map_err(|_| ())?;
                    for _ in 0..64 {
                        if !context.pending() {
                            break;
                        }
                        context.iteration(false);
                        prompt.poll().map_err(|_| ())?;
                    }
                    std::thread::sleep(POLL_INTERVAL);
                }
            }
            if case != "match" {
                prompt.fixture_refuse(case).map_err(|_| ())?;
                return Err(());
            }
            phase("gtk-confirm-match")?;
            acted = prompt.fixture_match().map_err(|_| ())?;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    if !acted {
        return Err(());
    }
    phase("gtk-confirm-finish")?;
    prompt.finish().map_err(|_| ())?;
    phase("gtk-confirm-reaped")
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(target_os = "linux")]
    let success = std::panic::catch_unwind(run).is_ok_and(|r| r.is_ok());
    #[cfg(not(target_os = "linux"))]
    let success = false;
    std::process::exit(if success { 0 } else { 78 });
}
