//! Dedicated inherited credential prompt. No fixture hooks, CLI or native permit.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn run() -> Result<(), ()> {
    use endpoint::integration_evidence::NativeAuthenticationPromptEntryV1;
    use session::ClientChildStopV1;
    use std::time::Duration;
    use wobbegong_secure_client_gtk_control::GtkAuthenticationPromptV1;

    let mut entry =
        NativeAuthenticationPromptEntryV1::from_inherited_bootstrap().map_err(|_| ())?;
    let mut broker = loop {
        if let Some(broker) = entry.poll_startup().map_err(|_| ())? {
            break broker;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    if entry.poll_active().is_err() {
        let _ = broker.shutdown();
        return Err(());
    }
    let abandonment = entry.abandonment_description().is_some();
    #[cfg(feature = "linux-gtk-creation-prompt-client")]
    let creation = entry.creation_description().is_some();
    let opened = if let Some(view) = entry.abandonment_description() {
        GtkAuthenticationPromptV1::open_abandonment(broker, entry.desktop(), view)
    } else {
        #[cfg(feature = "linux-gtk-creation-prompt-client")]
        if let Some(view) = entry.creation_description() {
            GtkAuthenticationPromptV1::open_creation(broker, entry.desktop(), view)
        } else {
            GtkAuthenticationPromptV1::open(broker, entry.desktop())
        }
        #[cfg(not(feature = "linux-gtk-creation-prompt-client"))]
        {
            GtkAuthenticationPromptV1::open(broker, entry.desktop())
        }
    };
    let prompt = match opened {
        Ok(prompt) => prompt,
        Err((_, mut broker)) => {
            let _ = broker.shutdown();
            return Err(());
        }
    };
    let result = (|| {
        let context = gtk::glib::MainContext::default();
        let _guard = context.acquire().map_err(|_| ())?;
        entry.poll_active().map_err(|_| ())?;
        prompt.present();
        // Never block the owning thread in an unbounded GTK iteration. GTK and
        // input callbacks are trusted, not preempted by this cooperative fence.
        while !prompt.is_finished() {
            entry.poll_active().map_err(|_| ())?;
            for _ in 0..64 {
                if !context.pending() || prompt.is_finished() {
                    break;
                }
                context.iteration(false);
                entry.poll_active().map_err(|_| ())?;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        entry.poll_active().map_err(|_| ())?;
        #[cfg(feature = "linux-gtk-creation-prompt-client")]
        if creation {
            return prompt.take_creation_check().map_err(|_| ())?.ok_or(());
        }
        if abandonment {
            prompt.take_abandonment_check()
        } else {
            prompt.take_check()
        }
        .map_err(|_| ())?
        .ok_or(())
    })();
    // The result is withheld if exact inner-worker cleanup is uncertain. Keep
    // its owner until this checked shutdown, including any UI/parent error.
    let cleanup = prompt.shutdown();
    drop(prompt);
    if cleanup != ClientChildStopV1::DirectChildReaped {
        return Err(());
    }
    #[cfg(feature = "linux-gtk-creation-prompt-client")]
    if creation {
        entry.confirm_creation(result?).map_err(|_| ())?;
        while !entry.poll_completion().map_err(|_| ())? {
            std::thread::sleep(Duration::from_millis(1));
        }
        return Ok(());
    }
    if abandonment {
        entry.confirm_abandonment(result?)
    } else {
        entry.complete(result?)
    }
    .map_err(|_| ())?;
    while !entry.poll_completion().map_err(|_| ())? {
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

fn main() {
    // Content-free refusal; no credentials/configuration/debug output on panic.
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(target_os = "linux")]
    let success = std::panic::catch_unwind(run).is_ok_and(|result| result.is_ok());
    #[cfg(not(target_os = "linux"))]
    let success = false;
    std::process::exit(if success { 0 } else { 78 });
}
