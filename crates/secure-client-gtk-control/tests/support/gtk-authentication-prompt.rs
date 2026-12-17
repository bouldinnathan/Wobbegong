//! Owned synthetic PAM/Wayland fixture only; no host account or real password.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
mod linux {
    use endpoint::integration_evidence::NativeAuthenticationBrokerV1;
    use gtk::{glib, prelude::*};
    use session::{ClientChildStopV1, LinuxClientExecutableV1, TrustedDesktopWaylandV1};
    use sha2::{Digest, Sha256};
    use std::{
        cell::Cell,
        fs::File,
        io::Read,
        rc::Rc,
        time::{Duration, Instant},
    };
    use wobbegong_secure_client_gtk_control::GtkAuthenticationPromptV1;

    fn digest(path: &str) -> [u8; 32] {
        let mut bytes = Vec::new();
        File::open(path)
            .unwrap()
            .take(64 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= 64 * 1024 * 1024);
        Sha256::digest(bytes).into()
    }
    fn artifact(path: &str) -> LinuxClientExecutableV1 {
        LinuxClientExecutableV1::stage_authorized_local_build(
            File::open(path).unwrap(),
            digest(path),
        )
        .unwrap()
    }
    fn pump_until(mut done: impl FnMut() -> bool, end: Instant) {
        let context = glib::MainContext::default();
        while !done() {
            assert!(Instant::now() < end, "synthetic prompt deadline");
            context.iteration(false);
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    fn descendants(widget: &gtk::Widget) -> Vec<gtk::Widget> {
        let mut result = Vec::new();
        let mut next = widget.first_child();
        while let Some(child) = next {
            next = child.next_sibling();
            result.extend(descendants(&child));
            result.push(child);
            assert!(result.len() <= 128);
        }
        result
    }
    fn edit(entry: &gtk::PasswordEntry, case: &str) {
        if case == "unicode-edit" {
            let mut at = 0;
            entry.insert_text("🦈é", &mut at);
            entry.delete_text(0, -1);
            at = 0;
            entry.insert_text("public-fixture-password", &mut at);
            entry.insert_text("中", &mut 6);
            entry.delete_text(6, 7);
        } else {
            let value = match case {
                "wrong-password" => "public-wrong-password".to_owned(),
                "oversize" => "x".repeat(512),
                _ => "public-fixture-password".to_owned(),
            };
            entry.insert_text(&value, &mut 0);
        }
    }
    fn drive_case(
        prompt: &Rc<GtkAuthenticationPromptV1>,
        window: &gtk::Window,
        entry: &gtk::PasswordEntry,
        submit: &gtk::Button,
        case: &str,
        end: Instant,
    ) {
        let reentered = Rc::new(Cell::new(false));
        if case == "reentrant-ready" {
            let prompt = Rc::downgrade(prompt);
            let reentered = reentered.clone();
            entry.connect_sensitive_notify(move |entry| {
                if entry.is_sensitive() && !reentered.replace(true) {
                    prompt.upgrade().unwrap().cancel();
                }
            });
        }
        pump_until(|| entry.is_sensitive() || prompt.is_finished(), end);
        if case == "reentrant-ready" {
            assert!(prompt.is_finished());
            assert!(!entry.is_sensitive() && !submit.is_sensitive());
        } else {
            assert!(!prompt.is_finished(), "synthetic prompt was never ready");
            assert!(window.is_mapped());
            if case != "empty" {
                edit(entry, case);
            }
        }
        if matches!(case, "reentrant-clear" | "reentrant-display") {
            let prompt = Rc::downgrade(prompt);
            let reentered = reentered.clone();
            let close_display = case == "reentrant-display";
            entry
                .delegate()
                .unwrap()
                .downcast::<gtk::Text>()
                .unwrap()
                .connect_buffer_notify(move |_| {
                    if !reentered.replace(true) {
                        if close_display {
                            gtk::gdk::Display::default().unwrap().close();
                        } else {
                            prompt.upgrade().unwrap().cancel();
                        }
                    }
                });
        }
        match case {
            "cancel" => prompt.cancel(),
            "window-close" => window.close(),
            "display-close" => gtk::gdk::Display::default().unwrap().close(),
            "oversize" | "reentrant-ready" => assert!(prompt.is_finished()),
            "deadline" => {}
            "widget-peek" => {
                entry.set_show_peek_icon(true);
                submit.emit_clicked();
            }
            "widget-buffer" => {
                entry
                    .delegate()
                    .unwrap()
                    .downcast::<gtk::Text>()
                    .unwrap()
                    .set_buffer(&gtk::EntryBuffer::new(None::<&str>));
                submit.emit_clicked();
            }
            "double-submit" => {
                submit.emit_clicked();
                submit.emit_clicked();
            }
            _ => submit.emit_clicked(),
        }
        pump_until(|| prompt.is_finished(), end);
        if case.starts_with("reentrant-") {
            assert!(
                reentered.get(),
                "synthetic reentrant callback was not reached"
            );
        }
    }

    fn case_argument() -> String {
        let case = std::env::args().nth(1).unwrap();
        assert!(matches!(
            case.as_str(),
            "normal"
                | "unicode-edit"
                | "wrong-password"
                | "cancel"
                | "window-close"
                | "display-close"
                | "oversize"
                | "empty"
                | "double-submit"
                | "widget-peek"
                | "widget-buffer"
                | "reentrant-clear"
                | "reentrant-ready"
                | "reentrant-display"
                | "deadline"
                | "abandon-confirm"
                | "abandon-no-action"
                | "abandon-early"
                | "abandon-cancel"
                | "abandon-label"
                | "abandon-markup"
                | "abandon-display"
                | "abandon-reparent"
                | "abandon-enter"
        ));
        case
    }

    fn abandonment_case(
        prompt: &Rc<GtkAuthenticationPromptV1>,
        window: &gtk::Window,
        entry: &gtk::PasswordEntry,
        submit: &gtk::Button,
        case: &str,
        end: Instant,
    ) {
        pump_until(|| entry.is_sensitive() || prompt.is_finished(), end);
        assert!(!prompt.is_finished());
        let widgets = descendants(window.upcast_ref());
        let buttons: Vec<_> = widgets
            .iter()
            .filter_map(|v| v.clone().downcast::<gtk::Button>().ok())
            .collect();
        let action = buttons
            .iter()
            .find(|v| v.label().as_deref() == Some("Abandon verification"))
            .unwrap();
        let cancel = buttons
            .iter()
            .find(|v| v.label().as_deref() == Some("Cancel"))
            .unwrap();
        let peer = widgets
            .iter()
            .filter_map(|v| v.clone().downcast::<gtk::Label>().ok())
            .find(|v| v.text().starts_with("Historical peer commitment\n"))
            .unwrap();
        drop(widgets);
        assert_eq!(
            peer.text(),
            format!("Historical peer commitment\n{}", vec!["0707"; 16].join(" "))
        );
        assert!(!peer.uses_markup() && !peer.uses_underline());
        assert!(!action.is_sensitive());
        if case == "abandon-early" {
            action.emit_clicked();
            assert!(prompt.is_finished());
            return;
        }
        edit(entry, "normal");
        // Password activation cannot itself be the abandonment action.
        entry.emit_activate();
        assert!(!submit.is_sensitive());
        pump_until(|| action.is_sensitive() || prompt.is_finished(), end);
        assert!(!prompt.is_finished());
        assert!(window.is_mapped());
        // The headless compositor need not grant physical keyboard focus. The
        // window must select Cancel as its initial focus target nonetheless.
        assert_eq!(
            gtk::prelude::GtkWindowExt::focus(window).as_ref(),
            Some(cancel.upcast_ref::<gtk::Widget>())
        );
        assert!(!entry.is_sensitive());
        assert_eq!(
            entry
                .delegate()
                .unwrap()
                .downcast::<gtk::Text>()
                .unwrap()
                .buffer()
                .bytes(),
            0
        );
        let stable = Instant::now() + Duration::from_millis(100);
        pump_until(|| Instant::now() >= stable, end);
        assert!(!prompt.is_finished());
        assert!(prompt.take_abandonment_check().unwrap().is_none());
        match case {
            "abandon-confirm" => action.emit_clicked(),
            "abandon-no-action" => prompt.cancel(),
            "abandon-cancel" => cancel.emit_clicked(),
            "abandon-label" => {
                peer.set_text("different target");
                action.emit_clicked();
            }
            "abandon-markup" => {
                peer.set_use_markup(true);
                action.emit_clicked();
            }
            "abandon-reparent" => {
                let parent = peer.parent().unwrap().downcast::<gtk::Box>().unwrap();
                parent.remove(&peer);
                action.emit_clicked();
            }
            "abandon-display" => gtk::gdk::Display::default().unwrap().close(),
            "abandon-enter" => entry.emit_activate(),
            _ => unreachable!(),
        }
        pump_until(|| prompt.is_finished(), end);
    }

    // Keep the exact broker/UI ownership and cleanup assertions in one fixture flow.
    #[allow(clippy::too_many_lines)]
    pub(super) fn run() {
        assert_eq!(
            std::fs::read("/synthetic-gtk-authentication-root").unwrap(),
            b"wobbegong-owned-gtk-authentication-v1\n"
        );
        assert!(!std::path::Path::new("/etc/shadow").exists());
        #[cfg(feature = "linux-gtk-authentication-entry-tests")]
        {
            if std::env::args_os().count() == 1 {
                std::process::exit(if inherited_child().is_ok() { 0 } else { 78 });
            }
            if std::env::args()
                .nth(1)
                .is_some_and(|case| case.starts_with("entry-"))
            {
                inherited_parent();
                return;
            }
        }
        let case = case_argument();
        let end = Instant::now() + Duration::from_secs(12);
        let deadline = if case == "deadline" {
            Instant::now() + Duration::from_secs(3)
        } else {
            end
        };
        let broker = NativeAuthenticationBrokerV1::spawn_authorized(
            artifact("/worker"),
            artifact("/exec-helper"),
            [7; 32],
            "fixture",
            (
                digest("/usr/lib/security/pam_unix.so"),
                digest("/usr/bin/unix_chkpwd"),
            ),
            deadline,
        )
        .unwrap();
        let desktop = TrustedDesktopWaylandV1::from_renderer_environment().unwrap();
        let abandonment = case.starts_with("abandon-");
        let opened = if abandonment {
            GtkAuthenticationPromptV1::fixture_open_abandonment(broker, &desktop)
        } else {
            GtkAuthenticationPromptV1::open(broker, &desktop)
        };
        let prompt = opened.unwrap_or_else(|(_, mut broker)| {
            assert_eq!(broker.shutdown(), ClientChildStopV1::DirectChildReaped);
            panic!("synthetic prompt construction refused");
        });
        let prompt = Rc::new(prompt);
        prompt.present();
        let windows = gtk::Window::list_toplevels();
        assert_eq!(windows.len(), 1);
        let window = windows[0].clone().downcast::<gtk::Window>().unwrap();
        let widgets = descendants(window.upcast_ref());
        let entry = widgets
            .iter()
            .find_map(|w| w.clone().downcast::<gtk::PasswordEntry>().ok())
            .unwrap();
        let submit = widgets
            .iter()
            .filter_map(|w| w.clone().downcast::<gtk::Button>().ok())
            .find(|b| b.label().as_deref() == Some("Check password"))
            .unwrap();
        drop(widgets);
        if abandonment {
            abandonment_case(&prompt, &window, &entry, &submit, &case, end);
        } else {
            drive_case(&prompt, &window, &entry, &submit, &case, end);
        }
        if case == "deadline" {
            assert!(Instant::now() >= deadline);
        }
        let success = matches!(case.as_str(), "normal" | "unicode-edit" | "abandon-confirm");
        let check = if abandonment {
            prompt.take_abandonment_check()
        } else {
            prompt.take_check()
        };
        if success {
            assert!(check.unwrap().unwrap().matches_context(&[7; 32]));
        } else {
            assert!(check.is_err());
        }
        assert!(prompt.take_check().is_err());
        assert_eq!(prompt.shutdown(), ClientChildStopV1::DirectChildReaped);
        assert!(!window.is_visible());
        assert_eq!(
            entry
                .delegate()
                .unwrap()
                .downcast::<gtk::Text>()
                .unwrap()
                .buffer()
                .bytes(),
            0
        );
        let events = std::fs::read("/pam-events").unwrap();
        if success {
            assert_eq!(events, b"APCD");
        }
        if case == "wrong-password" {
            assert_eq!(events, b"APD");
        } else if case == "double-submit" {
            // The first request may already have reached PAM. Cancellation must
            // not produce authority or a second transaction; require its prefix.
            assert!(b"APCD".starts_with(&events));
        } else if abandonment && case != "abandon-early" {
            assert_eq!(events, b"APCD");
        } else if !success {
            assert_eq!(events.len(), 0);
        }
        drop(entry);
        drop(submit);
        drop(window);
        drop(windows);
        drop(prompt);
        println!("owned GTK authentication case passed; direct child reaped");
    }

    // Only this fixture reads synthetic case/step files or programmatically edits
    // GTK. The separately built normal prompt has no such branch or marker.
    #[cfg(feature = "linux-gtk-authentication-entry-tests")]
    fn inherited_widgets() -> (gtk::Window, gtk::PasswordEntry, gtk::Button) {
        let windows = gtk::Window::list_toplevels();
        assert_eq!(windows.len(), 1);
        let window = windows[0].clone().downcast::<gtk::Window>().unwrap();
        let widgets = descendants(window.upcast_ref());
        let password = widgets
            .iter()
            .find_map(|w| w.clone().downcast::<gtk::PasswordEntry>().ok())
            .unwrap();
        let submit = widgets
            .iter()
            .filter_map(|w| w.clone().downcast::<gtk::Button>().ok())
            .find(|b| b.label().as_deref() == Some("Check password"))
            .unwrap();
        (window, password, submit)
    }

    #[cfg(feature = "linux-gtk-authentication-entry-tests")]
    #[allow(clippy::too_many_lines)] // Preserve exact inherited ownership through cleanup.
    fn inherited_child() -> Result<(), ()> {
        use endpoint::integration_evidence::NativeAuthenticationPromptEntryV1;
        let mut entry =
            NativeAuthenticationPromptEntryV1::from_inherited_bootstrap().map_err(|_| {
                std::fs::write("/prompt-step", b"entry-refused\n").unwrap();
            })?;
        let case = std::fs::read_to_string("/prompt-case").map_err(|_| ())?;
        let broker = loop {
            if let Some(broker) = entry.poll_startup().map_err(|_| ())? {
                break broker;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        if case == "entry-early-exit" {
            std::fs::write("/prompt-step", b"zero-exit\n").unwrap();
            std::process::exit(0);
        }
        let abandonment = entry.abandonment_description().is_some();
        let opened = if let Some(view) = entry.abandonment_description() {
            GtkAuthenticationPromptV1::open_abandonment(broker, entry.desktop(), view)
        } else {
            GtkAuthenticationPromptV1::open(broker, entry.desktop())
        };
        let prompt = match opened {
            Ok(prompt) => prompt,
            Err((_, mut broker)) => {
                assert_eq!(broker.shutdown(), ClientChildStopV1::DirectChildReaped);
                return Err(());
            }
        };
        let acted = Cell::new(false);
        let result = (|| {
            entry.poll_active().map_err(|_| ())?;
            prompt.present();
            let (window, password, submit) = inherited_widgets();
            let context = glib::MainContext::default();
            while !password.is_sensitive() && !prompt.is_finished() {
                entry.poll_active().map_err(|_| ())?;
                context.iteration(false);
                std::thread::sleep(Duration::from_millis(1));
            }
            if prompt.is_finished() {
                return Err(());
            }
            assert!(window.is_mapped());
            std::fs::write("/prompt-step", b"ready\n").unwrap();
            match case.as_str() {
                "entry-normal"
                | "entry-wrong-password"
                | "entry-native-gated"
                | "entry-abandon-confirm"
                | "entry-abandon-legacy"
                | "entry-abandon-no-action"
                | "entry-abandon-cancel" => {
                    edit(
                        &password,
                        if case == "entry-wrong-password" {
                            "wrong-password"
                        } else {
                            "normal"
                        },
                    );
                    submit.emit_clicked();
                }
                "entry-window-close" => window.close(),
                "entry-display-close" => gtk::gdk::Display::default().unwrap().close(),
                "entry-duplicate-start" => {
                    std::fs::write("/prompt-step", b"restarting\n").unwrap();
                    acted.set(true);
                    assert!(entry.poll_startup().is_err());
                    return Err(());
                }
                "entry-cancel" | "entry-deadline" => (),
                _ => return Err(()),
            }
            acted.set(true);
            if abandonment {
                let widgets = descendants(window.upcast_ref());
                let action = widgets
                    .iter()
                    .filter_map(|v| v.clone().downcast::<gtk::Button>().ok())
                    .find(|v| v.label().as_deref() == Some("Abandon verification"))
                    .ok_or(())?;
                drop(widgets);
                while !action.is_sensitive() && !prompt.is_finished() {
                    entry.poll_active().map_err(|_| ())?;
                    context.iteration(false);
                    std::thread::sleep(Duration::from_millis(1));
                }
                if prompt.is_finished() {
                    return Err(());
                }
                assert!(prompt.take_abandonment_check().map_err(|_| ())?.is_none());
                std::fs::write("/prompt-step", b"consent-pending\n").unwrap();
                if matches!(
                    case.as_str(),
                    "entry-abandon-confirm" | "entry-abandon-legacy"
                ) {
                    action.emit_clicked();
                }
            }
            while !prompt.is_finished() {
                entry.poll_active().map_err(|_| ())?;
                context.iteration(false);
                std::thread::sleep(Duration::from_millis(1));
            }
            entry.poll_active().map_err(|_| ())?;
            let result = if abandonment {
                prompt.take_abandonment_check()
            } else {
                prompt.take_check()
            }
            .map_err(|_| ())?
            .ok_or(())?;
            assert!(prompt.take_check().is_err());
            Ok(result)
        })();
        assert_eq!(prompt.shutdown(), ClientChildStopV1::DirectChildReaped);
        drop(prompt);
        std::fs::write(
            "/prompt-step",
            if acted.get() {
                b"worker-reaped\n".as_slice()
            } else {
                b"startup-reaped\n".as_slice()
            },
        )
        .unwrap();
        if case == "entry-native-gated" {
            // Test-only cut AFTER actual GTK input, PAM and checked worker reap,
            // but BEFORE the outer result. Never present in the normal prompt.
            if result.is_err() {
                return Err(());
            }
            std::fs::write("/prompt-step", b"worker-checked\n").unwrap();
            while std::fs::read("/prompt-release").map_err(|_| ())? != b"continue\n" {
                entry.poll_active().map_err(|_| ())?;
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        if abandonment && case != "entry-abandon-legacy" {
            entry.confirm_abandonment(result?)
        } else {
            entry.complete(result?)
        }
        .map_err(|_| ())?;
        while !entry.poll_completion().map_err(|_| ())? {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::fs::write("/prompt-step", b"acknowledged\n").unwrap();
        Ok(())
    }

    #[cfg(feature = "linux-gtk-authentication-entry-tests")]
    fn inherited_case() -> String {
        let case = std::env::args().nth(1).unwrap();
        assert!(matches!(
            case.as_str(),
            "entry-normal"
                | "entry-wrong-password"
                | "entry-window-close"
                | "entry-display-close"
                | "entry-cancel"
                | "entry-deadline"
                | "entry-early-exit"
                | "entry-duplicate-start"
                | "entry-wrong-program"
                | "entry-wrong-worker"
                | "entry-excess-fd"
                | "entry-withheld"
                | "entry-real-cancel"
                | "entry-real-deadline"
                | "entry-abandon-confirm"
                | "entry-abandon-legacy"
                | "entry-abandon-no-action"
                | "entry-abandon-cancel"
        ));
        case
    }

    #[cfg(feature = "linux-gtk-authentication-entry-tests")]
    fn inherited_program(case: &str) -> &'static str {
        match case {
            "entry-real-cancel" | "entry-real-deadline" => "/prompt",
            "entry-wrong-program" => "/worker",
            _ => "/test",
        }
    }

    #[cfg(feature = "linux-gtk-authentication-entry-tests")]
    fn inherited_observations(case: &str) {
        let events = std::fs::read("/pam-events").unwrap();
        match case {
            "entry-normal"
            | "entry-abandon-confirm"
            | "entry-abandon-legacy"
            | "entry-abandon-no-action"
            | "entry-abandon-cancel" => assert_eq!(events, b"APCD"),
            "entry-wrong-password" => assert_eq!(events, b"APD"),
            _ => assert_eq!(events.len(), 0),
        }
        let step = std::fs::read("/prompt-step").unwrap();
        match case {
            "entry-wrong-password" | "entry-window-close" | "entry-display-close" => {
                assert_eq!(step, b"worker-reaped\n");
            }
            "entry-early-exit" => assert_eq!(step, b"zero-exit\n"),
            "entry-excess-fd" => assert_eq!(step, b"entry-refused\n"),
            "entry-duplicate-start" => {
                assert!(step == b"restarting\n" || step == b"worker-reaped\n");
            }
            "entry-deadline" => {
                assert!(step == b"ready\n" || step == b"worker-reaped\n");
            }
            _ => (),
        }
    }

    #[cfg(feature = "linux-gtk-authentication-entry-tests")]
    #[allow(clippy::too_many_lines)] // One inherited parent owns all exact child checks.
    fn inherited_parent() {
        use endpoint::integration_evidence::{
            NativeAuthenticationProgressV1 as Progress, NativeAuthenticationPromptProcessV1,
        };
        type Spawn = fn(
            LinuxClientExecutableV1,
            LinuxClientExecutableV1,
            LinuxClientExecutableV1,
            &TrustedDesktopWaylandV1,
            [u8; 32],
            &str,
            ([u8; 32], [u8; 32]),
            Instant,
        ) -> Result<
            NativeAuthenticationPromptProcessV1,
            endpoint::integration_evidence::NativeAuthenticationErrorV1,
        >;
        let case = inherited_case();
        let end = Instant::now() + Duration::from_secs(12);
        let deadline = if matches!(
            case.as_str(),
            "entry-deadline" | "entry-real-deadline" | "entry-abandon-no-action"
        ) {
            Instant::now() + Duration::from_secs(3)
        } else {
            end
        };
        let desktop = TrustedDesktopWaylandV1::from_renderer_environment().unwrap();
        let extra = (case == "entry-excess-fd").then(|| {
            let file = File::open("/prompt-step").unwrap();
            rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::empty()).unwrap();
            file
        });
        let abandonment = case.starts_with("entry-abandon-");
        let spawn: Spawn = NativeAuthenticationPromptProcessV1::spawn_authorized;
        #[cfg(feature = "linux-gtk-abandonment-entry-tests")]
        let spawn: Spawn = if abandonment {
            NativeAuthenticationPromptProcessV1::spawn_abandonment_fixture
        } else {
            spawn
        };
        #[cfg(not(feature = "linux-gtk-abandonment-entry-tests"))]
        assert!(!abandonment, "explicit abandonment entry feature required");
        let mut owner = spawn(
            artifact(inherited_program(&case)),
            artifact(if case == "entry-wrong-worker" {
                "/test"
            } else {
                "/worker"
            }),
            artifact("/exec-helper"),
            &desktop,
            [7; 32],
            "fixture",
            (
                digest("/usr/lib/security/pam_unix.so"),
                digest("/usr/bin/unix_chkpwd"),
            ),
            deadline,
        )
        .unwrap();
        drop(extra);
        if abandonment {
            assert!(owner.take_abandonment_consent().unwrap().is_none());
        } else {
            assert!(owner.take_check().unwrap().is_none());
        }
        if case == "entry-withheld" {
            std::thread::sleep(Duration::from_secs(6));
        }
        let mut seen_checking = None;
        let mut reaped = false;
        let mut requested_cancel = false;
        loop {
            assert!(Instant::now() < end, "synthetic parent deadline");
            let Ok(progress) = owner.poll_once() else {
                break;
            };
            if progress == Progress::Checking && seen_checking.is_none() {
                seen_checking = Some(Instant::now());
            }
            if case == "entry-cancel" && std::fs::read("/prompt-step").unwrap() == b"ready\n" {
                requested_cancel = true;
                owner.cancel();
                break;
            }
            if case == "entry-abandon-cancel"
                && std::fs::read("/prompt-step").unwrap() == b"consent-pending\n"
            {
                requested_cancel = true;
                owner.cancel();
                break;
            }
            if case == "entry-real-cancel"
                && seen_checking.is_some_and(|t| t.elapsed() >= Duration::from_secs(1))
            {
                requested_cancel = true;
                owner.cancel();
                break;
            }
            if progress == Progress::Reaped {
                reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let success = matches!(case.as_str(), "entry-normal" | "entry-abandon-confirm");
        assert_eq!(reaped, success);
        if success && abandonment {
            assert!(owner.take_abandonment_consent().unwrap().is_some());
            assert!(owner.take_abandonment_consent().is_err());
            assert_eq!(std::fs::read("/prompt-step").unwrap(), b"acknowledged\n");
        } else if success {
            let check = owner.take_check().unwrap().unwrap();
            assert!(check.matches_context(&[7; 32]));
            assert!(!check.matches_context(&[8; 32]));
            assert_eq!(std::fs::read("/prompt-step").unwrap(), b"acknowledged\n");
        } else {
            assert!(owner.take_check().is_err());
        }
        assert!(owner.take_check().is_err());
        assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
        if matches!(case.as_str(), "entry-real-cancel" | "entry-real-deadline") {
            assert!(seen_checking.is_some());
        }
        if matches!(
            case.as_str(),
            "entry-cancel" | "entry-real-cancel" | "entry-abandon-cancel"
        ) {
            assert!(requested_cancel);
        }
        if matches!(
            case.as_str(),
            "entry-deadline" | "entry-real-deadline" | "entry-abandon-no-action"
        ) {
            assert!(Instant::now() >= deadline);
        }
        inherited_observations(&case);
        println!("owned inherited authentication case passed; direct prompt child reaped");
    }
}
fn main() {
    #[cfg(target_os = "linux")]
    linux::run();
}
