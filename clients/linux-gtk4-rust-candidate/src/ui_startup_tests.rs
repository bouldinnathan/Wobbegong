use super::*;
use std::{fs, os::unix::fs::PermissionsExt};

fn descendants(window: &gtk::Window) -> Vec<gtk::Widget> {
    let mut todo = vec![window.clone().upcast::<gtk::Widget>()];
    let mut found = Vec::new();
    while let Some(widget) = todo.pop() {
        let mut child = widget.first_child();
        while let Some(next) = child {
            child = next.next_sibling();
            todo.push(next);
        }
        found.push(widget);
    }
    found
}
fn button(window: &gtk::Window, label: &str) -> gtk::Button {
    let found: Vec<_> = descendants(window)
        .into_iter()
        .filter_map(|w| w.downcast::<gtk::Button>().ok())
        .filter(|b| b.label().as_deref() == Some(label))
        .collect();
    assert_eq!(found.len(), 1, "fixed control: {label}");
    found[0].clone()
}
fn labelled(window: &gtk::Window, label: &str) -> bool {
    descendants(window)
        .into_iter()
        .filter_map(|w| w.downcast::<gtk::Label>().ok())
        .any(|w| w.text().contains(label))
}
fn click_ready(window: &gtk::Window, label: &str, deadline: Instant) {
    let control = button(window, label);
    pump_until(deadline, || control.is_sensitive());
    control.emit_clicked();
}

#[test]
#[ignore = "requires owned GTK display/private bus and phase-isolated startup fixture"]
fn actual_startup_delivery_failure_and_close() {
    assert_eq!(std::env::var("WBG_RUN_STARTUP").as_deref(), Ok("1"));
    let phase = std::env::var("WBG_STARTUP_PHASE").unwrap();
    assert!(
        ["link", "notification", "bad-link", "close", "failed-store"].contains(&phase.as_str())
    );
    gtk::init().unwrap();
    let path = std::path::PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap()).join(&phase);
    let mut store = core_api::candidate_store::Store::open_with_parents(&path).unwrap();
    let mut model = Model::new().unwrap();
    model.dispatch(Action::Create).unwrap();
    model.dispatch(Action::Approve).unwrap();
    store
        .save(&model.restart_snapshot().unwrap().unwrap())
        .unwrap();
    drop(store);
    if phase == "failed-store" {
        fs::write(path.join("snapshot.db"), b"corrupt").unwrap();
        fs::set_permissions(path.join("snapshot.db"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.StartupTest")
        .flags(gio::ApplicationFlags::HANDLES_COMMAND_LINE)
        .build();
    crate::application::configure(&app, path.clone());
    app.register(None::<&gio::Cancellable>).unwrap();
    assert_eq!(app.windows().len(), 0);
    if phase == "notification" {
        app.activate_action("native-notification", None);
    } else {
        let link = if phase == "bad-link" {
            "wobbegong-spike://inbox?private"
        } else {
            "wobbegong-spike://room/synthetic-general"
        };
        app.activate_action("native-link", Some(&link.to_variant()));
    }
    // No event-loop iteration: readiness cannot run between these receipts.
    app.activate_action("native-notification", None);
    assert_eq!(app.windows().len(), 1);
    let deadline = Instant::now() + Duration::from_secs(30);
    if phase == "close" {
        app.windows()[0].close();
    } else if phase == "failed-store" {
        pump_until(deadline, || {
            app.windows()
                .iter()
                .any(|w| labelled(w, "Synthetic storage refused"))
        });
        assert_eq!(fs::read(path.join("snapshot.db")).unwrap(), b"corrupt");
        app.activate_action("native-notification", None);
        assert_eq!(app.windows().len(), 1);
        app.windows()[0].close();
    } else {
        pump_until(deadline, || {
            app.windows()
                .iter()
                .any(|w| w.title().as_deref() == Some("Wobbegong — synthetic GTK Rust candidate"))
        });
        let window = app
            .windows()
            .into_iter()
            .find(|w| w.title().as_deref() == Some("Wobbegong — synthetic GTK Rust candidate"))
            .unwrap();
        let expected = if phase == "bad-link" {
            "Refused: DeepLinkRejected"
        } else {
            "Native action received"
        };
        pump_until(deadline, || labelled(&window, expected));
        let panel = descendants(&window)
            .into_iter()
            .filter_map(|w| w.downcast::<gtk::Expander>().ok())
            .find(|w| w.label().as_deref() == Some("Simulated external navigation"))
            .unwrap();
        panel.set_expanded(true);
        assert!(button(&window, "Unlock").is_sensitive());
        assert!(!button(&window, "Authorize navigation").is_sensitive());
        assert!(!button(&window, "Execute navigation").is_sensitive());
        if phase != "bad-link" {
            click_ready(&window, "Unlock", deadline);
            assert!(!button(&window, "Execute navigation").is_sensitive());
            click_ready(&window, "Authorize navigation", deadline);
            click_ready(&window, "Execute navigation", deadline);
            let expected = if phase == "notification" {
                "Synthetic inbox opened"
            } else {
                "Authorized synthetic room opened"
            };
            pump_until(deadline, || labelled(&window, expected));
        }
        window.close();
    }
    pump_until(deadline, || app.windows().is_empty());
    app.activate_action("native-notification", None);
    app.activate();
    for _ in 0..10 {
        glib::MainContext::default().iteration(false);
    }
    assert_eq!(app.windows().len(), 0);
    println!("WBG_STARTUP_COMPLETE");
}
