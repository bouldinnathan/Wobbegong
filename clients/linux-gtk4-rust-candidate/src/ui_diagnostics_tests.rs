use super::*;

fn widgets(window: &gtk::ApplicationWindow) -> Vec<gtk::Widget> {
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

fn button(window: &gtk::ApplicationWindow, label: &str) -> gtk::Button {
    let matches = widgets(window)
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .filter(|button| button.label().as_deref() == Some(label))
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1);
    matches[0].clone()
}

#[test]
#[ignore = "requires owned native SaveFile portal and input driver"]
fn actual_main_ui_diagnostics_save_dismiss_and_lock() {
    assert_eq!(
        std::env::var("WBG_RUN_DIAGNOSTICS_PORTAL").as_deref(),
        Ok("1")
    );
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.MainDiagnosticsTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let (window, state) = build(&app, Model::new().unwrap());
    let fixture = Fixture { window, state };
    let state = &fixture.state;
    let export = button(
        &fixture.window,
        "Export redacted diagnostics to a new file…",
    );
    let cancel = button(&fixture.window, "Cancel diagnostics export");
    let labels = widgets(&fixture.window)
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(|label| {
            label.text() == "No diagnostics file exported. Existing files are never replaced."
        })
        .collect::<Vec<_>>();
    assert_eq!(labels.len(), 1);
    let status = &labels[0];
    assert!(!export.is_sensitive() && !cancel.is_sensitive());
    let deadline = Instant::now() + Duration::from_secs(30);
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    for name in ["Create profile", "Approve (simulated)", "Unlock"] {
        click(state, name, deadline);
    }
    pump_until(deadline, || export.is_sensitive());
    // Unlock changes sidebar height. Read scroll limits after that layout paints.
    after_paint(&fixture.window, deadline, || {});
    after_paint(&fixture.window, deadline, || {
        let scroll = state.controls.sidebar_scroll.vadjustment();
        scroll.set_value(scroll.upper() - scroll.page_size());
    });
    inside(&fixture.window, &export);
    let expected = {
        let model = state.model.borrow();
        model
            .diagnostics_export(model.diagnostics_context().unwrap())
            .unwrap()
    };
    let root = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
    let destination = root.join("diagnostics-synthetic.txt");
    assert!(!destination.exists());
    for round in 0..3 {
        assert!(export.is_sensitive());
        export.emit_clicked();
        assert!(!export.is_sensitive() && cancel.is_sensitive());
        std::fs::write(root.join(format!("want-save-{round}")), b"ready").unwrap();
        pump_until(deadline, || root.join(format!("mapped-{round}")).exists());
        if round == 2 {
            click(state, "Lock", deadline);
        }
        let expected_status = if round == 0 {
            "Redacted diagnostics saved."
        } else {
            "Export cancelled; nothing saved."
        };
        pump_until(deadline, || {
            status.text() == expected_status && !cancel.is_sensitive()
        });
        assert_eq!(export.is_sensitive(), round != 2);
        assert_eq!(std::fs::read(&destination).unwrap(), expected.as_bytes());
        std::fs::write(root.join(format!("client-terminal-{round}")), b"terminal").unwrap();
        pump_until(deadline, || root.join(format!("cleaned-{round}")).exists());
    }
    assert!(state.model.borrow().diagnostics_context().is_none());
    std::fs::remove_file(destination).unwrap();
}
