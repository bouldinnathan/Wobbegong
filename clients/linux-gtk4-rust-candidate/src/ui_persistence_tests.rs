use super::*;
use core_api::candidate_store::Store;
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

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
    let matches: Vec<_> = widgets(window)
        .into_iter()
        .filter_map(|w| w.downcast::<gtk::Button>().ok())
        .filter(|b| b.label().as_deref() == Some(label))
        .collect();
    assert_eq!(matches.len(), 1);
    matches[0].clone()
}
fn has_label(window: &gtk::ApplicationWindow, needle: &str) -> bool {
    widgets(window)
        .into_iter()
        .filter_map(|w| w.downcast::<gtk::Label>().ok())
        .any(|l| l.text().contains(needle))
}
fn main_window(app: &gtk::Application, deadline: Instant) -> gtk::ApplicationWindow {
    pump_until(deadline, || {
        app.windows().iter().any(|w| {
            w.title().as_deref() == Some("Wobbegong — synthetic GTK Rust candidate")
                && w.is_mapped()
        })
    });
    app.windows()
        .into_iter()
        .find(|w| w.title().as_deref() == Some("Wobbegong — synthetic GTK Rust candidate"))
        .unwrap()
        .downcast()
        .unwrap()
}
fn activate(window: &gtk::ApplicationWindow, label: &str, deadline: Instant) {
    let button = button(window, label);
    pump_until(deadline, || button.is_sensitive());
    button.emit_clicked();
}
fn write_fixture(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn close_with_failed_save(
    app: &gtk::Application,
    window: &gtk::ApplicationWindow,
    current: &Path,
    deadline: Instant,
) {
    activate(window, "Approve (simulated)", deadline);
    // Do not pump GTK between queueing the save, changing its baseline,
    // and requesting close: the worker receives saves from the timer.
    write_fixture(current, b"changed");
    window.close();
    pump_until(deadline, || has_label(window, "Synthetic storage refused"));
    assert!(window.is_mapped());
    assert_eq!(app.windows().len(), 1);
}

#[test]
#[ignore = "requires owned GTK display and phase-isolated persistent fixture"]
fn actual_persistent_startup_save_restart_and_refusal() {
    assert_eq!(std::env::var("WBG_RUN_PERSISTENT_GTK").as_deref(), Ok("1"));
    let phase = std::env::var("WBG_PERSISTENCE_PHASE").unwrap();
    assert!(
        [
            "create",
            "restart",
            "migrate",
            "recover",
            "busy",
            "corrupt",
            "close-failure",
            "close-startup"
        ]
        .contains(&phase.as_str())
    );
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.PersistenceTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let root = std::path::PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap());
    let path = root.join(if phase == "close-startup" {
        "close-store"
    } else {
        "wobbegong-synthetic-gtk"
    });
    let current = path.join("snapshot.db");
    match phase.as_str() {
        "create" => assert!(!path.exists()),
        "migrate" => write_fixture(&current, b"WBG-SYN\0\x01\x01"),
        "recover" => write_fixture(&path.join(".snapshot-next"), b"partial"),
        "corrupt" => write_fixture(&current, b"corrupt"),
        "close-failure" => write_fixture(&current, b"WBG-SYN\0\x01\x00"),
        _ => (),
    }
    let held = (phase == "busy").then(|| Store::open(&path).unwrap());
    let deadline = Instant::now() + Duration::from_secs(30);
    launch_persistent(&app, path.clone());
    if phase == "close-startup" {
        assert_eq!(app.windows().len(), 1);
        app.windows()[0].close();
    } else if matches!(phase.as_str(), "busy" | "corrupt") {
        pump_until(deadline, || {
            app.windows().iter().any(|w| {
                w.clone()
                    .downcast::<gtk::ApplicationWindow>()
                    .is_ok_and(|w| has_label(&w, "Synthetic storage refused"))
            })
        });
        assert_eq!(app.windows().len(), 1);
        app.windows()[0].close();
    } else {
        let window = main_window(&app, deadline);
        if phase == "close-failure" {
            close_with_failed_save(&app, &window, &current, deadline);
        } else if phase == "create" {
            for label in ["Create profile", "Approve (simulated)", "Unlock"] {
                activate(&window, label, deadline);
            }
        } else {
            pump_until(deadline, || button(&window, "Unlock").is_sensitive());
            assert!(!button(&window, "Create profile").is_sensitive());
            if phase == "migrate" {
                assert!(has_label(&window, "store migrated and restored locked"));
            }
            if phase == "recover" {
                assert!(has_label(&window, "Interrupted staging discarded"));
            }
            activate(&window, "Unlock", deadline);
        }
        // Closing must drain the latest queued state rather than detach the worker.
        window.close();
    }
    pump_until(deadline, || app.windows().is_empty());
    drop(held);
    if phase == "corrupt" {
        assert_eq!(fs::read(current).unwrap(), b"corrupt");
    } else if phase == "close-failure" {
        assert_eq!(fs::read(current).unwrap(), b"changed");
        assert!(!path.join(".snapshot-next").exists());
    } else {
        let store = Store::open(&path).unwrap();
        let restored = store.load().unwrap();
        if phase == "close-startup" {
            assert!(restored.is_none());
        } else {
            let restored = restored.unwrap();
            assert_eq!(restored.profile.lock_state, core_api::LockStateView::Locked);
            assert_eq!(
                restored.profile.second_device_approval,
                core_api::SecondDeviceApprovalView::Approved
            );
            assert!(!restored.migrated);
        }
        assert!(!path.join(".snapshot-next").exists());
    }
    println!("WBG_PERSISTENCE_COMPLETE");
}

#[test]
#[ignore = "requires owned GTK display and external commit-boundary interruption"]
fn actual_interrupted_save_and_locked_restore() {
    assert_eq!(std::env::var("WBG_RUN_PERSISTENT_GTK").as_deref(), Ok("1"));
    let phase = std::env::var("WBG_CRASH_PHASE").unwrap();
    assert!(["writer", "restore-before", "restore-after"].contains(&phase.as_str()));
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.PersistenceCrashTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let path = std::path::PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap())
        .join("wobbegong-synthetic-gtk");
    let deadline = Instant::now() + Duration::from_secs(30);
    launch_persistent(&app, path.clone());
    let window = main_window(&app, deadline);
    assert!(!button(&window, "Create profile").is_sensitive());
    if phase == "writer" {
        activate(&window, "Approve (simulated)", deadline);
        // The supervisor must interrupt the actual worker's commit syscall.
        // Reaching the deadline is a test failure, never successful interruption.
        pump_until(deadline, || false);
        unreachable!();
    }
    let approved = phase == "restore-after";
    pump_until(deadline, || {
        button(
            &window,
            if approved {
                "Unlock"
            } else {
                "Approve (simulated)"
            },
        )
        .is_sensitive()
    });
    assert!(has_label(&window, "restored locked"));
    assert!(button(&window, "Unlock").is_sensitive());
    activate(&window, "Unlock", deadline);
    pump_until(deadline, || {
        if approved {
            !button(&window, "Unlock").is_sensitive()
        } else {
            has_label(&window, "ApprovalRequired")
        }
    });
    assert_eq!(button(&window, "Unlock").is_sensitive(), !approved);
    window.close();
    pump_until(deadline, || app.windows().is_empty());
    let store = Store::open(&path).unwrap();
    let restored = store.load().unwrap().unwrap();
    assert_eq!(restored.profile.lock_state, core_api::LockStateView::Locked);
    assert_eq!(
        restored.profile.second_device_approval == core_api::SecondDeviceApprovalView::Approved,
        approved
    );
    assert!(!path.join(".snapshot-next").exists());
    println!("WBG_CRASH_RESTORE_COMPLETE");
}
