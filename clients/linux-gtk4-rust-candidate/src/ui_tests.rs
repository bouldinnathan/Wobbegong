//! Opt-in actual widgets over synthetic data, not encrypted/native admission.
use super::*;
use std::time::{Duration, Instant};

#[path = "ui_trace_tests.rs"]
mod trace;

#[path = "ui_persistence_tests.rs"]
mod persistence;

#[track_caller]
fn pump_until(deadline: Instant, mut done: impl FnMut() -> bool) {
    let context = glib::MainContext::default();
    while !done() {
        assert!(
            Instant::now() < deadline,
            "bounded synthetic widget observation"
        );
        context.iteration(false);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(Instant::now() < deadline, "original widget deadline");
}

fn settled(state: &State, deadline: Instant) {
    pump_until(deadline, || state.idle.borrow().is_none());
}

fn action(state: &State, name: &str) -> gtk::Button {
    state
        .controls
        .actions
        .iter()
        .find(|(button, _, _)| button.label().as_deref() == Some(name))
        .expect("fixed candidate button")
        .0
        .clone()
}

fn click(state: &State, name: &str, deadline: Instant) {
    let button = action(state, name);
    assert!(button.is_sensitive(), "fixed action must be available");
    button.emit_clicked();
    settled(state, deadline);
}

fn labels(state: &State) -> Vec<gtk::Label> {
    let weak = state.labels.borrow().clone();
    weak.iter().filter_map(glib::WeakRef::upgrade).collect()
}

fn has_rows(state: &State) -> bool {
    labels(state).iter().any(|label| !label.text().is_empty())
}

struct Handler(glib::Object, Option<glib::SignalHandlerId>);
impl Drop for Handler {
    fn drop(&mut self) {
        if let Some(id) = self.1.take() {
            self.0.disconnect(id);
        }
    }
}

struct Fixture {
    window: gtk::ApplicationWindow,
    state: Rc<State>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.state.close();
        self.window.destroy();
    }
}

#[track_caller]
fn inside(window: &gtk::ApplicationWindow, widget: &impl IsA<gtk::Widget>) {
    assert!(widget.is_mapped());
    let bounds = widget.compute_bounds(window).expect("same widget tree");
    eprintln!(
        "WBG_GEOMETRY x={} y={} width={} height={} window-width={} window-height={}",
        bounds.x(),
        bounds.y(),
        bounds.width(),
        bounds.height(),
        window.width(),
        window.height()
    );
    assert!(bounds.width() > 0.0 && bounds.height() > 0.0);
    assert!(bounds.x() >= 0.0 && bounds.y() >= 0.0);
    // This fixture's owned output is 1280×960, not a responsive-screen claim.
    assert!(f64::from(bounds.x() + bounds.width()) <= f64::from(window.width()));
    assert!(f64::from(bounds.y() + bounds.height()) <= f64::from(window.height()));
}

fn after_paint(window: &gtk::ApplicationWindow, deadline: Instant, change: impl FnOnce()) {
    let clock = window.frame_clock().expect("mapped frame clock");
    let painted = Rc::new(Cell::new(false));
    let seen = painted.clone();
    let handler = Handler(
        clock.clone().upcast(),
        Some(clock.connect_after_paint(move |_| seen.set(true))),
    );
    change();
    window.queue_draw();
    pump_until(deadline, || painted.get());
    drop(handler);
}

fn forced_refusal(state: &State, name: &str, code: &str, deadline: Instant) {
    let button = action(state, name);
    assert!(!button.is_sensitive());
    // Deliberately bypass presentation sensitivity: the model/core must refuse.
    button.emit_clicked();
    settled(state, deadline);
    assert_eq!(state.controls.status.text(), format!("Refused: {code}"));
}

fn receive_link(state: &State, index: u32, deadline: Instant) {
    assert!(state.controls.external_receive.is_sensitive());
    state.controls.external_choice.set_selected(index);
    state.controls.external_receive.emit_clicked();
    settled(state, deadline);
}

fn open_room(state: &State, deadline: Instant) {
    receive_link(state, 0, deadline);
    click(state, "Authorize navigation", deadline);
    click(state, "Execute navigation", deadline);
    pump_until(deadline, || has_rows(state));
    assert!(state.model.borrow().view().selected);
    assert!(!state.model.borrow().view().inbox);
    assert_eq!(state.rows.n_items(), 10_000);
    assert_eq!(state.controls.attachment_target.selected(), 1);
}

fn select_target(state: &State, index: u32, deadline: Instant) {
    assert!(state.controls.attachment_target.is_sensitive());
    state.controls.attachment_target.set_selected(index + 1);
    settled(state, deadline);
    assert_eq!(state.controls.attachment_target.selected(), index + 1);
    assert_eq!(state.model.borrow().view().attachment_target, Some(index));
}

fn refresh_unchanged(state: &State, deadline: Instant) {
    let request = state.controls.request.text();
    assert!(!request.is_empty());
    let before = state.model.borrow().view();
    click(state, "Refresh request", deadline);
    let after = state.model.borrow().view();
    assert_eq!(state.controls.request.text(), request);
    assert_eq!(after.revision, before.revision + 1);
    assert_eq!(after.attachment_target, before.attachment_target);
    assert_eq!(after.pending, before.pending);
    assert!(after.has_request);
}

fn shared_call_trace(state: &State, deadline: Instant) {
    use serde_json::{Value, json};
    let fixture: Value = serde_json::from_str(include_str!(
        "../../linux-desktop-candidate-contract/call-controls.v1.json"
    ))
    .unwrap();
    let steps = fixture["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 10);
    for step in steps {
        let arguments = &step["arguments"];
        let label = match step["operation"].as_str().unwrap() {
            "begin_call" => "Start synthetic call",
            "end_call" => "End synthetic call",
            "mute" => {
                if arguments["value"].as_bool().unwrap() {
                    "Mute synthetic audio"
                } else {
                    "Unmute synthetic audio"
                }
            }
            "deafen" => {
                if arguments["value"].as_bool().unwrap() {
                    "Deafen synthetic audio"
                } else {
                    "Enable synthetic playback"
                }
            }
            "preview" => {
                if arguments["value"].as_bool().unwrap() {
                    "Show test-pattern preview"
                } else {
                    "Hide test-pattern preview"
                }
            }
            "audio_device" => match arguments["device"].as_str().unwrap() {
                "built_in" => "Built-in fixture device",
                "headset" => "Headset fixture device",
                _ => panic!("fixed device"),
            },
            _ => panic!("fixed operation"),
        };
        click(state, label, deadline);
        let text = state.controls.call_status.text();
        let actual = if text.is_empty() {
            Value::Null
        } else {
            let fields: Vec<_> = text
                .strip_prefix("Synthetic call: ")
                .unwrap()
                .split(' ')
                .collect();
            assert_eq!(fields.len(), 4);
            let boolean = |field: &str, prefix: &str| match field.strip_prefix(prefix).unwrap() {
                "true" => true,
                "false" => false,
                _ => panic!("fixed boolean"),
            };
            json!({"muted":boolean(fields[0],"muted="),
            "deafened":boolean(fields[1],"deafened="),
            "preview":boolean(fields[2],"preview="),
            "audio_device":match fields[3].strip_prefix("device=").unwrap() {
                "BuiltIn"=>"built_in", "Headset"=>"headset", _=>panic!("fixed device label"),
            }})
        };
        assert_eq!(actual, step["expected"]);
        assert_eq!(
            state.controls.call_preview.is_visible(),
            step["expected"]["preview"].as_bool().unwrap_or(false)
        );
    }
    assert!(state.preview_source.borrow().is_none());
}

fn synthetic_calls(fixture: &Fixture, deadline: Instant) {
    let state = &fixture.state;
    shared_call_trace(state, deadline);
    after_paint(&fixture.window, deadline, || {
        state.controls.call_panel.set_expanded(true);
    });
    click(state, "Start synthetic call", deadline);
    assert_eq!(
        state.controls.call_status.text(),
        "Synthetic call: muted=true deafened=false preview=false device=BuiltIn"
    );
    click(state, "Unmute synthetic audio", deadline);
    click(state, "Deafen synthetic audio", deadline);
    click(state, "Headset fixture device", deadline);
    click(state, "Show test-pattern preview", deadline);
    assert_eq!(
        state.controls.call_status.text(),
        "Synthetic call: muted=false deafened=true preview=true device=Headset"
    );
    after_paint(&fixture.window, deadline, || {});
    after_paint(&fixture.window, deadline, || {
        let adjustment = state.controls.sidebar_scroll.vadjustment();
        adjustment.set_value(adjustment.upper() - adjustment.page_size());
    });
    inside(&fixture.window, &state.controls.call_preview);
    assert_eq!(state.controls.call_preview.width(), 160);
    assert_eq!(state.controls.call_preview.height(), 90);
    let phase = state.preview_phase.get();
    pump_until(deadline, || state.preview_phase.get() != phase);
    click(state, "Lock", deadline);
    assert!(!state.controls.call_preview.is_visible());
    assert!(state.preview_source.borrow().is_none());
    assert!(state.controls.call_status.text().is_empty());
    click(state, "Unlock", deadline);
    assert!(!state.controls.call_preview.is_visible());
    click(state, "Start synthetic call", deadline);
    click(state, "End synthetic call", deadline);
    assert!(state.controls.call_status.text().is_empty());
    assert!(state.preview_source.borrow().is_none());
    // A synchronous lock during status publication must prevent preview restart.
    click(state, "Start synthetic call", deadline);
    let fired = Rc::new(Cell::new(false));
    let seen = fired.clone();
    let weak = Rc::downgrade(state);
    let id = state
        .controls
        .call_status
        .connect_label_notify(move |label| {
            if label.text().contains("preview=true")
                && !seen.replace(true)
                && let Some(state) = weak.upgrade()
            {
                state.act(Action::Lock);
            }
        });
    click(state, "Show test-pattern preview", deadline);
    state.controls.call_status.disconnect(id);
    assert!(fired.get());
    assert!(state.controls.call_status.text().is_empty());
    assert!(!state.controls.call_preview.is_visible());
    assert!(state.preview_source.borrow().is_none());
    click(state, "Unlock", deadline);
    after_paint(&fixture.window, deadline, || {
        state.controls.call_panel.set_expanded(false);
    });
}

#[allow(clippy::too_many_lines)] // One bounded synchronous publication cut with explicit signal cleanup.
fn overview_publication_lock(fixture: &Fixture, deadline: Instant) {
    let state = &fixture.state;
    assert_eq!(state.controls.overview.text().lines().count(), 8);
    assert!(
        state
            .controls
            .overview
            .text()
            .contains("Timeline total: 10000")
    );
    after_paint(&fixture.window, deadline, || {
        state.controls.overview_panel.set_expanded(true);
    });
    after_paint(&fixture.window, deadline, || {
        let adjustment = state.controls.sidebar_scroll.vadjustment();
        adjustment.set_value(adjustment.upper() - adjustment.page_size());
    });
    assert!(fixture.window.width() <= 1280 && fixture.window.height() <= 960);
    inside(&fixture.window, &state.controls.overview);
    inside(&fixture.window, &action(state, "Refresh local status"));
    let fired = Rc::new(Cell::new(false));
    let republished = Rc::new(Cell::new(false));
    let immediate = Rc::new(Cell::new(false));
    let seen = fired.clone();
    let invalid = republished.clone();
    let id = state.controls.overview.connect_label_notify(move |label| {
        if seen.get() && !label.text().is_empty() {
            invalid.set(true);
        }
    });
    let text_watch = Handler(state.controls.overview.clone().upcast(), Some(id));
    let seen = fired.clone();
    let invalid = republished.clone();
    let id = state
        .controls
        .overview
        .connect_visible_notify(move |label| {
            if seen.get() && label.is_visible() {
                invalid.set(true);
            }
        });
    let visibility_watch = Handler(state.controls.overview.clone().upcast(), Some(id));
    let seen = fired.clone();
    let cleared = immediate.clone();
    let weak = Rc::downgrade(state);
    let lock = action(state, "Lock").downgrade();
    let id = state.controls.overview.connect_label_notify(move |label| {
        if label.text().starts_with("Session overview (read-only):") && !seen.replace(true) {
            if let Some(lock) = lock.upgrade() {
                lock.emit_clicked();
            }
            if let Some(state) = weak.upgrade() {
                let view = state.model.borrow().view();
                cleared.set(
                    !view.unlocked
                        && label.text().is_empty()
                        && !label.is_visible()
                        && state.controls.detail.text().is_empty()
                        && !has_rows(&state),
                );
            }
        }
    });
    let hook = Handler(state.controls.overview.clone().upcast(), Some(id));
    click(state, "Refresh local status", deadline);
    assert!(fired.get() && immediate.get());
    assert!(!republished.get());
    assert!(state.controls.overview.text().is_empty() && !state.controls.overview.is_visible());
    click(state, "Refresh local status", deadline);
    assert_eq!(state.controls.service.text().lines().count(), 5);
    assert!(!republished.get());
    drop(hook);
    drop(text_watch);
    drop(visibility_watch);
    click(state, "Unlock", deadline);
    forced_refusal(state, "Preview only", "RoomSelectionRequired", deadline);
    forced_refusal(state, "Refresh request", "RoomSelectionRequired", deadline);
    state.controls.rooms[0].emit_clicked();
    settled(state, deadline);
    pump_until(deadline, || has_rows(state));
    forced_refusal(
        state,
        "Refresh request",
        "AttachmentRequestRequired",
        deadline,
    );
    after_paint(&fixture.window, deadline, || {
        state.controls.overview_panel.set_expanded(false);
        state.controls.sidebar_scroll.vadjustment().set_value(0.0);
    });
}

#[derive(Clone, Copy)]
enum TargetRetirement {
    Lock,
    Close,
}

#[allow(clippy::too_many_lines)] // A single synchronous GTK publication cut with explicit handler cleanup.
fn target_publication_retirement(
    fixture: &Fixture,
    deadline: Instant,
    retirement: TargetRetirement,
) {
    let state = &fixture.state;
    select_target(state, 1, deadline);
    click(state, "Start request", deadline);
    assert!(
        state
            .controls
            .request
            .text()
            .contains("synthetic-document-metadata.bin")
    );
    assert!(has_rows(state));
    let before = state.model.borrow().view();
    // Private test-only projection cut: leave the core/request untouched. The
    // real Refresh button must restore this selector under the syncing scope.
    state.synced(|| {
        state.controls.attachment_target.set_selected(0);
    });
    assert_eq!(state.model.borrow().view().revision, before.revision);
    let fired = Rc::new(Cell::new(false));
    let republished = Rc::new(Cell::new(false));
    let immediate = Rc::new(Cell::new(false));
    let seen = fired.clone();
    let invalid = republished.clone();
    let id = state
        .controls
        .attachment_target
        .connect_selected_notify(move |choice| {
            if seen.get() && choice.selected() != 0 {
                invalid.set(true);
            }
        });
    let target_watch = Handler(state.controls.attachment_target.clone().upcast(), Some(id));
    let seen = fired.clone();
    let invalid = republished.clone();
    let id = state
        .controls
        .attachment_target
        .connect_sensitive_notify(move |choice| {
            if seen.get() && choice.is_sensitive() {
                invalid.set(true);
            }
        });
    let sensitivity_watch = Handler(state.controls.attachment_target.clone().upcast(), Some(id));
    let refresh = action(state, "Refresh request");
    let seen = fired.clone();
    let invalid = republished.clone();
    let id = refresh.connect_sensitive_notify(move |button| {
        if seen.get() && button.is_sensitive() {
            invalid.set(true);
        }
    });
    let refresh_watch = Handler(refresh.upcast(), Some(id));
    let mut content = labels(state);
    content.extend([
        state.controls.detail.clone(),
        state.controls.request.clone(),
        state.controls.overview.clone(),
    ]);
    let content_watches: Vec<_> = content
        .into_iter()
        .map(|label| {
            let seen = fired.clone();
            let invalid = republished.clone();
            let id = label.connect_label_notify(move |label| {
                if seen.get() && !label.text().is_empty() {
                    invalid.set(true);
                }
            });
            Handler(label.upcast(), Some(id))
        })
        .collect();
    let weak = Rc::downgrade(state);
    let lock = action(state, "Lock").downgrade();
    let window = fixture.window.downgrade();
    let seen = fired.clone();
    let cleared = immediate.clone();
    let id = state
        .controls
        .attachment_target
        .connect_selected_notify(move |choice| {
            let Some(state) = weak.upgrade() else {
                return;
            };
            if choice.selected() == 2 && state.syncing.get() && !seen.replace(true) {
                match retirement {
                    TargetRetirement::Lock => {
                        if let Some(lock) = lock.upgrade() {
                            lock.emit_clicked();
                        }
                    }
                    TargetRetirement::Close => {
                        if let Some(window) = window.upgrade() {
                            window.close();
                        }
                    }
                }
                let view = state.model.borrow().view();
                cleared.set(
                    !view.unlocked
                        && !view.has_request
                        && view.attachment_target.is_none()
                        && choice.selected() == 0
                        && !choice.is_sensitive()
                        && state.controls.detail.text().is_empty()
                        && state.controls.request.text().is_empty()
                        && state.controls.overview.text().is_empty()
                        && !state.controls.overview.is_visible()
                        && !has_rows(&state),
                );
            }
        });
    let hook = Handler(state.controls.attachment_target.clone().upcast(), Some(id));
    click(state, "Refresh request", deadline);
    assert!(fired.get() && immediate.get());
    assert!(!republished.get());
    assert_eq!(state.controls.attachment_target.selected(), 0);
    assert!(!state.controls.attachment_target.is_sensitive());
    assert!(!state.syncing.get());
    drop(hook);
    drop(target_watch);
    drop(sensitivity_watch);
    drop(refresh_watch);
    drop(content_watches);
    if matches!(retirement, TargetRetirement::Lock) {
        forced_refusal(state, "Refresh request", "ProfileLocked", deadline);
        click(state, "Unlock", deadline);
        assert_eq!(state.controls.attachment_target.selected(), 0);
        state.controls.rooms[0].emit_clicked();
        settled(state, deadline);
        pump_until(deadline, || has_rows(state));
        assert_eq!(state.controls.attachment_target.selected(), 1);
        assert!(!state.model.borrow().view().has_request);
    } else {
        assert!(state.model.borrow().view().closed);
        assert!(state.controls.service.text().is_empty());
        assert!(state.controls.overview.text().is_empty() && !state.controls.overview.is_visible());
        assert!(!fixture.window.is_visible());
        assert!(state.idle.borrow().is_none());
    }
}

fn scroll_external_controls(fixture: &Fixture, deadline: Instant) {
    let state = &fixture.state;
    let buttons = [
        "Receive notification",
        "Authorize navigation",
        "Execute navigation",
    ]
    .map(|name| action(state, name));
    // A newly wrapped status label can change the scroll extent after the first
    // paint. Keep the requested bottom position through layout, and observe the
    // actual viewport before the existing geometry assertions.
    pump_until(deadline, || {
        let adjustment = state.controls.sidebar_scroll.vadjustment();
        adjustment.set_value(adjustment.upper() - adjustment.page_size());
        let viewport = state
            .controls
            .sidebar_scroll
            .compute_bounds(&fixture.window)
            .unwrap();
        buttons.iter().all(|button| {
            button
                .compute_bounds(&fixture.window)
                .is_some_and(|bounds| {
                    bounds.y() >= viewport.y()
                        && bounds.y() + bounds.height() <= viewport.y() + viewport.height()
                })
        })
    });
}

#[allow(clippy::too_many_lines)] // One bounded external-navigation extension of the same GTK test.
fn external_navigation(fixture: &Fixture, deadline: Instant) {
    let state = &fixture.state;
    click(state, "Lock", deadline);
    after_paint(&fixture.window, deadline, || {
        state.controls.external_panel.set_expanded(true);
    });
    after_paint(&fixture.window, deadline, || {
        let adjustment = state.controls.sidebar_scroll.vadjustment();
        adjustment.set_value(adjustment.upper() - adjustment.page_size());
    });
    scroll_external_controls(fixture, deadline);
    assert!(fixture.window.width() <= 1280 && fixture.window.height() <= 960);
    inside(&fixture.window, &action(state, "Receive notification"));
    click(state, "Receive notification", deadline);
    let generic = "Pending simulated action; unlock and authorize before opening.";
    assert_eq!(state.controls.external.text(), generic);
    assert!(state.model.borrow().view().external_pending);
    assert!(!state.model.borrow().view().external_authorized);
    assert!(!state.model.borrow().view().selected);
    assert!(!state.model.borrow().view().inbox);
    assert!(!has_rows(state));
    after_paint(&fixture.window, deadline, || {
        let adjustment = state.controls.sidebar_scroll.vadjustment();
        adjustment.set_value(adjustment.upper() - adjustment.page_size());
    });
    scroll_external_controls(fixture, deadline);
    assert!(fixture.window.width() <= 1280 && fixture.window.height() <= 960);
    for name in [
        "Receive notification",
        "Authorize navigation",
        "Execute navigation",
    ] {
        inside(&fixture.window, &action(state, name));
    }
    inside(&fixture.window, &state.controls.external_receive);
    inside(&fixture.window, &state.controls.external_choice);
    inside(&fixture.window, &state.controls.close);
    forced_refusal(state, "Authorize navigation", "ProfileLocked", deadline);
    forced_refusal(state, "Execute navigation", "ProfileLocked", deadline);
    forced_refusal(state, "Receive notification", "ActiveSession", deadline);
    assert_eq!(state.controls.external.text(), generic);
    click(state, "Unlock", deadline);
    forced_refusal(
        state,
        "Execute navigation",
        "AuthorizationRequired",
        deadline,
    );
    click(state, "Authorize navigation", deadline);
    assert!(state.model.borrow().view().external_authorized);
    assert!(!state.model.borrow().view().inbox);
    click(state, "Lock", deadline);
    assert_eq!(state.controls.external.text(), generic);
    click(state, "Unlock", deadline);
    assert!(state.model.borrow().view().external_pending);
    assert!(!state.model.borrow().view().external_authorized);
    forced_refusal(
        state,
        "Execute navigation",
        "ReauthorizationRequired",
        deadline,
    );
    click(state, "Authorize navigation", deadline);
    click(state, "Execute navigation", deadline);
    assert!(state.model.borrow().view().inbox);
    assert!(!state.model.borrow().view().external_pending);
    assert_eq!(state.rows.n_items(), 0);
    assert!(
        state
            .controls
            .navigation
            .text()
            .contains("Synthetic inbox — empty")
    );
    assert!(state.controls.detail.text().is_empty());
    assert!(state.controls.request.text().is_empty());
    forced_refusal(state, "Execute navigation", "InvalidHandle", deadline);
    assert!(state.model.borrow().view().inbox);
    let inbox_epoch = state.model.borrow().view().timeline_epoch;
    for (index, code) in [
        (2, "DeepLinkRejected"),
        (3, "DeepLinkRejected"),
        (4, "DeepLinkRejected"),
        (5, "DeepLinkRejected"),
        (6, "EmbeddedNul"),
        (7, "InvalidUtf8"),
        (8, "LimitExceeded"),
    ] {
        receive_link(state, index, deadline);
        assert_eq!(state.controls.status.text(), format!("Refused: {code}"));
        let view = state.model.borrow().view();
        assert!(!view.external_pending && view.inbox);
        assert_eq!(view.timeline_epoch, inbox_epoch);
    }
    receive_link(state, 0, deadline);
    assert!(
        state.model.borrow().view().inbox,
        "receipt must not navigate"
    );
    assert_eq!(state.model.borrow().view().timeline_epoch, inbox_epoch);
    forced_refusal(state, "Receive notification", "ActiveSession", deadline);
    click(state, "Authorize navigation", deadline);
    click(state, "Execute navigation", deadline);
    pump_until(deadline, || has_rows(state));
    assert!(state.model.borrow().view().selected);
    assert!(!state.model.borrow().view().inbox);
    click(state, "Add document metadata", deadline);
    click(state, "Preview only", deadline);
    click(state, "Start request", deadline);
    let request = state.controls.request.text();
    let epoch = state.model.borrow().view().timeline_epoch;
    click(state, "Receive notification", deadline);
    click(state, "Authorize navigation", deadline);
    forced_refusal(state, "Execute navigation", "ActiveSession", deadline);
    let view = state.model.borrow().view();
    assert!(view.pending && view.external_pending && view.external_authorized && view.selected);
    assert_eq!(view.timeline_epoch, epoch);
    assert_eq!(state.controls.request.text(), request);
    click(state, "Cancel", deadline);
    click(state, "Execute navigation", deadline);
    assert!(state.model.borrow().view().inbox);
    assert!(state.controls.detail.text().is_empty() && state.controls.request.text().is_empty());
    assert!(!has_rows(state));
    open_room(state, deadline);
    click(state, "Preview only", deadline);
    receive_link(state, 1, deadline);
    assert!(state.model.borrow().view().selected);
    assert!(!state.model.borrow().view().external_authorized);

    // Lock synchronously inside external-label publication. Observe stale text
    // and sensitivity for the entire trace, including before the next dispatch.
    let fired = Rc::new(Cell::new(false));
    let republished = Rc::new(Cell::new(false));
    let immediate = Rc::new(Cell::new(false));
    let seen = fired.clone();
    let invalid = republished.clone();
    let id = state.controls.external.connect_label_notify(move |label| {
        if seen.get() && label.text().starts_with("Simulated action:") {
            invalid.set(true);
        }
    });
    let label_watch = Handler(state.controls.external.clone().upcast(), Some(id));
    let execute = action(state, "Execute navigation");
    let seen = fired.clone();
    let invalid = republished.clone();
    let id = execute.connect_sensitive_notify(move |button| {
        if seen.get() && button.is_sensitive() {
            invalid.set(true);
        }
    });
    let sensitivity_watch = Handler(execute.upcast(), Some(id));
    let rows: Vec<_> = labels(state)
        .into_iter()
        .map(|label| {
            let seen = fired.clone();
            let invalid = republished.clone();
            let id = label.connect_label_notify(move |label| {
                if seen.get() && !label.text().is_empty() {
                    invalid.set(true);
                }
            });
            Handler(label.upcast(), Some(id))
        })
        .collect();
    let seen = fired.clone();
    let cleared = immediate.clone();
    let weak = Rc::downgrade(state);
    let lock = action(state, "Lock").downgrade();
    let id = state.controls.external.connect_label_notify(move |label| {
        if label.text().ends_with(" / Authorized") && !seen.replace(true) {
            if let Some(lock) = lock.upgrade() {
                lock.emit_clicked();
            }
            if let Some(state) = weak.upgrade() {
                let view = state.model.borrow().view();
                cleared.set(
                    !view.unlocked
                        && view.external_pending
                        && !view.external_authorized
                        && state.controls.external.text().is_empty()
                        && !has_rows(&state)
                        && state.controls.detail.text().is_empty(),
                );
            }
        }
    });
    let lock_hook = Handler(state.controls.external.clone().upcast(), Some(id));
    click(state, "Authorize navigation", deadline);
    assert!(fired.get() && immediate.get());
    assert!(!republished.get());
    assert_eq!(state.controls.external.text(), generic);
    assert_eq!(state.rows.n_items(), 0);
    drop(lock_hook);
    drop(label_watch);
    drop(sensitivity_watch);
    drop(rows);
    click(state, "Unlock", deadline);
    forced_refusal(
        state,
        "Execute navigation",
        "ReauthorizationRequired",
        deadline,
    );
    click(state, "Authorize navigation", deadline);
    click(state, "Execute navigation", deadline);
    assert!(state.model.borrow().view().inbox);
    open_room(state, deadline);
    after_paint(&fixture.window, deadline, || {
        state.controls.external_panel.set_expanded(false);
        state.controls.sidebar_scroll.vadjustment().set_value(0.0);
    });
}

#[test]
#[ignore = "requires the explicitly opted-in owned headless GTK candidate harness"]
#[allow(clippy::too_many_lines)] // One GTK main-thread scenario and one original deadline.
fn actual_synthetic_candidate_widgets_and_lock() {
    assert_eq!(
        std::env::var("WOBBEGONG_RUN_GTK_RUST_CANDIDATE_TEST").as_deref(),
        Ok("1")
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    gtk::init().expect("opted-in harness display");
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.GtkRustCandidate.Test")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>)
        .expect("synthetic application registration");
    let (window, state) = build(&app, Model::new().expect("synthetic model"));
    let fixture = Fixture { window, state };
    let state = &fixture.state;
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    // GTK mapping precedes the compositor's configure/layout/paint response.
    // Observe an actual frame rather than inspecting provisional allocations.
    let clock = fixture.window.frame_clock().expect("mapped frame clock");
    let painted = Rc::new(Cell::new(false));
    let seen = painted.clone();
    let frame_handler = Handler(
        clock.clone().upcast(),
        Some(clock.connect_after_paint(move |_| seen.set(true))),
    );
    pump_until(deadline, || painted.get());
    drop(frame_handler);
    for name in [
        "Create profile",
        "Unlock",
        "Preview only",
        "Advance",
        "Cancel",
        "Retry",
        "Refresh request",
    ] {
        inside(&fixture.window, &action(state, name));
    }
    inside(&fixture.window, &state.controls.close);
    inside(&fixture.window, &state.controls.attachment_target);
    assert_eq!(state.controls.attachment_target.selected(), 0);
    assert!(!state.controls.attachment_target.is_sensitive());
    assert!(BANNER.contains("NOT ENCRYPTED"));
    let service = state.controls.service.text();
    assert_eq!(service.lines().count(), 5);
    click(state, "Refresh local status", deadline);
    assert_eq!(state.controls.service.text(), service);
    assert!(!state.model.borrow().view().profile_exists);
    assert!(state.controls.overview.text().is_empty() && !state.controls.overview.is_visible());
    click(state, "Check incompatible adapter (synthetic)", deadline);
    assert_eq!(state.controls.status.text(), "Refused: VersionMismatch");
    assert!(!state.model.borrow().view().profile_exists);
    click(state, "Create profile", deadline);
    forced_refusal(state, "Refresh request", "ProfileLocked", deadline);
    click(state, "Unlock", deadline);
    assert!(state.controls.status.text().contains("ApprovalRequired"));
    click(state, "Approve (simulated)", deadline);
    click(state, "Unlock", deadline);
    synthetic_calls(&fixture, deadline);
    assert_eq!(
        state.controls.rooms[0].label().as_deref(),
        Some("Synthetic general (5)")
    );
    assert_eq!(
        state.controls.rooms[1].label().as_deref(),
        Some("Synthetic accessibility (2)")
    );
    assert_eq!(
        state.controls.rooms[2].label().as_deref(),
        Some("Synthetic diagnostics (0)")
    );
    state.controls.rooms[0].emit_clicked();
    settled(state, deadline);
    pump_until(deadline, || has_rows(state));
    assert_eq!(state.rows.n_items(), 10_000);
    assert_eq!(state.controls.attachment_target.selected(), 1);
    assert!(state.controls.attachment_target.is_sensitive());
    assert_eq!(
        state.controls.navigation.text(),
        "Selected room: Synthetic general (5)"
    );
    assert!(state.row_binds.get() > 0 && state.row_binds.get() < 10_000);
    assert!(
        labels(state)
            .iter()
            .any(|label| label.text().starts_with("0:"))
    );
    // Ordinals are materialized; end-of-list text is still fetched only on bind.
    state
        .controls
        .list
        .scroll_to(9_999, gtk::ListScrollFlags::NONE, None);
    pump_until(deadline, || {
        labels(state)
            .iter()
            .any(|label| label.text().starts_with("9999:"))
    });
    state
        .controls
        .list
        .scroll_to(0, gtk::ListScrollFlags::NONE, None);
    pump_until(deadline, || {
        labels(state)
            .iter()
            .any(|label| label.text().starts_with("0:"))
    });
    click(state, "Mark read", deadline);
    assert_eq!(
        state.controls.navigation.text(),
        "Selected room: Synthetic general (0)"
    );
    assert_eq!(
        state.controls.rooms[0].label().as_deref(),
        Some("Synthetic general (0)")
    );
    assert!(has_rows(state));
    for index in 0..3 {
        state
            .controls
            .search
            .set_text(["status", "attachment", "retry"][index]);
        state.controls.search_button.emit_clicked();
        settled(state, deadline);
        assert_eq!(state.controls.detail.text().lines().count(), 20);
        assert!(has_rows(state), "same-room search must retain row text");
    }
    state.controls.template.set_selected(1);
    settled(state, deadline);
    click(state, "Add image metadata", deadline);
    click(state, "Add document metadata", deadline);
    click(state, "Preview only", deadline);
    assert!(state.controls.detail.text().contains("AccessibilityCheck"));
    assert!(
        state
            .controls
            .detail
            .text()
            .contains("2 metadata attachments")
    );
    assert!(has_rows(state));
    let preview = state.controls.detail.text();
    assert_eq!(
        preview.lines().skip(2).collect::<Vec<_>>(),
        [
            "synthetic-image-metadata.bin — Image, 32768 bytes, Queued",
            "synthetic-document-metadata.bin — Document, 65536 bytes, Queued",
            "Preview room: Synthetic general",
        ]
    );
    select_target(state, 1, deadline);
    select_target(state, 0, deadline);
    assert_eq!(state.controls.detail.text(), preview);
    click(state, "Start request", deadline);
    let queued = state.controls.request.text();
    assert!(queued.contains("Attachment(ImageMetadata)"));
    assert!(queued.contains("synthetic-image-metadata.bin — Image, 32768 bytes"));
    assert!(!queued.contains("synthetic-document"));
    refresh_unchanged(state, deadline);
    refresh_unchanged(state, deadline);
    assert!(!state.controls.attachment_target.is_sensitive());
    let revision = state.model.borrow().view().revision;
    // Force an insensitive selector change; refusal must restore exactly the
    // old image value without a second action from a deferred GTK notification.
    state.controls.attachment_target.set_selected(2);
    settled(state, deadline);
    assert_eq!(state.controls.status.text(), "Refused: ActiveSession");
    assert_eq!(state.controls.attachment_target.selected(), 1);
    assert_eq!(state.model.borrow().view().revision, revision + 1);
    assert_eq!(state.controls.request.text(), queued);
    click(state, "Advance", deadline);
    assert_ne!(state.controls.request.text(), queued);
    refresh_unchanged(state, deadline);
    assert!(has_rows(state));
    click(state, "Cancel", deadline);
    assert!(state.controls.request.text().contains("Cancelled"));
    refresh_unchanged(state, deadline);
    let revision = state.model.borrow().view().revision;
    state.controls.attachment_target.set_selected(0);
    settled(state, deadline);
    assert_eq!(
        state.controls.status.text(),
        "Refused: UnsupportedSyntheticValue"
    );
    assert_eq!(state.controls.attachment_target.selected(), 1);
    assert_eq!(state.model.borrow().view().revision, revision + 1);
    select_target(state, 1, deadline);
    click(state, "Clear metadata", deadline);
    assert_eq!(state.controls.attachment_target.selected(), 2);
    refresh_unchanged(state, deadline);
    assert!(
        state
            .controls
            .request
            .text()
            .contains("Attachment(ImageMetadata)")
    );
    state.controls.template.set_selected(2);
    settled(state, deadline);
    click(state, "Add document metadata", deadline);
    click(state, "Preview only", deadline);
    assert_eq!(
        state.controls.detail.text(),
        "Preview only: RetryPathCheck\n1 metadata attachments. Nothing sent.\nsynthetic-document-metadata.bin — Document, 65536 bytes, Queued\nPreview room: Synthetic general"
    );
    click(state, "Start retryable failure", deadline);
    assert!(
        state
            .controls
            .request
            .text()
            .contains("Attachment(DocumentMetadata)")
    );
    assert!(
        state
            .controls
            .request
            .text()
            .contains("synthetic-document-metadata.bin — Document, 65536 bytes")
    );
    refresh_unchanged(state, deadline);
    for _ in 0..4 {
        click(state, "Advance", deadline);
    }
    assert!(state.controls.request.text().contains("Failed"));
    refresh_unchanged(state, deadline);
    select_target(state, 0, deadline);
    click(state, "Retry", deadline);
    assert!(
        state
            .controls
            .request
            .text()
            .contains("Attachment(DocumentMetadata)")
    );
    assert_eq!(state.controls.attachment_target.selected(), 1);
    refresh_unchanged(state, deadline);
    for _ in 0..4 {
        click(state, "Advance", deadline);
    }
    assert!(state.controls.request.text().contains("Completed"));
    assert!(
        state
            .controls
            .request
            .text()
            .contains("synthetic-document-metadata.bin")
    );
    refresh_unchanged(state, deadline);
    assert!(has_rows(state));
    click(state, "Redacted diagnostics", deadline);
    assert!(!state.controls.detail.text().is_empty());
    assert!(state.controls.detail.text().len() <= core_api::MAX_DIAGNOSTICS_EXPORT_BYTES);
    for name in ["Storage denied", "Bandwidth denied", "Compute denied"] {
        click(state, name, deadline);
        assert!(state.controls.status.text().contains("MoratoriumActive"));
        assert_eq!(state.controls.detail.text(), "Moratorium: both");
    }
    external_navigation(&fixture, deadline);
    overview_publication_lock(&fixture, deadline);
    target_publication_retirement(&fixture, deadline, TargetRetirement::Lock);
    let old_epoch = state.model.borrow().view().timeline_epoch;
    // Observe every already-bound row through the whole reentrant publication,
    // not just a later blank final state that might conceal a stale flash.
    let fired = Rc::new(Cell::new(false));
    let republished = Rc::new(Cell::new(false));
    let immediate_clear = Rc::new(Cell::new(false));
    let row_handlers: Vec<_> = labels(state)
        .into_iter()
        .map(|label| {
            let fired = fired.clone();
            let republished = republished.clone();
            let id = label.connect_label_notify(move |label| {
                if fired.get() && !label.text().is_empty() {
                    republished.set(true);
                }
            });
            Handler(label.upcast(), Some(id))
        })
        .collect();
    let weak = Rc::downgrade(state);
    let lock = action(state, "Lock").downgrade();
    let seen = fired.clone();
    let cleared = immediate_clear.clone();
    let id = state.controls.status.connect_label_notify(move |label| {
        if label.text() == "Local synthetic preview ready." && !seen.replace(true) {
            if let Some(lock) = lock.upgrade() {
                lock.emit_clicked();
            }
            if let Some(state) = weak.upgrade() {
                let unlocked = state.model.borrow().view().unlocked;
                cleared
                    .set(!unlocked && state.controls.detail.text().is_empty() && !has_rows(&state));
            }
        }
    });
    let lock_handler = Handler(state.controls.status.clone().upcast(), Some(id));
    click(state, "Preview only", deadline);
    assert!(fired.get() && immediate_clear.get());
    assert!(!republished.get());
    assert!(!state.model.borrow().view().selected);
    assert!(state.model.borrow().row(old_epoch, 0).is_none());
    assert_eq!(state.rows.n_items(), 0);
    assert!(state.controls.detail.text().is_empty());
    assert!(state.controls.request.text().is_empty());
    drop(lock_handler);
    drop(row_handlers);
    click(state, "Unlock", deadline);
    state.controls.rooms[1].emit_clicked();
    settled(state, deadline);
    pump_until(deadline, || has_rows(state));
    assert_ne!(state.model.borrow().view().timeline_epoch, old_epoch);
    receive_link(state, 1, deadline);
    click(state, "Authorize navigation", deadline);
    assert!(state.controls.external.text().ends_with(" / Authorized"));
    assert!(state.model.borrow().view().external_pending);
    let closed = Rc::new(Cell::new(false));
    let overview_republished = Rc::new(Cell::new(false));
    let seen = closed.clone();
    let invalid = overview_republished.clone();
    let id = state.controls.overview.connect_label_notify(move |label| {
        if seen.get() && !label.text().is_empty() {
            invalid.set(true);
        }
    });
    let overview_watch = Handler(state.controls.overview.clone().upcast(), Some(id));
    let seen = closed.clone();
    let weak = fixture.window.downgrade();
    let id = state.controls.status.connect_label_notify(move |label| {
        if label.text() == "Local synthetic preview ready."
            && !seen.replace(true)
            && let Some(window) = weak.upgrade()
        {
            window.close();
        }
    });
    let close_handler = Handler(state.controls.status.clone().upcast(), Some(id));
    click(state, "Preview only", deadline);
    assert!(closed.get() && state.model.borrow().view().closed);
    assert!(state.controls.detail.text().is_empty() && !has_rows(state));
    assert!(state.controls.external.text().is_empty());
    assert!(state.controls.navigation.text().is_empty());
    assert!(state.controls.service.text().is_empty());
    assert!(state.controls.overview.text().is_empty() && !state.controls.overview.is_visible());
    assert!(!overview_republished.get());
    assert!(!state.model.borrow().view().external_pending);
    assert!(!action(state, "Execute navigation").is_sensitive());
    assert!(!fixture.window.is_visible());
    assert!(state.idle.borrow().is_none());
    drop(close_handler);
    drop(overview_watch);
    let weak_window = fixture.window.downgrade();
    let weak_state = Rc::downgrade(state);
    drop(fixture);
    pump_until(deadline, || {
        weak_window.upgrade().is_none() && weak_state.upgrade().is_none()
    });
    // Preserve the original status-notify Close above. A separate sequential
    // window exercises target-notify Close under the SAME original deadline.
    let (window, state) = build(&app, Model::new().expect("second synthetic model"));
    let fixture = Fixture { window, state };
    let state = &fixture.state;
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    after_paint(&fixture.window, deadline, || {});
    click(state, "Create profile", deadline);
    click(state, "Approve (simulated)", deadline);
    click(state, "Unlock", deadline);
    state.controls.rooms[0].emit_clicked();
    settled(state, deadline);
    pump_until(deadline, || has_rows(state));
    click(state, "Start synthetic call", deadline);
    click(state, "Show test-pattern preview", deadline);
    assert!(state.preview_source.borrow().is_some());
    target_publication_retirement(&fixture, deadline, TargetRetirement::Close);
    assert!(state.preview_source.borrow().is_none());
    assert!(!state.controls.call_preview.is_visible());
    assert!(state.controls.call_status.text().is_empty());
    let weak_window = fixture.window.downgrade();
    let weak_state = Rc::downgrade(state);
    drop(fixture);
    pump_until(deadline, || {
        weak_window.upgrade().is_none() && weak_state.upgrade().is_none()
    });
}

#[test]
#[ignore = "requires owned GTK display and isolated mock portal bus"]
fn actual_portal_widgets_and_retirement() {
    assert_eq!(
        std::env::var("WOBBEGONG_RUN_GTK_RUST_CANDIDATE_TEST").as_deref(),
        Ok("1")
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    gtk::init().unwrap();
    let address = std::env::var("WBG_PORTAL_TEST_BUS").unwrap();
    let context = glib::MainContext::default();
    let portal = context.block_on(crate::portal_protocol::tests::Fixture::native(&address));
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.GtkRustCandidate.PortalTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let (window, state) = build(&app, Model::new().unwrap());
    let fixture = Fixture { window, state };
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    after_paint(&fixture.window, deadline, || {});
    let state = &fixture.state;
    for name in [
        "Create profile",
        "Approve (simulated)",
        "Unlock",
        "Start synthetic call",
    ] {
        click(state, name, deadline);
    }
    let controller = state.portal.borrow().clone().unwrap();
    let (start, stop, label) = controller.test_controls();
    assert!(start.is_sensitive());
    start.emit_clicked();
    pump_until(deadline, || label.text().starts_with("Source selected."));
    assert_eq!(controller.test_parent(), portal.selected_parent());
    assert!(!start.is_sensitive());
    assert!(stop.is_sensitive());
    portal.revoke_selected();
    pump_until(deadline, || controller.test_terminal());
    assert!(controller.test_parent().is_none());
    start.emit_clicked();
    pump_until(deadline, || label.text().starts_with("Source selected."));
    click(state, "Lock", deadline);
    assert!(!label.text().starts_with("Source selected."));
    pump_until(deadline, || controller.test_terminal());
    assert!(!start.is_sensitive());
    click(state, "Unlock", deadline);
    click(state, "Start synthetic call", deadline);
    portal.hold_start();
    start.emit_clicked();
    pump_until(deadline, || portal.start_waiting());
    assert!(stop.is_sensitive());
    stop.emit_clicked();
    pump_until(deadline, || controller.test_terminal());
    portal.allow_start();
    start.emit_clicked();
    pump_until(deadline, || label.text().starts_with("Source selected."));
    fixture.window.set_visible(false);
    assert!(!label.text().starts_with("Source selected."));
    pump_until(deadline, || controller.test_terminal());
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    let once = Rc::new(Cell::new(false));
    let seen = once.clone();
    let weak = Rc::downgrade(state);
    let handler = label.connect_notify_local(Some("label"), move |label, _| {
        if label.text().starts_with("Source selected.")
            && !seen.replace(true)
            && let Some(state) = weak.upgrade()
        {
            state.act(Action::Lock);
        }
    });
    start.emit_clicked();
    pump_until(deadline, || once.get());
    pump_until(deadline, || controller.test_terminal());
    assert!(!label.text().starts_with("Source selected."));
    assert!(!start.is_sensitive());
    label.disconnect(handler);
    fixture.state.close();
    fixture.window.destroy();
    context.block_on(portal.shutdown());
}

#[test]
#[ignore = "requires explicitly owned real portal, PipeWire, compositor and synthetic output"]
fn actual_desktop_portal_selection_retirement() {
    assert_eq!(std::env::var("WBG_RUN_REAL_PORTAL").as_deref(), Ok("1"));
    let deadline = Instant::now() + Duration::from_secs(30);
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.GtkRustCandidate.RealPortalTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let (window, state) = build(&app, Model::new().unwrap());
    let fixture = Fixture { window, state };
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    after_paint(&fixture.window, deadline, || {});
    let state = &fixture.state;
    for name in [
        "Create profile",
        "Approve (simulated)",
        "Unlock",
        "Start synthetic call",
    ] {
        click(state, name, deadline);
    }
    let controller = state.portal.borrow().clone().unwrap();
    let (start, stop, label) = controller.test_controls();
    for retirement in ["release", "lock"] {
        assert!(start.is_sensitive());
        start.emit_clicked();
        pump_until(deadline, || {
            assert!(
                !label.text().starts_with("Source selection unavailable"),
                "real portal selection refused"
            );
            label.text().starts_with("Source selected.")
        });
        pump_until(deadline, || controller.test_preview().paintable().is_some());
        assert!(controller.test_parent().unwrap().starts_with("wayland:"));
        assert!(!start.is_sensitive() && stop.is_sensitive());
        if retirement == "release" {
            stop.emit_clicked();
        } else {
            click(state, "Lock", deadline);
        }
        assert!(controller.test_preview().paintable().is_none());
        assert!(!label.text().starts_with("Source selected."));
        pump_until(deadline, || controller.test_terminal());
        assert!(controller.test_parent().is_none());
    }
    assert!(!start.is_sensitive());
    click(state, "Unlock", deadline);
    click(state, "Start synthetic call", deadline);
    let decision = std::env::var("WBG_REAL_PORTAL_DECISION_FILE").unwrap();
    std::fs::write(decision, "decline").unwrap();
    start.emit_clicked();
    pump_until(deadline, || {
        assert!(controller.test_preview().paintable().is_none());
        assert!(!label.text().starts_with("Source selected."));
        label.text().starts_with("Source selection unavailable") && controller.test_terminal()
    });
    assert!(controller.test_parent().is_none());
    assert!(start.is_sensitive());
    fixture.state.close();
    fixture.window.destroy();
}

#[test]
#[ignore = "requires owned real portal services and controlled pending chooser/service loss"]
fn actual_desktop_portal_pending_and_service_loss() {
    assert_eq!(std::env::var("WBG_RUN_REAL_PORTAL").as_deref(), Ok("1"));
    let deadline = Instant::now() + Duration::from_secs(30);
    let decision =
        std::path::PathBuf::from(std::env::var("WBG_REAL_PORTAL_DECISION_FILE").unwrap());
    let marker = |name: &str| decision.with_file_name(name);
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.GtkRustCandidate.RealPortalLossTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let (window, state) = build(&app, Model::new().unwrap());
    let fixture = Fixture { window, state };
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    after_paint(&fixture.window, deadline, || {});
    let state = &fixture.state;
    for name in [
        "Create profile",
        "Approve (simulated)",
        "Unlock",
        "Start synthetic call",
    ] {
        click(state, name, deadline);
    }
    let controller = state.portal.borrow().clone().unwrap();
    let (start, stop, label) = controller.test_controls();
    std::fs::write(&decision, "hold").unwrap();
    start.emit_clicked();
    pump_until(deadline, || marker("chooser-started").exists());
    assert!(stop.is_sensitive());
    stop.emit_clicked();
    pump_until(deadline, || controller.test_terminal());
    assert!(controller.test_parent().is_none());
    let revived = Rc::new(Cell::new(false));
    let seen = revived.clone();
    let handler = label.connect_label_notify(move |label| {
        if label.text().starts_with("Source selected.") {
            seen.set(true);
        }
    });
    std::fs::write(marker("chooser-release"), "release").unwrap();
    pump_until(deadline, || marker("chooser-finished").exists());
    std::fs::write(marker("pending-cleanup-check"), "check").unwrap();
    pump_until(deadline, || marker("pending-cleanup-confirmed").exists());
    assert!(!revived.get());
    assert!(!label.text().starts_with("Source selected."));
    label.disconnect(handler);
    std::fs::write(&decision, "approve").unwrap();
    assert!(start.is_sensitive());
    start.emit_clicked();
    pump_until(deadline, || {
        assert!(!label.text().starts_with("Source selection unavailable"));
        label.text().starts_with("Source selected.")
    });
    assert!(controller.test_parent().is_some());
    std::fs::write(marker("revoke-service"), "revoke").unwrap();
    pump_until(deadline, || {
        controller.test_terminal() && marker("service-terminal").exists()
    });
    assert!(controller.test_parent().is_none());
    assert!(!label.text().starts_with("Source selected."));
    fixture.state.close();
    fixture.window.destroy();
}

#[test]
#[ignore = "requires owned real portal services and GTK preview callback retirement"]
fn actual_preview_notification_retirement() {
    assert_eq!(std::env::var("WBG_RUN_REAL_PORTAL").as_deref(), Ok("1"));
    let deadline = Instant::now() + Duration::from_secs(30);
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.GtkRustCandidate.PreviewCallbackTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    for cut in ["release", "lock", "unmap"] {
        let (window, state) = build(&app, Model::new().unwrap());
        let fixture = Fixture { window, state };
        fixture.window.present();
        pump_until(deadline, || fixture.window.is_mapped());
        after_paint(&fixture.window, deadline, || {});
        for name in [
            "Create profile",
            "Approve (simulated)",
            "Unlock",
            "Start synthetic call",
        ] {
            click(&fixture.state, name, deadline);
        }
        let controller = fixture.state.portal.borrow().clone().unwrap();
        let (start, _, _) = controller.test_controls();
        let preview = controller.test_preview();
        let seen = Rc::new(Cell::new(false));
        let observed = seen.clone();
        let weak_state = Rc::downgrade(&fixture.state);
        let weak_controller = Rc::downgrade(&controller);
        let window = fixture.window.downgrade();
        let handler = preview.connect_notify_local(Some("paintable"), move |picture, _| {
            if picture.paintable().is_some() && !observed.replace(true) {
                match cut {
                    "release" => weak_controller.upgrade().unwrap().cancel(),
                    "lock" => weak_state.upgrade().unwrap().act(Action::Lock),
                    "unmap" => window.upgrade().unwrap().set_visible(false),
                    _ => unreachable!(),
                }
                assert!(picture.paintable().is_none());
            }
        });
        start.emit_clicked();
        pump_until(deadline, || seen.get() && controller.test_terminal());
        assert!(preview.paintable().is_none());
        assert!(controller.test_parent().is_none());
        for _ in 0..10 {
            controller.refresh();
            assert!(preview.paintable().is_none());
            assert!(controller.test_terminal());
        }
        preview.disconnect(handler);
        fixture.state.close();
        fixture.window.destroy();
    }
}

#[path = "ui_diagnostics_tests.rs"]
mod diagnostics;

#[path = "ui_native_external_tests.rs"]
mod native_external;

#[path = "ui_notification_tests.rs"]
mod notification;

#[path = "ui_startup_tests.rs"]
mod startup;

#[test]
#[ignore = "requires the explicitly opted-in owned headless GTK candidate harness"]
fn actual_focus_continuity_and_retirement() {
    assert_eq!(
        std::env::var("WOBBEGONG_RUN_GTK_RUST_CANDIDATE_TEST").as_deref(),
        Ok("1")
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.GtkRustCandidate.FocusTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let (window, state) = build(&app, Model::new().unwrap());
    let fixture = Fixture { window, state };
    let state = &fixture.state;
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    after_paint(&fixture.window, deadline, || {});
    for step in [
        Action::Create,
        Action::Approve,
        Action::Unlock,
        Action::SelectRoom(0),
        Action::StartAttachment(true),
    ] {
        state.act(step);
        settled(state, deadline);
    }
    let advance = action(state, "Advance");
    assert!(advance.grab_focus());
    assert!(advance.is_focus());
    advance.emit_clicked();
    assert!(state.focus_return.borrow().is_some());
    settled(state, deadline);
    assert!(
        advance.is_focus(),
        "same-context update restores keyboard focus"
    );
    advance.emit_clicked();
    assert!(state.controls.close.grab_focus());
    settled(state, deadline);
    assert!(state.controls.close.is_focus(), "intervening focus wins");
    assert!(!advance.is_focus());
    assert!(advance.grab_focus());
    advance.emit_clicked();
    state.act(Action::Lock);
    settled(state, deadline);
    assert!(!advance.is_sensitive());
    assert!(!advance.is_focus());
    assert!(state.focus_return.borrow().is_none());
    for step in [
        Action::Unlock,
        Action::SelectRoom(0),
        Action::StartAttachment(true),
    ] {
        state.act(step);
        settled(state, deadline);
    }
    assert!(advance.grab_focus());
    let armed = Rc::new(Cell::new(true));
    let weak = Rc::downgrade(state);
    let observed = advance.downgrade();
    let handler = fixture.window.connect_focus_widget_notify(move |_| {
        if observed.upgrade().is_some_and(|button| button.is_focus()) && armed.replace(false) {
            weak.upgrade().unwrap().act(Action::Lock);
        }
    });
    advance.emit_clicked();
    settled(state, deadline);
    fixture.window.disconnect(handler);
    assert!(!state.model.borrow().view().unlocked);
    assert!(!advance.is_sensitive());
    assert!(!advance.is_focus());
    assert!(state.focus_return.borrow().is_none());
    state.close();
    assert!(state.focus_return.borrow().is_none());
}

#[test]
#[ignore = "requires the explicitly opted-in owned headless GTK candidate harness"]
fn actual_search_input_retirement() {
    assert_eq!(
        std::env::var("WOBBEGONG_RUN_GTK_RUST_CANDIDATE_TEST").as_deref(),
        Ok("1")
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.GtkRustCandidate.SearchInputTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let (window, state) = build(&app, Model::new().unwrap());
    let fixture = Fixture { window, state };
    let state = &fixture.state;
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    for step in [
        Action::Create,
        Action::Approve,
        Action::Unlock,
        Action::SelectRoom(0),
    ] {
        state.act(step);
        settled(state, deadline);
    }
    for query in ["status", "attachment", "retry"] {
        state.controls.search.set_text(query);
        state.controls.search_button.emit_clicked();
        settled(state, deadline);
        assert_eq!(state.controls.detail.text().lines().count(), 20);
        assert_eq!(state.controls.search.text(), query);
    }
    let previous_results = state.controls.detail.text();
    for query in ["", "مرحبا", "日本語", "<b>status</b>"] {
        state.controls.search.set_text(query);
        state.controls.search_button.emit_clicked();
        settled(state, deadline);
        assert!(
            state
                .controls
                .status
                .text()
                .contains("UnsupportedSyntheticValue")
        );
        assert_eq!(state.controls.detail.text(), previous_results);
    }
    state.controls.search.set_text(&"界".repeat(129));
    assert_eq!(state.controls.search.text().chars().count(), 128);
    state.act(Action::SelectRoom(1));
    settled(state, deadline);
    assert_eq!(state.controls.search.text(), "status");
    state.controls.search.set_text("日本語");
    state.act(Action::Lock);
    assert!(state.controls.search.text().is_empty());
    settled(state, deadline);
    assert!(state.controls.search.text().is_empty());
    assert!(!state.controls.search.is_sensitive());
    state.act(Action::Unlock);
    settled(state, deadline);
    let weak = Rc::downgrade(state);
    let handler = state.controls.search.connect_changed(move |entry| {
        if entry.text() == "status" {
            weak.upgrade().unwrap().act(Action::Lock);
        }
    });
    state.act(Action::SelectRoom(0));
    settled(state, deadline);
    state.controls.search.disconnect(handler);
    assert!(!state.model.borrow().view().unlocked);
    assert!(state.controls.search.text().is_empty());
    state.close();
    assert!(state.controls.search.text().is_empty());
}

#[test]
#[ignore = "requires the explicitly opted-in owned headless GTK candidate harness"]
fn actual_collapsed_expander_forward_focus() {
    assert_eq!(
        std::env::var("WOBBEGONG_RUN_GTK_RUST_CANDIDATE_TEST").as_deref(),
        Ok("1")
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.GtkRustCandidate.ForwardFocusTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let (window, state) = build(&app, Model::new().unwrap());
    let fixture = Fixture { window, state };
    let state = &fixture.state;
    fixture.window.present();
    pump_until(deadline, || fixture.window.is_mapped());
    after_paint(&fixture.window, deadline, || {});
    for step in [
        Action::Create,
        Action::Approve,
        Action::Unlock,
        Action::SelectRoom(0),
        Action::Search(1),
    ] {
        state.act(step);
        settled(state, deadline);
    }
    assert!(!state.controls.overview_panel.is_expanded());
    assert!(!state.controls.call_panel.is_expanded());
    assert!(state.controls.overview_panel.grab_focus());
    after_paint(&fixture.window, deadline, || {});
    let before = gtk::prelude::GtkWindowExt::focus(&fixture.window).unwrap();
    assert!(
        before == state.controls.overview_panel
            || before.is_ancestor(&state.controls.overview_panel)
    );
    assert!(fixture.window.child_focus(gtk::DirectionType::TabForward));
    after_paint(&fixture.window, deadline, || {});
    let after = gtk::prelude::GtkWindowExt::focus(&fixture.window).unwrap();
    assert!(after != before, "forward Tab must leave collapsed overview");
    assert!(after == state.controls.call_panel || after.is_ancestor(&state.controls.call_panel));
    assert!(fixture.window.child_focus(gtk::DirectionType::TabBackward));
    let returned = gtk::prelude::GtkWindowExt::focus(&fixture.window).unwrap();
    assert_eq!(returned, state.controls.overview_panel);
    state.controls.overview_panel.set_expanded(true);
    after_paint(&fixture.window, deadline, || {});
    assert!(state.controls.overview.can_focus());
    assert!(fixture.window.child_focus(gtk::DirectionType::TabForward));
    let expanded = gtk::prelude::GtkWindowExt::focus(&fixture.window).unwrap();
    assert!(expanded == state.controls.overview || expanded.is_ancestor(&state.controls.overview));
    state.controls.overview_panel.set_expanded(false);
    assert!(!state.controls.overview.can_focus());
    state.act(Action::Lock);
    settled(state, deadline);
    assert!(state.controls.overview.text().is_empty());
    state.close();
}
