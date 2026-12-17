//! Fixed own-build GTK profile fixture, not a display or native admission path.
#![forbid(unsafe_code)]

use gtk::{gdk, glib, prelude::*};
use session::{GuiPeerProgressV1, LinuxGuiPeerV1, StoragePoolV1};
use std::{
    cell::{Cell, RefCell},
    fs::OpenOptions,
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path},
    process,
    rc::Rc,
    thread,
    time::{Duration, Instant},
};
use wobbegong_secure_client_gtk_control::{
    GtkProfileSurfaceV1, GtkSurfaceMappingV1, open_trusted_desktop_wayland_v1,
};

const TIMEOUT: Duration = Duration::from_secs(20);
#[path = "gtk-profile-compose.rs"]
mod compose_widgets;
use compose_widgets::ComposeWidgets;
#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
#[path = "gtk-profile-contact.rs"]
mod contact_campaign;
#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
#[path = "gtk-profile-send.rs"]
mod send_campaign;
const CONNECTED: &str = "Encrypted channel connected. Refresh profiles to begin.";
const LISTED: &str = "Profiles refreshed. Select a profile to keep it locked.";
const CLOSED: &str = "Connection closed. Private actions unavailable.";
const DETACHED: &str = "Detached. Full cleanup not acknowledged.";
const SELECT_LABELS: [&str; 4] = [
    "Select profile 1",
    "Select profile 2",
    "Select profile 3",
    "Select profile 4",
];
const WATCHING_LABELS: [&str; 2] = [
    "Profile 1 selected. Lifecycle observation installed. Private actions unavailable.",
    "Profile 2 selected. Lifecycle observation installed. Private actions unavailable.",
];
const OBSERVATION_MARKERS: [&str; 2] = ["profile-observed-1", "profile-observed-2"];

struct Widgets {
    window: gtk::Window,
    status: gtk::Label,
    refresh: gtk::Button,
    select: [gtk::Button; 4],
    unlock: gtk::Button,
    lock: gtk::Button,
    detach: gtk::Button,
    close: gtk::Button,
    content: ContentWidgets,
}
struct ContentWidgets {
    status: gtk::Label,
    browse: gtk::Button,
    next_catalogue: gtk::Button,
    conversations: [gtk::Button; 4],
    messages: [gtk::Label; 4],
    next_messages: gtk::Button,
    back_messages: gtk::Button,
    compose: ComposeWidgets,
    send: gtk::Button,
    clear: gtk::Button,
    journal: gtk::Button,
    previous_journal: gtk::Button,
    next_journal: gtk::Button,
    abandon: gtk::Button,
    contact: ContactWidgets,
}
struct ContactWidgets {
    import: gtk::Button,
    invite: gtk::Button,
    history: gtk::Button,
    compare: gtk::Button,
    confirm: gtk::Button,
    open: gtk::Button,
}
impl ContactWidgets {
    fn find(cursor: &mut Option<gtk::Widget>) -> Result<Self, ()> {
        let layout = next_widget(cursor)?
            .downcast::<gtk::Box>()
            .map_err(|_| ())?;
        let mut buttons = layout.first_child();
        let value = Self {
            import: next_button(&mut buttons, "Import contact")?,
            invite: next_button(&mut buttons, "Choose invitation file")?,
            history: next_button(&mut buttons, "Choose signed history file")?,
            compare: next_button(&mut buttons, "Request contact comparison")?,
            confirm: next_button(&mut buttons, "Continue to comparison prompt")?,
            open: next_button(&mut buttons, "Open conversation")?,
        };
        if buttons.is_some() {
            return Err(());
        }
        Ok(value)
    }
    fn private_actions_disabled(&self) -> bool {
        [
            &self.invite,
            &self.history,
            &self.compare,
            &self.confirm,
            &self.open,
        ]
        .into_iter()
        .all(|button| !button.is_sensitive())
    }
    fn disabled(&self) -> bool {
        !self.import.is_sensitive() && self.private_actions_disabled()
    }
    fn emit_disabled(&self) -> Result<(), ()> {
        if !self.disabled() {
            return Err(());
        }
        // A programmatic GTK signal can run on an insensitive button. The
        // ordinary model must still reject every contact action before unlock.
        for button in [
            &self.import,
            &self.invite,
            &self.history,
            &self.compare,
            &self.confirm,
            &self.open,
        ] {
            button.emit_clicked();
            if !self.disabled() {
                return Err(());
            }
        }
        Ok(())
    }
}
impl ContentWidgets {
    fn empty(&self) -> bool {
        self.conversations.iter().all(|button| {
            button.label().is_some_and(|text| text.is_empty()) && !button.is_sensitive()
        }) && self.messages.iter().all(|label| label.label().is_empty())
            && !self.next_catalogue.is_sensitive()
            && !self.next_messages.is_sensitive()
            && !self.back_messages.is_sensitive()
            && self.compose.empty()
            && !self.send.is_sensitive()
            && !self.clear.is_sensitive()
            && !self.previous_journal.is_sensitive()
            && !self.next_journal.is_sensitive()
            && !self.abandon.is_sensitive()
            && self.contact.private_actions_disabled()
    }
}
impl Widgets {
    fn selections(&self, expected: [bool; 4]) -> bool {
        self.select
            .iter()
            .zip(expected)
            .all(|(button, sensitive)| button.is_sensitive() == sensitive)
    }
}

fn pump_until(deadline: Instant, mut check: impl FnMut() -> Result<bool, ()>) -> Result<(), ()> {
    let context = glib::MainContext::default();
    loop {
        if Instant::now() >= deadline {
            return Err(());
        }
        let ready = check()?;
        if Instant::now() >= deadline {
            return Err(());
        }
        if ready {
            return Ok(());
        }
        // Inspect after each dispatch, before a later timer could hide a stale
        // label/sensitivity result. This is cooperative, not GTK preemption.
        // Pending dispatch already makes bounded progress. Only back off when
        // the context is idle; always inspect again before another dispatch.
        if !context.iteration(false) {
            thread::sleep(Duration::from_millis(1));
        }
    }
}

fn socket_path() -> Result<&'static str, ()> {
    let socket = option_env!("WOBBEGONG_TEST_WAYLAND_SOCKET").ok_or(())?;
    let path = Path::new(socket);
    if !path.is_absolute()
        || path.as_os_str().len() > 107
        || path.file_name().is_none_or(|name| name != "wayland-0")
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return Err(());
    }
    Ok(socket)
}

fn fixture_case() -> Result<&'static str, ()> {
    match option_env!("WOBBEGONG_TEST_GTK_PROFILE_CASE").unwrap_or("normal") {
        case @ ("normal"
        | "display-close"
        | "reentrant-display-close"
        | "sensitive-display-close"
        | "poll-display-mismatch"
        | "poll-reentrant-display-close"
        | "poll-reentrant-storage-loss"
        | "source-lock"
        | "close-button"
        | "close-window"
        | "close-busy"
        | "detach"
        | "detach-empty"
        | "detach-expired"
        | "detach-source-lock"
        | "joined-unlock") => Ok(case),
        _ => Err(()),
    }
}

fn next_widget(cursor: &mut Option<gtk::Widget>) -> Result<gtk::Widget, ()> {
    let widget = cursor.take().ok_or(())?;
    *cursor = widget.next_sibling();
    Ok(widget)
}

fn next_button(cursor: &mut Option<gtk::Widget>, label: &str) -> Result<gtk::Button, ()> {
    let button = next_widget(cursor)?
        .downcast::<gtk::Button>()
        .map_err(|_| ())?;
    if button.label().as_deref() != Some(label) {
        return Err(());
    }
    Ok(button)
}

fn find_content(
    cursor: &mut Option<gtk::Widget>,
    phase: &impl Fn(&'static str) -> Result<(), ()>,
) -> Result<ContentWidgets, ()> {
    phase("gtk-join-content-root")?;
    let content = next_widget(cursor)?
        .downcast::<gtk::Box>()
        .map_err(|_| ())?;
    let mut rows = content.first_child();
    phase("gtk-join-content-status")?;
    let content_status = next_widget(&mut rows)?
        .downcast::<gtk::Label>()
        .map_err(|_| ())?;
    phase("gtk-join-content-navigation")?;
    let browse = next_button(&mut rows, "Browse conversations")?;
    let next_catalogue = next_button(&mut rows, "Next conversations")?;
    phase("gtk-join-content-conversations")?;
    let conversations = [
        next_button(&mut rows, "")?,
        next_button(&mut rows, "")?,
        next_button(&mut rows, "")?,
        next_button(&mut rows, "")?,
    ];
    phase("gtk-join-content-messages")?;
    let mut next_label = || {
        let label = next_widget(&mut rows)?
            .downcast::<gtk::Label>()
            .map_err(|_| ())?;
        if !label.label().is_empty()
            || label.uses_markup()
            || label.is_selectable()
            || label.wrap_mode() != gtk::pango::WrapMode::WordChar
        {
            return Err(());
        }
        Ok(label)
    };
    let messages = [next_label()?, next_label()?, next_label()?, next_label()?];
    phase("gtk-join-content-next-messages")?;
    let content = ContentWidgets {
        status: content_status,
        browse,
        next_catalogue,
        conversations,
        messages,
        next_messages: next_button(&mut rows, "Next messages")?,
        back_messages: next_button(&mut rows, "Back to messages")?,
        compose: {
            phase("gtk-join-content-compose")?;
            ComposeWidgets::find(&mut rows)?
        },
        send: {
            phase("gtk-join-content-send")?;
            next_button(&mut rows, "Send previewed message")?
        },
        clear: next_button(&mut rows, "Clear content")?,
        journal: next_button(&mut rows, "Contact verification history")?,
        previous_journal: next_button(&mut rows, "Previous history rows")?,
        next_journal: next_button(&mut rows, "Next history rows")?,
        abandon: next_button(&mut rows, "Continue to authentication")?,
        contact: {
            phase("gtk-join-content-contact")?;
            ContactWidgets::find(&mut rows)?
        },
    };
    phase("gtk-join-content-tail")?;
    if rows.is_some() {
        return Err(());
    }
    Ok(content)
}

fn find_widgets() -> Result<Widgets, ()> {
    find_widgets_with_phase(|_| Ok(()))
}

fn find_widgets_with_phase(phase: impl Fn(&'static str) -> Result<(), ()>) -> Result<Widgets, ()> {
    phase("gtk-join-widgets-window")?;
    let mut windows = gtk::Window::list_toplevels().into_iter();
    let window = windows
        .next()
        .ok_or(())?
        .downcast::<gtk::Window>()
        .map_err(|_| ())?;
    if windows.next().is_some()
        || window.title().as_deref() != Some("Wobbegong — encrypted profiles")
    {
        return Err(());
    }
    phase("gtk-join-widgets-layout")?;
    let scroll = window
        .child()
        .ok_or(())?
        .downcast::<gtk::ScrolledWindow>()
        .map_err(|_| ())?;
    let layout = scroll.child().ok_or(())?;
    // ScrolledWindow may insert its fixed GtkViewport around a non-scrollable box.
    let layout = if let Some(viewport) = layout.downcast_ref::<gtk::Viewport>() {
        viewport.child().ok_or(())?
    } else {
        layout
    };
    let mut cursor = layout.first_child();
    if next_widget(&mut cursor)?
        .downcast_ref::<gtk::Label>()
        .is_none()
    {
        return Err(());
    }
    let status = next_widget(&mut cursor)?
        .downcast::<gtk::Label>()
        .map_err(|_| ())?;
    let refresh = next_button(&mut cursor, "Refresh profiles")?;
    let select = [
        next_button(&mut cursor, SELECT_LABELS[0])?,
        next_button(&mut cursor, SELECT_LABELS[1])?,
        next_button(&mut cursor, SELECT_LABELS[2])?,
        next_button(&mut cursor, SELECT_LABELS[3])?,
    ];
    let unlock = next_button(&mut cursor, "Unlock selected profile")?;
    let lock = next_button(&mut cursor, "Lock selected profile")?;
    let detach = next_button(&mut cursor, "Detach and close")?;
    let close = next_button(&mut cursor, "Close")?;
    phase("gtk-join-widgets-content")?;
    let content = find_content(&mut cursor, &phase)?;
    phase("gtk-join-widgets-content-ready")?;
    if cursor.is_some() {
        return Err(());
    }
    let widgets = Widgets {
        window,
        status,
        refresh,
        select,
        unlock,
        lock,
        detach,
        close,
        content,
    };
    phase("gtk-join-widgets-disabled")?;
    if !widgets.content.empty()
        || widgets.content.browse.is_sensitive()
        || widgets.content.journal.is_sensitive()
        || !widgets.content.contact.disabled()
        || !widgets.content.status.label().is_empty()
    {
        return Err(());
    }
    phase("gtk-join-widgets-contact-click")?;
    widgets.content.contact.emit_disabled()?;
    phase("gtk-join-widgets-compose-click")?;
    widgets.content.compose.emit_disabled()?;
    phase("gtk-join-widgets-back-click")?;
    widgets.content.back_messages.emit_clicked();
    phase("gtk-join-widgets-send-click")?;
    widgets.content.send.emit_clicked();
    phase("gtk-join-widgets-empty-after-clicks")?;
    if !widgets.content.empty() {
        return Err(());
    }
    phase("gtk-join-widgets-ready")?;
    Ok(widgets)
}

fn begin_refresh(widgets: &Widgets) -> Result<(), ()> {
    if !widgets.refresh.is_sensitive() {
        return Err(());
    }
    widgets.refresh.emit_clicked();
    if widgets.refresh.is_sensitive()
        || widgets.unlock.is_sensitive()
        || widgets.detach.is_sensitive()
        || !widgets.selections([false; 4])
        || widgets.status.label().as_str() != "Refreshing profiles…"
    {
        return Err(());
    }
    Ok(())
}

fn refresh_profiles(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
) -> Result<(), ()> {
    refresh_profile_slots(surface, widgets, deadline, [true, true, false, false])
}

fn refresh_profile_slots(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
    expected: [bool; 4],
) -> Result<(), ()> {
    begin_refresh(widgets)?;
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(widgets.status.label().as_str() == LISTED
            && widgets.refresh.is_sensitive()
            && widgets.detach.is_sensitive()
            && widgets.selections(expected))
    })
}

fn selection_observed(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    watching: &str,
) -> Result<bool, ()> {
    if surface.is_closed() {
        return Err(());
    }
    let complete = widgets.status.label().as_str() == watching;
    // Both selection and automatic observation installation remain noninteractive
    // until the fixed final label is painted after the observation's ACK receipt.
    // This inspects widgets only; it neither advances protocol nor admits a source.
    if !widgets.selections([false; 4])
        || (!complete
            && (widgets.refresh.is_sensitive()
                || widgets.unlock.is_sensitive()
                || widgets.detach.is_sensitive()))
    {
        return Err(());
    }
    Ok(complete && widgets.refresh.is_sensitive() && widgets.detach.is_sensitive())
}

fn profile_cycles(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
) -> Result<(), ()> {
    let runtime = Path::new(socket_path()?).parent().ok_or(())?;
    for (slot, watching) in WATCHING_LABELS.into_iter().enumerate() {
        refresh_profiles(surface, widgets, deadline)?;
        if slot == 1 {
            // While profile one remains selected, refresh populated choices.
            // This drives two real encrypted release/invalidation/receipt cycles
            // before relisting, then proves fresh names can select profile two.
            // Keep the original five-second parent script allowance unchanged.
            refresh_profiles(surface, widgets, deadline)?;
            marker(&runtime.join("profile-refreshed"), deadline)?;
        }
        widgets.select[slot].emit_clicked();
        if widgets.refresh.is_sensitive()
            || widgets.unlock.is_sensitive()
            || widgets.detach.is_sensitive()
            || !widgets.selections([false; 4])
            || widgets.status.label().as_str() != "Selecting locked profile…"
        {
            return Err(());
        }
        pump_until(deadline, || selection_observed(surface, widgets, watching))?;
        // Timing-only witness of the real final GTK projection, not independent
        // native state or display authority. The marker adds no protocol operation.
        marker(&runtime.join(OBSERVATION_MARKERS[slot]), deadline)?;
    }
    Ok(())
}

fn terminal_detach(
    case: &str,
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
) -> Result<(), ()> {
    let runtime = Path::new(socket_path()?).parent().ok_or(())?;
    if matches!(case, "detach" | "close-button" | "close-window") {
        refresh_profiles(surface, widgets, deadline)?;
        widgets.select[0].emit_clicked();
        pump_until(deadline, || {
            selection_observed(surface, widgets, WATCHING_LABELS[0])
        })?;
        marker(&runtime.join(OBSERVATION_MARKERS[0]), deadline)?;
    }
    let fired = Rc::new(Cell::new(false));
    let completed = Rc::new(Cell::new(false));
    let observed = fired.clone();
    let checked = completed.clone();
    let runtime_copy = runtime.to_path_buf();
    let handler = widgets
        .status
        .connect_notify_local(Some("label"), move |label, _| {
            if label.label().as_str() != DETACHED || observed.replace(true) {
                return;
            }
            // The real surface reaches this fixed projection only after consuming
            // Unacknowledged and observing its matched applied retirement receipt.
            // Parent driving continues through local retirement and child exit;
            // this marker observes the label and cannot pause or enable anything.
            let result = marker(&runtime_copy.join("profile-detached"), deadline);
            checked.set(result.is_ok());
        });
    let nested_fired = Rc::new(Cell::new(false));
    let nested_handler = if case == "close-button" {
        let observed = nested_fired.clone();
        let window = widgets.window.downgrade();
        Some(
            widgets
                .status
                .connect_notify_local(Some("label"), move |label, _| {
                    if label.label().as_str() == "Detaching…"
                        && !observed.get()
                        && let Some(window) = window.upgrade()
                    {
                        // Attempt an ordinary nested close during paint. GTK
                        // suppresses recursive close-request emission: this is
                        // not evidence of reentering our close handler. Disarm
                        // first; the weak window prevents an ownership cycle.
                        observed.set(true);
                        window.close();
                    }
                }),
        )
    } else {
        None
    };
    let result = (|| {
        marker(&runtime.join("profile-detaching"), deadline)?;
        if !widgets.detach.is_sensitive() {
            return Err(());
        }
        match case {
            "close-button" => widgets.close.emit_clicked(),
            "close-window" => widgets.window.close(),
            _ => widgets.detach.emit_clicked(),
        }
        if case == "close-button" && !nested_fired.get() {
            return Err(());
        }
        if surface.is_closed() {
            // The enclosing close action can tick through the real terminal receipt.
            // Closure alone is never success: both exact observations must
            // already exist, and the full final-state checks still run below.
            if case != "close-button" || !fired.get() || !completed.get() {
                return Err(());
            }
        } else if widgets.refresh.is_sensitive()
            || widgets.unlock.is_sensitive()
            || widgets.detach.is_sensitive()
            || !widgets.selections([false; 4])
            || widgets.status.label().as_str() != "Detaching…"
        {
            return Err(());
        }
        if matches!(case, "close-button" | "close-window") {
            if !surface.is_closed() {
                pending_close(surface, widgets)?;
            }
            marker(&runtime.join("profile-close-requested"), deadline)?;
        }
        if !surface.is_closed() {
            drive_detach(case, surface, widgets, deadline)?;
        }
        if !fired.get()
            || !completed.get()
            || widgets.window.is_mapped()
            || widgets.refresh.is_sensitive()
            || widgets.unlock.is_sensitive()
            || widgets.detach.is_sensitive()
            || !widgets.selections([false; 4])
            || widgets.status.label().as_str() != CLOSED
        {
            return Err(());
        }
        Ok(())
    })();
    if let Some(handler) = nested_handler {
        widgets.status.disconnect(handler);
    }
    widgets.status.disconnect(handler);
    result?;
    retired_timer(widgets, deadline)
}

fn retired_timer(widgets: &Widgets, deadline: Instant) -> Result<(), ()> {
    // Before explicit surface.close()/Drop, require actual lower-priority GLib
    // dispatch after multiple profile timer periods. An overdue default-priority
    // profile timer must get a turn before these witnesses; elapsed time alone
    // after descheduling cannot satisfy this observation.
    let label = "Synthetic retired timer witness";
    widgets.status.set_text(label);
    let fired = Rc::new(Cell::new(0_u8));
    let sources: [Rc<RefCell<Option<glib::SourceId>>>; 2] =
        std::array::from_fn(|_| Rc::new(RefCell::new(None)));
    for (slot, (milliseconds, bit)) in sources.iter().zip([(10, 1), (20, 2)]) {
        let observed = fired.clone();
        let owned = slot.clone();
        let source = glib::timeout_add_local_full(
            Duration::from_millis(milliseconds),
            glib::Priority::LOW,
            move || {
                // Clear before Break removes this source, so error cleanup
                // cannot subsequently remove a stale or reused source ID.
                let _ = owned.borrow_mut().take();
                observed.set(observed.get() | bit);
                glib::ControlFlow::Break
            },
        );
        *slot.borrow_mut() = Some(source);
    }
    let result = pump_until(deadline, || {
        if widgets.status.label().as_str() != label {
            return Err(());
        }
        Ok(fired.get() == 3)
    });
    // Exactly two test-owned sources, removed on every Result path if their
    // callbacks did not run. No new deadline or GTK/protocol work is introduced.
    for slot in sources {
        let source = slot.borrow_mut().take();
        if let Some(source) = source {
            source.remove();
        }
    }
    result?;
    widgets.status.set_text(CLOSED);
    Ok(())
}

fn drive_detach(
    case: &str,
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
) -> Result<(), ()> {
    if case == "detach-empty" {
        // Deliberately NO GTK dispatch or further clicks: the public mapping
        // poll alone must consume the receipt and close, never retain Mapped.
        loop {
            if Instant::now() >= deadline {
                return Err(());
            }
            let result = surface.poll_mapping();
            if surface.is_closed() {
                return (result.is_err() && surface.poll_mapping().is_err())
                    .then_some(())
                    .ok_or(());
            }
            result.map_err(|_| ())?;
            thread::sleep(Duration::from_millis(1));
        }
    }
    if matches!(case, "close-button" | "close-window") {
        // Each callback may tick the real peer, even without GLib dispatch.
        // Exercise at least the first repeated close, but stop once a real
        // receipt can have completed retirement. The caller still requires the
        // exact DETACHED notification and all final cleanup observations.
        'repeat: for _ in 0..2 {
            widgets.window.close();
            if surface.is_closed() {
                break;
            }
            pending_close(surface, widgets)?;
            widgets.close.emit_clicked();
            if surface.is_closed() {
                break;
            }
            pending_close(surface, widgets)?;
            widgets.refresh.emit_clicked();
            if surface.is_closed() {
                break;
            }
            pending_close(surface, widgets)?;
            for button in &widgets.select {
                button.emit_clicked();
                if surface.is_closed() {
                    break 'repeat;
                }
                pending_close(surface, widgets)?;
            }
            widgets.detach.emit_clicked();
            if surface.is_closed() {
                break;
            }
            pending_close(surface, widgets)?;
        }
        return pump_until(deadline, || Ok(surface.is_closed()));
    }
    // The selected case exercises the reentrant controls; the two fault cases
    // begin unselected and issue exactly the real Detach action.
    if case == "detach" {
        widgets.refresh.emit_clicked();
        widgets.select[0].emit_clicked();
        widgets.detach.emit_clicked();
    } else {
        widgets.detach.emit_clicked();
    }
    pump_until(deadline, || Ok(surface.is_closed()))
}

fn pending_close(surface: &GtkProfileSurfaceV1, widgets: &Widgets) -> Result<(), ()> {
    (!surface.is_closed()
        && widgets.window.is_mapped()
        && widgets.status.label().as_str() == "Detaching…"
        && !widgets.refresh.is_sensitive()
        && !widgets.detach.is_sensitive()
        && widgets.selections([false; 4]))
    .then_some(())
    .ok_or(())
}

fn busy_close(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    runtime: &Path,
    deadline: Instant,
) -> Result<(), ()> {
    begin_refresh(widgets)?;
    marker(&runtime.join("profile-close-requested"), deadline)?;
    // Parent progress may buffer replies, but this child dispatches neither GTK
    // nor protocol before its close. The actual local trace stays in-flight.
    loop {
        if Instant::now() >= deadline {
            return Err(());
        }
        if exact_marker(&runtime.join("profile-close")) {
            if Instant::now() >= deadline {
                return Err(());
            }
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    if surface.is_closed() || widgets.status.label().as_str() != "Refreshing profiles…" {
        return Err(());
    }
    let detached = Rc::new(Cell::new(false));
    let observed = detached.clone();
    let handler = widgets
        .status
        .connect_notify_local(Some("label"), move |label, _| {
            if label.label().as_str() == DETACHED {
                observed.set(true);
            }
        });
    let result = (|| {
        widgets.window.close();
        // Inspect the complete callback result before any timer/protocol
        // dispatch could hide an early-close or false successful projection.
        if !surface.is_closed()
            || widgets.refresh.is_sensitive()
            || widgets.unlock.is_sensitive()
            || widgets.detach.is_sensitive()
            || !widgets.selections([false; 4])
            || widgets.status.label().as_str() != CLOSED
            || surface.poll_mapping().is_ok()
        {
            return Err(());
        }
        Ok(())
    })();
    widgets.status.disconnect(handler);
    result?;
    // Sticky observation also rejects DETACHED followed by CLOSED within the
    // same callback; the final label and absent marker alone cannot prove this.
    if detached.get() {
        return Err(());
    }
    absent(&runtime.join("profile-detaching"))?;
    absent(&runtime.join("profile-detached"))?;
    absent(&runtime.join("profile-retire-ready"))?;
    marker(&runtime.join("profile-close-aborted"), deadline)?;
    // The parent must observe this local refusal, resume its actual driver and
    // kill/reap this exact child. Normal exit or reaching our deadline is failure.
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(1));
    }
    Err(())
}

fn hold_after_detach(runtime: &Path, deadline: Instant) -> Result<(), ()> {
    marker(&runtime.join("profile-detach-closed"), deadline)?;
    // No further GTK dispatch, protocol input, or synthetic work is allowed.
    // The parent owns the bounded expiry/source-loss observation and will reap
    // this exact child; reaching the fixture deadline is a failure.
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(1));
    }
    Err(())
}

fn reentrant_close(widgets: &Widgets, display: &gdk::Display, deadline: Instant) -> Result<(), ()> {
    // Change only a fixed public test label. The later real timer repaint must
    // reach LISTED before this hook closes the exact originally owned display.
    widgets.status.set_text("Synthetic profile repaint trigger");
    let weak_display = display.downgrade();
    let fired = Rc::new(Cell::new(false));
    let observed = fired.clone();
    let handler = widgets
        .status
        .connect_notify_local(Some("label"), move |label, _| {
            if label.label().as_str() == LISTED
                && !observed.replace(true)
                && let Some(display) = weak_display.upgrade()
            {
                display.close();
            }
        });
    let result = pump_until(deadline, || Ok(fired.get()));
    widgets.status.disconnect(handler);
    result?;
    fired.get().then_some(()).ok_or(())
}

fn sensitive_close(widgets: &Widgets, display: &gdk::Display, deadline: Instant) -> Result<(), ()> {
    // Populated protocol state remains unchanged: only the test widget is
    // disabled, so the real paint must attempt to re-enable this exact button.
    widgets.select[0].set_sensitive(false);
    let weak_display = display.downgrade();
    let fired = Rc::new(Cell::new(false));
    let observed = fired.clone();
    let handler = widgets.select[0].connect_notify_local(Some("sensitive"), move |button, _| {
        if button.is_sensitive()
            && !observed.replace(true)
            && let Some(display) = weak_display.upgrade()
        {
            display.close();
        }
    });
    let result = pump_until(deadline, || Ok(fired.get()));
    widgets.select[0].disconnect(handler);
    result?;
    fired.get().then_some(()).ok_or(())
}

fn display_close(
    case: &str,
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    display: &gdk::Display,
    deadline: Instant,
) -> Result<(), ()> {
    match case {
        "display-close" => display.close(),
        "reentrant-display-close" => reentrant_close(widgets, display, deadline)?,
        "sensitive-display-close" => sensitive_close(widgets, display, deadline)?,
        _ => return Err(()),
    }
    // Each hook's pump returns before dispatching any further GLib iteration.
    // Inspect the whole closing callback/outer repaint result synchronously so
    // a later timer cannot hide transiently re-enabled sibling controls.
    if !display.is_closed()
        || !surface.is_closed()
        || widgets.refresh.is_sensitive()
        || widgets.unlock.is_sensitive()
        || widgets.detach.is_sensitive()
        || !widgets.selections([false; 4])
        || widgets.status.label().as_str() != CLOSED
    {
        return Err(());
    }
    if surface.poll_mapping().is_ok() {
        return Err(());
    }
    Ok(())
}

fn poll_mapping_refusal(
    case: &str,
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    display: &gdk::Display,
    pool: &Rc<RefCell<StoragePoolV1>>,
    deadline: Instant,
) -> Result<(), ()> {
    if Instant::now() >= deadline
        || display.is_closed()
        || gdk::Display::default().as_ref() != Some(display)
        || surface.poll_mapping().map_err(|_| ())? != GtkSurfaceMappingV1::Mapped
        || widgets.status.label().as_str() != LISTED
        || !widgets.refresh.is_sensitive()
        || !widgets.detach.is_sensitive()
        || !widgets.selections([true, true, false, false])
    {
        return Err(());
    }
    let result = match case {
        "poll-display-mismatch" => {
            // Public writable GObject property: gtk-rs's convenience setter
            // cannot express None. The original display stays connected.
            gdk::DisplayManager::get().set_property("default-display", None::<gdk::Display>);
            if gdk::Display::default().is_some() || display.is_closed() || surface.is_closed() {
                return Err(());
            }
            surface.poll_mapping()
        }
        "poll-reentrant-display-close" | "poll-reentrant-storage-loss" => {
            widgets
                .status
                .set_text("Synthetic mapping poll repaint trigger");
            let weak_display = display.downgrade();
            let pool = pool.clone();
            let storage_loss = case == "poll-reentrant-storage-loss";
            let fired = Rc::new(Cell::new(false));
            let observed = fired.clone();
            let handler = widgets
                .status
                .connect_notify_local(Some("label"), move |label, _| {
                    if label.label().as_str() == LISTED && !observed.replace(true) {
                        if storage_loss {
                            // Storage is revoked without closing GTK or pumping
                            // another timer. This poll's post-paint peer check
                            // must discover it and erase the fixed projection.
                            pool.borrow_mut().close();
                        } else if let Some(display) = weak_display.upgrade() {
                            display.close();
                        }
                    }
                });
            // No main-context iteration: only this public poll can repaint
            // LISTED and synchronously invoke the one-shot revocation hook.
            let result = surface.poll_mapping();
            widgets.status.disconnect(handler);
            if !fired.get() {
                return Err(());
            }
            result
        }
        _ => return Err(()),
    };
    // Inspect before a later timer/GTK dispatch could hide stale controls or a
    // pre-paint cached Mapped result. None of these cases is a terminal Detach.
    if result.is_ok()
        || Instant::now() >= deadline
        || display.is_closed() != (case == "poll-reentrant-display-close")
        || !surface.is_closed()
        || widgets.status.label().as_str() != CLOSED
        || widgets.refresh.is_sensitive()
        || widgets.unlock.is_sensitive()
        || widgets.detach.is_sensitive()
        || !widgets.selections([false; 4])
        || surface.poll_mapping().is_ok()
    {
        return Err(());
    }
    retired_timer(widgets, deadline)
}

fn retire(mut surface: GtkProfileSurfaceV1, widgets: Widgets, deadline: Instant) -> Result<(), ()> {
    let window = widgets.window.downgrade();
    let status = widgets.status.downgrade();
    let refresh = widgets.refresh.downgrade();
    let select = widgets.select.each_ref().map(ObjectExt::downgrade);
    let unlock = widgets.unlock.downgrade();
    let lock = widgets.lock.downgrade();
    let detach = widgets.detach.downgrade();
    let close = widgets.close.downgrade();
    surface.close();
    if !surface.is_closed() {
        return Err(());
    }
    drop(surface);
    drop(widgets);
    pump_until(deadline, || {
        Ok(window.upgrade().is_none()
            && status.upgrade().is_none()
            && refresh.upgrade().is_none()
            && select.iter().all(|button| button.upgrade().is_none())
            && unlock.upgrade().is_none()
            && lock.upgrade().is_none()
            && detach.upgrade().is_none()
            && close.upgrade().is_none())
    })
}

fn absent(path: &Path) -> Result<(), ()> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        _ => Err(()),
    }
}

fn marker(path: &Path, deadline: Instant) -> Result<(), ()> {
    if Instant::now() >= deadline {
        return Err(());
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map(drop)
        .map_err(|_| ())?;
    (Instant::now() < deadline).then_some(()).ok_or(())
}

fn exact_marker(path: &Path) -> bool {
    let (Ok(info), Some(parent)) = (path.symlink_metadata(), path.parent()) else {
        return false;
    };
    info.is_file()
        && info.len() == 0
        && info.nlink() == 1
        && info.mode() & 0o7777 == 0o600
        && parent.metadata().is_ok_and(|directory| {
            directory.is_dir()
                && directory.mode() & 0o7777 == 0o700
                && info.uid() == directory.uid()
        })
}

fn prepare_peer(peer: &mut LinuxGuiPeerV1, deadline: Instant) -> Result<(), ()> {
    loop {
        if Instant::now() >= deadline {
            return Err(());
        }
        #[cfg(not(feature = "linux-gtk-renderer-startup-evidence"))]
        let ready = peer.poll_once().map_err(|_| ())? == GuiPeerProgressV1::Encrypted;
        #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
        let ready = peer.renderer_transport_ready().map_err(|_| ())?;
        if Instant::now() >= deadline {
            return Err(());
        }
        if ready {
            #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
            if peer.poll_once().map_err(|_| ())? != GuiPeerProgressV1::Starting {
                return Err(());
            }
            return Ok(());
        }
        thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn read_content(
    surface: &GtkProfileSurfaceV1,
    content: &ContentWidgets,
    case: &[u8],
    deadline: Instant,
) -> Result<(), ()> {
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(
            std::fs::read("/prompt-release").map_err(|_| ())? == b"read-content\n"
                && content.browse.is_sensitive(),
        )
    })?;
    content.browse.emit_clicked();
    if case == b"native-unlock-gtk-content-catalogue" {
        return catalogue_pages(surface, content, deadline);
    }
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(content.status.label().as_str() == "Conversations"
            && content.clear.is_sensitive()
            && content.conversations[..2].iter().all(|button| {
                button.is_sensitive()
                    && button.label().is_some_and(|text| {
                        text.len() == 64
                            && text
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    })
            }))
    })?;
    if content.conversations[0].label() == content.conversations[1].label()
        || content.conversations[2..].iter().any(|button| {
            button.is_sensitive() || button.label().is_none_or(|text| !text.is_empty())
        })
        || content
            .messages
            .iter()
            .any(|label| !label.label().is_empty())
        || content.next_catalogue.is_sensitive()
        || content.next_messages.is_sensitive()
    {
        return Err(());
    }
    content.conversations[0].emit_clicked();
    if case == b"native-unlock-gtk-content-messages" {
        return message_pages(surface, content, deadline);
    }
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(content.status.label().as_str() == "Messages"
            && content.clear.is_sensitive()
            && content.messages[..2]
                .iter()
                .all(|label| !label.label().is_empty()))
    })?;
    let mut seen = [false; 2];
    let expected = if case == b"native-unlock-gtk-content-literal" {
        [
            "You: <b>public & literal</b>\\\\path\n\t\\u{202e}\\u{0}".into(),
            format!("You: {}XY", "界".repeat(2730)),
        ]
    } else {
        [
            String::from("You: public supervised content first"),
            String::from("You: public supervised content second"),
        ]
    };
    for label in &content.messages[..2] {
        let text = label.label();
        let index = expected
            .iter()
            .position(|expected| *expected == text.as_str())
            .ok_or(())?;
        if std::mem::replace(&mut seen[index], true) || label.uses_markup() || label.is_selectable()
        {
            return Err(());
        }
    }
    if !seen.into_iter().all(|value| value)
        || content.messages[2..]
            .iter()
            .any(|label| !label.label().is_empty())
        || content.conversations.iter().any(|button| {
            button.is_sensitive() || button.label().is_none_or(|text| !text.is_empty())
        })
        || content.next_catalogue.is_sensitive()
        || content.next_messages.is_sensitive()
    {
        return Err(());
    }
    Ok(())
}

#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn catalogue_pages(
    surface: &GtkProfileSurfaceV1,
    content: &ContentWidgets,
    deadline: Instant,
) -> Result<(), ()> {
    let mut seen = Vec::with_capacity(5);
    for count in [4, 1] {
        pump_until(deadline, || {
            if surface.is_closed() {
                return Err(());
            }
            Ok(content.status.label().as_str() == "Conversations"
                && content.conversations[..count]
                    .iter()
                    .all(WidgetExt::is_sensitive))
        })?;
        for button in &content.conversations[..count] {
            let text = button.label().ok_or(())?;
            if text.len() != 64
                || !text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || seen.iter().any(|prior: &String| prior == text.as_str())
            {
                return Err(());
            }
            seen.push(text.to_string());
        }
        if content.conversations[count..]
            .iter()
            .any(|b| b.is_sensitive() || b.label().is_none_or(|s| !s.is_empty()))
            || content
                .messages
                .iter()
                .any(|label| !label.label().is_empty())
            || content.next_messages.is_sensitive()
            || !content.clear.is_sensitive()
            || content.next_catalogue.is_sensitive() != (count == 4)
        {
            return Err(());
        }
        if count == 4 {
            content.next_catalogue.emit_clicked();
        }
    }
    if seen.len() != 5 {
        return Err(());
    }
    Ok(())
}

#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn message_pages(
    surface: &GtkProfileSurfaceV1,
    content: &ContentWidgets,
    deadline: Instant,
) -> Result<(), ()> {
    let expected = [
        "You: public supervised content first",
        "You: public supervised content second",
        "You: public supervised content third",
        "You: public supervised content fourth",
        "You: public supervised content fifth",
    ];
    let mut seen = [false; 5];
    for count in [4, 1] {
        pump_until(deadline, || {
            if surface.is_closed() {
                return Err(());
            }
            Ok(content.status.label().as_str() == "Messages"
                && content.messages[..count]
                    .iter()
                    .all(|label| !label.label().is_empty()))
        })?;
        for label in &content.messages[..count] {
            let text = label.label();
            let index = expected
                .iter()
                .position(|value| *value == text.as_str())
                .ok_or(())?;
            if std::mem::replace(&mut seen[index], true)
                || label.uses_markup()
                || label.is_selectable()
            {
                return Err(());
            }
        }
        if content.messages[count..]
            .iter()
            .any(|label| !label.label().is_empty())
            || content
                .conversations
                .iter()
                .any(|b| b.is_sensitive() || b.label().is_none_or(|s| !s.is_empty()))
            || content.next_catalogue.is_sensitive()
            || !content.clear.is_sensitive()
            || content.next_messages.is_sensitive() != (count == 4)
        {
            return Err(());
        }
        if count == 4 {
            content.next_messages.emit_clicked();
        }
    }
    if !seen.into_iter().all(|value| value) {
        return Err(());
    }
    Ok(())
}

#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn lock_content(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
) -> Result<(), ()> {
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(std::fs::read("/prompt-release").map_err(|_| ())? == b"lock\n")
    })?;
    if !widgets.lock.is_sensitive() {
        return Err(());
    }
    widgets.lock.emit_clicked();
    if surface.is_closed()
        || !widgets.content.empty()
        || !widgets.content.contact.disabled()
        || widgets.lock.is_sensitive()
        || widgets.unlock.is_sensitive()
        || widgets.refresh.is_sensitive()
        || widgets.detach.is_sensitive()
    {
        return Err(());
    }
    widgets.lock.emit_clicked(); // pending Lock cannot repeat the operation
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(selection_observed(surface, widgets, WATCHING_LABELS[0])?
            && widgets.unlock.is_sensitive()
            && !widgets.lock.is_sensitive()
            && widgets.content.empty()
            && widgets.content.contact.disabled()
            && !widgets.content.browse.is_sensitive()
            && widgets.content.status.label().is_empty())
    })?;
    std::fs::write("/native-peer-step", b"locked-acknowledged\n").map_err(|_| ())?;
    Ok(())
}

// This fixture inspects public literal widgets only. Native custody, the
// underlying records and actual child reaping are checked by the parent.
#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn joined_content(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    display: &gdk::Display,
    case: &[u8],
    deadline: Instant,
) -> Result<(), ()> {
    let content = &widgets.content;
    read_content(surface, content, case, deadline)?;
    let positive = matches!(
        case,
        b"native-unlock-gtk-content"
            | b"native-unlock-gtk-content-catalogue"
            | b"native-unlock-gtk-content-messages"
            | b"native-unlock-gtk-content-expiry"
            | b"native-unlock-gtk-content-literal"
            | b"native-unlock-gtk-content-expiry-paint"
    );
    let manual_lock = case == b"native-unlock-gtk-content-manual-lock";
    if manual_lock {
        std::fs::write("/native-peer-step", b"content-held\n").map_err(|_| ())?;
        lock_content(surface, widgets, deadline)?;
    } else if positive {
        let expired = matches!(
            case,
            b"native-unlock-gtk-content-expiry" | b"native-unlock-gtk-content-expiry-paint"
        );
        if case == b"native-unlock-gtk-content-expiry-paint" {
            content_paint_expiry(surface, content)?;
        }
        if !expired {
            content.clear.emit_clicked();
        }
        pump_until(deadline, || {
            if surface.is_closed() {
                return Err(());
            }
            Ok(content.empty()
                && content.status.label().as_str()
                    == if expired {
                        "Content expired. Browse again."
                    } else {
                        ""
                    }
                && content.browse.is_sensitive()
                && widgets.lock.is_sensitive()
                && widgets.refresh.is_sensitive()
                && widgets.detach.is_sensitive())
        })?;
        std::fs::write("/native-peer-step", b"content-complete\n").map_err(|_| ())?;
    } else {
        // Keep the actual message view unacknowledged while the parent revokes
        // its actual source. A kill is reported separately from GTK clearing.
        std::fs::write("/native-peer-step", b"content-held\n").map_err(|_| ())?;
    }
    if matches!(
        case,
        b"native-unlock-gtk-content-display" | b"native-unlock-gtk-content-display-stepped"
    ) {
        content_paint_loss(surface, content, display, deadline)?;
    }
    pump_until(deadline, || Ok(surface.is_closed()))?;
    if !content.empty()
        || content.browse.is_sensitive()
        || !content.contact.disabled()
        || !content.status.label().is_empty()
        || widgets.lock.is_sensitive()
        || widgets.unlock.is_sensitive()
        || widgets.refresh.is_sensitive()
        || widgets.detach.is_sensitive()
        || !widgets.selections([false; 4])
    {
        return Err(());
    }
    if !positive && !manual_lock {
        std::fs::write("/native-peer-step", b"content-retired\n").map_err(|_| ())?;
    }
    Err(()) // actual parent cancellation/loss, never a fabricated clean detach
}

#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn content_paint_expiry(surface: &GtkProfileSurfaceV1, content: &ContentWidgets) -> Result<(), ()> {
    content.messages[0].set_text("");
    let fired = Rc::new(Cell::new(false));
    let observed = fired.clone();
    let handler = content.messages[0].connect_notify_local(Some("label"), move |label, _| {
        if !label.label().is_empty() && !observed.replace(true) {
            // Cross the unchanged five-second maximum original view budget
            // inside the real setter; no clock or native source is replaced.
            thread::sleep(Duration::from_millis(5100));
        }
    });
    let current = surface.poll_mapping().is_ok();
    content.messages[0].disconnect(handler);
    if !current || !fired.get() || surface.is_closed() || !content.empty() {
        return Err(());
    }
    Ok(())
}

#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn content_paint_loss(
    surface: &GtkProfileSurfaceV1,
    content: &ContentWidgets,
    display: &gdk::Display,
    deadline: Instant,
) -> Result<(), ()> {
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(std::fs::read("/prompt-release").map_err(|_| ())? == b"retire\n")
    })?;
    // Force the next actual message setter to notify. This edits no model,
    // command or authority; the original native view still controls the text.
    content.messages[0].set_text("");
    let fired = Rc::new(Cell::new(false));
    let observed = fired.clone();
    let closing = display.clone();
    let handler = content.messages[0].connect_notify_local(Some("label"), move |label, _| {
        if !label.label().is_empty() && !observed.replace(true) {
            closing.close();
        }
    });
    let refused = surface.poll_mapping().is_err();
    content.messages[0].disconnect(handler);
    if !refused || !fired.get() || !display.is_closed() || !surface.is_closed() {
        return Err(());
    }
    Ok(())
}

#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn abandonment_history(
    surface: &GtkProfileSurfaceV1,
    content: &ContentWidgets,
    prepared: bool,
    deadline: Instant,
) -> Result<String, ()> {
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(content.journal.is_sensitive())
    })?;
    content.journal.emit_clicked();
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(content.status.label().as_str()
            == "Contact verification history. These phases do not verify a contact."
            && content.clear.is_sensitive())
    })?;
    let label = content.conversations[0].label().ok_or(())?;
    let suffix = if prepared {
        " — unfinished; review"
    } else {
        " — recorded as abandoned"
    };
    let identity = label
        .strip_prefix("1. ")
        .and_then(|row| row.strip_suffix(suffix))
        .ok_or(())?;
    if identity.len() != 64
        || !identity
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || content.conversations[0].is_sensitive() != prepared
        || content.conversations[1..].iter().any(|button| {
            button.is_sensitive() || button.label().is_none_or(|text| !text.is_empty())
        })
        || content
            .messages
            .iter()
            .any(|label| !label.label().is_empty())
        || content.previous_journal.is_sensitive()
        || content.next_journal.is_sensitive()
        || content.next_catalogue.is_sensitive()
        || content.next_messages.is_sensitive()
        || content.abandon.is_sensitive()
    {
        return Err(());
    }
    Ok(identity.to_owned())
}

#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn abandonment_cleared(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
) -> Result<(), ()> {
    widgets.content.clear.emit_clicked();
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(widgets.content.empty()
            && widgets.content.contact.import.is_sensitive()
            && widgets.content.journal.is_sensitive()
            && widgets.content.browse.is_sensitive()
            && widgets.refresh.is_sensitive()
            && widgets.lock.is_sensitive()
            && widgets.detach.is_sensitive()
            && !widgets.unlock.is_sensitive()
            && widgets.selections([false; 4]))
    })
}

// A distinct GTK process has completed its own account ceremony. Read and clear
// the original persisted operation only; never replay the interrupted action.
#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn reopened_abandonment_history(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    prepared: bool,
    deadline: Instant,
) -> Result<(), ()> {
    abandonment_history(surface, &widgets.content, prepared, deadline)?;
    // Neither a journal row nor an insensitive signal is fresh confirmation.
    widgets.content.abandon.emit_clicked();
    if surface.is_closed() || widgets.content.abandon.is_sensitive() {
        return Err(());
    }
    abandonment_cleared(surface, widgets, deadline)?;
    std::fs::write("/native-peer-step", b"reopen-history-cleared\n").map_err(|_| ())?;
    pump_until(deadline, || {
        if surface.is_closed() {
            Err(())
        } else {
            Ok(false)
        }
    })
}

// Actual fixed GTK actions only; the parent independently checks the two
// protected debits, native persistence, cleanup and authenticated reopening.
#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn joined_abandonment(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
) -> Result<(), ()> {
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(std::fs::read("/prompt-release").map_err(|_| ())? == b"begin-abandonment\n")
    })?;
    let after_cooldown = Instant::now()
        .checked_add(Duration::from_secs(31))
        .ok_or(())?;
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(Instant::now() >= after_cooldown)
    })?;
    let content = &widgets.content;
    let identity = abandonment_history(surface, content, true, deadline)?;
    content.conversations[0].emit_clicked();
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(content.abandon.is_sensitive() && content.clear.is_sensitive())
    })?;
    if content.messages[0].label().as_str() != format!("Peer identity: {identity}")
        || content.messages[1].label().as_str()
            != "Abandon this unfinished verification? No contact will be added, removed or verified."
        || content.messages[2].label().as_str()
            != "Continue to the separate password check and confirmation, or clear this review to cancel."
        || !content.messages[3].label().is_empty()
        || content.conversations.iter().any(WidgetExt::is_sensitive)
    {
        return Err(());
    }
    std::fs::write("/native-peer-step", b"abandonment-requested\n").map_err(|_| ())?;
    content.abandon.emit_clicked();
    if content.abandon.is_sensitive()
        || content.clear.is_sensitive()
        || content.journal.is_sensitive()
        || content.browse.is_sensitive()
        || widgets.refresh.is_sensitive()
        || widgets.lock.is_sensitive()
        || widgets.detach.is_sensitive()
    {
        return Err(());
    }
    // A repeated insensitive GTK signal cannot request a second mutation.
    content.abandon.emit_clicked();
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(content.clear.is_sensitive()
            && content.status.label().as_str()
                == "Verification recorded as abandoned. No contact was added or removed."
            && content.messages[0].label().as_str()
                == "The verification was recorded as abandoned. Clear this result before browsing again.")
    })?;
    if content.messages[1..]
        .iter()
        .any(|label| !label.label().is_empty())
        || content.conversations.iter().any(|button| {
            button.is_sensitive() || button.label().is_none_or(|text| !text.is_empty())
        })
        || content.abandon.is_sensitive()
        || content.journal.is_sensitive()
        || content.browse.is_sensitive()
        || widgets.refresh.is_sensitive()
        || widgets.lock.is_sensitive()
        || widgets.detach.is_sensitive()
    {
        return Err(());
    }
    abandonment_cleared(surface, widgets, deadline)?;
    if abandonment_history(surface, content, false, deadline)? != identity {
        return Err(());
    }
    abandonment_cleared(surface, widgets, deadline)?;
    std::fs::write("/native-peer-step", b"abandonment-complete\n").map_err(|_| ())?;
    // Hold the real GTK peer for the parent's explicit cancellation/cleanup.
    pump_until(deadline, || {
        if surface.is_closed() {
            Err(())
        } else {
            Ok(false)
        }
    })
}

// Public controls only: entering/clearing unsubmitted input must be repeatable
// without issuing comparison, confirmation or selection. The parent still
// requires the original single authentication/debit/consumption transcript.
#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
fn contact_input_roundtrips(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
) -> Result<(), ()> {
    let content = &widgets.content;
    let contact = &content.contact;
    for _ in 0..2 {
        if !contact.import.is_sensitive() || !content.empty() {
            return Err(());
        }
        contact.import.emit_clicked();
        let input = || {
            !surface.is_closed()
                && !contact.import.is_sensitive()
                && contact.invite.is_sensitive()
                && contact.history.is_sensitive()
                && !contact.compare.is_sensitive()
                && !contact.confirm.is_sensitive()
                && !contact.open.is_sensitive()
                && content.clear.is_sensitive()
                && content.status.label().as_str()
                    == "Choose the contact's invite and signed history files. These files do not verify a contact."
        };
        if !input() {
            return Err(());
        }
        for button in [&contact.compare, &contact.confirm, &contact.open] {
            button.emit_clicked();
            if !input() {
                return Err(());
            }
        }
        content.clear.emit_clicked();
        pump_until(deadline, || {
            if surface.is_closed() {
                return Err(());
            }
            Ok(content.empty()
                && contact.import.is_sensitive()
                && content.status.label().is_empty()
                && content.browse.is_sensitive()
                && content.journal.is_sensitive()
                && widgets.lock.is_sensitive()
                && widgets.refresh.is_sensitive()
                && widgets.detach.is_sensitive())
        })?;
    }
    Ok(())
}

// Uses only this runner's fixed private-namespace rendezvous. These witnesses
// observe actual public GTK controls; they neither authorize unlock nor prove
// native custody/cleanup, which the parent checks independently.
#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
#[allow(clippy::too_many_lines)]
fn joined_unlock(
    mut peer: LinuxGuiPeerV1,
    desktop: &session::TrustedDesktopWaylandV1,
    deadline: Instant,
) -> Result<(), ()> {
    const WATCHING: &str = "Profile 1 unlock completed. Lifecycle observation installed. Browse conversations to read messages.";
    const SNAPSHOT: &str =
        "Profile 1 unlocked. Lifecycle snapshot received. Browse conversations to read messages.";
    let case = std::fs::read("/native-case").map_err(|_| ())?;
    if !matches!(
        case.as_slice(),
        b"native-unlock-gtk"
            | b"native-unlock-gtk-lock"
            | b"native-unlock-gtk-display-close"
            | b"native-unlock-gtk-reentrant-display"
            | b"native-unlock-gtk-display-close-stepped"
            | b"native-unlock-gtk-reentrant-display-stepped"
            | b"native-unlock-gtk-manual-lock"
            | b"native-unlock-gtk-manual-lock-display"
            | b"native-unlock-gtk-manual-lock-display-stepped"
            | b"native-unlock-gtk-reunlock"
            | b"native-unlock-gtk-reunlock-cooldown"
            | b"native-unlock-gtk-content"
            | b"native-unlock-gtk-content-lock"
            | b"native-unlock-gtk-content-source"
            | b"native-unlock-gtk-content-display"
            | b"native-unlock-gtk-content-display-stepped"
            | b"native-unlock-gtk-content-catalogue"
            | b"native-unlock-gtk-content-messages"
            | b"native-unlock-gtk-content-expiry"
            | b"native-unlock-gtk-content-manual-lock"
            | b"native-unlock-gtk-content-literal"
            | b"native-unlock-gtk-content-expiry-paint"
            | b"native-unlock-gtk-abandonment"
            | b"native-unlock-gtk-contact"
            | b"native-unlock-gtk-contact-cancel"
            | b"native-unlock-gtk-contact-expiry"
            | b"native-unlock-gtk-contact-source"
            | b"native-unlock-gtk-contact-display-stepped"
            | b"native-unlock-gtk-contact-send"
            | b"native-unlock-gtk-recovered-abandonment-before-write-reopen"
            | b"native-unlock-gtk-recovered-abandonment-after-write-reopen"
    ) || desktop.socket_path() != "/display/wayland-0"
    {
        return Err(());
    }
    // This separate two-ceremony fixture includes the actual 30s cooldown.
    // Existing fixture bounds and all core/authentication clocks stay intact.
    let recovered_reopen = matches!(
        case.as_slice(),
        b"native-unlock-gtk-recovered-abandonment-before-write-reopen"
            | b"native-unlock-gtk-recovered-abandonment-after-write-reopen"
    );
    let reopening = recovered_reopen
        && std::fs::read("/native-peer-step").map_err(|_| ())? == b"reopen-ready\n";
    let deadline = if matches!(
        case.as_slice(),
        b"native-unlock-gtk-contact"
            | b"native-unlock-gtk-contact-cancel"
            | b"native-unlock-gtk-contact-expiry"
            | b"native-unlock-gtk-contact-source"
            | b"native-unlock-gtk-contact-display-stepped"
            | b"native-unlock-gtk-contact-send"
    ) {
        // New two-contact fixture only; no original case or runtime clock changes.
        deadline.checked_add(Duration::from_secs(40)).ok_or(())?
    } else if case == b"native-unlock-gtk-abandonment" || recovered_reopen {
        // Match the existing supervised abandonment peer's 100s backstop.
        // This is a new fixture case; all original case/runtime bounds stay fixed.
        deadline.checked_add(Duration::from_secs(80)).ok_or(())?
    } else if case == b"native-unlock-gtk-reunlock" {
        deadline.checked_add(Duration::from_secs(40)).ok_or(())?
    } else if matches!(
        case.as_slice(),
        b"native-unlock-gtk-content"
            | b"native-unlock-gtk-content-lock"
            | b"native-unlock-gtk-content-source"
            | b"native-unlock-gtk-content-display"
            | b"native-unlock-gtk-content-display-stepped"
            | b"native-unlock-gtk-content-catalogue"
            | b"native-unlock-gtk-content-messages"
            | b"native-unlock-gtk-content-expiry"
            | b"native-unlock-gtk-content-manual-lock"
            | b"native-unlock-gtk-content-literal"
            | b"native-unlock-gtk-content-expiry-paint"
    ) {
        deadline.checked_add(Duration::from_secs(25)).ok_or(())?
    } else {
        deadline
    };
    // Fixed diagnostic labels in the owned send fixture only. These are not
    // readiness signals and never authorize or advance the protocol.
    let startup_phase = |phase: &'static str| -> Result<(), ()> {
        if case == b"native-unlock-gtk-contact-send" {
            std::fs::write("/native-peer-phase", phase).map_err(|_| ())?;
        }
        Ok(())
    };
    startup_phase("gtk-join-transport")?;
    prepare_peer(&mut peer, deadline)?;
    startup_phase("gtk-join-display")?;
    let display = open_trusted_desktop_wayland_v1(desktop).map_err(|_| ())?;
    if matches!(
        case.as_slice(),
        b"native-unlock-gtk-display-close"
            | b"native-unlock-gtk-reentrant-display"
            | b"native-unlock-gtk-display-close-stepped"
            | b"native-unlock-gtk-reentrant-display-stepped"
            | b"native-unlock-gtk-manual-lock-display"
            | b"native-unlock-gtk-manual-lock-display-stepped"
            | b"native-unlock-gtk-content-display"
            | b"native-unlock-gtk-content-display-stepped"
    ) {
        // Observe actual loss before the runtime's handler drops its peer.
        // The independent loss witness is not a GUI-retirement witness. The
        // concurrent parent may kill this child before its later assertions.
        display.connect_closed(|display, _| {
            if display.is_closed() {
                let _ = std::fs::write("/native-display-loss", b"display-closed\n");
                let _ = std::fs::write("/native-peer-phase", b"gtk-display-loss-observed");
            }
        });
    }
    startup_phase("gtk-join-surface")?;
    let surface = GtkProfileSurfaceV1::new_with_renderer_startup(peer, &display).map_err(|_| ())?;
    startup_phase("gtk-join-widgets")?;
    let widgets = find_widgets_with_phase(startup_phase)?;
    startup_phase("gtk-join-widgets-sensitivity")?;
    if widgets.unlock.is_sensitive() || widgets.lock.is_sensitive() {
        return Err(());
    }
    surface.present();
    startup_phase("gtk-join-mapping")?;
    pump_until(deadline, || {
        let mapped = surface.poll_mapping().map_err(|_| ())? == GtkSurfaceMappingV1::Mapped;
        Ok(
            mapped
                && widgets.status.label().as_str() == CONNECTED
                && widgets.refresh.is_sensitive(),
        )
    })?;
    startup_phase("gtk-join-layout")?;
    // Mapping can precede GTK's allocation. Let the ordinary timer drive the
    // peer while waiting for layout; repeated explicit native polls can starve
    // lower-priority frame work. This observes widget allocation, not pixels.
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        let child = widgets.window.child().ok_or(())?;
        Ok((1..=960).contains(&child.width()) && (1..=600).contains(&child.height()))
    })?;
    startup_phase("gtk-join-catalogue")?;
    // These native contact/abandonment fixtures register only profile one.
    // The other joined scripts retain their original two-profile assertion.
    let single_profile = matches!(
        case.as_slice(),
        b"native-unlock-gtk-contact"
            | b"native-unlock-gtk-contact-cancel"
            | b"native-unlock-gtk-contact-expiry"
            | b"native-unlock-gtk-contact-source"
            | b"native-unlock-gtk-contact-display-stepped"
            | b"native-unlock-gtk-contact-send"
            | b"native-unlock-gtk-abandonment"
            | b"native-unlock-gtk-recovered-abandonment-before-write-reopen"
            | b"native-unlock-gtk-recovered-abandonment-after-write-reopen"
    );
    refresh_profile_slots(
        &surface,
        &widgets,
        deadline,
        [true, !single_profile, false, false],
    )?;
    startup_phase("gtk-join-select")?;
    widgets.select[0].emit_clicked();
    pump_until(deadline, || {
        selection_observed(&surface, &widgets, WATCHING_LABELS[0])
    })?;
    if !widgets.unlock.is_sensitive() || widgets.lock.is_sensitive() {
        return Err(());
    }
    startup_phase("gtk-join-unlock")?;
    widgets.unlock.emit_clicked();
    if widgets.refresh.is_sensitive()
        || widgets.unlock.is_sensitive()
        || widgets.lock.is_sensitive()
        || widgets.detach.is_sensitive()
        || !widgets.selections([false; 4])
        || widgets.status.label().as_str() != "Requesting authenticated unlock…"
    {
        return Err(());
    }
    // Emitting even an insensitive GTK signal cannot enqueue another request.
    // The parent checks a single debit/check/consumption and retained owner.
    widgets.unlock.emit_clicked();
    let mut unlock_acknowledged = false;
    let mut diagnostic_phase = "";
    pump_until(deadline, || {
        let phase = surface.fixture_phase();
        if phase != diagnostic_phase {
            // Diagnostic-only fixed labels; never a readiness/control input.
            std::fs::write("/native-peer-phase", phase).map_err(|_| ())?;
            diagnostic_phase = phase;
        }
        if surface.is_closed() || widgets.unlock.is_sensitive() || !widgets.selections([false; 4]) {
            return Err(());
        }
        let label = widgets.status.label();
        if label.as_str() == "Watching selected profile lifecycle…" && !unlock_acknowledged {
            std::fs::write("/native-peer-step", b"unlocked-view-ack\n").map_err(|_| ())?;
            unlock_acknowledged = true;
        }
        let complete = matches!(label.as_str(), WATCHING | SNAPSHOT);
        if !complete
            && (widgets.refresh.is_sensitive()
                || widgets.unlock.is_sensitive()
                || widgets.detach.is_sensitive())
        {
            return Err(());
        }
        Ok(complete
            && widgets.refresh.is_sensitive()
            && widgets.detach.is_sensitive()
            && widgets.lock.is_sensitive())
    })?;
    widgets.unlock.emit_clicked();
    if surface.is_closed() || widgets.unlock.is_sensitive() {
        return Err(());
    }
    if case == b"native-unlock-gtk" {
        contact_input_roundtrips(&surface, &widgets, deadline)?;
    }
    std::fs::write("/native-peer-step", b"unlocked-acknowledged\n").map_err(|_| ())?;
    if matches!(
        case.as_slice(),
        b"native-unlock-gtk-contact"
            | b"native-unlock-gtk-contact-cancel"
            | b"native-unlock-gtk-contact-expiry"
            | b"native-unlock-gtk-contact-source"
            | b"native-unlock-gtk-contact-display-stepped"
            | b"native-unlock-gtk-contact-send"
    ) {
        return contact_campaign::run(&surface, &widgets, &display, &case, deadline);
    }
    if reopening {
        return reopened_abandonment_history(
            &surface,
            &widgets,
            case == b"native-unlock-gtk-recovered-abandonment-before-write-reopen",
            deadline,
        );
    }
    if recovered_reopen {
        return joined_abandonment(&surface, &widgets, deadline);
    }
    if case == b"native-unlock-gtk-abandonment" {
        return joined_abandonment(&surface, &widgets, deadline);
    }
    if matches!(
        case.as_slice(),
        b"native-unlock-gtk-content"
            | b"native-unlock-gtk-content-lock"
            | b"native-unlock-gtk-content-source"
            | b"native-unlock-gtk-content-display"
            | b"native-unlock-gtk-content-display-stepped"
            | b"native-unlock-gtk-content-catalogue"
            | b"native-unlock-gtk-content-messages"
            | b"native-unlock-gtk-content-expiry"
            | b"native-unlock-gtk-content-manual-lock"
            | b"native-unlock-gtk-content-literal"
            | b"native-unlock-gtk-content-expiry-paint"
    ) {
        return joined_content(&surface, &widgets, &display, &case, deadline);
    }
    if matches!(
        case.as_slice(),
        b"native-unlock-gtk-manual-lock"
            | b"native-unlock-gtk-reunlock"
            | b"native-unlock-gtk-reunlock-cooldown"
            | b"native-unlock-gtk-manual-lock-display"
            | b"native-unlock-gtk-manual-lock-display-stepped"
    ) {
        pump_until(deadline, || {
            if surface.is_closed() {
                return Err(());
            }
            Ok(std::fs::read("/prompt-release").map_err(|_| ())? == b"lock\n")
        })?;
        std::fs::write("/native-peer-phase", b"gtk-lock-requesting").map_err(|_| ())?;
        widgets.lock.emit_clicked();
        if surface.is_closed()
            || widgets.refresh.is_sensitive()
            || widgets.unlock.is_sensitive()
            || widgets.lock.is_sensitive()
            || widgets.detach.is_sensitive()
            || !widgets.selections([false; 4])
            || widgets.status.label().as_str() != "Locking selected profile…"
        {
            return Err(());
        }
        widgets.lock.emit_clicked(); // insensitive signal cannot duplicate work
        if matches!(
            case.as_slice(),
            b"native-unlock-gtk-manual-lock-display"
                | b"native-unlock-gtk-manual-lock-display-stepped"
        ) {
            std::fs::write("/native-peer-phase", b"gtk-lock-pending").map_err(|_| ())?;
            display.close();
            std::fs::write("/native-peer-phase", b"gtk-display-closed").map_err(|_| ())?;
            if !surface.is_closed()
                || widgets.lock.is_sensitive()
                || widgets.unlock.is_sensitive()
                || widgets.refresh.is_sensitive()
                || widgets.detach.is_sensitive()
                || !widgets.selections([false; 4])
                || widgets.status.label().as_str() != CLOSED
                || surface.poll_mapping().is_ok()
            {
                return Err(());
            }
            std::fs::write("/native-peer-phase", b"gtk-display-checked").map_err(|_| ())?;
            std::fs::write("/native-peer-step", b"gtk-retired\n").map_err(|_| ())?;
            return Ok(());
        }
        pump_until(deadline, || {
            if surface.is_closed() || widgets.lock.is_sensitive() {
                return Err(());
            }
            let complete = selection_observed(&surface, &widgets, WATCHING_LABELS[0])?;
            Ok(complete && widgets.unlock.is_sensitive())
        })?;
        widgets.lock.emit_clicked();
        if surface.is_closed() || widgets.lock.is_sensitive() || !widgets.unlock.is_sensitive() {
            return Err(());
        }
        std::fs::write("/native-peer-step", b"locked-acknowledged\n").map_err(|_| ())?;
        if matches!(
            case.as_slice(),
            b"native-unlock-gtk-reunlock" | b"native-unlock-gtk-reunlock-cooldown"
        ) {
            pump_until(deadline, || {
                if surface.is_closed()
                    || !widgets.unlock.is_sensitive()
                    || widgets.lock.is_sensitive()
                {
                    return Err(());
                }
                Ok(std::fs::read("/prompt-release").map_err(|_| ())? == b"unlock-again\n")
            })?;
            widgets.unlock.emit_clicked();
            widgets.unlock.emit_clicked(); // duplicate emission remains inert
            if surface.is_closed()
                || widgets.unlock.is_sensitive()
                || widgets.lock.is_sensitive()
                || widgets.refresh.is_sensitive()
                || widgets.detach.is_sensitive()
                || !widgets.selections([false; 4])
                || widgets.status.label().as_str() != "Requesting authenticated unlock…"
            {
                return Err(());
            }
            std::fs::write("/native-peer-step", b"reunlock-requested\n").map_err(|_| ())?;
            if case == b"native-unlock-gtk-reunlock" {
                pump_until(deadline, || {
                    if surface.is_closed()
                        || widgets.unlock.is_sensitive()
                        || !widgets.selections([false; 4])
                    {
                        return Err(());
                    }
                    Ok(
                        matches!(widgets.status.label().as_str(), WATCHING | SNAPSHOT)
                            && widgets.lock.is_sensitive()
                            && widgets.refresh.is_sensitive()
                            && widgets.detach.is_sensitive(),
                    )
                })?;
                std::fs::write("/native-peer-step", b"reunlocked-acknowledged\n")
                    .map_err(|_| ())?;
            }
        }
        pump_until(deadline, || Ok(surface.is_closed()))?;
        return Err(());
    }
    if matches!(
        case.as_slice(),
        b"native-unlock-gtk" | b"native-unlock-gtk-lock"
    ) {
        // Normal parent cancellation/source revocation must retire this exact
        // live GTK process. No local success or detach witness is manufactured.
        pump_until(deadline, || Ok(surface.is_closed()))?;
        return Err(());
    }
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(std::fs::read("/prompt-release").map_err(|_| ())? == b"retire\n")
    })?;
    if matches!(
        case.as_slice(),
        b"native-unlock-gtk-display-close" | b"native-unlock-gtk-display-close-stepped"
    ) {
        display.close();
    } else {
        // Force a stale widget property, not model permission. Revoke from the
        // new Unlock setter itself; all following setters and the post-paint
        // mapping check must see that synchronous loss without another tick.
        widgets.unlock.set_sensitive(true);
        let fired = Rc::new(Cell::new(false));
        let observed = fired.clone();
        let closing = display.clone();
        let handler = widgets
            .unlock
            .connect_notify_local(Some("sensitive"), move |button, _| {
                if !button.is_sensitive() && !observed.replace(true) {
                    closing.close();
                }
            });
        let refused = surface.poll_mapping().is_err();
        widgets.unlock.disconnect(handler);
        if !refused || !fired.get() {
            return Err(());
        }
    }
    if !surface.is_closed()
        || widgets.refresh.is_sensitive()
        || widgets.unlock.is_sensitive()
        || widgets.lock.is_sensitive()
        || widgets.detach.is_sensitive()
        || !widgets.selections([false; 4])
        || widgets.status.label().as_str() != CLOSED
        || surface.poll_mapping().is_ok()
    {
        return Err(());
    }
    std::fs::write("/native-peer-step", b"gtk-retired\n").map_err(|_| ())?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "Keep startup, live surfaces and final terminal refusal in one owned scope"
)]
fn run() -> Result<(), ()> {
    let deadline = Instant::now().checked_add(TIMEOUT).ok_or(())?;
    let pool = Rc::new(RefCell::new(StoragePoolV1::new().map_err(|_| ())?));
    let storage = pool.borrow_mut().attach().map_err(|_| ())?;
    #[cfg(not(feature = "linux-gtk-renderer-startup-evidence"))]
    let entry = LinuxGuiPeerV1::from_inherited_trusted_desktop_bootstrap(storage);
    #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
    let entry =
        LinuxGuiPeerV1::from_inherited_trusted_desktop_bootstrap_with_renderer_startup(storage);
    let (mut peer, desktop) = entry
        // Fixed constructor-refusal witness: no later marker/path/GTK
        // failure can impersonate this stage. Failed entry is terminal.
        .unwrap_or_else(|_| process::exit(72));
    let case = fixture_case()?;
    let socket = socket_path()?;
    // This comparison confines test markers to the runner's synthetic socket.
    // Runtime selection comes from the parent's explicit one-variable profile,
    // not this compiled fixture path and never a compositor-authority claim.
    if desktop.socket_path() != socket {
        return Err(());
    }
    if case == "joined-unlock" {
        #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
        return joined_unlock(peer, &desktop, deadline);
        #[cfg(not(feature = "linux-gtk-renderer-startup-evidence"))]
        return Err(());
    }
    let runtime = Path::new(socket).parent().ok_or(())?;
    let start = runtime.join("profile-start");
    let close = runtime.join("profile-close");
    let retiring = runtime.join("profile-retiring");
    absent(&start)?;
    absent(&close)?;
    absent(&runtime.join("profile-populated"))?;
    absent(&runtime.join("profile-close-requested"))?;
    absent(&runtime.join("profile-close-aborted"))?;
    absent(&runtime.join("profile-mapping-refused"))?;
    absent(&runtime.join("profile-storage-lost"))?;
    absent(&runtime.join("profile-display-closed"))?;
    absent(&runtime.join("profile-detaching"))?;
    absent(&runtime.join("profile-detached"))?;
    absent(&retiring)?;
    absent(&runtime.join("profile-detach-closed"))?;
    absent(&runtime.join("profile-detach-expired"))?;
    absent(&runtime.join("profile-detach-revoked"))?;
    absent(&runtime.join("profile-reaped"))?;
    absent(&runtime.join("profile-exit-success"))?;
    for name in OBSERVATION_MARKERS {
        absent(&runtime.join(name))?;
    }
    // No GTK initialization/thread/display descriptor exists at secure entry.
    // The parent remains responsible for its original startup/lifecycle bounds.
    prepare_peer(&mut peer, deadline)?;
    let display = open_trusted_desktop_wayland_v1(&desktop).map_err(|_| ())?;
    #[cfg(not(feature = "linux-gtk-renderer-startup-evidence"))]
    let surface = GtkProfileSurfaceV1::new(peer, &display).map_err(|_| ())?;
    #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
    let surface = GtkProfileSurfaceV1::new_with_renderer_startup(peer, &display).map_err(|_| ())?;
    let widgets = find_widgets()?;
    #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
    if surface.poll_mapping().map_err(|_| ())? != GtkSurfaceMappingV1::Pending
        || widgets.refresh.is_sensitive()
        || widgets.unlock.is_sensitive()
        || widgets.detach.is_sensitive()
        || !widgets.selections([false; 4])
    {
        return Err(());
    }
    surface.present();
    pump_until(deadline, || {
        // This case exercises timer-only Report and acceptance. Other cases
        // exercise explicit mapping polls as well as cooperative timer progress.
        let timer_only =
            cfg!(feature = "linux-gtk-renderer-startup-evidence") && case == "detach-empty";
        let mapped = if timer_only {
            widgets.window.is_mapped() && !surface.is_closed()
        } else {
            surface.poll_mapping().map_err(|_| ())? == GtkSurfaceMappingV1::Mapped
        };
        Ok(mapped
            && widgets.status.label().as_str() == CONNECTED
            && widgets.refresh.is_sensitive()
            && widgets.detach.is_sensitive()
            && widgets.selections([false; 4]))
    })?;
    marker(&runtime.join("profile-mapped"), deadline)?;
    // Timing-only harness rendezvous, not protocol/display/native authority.
    // No profile action or deliberate display loss precedes parent readiness.
    pump_until(deadline, || Ok(exact_marker(&start)))?;
    if case == "close-busy" {
        return busy_close(&surface, &widgets, runtime, deadline);
    }
    if matches!(
        case,
        "detach"
            | "detach-empty"
            | "detach-expired"
            | "detach-source-lock"
            | "close-button"
            | "close-window"
    ) {
        terminal_detach(case, &surface, &widgets, deadline)?;
    } else if matches!(case, "normal" | "source-lock") {
        profile_cycles(&surface, &widgets, deadline)?;
        marker(&runtime.join("profile-complete"), deadline)?;
    } else {
        refresh_profiles(&surface, &widgets, deadline)?;
        marker(&runtime.join("profile-populated"), deadline)?;
        pump_until(deadline, || Ok(exact_marker(&close)))?;
        if case == "display-close" {
            // The parent pauses protocol driving at this barrier. Queue the
            // first release, then close synchronously without pumping its ACK.
            begin_refresh(&widgets)?;
        }
        if matches!(
            case,
            "poll-display-mismatch"
                | "poll-reentrant-display-close"
                | "poll-reentrant-storage-loss"
        ) {
            poll_mapping_refusal(case, &surface, &widgets, &display, &pool, deadline)?;
            if case == "poll-reentrant-display-close" {
                marker(&runtime.join("profile-display-closed"), deadline)?;
            } else {
                absent(&runtime.join("profile-display-closed"))?;
            }
            if case == "poll-reentrant-storage-loss" {
                marker(&runtime.join("profile-storage-lost"), deadline)?;
            }
            marker(&runtime.join("profile-mapping-refused"), deadline)?;
        } else {
            display_close(case, &surface, &widgets, &display, deadline)?;
            marker(&runtime.join("profile-display-closed"), deadline)?;
        }
    }
    if matches!(case, "detach-expired" | "detach-source-lock") {
        retire(surface, widgets, deadline)?;
        if !display.is_closed() {
            display.close();
        }
        return hold_after_detach(runtime, deadline);
    }
    if matches!(
        case,
        "detach" | "detach-empty" | "close-button" | "close-window"
    ) {
        // Detach has no parent-retirement barrier.  The surface's weak handles
        // are retired only after the final receipt label was observed.
        retire(surface, widgets, deadline)?;
        marker(&runtime.join("profile-retire-ready"), deadline)?;
    } else {
        // The parent retains, but stops polling, its owned attachment before
        // this deliberate close. In source-lock it never releases this
        // barrier: the selected-source fault must terminate the actual child.
        pump_until(deadline, || Ok(exact_marker(&retiring)))?;
        marker(&runtime.join("profile-retire-ready"), deadline)?;
        retire(surface, widgets, deadline)?;
    }
    if !display.is_closed() {
        display.close();
    }
    // Negative once-only startup probe is last: expected refusal is followed
    // only by local drops/process exit, never continued surface use or retry.
    if open_trusted_desktop_wayland_v1(&desktop).is_ok() {
        return Err(());
    }
    (Instant::now() < deadline).then_some(()).ok_or(())
}

fn main() {
    if run().is_err() {
        process::exit(71);
    }
}
