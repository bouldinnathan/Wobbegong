//! Fixed profile and bounded reading controls; no caller commands or providers.
use crate::{
    GtkControlErrorV1, GtkSurfaceMappingV1,
    profiles::{ContentAction, ContentPaintState, Profiles},
    surface::{CallbackState, Retire, display_live},
};
use gtk::{gdk, glib, prelude::*};
use session::LinuxGuiPeerV1;
use std::{
    cell::RefCell,
    fmt,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
    time::Duration,
};

#[path = "profile_compose_surface.rs"]
mod compose;
#[path = "profile_contact_surface.rs"]
mod contact;
#[path = "profile_send_surface.rs"]
mod send;

impl Retire for Profiles {
    fn retire(&mut self) {
        self.close();
    }
}

struct Controls {
    status: gtk::Label,
    refresh: gtk::Button,
    select: [gtk::Button; 4],
    unlock: gtk::Button,
    lock: gtk::Button,
    detach: gtk::Button,
    recover: gtk::Button,
    content: ContentControls,
}
#[derive(Clone, Copy)]
enum Click {
    List,
    Select(u8),
    Unlock,
    Lock,
    Detach,
    Recover,
    Content(ContentAction),
}
impl Controls {
    fn paint(&self, state: &CallbackState<Profiles>) {
        // No borrow crosses GTK: each setter can synchronously invoke callbacks.
        let label = state
            .value
            .try_borrow()
            .map_or("Connection closed. Private actions unavailable.", |value| {
                value.label()
            });
        self.status.set_text(label);
        self.refresh
            .set_sensitive(Self::enabled(state, Click::List));
        for (ordinal, button) in (1..=4).zip(&self.select) {
            // Re-evaluate after EVERY preceding setter, not one cached snapshot.
            button.set_sensitive(Self::enabled(state, Click::Select(ordinal)));
        }
        self.unlock
            .set_sensitive(Self::enabled(state, Click::Unlock));
        self.lock.set_sensitive(Self::enabled(state, Click::Lock));
        self.detach
            .set_sensitive(Self::enabled(state, Click::Detach));
        self.recover
            .set_sensitive(Self::enabled(state, Click::Recover));
        self.content.paint(state);
    }
    fn enabled(state: &CallbackState<Profiles>, action: Click) -> bool {
        !state.failed.get()
            && state.value.try_borrow().is_ok_and(|value| match action {
                Click::List | Click::Detach => value.can_list(),
                Click::Select(slot) => value.can_select(slot),
                Click::Unlock => value.can_unlock(),
                Click::Lock => value.can_lock(),
                Click::Recover => value.can_recover(),
                Click::Content(action) => value.can_content(action),
            })
    }
    fn clear(&self) {
        self.status.set_text("");
        self.refresh.set_sensitive(false);
        for button in &self.select {
            button.set_sensitive(false);
        }
        self.unlock.set_sensitive(false);
        self.lock.set_sensitive(false);
        self.detach.set_sensitive(false);
        self.recover.set_sensitive(false);
        self.content.clear();
    }
}

struct ContentControls {
    status: gtk::Label,
    browse: gtk::Button,
    next_catalogue: gtk::Button,
    conversations: [gtk::Button; 4],
    messages: [gtk::Label; 4],
    next_messages: gtk::Button,
    back_messages: gtk::Button,
    clear: gtk::Button,
    journal: gtk::Button,
    previous_journal: gtk::Button,
    next_journal: gtk::Button,
    abandon: gtk::Button,
    contact: contact::Controls,
    compose: compose::Controls,
    send: send::Controls,
}
impl ContentControls {
    fn widgets() -> (gtk::Box, Self) {
        let layout = gtk::Box::new(gtk::Orientation::Vertical, 8);
        let status = gtk::Label::new(None);
        let browse = gtk::Button::with_label("Browse conversations");
        let next_catalogue = gtk::Button::with_label("Next conversations");
        let conversations = std::array::from_fn(|_| {
            let button = gtk::Button::with_label("");
            button.set_use_underline(false);
            button
        });
        let messages = std::array::from_fn(|_| {
            let label = gtk::Label::new(None);
            label.set_use_markup(false);
            label.set_use_underline(false);
            label.set_selectable(false);
            label.set_wrap(true);
            label.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            label.set_xalign(0.0);
            label.set_max_width_chars(80);
            label
        });
        let next_messages = gtk::Button::with_label("Next messages");
        let back_messages = gtk::Button::with_label("Back to messages");
        let clear = gtk::Button::with_label("Clear content");
        let journal = gtk::Button::with_label("Contact verification history");
        let previous_journal = gtk::Button::with_label("Previous history rows");
        let next_journal = gtk::Button::with_label("Next history rows");
        let abandon = gtk::Button::with_label("Continue to authentication");
        let (contact_box, contact) = contact::Controls::widgets();
        let (compose_box, compose) = compose::Controls::widgets();
        let (send_button, send) = send::Controls::widgets();
        layout.append(&status);
        layout.append(&browse);
        layout.append(&next_catalogue);
        for button in &conversations {
            layout.append(button);
        }
        for label in &messages {
            layout.append(label);
        }
        layout.append(&next_messages);
        layout.append(&back_messages);
        layout.append(&compose_box);
        layout.append(&send_button);
        layout.append(&clear);
        for button in [&journal, &previous_journal, &next_journal, &abandon] {
            layout.append(button);
        }
        layout.append(&contact_box);
        (
            layout,
            Self {
                status,
                browse,
                next_catalogue,
                conversations,
                messages,
                next_messages,
                back_messages,
                clear,
                journal,
                previous_journal,
                next_journal,
                abandon,
                contact,
                compose,
                send,
            },
        )
    }
    fn clear(&self) {
        self.send.clear();
        self.contact.clear();
        self.compose.clear();
        self.status.set_text("");
        for button in [
            &self.browse,
            &self.next_catalogue,
            &self.next_messages,
            &self.back_messages,
            &self.clear,
            &self.journal,
            &self.previous_journal,
            &self.next_journal,
            &self.abandon,
        ] {
            button.set_sensitive(false);
        }
        for button in &self.conversations {
            button.set_label("");
            button.set_sensitive(false);
        }
        for label in &self.messages {
            label.set_text("");
        }
    }
    fn paint(&self, state: &CallbackState<Profiles>) {
        self.send.clear();
        self.contact.paint(state);
        self.compose.paint(state);
        let mut painting = state
            .value
            .try_borrow()
            .ok()
            .and_then(|value| value.content_paint_state());
        let label = state
            .value
            .try_borrow()
            .map_or("", |value| value.content_label());
        self.status.set_text(label);
        for (button, action) in [
            (&self.browse, ContentAction::List),
            (&self.next_catalogue, ContentAction::NextList),
            (&self.next_messages, ContentAction::NextMessages),
            (&self.back_messages, ContentAction::BackMessages),
            (&self.clear, ContentAction::Clear),
            (&self.journal, ContentAction::Journal),
            (&self.previous_journal, ContentAction::PreviousJournal),
            (&self.next_journal, ContentAction::NextJournal),
            (&self.abandon, ContentAction::Abandon),
        ] {
            button.set_sensitive(Controls::enabled(state, Click::Content(action)));
        }
        for (index, slot) in (0..4_u8).enumerate() {
            if !Self::paint_row(state, &mut painting, index, true, |text| {
                self.conversations[index].set_label(text);
            }) {
                self.clear();
                return;
            }
            self.conversations[index].set_sensitive(Controls::enabled(
                state,
                Click::Content(ContentAction::Open(slot)),
            ));
            if !Self::paint_row(state, &mut painting, index, false, |text| {
                self.messages[index].set_text(text);
            }) {
                self.clear();
                return;
            }
        }
        let mut current = false;
        if !state.operate(|value| {
            current = value.content_checked(painting)?;
            Ok(())
        }) || !current
        {
            self.clear();
        } else {
            self.send.paint(state, painting);
        }
    }
    fn paint_row(
        state: &CallbackState<Profiles>,
        painting: &mut Option<ContentPaintState>,
        index: usize,
        catalogue: bool,
        setter: impl FnOnce(&str),
    ) -> bool {
        let mut row = None;
        if !state.operate(|value| {
            row = value.content_row(index, catalogue)?;
            Ok(())
        }) {
            return false;
        }
        // The model/view borrow is released before GTK can invoke callbacks.
        // Exactly one bounded, zeroizing temporary crosses this setter. A
        // synchronous close/action/loss may revoke it; recheck immediately.
        if let Some((row_state, text)) = row {
            if painting.is_some_and(|original| original != row_state) {
                return false;
            }
            *painting = Some(row_state);
            setter(&text);
            let mut current = false;
            state.operate(|value| {
                current = value.content_painted(row_state)?;
                Ok(())
            }) && current
        } else {
            setter("");
            !state.failed.get()
        }
    }
}

/// Evidence-only profile controls over an owned encrypted peer.
///
/// The dedicated renderer must claim its `LinuxGuiPeerV1` before GTK initialization
/// or extra descriptors and separately establish its display. This surface does
/// not authenticate a compositor, admit a human or authorize unlock. It accepts
/// no caller command, reference, path, token or provider result. Fixed reading
/// controls copy bounded literal rows only from current encrypted peer views,
/// with a fresh check after every content setter. Reference names
/// remain attachment-scoped internal state, retired on selection, loss and close.
/// Selection retirement installs a content-free lifecycle subscription. Its
/// installation label is historical, not a fresh lifecycle snapshot. Updates use
/// checked borrows, never native authorization. Refresh/Unlock/Lock/Detach first stop that
/// subscription and require Stopped End; the same peer retains any older consume
/// controls under their original ages and suppresses their output after End.
/// Unlock only requests the core's separately enabled authenticated native path;
/// ordinary parents refuse it. No credential enters this surface. Successful
/// Unlock needs the exact Unlocked view and applied ACK, then a new subscription.
/// Lock similarly waits for the exact Locked view and applied ACK before a new
/// subscription. It claims neither secure erasure nor protection from the OS.
/// Reading keeps the original view lifetime; no GTK copy or backing charge
/// extends it. Clearing/navigation ACKs the old view and releases exact unused
/// names before the next request. Lock waits for this local retirement when a
/// view is displayed; Close abandons active content and retires the attachment.
/// Toolkit/OS copies are not retractable or covered by a total-memory guarantee.
/// Terminal detach disables further actions before queueing and waits for the
/// exact Unacknowledged view and applied retirement receipt before local close.
/// Ordinary window/Close-button closing uses that path when idle. Busy or lost
/// connections close immediately without claiming Detach; repeated close requests
/// during Detach do not start new work. Explicit owner `close` remains immediate.
/// This is not a Quiesced result or proof of complete worker/GUI cleanup.
///
/// The caller owns the initialized default display and main loop. Blocking GTK
/// callbacks can delay polling; this is not preemptible clearing or key erasure.
pub struct GtkProfileSurfaceV1 {
    window: gtk::Window,
    controls: Rc<Controls>,
    state: Rc<CallbackState<Profiles>>,
    timer: Rc<RefCell<Option<glib::SourceId>>>,
    display: glib::WeakRef<gdk::Display>,
    display_closed: Option<glib::SignalHandlerId>,
}
impl fmt::Debug for GtkProfileSurfaceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GtkProfileSurfaceV1([REDACTED])")
    }
}

fn widgets(display: &gdk::Display) -> (gtk::Window, Rc<Controls>, gtk::Button) {
    let window = gtk::Window::builder()
        .title("Wobbegong — encrypted profiles")
        .default_width(560)
        .default_height(480)
        .build();
    window.set_display(display);
    let layout = gtk::Box::new(gtk::Orientation::Vertical, 12);
    layout.set_margin_top(24);
    layout.set_margin_bottom(24);
    layout.set_margin_start(24);
    layout.set_margin_end(24);
    let note = gtk::Label::new(Some(
        "Unlock a profile to browse conversations and contact verification history.",
    ));
    note.set_wrap(true);
    let status = gtk::Label::new(None);
    status.set_wrap(true);
    let refresh = gtk::Button::with_label("Refresh profiles");
    let select = [
        "Select profile 1",
        "Select profile 2",
        "Select profile 3",
        "Select profile 4",
    ]
    .map(gtk::Button::with_label);
    let unlock = gtk::Button::with_label("Unlock selected profile");
    let lock = gtk::Button::with_label("Lock selected profile");
    let detach = gtk::Button::with_label("Detach and close");
    let recover = gtk::Button::with_label("Open account recovery");
    recover.set_visible(cfg!(feature = "linux-gtk-profile-recovery-entry"));
    let close = gtk::Button::with_label("Close");
    layout.append(&note);
    layout.append(&status);
    layout.append(&refresh);
    for button in &select {
        layout.append(button);
    }
    layout.append(&unlock);
    layout.append(&lock);
    layout.append(&recover);
    layout.append(&detach);
    layout.append(&close);
    let (content_layout, content) = ContentControls::widgets();
    layout.append(&content_layout);
    // Content must not force the toplevel beyond the compositor's configured
    // size. Keep both axes scrollable, including long literal peer identities.
    let scroll = gtk::ScrolledWindow::new();
    scroll.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
    scroll.set_child(Some(&layout));
    window.set_child(Some(&scroll));
    (
        window,
        Rc::new(Controls {
            status,
            refresh,
            select,
            unlock,
            lock,
            detach,
            recover,
            content,
        }),
        close,
    )
}

fn connect_action(
    button: &gtk::Button,
    action: Click,
    state: &Rc<CallbackState<Profiles>>,
    controls: &Rc<Controls>,
    display: &gdk::Display,
    window: &gtk::Window,
    timer: &Rc<RefCell<Option<glib::SourceId>>>,
) {
    let state = state.clone();
    // Widgets must not hold an owning cycle back through their signal handlers.
    let controls = Rc::downgrade(controls);
    let display = display.downgrade();
    let window = window.downgrade();
    let timer = timer.clone();
    button.connect_clicked(move |_| {
        let result = catch_unwind(AssertUnwindSafe(|| {
            state.operate(|value| {
                if !display_live(&display) {
                    return Err(());
                }
                // Recheck peer/clock/control loss before admitting even a click.
                value.tick()?;
                match action {
                    Click::List => value.list(),
                    Click::Select(slot) => value.select(slot),
                    Click::Unlock => value.unlock(),
                    Click::Lock => value.lock(),
                    Click::Detach => value.detach(),
                    Click::Recover => value.recover(),
                    Click::Content(action) => value.content_action(action),
                }
            });
            if let Some(controls) = controls.upgrade() {
                if paint_and_retire(&state, &controls, &window) {
                    stop_timer(&timer);
                } else {
                    contact::show_picker(&state, &controls, &display, &window, &timer);
                }
            }
        }));
        if result.is_err() {
            state.operate(|_| Err(()));
        }
    });
}

fn paint_and_retire(
    state: &CallbackState<Profiles>,
    controls: &Controls,
    window: &glib::WeakRef<gtk::Window>,
) -> bool {
    controls.paint(state);
    // A label/sensitivity callback may already have revoked or closed us.
    // No borrow crosses painting or window destruction; never cache permission
    // before a setter, and never turn an ACK queue result into receipt success.
    if !state.failed.get() && state.value.try_borrow().is_ok_and(|value| value.detached()) {
        state.operate(|value| {
            value.close();
            Ok(())
        });
        if let Some(window) = window.upgrade() {
            window.destroy();
        }
        controls.paint(state);
        return true;
    }
    false
}

fn stop_timer(timer: &RefCell<Option<glib::SourceId>>) {
    let source = timer.borrow_mut().take();
    if let Some(source) = source {
        source.remove();
    }
}

// Repeated GLib timeouts can use the dispatch's cached clock when rescheduling.
// A slow priority-zero tick can therefore be immediately ready again and starve
// lower-priority GTK painting. Arm a fresh one-shot AFTER work, retaining the
// same priority and five-ms interval. Operation/source deadlines remain in their
// existing owners; this is a cooperative scheduling gap, not a renewed deadline.
fn arm_poll_timer(timer: &Rc<RefCell<Option<glib::SourceId>>>, tick: Rc<dyn Fn() -> bool>) {
    assert!(timer.borrow().is_none());
    let registration = timer.clone();
    let source = glib::timeout_add_local_once(Duration::from_millis(5), move || {
        let live = tick();
        // Keep this source registered through the callback, so reentrant close
        // can remove it. A removed source MUST NOT acquire a replacement even
        // if the caller subsequently returns true.
        let registered = registration.borrow_mut().take().is_some();
        if live && registered {
            arm_poll_timer(&registration, tick);
        }
    });
    *timer.borrow_mut() = Some(source);
}

fn window_close(
    state: &CallbackState<Profiles>,
    controls: &Controls,
    display: &glib::WeakRef<gdk::Display>,
    window: &glib::WeakRef<gtk::Window>,
    timer: &RefCell<Option<glib::SourceId>>,
) -> glib::Propagation {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut defer = false;
        let live = state.operate(|value| {
            if !display_live(display) {
                return Err(());
            }
            // Loss/expiry wins over both initial and repeated closing intent.
            // Peer polling retains its existing original clocks and limits.
            value.tick()?;
            defer = value.window_close()?;
            Ok(())
        });
        if live && defer {
            if paint_and_retire(state, controls, window) {
                stop_timer(timer);
                // The exact terminal receipt already destroyed this window.
                return glib::Propagation::Stop;
            }
            // Painting may synchronously revoke the display or peer. Never
            // leave a failed connection alive merely because intent was queued.
            if !state.failed.get() && state.value.try_borrow().is_ok_and(|value| !value.closed()) {
                return glib::Propagation::Stop;
            }
        }
        stop_timer(timer);
        controls.paint(state);
        glib::Propagation::Proceed
    }));
    result.unwrap_or_else(|_| {
        state.operate(|_| Err(()));
        stop_timer(timer);
        glib::Propagation::Proceed
    })
}

fn connect_controls(
    state: &Rc<CallbackState<Profiles>>,
    controls: &Rc<Controls>,
    display: &gdk::Display,
    window: &gtk::Window,
    timer: &Rc<RefCell<Option<glib::SourceId>>>,
) {
    compose::connect(
        state,
        controls,
        &display.downgrade(),
        &window.downgrade(),
        timer,
    );
    send::connect(
        state,
        controls,
        &display.downgrade(),
        &window.downgrade(),
        timer,
    );
    for (button, action) in [
        (&controls.content.contact.import, ContentAction::Import),
        (
            &controls.content.contact.invite,
            ContentAction::ChooseInvite,
        ),
        (
            &controls.content.contact.history,
            ContentAction::ChooseHistory,
        ),
        (&controls.content.contact.compare, ContentAction::Compare),
        (&controls.content.contact.confirm, ContentAction::Confirm),
        (&controls.content.contact.open, ContentAction::OpenContact),
        (&controls.content.browse, ContentAction::List),
        (&controls.content.next_catalogue, ContentAction::NextList),
        (&controls.content.next_messages, ContentAction::NextMessages),
        (&controls.content.back_messages, ContentAction::BackMessages),
        (&controls.content.clear, ContentAction::Clear),
        (&controls.content.journal, ContentAction::Journal),
        (
            &controls.content.previous_journal,
            ContentAction::PreviousJournal,
        ),
        (&controls.content.next_journal, ContentAction::NextJournal),
        (&controls.content.abandon, ContentAction::Abandon),
    ] {
        connect_action(
            button,
            Click::Content(action),
            state,
            controls,
            display,
            window,
            timer,
        );
    }
    for (slot, button) in (0..4).zip(&controls.content.conversations) {
        connect_action(
            button,
            Click::Content(ContentAction::Open(slot)),
            state,
            controls,
            display,
            window,
            timer,
        );
    }
    connect_action(
        &controls.refresh,
        Click::List,
        state,
        controls,
        display,
        window,
        timer,
    );
    for (ordinal, button) in (1..=4).zip(&controls.select) {
        connect_action(
            button,
            Click::Select(ordinal),
            state,
            controls,
            display,
            window,
            timer,
        );
    }
    for (button, action) in [
        (&controls.unlock, Click::Unlock),
        (&controls.lock, Click::Lock),
        (&controls.detach, Click::Detach),
        (&controls.recover, Click::Recover),
    ] {
        connect_action(button, action, state, controls, display, window, timer);
    }
}

fn loss_handler(
    display: &gdk::Display,
    state: &Rc<CallbackState<Profiles>>,
    controls: &Rc<Controls>,
    window: &gtk::Window,
) -> glib::SignalHandlerId {
    let state = state.clone();
    let controls = Rc::downgrade(controls);
    let window = window.downgrade();
    display.connect_closed(move |_, _| {
        state.operate(|_| Err(()));
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if let Some(controls) = controls.upgrade() {
                controls.paint(&state);
            }
            if let Some(window) = window.upgrade() {
                // Also handles display close nested inside window destruction.
                if let Some(renderer) = window.renderer() {
                    renderer.unrealize();
                }
                window.destroy();
            }
        }));
    })
}

fn mapping_display(
    display: &glib::WeakRef<gdk::Display>,
    window: &gtk::Window,
) -> Result<gdk::Display, ()> {
    if !gtk::is_initialized_main_thread() {
        return Err(());
    }
    let display = display.upgrade().ok_or(())?;
    if display.is_closed()
        || gdk::Display::default().as_ref() != Some(&display)
        || gtk::prelude::WidgetExt::display(window) != display
    {
        return Err(());
    }
    Ok(display)
}

// Shared by explicit polling and the cooperative timer. No model borrow
// crosses painting: a setter may synchronously destroy/revoke the surface.
fn poll_surface(
    state: &CallbackState<Profiles>,
    controls: &Controls,
    display: &glib::WeakRef<gdk::Display>,
    window: &glib::WeakRef<gtk::Window>,
) -> Result<GtkSurfaceMappingV1, ()> {
    let owned_window = window.upgrade().ok_or(())?;
    if !state.operate(|value| {
        mapping_display(display, &owned_window)?;
        if value.closed() {
            return Err(());
        }
        value.tick()
    }) || paint_and_retire(state, controls, window)
    {
        return Err(());
    }
    let mut mapping = GtkSurfaceMappingV1::Pending;
    let live = state.operate(|value| {
        let display = mapping_display(display, &owned_window)?;
        if value.closed() || value.detached() {
            return Err(());
        }
        if value.mapping_ready()? && owned_window.is_mapped() {
            let native = owned_window.surface().ok_or(())?;
            if native.is_destroyed() || native.display() != display {
                return Err(());
            }
            #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
            value.mapped()?;
            mapping = GtkSurfaceMappingV1::Mapped;
        }
        Ok(())
    });
    live.then_some(mapping).ok_or(())
}

impl GtkProfileSurfaceV1 {
    /// Construct fixed controls on the caller's initialized, selected display.
    /// # Errors
    /// Wrong thread, uninitialized/closed/nondefault display or closed peer.
    /// Consumed peer ownership closes on refusal; no fallback is attempted.
    pub fn new(peer: LinuxGuiPeerV1, display: &gdk::Display) -> Result<Self, GtkControlErrorV1> {
        Self::build(Profiles::new(peer), display)
    }

    /// Own a still-unreported renderer-suite peer and report this public window.
    ///
    /// Both polling and the timer report only after synchronous widget-property
    /// callbacks and fresh exact-window/default-display/native-surface checks.
    /// These checks do not observe a rendered frame. Mapping/Report queueing
    /// is not core acceptance: all profile actions stay disabled until Accepted.
    /// This neither authenticates a compositor nor admits human/private output.
    /// # Errors
    /// Legacy/reported/ready peer, GTK/display failure, or original startup expiry.
    #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
    pub fn new_with_renderer_startup(
        peer: LinuxGuiPeerV1,
        display: &gdk::Display,
    ) -> Result<Self, GtkControlErrorV1> {
        Self::build(
            Profiles::with_renderer_startup(peer).map_err(|()| GtkControlErrorV1)?,
            display,
        )
    }

    fn build(profiles: Profiles, display: &gdk::Display) -> Result<Self, GtkControlErrorV1> {
        if !gtk::is_initialized_main_thread()
            || display.is_closed()
            || gdk::Display::default().as_ref() != Some(display)
            || profiles.closed()
        {
            return Err(GtkControlErrorV1);
        }
        let (window, controls, close) = widgets(display);
        let state = Rc::new(CallbackState::new(profiles));
        let timer = Rc::new(RefCell::new(None));
        controls.paint(&state);
        connect_controls(&state, &controls, display, &window, &timer);
        let close_state = state.clone();
        let close_window = window.downgrade();
        close.connect_clicked(move |_| {
            let result = catch_unwind(AssertUnwindSafe(|| {
                if let Some(window) = close_window.upgrade() {
                    window.close();
                } else {
                    close_state.operate(|_| Err(()));
                }
            }));
            if result.is_err() {
                close_state.operate(|_| Err(()));
            }
        });
        let close_state = state.clone();
        let close_controls = Rc::downgrade(&controls);
        let close_display = display.downgrade();
        let close_window = window.downgrade();
        let close_timer = timer.clone();
        window.connect_close_request(move |_| {
            if let Some(controls) = close_controls.upgrade() {
                window_close(
                    &close_state,
                    &controls,
                    &close_display,
                    &close_window,
                    &close_timer,
                )
            } else {
                close_state.operate(|_| Err(()));
                stop_timer(&close_timer);
                glib::Propagation::Proceed
            }
        });
        let display_closed = loss_handler(display, &state, &controls, &window);
        let tick_state = state.clone();
        let tick_controls = controls.clone();
        let tick_display = display.downgrade();
        let tick_window = window.downgrade();
        let tick = Rc::new(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                let live =
                    poll_surface(&tick_state, &tick_controls, &tick_display, &tick_window).is_ok();
                live && !tick_state.failed.get()
                    && tick_state
                        .value
                        .try_borrow()
                        .is_ok_and(|value| !value.closed())
            }));
            if matches!(result, Ok(true)) {
                true
            } else {
                tick_state.operate(|_| Err(()));
                let _ = catch_unwind(AssertUnwindSafe(|| tick_controls.paint(&tick_state)));
                false
            }
        });
        arm_poll_timer(&timer, tick);
        Ok(Self {
            window,
            controls,
            state,
            timer,
            display: display.downgrade(),
            display_closed: Some(display_closed),
        })
    }

    /// Poll this peer and observe this exact window, never display/native admission.
    /// A mapped observation does not prove presented pixels or human presence.
    /// Fixed control properties are updated synchronously; no shared GTK dispatch
    /// is required to clear a refusal. Mapping is checked after setter callbacks.
    /// # Errors
    /// Peer/clock/display loss, wrong thread or uncertain mapping closes the peer.
    pub fn poll_mapping(&self) -> Result<GtkSurfaceMappingV1, GtkControlErrorV1> {
        let result = catch_unwind(AssertUnwindSafe(|| {
            poll_surface(
                &self.state,
                &self.controls,
                &self.display,
                &self.window.downgrade(),
            )
        }));
        if let Ok(Ok(mapping)) = result {
            return Ok(mapping);
        }
        self.state.operate(|_| Err(()));
        stop_timer(&self.timer);
        // Refusal, including post-paint failure, clears the fixed projection
        // before returning. Do not rely on a later cooperative timer to do it.
        let _ = catch_unwind(AssertUnwindSafe(|| self.controls.paint(&self.state)));
        Err(GtkControlErrorV1)
    }

    /// Present only this fixed evidence surface; no private action is enabled.
    pub fn present(&self) {
        if !display_live(&self.display) {
            self.state.operate(|_| Err(()));
            self.controls.paint(&self.state);
        } else if !self.is_closed() {
            self.window.present();
        }
    }

    /// Local retirement observation, not a parent acknowledgement or permission.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.failed.get()
            || self
                .state
                .value
                .try_borrow()
                .map_or(true, |value| value.closed())
    }

    /// Test-feature-only historical phase label. Never polls, mutates, returns
    /// content/identifiers or establishes live state, authority or acceptance.
    #[cfg(feature = "linux-gtk-profile-window-tests")]
    #[must_use]
    pub fn fixture_phase(&self) -> &'static str {
        if self.state.failed.get() {
            "gtk-closed"
        } else {
            self.state
                .value
                .try_borrow()
                .map_or("gtk-borrowed", |value| value.fixture_phase())
        }
    }

    /// Consume and dispose of this private surface, returning only fixed feedback.
    ///
    /// The returned notice is historical presentation, not acknowledgement of
    /// native cleanup or current delivery. The caller still owns its display and
    /// storage pool and must retire those under their original lifecycle bounds.
    #[must_use]
    pub fn into_closure_notice(mut self) -> crate::GtkProfileClosureNoticeV1 {
        self.close();
        let notice = self.state.value.try_borrow().map_or_else(
            |_| {
                crate::GtkProfileClosureNoticeV1::new(
                    "Connection closed. Private actions unavailable.",
                )
            },
            |value| value.closure_notice(),
        );
        // Explicitly drop all surface-owned state before handing out feedback.
        drop(self);
        notice
    }

    /// Retire this peer and window without closing the caller's display/main loop.
    pub fn close(&mut self) {
        stop_timer(&self.timer);
        self.state.operate(|value| {
            value.close();
            Ok(())
        });
        self.window.destroy();
        if let Some(handler) = self.display_closed.take()
            && let Some(display) = self.display.upgrade()
        {
            display.disconnect(handler);
        }
        self.controls.clear();
    }
}
impl Drop for GtkProfileSurfaceV1 {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod timer_tests {
    use super::{arm_poll_timer, stop_timer};
    use gtk::glib;
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
        sync::Mutex,
        time::{Duration, Instant},
    };

    // timeout_add_local_once attaches to the process-default context. Serialize
    // its actual dispatch tests even when Cargo runs this module in parallel.
    static MAIN_CONTEXT: Mutex<()> = Mutex::new(());

    struct OwnedTimer(Rc<RefCell<Option<glib::SourceId>>>);
    impl Drop for OwnedTimer {
        fn drop(&mut self) {
            stop_timer(&self.0);
        }
    }

    #[test]
    fn slow_tick_rearms_from_completion_without_lowering_priority() {
        let _serial = MAIN_CONTEXT.lock().unwrap();
        let context = glib::MainContext::default();
        let _owner = context.acquire().unwrap();
        let timer = OwnedTimer(Rc::new(RefCell::new(None)));
        let completed = Rc::new(Cell::new(0));
        let observed = completed.clone();
        arm_poll_timer(
            &timer.0,
            Rc::new(move || {
                std::thread::sleep(Duration::from_millis(12));
                observed.set(glib::monotonic_time());
                true
            }),
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        while completed.get() == 0 && Instant::now() < deadline {
            context.iteration(false);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_ne!(completed.get(), 0);
        let source = context
            .find_source_by_id(timer.0.borrow().as_ref().unwrap())
            .unwrap();
        assert_eq!(source.priority(), 0);
        assert!(source.ready_time() >= completed.get() + 5_000);
    }

    #[test]
    fn reentrant_cancellation_and_false_results_do_not_rearm() {
        let _serial = MAIN_CONTEXT.lock().unwrap();
        let context = glib::MainContext::default();
        let _owner = context.acquire().unwrap();
        for cancel_inside in [true, false] {
            let timer = OwnedTimer(Rc::new(RefCell::new(None)));
            let registration = timer.0.clone();
            let calls = Rc::new(Cell::new(0));
            let observed = calls.clone();
            arm_poll_timer(
                &timer.0,
                Rc::new(move || {
                    observed.set(observed.get() + 1);
                    if cancel_inside {
                        stop_timer(&registration);
                    }
                    cancel_inside
                }),
            );
            let deadline = Instant::now() + Duration::from_secs(1);
            while timer.0.borrow().is_some() && Instant::now() < deadline {
                context.iteration(false);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(timer.0.borrow().is_none());
            let quiet_until = Instant::now() + Duration::from_millis(20);
            while Instant::now() < quiet_until {
                context.iteration(false);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(calls.get(), 1);
        }
    }

    #[test]
    fn cancellation_before_dispatch_releases_callback_without_running_it() {
        let _serial = MAIN_CONTEXT.lock().unwrap();
        let context = glib::MainContext::default();
        let _owner = context.acquire().unwrap();
        let timer = OwnedTimer(Rc::new(RefCell::new(None)));
        let calls = Rc::new(Cell::new(0));
        let captured = Rc::new(());
        let weak = Rc::downgrade(&captured);
        let observed = calls.clone();
        arm_poll_timer(
            &timer.0,
            Rc::new(move || {
                assert_eq!(Rc::strong_count(&captured), 1);
                observed.set(observed.get() + 1);
                true
            }),
        );
        assert!(weak.upgrade().is_some());
        stop_timer(&timer.0);
        assert!(timer.0.borrow().is_none());
        assert!(weak.upgrade().is_none());
        let quiet_until = Instant::now() + Duration::from_millis(20);
        while Instant::now() < quiet_until {
            context.iteration(false);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(calls.get(), 0);
    }
}
