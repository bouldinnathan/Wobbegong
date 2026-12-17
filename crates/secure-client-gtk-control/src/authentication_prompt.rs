//! Dedicated broker password surface. Mapping and programmatic activation are not consent.
use crate::{GtkControlErrorV1, open_trusted_desktop_wayland_v1};
use endpoint::integration_evidence::{
    NativeAuthenticationBrokerV1 as Broker, NativeAuthenticationProgressV1 as Progress,
    NativePasswordAccountCheckV1,
};
use gtk::{gdk, glib, prelude::*};
use session::{ClientChildStopV1, TrustedDesktopWaylandV1};
use std::{
    cell::{Cell, RefCell},
    fmt,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
    time::Duration,
};
mod abandonment;
mod secret;
use secret::Secret;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Starting,
    Ready,
    Checking,
    AwaitingConsent,
    Complete,
    Refused,
    Taken,
}

struct DisplayOwner(gdk::Display);
impl Drop for DisplayOwner {
    fn drop(&mut self) {
        if !self.0.is_closed() {
            self.0.close();
        }
    }
}
struct Ui {
    window: gtk::Window,
    entry: gtk::PasswordEntry,
    text: gtk::Text,
    buffer: RefCell<gtk::EntryBuffer>,
    submit: gtk::Button,
    cancel: gtk::Button,
    status: gtk::Label,
    consent: Option<abandonment::Description>,
    // Drop widget references before this last display owner.
    display: DisplayOwner,
}
impl Ui {
    fn retire(&self) {
        if let Some(renderer) = self.window.renderer() {
            renderer.unrealize();
        }
        if self.window.child().is_some() {
            self.window.set_child(gtk::Widget::NONE);
        }
        self.window.destroy();
        // Destroy first so changing the explicit titlebar cannot remap the
        // window. Release its rooted widgets while the closing display still
        // exists; GtkWindow::destroy alone leaves them until final unref.
        self.window.set_titlebar(gtk::Widget::NONE);
    }
    fn prepare(
        broker: &mut Broker,
        desktop: &TrustedDesktopWaylandV1,
        description: impl FnOnce() -> Option<abandonment::Description>,
    ) -> Result<Self, ()> {
        if !matches!(
            broker.poll_once().map_err(|_| ())?,
            Progress::Starting | Progress::AwaitingCredential
        ) {
            return Err(());
        }
        let display = DisplayOwner(open_trusted_desktop_wayland_v1(desktop).map_err(|_| ())?);
        let description = description();
        let entry = gtk::PasswordEntry::new();
        entry.set_show_peek_icon(false);
        entry.set_enable_undo(false);
        entry.set_sensitive(false);
        let text = entry
            .delegate()
            .ok_or(())?
            .downcast::<gtk::Text>()
            .map_err(|_| ())?;
        text.set_enable_undo(false);
        text.set_visibility(false);
        text.set_input_purpose(gtk::InputPurpose::Password);
        text.set_input_hints(
            gtk::InputHints::PRIVATE | gtk::InputHints::NO_SPELLCHECK | gtk::InputHints::NO_EMOJI,
        );
        let buffer = text.buffer();
        if !buffer.is::<gtk::PasswordEntryBuffer>() || buffer.bytes() != 0 {
            return Err(());
        }
        let window = gtk::Window::builder()
            .title("Wobbegong — local authentication")
            .default_width(440)
            .build();
        window.set_display(&display.0);
        // An explicit header can be retired before display disposal. GTK's
        // implicit decoration has no public titlebar handle to unset.
        window.set_titlebar(Some(&gtk::HeaderBar::new()));
        let layout = gtk::Box::new(gtk::Orientation::Vertical, 12);
        layout.set_margin_start(24);
        layout.set_margin_end(24);
        layout.set_margin_top(24);
        layout.set_margin_bottom(24);
        if let Some(description) = &description {
            let note = gtk::Label::new(Some(description.intro()));
            note.set_wrap(true);
            layout.append(&note);
        }
        let status = gtk::Label::new(Some("Preparing authentication…"));
        let submit = gtk::Button::with_label("Check password");
        submit.set_sensitive(false);
        let cancel = gtk::Button::with_label("Cancel");
        layout.append(&entry);
        layout.append(&status);
        layout.append(&submit);
        if let Some(description) = &description {
            description.append(&layout);
        }
        layout.append(&cancel);
        window.set_child(Some(&layout));
        Ok(Self {
            window,
            entry,
            text,
            buffer: RefCell::new(buffer),
            submit,
            cancel,
            status,
            consent: description,
            display,
        })
    }
}
impl Drop for Ui {
    fn drop(&mut self) {
        self.retire();
    }
}

struct Inner {
    broker: RefCell<Broker>,
    secret: RefCell<Secret>,
    phase: Cell<Phase>,
    clearing: Cell<bool>,
    timer: RefCell<Option<glib::SourceId>>,
    display_closed: RefCell<Option<glib::SignalHandlerId>>,
    checked_account: RefCell<Option<NativePasswordAccountCheckV1>>,
    ui: Ui,
}
impl Inner {
    fn terminal(&self) -> bool {
        matches!(
            self.phase.get(),
            Phase::Complete | Phase::Refused | Phase::Taken
        )
    }
    fn widget_fence(&self) -> Result<(), ()> {
        let ui = &self.ui;
        if !gtk::is_initialized_main_thread()
            || ui.display.0.is_closed()
            || gdk::Display::default().as_ref() != Some(&ui.display.0)
            || gtk::prelude::WidgetExt::display(&ui.window) != ui.display.0
            || ui.entry.shows_peek_icon()
            || ui.entry.enables_undo()
            || ui.text.enables_undo()
            || ui.text.is_visible()
            || ui.text.buffer() != *ui.buffer.try_borrow().map_err(|_| ())?
            || ui.text.input_purpose() != gtk::InputPurpose::Password
            || ui.text.input_hints()
                != (gtk::InputHints::PRIVATE
                    | gtk::InputHints::NO_SPELLCHECK
                    | gtk::InputHints::NO_EMOJI)
        {
            return Err(());
        }
        if let Some(description) = &ui.consent {
            description.check(&ui.window)?;
            if ui.cancel.label().as_deref() != Some("Cancel") {
                return Err(());
            }
        }
        Ok(())
    }
    fn mirror_fence(&self) -> Result<(), ()> {
        let buffer = self.ui.buffer.try_borrow().map_err(|_| ())?;
        if !self
            .secret
            .try_borrow()
            .map_err(|_| ())?
            .matches(buffer.bytes(), usize::from(buffer.length()))
        {
            return Err(());
        }
        Ok(())
    }
    fn ready(&self) -> Result<(), ()> {
        self.widget_fence()?;
        self.mirror_fence()?;
        self.mapped()?;
        if self.phase.get() != Phase::Ready
            || self.clearing.get()
            || self
                .broker
                .try_borrow_mut()
                .map_err(|_| ())?
                .poll_once()
                .map_err(|_| ())?
                != Progress::AwaitingCredential
        {
            return Err(());
        }
        self.widget_fence()
    }
    fn mapped(&self) -> Result<(), ()> {
        let surface = self.ui.window.surface().ok_or(())?;
        if !self.ui.window.is_mapped()
            || surface.is_destroyed()
            || surface.display() != self.ui.display.0
        {
            return Err(());
        }
        if let Some(description) = &self.ui.consent {
            description.mapped()?;
        }
        Ok(())
    }
    fn clear(&self) {
        self.clearing.set(true);
        if let Ok(mut secret) = self.secret.try_borrow_mut() {
            secret.clear();
        }
        self.ui.entry.set_sensitive(false);
        self.ui.submit.set_sensitive(false);
        // GTK deletion can leave bytes past its new NUL. Release the old secure
        // buffer, rather than relying on set_text("") to erase its allocation.
        let fresh = gtk::PasswordEntryBuffer::new().upcast::<gtk::EntryBuffer>();
        if let Ok(mut buffer) = self.ui.buffer.try_borrow_mut() {
            *buffer = fresh.clone();
        }
        self.ui.text.set_buffer(&fresh);
        self.clearing.set(false);
    }
    fn stop_timer(&self) {
        if let Some(source) = self.timer.borrow_mut().take() {
            source.remove();
        }
    }
    fn refuse(&self) {
        if self.phase.replace(Phase::Refused) == Phase::Refused {
            return;
        }
        if let Ok(mut broker) = self.broker.try_borrow_mut() {
            broker.cancel();
        }
        if let Ok(mut check) = self.checked_account.try_borrow_mut() {
            *check = None;
        }
        self.stop_timer();
        self.clear();
        self.ui.retire();
    }
    fn guarded(&self, action: impl FnOnce() -> Result<(), ()>) -> bool {
        let result = catch_unwind(AssertUnwindSafe(action));
        if self.phase.get() == Phase::Refused || !matches!(result, Ok(Ok(()))) {
            self.refuse();
            false
        } else {
            true
        }
    }
    fn tick(&self) -> Result<(), ()> {
        if self.terminal() {
            return Ok(());
        }
        self.widget_fence()?;
        self.mirror_fence()?;
        if self.phase.get() == Phase::AwaitingConsent {
            self.mapped()?;
            if self.checked_account.try_borrow().map_err(|_| ())?.is_none() {
                return Err(());
            }
            return Ok(());
        }
        let progress = self
            .broker
            .try_borrow_mut()
            .map_err(|_| ())?
            .poll_once()
            .map_err(|_| ())?;
        match progress {
            Progress::AwaitingCredential if self.phase.get() == Phase::Starting => {
                if !self.ui.window.is_mapped() {
                    return Ok(());
                }
                self.phase.set(Phase::Ready);
                self.ui
                    .status
                    .set_text("Enter your local account password.");
                self.ready()?;
                self.ui.entry.set_sensitive(true);
                self.ready()?;
                self.ui.submit.set_sensitive(true);
                self.ready()?;
                self.ui.entry.grab_focus();
            }
            Progress::Reaped => {
                if self.phase.get() != Phase::Checking {
                    return Err(());
                }
                if let Some(description) = &self.ui.consent {
                    self.mapped()?;
                    let check = self
                        .broker
                        .try_borrow_mut()
                        .map_err(|_| ())?
                        .take_check()
                        .map_err(|_| ())?
                        .ok_or(())?;
                    *self.checked_account.try_borrow_mut().map_err(|_| ())? = Some(check);
                    self.phase.set(Phase::AwaitingConsent);
                    self.clear();
                    self.ui.status.set_text(description.review_status());
                    if !self.ui.cancel.grab_focus()
                        || gtk::prelude::GtkWindowExt::focus(&self.ui.window).as_ref()
                            != Some(self.ui.cancel.upcast_ref::<gtk::Widget>())
                    {
                        return Err(());
                    }
                    if self.phase.get() != Phase::AwaitingConsent {
                        return Err(());
                    }
                    self.widget_fence()?;
                    self.mapped()?;
                    description.action.set_sensitive(true);
                    return self.widget_fence();
                }
                self.phase.set(Phase::Complete);
                self.stop_timer();
                self.clear();
                if self.phase.get() != Phase::Complete {
                    return Err(());
                }
                self.ui.retire();
            }
            _ => {}
        }
        self.widget_fence()
    }
    fn confirm_consent(&self) -> Result<(), ()> {
        self.widget_fence()?;
        self.mirror_fence()?;
        self.mapped()?;
        if self.phase.get() != Phase::AwaitingConsent
            || self
                .ui
                .consent
                .as_ref()
                .is_none_or(|v| !v.action.is_sensitive())
            || self.checked_account.try_borrow().map_err(|_| ())?.is_none()
        {
            return Err(());
        }
        self.phase.set(Phase::Complete);
        self.stop_timer();
        self.clear();
        if self.phase.get() != Phase::Complete {
            return Err(());
        }
        // Keep the mapped, checked description through result consumption.
        self.widget_fence()?;
        self.mapped()
    }
    fn submit(&self) -> Result<(), ()> {
        self.ready()?;
        // No GTK setter/callback runs while either mutable borrow is held.
        self.phase.set(Phase::Checking);
        let password = self.secret.try_borrow_mut().map_err(|_| ())?.take()?;
        self.clear();
        self.widget_fence()?;
        if self.phase.get() != Phase::Checking {
            return Err(());
        }
        self.broker
            .try_borrow_mut()
            .map_err(|_| ())?
            .submit_password(password)
            .map_err(|_| ())?;
        self.ui.status.set_text("Checking password…");
        self.widget_fence()?;
        if self.phase.get() != Phase::Checking {
            return Err(());
        }
        Ok(())
    }
    fn arm(this: &Rc<Self>) {
        if this.terminal() {
            return;
        }
        let weak = Rc::downgrade(this);
        let source = glib::timeout_add_local_once(Duration::from_millis(5), move || {
            if let Some(inner) = weak.upgrade() {
                inner.timer.borrow_mut().take();
                if inner.guarded(|| inner.tick()) {
                    Self::arm(&inner);
                }
            }
        });
        *this.timer.borrow_mut() = Some(source);
    }
    fn connect(this: &Rc<Self>) {
        if let Some(description) = &this.ui.consent {
            let weak = Rc::downgrade(this);
            description.action.connect_clicked(move |_| {
                if let Some(inner) = weak.upgrade() {
                    inner.guarded(|| inner.confirm_consent());
                }
            });
        }
        let weak = Rc::downgrade(this);
        this.ui
            .text
            .connect_insert_text(move |editable, text, position| {
                let Some(inner) = weak.upgrade() else {
                    editable.stop_signal_emission_by_name("insert-text");
                    return;
                };
                if !inner.guarded(|| {
                    inner.ready()?;
                    inner
                        .secret
                        .try_borrow_mut()
                        .map_err(|_| ())?
                        .insert(*position, text)
                }) {
                    editable.stop_signal_emission_by_name("insert-text");
                }
            });
        let weak = Rc::downgrade(this);
        this.ui
            .text
            .connect_delete_text(move |editable, start, end| {
                if let Some(inner) = weak.upgrade() {
                    if inner.clearing.get() {
                        return;
                    }
                    if inner.guarded(|| {
                        inner.ready()?;
                        inner
                            .secret
                            .try_borrow_mut()
                            .map_err(|_| ())?
                            .delete(start, end)
                    }) {
                        return;
                    }
                }
                editable.stop_signal_emission_by_name("delete-text");
            });
        let weak = Rc::downgrade(this);
        this.ui.text.connect_changed(move |_| {
            if let Some(inner) = weak.upgrade()
                && !inner.clearing.get()
                && !inner.terminal()
            {
                inner.guarded(|| inner.mirror_fence());
            }
        });
        let weak = Rc::downgrade(this);
        this.ui.submit.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.guarded(|| inner.submit());
            }
        });
        let weak = Rc::downgrade(this);
        this.ui.entry.connect_activate(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.guarded(|| inner.submit());
            }
        });
        let weak = Rc::downgrade(this);
        this.ui.cancel.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.refuse();
            }
        });
        let weak = Rc::downgrade(this);
        this.ui.window.connect_close_request(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.refuse();
            }
            glib::Propagation::Stop
        });
        let weak = Rc::downgrade(this);
        let signal = this.ui.display.0.connect_closed(move |_, _| {
            if let Some(inner) = weak.upgrade() {
                inner.refuse();
            }
        });
        *this.display_closed.borrow_mut() = Some(signal);
    }
}

/// Opt-in local credential surface owning a separately hardened broker.
///
/// Call only in a dedicated admitted broker process, never a chat renderer.
/// Spawn the broker BEFORE GTK. Only the explicitly trusted Wayland desktop is
/// opened; this does not authenticate the compositor, input stack or a human.
/// The caller must keep its live intent/lifecycle supervisor and call `cancel`
/// on revocation. The five-ms main-context timer is cooperative, not preemption.
/// There is one submission, no recovery/retry, and no programmatic password API.
/// Toolkit/input-method/OS copies are not proven erased or non-pageable. No
/// credential enters widget getters, output, argv or general renderer IPC.
/// Always retain this owner through `shutdown`; Drop is not cleanup evidence.
pub struct GtkAuthenticationPromptV1 {
    inner: Rc<Inner>,
}
impl fmt::Debug for GtkAuthenticationPromptV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GtkAuthenticationPromptV1([REDACTED])")
    }
}
impl GtkAuthenticationPromptV1 {
    /// Fixed public dummy identifiers for explicit UI tests only. This cannot
    /// construct a native consent receipt or bypass the broker/account check.
    /// # Errors
    /// Setup refusal returns the cancelled broker for checked cleanup.
    #[cfg(feature = "linux-gtk-authentication-prompt-tests")]
    pub fn fixture_open_abandonment(
        broker: Broker,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<Self, (GtkControlErrorV1, Box<Broker>)> {
        Self::open_purpose(
            broker,
            desktop,
            || Some(abandonment::Description::fixture()),
        )
    }
    /// Open the explicitly selected display after broker hardening and spawn.
    /// # Errors
    /// Wrong/used GTK entry or failed broker/display setup. The cancelled broker
    /// is returned on failure so its caller can still check exact child cleanup.
    pub fn open(
        broker: Broker,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<Self, (GtkControlErrorV1, Box<Broker>)> {
        Self::open_purpose(broker, desktop, || None)
    }
    /// Display the exact original-operation description, then require a separate
    /// explicit action after the account check. Call only from the admitted
    /// entry, keeping its original parent/deadline fence driven continuously.
    /// # Errors
    /// GTK or broker setup refusal; the cancelled broker remains caller-owned.
    #[cfg(feature = "linux-gtk-authentication-prompt-client")]
    pub fn open_abandonment(
        broker: Broker,
        desktop: &TrustedDesktopWaylandV1,
        view: &endpoint::integration_evidence::NativeAbandonmentConsentViewV1,
    ) -> Result<Self, (GtkControlErrorV1, Box<Broker>)> {
        Self::open_purpose(broker, desktop, || {
            Some(abandonment::Description::new(view))
        })
    }
    /// Show the fixed creation request and require its separate explicit action
    /// after account checking. The caller must keep the original entry fence live.
    /// # Errors
    /// Broker or display setup refusal; cancelled broker returned for cleanup.
    #[cfg(feature = "linux-gtk-creation-prompt-client")]
    pub fn open_creation(
        broker: Broker,
        desktop: &TrustedDesktopWaylandV1,
        view: &endpoint::integration_evidence::NativeProfileCreationConsentViewV1,
    ) -> Result<Self, (GtkControlErrorV1, Box<Broker>)> {
        Self::open_purpose(broker, desktop, || {
            Some(abandonment::Description::creation(view))
        })
    }
    fn open_purpose(
        mut broker: Broker,
        desktop: &TrustedDesktopWaylandV1,
        description: impl FnOnce() -> Option<abandonment::Description>,
    ) -> Result<Self, (GtkControlErrorV1, Box<Broker>)> {
        let Ok(ui) = Ui::prepare(&mut broker, desktop, description) else {
            broker.cancel();
            return Err((GtkControlErrorV1, Box::new(broker)));
        };
        let inner = Rc::new(Inner {
            broker: RefCell::new(broker),
            secret: RefCell::new(Secret::new()),
            phase: Cell::new(Phase::Starting),
            clearing: Cell::new(false),
            timer: RefCell::new(None),
            display_closed: RefCell::new(None),
            checked_account: RefCell::new(None),
            ui,
        });
        Inner::connect(&inner);
        Inner::arm(&inner);
        Ok(Self { inner })
    }
    /// Present only this public fixed-label credential surface, not private chat.
    pub fn present(&self) {
        self.inner.guarded(|| {
            if self.inner.terminal() {
                return Err(());
            }
            self.inner.widget_fence()?;
            self.inner.ui.window.present();
            self.inner.widget_fence()
        });
    }
    /// Terminal local surface state, not successful authentication or cleanup.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.inner.terminal()
    }
    /// Cancel on original intent, source/session, lock or suspend loss.
    pub fn cancel(&self) {
        self.inner.refuse();
    }
    /// Take the broker's original observation once. No native API treats it as authority.
    /// # Errors
    /// Cancelled, expired, consumed, mismatched widget/display or failed process.
    pub fn take_check(&self) -> Result<Option<NativePasswordAccountCheckV1>, GtkControlErrorV1> {
        self.take_purpose(abandonment::Purpose::Account)
    }
    /// Take the original account check only after the separate abandonment action.
    /// The admitted entry must report it through its distinct consent method.
    /// # Errors
    /// Wrong purpose, missing explicit action, cancellation or changed surface.
    #[cfg(any(
        feature = "linux-gtk-authentication-prompt-client",
        feature = "linux-gtk-authentication-prompt-tests"
    ))]
    pub fn take_abandonment_check(
        &self,
    ) -> Result<Option<NativePasswordAccountCheckV1>, GtkControlErrorV1> {
        self.take_purpose(abandonment::Purpose::Abandonment)
    }
    /// Take the original account check after the distinct Create account action.
    /// The admitted entry must relay it only through `confirm_creation`.
    /// # Errors
    /// Wrong purpose, missing explicit action, cancellation or changed surface.
    #[cfg(feature = "linux-gtk-creation-prompt-client")]
    pub fn take_creation_check(
        &self,
    ) -> Result<Option<NativePasswordAccountCheckV1>, GtkControlErrorV1> {
        self.take_purpose(abandonment::Purpose::Creation)
    }
    fn take_purpose(
        &self,
        purpose: abandonment::Purpose,
    ) -> Result<Option<NativePasswordAccountCheckV1>, GtkControlErrorV1> {
        let mut output = None;
        let valid = self.inner.guarded(|| {
            self.inner.widget_fence()?;
            if self
                .inner
                .ui
                .consent
                .as_ref()
                .map_or(abandonment::Purpose::Account, |v| v.purpose)
                != purpose
            {
                return Err(());
            }
            match self.inner.phase.get() {
                Phase::Complete => {
                    output = if purpose == abandonment::Purpose::Account {
                        self.inner
                            .broker
                            .try_borrow_mut()
                            .map_err(|_| ())?
                            .take_check()
                            .map_err(|_| ())?
                    } else {
                        self.inner.mapped()?;
                        self.inner
                            .checked_account
                            .try_borrow_mut()
                            .map_err(|_| ())?
                            .take()
                    };
                    if output.is_none() {
                        return Err(());
                    }
                    self.inner.phase.set(Phase::Taken);
                }
                Phase::Starting | Phase::Ready | Phase::Checking | Phase::AwaitingConsent => {
                    self.inner.tick()?;
                }
                _ => return Err(()),
            }
            Ok(())
        });
        if valid {
            Ok(output)
        } else {
            Err(GtkControlErrorV1)
        }
    }
    /// Exact direct-child cleanup only. Keep the owner if cleanup is unconfirmed.
    #[must_use]
    pub fn shutdown(&self) -> ClientChildStopV1 {
        self.cancel();
        self.inner.broker.borrow_mut().shutdown()
    }
}
impl Drop for GtkAuthenticationPromptV1 {
    fn drop(&mut self) {
        self.inner.refuse();
        // GDK close runs GObject disposal, which already disconnects handlers.
        if let Some(signal) = self.inner.display_closed.borrow_mut().take()
            && !self.inner.ui.display.0.is_closed()
        {
            self.inner.ui.display.0.disconnect(signal);
        }
    }
}
