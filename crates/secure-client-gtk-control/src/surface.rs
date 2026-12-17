use crate::diagnostics::Diagnostics;
use gtk::{gdk, glib, prelude::*};
use session::LinuxGuiPeerV1;
use std::{
    cell::{Cell, RefCell},
    fmt,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
    time::Duration,
};

/// Fixed refusal without display names, request identifiers or native details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GtkControlErrorV1;
impl fmt::Display for GtkControlErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GTK diagnostic control unavailable")
    }
}
impl std::error::Error for GtkControlErrorV1 {}

/// Point-in-time observation of this owner's window, never display admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GtkSurfaceMappingV1 {
    /// The encrypted peer or this exact window's mapping is not complete yet.
    Pending,
    /// This exact window is mapped on its selected live display after peer checks.
    /// This does not prove presented pixels, user presence or future liveness.
    Mapped,
}

/// A diagnostic-only widget surface, NOT authorization to display private data.
///
/// The trusted dedicated renderer must claim `LinuxGuiPeerV1` before any GTK
/// initialization, thread or additional descriptor, then independently admit
/// and initialize its display. This constructor never performs those steps or
/// supplies their authority. The display must be the already-selected GTK default.
/// No caller command, payload, PID, selector, native profile or token is accepted.
///
/// One main-context timer drives encrypted IPC cooperatively. Blocking toolkit
/// callbacks can delay polling and clearing; this is not preemptible erasure.
/// Keep this owner alive while presenting it; dropping/closing clears its fixed
/// labels, stops the timer, destroys its own window and closes its peer. It never
/// closes the caller's display, changes the environment, or quits a shared loop.
pub struct GtkDiagnosticSurfaceV1 {
    window: gtk::Window,
    status: gtk::Label,
    check: gtk::Button,
    state: Rc<CallbackState<Diagnostics>>,
    timer: Rc<RefCell<Option<glib::SourceId>>>,
    display: glib::WeakRef<gdk::Display>,
    display_closed: Option<glib::SignalHandlerId>,
}
impl fmt::Debug for GtkDiagnosticSurfaceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GtkDiagnosticSurfaceV1([REDACTED])")
    }
}

pub(super) trait Retire {
    fn retire(&mut self);
}
impl Retire for Diagnostics {
    fn retire(&mut self) {
        self.close();
    }
}
pub(super) struct CallbackState<T: Retire> {
    pub(super) value: RefCell<T>,
    pub(super) failed: Cell<bool>,
}
impl<T: Retire> CallbackState<T> {
    pub(super) fn new(value: T) -> Self {
        Self {
            value: RefCell::new(value),
            failed: Cell::new(false),
        }
    }
    /// Sticky failure survives nested borrow refusal and is observed by the outer
    /// owner once its borrow unwinds. No failed callback can resume this surface.
    pub(super) fn operate(&self, action: impl FnOnce(&mut T) -> Result<(), ()>) -> bool {
        let result = catch_unwind(AssertUnwindSafe(|| {
            if self.failed.get() {
                return Err(());
            }
            let mut value = self.value.try_borrow_mut().map_err(|_| ())?;
            action(&mut value)
        }));
        if self.failed.get() || !matches!(result, Ok(Ok(()))) {
            self.failed.set(true);
            if let Ok(mut value) = self.value.try_borrow_mut() {
                value.retire();
            }
            return false;
        }
        true
    }
}
fn operate(
    state: &CallbackState<Diagnostics>,
    action: impl FnOnce(&mut Diagnostics) -> Result<(), ()>,
) -> bool {
    state.operate(action)
}
pub(super) fn display_live(display: &glib::WeakRef<gdk::Display>) -> bool {
    display
        .upgrade()
        .is_some_and(|display| !display.is_closed())
}
fn display_loss_handler(
    display: &gdk::Display,
    state: &Rc<CallbackState<Diagnostics>>,
    status: &gtk::Label,
    check: &gtk::Button,
    window: &gtk::Window,
) -> glib::SignalHandlerId {
    let lost_state = state.clone();
    let lost_status = status.downgrade();
    let lost_check = check.downgrade();
    let lost_window = window.downgrade();
    display.connect_closed(move |_, _| {
        operate(&lost_state, |_| Err(()));
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if let (Some(status), Some(check)) = (lost_status.upgrade(), lost_check.upgrade()) {
                paint(&lost_state, &status, &check);
            }
            // Deliberate GDK close emits this before disposing its resources.
            // Retire our renderer here, not after its display backend is gone.
            if let Some(window) = lost_window.upgrade() {
                // A toplevel-list notification can close the display inside
                // GtkWindow::destroy, after list removal but before unrealize.
                // Nested destroy then returns early. Release renderer resources
                // explicitly; GTK's later unrealize is idempotent for these.
                if let Some(renderer) = window.renderer() {
                    renderer.unrealize();
                }
                window.destroy();
            }
        }));
    })
}
fn paint(state: &CallbackState<Diagnostics>, status: &gtk::Label, check: &gtk::Button) {
    // Release the borrow before GTK can invoke synchronous notify handlers.
    let label = state
        .value
        .try_borrow()
        .map_or("Connection closed. Native actions unavailable.", |value| {
            value.label()
        });
    status.set_text(label);
    // The setter can synchronously close the display/peer via a notify handler.
    // Never publish the sensitivity snapshot from before that callback.
    let sensitive = !state.failed.get()
        && state
            .value
            .try_borrow()
            .is_ok_and(|value| value.can_request());
    check.set_sensitive(sensitive);
}
fn widgets(display: &gdk::Display) -> (gtk::Window, gtk::Label, gtk::Button, gtk::Button) {
    let window = gtk::Window::builder()
        .title("Wobbegong — encrypted GUI experiment")
        .default_width(560)
        .default_height(240)
        .build();
    window.set_display(display);
    let layout = gtk::Box::new(gtk::Orientation::Vertical, 16);
    layout.set_margin_top(24);
    layout.set_margin_bottom(24);
    layout.set_margin_start(24);
    layout.set_margin_end(24);
    let note = gtk::Label::new(Some(
        "Diagnostic control candidate · Messaging and unlock are not enabled",
    ));
    note.set_wrap(true);
    let status = gtk::Label::new(None);
    status.set_wrap(true);
    let check = gtk::Button::with_label("Check encrypted channel");
    let close = gtk::Button::with_label("Close");
    layout.append(&note);
    layout.append(&status);
    layout.append(&check);
    layout.append(&close);
    window.set_child(Some(&layout));
    (window, status, check, close)
}
impl GtkDiagnosticSurfaceV1 {
    /// Poll the live encrypted peer, then observe only this owner's mapping.
    ///
    /// No global toplevel search, title match, external widget or caller Boolean
    /// can satisfy this observation. Existing bounded diagnostic protocol work
    /// may progress; this method does not dispatch GTK's shared event loop or
    /// reset/complete the parent startup deadline. Keep both supervisors running.
    /// A `Mapped` observation is neither display authentication, native permission
    /// nor an acknowledgement from the parent. Hidden/unmapped live windows return
    /// `Pending`; connection/display loss refuses even if GTK cached a mapped bit.
    /// # Errors
    /// Wrong thread, closed/changed display, peer/clock loss, callback failure or
    /// uncertain window state closes the local peer. Caller still owns teardown.
    pub fn poll_mapping(&self) -> Result<GtkSurfaceMappingV1, GtkControlErrorV1> {
        let mut mapping = GtkSurfaceMappingV1::Pending;
        let live = operate(&self.state, |value| {
            if !gtk::is_initialized_main_thread() || value.closed() {
                return Err(());
            }
            let display = self.display.upgrade().ok_or(())?;
            if display.is_closed()
                || gdk::Display::default().as_ref() != Some(&display)
                || gtk::prelude::WidgetExt::display(&self.window) != display
            {
                return Err(());
            }
            value.tick()?;
            if value.closed() || display.is_closed() {
                return Err(());
            }
            if value.connection_live() && self.window.is_mapped() {
                let native = self.window.surface().ok_or(())?;
                if native.is_destroyed() || native.display() != display {
                    return Err(());
                }
                mapping = GtkSurfaceMappingV1::Mapped;
            }
            Ok(())
        });
        if live {
            Ok(mapping)
        } else {
            Err(GtkControlErrorV1)
        }
    }

    /// Build only on GTK's initialized main thread with the caller's chosen display.
    /// # Errors
    /// Uninitialized/wrong thread, closed or nondefault display, or closed peer.
    /// Consumed peer ownership closes on refusal; there is no fallback.
    pub fn new(peer: LinuxGuiPeerV1, display: &gdk::Display) -> Result<Self, GtkControlErrorV1> {
        if !gtk::is_initialized_main_thread()
            || display.is_closed()
            || gdk::Display::default().as_ref() != Some(display)
            || peer.is_closed()
        {
            return Err(GtkControlErrorV1);
        }
        let (window, status, check, close) = widgets(display);
        let state = Rc::new(CallbackState::new(Diagnostics::new(peer)));
        paint(&state, &status, &check);
        let click_state = state.clone();
        let click_status = status.clone();
        let click_display = display.downgrade();
        check.connect_clicked(move |button| {
            let result = catch_unwind(AssertUnwindSafe(|| {
                operate(&click_state, |value| {
                    // Closed signals are synchronous and other listeners may
                    // run before ours. Never defer this check to the timer.
                    if !display_live(&click_display) {
                        return Err(());
                    }
                    value.request()
                });
                paint(&click_state, &click_status, button);
            }));
            if result.is_err() {
                operate(&click_state, |value| {
                    value.close();
                    Ok(())
                });
            }
        });
        let weak_window = window.downgrade();
        let button_close_state = state.clone();
        close.connect_clicked(move |_| {
            // Revoke before GTK close handlers; even failed window teardown
            // must not leave the encrypted peer alive behind a closed surface.
            operate(&button_close_state, |value| {
                value.close();
                Ok(())
            });
            let _ = catch_unwind(AssertUnwindSafe(|| {
                if let Some(window) = weak_window.upgrade() {
                    window.close();
                }
            }));
        });
        let close_state = state.clone();
        let close_status = status.clone();
        let close_check = check.clone();
        window.connect_close_request(move |_| {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                operate(&close_state, |value| {
                    value.close();
                    Ok(())
                });
                close_status.set_text("");
                close_check.set_sensitive(false);
            }));
            glib::Propagation::Proceed
        });
        let display_closed = display_loss_handler(display, &state, &status, &check, &window);
        let timer = Rc::new(RefCell::new(None));
        let tick_timer = timer.clone();
        let tick_state = state.clone();
        let tick_status = status.clone();
        let tick_check = check.clone();
        let tick_display = display.clone();
        let source = glib::timeout_add_local(Duration::from_millis(5), move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                let live = operate(&tick_state, |value| {
                    if tick_display.is_closed() || value.closed() {
                        return Err(());
                    }
                    value.tick()
                });
                paint(&tick_state, &tick_status, &tick_check);
                live
            }));
            if matches!(result, Ok(true)) {
                glib::ControlFlow::Continue
            } else {
                operate(&tick_state, |value| {
                    value.close();
                    Ok(())
                });
                tick_timer.borrow_mut().take();
                glib::ControlFlow::Break
            }
        });
        *timer.borrow_mut() = Some(source);
        Ok(Self {
            window,
            status,
            check,
            state,
            timer,
            display: display.downgrade(),
            display_closed: Some(display_closed),
        })
    }
    /// Present only this candidate window; never grants native command authority.
    pub fn present(&self) {
        if !display_live(&self.display) {
            operate(&self.state, |_| Err(()));
            paint(&self.state, &self.status, &self.check);
            return;
        }
        let live = !self.state.failed.get() && !self.state.value.borrow().closed();
        if live {
            self.window.present();
        }
    }
    /// Retire this surface without quitting a caller-owned GTK loop/display.
    pub fn close(&mut self) {
        let source = self.timer.borrow_mut().take();
        if let Some(source) = source {
            source.remove();
        }
        operate(&self.state, |value| {
            value.close();
            Ok(())
        });
        // Retire the renderer with the display-loss handler still connected.
        // Only then may label notifications close/dispose the caller's display.
        self.window.destroy();
        if let Some(handler) = self.display_closed.take()
            && let Some(display) = self.display.upgrade()
        {
            display.disconnect(handler);
        }
        self.status.set_text("");
        self.check.set_sensitive(false);
    }
}
impl Drop for GtkDiagnosticSurfaceV1 {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Model {
        closed: bool,
        calls: usize,
    }
    impl Retire for Model {
        fn retire(&mut self) {
            self.closed = true;
        }
    }
    #[test]
    fn successful_callbacks_remain_usable() {
        let state = CallbackState::new(Model::default());
        for _ in 0..3 {
            assert!(state.operate(|m| {
                m.calls += 1;
                Ok(())
            }));
        }
        assert_eq!(state.value.borrow().calls, 3);
        assert!(!state.value.borrow().closed);
    }
    #[test]
    fn refusal_and_panic_retire_and_prevent_all_later_actions() {
        for panic in [false, true] {
            let state = CallbackState::new(Model::default());
            assert!(!state.operate(|m| {
                m.calls += 1;
                assert!(!panic, "synthetic callback panic");
                Err(())
            }));
            assert!(state.failed.get());
            assert!(state.value.borrow().closed);
            assert!(!state.operate(|m| {
                m.calls += 1;
                Ok(())
            }));
            assert_eq!(state.value.borrow().calls, 1);
        }
    }
    #[test]
    fn nested_refusal_is_sticky_until_outer_borrow_releases() {
        let state = CallbackState::new(Model::default());
        assert!(!state.operate(|outer| {
            outer.calls += 1;
            assert!(!state.operate(|_| panic!("nested action must not run")));
            assert!(!outer.closed);
            Ok(())
        }));
        assert!(state.value.borrow().closed);
        assert_eq!(state.value.borrow().calls, 1);
    }
}
