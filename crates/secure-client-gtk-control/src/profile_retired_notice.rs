//! Data-free historical presentation after local surface disposal.
use crate::GtkControlErrorV1;
use gtk::{gdk, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

/// A fixed closure message, with no peer, request, content, or retry authority.
///
/// This is not a cleanup receipt or proof of current delivery. A presentation
/// owner may retain the message after the private surface has been dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GtkProfileClosureNoticeV1 {
    message: &'static str,
}

/// Inert fixed feedback on a caller-owned admitted display.
///
/// Owns no peer, storage, private operation, timer or retry action. This component
/// does not authorize a display or extend a supervised renderer's lifetime.
pub struct GtkProfileClosureSurfaceV1 {
    window: Rc<RefCell<Option<gtk::Window>>>,
    display: glib::WeakRef<gdk::Display>,
    display_closed: Option<glib::SignalHandlerId>,
    closed: Rc<Cell<bool>>,
}

impl GtkProfileClosureSurfaceV1 {
    /// Construct fixed feedback after the caller has retired private resources.
    /// The caller must independently admit this presentation owner and display.
    /// # Errors
    /// GTK thread, display loss or mismatched display selection.
    pub fn new(
        notice: GtkProfileClosureNoticeV1,
        display: &gdk::Display,
    ) -> Result<Self, GtkControlErrorV1> {
        if !gtk::is_initialized_main_thread()
            || display.is_closed()
            || gdk::Display::default().as_ref() != Some(display)
        {
            return Err(GtkControlErrorV1);
        }
        let window = gtk::Window::builder()
            .title("Wobbegong — connection closed")
            .default_width(480)
            .default_height(180)
            .build();
        let window = Rc::new(RefCell::new(Some(window)));
        let closed = Rc::new(Cell::new(false));
        let lost_window = Rc::downgrade(&window);
        let lost_closed = closed.clone();
        let handler = display.connect_closed(move |_, _| {
            lost_closed.set(true);
            if let Some(window) = lost_window.upgrade() {
                Self::dispose_window(&window, true);
            }
        });
        let value = Self {
            window,
            display: display.downgrade(),
            display_closed: Some(handler),
            closed,
        };
        let layout = gtk::Box::new(gtk::Orientation::Vertical, 16);
        layout.set_margin_top(12);
        layout.set_margin_bottom(12);
        layout.set_margin_start(12);
        layout.set_margin_end(12);
        let label = gtk::Label::new(Some(notice.message()));
        label.set_wrap(true);
        let dismiss = gtk::Button::with_label("Dismiss");
        let dismissed_window = Rc::downgrade(&value.window);
        let dismissed_closed = value.closed.clone();
        dismiss.connect_clicked(move |_| {
            dismissed_closed.set(true);
            if let Some(window) = dismissed_window.upgrade() {
                Self::dispose_window(&window, false);
            }
        });
        let closed = value.closed.clone();
        value
            .window()
            .ok_or(GtkControlErrorV1)?
            .connect_close_request(move |_| {
                closed.set(true);
                glib::Propagation::Proceed
            });
        layout.append(&label);
        layout.append(&dismiss);
        value
            .window()
            .ok_or(GtkControlErrorV1)?
            .set_child(Some(&layout));
        if !value.live() {
            return Err(GtkControlErrorV1);
        }
        Ok(value)
    }

    fn window(&self) -> Option<gtk::Window> {
        self.window.borrow().as_ref().cloned()
    }

    fn dispose_window(owner: &RefCell<Option<gtk::Window>>, display_lost: bool) {
        // Take ownership before GTK callbacks; a nested close sees no window.
        let window = owner.borrow_mut().take();
        if let Some(window) = window {
            window.set_child(None::<&gtk::Widget>);
            if display_lost && let Some(renderer) = window.renderer() {
                renderer.unrealize();
            }
            window.destroy();
            // Finalize while the closing display is still valid. Keeping this
            // strong reference until a later Drop leaves GTK's internal style
            // contexts trying to detach from an already-closed display.
        }
    }

    fn live(&self) -> bool {
        gtk::is_initialized_main_thread()
            && !self.closed.get()
            && self.display.upgrade().is_some_and(|display| {
                !display.is_closed()
                    && gdk::Display::default().as_ref() == Some(&display)
                    && self
                        .window()
                        .is_some_and(|window| gtk::prelude::WidgetExt::display(&window) == display)
            })
    }

    /// Present fixed feedback only. Mapping does not attest human observation.
    /// # Errors
    /// Closed surface or changed/lost display; the surface is destroyed.
    pub fn present(&mut self) -> Result<(), GtkControlErrorV1> {
        if self.live() {
            self.window().ok_or(GtkControlErrorV1)?.present();
            if self.live() {
                return Ok(());
            }
        }
        self.close();
        Err(GtkControlErrorV1)
    }

    /// Local presentation state only; not a native cleanup receipt.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        !self.live()
    }

    /// Destroy feedback without closing the caller's display or main loop.
    pub fn close(&mut self) {
        self.closed.set(true);
        Self::dispose_window(&self.window, false);
        if let Some(handler) = self.display_closed.take()
            && let Some(display) = self.display.upgrade()
        {
            display.disconnect(handler);
        }
    }
}

impl Drop for GtkProfileClosureSurfaceV1 {
    fn drop(&mut self) {
        self.close();
    }
}

impl GtkProfileClosureNoticeV1 {
    /// Fixed parent-supplied history for a separately admitted presentation owner.
    /// This does not attest native cleanup, delivery or permission to retry.
    #[must_use]
    pub const fn from_historical(notice: session::HistoricalClosureNoticeV1) -> Self {
        Self::new(notice.message())
    }

    pub(super) const fn new(message: &'static str) -> Self {
        Self { message }
    }

    /// Historical fixed feedback only; never permission to retry an operation.
    #[must_use]
    pub const fn message(self) -> &'static str {
        self.message
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn mapped(surface: &mut GtkProfileClosureSurfaceV1, context: &glib::MainContext) {
        surface.present().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !surface.window().is_some_and(|window| window.is_mapped()) {
            assert!(Instant::now() < deadline, "notice mapping deadline");
            assert!(!surface.is_closed());
            context.iteration(false);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    #[ignore = "requires explicitly isolated Wayland compositor and bounded external supervisor"]
    fn actual_wayland_notice_dismiss_drop_and_display_loss() {
        struct DisplayOwner(gdk::Display);
        impl Drop for DisplayOwner {
            fn drop(&mut self) {
                if !self.0.is_closed() {
                    self.0.close();
                }
            }
        }
        assert_eq!(
            std::env::var("WBG_CLOSURE_WAYLAND_TEST").as_deref(),
            Ok("1")
        );
        assert!(!gtk::is_initialized());
        gdk::set_allowed_backends("wayland");
        gtk::init().unwrap();
        let display = DisplayOwner(gdk::Display::default().unwrap());
        let context = glib::MainContext::default();
        let _owner = context.acquire().unwrap();
        let notice =
            GtkProfileClosureNoticeV1::new("Connection closed. Private actions unavailable.");
        let mut surface = GtkProfileClosureSurfaceV1::new(notice, &display.0).unwrap();
        mapped(&mut surface, &context);
        let layout = surface
            .window()
            .unwrap()
            .child()
            .unwrap()
            .downcast::<gtk::Box>()
            .unwrap();
        let label = layout
            .first_child()
            .unwrap()
            .downcast::<gtk::Label>()
            .unwrap();
        let dismiss = label
            .next_sibling()
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap();
        assert_eq!(label.text(), notice.message());
        assert_eq!(dismiss.label().as_deref(), Some("Dismiss"));
        assert!(dismiss.next_sibling().is_none());
        dismiss.emit_clicked();
        assert!(surface.is_closed());
        assert!(!surface.window().is_some_and(|window| window.is_mapped()));
        assert!(surface.present().is_err());
        drop((dismiss, label, layout));
        drop(surface);
        assert!(!display.0.is_closed());

        let mut surface = GtkProfileClosureSurfaceV1::new(notice, &display.0).unwrap();
        mapped(&mut surface, &context);
        let window = surface.window().unwrap();
        drop(surface);
        assert!(!window.is_mapped());
        assert!(!window.is_visible());
        drop(window);
        assert!(!display.0.is_closed());

        let mut surface = GtkProfileClosureSurfaceV1::new(notice, &display.0).unwrap();
        mapped(&mut surface, &context);
        display.0.close();
        assert!(surface.is_closed());
        assert!(!surface.window().is_some_and(|window| window.is_mapped()));
        assert!(surface.present().is_err());
        assert!(GtkProfileClosureSurfaceV1::new(notice, &display.0).is_err());
        surface.close();
        drop(surface);
    }
}
