//! One explicit send click bound to the original checked draft paint identity.
use super::{
    CallbackState, ContentPaintState, Profiles, display_live, paint_and_retire, stop_timer,
};
use gtk::{gdk, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
};

pub(super) struct Controls {
    button: gtk::Button,
    identity: Cell<Option<ContentPaintState>>,
}
impl Controls {
    pub(super) fn widgets() -> (gtk::Button, Self) {
        let button = gtk::Button::with_label("Send previewed message");
        button.set_sensitive(false);
        (
            button.clone(),
            Self {
                button,
                identity: Cell::new(None),
            },
        )
    }
    pub(super) fn clear(&self) {
        // Revoke before any GTK setter can synchronously run a signal handler.
        self.identity.set(None);
        self.button.set_sensitive(false);
    }
    fn current(state: &CallbackState<Profiles>, identity: ContentPaintState) -> bool {
        let mut current = false;
        state.operate(|value| {
            current = value.send_current(identity)?;
            Ok(())
        }) && current
    }
    pub(super) fn paint(
        &self,
        state: &CallbackState<Profiles>,
        painting: Option<ContentPaintState>,
    ) {
        self.clear();
        // Use the identity of the rows just painted, never a replacement view
        // installed by a reentrant GTK setter during this paint pass.
        let Some(identity) = painting else {
            return;
        };
        if !Self::current(state, identity) {
            return;
        }
        self.identity.set(Some(identity));
        self.button.set_sensitive(true);
        if self.identity.get() != Some(identity) || !Self::current(state, identity) {
            self.clear();
        }
    }
}
pub(super) fn connect(
    state: &Rc<CallbackState<Profiles>>,
    controls: &Rc<super::Controls>,
    display: &glib::WeakRef<gdk::Display>,
    window: &glib::WeakRef<gtk::Window>,
    timer: &Rc<RefCell<Option<glib::SourceId>>>,
) {
    let button = controls.content.send.button.clone();
    let state = state.clone();
    let controls = Rc::downgrade(controls);
    let display = display.clone();
    let window = window.clone();
    let timer = timer.clone();
    button.connect_clicked(move |_| {
        let result = catch_unwind(AssertUnwindSafe(|| {
            let Some(controls) = controls.upgrade() else {
                return;
            };
            // Capture and revoke before tick/setters. A nested or delayed click
            // cannot retarget itself to a different preview or submit twice.
            let Some(identity) = controls.content.send.identity.take() else {
                return;
            };
            controls.content.send.button.set_sensitive(false);
            state.operate(|value| {
                if !display_live(&display) {
                    return Err(());
                }
                value.tick()?;
                value.send_draft(identity)
            });
            if paint_and_retire(&state, &controls, &window) {
                stop_timer(&timer);
            }
        }));
        if result.is_err() {
            state.operate(|_| Err(()));
            if let Some(controls) = controls.upgrade() {
                controls.clear();
            }
        }
    });
}
