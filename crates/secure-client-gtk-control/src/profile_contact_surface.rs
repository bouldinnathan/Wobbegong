//! Fixed local-file selection controls, with no caller-supplied consent.
use super::{
    CallbackState, Click, ContentAction, Profiles, display_live, paint_and_retire, stop_timer,
};
use crate::profiles::ContactPick;
use gtk::{gdk, glib, prelude::*};
use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
};

pub(super) struct Controls {
    pub(super) import: gtk::Button,
    pub(super) invite: gtk::Button,
    pub(super) history: gtk::Button,
    pub(super) compare: gtk::Button,
    pub(super) confirm: gtk::Button,
    pub(super) open: gtk::Button,
    picker: RefCell<Option<gtk::gio::Cancellable>>,
}
impl Controls {
    pub(super) fn widgets() -> (gtk::Box, Self) {
        let layout = gtk::Box::new(gtk::Orientation::Vertical, 8);
        let value = Self {
            import: gtk::Button::with_label("Import contact"),
            invite: gtk::Button::with_label("Choose invitation file"),
            history: gtk::Button::with_label("Choose signed history file"),
            compare: gtk::Button::with_label("Request contact comparison"),
            confirm: gtk::Button::with_label("Continue to comparison prompt"),
            open: gtk::Button::with_label("Open conversation"),
            picker: RefCell::new(None),
        };
        for button in [
            &value.import,
            &value.invite,
            &value.history,
            &value.compare,
            &value.confirm,
            &value.open,
        ] {
            layout.append(button);
        }
        (layout, value)
    }
    fn retire_picker(&self) {
        let picker = self.picker.borrow_mut().take();
        if let Some(picker) = picker {
            picker.cancel();
        }
    }
    pub(super) fn clear(&self) {
        self.retire_picker();
        for button in [
            &self.import,
            &self.invite,
            &self.history,
            &self.compare,
            &self.confirm,
            &self.open,
        ] {
            button.set_sensitive(false);
        }
    }
    pub(super) fn paint(&self, state: &CallbackState<Profiles>) {
        if state.failed.get()
            || !state
                .value
                .try_borrow()
                .is_ok_and(|value| value.contact_picking().is_some())
        {
            self.retire_picker();
        }
        for (button, action) in [
            (&self.import, ContentAction::Import),
            (&self.invite, ContentAction::ChooseInvite),
            (&self.history, ContentAction::ChooseHistory),
            (&self.compare, ContentAction::Compare),
            (&self.confirm, ContentAction::Confirm),
            (&self.open, ContentAction::OpenContact),
        ] {
            button.set_sensitive(super::Controls::enabled(state, Click::Content(action)));
        }
    }
}

pub(super) fn show_picker(
    state: &Rc<CallbackState<Profiles>>,
    controls: &Rc<super::Controls>,
    display: &glib::WeakRef<gdk::Display>,
    window: &glib::WeakRef<gtk::Window>,
    timer: &Rc<RefCell<Option<glib::SourceId>>>,
) {
    let Some(pick) = state
        .value
        .try_borrow()
        .ok()
        .and_then(|value| value.contact_picking())
    else {
        return;
    };
    if state.failed.get()
        || controls.content.contact.picker.borrow().is_some()
        || !display_live(display)
    {
        return;
    }
    // No file bytes may overlap live composer widgets in the shared input
    // allowance. Late callbacks still require the original input/picker state.
    controls.content.compose.clear();
    let Some(parent) = window.upgrade() else {
        return;
    };
    let dialog = gtk::FileDialog::builder()
        .title(match pick {
            ContactPick::Invite => "Choose contact invite",
            ContactPick::History => "Choose signed contact history",
        })
        .modal(true)
        .accept_label("Open")
        .build();
    if state.failed.get()
        || !state
            .value
            .try_borrow()
            .is_ok_and(|value| value.contact_picking() == Some(pick))
    {
        return;
    }
    let cancellation = gtk::gio::Cancellable::new();
    *controls.content.contact.picker.borrow_mut() = Some(cancellation.clone());
    let request = cancellation.clone();
    let state = state.clone();
    let controls = Rc::downgrade(controls);
    let display = display.clone();
    let window = window.clone();
    let timer = timer.clone();
    dialog.open(Some(&parent), Some(&cancellation), move |response| {
        let result = catch_unwind(AssertUnwindSafe(|| {
            let Some(controls) = controls.upgrade() else {
                return;
            };
            // Exact dialog identity suppresses delayed responses even if another
            // import is already selecting a file of the same kind.
            let current = {
                let mut held = controls.content.contact.picker.borrow_mut();
                if held.as_ref() != Some(&request) {
                    return;
                }
                held.take()
            };
            let path = response.ok().and_then(|file| file.path());
            drop(current);
            state.operate(|value| {
                if !display_live(&display) {
                    return Err(());
                }
                value.tick()?;
                value.contact_picked(pick, path.as_deref())
            });
            if paint_and_retire(&state, &controls, &window) {
                stop_timer(&timer);
            }
        }));
        if result.is_err() {
            state.operate(|_| Err(()));
        }
    });
}
