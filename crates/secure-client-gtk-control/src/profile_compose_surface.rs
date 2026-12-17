//! Plain bounded editor; each buffer retains one original view identity.
use super::{
    CallbackState, ContentPaintState, Profiles, display_live, paint_and_retire, stop_timer,
};
use crate::profiles::{COMPOSE_BYTES, compose_fits_insert};
use gtk::{gdk, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    panic::{AssertUnwindSafe, catch_unwind},
    rc::{Rc, Weak},
};

#[derive(Clone)]
struct Context {
    state: Weak<CallbackState<Profiles>>,
    display: glib::WeakRef<gdk::Display>,
}
struct LiveBuffer {
    buffer: glib::WeakRef<gtk::TextBuffer>,
    handler: glib::SignalHandlerId,
    active: Rc<Cell<bool>>,
}
pub(super) struct Controls {
    editor: gtk::TextView,
    prepare: gtk::Button,
    identity: Cell<Option<ContentPaintState>>,
    context: RefCell<Option<Context>>,
    live: RefCell<Option<LiveBuffer>>,
}
impl Controls {
    pub(super) fn widgets() -> (gtk::Box, Self) {
        let layout = gtk::Box::new(gtk::Orientation::Vertical, 6);
        let label = gtk::Label::new(Some("Message (up to 8 KiB of text)"));
        let editor = gtk::TextView::new();
        editor.set_editable(false);
        editor.set_sensitive(false);
        editor.set_wrap_mode(gtk::WrapMode::WordChar);
        editor.buffer().set_enable_undo(false);
        let scroll = gtk::ScrolledWindow::builder()
            .min_content_height(80)
            .max_content_height(160)
            .child(&editor)
            .build();
        let prepare = gtk::Button::with_label("Preview draft");
        prepare.set_sensitive(false);
        layout.append(&label);
        layout.append(&scroll);
        layout.append(&prepare);
        (
            layout,
            Self {
                editor,
                prepare,
                identity: Cell::new(None),
                context: RefCell::new(None),
                live: RefCell::new(None),
            },
        )
    }
    pub(super) fn clear(&self) {
        self.identity.set(None);
        // Retired clipboard buffers must remain unable to refill, while their
        // live callback releases all application-owned context immediately.
        let live = self.live.borrow_mut().take();
        if let Some(live) = live {
            live.active.set(false);
            if let Some(buffer) = live.buffer.upgrade() {
                buffer.connect_insert_text(|buffer, _, _| {
                    buffer.stop_signal_emission_by_name("insert-text");
                });
                buffer.disconnect(live.handler);
                // Clear this exact retired buffer before setters can reenter
                // and replace the editor's current buffer with another one.
                if buffer.char_count() != 0 {
                    buffer.set_text("");
                }
            }
        }
        self.editor.set_editable(false);
        self.editor.set_sensitive(false);
        self.prepare.set_sensitive(false);
        let buffer = self.editor.buffer();
        if buffer.char_count() != 0 {
            buffer.set_text("");
        }
    }
    fn current(state: &CallbackState<Profiles>, identity: ContentPaintState) -> bool {
        let mut current = false;
        state.operate(|value| {
            current = value.compose_current(identity)?;
            Ok(())
        }) && current
    }
    pub(super) fn paint(&self, state: &CallbackState<Profiles>) {
        let Some(identity) = state
            .value
            .try_borrow()
            .ok()
            .and_then(|value| value.content_paint_state())
        else {
            self.clear();
            return;
        };
        if !Self::current(state, identity) {
            self.clear();
            return;
        }
        if self.identity.get() != Some(identity) {
            self.clear();
            if !Self::current(state, identity) {
                return;
            }
            let Some(context) = self.context.borrow().clone() else {
                return;
            };
            let (buffer, live) = new_buffer(context, identity);
            *self.live.borrow_mut() = Some(live);
            self.editor.set_buffer(Some(&buffer));
            let live = self.live.borrow().as_ref().is_some_and(|held| {
                held.active.get() && held.buffer.upgrade().as_ref() == Some(&buffer)
            });
            if !live || !Self::current(state, identity) || self.identity.get().is_some() {
                self.clear();
                return;
            }
            self.identity.set(Some(identity));
        }
        self.editor.set_editable(true);
        if !self.same(state, identity) {
            self.clear();
            return;
        }
        self.editor.set_sensitive(true);
        if !self.same(state, identity) {
            self.clear();
            return;
        }
        self.prepare
            .set_sensitive(self.editor.buffer().char_count() > 0);
        if !self.same(state, identity) {
            self.clear();
        }
    }
    fn same(&self, state: &CallbackState<Profiles>, identity: ContentPaintState) -> bool {
        self.identity.get() == Some(identity) && Self::current(state, identity)
    }
}

impl Drop for Controls {
    fn drop(&mut self) {
        self.clear();
    }
}

fn new_buffer(context: Context, identity: ContentPaintState) -> (gtk::TextBuffer, LiveBuffer) {
    let buffer = gtk::TextBuffer::new(None);
    buffer.set_enable_undo(false);
    buffer.connect_insert_child_anchor(|buffer, _, _| {
        buffer.stop_signal_emission_by_name("insert-child-anchor");
    });
    buffer.connect_insert_paintable(|buffer, _, _| {
        buffer.stop_signal_emission_by_name("insert-paintable");
    });
    let active = Rc::new(Cell::new(true));
    let current_buffer = active.clone();
    let handler = buffer.connect_insert_text(move |buffer, _, incoming| {
        let accepted = catch_unwind(AssertUnwindSafe(|| {
            if !current_buffer.get()
                || incoming.len() > COMPOSE_BYTES
                || !display_live(&context.display)
            {
                return false;
            }
            let Some(state) = context.state.upgrade() else {
                return false;
            };
            // Delayed clipboard callbacks keep this buffer and its original
            // identity; changing the selected page never retargets them.
            if !Controls::current(&state, identity) {
                return false;
            }
            let current = buffer.text(&buffer.start_iter(), &buffer.end_iter(), true);
            current_buffer.get() && compose_fits_insert(current.len(), incoming)
        }))
        .unwrap_or(false);
        if !accepted {
            buffer.stop_signal_emission_by_name("insert-text");
        }
    });
    let live = LiveBuffer {
        buffer: buffer.downgrade(),
        handler,
        active,
    };
    (buffer, live)
}

pub(super) fn connect(
    state: &Rc<CallbackState<Profiles>>,
    controls: &Rc<super::Controls>,
    display: &glib::WeakRef<gdk::Display>,
    window: &glib::WeakRef<gtk::Window>,
    timer: &Rc<RefCell<Option<glib::SourceId>>>,
) {
    *controls.content.compose.context.borrow_mut() = Some(Context {
        state: Rc::downgrade(state),
        display: display.clone(),
    });
    let button = controls.content.compose.prepare.clone();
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
            let Some(identity) = controls.content.compose.identity.get() else {
                return;
            };
            if !display_live(&display) || !Controls::current(&state, identity) {
                controls.content.compose.clear();
                return;
            }
            let buffer = controls.content.compose.editor.buffer();
            let text = buffer.text(&buffer.start_iter(), &buffer.end_iter(), true);
            if text.is_empty() || text.len() > COMPOSE_BYTES {
                return;
            }
            state.operate(|value| {
                if !display_live(&display) {
                    return Err(());
                }
                value.tick()?;
                value.prepare_draft(identity, text.as_str())
            });
            drop(text);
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
