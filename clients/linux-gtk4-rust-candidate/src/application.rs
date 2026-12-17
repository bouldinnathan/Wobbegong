//! Bounded startup delivery. Input is not authorization and is never persisted.
use crate::{model::ExternalInput, native_external, ui};
use gtk::{glib, prelude::*};
use std::{cell::RefCell, ffi::OsString, os::unix::ffi::OsStrExt, path::PathBuf, rc::Rc};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntakeError {
    Arguments,
    Limit,
    Text,
    Busy,
    Closed,
}

enum InputKind {
    Link(Box<str>),
    Notification,
}
pub struct Input(InputKind);
impl Input {
    fn copy(input: ExternalInput<'_>) -> Result<Self, IntakeError> {
        Ok(Self(match input {
            ExternalInput::Notification => InputKind::Notification,
            ExternalInput::Link(bytes) => {
                if bytes.len() > core_api::MAX_DEEP_LINK_BYTES {
                    return Err(IntakeError::Limit);
                }
                if bytes.contains(&0) {
                    return Err(IntakeError::Text);
                }
                let value = std::str::from_utf8(bytes).map_err(|_| IntakeError::Text)?;
                InputKind::Link(value.into())
            }
        }))
    }
    pub fn argument(&self) -> Option<&str> {
        match &self.0 {
            InputKind::Link(value) => Some(value),
            InputKind::Notification => None,
        }
    }
    fn borrowed(&self) -> ExternalInput<'_> {
        match &self.0 {
            InputKind::Link(value) => ExternalInput::Link(value.as_bytes()),
            InputKind::Notification => ExternalInput::Notification,
        }
    }
}

pub fn arguments(args: impl IntoIterator<Item = OsString>) -> Result<Option<Input>, IntakeError> {
    let mut args = args.into_iter();
    args.next().ok_or(IntakeError::Arguments)?;
    let Some(mut value) = args.next() else {
        return Ok(None);
    };
    if value == "--" {
        value = args.next().ok_or(IntakeError::Arguments)?;
    }
    if args.next().is_some() {
        return Err(IntakeError::Arguments);
    }
    Input::copy(ExternalInput::Link(value.as_bytes())).map(Some)
}

#[derive(Default)]
struct Pending {
    input: Option<Input>,
    closed: bool,
}
impl Pending {
    fn offer(&mut self, input: Input) -> Result<(), IntakeError> {
        if self.closed {
            return Err(IntakeError::Closed);
        }
        if self.input.is_some() {
            return Err(IntakeError::Busy);
        }
        self.input = Some(input);
        Ok(())
    }
    fn close(&mut self) {
        self.input = None;
        self.closed = true;
    }
}

enum Phase {
    Dormant,
    Opening,
    Ready(ui::ExternalReceiver),
    Closed,
}
struct Controller {
    app: glib::WeakRef<gtk::Application>,
    path: PathBuf,
    phase: RefCell<Phase>,
    pending: RefCell<Pending>,
}
impl Controller {
    fn activate(self: &Rc<Self>) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        if let Some(window) = app.active_window() {
            window.present();
            return;
        }
        let launch = matches!(*self.phase.borrow(), Phase::Dormant);
        if launch {
            *self.phase.borrow_mut() = Phase::Opening;
            self.launch();
        }
    }
    fn receive(self: &Rc<Self>, input: Input) -> Result<(), IntakeError> {
        let receiver = match &*self.phase.borrow() {
            Phase::Closed => return Err(IntakeError::Closed),
            Phase::Ready(receiver) => Some(receiver.clone()),
            Phase::Dormant | Phase::Opening => None,
        };
        if let Some(receiver) = receiver {
            if receiver.deliver(input.borrowed()) {
                return Ok(());
            }
            self.pending.borrow_mut().close();
            *self.phase.borrow_mut() = Phase::Closed;
            return Err(IntakeError::Closed);
        }
        self.pending.borrow_mut().offer(input)?;
        self.activate();
        Ok(())
    }
    fn launch(self: &Rc<Self>) {
        let Some(app) = self.app.upgrade() else {
            self.finish(None);
            return;
        };
        let weak = Rc::downgrade(self);
        ui::launch_managed(&app, self.path.clone(), move |receiver| {
            if let Some(controller) = weak.upgrade() {
                controller.finish(receiver);
            }
        });
    }
    fn finish(&self, receiver: Option<ui::ExternalReceiver>) {
        let Some(receiver) = receiver else {
            *self.phase.borrow_mut() = Phase::Closed;
            self.pending.borrow_mut().close();
            return;
        };
        *self.phase.borrow_mut() = Phase::Ready(receiver.clone());
        let input = self.pending.borrow_mut().input.take();
        if let Some(input) = input
            && !receiver.deliver(input.borrowed())
        {
            *self.phase.borrow_mut() = Phase::Closed;
            self.pending.borrow_mut().close();
        }
    }
}

pub fn configure(app: &gtk::Application, path: PathBuf) {
    let controller = Rc::new(Controller {
        app: app.downgrade(),
        path,
        phase: RefCell::new(Phase::Dormant),
        pending: RefCell::new(Pending::default()),
    });
    let registration = Rc::new(RefCell::new(None));
    let slot = registration.clone();
    let startup = controller.clone();
    app.connect_startup(move |app| {
        let controller = startup.clone();
        *slot.borrow_mut() = Some(native_external::install(app, move |input| {
            if let Ok(input) = Input::copy(input) {
                let _ = controller.receive(input);
            }
        }));
    });
    let activated = controller.clone();
    app.connect_activate(move |_| activated.activate());
    let command = controller.clone();
    app.connect_command_line(move |_, line| match arguments(line.arguments()) {
        Ok(None) => {
            command.activate();
            glib::ExitCode::SUCCESS
        }
        Ok(Some(input)) => {
            if command.receive(input).is_ok() {
                glib::ExitCode::SUCCESS
            } else {
                glib::ExitCode::FAILURE
            }
        }
        _ => glib::ExitCode::FAILURE,
    });
    app.connect_shutdown(move |_| {
        controller.finish(None);
        registration.borrow_mut().take();
    });
}

#[cfg(test)]
#[path = "application_tests.rs"]
mod tests;
