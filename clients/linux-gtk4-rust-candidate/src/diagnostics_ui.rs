//! Explicit native export of bounded redacted fixture diagnostics only.
use crate::{
    diagnostics_file::{Durability, Failure, Staged},
    file_picker_owner::{Owner, Ticket},
    model::DiagnosticsContext,
};
use gtk::{gio, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

struct Pending {
    ticket: Ticket,
    context: DiagnosticsContext,
    cancel: gio::Cancellable,
    cancelled: bool,
    published: bool,
}

pub(crate) struct Controller {
    owner: RefCell<Owner<DiagnosticsContext>>,
    pending: RefCell<Option<Pending>>,
    current: Box<dyn Fn() -> Option<DiagnosticsContext>>,
    export: Box<dyn Fn(DiagnosticsContext) -> Option<core_api::DiagnosticsExport>>,
    window: glib::WeakRef<gtk::ApplicationWindow>,
    start: gtk::Button,
    stop: gtk::Button,
    label: gtk::Label,
    text: Cell<&'static str>,
    epoch: Cell<u64>,
}

impl Controller {
    pub(crate) fn new(
        window: &gtk::ApplicationWindow,
        body: &gtk::Box,
        current: impl Fn() -> Option<DiagnosticsContext> + 'static,
        export: impl Fn(DiagnosticsContext) -> Option<core_api::DiagnosticsExport> + 'static,
    ) -> Option<Rc<Self>> {
        let start = gtk::Button::with_label("Export redacted diagnostics to a new file…");
        let stop = gtk::Button::with_label("Cancel diagnostics export");
        let label = gtk::Label::new(None);
        label.set_wrap(true);
        label.set_xalign(0.0);
        for widget in [
            start.clone().upcast::<gtk::Widget>(),
            stop.clone().upcast(),
            label.clone().upcast(),
        ] {
            body.append(&widget);
        }
        let this = Rc::new(Self {
            owner: RefCell::new(Owner::new().ok()?),
            pending: RefCell::new(None),
            current: Box::new(current),
            export: Box::new(export),
            window: window.downgrade(),
            start,
            stop,
            label,
            text: Cell::new("No diagnostics file exported. Existing files are never replaced."),
            epoch: Cell::new(0),
        });
        let weak = Rc::downgrade(&this);
        this.start.connect_clicked(move |_| {
            if let Some(this) = weak.upgrade() {
                this.begin();
            }
        });
        let weak = Rc::downgrade(&this);
        this.stop.connect_clicked(move |_| {
            if let Some(this) = weak.upgrade() {
                this.cancel();
            }
        });
        let weak = Rc::downgrade(&this);
        window.connect_unmap(move |_| {
            if let Some(this) = weak.upgrade() {
                this.cancel();
            }
        });
        let weak = Rc::downgrade(&this);
        glib::timeout_add_local(Duration::from_millis(50), move || {
            let Some(this) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            this.refresh();
            glib::ControlFlow::Continue
        });
        this.refresh();
        Some(this)
    }

    fn context(&self) -> Option<DiagnosticsContext> {
        self.window.upgrade()?.is_mapped().then_some(())?;
        (self.current)()
    }

    fn valid(&self, ticket: Ticket) -> bool {
        let allowed = self
            .pending
            .borrow()
            .as_ref()
            .is_some_and(|p| p.ticket == ticket && !p.cancelled);
        allowed
            && self
                .owner
                .borrow_mut()
                .check(ticket, self.context(), Instant::now())
                .is_ok()
    }

    fn status(&self, text: &'static str) {
        self.text.set(text);
        self.epoch.set(self.epoch.get().wrapping_add(1));
        self.publish();
    }

    fn publish(&self) {
        let epoch = self.epoch.get();
        let (busy, cancellable) = self
            .pending
            .borrow()
            .as_ref()
            .map_or((false, false), |p| (true, !p.cancelled && !p.published));
        let available = !busy && self.context().is_some();
        self.start.set_sensitive(available);
        if self.epoch.get() != epoch {
            return;
        }
        self.stop.set_sensitive(cancellable);
        if self.epoch.get() != epoch {
            return;
        }
        self.label.set_text(self.text.get());
    }

    pub(crate) fn refresh(&self) {
        let check = self
            .pending
            .borrow()
            .as_ref()
            .filter(|p| !p.cancelled && !p.published)
            .map(|p| p.ticket);
        if check.is_some_and(|ticket| !self.valid(ticket)) {
            self.cancel();
        }
        self.publish();
    }

    fn begin(self: &Rc<Self>) {
        if self.pending.borrow().is_some() {
            return;
        }
        let Some(context) = self.context() else {
            return;
        };
        let Ok(ticket) = self.owner.borrow_mut().begin(context, Instant::now()) else {
            return;
        };
        let cancel = gio::Cancellable::new();
        *self.pending.borrow_mut() = Some(Pending {
            ticket,
            context,
            cancel: cancel.clone(),
            cancelled: false,
            published: false,
        });
        self.status("Choose a new file for redacted fixture diagnostics.");
        if !self.valid(ticket) {
            self.finish(ticket, "Export cancelled; nothing saved.");
            return;
        }
        let Some(window) = self.window.upgrade() else {
            self.finish(ticket, "Export cancelled; nothing saved.");
            return;
        };
        let dialog = gtk::FileDialog::builder()
            .title("Export redacted diagnostics — new file only")
            .initial_name("wobbegong-diagnostics.txt")
            .modal(true)
            .build();
        let this = Rc::clone(self);
        dialog.save(Some(&window), Some(&cancel), move |result| {
            this.selected(ticket, result);
        });
    }

    fn selected(self: &Rc<Self>, ticket: Ticket, result: Result<gio::File, glib::Error>) {
        if !self.valid(ticket) {
            self.finish(ticket, "Export cancelled; nothing saved.");
            return;
        }
        let file = match result {
            Ok(file) if file.is_native() => file,
            Err(error)
                if error.matches(gtk::DialogError::Dismissed)
                    || error.matches(gtk::DialogError::Cancelled) =>
            {
                self.finish(ticket, "Export cancelled; nothing saved.");
                return;
            }
            _ => {
                self.finish(ticket, "Export unavailable; nothing saved.");
                return;
            }
        };
        let Some(path) = file.path() else {
            self.finish(ticket, "Export unavailable; nothing saved.");
            return;
        };
        let context = self
            .pending
            .borrow()
            .as_ref()
            .filter(|p| p.ticket == ticket)
            .map(|p| p.context);
        let Some(bytes) = context.and_then(|c| (self.export)(c)) else {
            self.finish(ticket, "Export refused; nothing saved.");
            return;
        };
        self.status("Preparing redacted diagnostics…");
        if !self.valid(ticket) {
            self.finish(ticket, "Export cancelled; nothing saved.");
            return;
        }
        // Retain the controller and occupied slot until worker cleanup completes.
        // Cancelling never allows another export to overlap an unfinished worker.
        let this = Rc::clone(self);
        glib::MainContext::default().spawn_local(async move {
            let staged = gio::spawn_blocking(move || Staged::prepare(&path, &bytes)).await;
            if !this.valid(ticket) {
                drop(staged);
                this.finish(ticket, "Export cancelled; nothing saved.");
                return;
            }
            let Ok(Ok(staged)) = staged else {
                this.finish(ticket, "Export unavailable; nothing saved.");
                return;
            };
            let published = match staged.publish(|| this.valid(ticket)) {
                Ok(published) => published,
                Err(Failure::DestinationExists) => {
                    this.finish(
                        ticket,
                        "File already exists; nothing replaced. Choose a new name.",
                    );
                    return;
                }
                Err(_) => {
                    this.finish(ticket, "Export refused; nothing saved.");
                    return;
                }
            };
            // There is no callback between linkat and this committed-state mark.
            if let Some(pending) = this
                .pending
                .borrow_mut()
                .as_mut()
                .filter(|p| p.ticket == ticket)
            {
                pending.published = true;
            }
            this.status("Diagnostics saved; checking durability…");
            let result = gio::spawn_blocking(move || published.sync()).await;
            this.finish(
                ticket,
                if matches!(result, Ok(Durability::Durable)) {
                    "Redacted diagnostics saved."
                } else {
                    "Diagnostics saved; durability could not be confirmed."
                },
            );
        });
    }

    fn cancel(&self) {
        let cancel = {
            let mut pending = self.pending.borrow_mut();
            let Some(pending) = pending.as_mut().filter(|p| !p.cancelled && !p.published) else {
                return;
            };
            pending.cancelled = true;
            let _ = self.owner.borrow_mut().cancel(pending.ticket);
            pending.cancel.clone()
        };
        self.status("Cancelling diagnostics export…");
        cancel.cancel();
    }

    fn finish(&self, ticket: Ticket, text: &'static str) {
        if self
            .pending
            .borrow()
            .as_ref()
            .is_none_or(|p| p.ticket != ticket)
        {
            return;
        }
        let _ = self.owner.borrow_mut().terminal(ticket);
        self.pending.borrow_mut().take();
        self.status(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Action, Model};

    fn pump(deadline: Instant, ready: impl Fn() -> bool) {
        while !ready() {
            assert!(Instant::now() < deadline, "native-export-deadline");
            glib::MainContext::default().iteration(false);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    #[ignore = "requires owned real SaveFile portal and native input driver"]
    fn actual_portal_diagnostics_save_and_dismissal() {
        assert_eq!(
            std::env::var("WBG_RUN_DIAGNOSTICS_PORTAL").as_deref(),
            Ok("1")
        );
        gtk::init().unwrap();
        let app = gtk::Application::builder()
            .application_id("org.wobbegong.DiagnosticsExportTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        app.register(None::<&gio::Cancellable>).unwrap();
        let window = gtk::ApplicationWindow::builder().application(&app).build();
        let body = gtk::Box::new(gtk::Orientation::Vertical, 6);
        window.set_child(Some(&body));
        let model = Rc::new(RefCell::new(Model::new().unwrap()));
        for action in [Action::Create, Action::Approve, Action::Unlock] {
            model.borrow_mut().dispatch(action).unwrap();
        }
        let current = Rc::clone(&model);
        let export = Rc::clone(&model);
        let controller = Controller::new(
            &window,
            &body,
            move || current.borrow().diagnostics_context(),
            move |context| export.borrow().diagnostics_export(context).ok(),
        )
        .unwrap();
        let context = model.borrow().diagnostics_context().unwrap();
        let expected = model.borrow().diagnostics_export(context).unwrap();
        let root = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
        let destination = root.join("diagnostics-synthetic.txt");
        assert!(!destination.exists());
        let deadline = Instant::now() + Duration::from_secs(30);
        window.present();
        pump(deadline, || window.is_mapped());
        for round in 0..2 {
            controller.start.emit_clicked();
            assert!(controller.pending.borrow().is_some());
            std::fs::write(root.join(format!("want-save-{round}")), b"ready").unwrap();
            pump(deadline, || root.join(format!("mapped-{round}")).exists());
            pump(deadline, || controller.pending.borrow().is_none());
            if round == 0 {
                assert_eq!(controller.label.text(), "Redacted diagnostics saved.");
            } else {
                assert_eq!(controller.label.text(), "Export cancelled; nothing saved.");
            }
            assert_eq!(std::fs::read(&destination).unwrap(), expected.as_bytes());
            std::fs::write(root.join(format!("client-terminal-{round}")), b"terminal").unwrap();
            pump(deadline, || root.join(format!("cleaned-{round}")).exists());
        }
        std::fs::remove_file(destination).unwrap();
        window.destroy();
    }

    #[test]
    #[ignore = "requires owned real SaveFile portal lifecycle driver"]
    fn actual_portal_diagnostics_cancellation_and_context_loss() {
        assert_eq!(
            std::env::var("WBG_RUN_DIAGNOSTICS_PORTAL").as_deref(),
            Ok("1")
        );
        gtk::init().unwrap();
        let app = gtk::Application::builder()
            .application_id("org.wobbegong.DiagnosticsLifecycleTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        app.register(None::<&gio::Cancellable>).unwrap();
        let window = gtk::ApplicationWindow::builder().application(&app).build();
        let body = gtk::Box::new(gtk::Orientation::Vertical, 6);
        window.set_child(Some(&body));
        let model = Rc::new(RefCell::new(Model::new().unwrap()));
        for action in [Action::Create, Action::Approve, Action::Unlock] {
            model.borrow_mut().dispatch(action).unwrap();
        }
        let current = Rc::clone(&model);
        let exports = Rc::new(Cell::new(0));
        let attempted = Rc::clone(&exports);
        let controller = Controller::new(
            &window,
            &body,
            move || current.borrow().diagnostics_context(),
            move |_| {
                attempted.set(attempted.get() + 1);
                None
            },
        )
        .unwrap();
        let root = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
        let deadline = Instant::now() + Duration::from_secs(30);
        window.present();
        pump(deadline, || window.is_mapped());
        for round in 0..5 {
            controller.start.emit_clicked();
            let ticket = controller.pending.borrow().as_ref().unwrap().ticket;
            controller.start.emit_clicked();
            assert!(controller.pending.borrow().as_ref().unwrap().ticket == ticket);
            std::fs::write(root.join(format!("want-save-{round}")), b"ready").unwrap();
            pump(deadline, || root.join(format!("mapped-{round}")).exists());
            match round {
                0 => controller.stop.emit_clicked(),
                1 => model.borrow_mut().dispatch(Action::SelectRoom(0)).unwrap(),
                2 => {
                    model.borrow_mut().dispatch(Action::Lock).unwrap();
                    model.borrow_mut().dispatch(Action::Unlock).unwrap();
                }
                3 => window.set_visible(false),
                4 => model.borrow_mut().dispatch(Action::Close).unwrap(),
                _ => unreachable!(),
            }
            controller.refresh();
            pump(deadline, || controller.pending.borrow().is_none());
            assert_eq!(controller.label.text(), "Export cancelled; nothing saved.");
            assert_eq!(exports.get(), 0);
            assert!(!root.join("wobbegong-diagnostics.txt").exists());
            std::fs::write(root.join(format!("client-terminal-{round}")), b"terminal").unwrap();
            pump(deadline, || root.join(format!("cleaned-{round}")).exists());
            if round == 3 {
                window.present();
                pump(deadline, || window.is_mapped());
            }
        }
        controller.start.emit_clicked();
        assert!(controller.pending.borrow().is_none());
        assert_eq!(exports.get(), 0);
        window.destroy();
    }
}

#[cfg(test)]
#[path = "diagnostics_publication_tests.rs"]
mod publication_tests;
