//! Native selection only. File contents/paths never enter the synthetic core.
use crate::{
    file_picker_owner::{Owner, Ticket},
    model::PickerContext,
};
use gtk::{gio, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

struct Selection {
    ticket: Ticket,
    cancellable: gio::Cancellable,
    terminal: bool,
    file: Option<gio::File>,
    watcher: Option<Box<dyn FnOnce()>>,
    observed: bool,
}

impl Drop for Selection {
    fn drop(&mut self) {
        if let Some(watcher) = self.watcher.take() {
            watcher();
        }
    }
}

pub(crate) struct Controller {
    owner: RefCell<Owner<PickerContext>>,
    selection: RefCell<Option<Selection>>,
    current: Box<dyn Fn() -> Option<PickerContext>>,
    window: glib::WeakRef<gtk::ApplicationWindow>,
    start: gtk::Button,
    stop: gtk::Button,
    label: gtk::Label,
    epoch: Cell<u64>,
    closing: Cell<bool>,
}

impl Controller {
    pub(crate) fn new(
        window: &gtk::ApplicationWindow,
        body: &gtk::Box,
        current: impl Fn() -> Option<PickerContext> + 'static,
    ) -> Option<Rc<Self>> {
        let owner = Owner::new().ok()?;
        let start = gtk::Button::with_label("Choose local attachment…");
        let stop = gtk::Button::with_label("Cancel / clear attachment selection");
        let label = gtk::Label::new(None);
        label.set_wrap(true);
        label.set_xalign(0.0);
        body.append(&start);
        body.append(&stop);
        body.append(&label);
        let this = Rc::new(Self {
            owner: RefCell::new(owner),
            selection: RefCell::new(None),
            current: Box::new(current),
            window: window.downgrade(),
            start,
            stop,
            label,
            epoch: Cell::new(0),
            closing: Cell::new(false),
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

    fn context(&self) -> Option<PickerContext> {
        if !self.window.upgrade()?.is_mapped() {
            return None;
        }
        (self.current)()
    }

    fn valid(&self) -> bool {
        let ticket = self.selection.borrow().as_ref().map(|s| s.ticket);
        ticket.is_none_or(|ticket| {
            self.owner
                .borrow_mut()
                .check(ticket, self.context(), Instant::now())
                .is_ok()
        })
    }

    fn changed(&self) {
        // No authority uses this counter; it only detects synchronous nested
        // widget callbacks. Owner tickets never wrap or reuse their identities.
        self.epoch.set(self.epoch.get().wrapping_add(1));
    }

    fn begin(self: &Rc<Self>) {
        if self.selection.borrow().is_some() {
            return;
        }
        let Some(context) = self.context() else {
            self.refresh();
            return;
        };
        let Ok(ticket) = self.owner.borrow_mut().begin(context, Instant::now()) else {
            return;
        };
        let cancellable = gio::Cancellable::new();
        *self.selection.borrow_mut() = Some(Selection {
            ticket,
            cancellable: cancellable.clone(),
            terminal: false,
            file: None,
            watcher: None,
            observed: false,
        });
        self.closing.set(false);
        self.changed();
        self.publish();
        // A sensitivity/label observer can lock or close before native launch.
        if !self.valid() || self.closing.get() {
            self.finish(ticket, None);
            return;
        }
        let weak = Rc::downgrade(self);
        gio::bus_get(gio::BusType::Session, Some(&cancellable), move |result| {
            let Some(this) = weak.upgrade() else {
                return;
            };
            let Ok(connection) = result else {
                this.finish(ticket, None);
                return;
            };
            if !this.exact(ticket) {
                return;
            }
            if !this.valid() || this.closing.get() {
                this.finish(ticket, None);
                return;
            }
            let appeared = Rc::downgrade(&this);
            let vanished = Rc::downgrade(&this);
            let watcher = gio::bus_watch_name_on_connection(
                &connection,
                "org.freedesktop.portal.Desktop",
                gio::BusNameWatcherFlags::NONE,
                move |_, _, _| {
                    if let Some(this) = appeared.upgrade() {
                        this.observed(ticket);
                    }
                },
                move |_, _| {
                    if let Some(this) = vanished.upgrade() {
                        this.observed(ticket);
                    }
                },
            );
            // GIO schedules initial notification on the main context; no
            // native chooser starts until that observation has been delivered.
            if let Some(selection) = this
                .selection
                .borrow_mut()
                .as_mut()
                .filter(|s| s.ticket == ticket)
            {
                selection.watcher = Some(Box::new(move || gio::bus_unwatch_name(watcher)));
            } else {
                gio::bus_unwatch_name(watcher);
            }
        });
    }

    fn exact(&self, ticket: Ticket) -> bool {
        self.selection
            .borrow()
            .as_ref()
            .is_some_and(|s| s.ticket == ticket)
    }

    fn observed(self: &Rc<Self>, ticket: Ticket) {
        let first = {
            let mut slot = self.selection.borrow_mut();
            let Some(selection) = slot.as_mut().filter(|s| s.ticket == ticket) else {
                return;
            };
            !std::mem::replace(&mut selection.observed, true)
        };
        if !first {
            // Loss, replacement, or appearance after an absent initial owner
            // never transfers this selection to a new portal incarnation.
            self.cancel();
            return;
        }
        if !self.valid() || self.closing.get() {
            self.finish(ticket, None);
            return;
        }
        let Some(window) = self.window.upgrade() else {
            self.finish(ticket, None);
            return;
        };
        let Some(cancellable) = self
            .selection
            .borrow()
            .as_ref()
            .map(|s| s.cancellable.clone())
        else {
            return;
        };
        let dialog = gtk::FileDialog::builder()
            .title("Choose a local attachment — selection only")
            .modal(true)
            .build();
        let weak = Rc::downgrade(self);
        dialog.open(Some(&window), Some(&cancellable), move |result| {
            if let Some(this) = weak.upgrade() {
                this.finish(ticket, result.ok().filter(gio::File::is_native));
            }
        });
    }

    fn finish(&self, ticket: Ticket, file: Option<gio::File>) {
        if self
            .selection
            .borrow()
            .as_ref()
            .is_none_or(|s| s.ticket != ticket)
        {
            return;
        }
        let accepted = self
            .owner
            .borrow_mut()
            .check(ticket, self.context(), Instant::now())
            .is_ok()
            && !self.closing.get();
        if accepted && file.is_some() {
            if let Some(selection) = self.selection.borrow_mut().as_mut() {
                selection.terminal = true;
                selection.file = file;
            }
        } else {
            self.selection.borrow_mut().take();
            let _ = self.owner.borrow_mut().terminal(ticket);
            self.closing.set(false);
        }
        self.changed();
        self.refresh();
    }

    fn cancel(&self) {
        let native = {
            let mut slot = self.selection.borrow_mut();
            let Some(selection) = slot.as_mut() else {
                return;
            };
            if self.closing.replace(true) {
                return;
            }
            let _ = self.owner.borrow_mut().cancel(selection.ticket);
            selection.file = None;
            let native = selection.cancellable.clone();
            if selection.terminal {
                let _ = self.owner.borrow_mut().terminal(selection.ticket);
                slot.take();
                self.closing.set(false);
            }
            native
        };
        self.changed();
        // Cancel may synchronously invoke the native callback; no borrow spans it.
        native.cancel();
        self.publish();
    }

    pub(crate) fn refresh(&self) {
        if !self.valid() {
            self.cancel();
        }
        self.publish();
    }

    fn publish(&self) {
        let epoch = self.epoch.get();
        let (busy, selected) = self
            .selection
            .borrow()
            .as_ref()
            .map_or((false, false), |s| (true, s.file.is_some()));
        self.start.set_sensitive(!busy && self.context().is_some());
        if self.epoch.get() != epoch {
            return;
        }
        self.stop.set_sensitive(busy && !self.closing.get());
        if self.epoch.get() != epoch {
            return;
        }
        self.label.set_text(if self.closing.get() {
            "Cancelling attachment selection…"
        } else if selected {
            "Local file selected. Contents have not been read or sent."
        } else if busy {
            "Choosing a local attachment…"
        } else {
            "No local attachment selected. File transfer is unavailable in this fixture."
        });
        if self.epoch.get() == epoch && !self.valid() {
            self.cancel();
        }
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        if let Some(selection) = self.selection.get_mut().take() {
            selection.cancellable.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Action, Model};
    use std::io::Write;

    fn pump(deadline: Instant, ready: impl Fn() -> bool) {
        while !ready() {
            assert!(Instant::now() < deadline, "native-picker-deadline");
            glib::MainContext::default().iteration(false);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn selected_model() -> Rc<RefCell<Model>> {
        let model = Rc::new(RefCell::new(Model::new().unwrap()));
        for action in [
            Action::Create,
            Action::Approve,
            Action::Unlock,
            Action::SelectRoom(0),
        ] {
            model.borrow_mut().dispatch(action).unwrap();
        }
        model
    }

    #[test]
    #[ignore = "requires owned real FileChooser portal and native selection driver"]
    fn actual_portal_file_dialog_selection_and_dismissal() {
        assert_eq!(std::env::var("WBG_RUN_FILE_PORTAL").as_deref(), Ok("1"));
        gtk::init().unwrap();
        let app = gtk::Application::builder()
            .application_id("org.wobbegong.PortalSelectionTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        app.register(None::<&gio::Cancellable>).unwrap();
        let window = gtk::ApplicationWindow::builder().application(&app).build();
        let body = gtk::Box::new(gtk::Orientation::Vertical, 6);
        window.set_child(Some(&body));
        let model = selected_model();
        let observed = model.clone();
        let controller = Controller::new(&window, &body, move || {
            observed.borrow().file_picker_context()
        })
        .unwrap();
        let root = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
        let path = root.join("picker-synthetic.txt");
        let mut fixture = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        fixture
            .write_all(b"owned synthetic selection fixture")
            .unwrap();
        drop(fixture);
        let expected = gio::File::for_path(&path);
        let deadline = Instant::now() + Duration::from_secs(30);
        window.present();
        pump(deadline, || window.is_mapped());
        for round in 0..3 {
            controller.start.emit_clicked();
            std::fs::write(root.join(format!("want-open-{round}")), b"ready").unwrap();
            pump(deadline, || root.join(format!("mapped-{round}")).exists());
            assert_eq!(
                gtk::Window::list_toplevels()
                    .iter()
                    .filter(|w| w.is_mapped())
                    .count(),
                1
            );
            if round == 1 {
                pump(deadline, || controller.selection.borrow().is_none());
                assert!(!controller.label.text().starts_with("Local file selected."));
            } else {
                pump(deadline, || {
                    controller
                        .selection
                        .borrow()
                        .as_ref()
                        .is_some_and(|s| s.terminal)
                });
                assert!(controller.selection.borrow().as_ref().is_some_and(|s| {
                    s.file.as_ref().is_some_and(|file| file.equal(&expected))
                }));
                assert!(controller.label.text().starts_with("Local file selected."));
                assert!(controller.valid());
                controller.stop.emit_clicked();
                assert!(controller.selection.borrow().is_none());
                assert!(!controller.label.text().starts_with("Local file selected."));
            }
            std::fs::write(root.join(format!("client-terminal-{round}")), b"terminal").unwrap();
            pump(deadline, || root.join(format!("cleaned-{round}")).exists());
        }
        std::fs::remove_file(path).unwrap();
        println!("WBG_PORTAL_DIAG file-portal-selection-complete");
        window.destroy();
    }

    #[test]
    #[ignore = "requires owned real FileChooser portal and backend-window witnesses"]
    fn actual_portal_file_dialog_cancellation_and_loss() {
        assert_eq!(std::env::var("WBG_RUN_FILE_PORTAL").as_deref(), Ok("1"));
        gtk::init().unwrap();
        let app = gtk::Application::builder()
            .application_id("org.wobbegong.PortalPickerTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        app.register(None::<&gio::Cancellable>).unwrap();
        let window = gtk::ApplicationWindow::builder().application(&app).build();
        let body = gtk::Box::new(gtk::Orientation::Vertical, 6);
        window.set_child(Some(&body));
        let model = Rc::new(RefCell::new(Model::new().unwrap()));
        for action in [
            Action::Create,
            Action::Approve,
            Action::Unlock,
            Action::SelectRoom(0),
        ] {
            model.borrow_mut().dispatch(action).unwrap();
        }
        let observed = model.clone();
        let controller = Controller::new(&window, &body, move || {
            observed.borrow().file_picker_context()
        })
        .unwrap();
        let root = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
        let deadline = Instant::now() + Duration::from_secs(30);
        window.present();
        pump(deadline, || window.is_mapped());
        for round in 0..2 {
            println!("WBG_PORTAL_DIAG file-portal-open");
            controller.start.emit_clicked();
            std::fs::write(root.join(format!("want-open-{round}")), b"ready").unwrap();
            pump(deadline, || root.join(format!("mapped-{round}")).exists());
            assert!(
                controller
                    .selection
                    .borrow()
                    .as_ref()
                    .is_some_and(|s| !s.terminal && s.file.is_none())
            );
            assert_eq!(
                gtk::Window::list_toplevels()
                    .iter()
                    .filter(|w| w.is_mapped())
                    .count(),
                1
            );
            if round == 0 {
                println!("WBG_PORTAL_DIAG file-portal-cancel");
                controller.stop.emit_clicked();
            } else {
                println!("WBG_PORTAL_DIAG file-portal-loss");
                std::fs::write(root.join("lose-service"), b"ready").unwrap();
                pump(deadline, || root.join("service-terminal").exists());
            }
            pump(deadline, || controller.selection.borrow().is_none());
            assert!(!controller.label.text().starts_with("Local file selected."));
            std::fs::write(root.join(format!("client-terminal-{round}")), b"terminal").unwrap();
            pump(deadline, || root.join(format!("cleaned-{round}")).exists());
        }
        println!("WBG_PORTAL_DIAG file-portal-complete");
        window.destroy();
    }

    #[test]
    #[allow(deprecated)] // Inspect the actual GTK fallback, not a replacement UI.
    #[ignore = "requires owned GTK display/private bus and writable private runtime"]
    fn actual_file_dialog_selection_and_cancellation() {
        assert_eq!(
            std::env::var("WOBBEGONG_RUN_GTK_RUST_CANDIDATE_TEST").as_deref(),
            Ok("1")
        );
        gtk::init().unwrap();
        let app = gtk::Application::builder()
            .application_id("org.wobbegong.NativePickerTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        app.register(None::<&gio::Cancellable>).unwrap();
        let window = gtk::ApplicationWindow::builder().application(&app).build();
        let body = gtk::Box::new(gtk::Orientation::Vertical, 6);
        window.set_child(Some(&body));
        let model = selected_model();
        let observed = model.clone();
        let controller = Controller::new(&window, &body, move || {
            observed.borrow().file_picker_context()
        })
        .unwrap();
        let path = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap())
            .join("picker-synthetic.txt");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(b"fixed synthetic attachment fixture\n")
            .unwrap();
        drop(file);
        let selected = gio::File::for_path(&path);
        let deadline = Instant::now() + Duration::from_secs(20);
        println!("WBG_PORTAL_DIAG picker-parent");
        window.present();
        pump(deadline, || window.is_mapped());
        let chooser = || {
            gtk::Window::list_toplevels()
                .into_iter()
                .filter_map(|w| w.downcast::<gtk::FileChooserDialog>().ok())
                .find(gtk::prelude::WidgetExt::is_mapped)
        };
        println!("WBG_PORTAL_DIAG picker-open");
        controller.start.emit_clicked();
        pump(deadline, || chooser().is_some());
        let dialog = chooser().unwrap();
        assert_eq!(dialog.transient_for().as_ref(), Some(window.upcast_ref()));
        println!("WBG_PORTAL_DIAG picker-set-file");
        dialog.set_file(&selected).unwrap();
        pump(deadline, || {
            dialog.file().is_some_and(|file| file.equal(&selected))
        });
        println!("WBG_PORTAL_DIAG picker-accept");
        dialog.response(gtk::ResponseType::Accept);
        pump(deadline, || {
            controller
                .selection
                .borrow()
                .as_ref()
                .is_some_and(|s| s.terminal)
        });
        assert!(
            controller
                .selection
                .borrow()
                .as_ref()
                .is_some_and(|s| s.file.as_ref().is_some_and(|file| file.equal(&selected)))
        );
        assert!(controller.label.text().starts_with("Local file selected."));
        println!("WBG_PORTAL_DIAG picker-stop");
        controller.stop.emit_clicked();
        assert!(controller.selection.borrow().is_none());
        pump(deadline, || chooser().is_none());
        // Cancellation before the async bus/name observation must also reach
        // terminal cleanup without launching a chooser or allowing revival.
        controller.start.emit_clicked();
        controller.stop.emit_clicked();
        pump(deadline, || controller.selection.borrow().is_none());
        assert!(chooser().is_none());
        println!("WBG_PORTAL_DIAG picker-open");
        controller.start.emit_clicked();
        pump(deadline, || chooser().is_some());
        println!("WBG_PORTAL_DIAG picker-stop");
        controller.stop.emit_clicked();
        pump(deadline, || {
            controller.selection.borrow().is_none() && chooser().is_none()
        });
        assert!(!controller.label.text().starts_with("Local file selected."));
        println!("WBG_PORTAL_DIAG picker-open");
        controller.start.emit_clicked();
        pump(deadline, || chooser().is_some());
        println!("WBG_PORTAL_DIAG picker-dismiss");
        chooser().unwrap().response(gtk::ResponseType::Cancel);
        pump(deadline, || {
            controller.selection.borrow().is_none() && chooser().is_none()
        });
        assert!(!controller.label.text().starts_with("Local file selected."));
        println!("WBG_PORTAL_DIAG picker-complete");
        window.destroy();
        std::fs::remove_file(path).unwrap();
    }

    // Controlled completion seam: exercises real GTK publication/reentrancy,
    // not the native chooser service. No file is opened or read.
    fn pending(controller: &Controller) -> Ticket {
        let ticket = controller
            .owner
            .borrow_mut()
            .begin(controller.context().unwrap(), Instant::now())
            .unwrap();
        *controller.selection.borrow_mut() = Some(Selection {
            ticket,
            cancellable: gio::Cancellable::new(),
            terminal: false,
            file: None,
            watcher: None,
            observed: false,
        });
        controller.closing.set(false);
        controller.changed();
        ticket
    }

    #[test]
    #[ignore = "requires owned GTK display; injected completion, not native chooser acceptance"]
    fn actual_picker_publication_retirement() {
        assert_eq!(
            std::env::var("WOBBEGONG_RUN_GTK_RUST_CANDIDATE_TEST").as_deref(),
            Ok("1")
        );
        gtk::init().unwrap();
        let app = gtk::Application::builder()
            .application_id("org.wobbegong.PickerPublicationTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        app.register(None::<&gio::Cancellable>).unwrap();
        let window = gtk::ApplicationWindow::builder().application(&app).build();
        let body = gtk::Box::new(gtk::Orientation::Vertical, 6);
        window.set_child(Some(&body));
        let model = Rc::new(RefCell::new(Model::new().unwrap()));
        for action in [
            Action::Create,
            Action::Approve,
            Action::Unlock,
            Action::SelectRoom(0),
        ] {
            model.borrow_mut().dispatch(action).unwrap();
        }
        let observed = model.clone();
        let controller = Controller::new(&window, &body, move || {
            observed.borrow().file_picker_context()
        })
        .unwrap();
        window.present();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !window.is_mapped() {
            assert!(Instant::now() < deadline);
            glib::MainContext::default().iteration(false);
        }
        let first = pending(&controller);
        controller.cancel();
        assert!(controller.selection.borrow().is_some());
        assert!(controller.closing.get());
        controller.finish(
            first,
            Some(gio::File::for_path("/nonexistent-wobbegong-synthetic-file")),
        );
        assert!(controller.selection.borrow().is_none());
        let second = pending(&controller);
        controller.finish(
            first,
            Some(gio::File::for_path("/nonexistent-wobbegong-synthetic-file")),
        );
        assert!(
            controller
                .selection
                .borrow()
                .as_ref()
                .is_some_and(|s| s.ticket == second && s.file.is_none())
        );
        let weak = Rc::downgrade(&controller);
        let locked = model.clone();
        let seen = Rc::new(Cell::new(false));
        let mark = seen.clone();
        let handler = controller.label.connect_label_notify(move |label| {
            if label.text().starts_with("Local file selected.") && !mark.replace(true) {
                locked.borrow_mut().dispatch(Action::Lock).unwrap();
                let controller = weak.upgrade().unwrap();
                controller.refresh();
                assert!(controller.selection.borrow().is_none());
                assert!(!label.text().starts_with("Local file selected."));
            }
        });
        controller.finish(
            second,
            Some(gio::File::for_path("/nonexistent-wobbegong-synthetic-file")),
        );
        assert!(seen.get());
        assert!(controller.selection.borrow().is_none());
        assert!(!controller.start.is_sensitive());
        controller.label.disconnect(handler);
        model.borrow_mut().dispatch(Action::Unlock).unwrap();
        model.borrow_mut().dispatch(Action::SelectRoom(0)).unwrap();
        let third = pending(&controller);
        controller.finish(
            third,
            Some(gio::File::for_path("/nonexistent-wobbegong-synthetic-file")),
        );
        assert!(
            controller
                .selection
                .borrow()
                .as_ref()
                .is_some_and(|s| s.file.is_some())
        );
        window.set_visible(false);
        assert!(controller.selection.borrow().is_none());
        for _ in 0..10 {
            controller.refresh();
        }
        assert!(!controller.label.text().starts_with("Local file selected."));
        window.destroy();
    }
}
