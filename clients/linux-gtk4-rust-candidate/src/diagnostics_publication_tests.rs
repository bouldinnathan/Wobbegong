use super::*;
use crate::model::{Action, Model};
use std::path::{Path, PathBuf};

struct Fixture {
    window: gtk::ApplicationWindow,
    model: Rc<RefCell<Model>>,
    controller: Rc<Controller>,
    expected: Vec<u8>,
}

fn pump(deadline: Instant, ready: impl Fn() -> bool) {
    while !ready() {
        assert!(Instant::now() < deadline, "publication-test-deadline");
        glib::MainContext::default().iteration(false);
        std::thread::sleep(Duration::from_millis(1));
    }
}

impl Fixture {
    fn new(app: &gtk::Application, deadline: Instant) -> Self {
        let window = gtk::ApplicationWindow::builder().application(app).build();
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
        let expected = model
            .borrow()
            .diagnostics_export(context)
            .unwrap()
            .as_bytes()
            .to_vec();
        window.present();
        pump(deadline, || window.is_mapped());
        Self {
            window,
            model,
            controller,
            expected,
        }
    }

    // Enter the real selection handler at its private native-result seam.
    // These controls do not claim chooser interaction coverage.
    fn selected(&self, destination: &Path) -> Ticket {
        let context = self.model.borrow().diagnostics_context().unwrap();
        let ticket = self
            .controller
            .owner
            .borrow_mut()
            .begin(context, Instant::now())
            .unwrap();
        *self.controller.pending.borrow_mut() = Some(Pending {
            ticket,
            context,
            cancel: gio::Cancellable::new(),
            cancelled: false,
            published: false,
        });
        self.controller
            .selected(ticket, Ok(gio::File::for_path(destination)));
        ticket
    }
}

#[test]
#[ignore = "requires owned native GTK display and disposable filesystem"]
fn actual_gtk_diagnostics_publication_reentrancy() {
    assert_eq!(
        std::env::var("WBG_RUN_DIAGNOSTICS_PORTAL").as_deref(),
        Ok("1")
    );
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.DiagnosticsPublicationTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let root = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
    let deadline = Instant::now() + Duration::from_secs(30);
    for loss in [false, true] {
        prepublication(&app, &root, deadline, loss);
    }
    postpublication(&app, &root, deadline);
}

fn prepublication(app: &gtk::Application, root: &Path, deadline: Instant, loss: bool) {
    let fixture = Fixture::new(app, deadline);
    let destination = root.join(if loss {
        "context-loss.txt"
    } else {
        "cancel.txt"
    });
    assert!(!destination.exists());
    let seen = Rc::new(Cell::new(false));
    let observed = Rc::clone(&seen);
    let weak = Rc::downgrade(&fixture.controller);
    let model = Rc::clone(&fixture.model);
    fixture
        .controller
        .label
        .connect_notify_local(Some("label"), move |label, _| {
            if label.text() != "Preparing redacted diagnostics…" || observed.replace(true) {
                return;
            }
            let controller = weak.upgrade().unwrap();
            let ticket = controller.pending.borrow().as_ref().unwrap().ticket;
            if loss {
                model.borrow_mut().dispatch(Action::Lock).unwrap();
                controller.refresh();
            } else {
                controller.stop.emit_clicked();
            }
            controller.start.emit_clicked();
            assert!(controller.pending.borrow().as_ref().unwrap().ticket == ticket);
        });
    fixture.selected(&destination);
    pump(deadline, || fixture.controller.pending.borrow().is_none());
    assert!(seen.get());
    assert!(!destination.exists());
    assert_eq!(
        fixture.controller.label.text(),
        "Export cancelled; nothing saved."
    );
    fixture.window.destroy();
}

fn postpublication(app: &gtk::Application, root: &Path, deadline: Instant) {
    let fixture = Fixture::new(app, deadline);
    let destination = root.join("committed.txt");
    assert!(!destination.exists());
    let seen = Rc::new(Cell::new(false));
    let observed = Rc::clone(&seen);
    let weak = Rc::downgrade(&fixture.controller);
    let model = Rc::clone(&fixture.model);
    let target = destination.clone();
    let expected = fixture.expected.clone();
    fixture
        .controller
        .label
        .connect_notify_local(Some("label"), move |label, _| {
            if label.text() != "Diagnostics saved; checking durability…" || observed.replace(true)
            {
                return;
            }
            let controller = weak.upgrade().unwrap();
            let ticket = {
                let pending = controller.pending.borrow();
                let pending = pending.as_ref().unwrap();
                assert!(pending.published);
                pending.ticket
            };
            assert_eq!(std::fs::read(&target).unwrap(), expected);
            controller.stop.emit_clicked();
            model.borrow_mut().dispatch(Action::Lock).unwrap();
            controller.refresh();
            controller.start.emit_clicked();
            let pending = controller.pending.borrow();
            let pending = pending.as_ref().unwrap();
            assert!(pending.ticket == ticket && pending.published && !pending.cancelled);
        });
    fixture.selected(&destination);
    pump(deadline, || fixture.controller.pending.borrow().is_none());
    assert!(seen.get());
    assert_eq!(
        fixture.controller.label.text(),
        "Redacted diagnostics saved."
    );
    assert_eq!(std::fs::read(&destination).unwrap(), fixture.expected);
    std::fs::remove_file(destination).unwrap();
    fixture.window.destroy();
}

fn staged_descriptors(root: &Path) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            std::fs::read_link(path).is_ok_and(|target| target.starts_with(root))
                && std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.nlink() == 0)
        })
        .collect()
}

#[test]
#[ignore = "requires native GTK and exact task-only staging fsync gate"]
fn actual_gtk_diagnostics_worker_cancellation() {
    assert_eq!(
        std::env::var("WBG_RUN_DIAGNOSTICS_PORTAL").as_deref(),
        Ok("1")
    );
    let root = PathBuf::from(std::env::var_os("WBG_STAGE_GATE").unwrap());
    let runtime = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
    assert_eq!(root, runtime.join("worker-stage"));
    gtk::init().unwrap();
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.DiagnosticsWorkerTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    for case in 0..6 {
        worker_case(&app, &root, deadline, case);
    }
}

fn worker_case(app: &gtk::Application, root: &Path, deadline: Instant, case: u32) {
    std::fs::create_dir(root).unwrap();
    let fixture = Fixture::new(app, deadline);
    let destination = root.join("diagnostics.txt");
    assert_eq!(staged_descriptors(root).len(), 0);
    let ticket = fixture.selected(&destination);
    pump(deadline, || root.join("stage-ready").exists());
    let descriptors = staged_descriptors(root);
    assert_eq!(descriptors.len(), 1);
    assert_eq!(std::fs::read(&descriptors[0]).unwrap(), fixture.expected);
    match case {
        0 => fixture.controller.stop.emit_clicked(),
        1 => {
            fixture.model.borrow_mut().dispatch(Action::Lock).unwrap();
            fixture.model.borrow_mut().dispatch(Action::Unlock).unwrap();
        }
        2 => fixture
            .model
            .borrow_mut()
            .dispatch(Action::SelectRoom(0))
            .unwrap(),
        3 => fixture.window.set_visible(false),
        4 => fixture.model.borrow_mut().dispatch(Action::Close).unwrap(),
        5 => (),
        _ => unreachable!(),
    }
    fixture.controller.refresh();
    fixture.controller.start.emit_clicked();
    let heartbeat = Rc::new(Cell::new(false));
    let observed = Rc::clone(&heartbeat);
    glib::timeout_add_local_once(Duration::from_millis(50), move || observed.set(true));
    pump(deadline, || heartbeat.get());
    {
        let pending = fixture.controller.pending.borrow();
        let pending = pending.as_ref().unwrap();
        assert!(pending.ticket == ticket && !pending.published);
        assert_eq!(pending.cancelled, case != 5);
    }
    assert!(!destination.exists());
    assert_eq!(staged_descriptors(root).len(), 1);
    assert!(!root.join("stage-timeout").exists());
    std::fs::write(root.join("stage-release"), b"release").unwrap();
    pump(deadline, || fixture.controller.pending.borrow().is_none());
    assert_eq!(staged_descriptors(root).len(), 0);
    assert!(!root.join("stage-timeout").exists());
    if case == 5 {
        assert_eq!(
            fixture.controller.label.text(),
            "Redacted diagnostics saved."
        );
        assert_eq!(std::fs::read(&destination).unwrap(), fixture.expected);
        std::fs::remove_file(destination).unwrap();
    } else {
        assert_eq!(
            fixture.controller.label.text(),
            "Export cancelled; nothing saved."
        );
        assert!(!destination.exists());
    }
    fixture.window.destroy();
    std::fs::remove_file(root.join("stage-ready")).unwrap();
    std::fs::remove_file(root.join("stage-release")).unwrap();
    std::fs::remove_dir(root).unwrap();
}
