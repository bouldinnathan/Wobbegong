#![forbid(unsafe_code)]
use gtk::{gdk, glib, prelude::*};
use session::{GuiPeerProgressV1, LinuxGuiPeerV1, StoragePoolV1};
use std::{
    cell::{Cell, RefCell},
    fs::OpenOptions,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
    process,
    rc::Rc,
    thread,
    time::{Duration, Instant},
};
use wobbegong_secure_client_gtk_control::{GtkDiagnosticSurfaceV1, GtkSurfaceMappingV1};

const TIMEOUT: Duration = Duration::from_secs(15);
const WAYLAND_BASENAME: &str = "wayland-0";
const CHECK_LABEL: &str = "Check encrypted channel";
const COMPLETE_LABEL: &str = "Encrypted diagnostics checked. Native actions unavailable.";
const CLOSED_LABEL: &str = "Connection closed. Native actions unavailable.";

#[derive(Default)]
struct ClosedProbe {
    controls: RefCell<Option<(glib::WeakRef<gtk::Button>, glib::WeakRef<gtk::Label>)>>,
    refused: Cell<bool>,
}
impl ClosedProbe {
    fn install(display: &gdk::Display) -> Rc<Self> {
        let probe = Rc::new(Self::default());
        let captured = probe.clone();
        // Registered before the surface: the callback must refuse even before
        // its own display-closed handler/timer can run.
        display.connect_closed(move |_, _| {
            let controls = captured.controls.borrow();
            let Some((check, status)) = controls.as_ref() else {
                return;
            };
            let (Some(check), Some(status)) = (check.upgrade(), status.upgrade()) else {
                return;
            };
            check.emit_clicked();
            captured
                .refused
                .set(!check.is_sensitive() && status.label().as_str() == CLOSED_LABEL);
        });
        probe
    }
}

fn valid_socket_path(path: &str) -> bool {
    let path = Path::new(path);
    path.is_absolute()
        && path.as_os_str().len() <= 107
        && path
            .file_name()
            .is_some_and(|name| name == WAYLAND_BASENAME)
        && !path
            .components()
            .any(|component| component == Component::ParentDir)
}

fn pump_until<T>(deadline: Instant, mut check: impl FnMut() -> Option<T>) -> Result<T, ()> {
    let context = glib::MainContext::default();
    loop {
        if Instant::now() >= deadline {
            return Err(());
        }
        if let Some(value) = check() {
            return Ok(value);
        }
        // Observe the completed dispatch before any later timer can repaint
        // over a transiently re-enabled control or otherwise mask a failure.
        context.iteration(false);
        thread::sleep(Duration::from_millis(1));
    }
}

fn find_widgets() -> Result<(gtk::Window, gtk::Button, gtk::Label), ()> {
    let windows = gtk::Window::list_toplevels();
    if windows.len() != 1 {
        return Err(());
    }
    let mut matches = windows
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Window>().ok())
        .filter(|window| window.title().as_deref() == Some("Wobbegong — encrypted GUI experiment"));
    let window = matches.next().ok_or(())?;
    if matches.next().is_some() {
        return Err(());
    }
    let layout = window.child().ok_or(())?;
    let note = layout.first_child().ok_or(())?;
    if note.downcast_ref::<gtk::Label>().is_none()
        || note.next_sibling().is_none()
        || note
            .next_sibling()
            .and_then(|widget| widget.downcast::<gtk::Label>().ok())
            .is_none()
    {
        return Err(());
    }
    let status = note.next_sibling().ok_or(())?;
    let check = status.next_sibling().ok_or(())?;
    let check = check.downcast::<gtk::Button>().map_err(|_| ())?;
    if check.label().as_deref() != Some(CHECK_LABEL) {
        return Err(());
    }
    if check
        .next_sibling()
        .and_then(|widget| widget.downcast::<gtk::Button>().ok())
        .is_none()
    {
        return Err(());
    }
    Ok((
        window,
        check,
        status.downcast::<gtk::Label>().map_err(|_| ())?,
    ))
}

fn open_fixture_display(socket: &str) -> Result<gdk::Display, ()> {
    let runtime = Path::new(socket).parent().ok_or(())?;
    // GDK's Rust macro is a no-op, but native GDK refuses Display::open before
    // GTK's pre-initialization. Initialize with an EMPTY backend allowlist:
    // this deliberately fails to open any default/ambient display. Then open
    // only this fixture's compiled Wayland socket and finish gtk-rs init.
    // This retry sequence is test evidence, not production display admission.
    gdk::set_allowed_backends("");
    if gtk::init().is_ok()
        || gdk::Display::default().is_some()
        || !gdk::DisplayManager::get().list_displays().is_empty()
    {
        return Err(());
    }
    marker(&runtime.join("phase-no-default-display"))?;
    gdk::set_allowed_backends("wayland");
    let Some(display) = gdk::Display::open(Some(socket)) else {
        marker(&runtime.join("phase-display-refused"))?;
        return Err(());
    };
    marker(&runtime.join("phase-display-opened"))?;
    gdk::DisplayManager::get().set_default_display(&display);
    gtk::init().map_err(|_| ())?;
    marker(&runtime.join("phase-display"))?;
    Ok(display)
}

fn diagnostic_cycles(
    deadline: Instant,
    check: &gtk::Button,
    status: &gtk::Label,
) -> Result<(), ()> {
    for _ in 0..3 {
        pump_until(deadline, || check.is_sensitive().then_some(()))?;
        check.emit_clicked();
        // A later cycle cannot pass using the previous cycle's success label.
        if check.is_sensitive() || status.label().as_str() != "Checking encrypted diagnostics…" {
            return Err(());
        }
        pump_until(deadline, || {
            (check.is_sensitive() && status.label().as_str() == COMPLETE_LABEL).then_some(())
        })?;
    }
    Ok(())
}

fn local_display_loss(
    case: &str,
    display: &gdk::Display,
    check: &gtk::Button,
    status: &gtk::Label,
    probe: &ClosedProbe,
    deadline: Instant,
) -> Result<(), ()> {
    if case == "pending-display-close" {
        check.emit_clicked();
        if check.is_sensitive() || status.label().as_str() != "Checking encrypted diagnostics…" {
            return Err(());
        }
    }
    if case == "reentrant-display-close" {
        // Trigger one normal idle timer repaint after the parent pause. Close
        // synchronously in label notify, before paint publishes sensitivity.
        status.set_text("Synthetic repaint trigger");
        let weak_display = display.downgrade();
        let fired = Rc::new(Cell::new(false));
        let observed = fired.clone();
        let handler = status.connect_notify_local(Some("label"), move |label, _| {
            if label.label().as_str() == COMPLETE_LABEL
                && !observed.replace(true)
                && let Some(display) = weak_display.upgrade()
            {
                display.close();
            }
        });
        pump_until(deadline, || display.is_closed().then_some(()))?;
        status.disconnect(handler);
        if !fired.get() {
            return Err(());
        }
    } else {
        display.close();
    }
    // Before any later call can repaint and mask an erroneously re-enabled
    // control, require the synchronous closed-signal refusal to remain visible.
    if !display.is_closed()
        || !probe.refused.get()
        || check.is_sensitive()
        || status.label().as_str() != CLOSED_LABEL
    {
        return Err(());
    }
    Ok(())
}

fn retire_surface(
    mut surface: GtkDiagnosticSurfaceV1,
    case: &str,
    display: &gdk::Display,
    check: &gtk::Button,
    status: &gtk::Label,
    probe: &ClosedProbe,
) -> Result<(), ()> {
    let notified = Rc::new(Cell::new(false));
    let notifying = matches!(
        case,
        "close-notify-display-loss" | "drop-notify-display-loss"
    );
    let handler = if notifying {
        // This case observes teardown ordering, not request-on-close admission
        // (the other cases cover that). Do not have the probe repaint this label.
        probe.controls.borrow_mut().take();
        let weak_display = display.downgrade();
        let fired = notified.clone();
        Some(status.connect_notify_local(Some("label"), move |label, _| {
            if label.label().is_empty()
                && !fired.replace(true)
                && let Some(display) = weak_display.upgrade()
            {
                display.close();
            }
        }))
    } else {
        None
    };
    let toplevels = gtk::Window::toplevels();
    let toplevel_handler = if case == "toplevel-notify-display-loss" {
        probe.controls.borrow_mut().take();
        let weak_display = display.downgrade();
        let fired = notified.clone();
        Some(toplevels.connect_items_changed(move |_, _, removed, _| {
            if removed > 0
                && !fired.replace(true)
                && let Some(display) = weak_display.upgrade()
            {
                display.close();
            }
        }))
    } else {
        None
    };
    if case != "drop-notify-display-loss" {
        surface.close();
    }
    drop(surface);
    if let Some(handler) = handler {
        status.disconnect(handler);
    }
    if let Some(handler) = toplevel_handler {
        toplevels.disconnect(handler);
    }
    if (notifying || case == "toplevel-notify-display-loss")
        && (!notified.get()
            || !display.is_closed()
            || check.is_sensitive()
            || !status.label().is_empty())
    {
        return Err(());
    }
    Ok(())
}

fn fixture_case() -> Result<&'static str, ()> {
    let case = option_env!("WOBBEGONG_TEST_GTK_CASE").unwrap_or("normal");
    matches!(
        case,
        "normal"
            | "display-close"
            | "pending-display-close"
            | "reentrant-display-close"
            | "close-notify-display-loss"
            | "drop-notify-display-loss"
            | "toplevel-notify-display-loss"
            | "compositor-exit"
            | "parent-exit"
            | "startup-ready"
            | "startup-timeout"
            | "startup-cancel"
            | "owned-mapping"
    )
    .then_some(case)
    .ok_or(())
}

fn parent_loss(
    runtime: &Path,
    original: Option<rustix::process::Pid>,
    surface: &GtkDiagnosticSurfaceV1,
    display: &gdk::Display,
    check: &gtk::Button,
    status: &gtk::Label,
    deadline: Instant,
) -> Result<(), ()> {
    if original.is_none() || !check.is_sensitive() || status.label().as_str() != COMPLETE_LABEL {
        return Err(());
    }
    marker(&runtime.join("parent-ready"))?;
    // Keep GTK/peer dispatch paused across core death. The supervisor releases
    // us only after exact SIGKILL observation and live pidfd adoption.
    while !exact_marker(&runtime.join("parent-stopped")) {
        if Instant::now() >= deadline {
            return Err(());
        }
        thread::sleep(Duration::from_millis(1));
    }
    let adopted = rustix::process::getppid();
    if adopted.is_none() || adopted == original || display.is_closed() {
        return Err(());
    }
    marker(&runtime.join("phase-parent-observed"))?;
    // No GTK pumping/click/timer after parent death yet. The observation itself
    // must detect changed parentage instead of trusting a cached mapped bit.
    if surface.poll_mapping().is_ok() {
        return Err(());
    }
    pump_until(deadline, || {
        (!check.is_sensitive() && status.label().as_str() == CLOSED_LABEL).then_some(())
    })?;
    // Observation precedes explicit surface close, weak-widget teardown, and
    // any fallback cleanup. The core was killed, so its owner Drop did not run.
    check.emit_clicked();
    if check.is_sensitive() || status.label().as_str() != CLOSED_LABEL {
        return Err(());
    }
    marker(&runtime.join("phase-parent-refused"))
}

fn compositor_loss(runtime: &Path, deadline: Instant) -> Result<(), ()> {
    marker(&runtime.join("fault-ready"))?;
    // Do not dispatch GDK until our live process has observed the runner's
    // checked compositor kill. A prior unrelated exit(1) cannot create this
    // post-injection witness, even if Cargo is still completing afterward.
    while !exact_marker(&runtime.join("fault-injected")) {
        if Instant::now() >= deadline {
            return Err(());
        }
        thread::sleep(Duration::from_millis(1));
    }
    marker(&runtime.join("fault-observed"))?;
    // Native Wayland connection loss must exit(1), not return or satisfy a
    // weak-widget assertion. The harness owns and stops only its compositor.
    pump_until(deadline, || None::<()>)
}

fn encrypt_peer(peer: &mut LinuxGuiPeerV1, deadline: Instant) -> Result<(), ()> {
    while peer.poll_once().map_err(|_| ())? != GuiPeerProgressV1::Encrypted {
        if Instant::now() >= deadline {
            return Err(());
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

fn fixture_startup_barrier(runtime: &Path, case: &str, deadline: Instant) -> Result<(), ()> {
    marker(&runtime.join("phase-mapped"))?;
    if case == "startup-ready" {
        // The supervising fixture completes its retained clock after mapping.
        // This empty test marker is never production display admission.
        pump_until(deadline, || {
            exact_marker(&runtime.join("startup-completed")).then_some(())
        })?;
    }
    Ok(())
}

fn map_surface(
    surface: &GtkDiagnosticSurfaceV1,
    window: &gtk::Window,
    display: &gdk::Display,
    runtime: &Path,
    case: &str,
    deadline: Instant,
) -> Result<Option<gtk::Window>, ()> {
    if surface.poll_mapping().map_err(|_| ())? != GtkSurfaceMappingV1::Pending {
        return Err(());
    }
    let decoy = if case == "owned-mapping" {
        let decoy = gtk::Window::builder()
            .title("Wobbegong — encrypted GUI experiment")
            .default_width(160)
            .default_height(120)
            .build();
        decoy.set_display(display);
        decoy.present();
        pump_until(deadline, || decoy.is_mapped().then_some(()))?;
        marker(&runtime.join("phase-decoy-mapped"))?;
        if window.is_mapped()
            || surface.poll_mapping().map_err(|_| ())? != GtkSurfaceMappingV1::Pending
        {
            return Err(());
        }
        Some(decoy)
    } else {
        None
    };
    let mapped = Rc::new(Cell::new(false));
    let map_witness = mapped.clone();
    window.connect_map(move |_| map_witness.set(true));
    surface.present();
    if case == "owned-mapping" {
        pump_until(deadline, || {
            (mapped.get() && window.is_mapped()).then_some(())
        })?;
        if surface.poll_mapping().map_err(|_| ())? != GtkSurfaceMappingV1::Pending {
            return Err(());
        }
        marker(&runtime.join("phase-mapped-before-encryption"))?;
    }
    pump_until(deadline, || match surface.poll_mapping() {
        Ok(GtkSurfaceMappingV1::Pending) => None,
        Ok(GtkSurfaceMappingV1::Mapped) => Some(
            (mapped.get() && window.is_mapped() && window.surface().is_some())
                .then_some(())
                .ok_or(()),
        ),
        Err(_) => Some(Err(())),
    })??;
    if let Some(decoy) = &decoy {
        marker(&runtime.join("phase-encrypted"))?;
        window.set_visible(false);
        if !decoy.is_mapped()
            || window.is_mapped()
            || surface.poll_mapping().map_err(|_| ())? != GtkSurfaceMappingV1::Pending
        {
            return Err(());
        }
        marker(&runtime.join("phase-owned-unmapped"))?;
        surface.present();
        pump_until(deadline, || match surface.poll_mapping() {
            Ok(GtkSurfaceMappingV1::Pending) => None,
            Ok(GtkSurfaceMappingV1::Mapped) => Some(Ok(())),
            Err(_) => Some(Err(())),
        })??;
    }
    Ok(decoy)
}

fn retire_decoy(
    surface: &mut GtkDiagnosticSurfaceV1,
    decoy: Option<gtk::Window>,
    display: &gdk::Display,
    runtime: &Path,
) -> Result<(), ()> {
    if let Some(decoy) = decoy {
        surface.close();
        if surface.poll_mapping().is_ok() {
            return Err(());
        }
        marker(&runtime.join("phase-owned-mapping-refused"))?;
        if !decoy.is_mapped() || display.is_closed() || decoy.surface().is_none() {
            return Err(());
        }
        marker(&runtime.join("phase-decoy-retained"))?;
        decoy.destroy();
    }
    Ok(())
}

fn wait_retired(
    deadline: Instant,
    window: &glib::WeakRef<gtk::Window>,
    check: &glib::WeakRef<gtk::Button>,
    status: &glib::WeakRef<gtk::Label>,
    close: &glib::WeakRef<gtk::Button>,
) -> Result<(), ()> {
    pump_until(deadline, || {
        (window.upgrade().is_none()
            && check.upgrade().is_none()
            && status.upgrade().is_none()
            && close.upgrade().is_none())
        .then_some(())
    })
}

fn close_button(check: &gtk::Button) -> Result<gtk::Button, ()> {
    let close = check
        .next_sibling()
        .ok_or(())?
        .downcast::<gtk::Button>()
        .map_err(|_| ())?;
    if close.label().as_deref() != Some("Close") || close.next_sibling().is_some() {
        return Err(());
    }
    Ok(close)
}

fn run() -> Result<(), ()> {
    let began = Instant::now();
    let deadline = began.checked_add(TIMEOUT).ok_or(())?;

    let mut pool = StoragePoolV1::new().map_err(|_| ())?;
    let storage = pool.attach().map_err(|_| ())?;
    let mut peer = LinuxGuiPeerV1::from_inherited_bootstrap(storage).map_err(|_| ())?;
    let original_parent = rustix::process::getppid();
    let case = fixture_case()?;
    if case != "owned-mapping" {
        encrypt_peer(&mut peer, deadline)?;
    }

    // The dedicated owned-mapping control withholds parent bootstrap until GTK
    // has mapped fixed public diagnostics and still reports Pending. It sends
    // no application data; normal fixture ordering remains encryption first.
    let socket = option_env!("WOBBEGONG_TEST_WAYLAND_SOCKET").ok_or(())?;
    if !valid_socket_path(socket) {
        return Err(());
    }
    let runtime = Path::new(socket).parent().ok_or(())?;
    if case != "owned-mapping" {
        marker(&runtime.join("phase-encrypted"))?;
    }
    let display = open_fixture_display(socket)?;
    let close_probe = ClosedProbe::install(&display);

    let mut surface = GtkDiagnosticSurfaceV1::new(peer, &display).map_err(|_| ())?;
    let (window, check, status) = find_widgets()?;
    *close_probe.controls.borrow_mut() = Some((check.downgrade(), status.downgrade()));
    marker(&runtime.join("phase-widgets"))?;
    let decoy = map_surface(&surface, &window, &display, runtime, case, deadline)?;
    fixture_startup_barrier(runtime, case, deadline)?;
    let weak_window = window.downgrade();
    let weak_check = check.downgrade();
    let weak_status = status.downgrade();

    diagnostic_cycles(deadline, &check, &status)?;
    marker(&runtime.join("phase-cycles"))?;

    // Fixed public test-harness teardown barrier only, never an application
    // transport, native permit or production bootstrap. The parent stops
    // driving its close-on-EOF attachment before GTK finalization; otherwise
    // its deliberate stop policy could kill this verifier mid-teardown.
    marker(&runtime.join("retiring"))?;
    pump_until(deadline, || {
        exact_marker(&runtime.join("retire-ready")).then_some(())
    })?;
    if case == "compositor-exit" {
        return compositor_loss(runtime, deadline);
    }
    if case == "parent-exit" {
        parent_loss(
            runtime,
            original_parent,
            &surface,
            &display,
            &check,
            &status,
            deadline,
        )?;
        if surface.poll_mapping().is_ok() {
            return Err(());
        }
        surface.present();
        if check.is_sensitive() || status.label().as_str() != CLOSED_LABEL {
            return Err(());
        }
    }
    if matches!(
        case,
        "display-close" | "pending-display-close" | "reentrant-display-close"
    ) {
        local_display_loss(case, &display, &check, &status, &close_probe, deadline)?;
        if surface.poll_mapping().is_ok() {
            return Err(());
        }
        check.emit_clicked();
        surface.present();
        if check.is_sensitive() || status.label().as_str() != CLOSED_LABEL {
            return Err(());
        }
    }
    let close = close_button(&check)?;
    let weak_close = close.downgrade();
    if case == "normal" {
        close.emit_clicked();
        if check.is_sensitive() || !status.label().is_empty() {
            return Err(());
        }
    }
    retire_decoy(&mut surface, decoy, &display, runtime)?;
    retire_surface(surface, case, &display, &check, &status, &close_probe)?;
    drop(close);
    drop(check);
    drop(status);
    drop(window);
    wait_retired(
        deadline,
        &weak_window,
        &weak_check,
        &weak_status,
        &weak_close,
    )?;
    marker(&runtime.join("phase-retired"))?;
    drop(display);
    marker(&runtime.join("complete"))?;
    Ok(())
}

fn marker(path: &Path) -> Result<(), ()> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map(drop)
        .map_err(|_| ())
}
fn exact_marker(path: &Path) -> bool {
    let (Ok(info), Some(parent)) = (path.symlink_metadata(), path.parent()) else {
        return false;
    };
    info.is_file()
        && info.len() == 0
        && info.mode() & 0o7777 == 0o600
        && parent
            .metadata()
            .is_ok_and(|directory| info.uid() == directory.uid())
}

fn main() {
    if run().is_err() {
        process::exit(71);
    }
}
