use super::{
    format::{self, ConfiguredRole},
    workflow::{
        Approval, History, Result, SourceRecovery, TargetRecovery, hex, make_offer, parse_hex,
        source_recovery, target_recovery,
    },
};
use gtk::{gdk, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    env,
    fs::{self, OpenOptions},
    future::Future,
    io::{Read, Write},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    rc::Rc,
    sync::mpsc::{self, TryRecvError},
    time::Duration,
};
use wobbegong_secure_client_session::TrustedDesktopWaylandV1;
use wobbegong_secure_endpoint::integration_evidence::MAX_RECOVERY_TRANSFER_FILE_BYTES_V2;
use wobbegong_secure_identity::SafetyCode;
use wobbegong_secure_recovery_wire::MAX_RECOVERY_OFFER_BYTES_V1;
use wobbegong_secure_repository_linux::NativeRepositoryConfig;

const INTERRUPTED: &str = "Recovery was interrupted. Check the profile before trying again.";

#[path = "desktop_history.rs"]
mod history;
#[path = "desktop_revocation.rs"]
mod revocation;

struct Window {
    window: gtk::Window,
    content: gtk::Box,
    status: gtk::Label,
    busy: Cell<bool>,
    close_requested: Cell<bool>,
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
}

struct ReviewedOffer {
    file: Vec<u8>,
    device: [u8; 32],
    history: Option<History>,
}

struct ReviewedTransfer {
    file: Vec<u8>,
    digest: [u8; 32],
}

#[derive(Clone)]
struct CopyId {
    row: gtk::Box,
    label: gtk::Label,
    value: Rc<Cell<Option<[u8; 32]>>>,
}

impl CopyId {
    fn add(parent: &gtk::Box, action: &str) -> Self {
        let label = label("");
        let copy = gtk::Button::with_label(action);
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        row.append(&label);
        row.append(&copy);
        row.set_visible(false);
        parent.append(&row);
        let value = Rc::new(Cell::new(None));
        let state: Rc<Cell<Option<[u8; 32]>>> = Rc::clone(&value);
        copy.connect_clicked(move |button| {
            if let Some(bytes) = state.get() {
                button.clipboard().set_text(&hex(&bytes));
            }
        });
        Self { row, label, value }
    }

    fn show(&self, prefix: &str, value: [u8; 32]) {
        self.label
            .set_text(&format!("{prefix} {}…", &hex(&value)[..12]));
        self.value.set(Some(value));
        self.row.set_visible(true);
    }

    fn clear(&self) {
        self.value.set(None);
        self.label.set_text("");
        self.row.set_visible(false);
    }
}

fn display_path(
    display: Option<&Path>,
    runtime: Option<&Path>,
    inherited_socket: bool,
) -> Result<PathBuf> {
    let error = "Open recovery from the configured Wayland session.";
    let display = display
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or(error)?;
    let selected = if display.is_absolute() {
        display.to_owned()
    } else {
        runtime
            .filter(|dir| dir.is_absolute())
            .ok_or(error)?
            .join(display)
    };
    // libwayland prefers an inherited descriptor to a named display.
    if inherited_socket
        || !fs::symlink_metadata(&selected).is_ok_and(|meta| meta.file_type().is_socket())
    {
        return Err(error);
    }
    Ok(selected)
}

pub(super) fn current_display() -> Result<PathBuf> {
    display_path(
        env::var_os("WAYLAND_DISPLAY").as_deref().map(Path::new),
        env::var_os("XDG_RUNTIME_DIR").as_deref().map(Path::new),
        env::var_os("WAYLAND_SOCKET").is_some(),
    )
}

fn check_display(trusted: &TrustedDesktopWaylandV1, selected: &Path) -> Result<()> {
    if selected.as_os_str() != std::ffi::OsStr::new(trusted.socket_path()) {
        return Err("Open recovery from the configured Wayland session.");
    }
    Ok(())
}

pub(super) fn run(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    trusted: &TrustedDesktopWaylandV1,
) -> Result<()> {
    check_display(trusted, &current_display()?)?;
    gdk::set_allowed_backends("wayland");
    gtk::init().map_err(|_| "Open desktop recovery from the trusted Wayland session.")?;
    let display = gdk::Display::default().ok_or("The Wayland display is unavailable.")?;
    if display.type_().name() != "GdkWaylandDisplay" {
        return Err("Desktop recovery requires the trusted Wayland session.");
    }
    let window = gtk::Window::builder()
        .title("Wobbegong account recovery")
        .default_width(590)
        .default_height(500)
        .build();
    window.set_display(&display);
    let layout = page();
    let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
    let status = label("");
    status.set_wrap(true);
    layout.append(&label(
        "Use a trusted device to recover this account. If every recovery-capable device is lost, the account cannot be recovered.",
    ));
    layout.append(&content);
    layout.append(&status);
    let scroll = gtk::ScrolledWindow::new();
    scroll.set_child(Some(&layout));
    window.set_child(Some(&scroll));
    let ui = Rc::new(Window {
        window,
        content,
        status,
        busy: Cell::new(false),
        close_requested: Cell::new(false),
        profile,
        role,
    });
    let pages = gtk::Stack::new();
    pages.add_titled(&source_page(&ui), Some("source"), "Trusted device");
    if matches!(role, ConfiguredRole::RecoveredDevice) {
        pages.add_titled(&target_page(&ui), Some("replacement"), "Replacement device");
        pages.set_visible_child_name("replacement");
    }
    pages.add_titled(
        &revocation::devices_page(&ui),
        Some("devices"),
        "Manage devices",
    );
    let switcher = gtk::StackSwitcher::new();
    switcher.set_stack(Some(&pages));
    ui.content.append(&switcher);
    ui.content.append(&pages);
    let main = glib::MainLoop::new(None, false);
    let quit = main.clone();
    let owner = Rc::downgrade(&ui);
    ui.window.connect_close_request(move |_| {
        if let Some(ui) = owner.upgrade()
            && ui.busy.get()
        {
            ui.close_requested.set(true);
            return glib::Propagation::Stop;
        }
        quit.quit();
        glib::Propagation::Proceed
    });
    let signal_sources =
        [rustix::process::Signal::INT, rustix::process::Signal::TERM].map(|signal| {
            let window = ui.window.downgrade();
            glib::unix_signal_add_local(signal.as_raw(), move || {
                if let Some(window) = window.upgrade() {
                    window.close();
                }
                glib::ControlFlow::Continue
            })
        });
    ui.window.present();
    main.run();
    for source in signal_sources {
        source.remove();
    }
    Ok(())
}

fn page() -> gtk::Box {
    let page = gtk::Box::new(gtk::Orientation::Vertical, 10);
    page.set_margin_top(16);
    page.set_margin_bottom(16);
    page.set_margin_start(16);
    page.set_margin_end(16);
    page
}

fn label(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.set_xalign(0.0);
    label.set_wrap(true);
    label
}

fn entry(parent: &gtk::Box, name: &str, limit: i32) -> gtk::Entry {
    let field = gtk::Entry::builder()
        .max_length(limit)
        .hexpand(true)
        .build();
    field.update_property(&[gtk::accessible::Property::Label(name)]);
    parent.append(&label(name));
    parent.append(&field);
    field
}

fn button(parent: &gtk::Box, name: &str) -> gtk::Button {
    let button = gtk::Button::with_label(name);
    parent.append(&button);
    button
}

fn path_field(ui: &Window, parent: &gtk::Box, title: &str, save_as: Option<&str>) -> gtk::Entry {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    parent.append(&label(title));
    parent.append(&row);
    let field = gtk::Entry::builder().max_length(4096).hexpand(true).build();
    field.update_property(&[gtk::accessible::Property::Label(title)]);
    row.append(&field);
    let browse = button(
        &row,
        if save_as.is_some() {
            "Choose location"
        } else {
            "Browse"
        },
    );
    let dialog = gtk::FileDialog::builder().title(title).modal(true).build();
    if let Some(name) = save_as {
        dialog.set_initial_name(Some(name));
    }
    let parent = ui.window.downgrade();
    let destination = field.downgrade();
    browse.connect_clicked(move |_| {
        let Some(parent) = parent.upgrade() else {
            return;
        };
        let destination = destination.clone();
        let chosen = move |result: std::result::Result<gtk::gio::File, glib::Error>| {
            if let Some((field, path)) = destination.upgrade().zip(
                result
                    .ok()
                    .and_then(|file| file.path())
                    .filter(|path| path.is_absolute()),
            ) && let Some(path) = path.to_str()
            {
                field.set_text(path);
            }
        };
        if dialog.initial_name().is_some() {
            dialog.save(Some(&parent), None::<&gtk::gio::Cancellable>, chosen);
        } else {
            dialog.open(Some(&parent), None::<&gtk::gio::Cancellable>, chosen);
        }
    });
    field
}

fn source_page(ui: &Rc<Window>) -> gtk::Box {
    let page = page();
    let inputs = gtk::Box::new(gtk::Orientation::Vertical, 8);
    page.append(&inputs);
    let offer = path_field(ui, &inputs, "Replacement offer file", None);
    let history = history::Picker::new(ui, &inputs);
    let review_button = button(&inputs, "Review offer");

    let approval = gtk::Box::new(gtk::Orientation::Vertical, 8);
    approval.set_visible(false);
    page.append(&approval);
    let scope = label("");
    approval.append(&scope);
    let reviewed_id = label("");
    approval.append(&reviewed_id);
    let device = entry(&approval, "Device ID received from the replacement", 96);
    let transfer = path_field(
        ui,
        &approval,
        "Save sealed transfer to",
        Some("recovery-transfer.wbg"),
    );
    let approve = button(&approval, "Approve and save sealed transfer");
    let revise = button(&approval, "Review another offer");
    let account_code = CopyId::add(&page, "Copy account code");
    let draft = Rc::new(RefCell::new(None::<ReviewedOffer>));

    let owner = Rc::downgrade(ui);
    let pending = Rc::clone(&draft);
    let review_panel = approval.clone();
    let chooser = inputs.downgrade();
    review_button.connect_clicked(move |_| {
        let Some(ui) = owner.upgrade() else { return };
        let path = match path_from(&offer) {
            Ok(path) => path,
            Err(message) => return ui.status.set_text(message),
        };
        let (selection, dates) = match history.selection() {
            Ok(value) => value,
            Err(message) => return ui.status.set_text(message),
        };
        let profile = ui.profile.clone();
        let role = ui.role;
        let (pending, panel, chooser, scope, id) = (
            pending.clone(),
            review_panel.clone(),
            chooser.clone(),
            scope.clone(),
            reviewed_id.clone(),
        );
        background(
            &ui,
            move || {
                let file = read_file(&path, MAX_RECOVERY_OFFER_BYTES_V1)?;
                let result = drive(source_recovery(
                    profile,
                    role,
                    None,
                    selection.clone(),
                    &file,
                ))?;
                Ok((file, selection, result))
            },
            move |ui, (file, history, result)| {
                let SourceRecovery::Review(review) = result else {
                    return ui.status.set_text(INTERRUPTED);
                };
                let text = review.selection.as_ref().map_or_else(
                    || {
                        "Account access only. No contacts or message history will transfer."
                            .to_owned()
                    },
                    |selection| {
                        let selection = selection.selection();
                        format!(
                            "Approve history from {}. {dates}.",
                            history::conversation_count(selection.conversations().len()),
                        )
                    },
                );
                scope.set_text(&text);
                let device_id = hex(&review.device);
                id.set_text(&format!(
                    "Reviewed replacement device {}…",
                    &device_id[..12]
                ));
                *pending.borrow_mut() = Some(ReviewedOffer {
                    file,
                    device: review.device,
                    history,
                });
                if let Some(chooser) = chooser.upgrade() {
                    chooser.set_sensitive(false);
                }
                panel.set_visible(true);
                ui.status.set_text(
                    "Compare the replacement device ID using a separate trusted channel.",
                );
            },
        );
    });

    let owner = Rc::downgrade(ui);
    let pending = Rc::clone(&draft);
    let account = account_code.clone();
    let device_field = device.clone();
    approve.connect_clicked(move |approve_button| {
        let Some(ui) = owner.upgrade() else { return };
        let reviewed = pending.borrow();
        let Some(reviewed) = reviewed.as_ref() else { return };
        let Ok(approved) = parse_hex(device_field.text().trim()) else {
            return ui.status.set_text("Paste the full device ID received from the replacement.");
        };
        if approved != reviewed.device {
            return ui.status.set_text("The received device ID differs from the reviewed offer.");
        }
        let path = match path_from(&transfer) {
            Ok(path) => path,
            Err(message) => return ui.status.set_text(message),
        };
        let (file, selection) = (reviewed.file.clone(), reviewed.history.clone());
        let profile = ui.profile.clone();
        let role = ui.role;
        let (account, pending, approve) = (account.clone(), pending.clone(), approve_button.clone());
        background(&ui, move || write_new(&path, || {
            let SourceRecovery::Transfer { account_code, file } =
                drive(source_recovery(profile, role, Some(approved), selection, &file))? else {
                    return Err(INTERRUPTED);
                };
            Ok((account_code, file))
        }), move |ui, code| {
            account.show("Trusted account code", code.to_bytes());
            pending.borrow_mut().take();
            approve.set_sensitive(false);
            ui.status.set_text("Sealed transfer saved. Give the account code separately to the replacement device.");
        });
    });
    revise.connect_clicked(move |_| {
        draft.borrow_mut().take();
        approval.set_visible(false);
        approve.set_sensitive(true);
        device.set_text("");
        account_code.clear();
        inputs.set_sensitive(true);
    });
    page
}

fn target_page(ui: &Rc<Window>) -> gtk::Box {
    let page = page();
    let offer = path_field(ui, &page, "Save offer to", Some("recovery-offer.cbor"));
    let device = CopyId::add(&page, "Copy replacement device ID");
    for (name, create) in [
        ("Create and save offer", true),
        ("Save pending offer again", false),
    ] {
        let owner = Rc::downgrade(ui);
        let (offer, device) = (offer.clone(), device.clone());
        button(&page, name).connect_clicked(move |_| {
            let Some(ui) = owner.upgrade() else { return };
            let path = match path_from(&offer) {
                Ok(path) => path,
                Err(message) => return ui.status.set_text(message),
            };
            let profile = ui.profile.clone();
            let device = device.clone();
            background(&ui, move || write_new(&path, || drive(make_offer(profile, create))), move |ui, id| {
                device.show("Replacement device", id);
                ui.status.set_text("Offer saved. Send the file and compare the device ID with the trusted device.");
            });
        });
    }

    let transfer = path_field(ui, &page, "Received sealed transfer file", None);
    let review = button(&page, "Review sealed transfer");
    let acceptance = gtk::Box::new(gtk::Orientation::Vertical, 8);
    acceptance.set_visible(false);
    page.append(&acceptance);
    let description = label("");
    acceptance.append(&description);
    let code = entry(
        &acceptance,
        "Account code received from the trusted device",
        96,
    );
    let confirm = button(&acceptance, "Confirm and recover account");
    let draft = Rc::new(RefCell::new(None::<ReviewedTransfer>));
    let pending = Rc::clone(&draft);
    let (panel, input) = (acceptance.clone(), code.clone());
    transfer.connect_changed(move |_| {
        pending.borrow_mut().take();
        panel.set_visible(false);
        input.set_text("");
    });

    let owner = Rc::downgrade(ui);
    let pending = Rc::clone(&draft);
    let (panel, input) = (acceptance.clone(), code.clone());
    review.connect_clicked(move |_| {
        let Some(ui) = owner.upgrade() else { return };
        pending.borrow_mut().take();
        panel.set_visible(false);
        input.set_text("");
        let path = match path_from(&transfer) {
            Ok(path) => path,
            Err(message) => return ui.status.set_text(message),
        };
        let profile = ui.profile.clone();
        let (pending, panel, description) = (pending.clone(), panel.clone(), description.clone());
        background(
            &ui,
            move || {
                let file = read_file(&path, MAX_RECOVERY_TRANSFER_FILE_BYTES_V2)?;
                let result = drive(target_recovery(profile, None, &file))?;
                Ok((file, result))
            },
            move |ui, (file, result)| {
                let TargetRecovery::Review { review, digest } = result else {
                    return ui.status.set_text(INTERRUPTED);
                };
                let account = hex(&review.identity_root().to_bytes());
                description.set_text(&format!(
                    "Account {}…  •  {} messages in this transfer",
                    &account[..12],
                    review.live_items()
                ));
                *pending.borrow_mut() = Some(ReviewedTransfer { file, digest });
                panel.set_visible(true);
                ui.status.set_text(
                    "Enter the account code obtained separately from the trusted device.",
                );
            },
        );
    });

    let owner = Rc::downgrade(ui);
    let panel = acceptance.downgrade();
    confirm.connect_clicked(move |_| {
        let Some(ui) = owner.upgrade() else { return };
        let reviewed = draft.borrow();
        let Some(reviewed) = reviewed.as_ref() else { return };
        let Ok(value) = parse_hex(code.text().trim()) else {
            return ui.status.set_text("Paste the full account code received from the trusted device.");
        };
        let approval = Approval {
            account_code: SafetyCode::from_bytes(value),
            transfer_digest: reviewed.digest,
        };
        let file = reviewed.file.clone();
        let (profile, draft, panel) = (ui.profile.clone(), draft.clone(), panel.clone());
        background(&ui, move || drive(target_recovery(profile, Some(approval), &file)), move |ui, result| {
            let TargetRecovery::Installed { messages, deletions } = result else {
                return ui.status.set_text(INTERRUPTED);
            };
            draft.borrow_mut().take();
            if let Some(panel) = panel.upgrade() {
                panel.set_visible(false);
            }
            ui.status.set_text(&format!("Account recovered. Imported {messages} messages and {deletions} deletion records."));
        });
    });
    page
}

fn background<T: Send + 'static>(
    ui: &Rc<Window>,
    work: impl FnOnce() -> Result<T> + Send + 'static,
    complete: impl FnOnce(&Window, T) + 'static,
) {
    if ui.busy.replace(true) {
        return;
    }
    ui.content.set_sensitive(false);
    ui.status.set_text("Working…");
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = send.send(work());
    });
    let owner = Rc::downgrade(ui);
    let mut complete = Some(complete);
    glib::timeout_add_local(Duration::from_millis(50), move || {
        let result = match receive.try_recv() {
            Ok(value) => value,
            Err(TryRecvError::Empty) => return glib::ControlFlow::Continue,
            Err(TryRecvError::Disconnected) => Err(INTERRUPTED),
        };
        if let Some(ui) = owner.upgrade() {
            ui.busy.set(false);
            if ui.close_requested.get() {
                ui.window.close();
                return glib::ControlFlow::Break;
            }
            ui.content.set_sensitive(true);
            match result {
                Ok(value) => {
                    if let Some(complete) = complete.take() {
                        complete(&ui, value);
                    }
                }
                Err(error) => ui.status.set_text(error),
            }
        }
        glib::ControlFlow::Break
    });
}

fn drive<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| INTERRUPTED)?
        .block_on(work)
}

fn path_from(entry: &gtk::Entry) -> Result<PathBuf> {
    format::absolute_path(entry.text().as_str()).map_err(|_| "Choose an absolute file path.")
}

fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = format::open_regular(path).map_err(|_| "Could not open the selected local file.")?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Could not read the selected file.")?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err("The selected file is empty or too large.");
    }
    Ok(bytes)
}

fn write_new<T>(path: &Path, produce: impl FnOnce() -> Result<(T, Vec<u8>)>) -> Result<T> {
    let mut destination = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "Choose a new file in a directory you can write to.")?;
    let result = produce().and_then(|(output, bytes)| {
        destination
            .write_all(&bytes)
            .and_then(|()| destination.sync_all())
            .map_err(|_| "The file could not be saved. Choose a new path and try again.")?;
        Ok(output)
    });
    if result.is_err()
        && let Ok(opened) = destination.metadata()
        && let Ok(current) = fs::symlink_metadata(path)
        && (opened.dev(), opened.ino()) == (current.dev(), current.ino())
    {
        let _ = fs::remove_file(path);
    }
    result
}

#[test]
fn recovery_requires_the_configured_wayland_socket_before_gtk() {
    use std::os::unix::{fs::DirBuilderExt, net::UnixListener};
    let dir = PathBuf::from(format!("/tmp/wbg-recovery-display-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let socket = dir.join("wayland-0");
    let other = dir.join("wayland-1");
    let trusted = TrustedDesktopWaylandV1::new(socket.to_str().unwrap()).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let other_listener = UnixListener::bind(&other).unwrap();
    let check_display =
        |trusted: &TrustedDesktopWaylandV1,
         display: Option<&Path>,
         runtime: Option<&Path>,
         inherited| { check_display(trusted, &display_path(display, runtime, inherited)?) };
    let relative = Some(Path::new("wayland-0"));
    assert!(check_display(&trusted, Some(&socket), None, false).is_ok());
    assert!(check_display(&trusted, relative, Some(&dir), false).is_ok());
    assert!(check_display(&trusted, relative, None, false).is_err());
    assert!(check_display(&trusted, Some(&socket), None, true).is_err());
    for display in [
        None,
        Some(Path::new("")),
        Some(other.as_path()),
        Some(Path::new("./wayland-0")),
    ] {
        assert!(check_display(&trusted, display, Some(&dir), false).is_err());
    }
    drop((listener, other_listener));
    fs::remove_file(&socket).unwrap();
    assert!(check_display(&trusted, Some(&socket), None, false).is_err());
    std::os::unix::fs::symlink(&other, &socket).unwrap();
    assert!(check_display(&trusted, Some(&socket), None, false).is_err());
    fs::remove_file(&socket).unwrap();
    fs::remove_file(&other).unwrap();
    fs::remove_dir(dir).unwrap();
}
