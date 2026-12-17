//! Dedicated encrypted profile controls, not an installed or production launcher.
//!
//! No test controller, fixture selector, marker or automatic profile operation.
//! The parent independently authorizes these bytes and the selected desktop and
//! retains native supervision. Zero exit means LOCAL RETIREMENT only: it does
//! not distinguish Detach from connection loss or acknowledge complete cleanup.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn run() -> Result<(), ()> {
    use gtk::{gdk, glib, prelude::*};
    use session::{LinuxGuiPeerV1, StoragePoolV1};
    use wobbegong_secure_client_gtk_control::{
        GtkProfileSurfaceV1, open_trusted_desktop_wayland_v1,
    };

    // Declared before the surface: normal return, error and unwind all retire
    // the peer/window/timer before closing the selected display, then storage.
    struct DisplayOwner(gdk::Display);
    impl Drop for DisplayOwner {
        fn drop(&mut self) {
            if !self.0.is_closed() {
                self.0.close();
            }
        }
    }

    let mut pool = StoragePoolV1::new().map_err(|_| ())?;
    let storage = pool.attach().map_err(|_| ())?;
    // Must precede GTK, threads and extra descriptors. The checked entry claims
    // the one inherited bootstrap and the exact one-variable desktop profile.
    let (peer, desktop) =
        LinuxGuiPeerV1::from_inherited_trusted_desktop_bootstrap_with_renderer_startup(storage)
            .map_err(|_| ())?;
    let display = DisplayOwner(open_trusted_desktop_wayland_v1(&desktop).map_err(|_| ())?);
    let context = glib::MainContext::default();
    let Ok(_context_owner) = context.acquire() else {
        drop(peer);
        return Err(());
    };
    let surface =
        GtkProfileSurfaceV1::new_with_renderer_startup(peer, &display.0).map_err(|_| ())?;
    surface.present();
    // The owned surface's cooperative timer advances actual startup and later
    // protocol/lifecycle work. Original operation deadlines stay in those owners;
    // a live interactive client has no fixture's twenty-second whole-script cap.
    // Recheck retirement after EACH dispatch, not only a window close signal:
    // peer/storage/display failure can retire and remove the timer too.
    while !surface.is_closed() {
        context.iteration(true);
    }
    drop(surface);
    drop(display);
    pool.close();
    Ok(())
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    // No paths, error payloads, desktop selectors or credentials reach output.
    std::process::ExitCode::FAILURE
}
