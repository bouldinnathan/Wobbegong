//! Dedicated inert feedback. No profile, storage, encrypted peer or retry action.
//! Exact executable and selected desktop require independent parent admission.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn run() -> Result<(), ()> {
    use gtk::{gdk, glib, prelude::*};
    use session::LinuxClosureNoticeInputV1;
    use wobbegong_secure_client_gtk_control::{
        GtkProfileClosureNoticeV1, GtkProfileClosureSurfaceV1, open_trusted_desktop_wayland_v1,
    };

    struct DisplayOwner(gdk::Display);
    impl Drop for DisplayOwner {
        fn drop(&mut self) {
            if !self.0.is_closed() {
                self.0.close();
            }
        }
    }

    // Entry validation precedes GTK or additional descriptor/thread owners.
    let (mut input, desktop) =
        LinuxClosureNoticeInputV1::from_inherited_trusted_desktop().map_err(|_| ())?;
    let notice = loop {
        if let Some(notice) = input.poll_once().map_err(|_| ())? {
            break notice;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    };
    drop(input);
    // No bootstrap socket or parent pidfd survives into presentation. This fixed
    // message may remain readable after the original connection/parent retires.
    let display = DisplayOwner(open_trusted_desktop_wayland_v1(&desktop).map_err(|_| ())?);
    let context = glib::MainContext::default();
    let _owner = context.acquire().map_err(|_| ())?;
    let mut surface = GtkProfileClosureSurfaceV1::new(
        GtkProfileClosureNoticeV1::from_historical(notice),
        &display.0,
    )
    .map_err(|_| ())?;
    surface.present().map_err(|_| ())?;
    while !surface.is_closed() {
        context.iteration(true);
    }
    drop(surface);
    drop(display);
    Ok(())
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    std::process::ExitCode::FAILURE
}
