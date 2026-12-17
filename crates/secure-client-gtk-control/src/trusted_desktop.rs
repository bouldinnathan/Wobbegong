//! Standard GTK startup under the explicitly selected trusted-desktop model.

use crate::GtkControlErrorV1;
use gtk::{gdk, prelude::*};
use session::TrustedDesktopWaylandV1;
use std::sync::atomic::{AtomicBool, Ordering};

static ATTEMPTED: AtomicBool = AtomicBool::new(false);

/// Initialize standard GTK once on the dedicated renderer's selected desktop.
///
/// Claim the trusted-desktop bootstrap first, before threads/GTK/descriptors.
/// The launcher and selected desktop/graphics stack are trusted endpoint code;
/// this opens by name, NOT by an authenticated or retained connected descriptor.
/// Only Wayland is allowed; there is no X11, other-display or retry fallback.
/// No environment is mutated and no failed-init/private-API sequence is used.
///
/// Call on the dedicated renderer's main thread before any GTK/GDK setup.
/// The gtk-rs initialization flag is not native initialization attestation;
/// observable preexisting/default displays are refused as well.
/// Retain the returned display
/// through the surface lifetime; retire/drop all surfaces before closing it.
/// GTK work is cooperative: the parent must keep its original startup deadline
/// and independently own child termination. Mapping is not fresh authentication
/// or permission to release private views. Production remains disabled.
/// # Errors
/// Refuses reused entry, initialized gtk-rs, a preexisting default display,
/// extra/mismatched environment, initialization failure, multiple registered
/// displays or a missing/closed display. Failure is terminal; exit.
pub fn open_trusted_desktop_wayland_v1(
    desktop: &TrustedDesktopWaylandV1,
) -> Result<gdk::Display, GtkControlErrorV1> {
    if ATTEMPTED.swap(true, Ordering::SeqCst)
        || gtk::is_initialized()
        // This getter explicitly returns None before native GDK initialization.
        // DisplayManager::get, unlike this getter, is NOT safe before init.
        || gdk::Display::default().is_some()
        || TrustedDesktopWaylandV1::from_renderer_environment().map_err(|_| GtkControlErrorV1)?
            != *desktop
    {
        return Err(GtkControlErrorV1);
    }
    gdk::set_allowed_backends("wayland");
    gtk::init().map_err(|_| GtkControlErrorV1)?;
    let display = gdk::Display::default().ok_or(GtkControlErrorV1)?;
    let displays = gdk::DisplayManager::get().list_displays();
    if display.is_closed() || displays.len() != 1 || displays.first() != Some(&display) {
        return Err(GtkControlErrorV1);
    }
    Ok(display)
}
