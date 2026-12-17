//! Retains the exported native parent until selection or cancellation ends.
use crate::{portal_protocol::checked, portal_transport::Failure};
use gtk::{gdk, glib, prelude::*};
use std::{cell::RefCell, rc::Rc, time::Duration};

pub(crate) struct Export {
    surface: gdk::Surface,
    wayland: Option<gdk_wayland::WaylandToplevel>,
    identifier: String,
}

impl Export {
    pub(crate) async fn create(
        surface: &gdk::Surface,
        check: &mut impl FnMut() -> Result<(), Failure>,
    ) -> Result<Self, Failure> {
        check()?;
        if surface.is_destroyed() {
            return Err(Failure::Revoked);
        }
        if let Some(x11) = surface.downcast_ref::<gdk_x11::X11Surface>() {
            let xid = x11.xid();
            if xid == 0 {
                return Err(Failure::Protocol);
            }
            return Ok(Self {
                surface: surface.clone(),
                wayland: None,
                identifier: format!("x11:{xid:x}"),
            });
        }
        let wayland = surface
            .clone()
            .downcast::<gdk_wayland::WaylandToplevel>()
            .map_err(|_| Failure::Protocol)?;
        let result = Rc::new(RefCell::new(None));
        let callback = result.clone();
        let mut export = Self {
            surface: surface.clone(),
            wayland: Some(wayland.clone()),
            identifier: String::new(),
        };
        if !wayland.export_handle(move |_, handle| {
            *callback.borrow_mut() = Some(
                handle
                    .map(|value| format!("wayland:{value}"))
                    .map_err(|_| Failure::Protocol),
            );
        }) {
            // No export was installed when GDK returns false.
            export.wayland = None;
            return Err(Failure::Protocol);
        }
        export.identifier = checked(
            async {
                loop {
                    if let Some(value) = result.borrow_mut().take() {
                        return value;
                    }
                    glib::timeout_future(Duration::from_millis(5)).await;
                }
            },
            check,
        )
        .await??;
        check()?;
        if export.surface.is_destroyed() {
            return Err(Failure::Revoked);
        }
        Ok(export)
    }

    pub(crate) fn identifier(&self) -> &str {
        &self.identifier
    }
    pub(crate) fn surface(&self) -> &gdk::Surface {
        &self.surface
    }
}

impl Drop for Export {
    fn drop(&mut self) {
        if let Some(wayland) = self.wayland.take() {
            wayland.unexport_handle();
        }
    }
}
