//! Candidate-only local preview of the portal-authorized source; no network delivery.
use crate::{
    portal_attempt::Attempt,
    portal_owner::{Owner, Phase},
    portal_transport::Failure,
    portal_window::Export,
};
use core_api::candidate_media::SyntheticCallHandleV1 as Call;
use gtk::{gio, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

struct Active {
    attempt: Attempt<Call>,
    export: Export,
    call: Call,
}
#[derive(Clone, Copy)]
enum Status {
    Idle,
    Choosing,
    Selected,
    Closing,
    Unavailable,
}

pub(crate) struct Controller {
    owner: Rc<RefCell<Owner<Call>>>,
    active: RefCell<Option<Active>>,
    job: RefCell<Option<glib::JoinHandle<()>>>,
    timer: RefCell<Option<glib::SourceId>>,
    current: Rc<dyn Fn() -> Option<Call>>,
    window: glib::WeakRef<gtk::ApplicationWindow>,
    start: gtk::Button,
    stop: gtk::Button,
    label: gtk::Label,
    preview: gtk::Picture,
    status: Cell<Status>,
    epoch: Cell<u64>,
}

impl Controller {
    pub(crate) fn new(
        window: &gtk::ApplicationWindow,
        body: &gtk::Box,
        current: impl Fn() -> Option<Call> + 'static,
    ) -> Option<Rc<Self>> {
        let owner = Owner::new().ok()?;
        let start = gtk::Button::with_label("Select screen or window…");
        let stop = gtk::Button::with_label("Cancel / release selection");
        let label = gtk::Label::new(None);
        label.set_wrap(true);
        label.set_xalign(0.0);
        let controls = gtk::Box::new(gtk::Orientation::Vertical, 6);
        controls.append(&start);
        controls.append(&stop);
        controls.append(&label);
        let preview = gtk::Picture::new();
        preview.set_can_shrink(true);
        preview.set_size_request(320, 180);
        controls.append(&preview);
        body.append(&controls);
        let state = Rc::new(Self {
            owner: Rc::new(RefCell::new(owner)),
            active: RefCell::new(None),
            job: RefCell::new(None),
            timer: RefCell::new(None),
            current: Rc::new(current),
            window: window.downgrade(),
            start,
            stop,
            label,
            preview,
            status: Cell::new(Status::Idle),
            epoch: Cell::new(0),
        });
        let weak = Rc::downgrade(&state);
        state.start.connect_clicked(move |_| {
            if let Some(state) = weak.upgrade() {
                state.begin();
            }
        });
        let weak = Rc::downgrade(&state);
        state.stop.connect_clicked(move |_| {
            if let Some(state) = weak.upgrade() {
                state.cancel();
            }
        });
        let weak = Rc::downgrade(&state);
        window.connect_unmap(move |_| {
            if let Some(state) = weak.upgrade() {
                state.cancel();
            }
        });
        state.paint();
        Some(state)
    }

    fn bound(&self, surface: &gtk::gdk::Surface, call: Call) -> bool {
        (self.current)() == Some(call)
            && !surface.is_destroyed()
            && self.window.upgrade().is_some_and(|window| {
                window.is_mapped() && window.surface().as_ref() == Some(surface)
            })
    }

    fn change(&self, status: Status) {
        self.epoch.set(self.epoch.get().saturating_add(1));
        self.status.set(status);
    }

    fn paint(&self) {
        let epoch = self.epoch.get();
        let idle = self.owner.borrow().phase() == Phase::Idle
            && self.job.borrow().is_none()
            && self.active.borrow().is_none();
        let current = (self.current)().is_some();
        self.label.set_text(match self.status.get() {
            Status::Idle => "No source selected. Choose a source for a local preview.",
            Status::Choosing => "Choose a source in the desktop dialog, or cancel.",
            Status::Selected => "Source selected. Local preview only; frames are not sent.",
            Status::Closing => "Releasing source selection…",
            Status::Unavailable => "Source selection unavailable or refused by the desktop.",
        });
        if self.epoch.get() != epoch {
            return;
        }
        self.start
            .set_sensitive(idle && current && epoch != u64::MAX);
        if self.epoch.get() != epoch {
            return;
        }
        self.stop.set_sensitive(!idle);
    }

    fn begin(self: &Rc<Self>) {
        if self.epoch.get() == u64::MAX
            || self.job.borrow().is_some()
            || self.active.borrow().is_some()
            || self.owner.borrow().phase() != Phase::Idle
        {
            return;
        }
        let Some(call) = (self.current)() else {
            return;
        };
        let Some(surface) = self
            .window
            .upgrade()
            .filter(gtk::prelude::WidgetExt::is_mapped)
            .and_then(|w| w.surface())
        else {
            return;
        };
        let Ok(address) =
            gio::dbus_address_get_for_bus_sync(gio::BusType::Session, None::<&gio::Cancellable>)
        else {
            self.change(Status::Unavailable);
            self.paint();
            return;
        };
        self.change(Status::Choosing);
        let epoch = self.epoch.get();
        let deadline = Instant::now() + Duration::from_secs(60);
        let weak = Rc::downgrade(self);
        let owner = self.owner.clone();
        let job = glib::MainContext::ref_thread_default().spawn_local(async move {
            let current = || {
                weak.upgrade()
                    .filter(|state| {
                        state.epoch.get() == epoch
                            && state.bound(&surface, call)
                            && Instant::now() < deadline
                    })
                    .map(|_| call)
            };
            let mut check = || {
                if current().is_some() {
                    Ok(())
                } else {
                    Err(Failure::Revoked)
                }
            };
            let result = async {
                #[cfg(test)]
                eprintln!("WBG_PORTAL_DIAG export-start");
                let export = Export::create(&surface, &mut check).await?;
                #[cfg(test)]
                eprintln!("WBG_PORTAL_DIAG export-ready");
                let attempt =
                    Attempt::select(owner, call, &address, export.identifier(), current).await?;
                #[cfg(test)]
                eprintln!("WBG_PORTAL_DIAG selection-ready");
                Ok::<_, Failure>(Active {
                    attempt,
                    export,
                    call,
                })
            }
            .await;
            #[cfg(test)]
            if let Err(error) = &result {
                eprintln!("WBG_PORTAL_DIAG failure-{error:?}");
            }
            if let Some(state) = weak.upgrade() {
                if state.epoch.get() != epoch {
                    drop(result);
                    return;
                }
                let _ = state.job.borrow_mut().take();
                match result {
                    Ok(active) if state.bound(active.export.surface(), active.call) => {
                        *state.active.borrow_mut() = Some(active);
                        state.change(Status::Selected);
                    }
                    _ => state.change(Status::Unavailable),
                }
                state.paint();
            }
        });
        *self.job.borrow_mut() = Some(job);
        self.ensure_timer();
        self.paint();
    }

    pub(crate) fn cancel(&self) {
        self.change(Status::Closing);
        self.preview.set_paintable(None::<&gtk::gdk::Paintable>);
        let job = self.job.borrow_mut().take();
        let active = self.active.borrow_mut().take();
        if let Some(job) = job {
            job.abort();
        }
        drop(active);
        if self.owner.borrow().phase() == Phase::Idle {
            self.change(Status::Idle);
        }
        self.paint();
    }

    pub(crate) fn refresh(&self) {
        // A notification can reenter while the outer refresh holds Active.
        // The visible picture still must retire synchronously on context loss.
        if (self.current)().is_none()
            && (self.preview.paintable().is_some()
                || self.active.borrow().is_some()
                || self.job.borrow().is_some())
        {
            self.cancel();
            return;
        }
        let epoch = self.epoch.get();
        let mut active = self.active.borrow_mut().take();
        if let Some(selection) = &mut active {
            let surface = selection.export.surface();
            let call = selection.call;
            let mut current =
                || (self.epoch.get() == epoch && self.bound(surface, call)).then_some(call);
            let mut texture = None;
            let result = selection.attempt.poll_frame(&mut current, |frame| {
                texture = Some(preview_texture(&frame));
            });
            let mut failed = result.is_err();
            if !failed {
                match texture {
                    Some(Some(texture)) => {
                        self.preview.set_paintable(Some(&texture));
                        // GTK notification callbacks can cancel or replace the context.
                        failed = selection.attempt.poll_frame(&mut current, |_| {}).is_err();
                    }
                    Some(None) => failed = true,
                    None => {}
                }
            }
            if failed || current().is_none() {
                drop(active.take());
                self.preview.set_paintable(None::<&gtk::gdk::Paintable>);
                if self.epoch.get() == epoch {
                    self.change(Status::Closing);
                }
            }
        }
        *self.active.borrow_mut() = active;
        if matches!(self.status.get(), Status::Closing)
            && self.owner.borrow().phase() == Phase::Idle
        {
            self.change(Status::Idle);
        }
        if (self.current)().is_none() && self.job.borrow().is_some() {
            self.cancel();
        }
        self.paint();
    }

    fn ensure_timer(self: &Rc<Self>) {
        if self.timer.borrow().is_some() {
            return;
        }
        let weak = Rc::downgrade(self);
        let timer = glib::timeout_add_local(Duration::from_millis(50), move || {
            let Some(state) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            state.refresh();
            if state.job.borrow().is_none()
                && state.active.borrow().is_none()
                && state.owner.borrow().phase() == Phase::Idle
            {
                let _ = state.timer.borrow_mut().take();
                glib::ControlFlow::Break
            } else {
                glib::ControlFlow::Continue
            }
        });
        *self.timer.borrow_mut() = Some(timer);
    }
}

fn preview_texture(frame: &crate::portal_frame::Frame<'_>) -> Option<gtk::gdk::MemoryTexture> {
    use crate::portal_frame::Format;
    let mut pixels = Vec::new();
    pixels.try_reserve_exact(frame.pixels.len()).ok()?;
    pixels.extend_from_slice(frame.pixels);
    if matches!(frame.format, Format::Bgrx | Format::Rgbx) {
        for pixel in pixels.as_chunks_mut::<4>().0 {
            pixel[3] = 255;
        }
    }
    let format = match frame.format {
        Format::Bgra | Format::Bgrx => gtk::gdk::MemoryFormat::B8g8r8a8,
        Format::Rgba | Format::Rgbx => gtk::gdk::MemoryFormat::R8g8b8a8,
    };
    Some(gtk::gdk::MemoryTexture::new(
        i32::try_from(frame.width).ok()?,
        i32::try_from(frame.height).ok()?,
        format,
        &glib::Bytes::from_owned(pixels),
        usize::try_from(frame.width).ok()?.checked_mul(4)?,
    ))
}

impl Drop for Controller {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.get_mut().take() {
            timer.remove();
        }
        if let Some(job) = self.job.get_mut().take() {
            job.abort();
        }
        self.preview.set_paintable(None::<&gtk::gdk::Paintable>);
        drop(self.active.get_mut().take());
    }
}

#[cfg(test)]
impl Controller {
    pub(crate) fn test_preview(&self) -> gtk::Picture {
        self.preview.clone()
    }
    pub(crate) fn test_controls(&self) -> (gtk::Button, gtk::Button, gtk::Label) {
        (self.start.clone(), self.stop.clone(), self.label.clone())
    }
    pub(crate) fn test_parent(&self) -> Option<String> {
        self.active
            .borrow()
            .as_ref()
            .map(|active| active.export.identifier().to_owned())
    }
    pub(crate) fn test_terminal(&self) -> bool {
        self.job.borrow().is_none()
            && self.active.borrow().is_none()
            && self.owner.borrow().phase() == Phase::Idle
            && self.timer.borrow().is_none()
    }
}
