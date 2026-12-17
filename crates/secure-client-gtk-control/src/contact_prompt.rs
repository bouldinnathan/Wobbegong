//! Static full-code comparison on the explicitly trusted Wayland desktop.
use crate::{GtkControlErrorV1, open_trusted_desktop_wayland_v1};
use endpoint::integration_evidence::NativeContactPromptEntryV1 as Entry;
use gtk::{gdk, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    fmt,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
};
use zeroize::Zeroizing;

const INSTRUCTION: &str = "Compare every group with the person using a channel you already trust. If anything differs, cancel.";
const NEW: &str = "Verify a new contact";
const UPDATE: &str = "Compare this contact's code again before updating its history";
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Mapping,
    Ready,
    Retiring,
    Complete,
    Refused,
}

struct DisplayOwner(gdk::Display);
impl Drop for DisplayOwner {
    fn drop(&mut self) {
        if !self.0.is_closed() {
            self.0.close();
        }
    }
}
struct Ui {
    window: gtk::Window,
    layout: gtk::Box,
    code: gtk::Label,
    note: gtk::Label,
    instruction: gtk::Label,
    matched: gtk::Button,
    cancel: gtk::Button,
    expected: Zeroizing<String>,
    updating: bool,
    display: DisplayOwner,
}
fn format_code(bytes: &[u8; 32]) -> Zeroizing<String> {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut text = Zeroizing::new(String::with_capacity(71));
    for (index, byte) in bytes.iter().copied().enumerate() {
        if index > 0 && index % 4 == 0 {
            text.push(if index == 16 { '\n' } else { ' ' });
        }
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 15)]));
    }
    text
}
impl Ui {
    fn prepare(entry: &mut Entry) -> Result<Self, GtkControlErrorV1> {
        let view = entry.comparison_view().map_err(|_| GtkControlErrorV1)?;
        let display = DisplayOwner(open_trusted_desktop_wayland_v1(entry.desktop())?);
        entry.poll_active().map_err(|_| GtkControlErrorV1)?;
        let expected = format_code(view.safety_code());
        let window = gtk::Window::builder()
            .title("Wobbegong — verify contact")
            .default_width(560)
            .build();
        window.set_display(&display.0);
        window.set_titlebar(Some(&gtk::HeaderBar::new()));
        let layout = gtk::Box::new(gtk::Orientation::Vertical, 16);
        layout.set_margin_start(24);
        layout.set_margin_end(24);
        layout.set_margin_top(24);
        layout.set_margin_bottom(24);
        let updating = view.is_history_update();
        let note = gtk::Label::new(Some(if updating { UPDATE } else { NEW }));
        note.set_wrap(true);
        let instruction = gtk::Label::new(Some(INSTRUCTION));
        instruction.set_wrap(true);
        let code = gtk::Label::new(Some(expected.as_str()));
        code.add_css_class("monospace");
        code.set_wrap(false);
        code.set_selectable(false);
        let matched = gtk::Button::with_label("All groups match");
        matched.set_sensitive(false);
        matched.set_receives_default(false);
        let cancel = gtk::Button::with_label("Cancel");
        window.set_default_widget(Some(&cancel));
        for label in [&note, &instruction, &code] {
            layout.append(label);
        }
        layout.append(&matched);
        layout.append(&cancel);
        window.set_child(Some(&layout));
        Ok(Self {
            window,
            layout,
            code,
            note,
            instruction,
            matched,
            cancel,
            expected,
            updating,
            display,
        })
    }
    fn retire(&self) {
        self.matched.set_sensitive(false);
        self.cancel.set_sensitive(false);
        self.code.set_text("");
        if let Some(renderer) = self.window.renderer() {
            renderer.unrealize();
        }
        if self.window.child().is_some() {
            self.window.set_child(gtk::Widget::NONE);
        }
        self.window.destroy();
        self.window.set_titlebar(gtk::Widget::NONE);
    }
    fn mapped(&self) -> bool {
        self.window.is_mapped()
            && self.code.is_mapped()
            && self.note.is_mapped()
            && self.instruction.is_mapped()
            && self.matched.is_mapped()
            && self.cancel.is_mapped()
            && self.window.surface().is_some_and(|surface| {
                !surface.is_destroyed() && surface.display() == self.display.0
            })
    }
    fn check(&self) -> Result<(), GtkControlErrorV1> {
        if !gtk::is_initialized_main_thread()
            || self.display.0.is_closed()
            || gdk::Display::default().as_ref() != Some(&self.display.0)
            || gtk::prelude::WidgetExt::display(&self.window) != self.display.0
            || self.window.child().as_ref() != Some(self.layout.upcast_ref())
            || self.code.uses_markup()
            || self.code.text().as_str() != self.expected.as_str()
            || self.note.uses_markup()
            || self.note.text().as_str() != if self.updating { UPDATE } else { NEW }
            || self.instruction.uses_markup()
            || self.instruction.text().as_str() != INSTRUCTION
            || self.matched.label().as_deref() != Some("All groups match")
            || self.cancel.label().as_deref() != Some("Cancel")
            || self.window.default_widget().as_ref() != Some(self.cancel.upcast_ref())
            || self.matched.receives_default()
        {
            return Err(GtkControlErrorV1);
        }
        let mut actual = self.layout.first_child();
        let expected: [&gtk::Widget; 5] = [
            self.note.upcast_ref(),
            self.instruction.upcast_ref(),
            self.code.upcast_ref(),
            self.matched.upcast_ref(),
            self.cancel.upcast_ref(),
        ];
        for widget in expected {
            // The fixed surface admits only exactly opaque widgets, not a tolerance.
            if actual.as_ref() != Some(widget)
                || !widget.get_visible()
                || widget.opacity().to_bits() != 1.0_f64.to_bits()
            {
                return Err(GtkControlErrorV1);
            }
            actual = widget.next_sibling();
        }
        if actual.is_some() {
            return Err(GtkControlErrorV1);
        }
        Ok(())
    }
}
impl Drop for Ui {
    fn drop(&mut self) {
        self.retire();
    }
}
struct Inner {
    entry: RefCell<Entry>,
    phase: Cell<Phase>,
    ui: Ui,
}
impl Inner {
    fn refuse(&self) {
        if self.phase.get() == Phase::Complete {
            return;
        }
        self.phase.set(Phase::Refused);
        if let Ok(mut entry) = self.entry.try_borrow_mut() {
            entry.cancel();
        }
        self.ui.retire();
    }
    fn guarded(
        &self,
        action: impl FnOnce() -> Result<(), GtkControlErrorV1>,
    ) -> Result<(), GtkControlErrorV1> {
        if let Ok(Ok(())) = catch_unwind(AssertUnwindSafe(action)) {
            Ok(())
        } else {
            self.refuse();
            Err(GtkControlErrorV1)
        }
    }
    fn poll(&self) -> Result<(), GtkControlErrorV1> {
        self.guarded(|| {
            match self.phase.get() {
                Phase::Mapping | Phase::Ready => {
                    self.ui.check()?;
                    self.entry
                        .try_borrow_mut()
                        .map_err(|_| GtkControlErrorV1)?
                        .poll_active()
                        .map_err(|_| GtkControlErrorV1)?;
                    if self.ui.mapped() {
                        self.phase.set(Phase::Ready);
                        self.ui.matched.set_sensitive(true);
                    } else if self.phase.get() == Phase::Ready {
                        return Err(GtkControlErrorV1);
                    }
                    self.ui.check()?;
                }
                Phase::Retiring => {
                    if self
                        .entry
                        .try_borrow_mut()
                        .map_err(|_| GtkControlErrorV1)?
                        .poll_completion()
                        .map_err(|_| GtkControlErrorV1)?
                    {
                        self.phase.set(Phase::Complete);
                    }
                }
                Phase::Complete => (),
                Phase::Refused => return Err(GtkControlErrorV1),
            }
            Ok(())
        })
    }
    fn matched(&self) {
        let _ = self.guarded(|| {
            if self.phase.get() != Phase::Ready
                || !self.ui.mapped()
                || !self.ui.matched.is_sensitive()
            {
                return Err(GtkControlErrorV1);
            }
            self.ui.check()?;
            self.entry
                .try_borrow_mut()
                .map_err(|_| GtkControlErrorV1)?
                .poll_active()
                .map_err(|_| GtkControlErrorV1)?;
            self.ui.check()?;
            if !self.ui.mapped() {
                return Err(GtkControlErrorV1);
            }
            self.phase.set(Phase::Retiring);
            self.entry
                .try_borrow_mut()
                .map_err(|_| GtkControlErrorV1)?
                .confirm_matching_codes()
                .map_err(|_| GtkControlErrorV1)?;
            self.ui.retire();
            Ok(())
        });
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.entry.get_mut().cancel();
        self.ui.retire();
    }
}

/// Dedicated comparison surface owning its inherited encrypted entry.
///
/// Only literal code and static text are rendered. Mapping alone does not confirm
/// anything; the match action requires this exact live mapped surface and entry.
/// GTK, input and the explicitly trusted desktop remain trusted. No API can
/// distinguish a real human from programmatic activation in that trusted process.
/// An enclosing core must still validate its exact native request and commit policy.
/// Drive `poll` and bounded GTK iterations continuously; every failure requires exit.
pub struct GtkContactComparisonPromptV1 {
    inner: Rc<Inner>,
}
impl GtkContactComparisonPromptV1 {
    /// Fixed adversarial fixture actions; absent from the client-only build.
    /// # Errors
    /// Unknown case, premature action, or expected irreversible refusal observed.
    #[cfg(feature = "linux-gtk-contact-prompt-tests")]
    pub fn fixture_refuse(&self, case: &str) -> Result<(), GtkControlErrorV1> {
        self.poll()?;
        if self.inner.phase.get() != Phase::Ready {
            return Err(GtkControlErrorV1);
        }
        match case {
            "cancel" => self.inner.ui.cancel.emit_clicked(),
            "alter-code" => self.inner.ui.code.set_text("A DIFFERENT CODE"),
            "detach-code" => self.inner.ui.layout.remove(&self.inner.ui.code),
            "hide-code" => self.inner.ui.code.set_visible(false),
            "display-close" => self.inner.ui.display.0.close(),
            _ => return Err(GtkControlErrorV1),
        }
        self.poll()
    }

    /// Programmatic activation for an explicitly admitted synthetic fixture only.
    /// This proves no human comparison and is absent from the client-only build.
    /// # Errors
    /// Failed mapping, entry, original clock or fixture activation.
    #[cfg(feature = "linux-gtk-contact-prompt-tests")]
    pub fn fixture_match(&self) -> Result<bool, GtkControlErrorV1> {
        self.poll()?;
        if self.inner.phase.get() == Phase::Mapping {
            return Ok(false);
        }
        if self.inner.phase.get() != Phase::Ready {
            return Err(GtkControlErrorV1);
        }
        self.inner.ui.matched.emit_clicked();
        if self.inner.phase.get() != Phase::Retiring {
            return Err(GtkControlErrorV1);
        }
        Ok(true)
    }

    /// Render this mapped synthetic fixture into a caller-owned PNG artifact.
    /// Use only dummy comparison data; no production binary calls this test seam.
    /// # Errors
    /// Invalid mapping, entry, render node/renderer or artifact write.
    #[cfg(feature = "linux-gtk-contact-prompt-tests")]
    pub fn fixture_snapshot(&self, path: &std::path::Path) -> Result<(), GtkControlErrorV1> {
        self.poll()?;
        if self.inner.phase.get() != Phase::Ready || !self.inner.ui.mapped() {
            return Err(GtkControlErrorV1);
        }
        let window = &self.inner.ui.window;
        let paintable = gtk::WidgetPaintable::new(Some(window));
        let snapshot = gtk::Snapshot::new();
        paintable.snapshot(
            &snapshot,
            f64::from(window.width()),
            f64::from(window.height()),
        );
        let node = snapshot.to_node().ok_or(GtkControlErrorV1)?;
        let renderer = window.renderer().ok_or(GtkControlErrorV1)?;
        let texture = renderer.render_texture(&node, None);
        texture.save_to_png(path).map_err(|_| GtkControlErrorV1)?;
        self.poll()
    }

    /// Open only after the inherited entry completed startup, before any GTK setup.
    /// # Errors
    /// Invalid entry, desktop or toolkit. This entry owns no child; failure closes
    /// its parent channel and requires the dedicated executable to exit nonzero.
    pub fn open(mut entry: Entry) -> Result<Self, GtkControlErrorV1> {
        let ui = Ui::prepare(&mut entry)?;
        let inner = Rc::new(Inner {
            entry: RefCell::new(entry),
            phase: Cell::new(Phase::Mapping),
            ui,
        });
        let weak = Rc::downgrade(&inner);
        inner.ui.matched.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.matched();
            }
        });
        let weak = Rc::downgrade(&inner);
        inner.ui.cancel.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.refuse();
            }
        });
        let weak = Rc::downgrade(&inner);
        inner.ui.window.connect_close_request(move |_| {
            if let Some(inner) = weak.upgrade()
                && matches!(inner.phase.get(), Phase::Mapping | Phase::Ready)
            {
                inner.refuse();
            }
            glib::Propagation::Stop
        });
        let weak = Rc::downgrade(&inner);
        inner.ui.display.0.connect_closed(move |_, _| {
            if let Some(inner) = weak.upgrade()
                && inner.phase.get() != Phase::Complete
            {
                inner.refuse();
            }
        });
        Ok(Self { inner })
    }
    /// Present after checking the original entry; Cancel receives initial focus.
    /// # Errors
    /// Wrong phase, failed parent/clock or substituted widget/display state.
    pub fn present(&self) -> Result<(), GtkControlErrorV1> {
        self.inner.guarded(|| {
            if self.inner.phase.get() != Phase::Mapping {
                return Err(GtkControlErrorV1);
            }
            self.inner.poll()?;
            self.inner.ui.window.present();
            self.inner.ui.cancel.grab_focus();
            self.inner.poll()
        })
    }
    /// One nonblocking process/surface turn; no deadline is renewed.
    /// # Errors
    /// Parent/process/time loss, UI substitution, mapping loss or failed terminal exchange.
    pub fn poll(&self) -> Result<(), GtkControlErrorV1> {
        self.inner.poll()
    }
    /// Local terminal state; this does not itself grant a successful process exit.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        matches!(self.inner.phase.get(), Phase::Complete | Phase::Refused)
    }
    /// Consume the surface only after the exact terminal exchange completed.
    /// # Errors
    /// Cancellation, refusal or incomplete exchange; the executable must exit nonzero.
    pub fn finish(self) -> Result<(), GtkControlErrorV1> {
        if self.inner.phase.get() != Phase::Complete {
            return Err(GtkControlErrorV1);
        }
        Ok(())
    }
}
impl fmt::Debug for GtkContactComparisonPromptV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GtkContactComparisonPromptV1([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::format_code;
    #[test]
    fn full_code_renders_every_nibble_without_truncation_or_markup() {
        let mut code = [0; 32];
        for (i, value) in code.iter_mut().enumerate() {
            *value = u8::try_from(i).unwrap();
        }
        assert_eq!(
            format_code(&code).as_str(),
            "00010203 04050607 08090A0B 0C0D0E0F\n10111213 14151617 18191A1B 1C1D1E1F"
        );
        assert_eq!(format_code(&[0xff; 32]).len(), 71);
    }
}
