//! Strict inspection of actual composer widgets; no fabricated controller state.
use super::{next_button, next_widget};
use gtk::prelude::*;

pub(super) struct ComposeWidgets {
    pub(super) editor: gtk::TextView,
    pub(super) prepare: gtk::Button,
}
impl ComposeWidgets {
    pub(super) fn find(cursor: &mut Option<gtk::Widget>) -> Result<Self, ()> {
        let layout = next_widget(cursor)?
            .downcast::<gtk::Box>()
            .map_err(|_| ())?;
        let mut children = layout.first_child();
        let label = next_widget(&mut children)?
            .downcast::<gtk::Label>()
            .map_err(|_| ())?;
        if label.label().as_str() != "Message (up to 8 KiB of text)" {
            return Err(());
        }
        let scroll = next_widget(&mut children)?
            .downcast::<gtk::ScrolledWindow>()
            .map_err(|_| ())?;
        if scroll.min_content_height() != 80 || scroll.max_content_height() != 160 {
            return Err(());
        }
        let editor = scroll
            .child()
            .ok_or(())?
            .downcast::<gtk::TextView>()
            .map_err(|_| ())?;
        let prepare = next_button(&mut children, "Preview draft")?;
        if children.is_some()
            || editor.wrap_mode() != gtk::WrapMode::WordChar
            || editor.buffer().enables_undo()
        {
            return Err(());
        }
        let value = Self { editor, prepare };
        if !value.empty() {
            return Err(());
        }
        Ok(value)
    }
    pub(super) fn empty(&self) -> bool {
        self.editor.buffer().char_count() == 0
            && !self.editor.is_editable()
            && !self.editor.is_sensitive()
            && !self.prepare.is_sensitive()
    }
    #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
    pub(super) fn enabled(&self) -> bool {
        self.editor.is_editable() && self.editor.is_sensitive() && self.prepare.is_sensitive()
    }
    pub(super) fn emit_disabled(&self) -> Result<(), ()> {
        if !self.empty() {
            return Err(());
        }
        self.prepare.emit_clicked();
        if !self.empty() {
            return Err(());
        }
        Ok(())
    }
}
