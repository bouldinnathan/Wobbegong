//! Actual selected and catalogue sends; parent authenticates persisted results.
use super::{Widgets, abandonment_cleared, pump_until};
use gtk::prelude::*;
use std::{io::Read, time::Instant};
use wobbegong_secure_client_gtk_control::GtkProfileSurfaceV1;

const BODIES: [&str; 2] = ["public GTK selected send", "public GTK catalogue send"];

fn diagnostic_phase(value: &'static str) -> Result<(), ()> {
    if std::fs::read("/native-case").map_err(|_| ())? == b"native-unlock-gtk-contact-send" {
        std::fs::write("/native-peer-phase", value).map_err(|_| ())?;
    }
    Ok(())
}

fn send(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    body: &str,
    deadline: Instant,
) -> Result<(), ()> {
    let content = &widgets.content;
    diagnostic_phase("gtk-send-compose-wait")?;
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        // Preview is deliberately disabled until text exists. Waiting for it
        // here would prevent the fixture from ever inserting the first text.
        Ok(content.status.label().as_str() == "Messages"
            && content.compose.editor.is_editable()
            && content.compose.editor.is_sensitive()
            && content.compose.editor.buffer().char_count() == 0
            && !content.compose.prepare.is_sensitive())
    })?;
    let retired = content.compose.editor.buffer();
    diagnostic_phase("gtk-send-compose-ready")?;
    retired.set_text(body);
    if retired
        .text(&retired.start_iter(), &retired.end_iter(), true)
        .as_str()
        != body
        || content.send.is_sensitive()
    {
        return Err(());
    }
    diagnostic_phase("gtk-send-prepare-ready-wait")?;
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(content.compose.enabled())
    })?;
    diagnostic_phase("gtk-send-prepare")?;
    content.compose.prepare.emit_clicked();
    diagnostic_phase("gtk-send-preview-wait")?;
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(content.send.is_sensitive() && content.back_messages.is_sensitive())
    })?;
    diagnostic_phase("gtk-send-preview-inspect")?;
    if content.status.label().as_str() != "Draft preview. This message has not been sent."
        || content.messages[0].label().as_str() != body
        || content.messages[1..].iter().any(|v| !v.label().is_empty())
        || !content.compose.empty()
        || retired.char_count() != 0
    {
        return Err(());
    }
    // A retained clipboard buffer cannot refill after its original view ended.
    retired.insert_at_cursor("late fixture paste");
    content.compose.prepare.emit_clicked();
    if retired.char_count() != 0 || !content.compose.empty() || !content.send.is_sensitive() {
        return Err(());
    }
    diagnostic_phase("gtk-send-submit")?;
    content.send.emit_clicked();
    content.send.emit_clicked(); // insensitive signals must not submit twice
    if content.send.is_sensitive() || !content.compose.empty() {
        return Err(());
    }
    diagnostic_phase("gtk-send-result-wait")?;
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(content.status.label().as_str()
            == "Message queued locally. Peer delivery is not confirmed. Clear this result to continue."
            && content.clear.is_sensitive())
    })?;
    diagnostic_phase("gtk-send-result-inspect")?;
    if content.messages[0].label().as_str()
        != "Encrypted message queued locally. Peer delivery is not confirmed."
        || content.messages[1..].iter().any(|v| !v.label().is_empty())
        || content.send.is_sensitive()
        || content.back_messages.is_sensitive()
        || !content.compose.empty()
        || content.browse.is_sensitive()
    {
        return Err(());
    }
    // No extra delay before disposal: exercise actual core/native collection
    // before the immediately following parent releases and next compose.
    diagnostic_phase("gtk-send-clear")?;
    abandonment_cleared(surface, widgets, deadline)?;
    diagnostic_phase("gtk-send-cleared")?;
    if retired.char_count() != 0 {
        return Err(());
    }
    Ok(())
}

pub(super) fn run(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
) -> Result<(), ()> {
    send(surface, widgets, BODIES[0], deadline)?;
    let mut expected = String::new();
    std::fs::File::open("/contact-send-peer")
        .map_err(|_| ())?
        .take(65)
        .read_to_string(&mut expected)
        .map_err(|_| ())?;
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
    {
        return Err(());
    }
    diagnostic_phase("gtk-send-catalogue-wait")?;
    widgets.content.browse.emit_clicked();
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(widgets.content.status.label().as_str() == "Conversations"
            && widgets
                .content
                .conversations
                .iter()
                .any(gtk::prelude::WidgetExt::is_sensitive))
    })?;
    diagnostic_phase("gtk-send-catalogue-inspect")?;
    let mut matching = widgets.content.conversations.iter().filter(|button| {
        button.is_sensitive() && button.label().as_deref() == Some(expected.as_str())
    });
    let button = matching.next().ok_or(())?;
    if matching.next().is_some() || widgets.content.next_catalogue.is_sensitive() {
        return Err(());
    }
    diagnostic_phase("gtk-send-catalogue-open")?;
    button.emit_clicked();
    send(surface, widgets, BODIES[1], deadline)?;
    // The parent accepts only after real cleanup and exact authenticated reopen.
    diagnostic_phase("gtk-send-complete")?;
    std::fs::write("/native-peer-step", b"contact-send-complete\n").map_err(|_| ())?;
    pump_until(deadline, || Ok(surface.is_closed()))?;
    Err(())
}
