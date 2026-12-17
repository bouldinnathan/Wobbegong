//! Actual public GTK controls; automatic input is controlled fixture evidence.
use super::{Widgets, abandonment_cleared, content_paint_loss, pump_until};
use gtk::{gdk, prelude::*};
use std::{io::Read, path::Path, time::Instant};
use wobbegong_secure_client_gtk_control::GtkProfileSurfaceV1;

fn diagnostic_phase(value: &'static str) -> Result<(), ()> {
    if std::fs::read("/native-case").map_err(|_| ())? == b"native-unlock-gtk-contact-send" {
        std::fs::write("/native-peer-phase", value).map_err(|_| ())?;
    }
    Ok(())
}

fn diagnostic_outcome_label(label: &str) -> &'static str {
    match label {
        "Contact pinned after confirmation." => "gtk-contact-outcome-applied-refused",
        "The confirmed contact was already pinned." => "gtk-contact-outcome-already-refused",
        "" => "gtk-contact-outcome-empty-refused",
        _ => "gtk-contact-outcome-other-refused",
    }
}

fn diagnostic_outcome_state(status: &str, open_enabled: bool) -> &'static str {
    if open_enabled {
        return "gtk-contact-outcome-enabled";
    }
    match status {
        "Confirmation pending. Closing may leave the outcome unknown." => {
            "gtk-contact-outcome-pending"
        }
        "Loading content…" => "gtk-contact-outcome-loading",
        "Clearing content…" => "gtk-contact-outcome-clearing",
        "Contact confirmation recorded. Open the conversation or clear this result." => {
            "gtk-contact-outcome-disabled"
        }
        "Content expired. Browse again." => "gtk-contact-outcome-expired",
        "" => "gtk-contact-outcome-empty",
        _ => "gtk-contact-outcome-other",
    }
}

#[expect(
    deprecated,
    reason = "inspect the actual GtkFileDialog fallback in this private fixture"
)]
fn chooser(widgets: &Widgets, title: &str) -> Result<Option<gtk::FileChooserDialog>, ()> {
    let mut found = None;
    for window in gtk::Window::list_toplevels() {
        let Ok(window) = window.downcast::<gtk::Window>() else {
            continue;
        };
        if window.title().as_deref() == Some(title) {
            if found.is_some() || window.transient_for().as_ref() != Some(&widgets.window) {
                diagnostic_phase(if found.is_some() {
                    "gtk-contact-duplicate-dialog"
                } else {
                    "gtk-contact-wrong-parent"
                })?;
                return Err(());
            }
            found = Some(window.downcast::<gtk::FileChooserDialog>().map_err(|_| {
                let _ = diagnostic_phase("gtk-contact-wrong-dialog-type");
            })?);
        }
    }
    Ok(found)
}

// GtkFileDialog itself is the runtime API. Only this fixture inspects its real
// fallback dialog, whose public FileChooser methods are deprecated in GTK 4.10.
#[expect(
    deprecated,
    reason = "exercise the actual GtkFileDialog fallback in this private fixture"
)]
fn select_file(dialog: &gtk::FileChooserDialog, path: &Path, deadline: Instant) -> Result<(), ()> {
    diagnostic_phase("gtk-contact-file-set")?;
    dialog
        .set_file(&gtk::gio::File::for_path(path))
        .map_err(|_| ())?;
    diagnostic_phase("gtk-contact-file-wait")?;
    pump_until(deadline, || {
        Ok(dialog.file().and_then(|file| file.path()).as_deref() == Some(path))
    })?;
    diagnostic_phase("gtk-contact-file-accept")?;
    dialog.response(gtk::ResponseType::Accept);
    Ok(())
}

fn pick(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    history: bool,
    round: &str,
    deadline: Instant,
) -> Result<(), ()> {
    let contact = &widgets.content.contact;
    let (button, title, suffix) = if history {
        (&contact.history, "Choose signed contact history", "history")
    } else {
        (&contact.invite, "Choose contact invite", "invite")
    };
    diagnostic_phase(if history {
        "gtk-contact-history-ready"
    } else {
        "gtk-contact-invite-ready"
    })?;
    if !button.is_sensitive() {
        return Err(());
    }
    diagnostic_phase(if history {
        "gtk-contact-history-dialog"
    } else {
        "gtk-contact-invite-dialog"
    })?;
    button.emit_clicked();
    let mut dialog = None;
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        dialog = chooser(widgets, title)?;
        Ok(dialog.is_some())
    })?;
    let dialog = dialog.ok_or(())?;
    select_file(
        &dialog,
        Path::new(&format!("/contact-{round}-{suffix}")),
        deadline,
    )?;
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(!button.is_sensitive()
            && chooser(widgets, title)?.is_none()
            && (if history {
                contact.compare.is_sensitive()
            } else {
                contact.history.is_sensitive()
            }))
    })
}

#[expect(
    deprecated,
    reason = "cancel the actual GtkFileDialog fallback in this private fixture"
)]
fn cancel_picker(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    deadline: Instant,
) -> Result<(), ()> {
    let contact = &widgets.content.contact;
    diagnostic_phase("gtk-contact-cancel-open")?;
    contact.invite.emit_clicked();
    diagnostic_phase("gtk-contact-cancel-clicked")?;
    let mut dialog = None;
    pump_until(deadline, || {
        if surface.is_closed() {
            diagnostic_phase("gtk-contact-cancel-surface-closed")?;
            return Err(());
        }
        dialog = chooser(widgets, "Choose contact invite")?;
        Ok(dialog.is_some())
    })?;
    let dialog = dialog.ok_or(())?;
    diagnostic_phase("gtk-contact-cancel-response")?;
    dialog.response(gtk::ResponseType::Cancel);
    diagnostic_phase("gtk-contact-cancel-wait")?;
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(contact.invite.is_sensitive()
            && contact.history.is_sensitive()
            && !contact.compare.is_sensitive()
            && !contact.confirm.is_sensitive()
            && !contact.open.is_sensitive()
            && chooser(widgets, "Choose contact invite")?.is_none())
    })
}

fn comparison(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    round: &str,
    deadline: Instant,
) -> Result<(), ()> {
    let content = &widgets.content;
    let contact = &content.contact;
    diagnostic_phase("gtk-contact-import-ready")?;
    if !contact.import.is_sensitive() {
        return Err(());
    }
    contact.import.emit_clicked();
    diagnostic_phase("gtk-contact-imported")?;
    if round == "first" {
        cancel_picker(surface, widgets, deadline)?;
    }
    pick(surface, widgets, false, round, deadline)?;
    pick(surface, widgets, true, round, deadline)?;
    diagnostic_phase("gtk-contact-compare")?;
    contact.compare.emit_clicked();
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(contact.confirm.is_sensitive() && content.clear.is_sensitive())
    })?;
    diagnostic_phase("gtk-contact-preview")?;
    let mut expected = String::new();
    std::fs::File::open(format!("/contact-{round}-code"))
        .map_err(|_| ())?
        .take(73)
        .read_to_string(&mut expected)
        .map_err(|_| ())?;
    if expected.len() != 71
        || content.messages[0].label().as_str() != expected
        || content.messages[1..]
            .iter()
            .any(|label| !label.label().is_empty())
        || contact.open.is_sensitive()
        || content.status.label().as_str()
            != "Comparison preview. Continue to the separate prompt to compare with your contact."
    {
        return Err(());
    }
    contact.open.emit_clicked(); // comparison is never a confirmed contact
    if !contact.confirm.is_sensitive() || contact.open.is_sensitive() {
        return Err(());
    }
    Ok(())
}

fn messages(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    populated: bool,
    hold: bool,
    deadline: Instant,
) -> Result<(), ()> {
    let content = &widgets.content;
    let bodies = [
        "public supervised content first",
        "public supervised content second",
        "public supervised content third",
        "public supervised content fourth",
        "public supervised content fifth",
    ];
    let mut seen = [false; 5];
    for page in 0..if populated { 2 } else { 1 } {
        diagnostic_phase("gtk-messages-wait")?;
        pump_until(deadline, || {
            if surface.is_closed() {
                diagnostic_phase("gtk-messages-surface-closed")?;
                return Err(());
            }
            Ok(content.status.label().as_str() == "Messages" && content.clear.is_sensitive())
        })?;
        diagnostic_phase("gtk-messages-inspect")?;
        let mut count = 0;
        for label in &content.messages {
            let text = label.label();
            if text.is_empty() {
                continue;
            }
            let body = text.strip_prefix("You: ").ok_or(()).inspect_err(|()| {
                let _ = diagnostic_phase("gtk-messages-prefix-refused");
            })?;
            let index = bodies
                .iter()
                .position(|expected| *expected == body)
                .ok_or(())
                .inspect_err(|()| {
                    let _ = diagnostic_phase("gtk-messages-body-refused");
                })?;
            if !populated || std::mem::replace(&mut seen[index], true) {
                diagnostic_phase("gtk-messages-unexpected-row")?;
                return Err(());
            }
            count += 1;
        }
        let more = populated && page == 0;
        if count
            != if populated {
                if more { 4 } else { 1 }
            } else {
                0
            }
            || content.next_messages.is_sensitive() != more
            || !content.contact.disabled()
            || content.next_catalogue.is_sensitive()
            || content.conversations.iter().any(|button| {
                button.is_sensitive() || button.label().is_none_or(|text| !text.is_empty())
            })
        {
            diagnostic_phase("gtk-messages-controls-refused")?;
            return Err(());
        }
        if more {
            content.next_messages.emit_clicked();
        }
    }
    if populated && !seen.into_iter().all(|value| value) {
        diagnostic_phase("gtk-messages-missing-row")?;
        return Err(());
    }
    if hold {
        diagnostic_phase("gtk-messages-held")?;
        Ok(())
    } else {
        diagnostic_phase("gtk-messages-clear")?;
        abandonment_cleared(surface, widgets, deadline)
    }
}

fn expired(surface: &GtkProfileSurfaceV1, widgets: &Widgets, deadline: Instant) -> Result<(), ()> {
    let content = &widgets.content;
    // Observe the original checked preview's expiry; no synthetic clock or clear
    // action substitutes for it. No confirmation request has been submitted.
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(content.empty()
            && content.contact.import.is_sensitive()
            && content.status.label().as_str() == "Content expired. Browse again."
            && content.browse.is_sensitive()
            && content.journal.is_sensitive()
            && widgets.lock.is_sensitive()
            && widgets.refresh.is_sensitive()
            && widgets.detach.is_sensitive())
    })?;
    content.contact.confirm.emit_clicked();
    content.contact.open.emit_clicked();
    if surface.is_closed() || !content.empty() || !content.contact.import.is_sensitive() {
        return Err(());
    }
    std::fs::write("/native-peer-step", b"contact-expired\n").map_err(|_| ())?;
    pump_until(deadline, || Ok(surface.is_closed()))?;
    Err(())
}

pub(super) fn run(
    surface: &GtkProfileSurfaceV1,
    widgets: &Widgets,
    display: &gdk::Display,
    case: &[u8],
    deadline: Instant,
) -> Result<(), ()> {
    let cancel = case == b"native-unlock-gtk-contact-cancel";
    let send = case == b"native-unlock-gtk-contact-send";
    let expiry = case == b"native-unlock-gtk-contact-expiry";
    let loss = matches!(
        case,
        b"native-unlock-gtk-contact-source" | b"native-unlock-gtk-contact-display-stepped"
    );
    pump_until(deadline, || {
        if surface.is_closed() {
            return Err(());
        }
        Ok(std::fs::read("/prompt-release").map_err(|_| ())? == b"begin-contact\n")
    })?;
    diagnostic_phase("gtk-contact-begin")?;
    for round in ["first", "second"] {
        comparison(surface, widgets, round, deadline)?;
        if expiry {
            return expired(surface, widgets, deadline);
        }
        diagnostic_phase("gtk-contact-confirm")?;
        std::fs::write("/contact-round", round).map_err(|_| ())?;
        widgets.content.contact.confirm.emit_clicked();
        if cancel {
            // The supervisor may kill this exact child before GTK sees channel
            // closure. The native parent verifies prompt refusal and reaping.
            pump_until(deadline, || Ok(surface.is_closed()))?;
            return Err(());
        }
        diagnostic_phase("gtk-contact-outcome-wait")?;
        let mut last_outcome_state = None;
        pump_until(deadline, || {
            if surface.is_closed() {
                diagnostic_phase("gtk-contact-outcome-closed")?;
                return Err(());
            }
            let state = diagnostic_outcome_state(
                widgets.content.status.label().as_str(),
                widgets.content.contact.open.is_sensitive(),
            );
            if last_outcome_state != Some(state) {
                diagnostic_phase(state)?;
                last_outcome_state = Some(state);
            }
            Ok(state == "gtk-contact-outcome-enabled")
        })?;
        diagnostic_phase("gtk-contact-outcome-ready")?;
        let expected = if round == "first" {
            "Contact pinned after confirmation."
        } else {
            "The confirmed contact was already pinned."
        };
        if widgets.content.messages[0].label().as_str() != expected {
            diagnostic_phase(diagnostic_outcome_label(
                widgets.content.messages[0].label().as_str(),
            ))?;
            return Err(());
        }
        diagnostic_phase("gtk-contact-messages")?;
        widgets.content.contact.open.emit_clicked();
        messages(
            surface,
            widgets,
            round == "second",
            (loss || send) && round == "second",
            deadline,
        )?;
    }
    if send {
        diagnostic_phase("gtk-contact-send")?;
        return super::send_campaign::run(surface, widgets, deadline);
    }
    if loss {
        std::fs::write("/native-peer-step", b"contact-loss-ready\n").map_err(|_| ())?;
        if case == b"native-unlock-gtk-contact-display-stepped" {
            content_paint_loss(surface, &widgets.content, display, deadline)?;
            if !widgets.content.empty()
                || !widgets.content.contact.disabled()
                || widgets.content.browse.is_sensitive()
                || widgets.content.journal.is_sensitive()
                || !widgets.content.status.label().is_empty()
                || widgets.lock.is_sensitive()
                || widgets.unlock.is_sensitive()
                || widgets.refresh.is_sensitive()
                || widgets.detach.is_sensitive()
                || !widgets.selections([false; 4])
            {
                return Err(());
            }
            std::fs::write("/native-peer-step", b"contact-display-retired\n").map_err(|_| ())?;
            return Err(());
        }
        pump_until(deadline, || Ok(surface.is_closed()))?;
        return Err(());
    }
    std::fs::write("/native-peer-step", b"contact-complete\n").map_err(|_| ())?;
    pump_until(deadline, || Ok(surface.is_closed()))?;
    Err(()) // parent cancellation/cleanup, never a fabricated clean detach
}
