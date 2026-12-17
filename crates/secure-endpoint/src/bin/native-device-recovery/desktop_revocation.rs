use super::{CopyId, Window, background, button, drive, label, page, path_field, path_from};
use crate::format::ConfiguredRole;
#[cfg(feature = "native-device-recovery-quic-evidence")]
use crate::private_revocation_paths::QueueTargets;
use crate::workflow::{Result, review_revocable_devices, revoke_lost_device};
use gtk::prelude::*;
use std::{path::PathBuf, rc::Rc};
use wobbegong_secure_identity::DeviceId;
use wobbegong_secure_repository_linux::NativeRepositoryConfig;

const REVOKED: &str = "Device revoked on this account.";

pub(super) fn devices_page(ui: &Rc<Window>) -> gtk::Box {
    let page = page();
    page.append(&label(
        "Compare the device ID with the ID you recorded for the lost device.",
    ));
    let delivery = cfg!(feature = "native-device-recovery-quic-evidence")
        .then(|| path_field(ui, &page, "Private delivery path or index (optional)", None));
    let load = button(&page, "Load signed device list");
    let roster = gtk::Box::new(gtk::Orientation::Vertical, 8);
    page.append(&roster);

    let owner = Rc::downgrade(ui);
    load.connect_clicked(move |_| {
        let Some(ui) = owner.upgrade() else { return };
        let profile = ui.profile.clone();
        let role = ui.role;
        clear_rows(&roster);
        let rows = roster.clone();
        let owner = Rc::downgrade(&ui);
        let delivery = delivery.clone();
        background(
            &ui,
            move || drive(review_revocable_devices(profile, role)),
            move |ui, result| {
                ui.status.set_text(if result.devices.is_empty() {
                    "This account has no other active devices."
                } else {
                    "Verify the lost device's full ID before reviewing its revocation."
                });
                for device in result.devices {
                    let id = CopyId::add(&rows, "Copy device ID");
                    id.show("Device", device.to_bytes());
                    let review = button(&id.row, "Review revocation");
                    let name = format!("Review revocation for {}", id.label.text());
                    review.update_property(&[gtk::accessible::Property::Label(&name)]);
                    let owner = owner.clone();
                    let roster = rows.downgrade();
                    let delivery = delivery.clone();
                    review.connect_clicked(move |_| {
                        if let (Some(ui), Some(roster)) = (owner.upgrade(), roster.upgrade()) {
                            let path = match delivery
                                .as_ref()
                                .filter(|entry| !entry.text().is_empty())
                                .map(path_from)
                                .transpose()
                            {
                                Ok(path) => path,
                                Err(error) => return ui.status.set_text(error),
                            };
                            confirm(&ui, &roster, device, result.digest, path);
                        }
                    });
                }
                #[cfg(feature = "native-device-recovery-quic-evidence")]
                if let Some(delivery) = delivery {
                    for device in result.revoked {
                        add_queue_row(&owner, &rows, &delivery, device);
                    }
                }
            },
        );
    });
    page
}

fn clear_rows(roster: &gtk::Box) {
    while let Some(row) = roster.first_child() {
        roster.remove(&row);
    }
}

#[cfg(feature = "native-device-recovery-quic-evidence")]
fn add_queue_row(
    owner: &std::rc::Weak<Window>,
    roster: &gtk::Box,
    delivery: &gtk::Entry,
    device: DeviceId,
) {
    let id = CopyId::add(roster, "Copy revoked device ID");
    id.show("Revoked device", device.to_bytes());
    let queue = button(&id.row, "Queue private notices");
    let name = format!("Queue private notices for {}", id.label.text());
    queue.update_property(&[gtk::accessible::Property::Label(&name)]);
    let owner = owner.clone();
    let delivery = delivery.clone();
    queue.connect_clicked(move |_| {
        let Some(ui) = owner.upgrade() else { return };
        let path = match path_from(&delivery) {
            Ok(path) => path,
            Err(error) => return ui.status.set_text(error),
        };
        let profile = ui.profile.clone();
        let role = ui.role;
        background(
            &ui,
            move || {
                let targets = QueueTargets::read(&path)?;
                drive(targets.queue(profile, role, device)).map(|report| report.message())
            },
            |ui, message| ui.status.set_text(&message),
        );
    });
}

fn confirm(
    ui: &Rc<Window>,
    roster: &gtk::Box,
    device: DeviceId,
    digest: [u8; 32],
    delivery: Option<PathBuf>,
) {
    let dialog = gtk::Dialog::builder()
        .title("Revoke lost device")
        .default_width(460)
        .modal(true)
        .transient_for(&ui.window)
        .build();
    let content = page();
    content.append(&label(
        "Revocation permanently removes this device from the account. Contacts apply the signed update separately. Copies already on the lost device stay there.",
    ));
    CopyId::add(&content, "Copy device ID").show("Revoke device", device.to_bytes());
    if delivery.is_some() {
        content.append(&label(
            "The configured paths select which verified contact devices receive a queued notice.",
        ));
    }
    dialog.content_area().append(&content);
    dialog.add_button("Cancel", gtk::ResponseType::Cancel);
    dialog
        .add_button(
            if delivery.is_some() {
                "Revoke and queue notices"
            } else {
                "Revoke device"
            },
            gtk::ResponseType::Accept,
        )
        .add_css_class("destructive-action");
    dialog.set_default_response(gtk::ResponseType::Cancel);

    let owner = Rc::downgrade(ui);
    let roster = roster.downgrade();
    dialog.connect_response(move |dialog, response| {
        dialog.close();
        if response != gtk::ResponseType::Accept {
            return;
        }
        let (Some(ui), Some(roster)) = (owner.upgrade(), roster.upgrade()) else {
            return;
        };
        clear_rows(&roster);
        let profile = ui.profile.clone();
        let role = ui.role;
        let delivery = delivery.clone();
        background(
            &ui,
            move || drive(commit_revocation(profile, role, device, digest, delivery)),
            |ui, message| ui.status.set_text(&message),
        );
    });
    dialog.present();
}

async fn commit_revocation(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    device: DeviceId,
    digest: [u8; 32],
    delivery: Option<PathBuf>,
) -> Result<String> {
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    let targets = delivery.as_deref().map(QueueTargets::read).transpose()?;
    #[cfg(not(feature = "native-device-recovery-quic-evidence"))]
    let _ = delivery;
    revoke_lost_device(profile.clone(), role, device, Some(digest)).await?;
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    if let Some(targets) = targets {
        return Ok(match targets.queue(profile, role, device).await {
            Ok(report) => format!("{REVOKED} {}", report.message()),
            Err(error) => format!("{REVOKED} Queueing could not be confirmed. {error}"),
        });
    }
    Ok(format!(
        "{REVOKED} Contacts apply the signed update separately."
    ))
}
