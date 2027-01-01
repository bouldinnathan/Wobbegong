//! Account link preview for the authenticated desktop and mobile client.
//! A confirmed device store never activates a messaging account.
use super::{DaemonCore, DaemonError, PassphraseRequest, Result, VaultDb, VaultStatus, unix_ms};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use qrcode::{Color, QrCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use wbg_crypto::AccountId;
use wbg_overlay::SealedEnvelope;
use wbg_vault::vault::device_link::{
    LinkRequest, LinkState,
    chat::inbox::{PendingRenewal, SavedInbox},
    history::{History, PendingUpdate},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

type RouterPolicy = fn(&std::path::Path, &str) -> Result<wbg_overlay::RouteHop>;
#[cfg(feature = "android-inbox-lab")]
type LabRouter = fn(&std::path::Path) -> Result<wbg_overlay::RouteHop>;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ResumePage {
    #[default]
    Directory,
    OnlyUnread,
    OnlyLinkedReplies,
    OnlyActivity,
    OnlyQueue,
    LastChat,
    PendingUpdate,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InitialHistory {
    Single,
    Group,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum DeviceLink {
    Request {
        passphrase: String,
    },
    Resume {
        passphrase: String,
        #[serde(default)]
        include_contacts: bool,
        // A generic resume must never open messages or mark them read.
        #[serde(skip)]
        #[zeroize(skip)]
        page: ResumePage,
        // Only the private launcher or phone handler may supply this policy.
        #[serde(skip)]
        #[zeroize(skip)]
        router_policy: Option<RouterPolicy>,
    },
    Finish {
        passphrase: String,
        approval: String,
        account: String,
        #[serde(default)]
        request_copy: bool,
        #[zeroize(skip)]
        request_sync: Option<InitialHistory>,
        #[serde(default)]
        history_consent: bool,
        #[cfg(feature = "android-inbox-lab")]
        #[serde(skip)]
        #[zeroize(skip)]
        lab_router: Option<LabRouter>,
    },
    Approve {
        passphrase: String,
        request: String,
        device: String,
        account: String,
        #[serde(default)]
        name: String,
    },
    ReopenApproval {
        passphrase: String,
        device: String,
        account: String,
        expires_at: u64,
    },
    Rename {
        passphrase: String,
        device: String,
        account: String,
        expected: String,
        name: String,
    },
    Revoke {
        passphrase: String,
        device: String,
        account: String,
    },
    Notice {
        passphrase: String,
        device: String,
        account: String,
    },
    ApplyRevocation {
        passphrase: String,
        notice: String,
    },
    ReplaceWithdrawn {
        passphrase: String,
        device: String,
        account: String,
        clear_local_data: bool,
    },
    HistoryRequest {
        passphrase: String,
    },
    HistoryResume {
        passphrase: String,
    },
    HistorySharedRequest {
        passphrase: String,
        consent: bool,
    },
    HistoryCatchup {
        passphrase: String,
        contact: Option<String>,
        consent: bool,
    },
    HistoryExport {
        passphrase: String,
        device: String,
        account: String,
        request: String,
        contact: Option<String>,
        #[serde(default)]
        additional: Vec<String>,
        #[serde(default)]
        catch_up: bool,
        #[serde(default)]
        contacts_only: bool,
        #[serde(default)]
        names_only: Vec<String>,
        consent: bool,
    },
    HistoryImport {
        passphrase: String,
        sealed: String,
        consent: bool,
        #[serde(default)]
        include_inbox: bool,
    },
    HistorySearch {
        passphrase: String,
        contact: String,
        query: String,
        #[serde(default)]
        offset: u64,
    },
    HistoryShow {
        passphrase: String,
        contact: Option<String>,
        #[serde(default)]
        include_inbox: bool,
        #[serde(default)]
        offset: u64,
        #[serde(default)]
        first_unopened: bool,
        #[serde(default)]
        first_linked_reply: bool,
        #[serde(default)]
        first_activity: bool,
    },
    NameInbox {
        passphrase: String,
        account: String,
        device: String,
        contact: String,
        expires_at: u64,
        name: String,
    },
    HistoryName {
        passphrase: String,
        account: String,
        device: String,
        contact: String,
        expected: String,
        was_local: bool,
        name: String,
    },
    HistoryForget {
        passphrase: String,
        contact: String,
        consent: bool,
    },
    RosterShow {
        passphrase: String,
    },
    #[cfg(any(target_os = "linux", target_os = "android"))]
    RouterInvitation {
        account: String,
        router: String,
    },
    PendingNotices {
        account: String,
        device: String,
        after: Option<String>,
    },
    List {},
}

const HISTORY_PREFIX: &str = "WBG-HISTORY-COPY-2:";

pub(super) fn history_code(wire: &[u8]) -> String {
    format!("{HISTORY_PREFIX}{}", URL_SAFE_NO_PAD.encode(wire))
}

pub(super) fn inbox_request_qrs(code: &str) -> Option<Vec<Vec<String>>> {
    inbox_qrs(code, "INBOX-REQUEST", "INBOX")
}

pub(super) fn inbox_approval_qrs(code: &str) -> Option<Vec<Vec<String>>> {
    inbox_qrs(code, "INBOX-APPROVAL", "INBOX-APPROVAL")
}

pub(super) fn inbox_confirmation_qrs(code: &str) -> Option<Vec<Vec<String>>> {
    inbox_qrs(code, "INBOX-CONFIRMATION", "INBOX-CONFIRMATION")
}

pub(super) fn inbox_stop_qrs(code: &str) -> Option<Vec<Vec<String>>> {
    inbox_qrs(code, "INBOX-STOP", "INBOX-STOP")
}

// Requests predate the qualified frame labels. Keep their existing format.
fn inbox_qrs(code: &str, kind: &str, frames: &str) -> Option<Vec<Vec<String>>> {
    let body = code.strip_prefix("WBG-DEVICE-TEXT-1:")?;
    if !matches!(body.len(), 1366 | 5462) {
        return None;
    }
    transfer_qrs(&format!("WBG-{kind}-1:{body}"), body, frames)
}

// The camera label selects a form. It conveys no authority and never
// replaces the vault's checks on the original sealed device packet.
pub(crate) fn offline_qrs(code: &str, kind: &str) -> Option<Vec<Vec<String>>> {
    let body = code.strip_prefix("WBG-DEVICE-TEXT-1:")?;
    let label = format!("OFFLINE-{kind}");
    transfer_qrs(&format!("WBG-{label}-1:{body}"), body, &label)
}

// Limit a camera exchange to 16 frames. Preserve the original 4-part
// format so an older scanner can never mistake a larger copy for it.
// Keep the ordinary encrypted copy usable even if rendering a QR fails.
pub(super) fn history_qrs(code: &str) -> Option<Vec<Vec<String>>> {
    let body = code.strip_prefix(HISTORY_PREFIX)?;
    transfer_qrs(code, body, "HISTORY")
}

fn transfer_qrs(code: &str, body: &str, kind: &str) -> Option<Vec<Vec<String>>> {
    use sha2::{Digest, Sha256};
    match body.len() {
        1366 => Some(vec![qr(code).ok()?]),
        5462 | 21846 => {
            let version = if body.len() == 5462 { 1 } else { 2 };
            // Group frames by the complete, purpose-specific transfer code.
            // Only the vault can authenticate the underlying envelope.
            let id = hex::encode(Sha256::digest(code.as_bytes()));
            body.as_bytes()
                .chunks(1366)
                .enumerate()
                .map(|(i, part)| {
                    let text = std::str::from_utf8(part).ok()?;
                    qr(&format!("WBG-{kind}-PART-{version}:{id}:{}:{text}", i + 1)).ok()
                })
                .collect()
        }
        _ => None,
    }
}

fn invalid() -> DaemonError {
    DaemonError::InvalidInput("check the device link, account and device IDs".into())
}

pub(super) fn qr(code: &str) -> Result<Vec<String>> {
    let qr = QrCode::new(code.as_bytes()).map_err(|_| invalid())?;
    Ok((0..qr.width())
        .map(|y| {
            (0..qr.width())
                .map(|x| if qr[(x, y)] == Color::Dark { '1' } else { '0' })
                .collect()
        })
        .collect())
}

fn owner_action(rt: &super::UnlockedRuntime, action: &DeviceLink, key: &[u8; 32]) -> Result<Value> {
    match action {
        DeviceLink::HistoryExport {
            request,
            contact,
            additional,
            catch_up,
            contacts_only,
            names_only,
            consent: true,
            ..
        } => {
            if rt.roster().managed() {
                return Err(DaemonError::Forbidden(
                    "device transfer unavailable for restricted profiles".into(),
                ));
            }
            if (contact.is_none() && (!additional.is_empty() || !names_only.is_empty()))
                || (!names_only.is_empty() && (*contacts_only || *catch_up))
                || additional.len() + names_only.len()
                    >= wbg_vault::vault::device_link::history::MAX_SELECTION
            {
                return Err(invalid());
            }
            let contacts: Vec<_> = contact
                .iter()
                .chain(additional)
                .map(String::as_str)
                .collect();
            let labels: Vec<_> = names_only.iter().map(String::as_str).collect();
            for contact in contacts.iter().chain(&labels) {
                rt.authorized_dm_contact(contact)?;
            }
            let envelope = if !labels.is_empty() {
                crate::device_history::export_mixed(
                    &rt.vault,
                    &rt.identity,
                    key,
                    request,
                    &contacts,
                    &labels,
                )?
            } else if *contacts_only {
                if *catch_up || contacts.is_empty() {
                    return Err(invalid());
                }
                crate::device_history::export_contacts(
                    &rt.vault,
                    &rt.identity,
                    key,
                    request,
                    &contacts,
                )?
            } else if *catch_up {
                let [id] = contacts.as_slice() else {
                    return Err(invalid());
                };
                crate::device_history::catch_up(&rt.vault, &rt.identity, key, request, id)?
            } else {
                crate::device_history::export(&rt.vault, &rt.identity, key, request, &contacts)?
            };
            let sealed = history_code(envelope.as_wire_bytes());
            Ok(json!({"sealed": sealed, "copy_qrs": history_qrs(&sealed)}))
        }
        DeviceLink::Approve { request, name, .. } => {
            let req = LinkRequest::check(request, key, unix_ms() / 1000)?;
            let proof = rt.vault.approve_device_link_with_name(
                &rt.identity,
                &req,
                unix_ms() / 1000,
                name,
            )?;
            Ok(
                json!({"approval": proof, "account": rt.account_id_str, "qr": qr(&proof)?,
                "expires_at": req.expires_at()?}),
            )
        }
        DeviceLink::ReopenApproval { expires_at, .. } => {
            if rt.roster().managed() {
                return Err(invalid());
            }
            let proof = rt.vault.reopen_device_approval(
                &rt.identity,
                key,
                *expires_at,
                unix_ms() / 1000,
            )?;
            Ok(
                json!({"approval": proof, "account": rt.account_id_str, "qr": qr(&proof)?,
                "expires_at": expires_at}),
            )
        }
        DeviceLink::Rename { expected, name, .. } => {
            rt.vault.set_device_name(key, expected, name)?;
            Ok(json!({"renamed":true}))
        }
        DeviceLink::Revoke { .. } | DeviceLink::Notice { .. } => {
            let notice = if matches!(action, DeviceLink::Revoke { .. }) {
                rt.vault.revoke_device_link(&rt.identity, key)?
            } else {
                rt.vault.device_revocation_notice(&rt.identity, key)?
            };
            Ok(json!({"notice": notice, "device": hex::encode(key), "qr": qr(&notice)?}))
        }
        _ => Err(invalid()),
    }
}

#[cfg(feature = "android-inbox-lab")]
fn phone_confirmation(body: &[u8], lookup: LabRouter) -> Result<DeviceLink> {
    if body.len() > 24 * 1024 {
        return Err(DaemonError::PayloadTooLarge);
    }
    let mut action: DeviceLink = serde_json::from_slice(body).map_err(|_| invalid())?;
    let DeviceLink::Finish { lab_router, .. } = &mut action else {
        return Err(invalid());
    };
    *lab_router = Some(lookup);
    Ok(action)
}

impl DaemonCore {
    #[cfg(feature = "android-inbox-lab")]
    pub(crate) async fn mobile_finish_link(&self, body: &[u8]) -> Result<Value> {
        let generation = *self.vault_lock_generation.borrow();
        if self.mobile_device_text_mode().await != Some("setup") {
            return Err(invalid());
        }
        let action = phone_confirmation(body, super::network::linked_mail_router)?;
        self.device_link(action, Some(generation)).await
    }

    pub(crate) async fn device_link(
        &self,
        mut action: DeviceLink,
        paired: Option<u64>,
    ) -> Result<Value> {
        let generation = *self.vault_lock_generation.borrow();
        if paired.is_some_and(|g| g != generation) || self.config.relay_enabled {
            return Err(DaemonError::VaultLocked);
        }
        match &mut action {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            DeviceLink::RouterInvitation { account, router } => {
                // Read only. Never dial or save an address supplied by the UI.
                let phone = self.config.mobile_media_controls;
                if phone {
                    if !self.network.relay_only()
                        || self.mobile_device_text_mode().await != Some("phone_owner")
                    {
                        return Err(invalid());
                    }
                } else {
                    #[cfg(target_os = "linux")]
                    if paired.is_none()
                        || self.desktop_inbox_mode(generation).await != Some("desktop_account")
                    {
                        return Err(invalid());
                    }
                    #[cfg(not(target_os = "linux"))]
                    return Err(invalid());
                }
                let _pins = self.relay_pins.read().await;
                let dir = &self.config.data_dir;
                let hop = if phone {
                    self.network.phone_owner_router(dir, router)?
                } else {
                    #[cfg(target_os = "linux")]
                    {
                        self.network.desktop_invitation_router(dir, router)?
                    }
                    #[cfg(not(target_os = "linux"))]
                    return Err(invalid());
                };
                if self.overlay.live_relay_recommendation(&hop).await != Some(false) {
                    return Err(DaemonError::RelayKeyMismatch);
                }
                let guard = self.unlocked.lock().await;
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                if generation != *self.vault_lock_generation.borrow()
                    || rt.account_id_str != *account
                    || rt.roster().managed()
                    || *self.shutdown_tx.borrow()
                {
                    return Err(DaemonError::VaultLocked);
                }
                // Keep the address separate from account and contact transfers.
                Ok(json!({"router_qr":qr(&hop.to_peer_spec())?}))
            }
            DeviceLink::Approve {
                passphrase,
                device,
                account,
                ..
            }
            | DeviceLink::ReopenApproval {
                passphrase,
                device,
                account,
                ..
            }
            | DeviceLink::HistoryExport {
                passphrase,
                device,
                account,
                ..
            }
            | DeviceLink::Rename {
                passphrase,
                device,
                account,
                ..
            }
            | DeviceLink::Revoke {
                passphrase,
                device,
                account,
            }
            | DeviceLink::Notice {
                passphrase,
                device,
                account,
            } => {
                let mut key = [0; 32];
                hex::decode_to_slice(device.as_bytes(), &mut key).map_err(|_| invalid())?;
                let auth = PassphraseRequest {
                    passphrase: std::mem::take(passphrase),
                };
                self.check_open_passphrase(auth, Some(generation)).await?;
                let guard = self.unlocked.lock().await;
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                if generation != *self.vault_lock_generation.borrow()
                    || rt.account_id_str != *account
                {
                    return Err(DaemonError::VaultLocked);
                }
                let result = owner_action(rt, &action, &key)?;
                if matches!(action, DeviceLink::Revoke { .. }) {
                    self.outbox_notify.notify_one();
                }
                Ok(result)
            }
            DeviceLink::PendingNotices {
                account,
                device,
                after,
            } => {
                let guard = self.unlocked.lock().await;
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                if generation != *self.vault_lock_generation.borrow()
                    || rt.account_id_str != *account
                {
                    return Err(DaemonError::VaultLocked);
                }
                let mut key = [0; 32];
                hex::decode_to_slice(device.as_bytes(), &mut key).map_err(|_| invalid())?;
                let (contacts, more) =
                    rt.vault.pending_notice_recipients(&key, after.as_deref())?;
                Ok(json!({"account":account, "device":device, "contacts":contacts, "more":more}))
            }
            DeviceLink::List {} => {
                let guard = self.unlocked.lock().await;
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                if generation != *self.vault_lock_generation.borrow() {
                    return Err(DaemonError::VaultLocked);
                }
                let devices: Vec<_> = rt
                    .vault
                    .device_approvals()?
                    .into_iter()
                    .map(hex::encode)
                    .collect();
                let revoked: Vec<_> = rt
                    .vault
                    .recent_device_revocations()?
                    .into_iter()
                    .map(hex::encode)
                    .collect();
                // A status lookup failure must not hide revoked IDs or
                // prevent the owner from retrieving a signed notice.
                let pending = rt
                    .vault
                    .pending_device_notice_contacts()
                    .ok()
                    .map(|counts| {
                        counts
                            .into_iter()
                            .map(|(id, count)| (hex::encode(id), count))
                            .filter(|(id, _)| revoked.contains(id))
                            .collect::<std::collections::BTreeMap<_, _>>()
                    });
                let paused: Vec<_> = rt
                    .vault
                    .paused_device_approvals()?
                    .into_iter()
                    .map(hex::encode)
                    .collect();
                let names: std::collections::BTreeMap<_, _> = rt
                    .vault
                    .device_names()?
                    .into_iter()
                    .map(|(id, name)| (hex::encode(id), name))
                    .collect();
                // Read the expected account directly from the unlocked vault.
                // Never derive the comparison code from an enrollment proof.
                let account = &rt.account_id_str;
                let mut list = json!({
                    "devices": devices, "revoked": revoked, "paused": paused, "names": names,
                    "pending_notice_contacts": pending,
                    "account": account, "account_qr": qr(&format!("WBG-LINK-ACCOUNT-1:{account}"))?,
                });
                // A missing recovery hint must never hide the revocation controls.
                if !rt.roster().managed()
                    && let Ok(deadlines) = rt.vault.device_approval_deadlines(unix_ms() / 1000)
                    && !deadlines.is_empty()
                {
                    list["approval_deadlines"] = json!(
                        deadlines
                            .into_iter()
                            .map(|(id, until)| (hex::encode(id), until))
                            .collect::<std::collections::BTreeMap<_, _>>()
                    );
                }
                Ok(list)
            }
            _ => {
                // Hold this through SQLCipher setup even if the HTTP client disconnects.
                let transition = Arc::clone(&self.account_transition)
                    .try_lock_owned()
                    .map_err(|_| DaemonError::LocalRequestBusy)?;
                if *self.shutdown_tx.borrow()
                    || self.unlocked.lock().await.is_some()
                    || self.vault_status() != VaultStatus::Missing
                    || generation != *self.vault_lock_generation.borrow()
                {
                    return Err(DaemonError::VaultAlreadyExists);
                }
                let dir = self.config.data_dir.join("device-link");
                tokio::task::spawn_blocking(move || {
                    let _lease = transition;
                    target(&dir, &action)
                })
                .await
                .map_err(|_| DaemonError::Io)?
            }
        }
    }
}

fn roster_json(view: &wbg_vault::vault::device_link::roster::DeviceRoster) -> Value {
    let approved: Vec<_> = view.approved.iter().map(hex::encode).collect();
    json!({"revision":view.revision, "primary":hex::encode(view.primary), "approved":approved})
}

// Report only the requested chats. Zero clears a reminder after its
// page was displayed or a signed history update removed the reply.
pub(super) fn reply_reminders<'a>(
    db: &VaultDb,
    value: &mut Value,
    contacts: impl Iterator<Item = &'a str>,
) {
    if let Ok(counts) = db.linked_unseen_reply_counts() {
        let selected: std::collections::BTreeMap<_, _> = contacts
            .map(|id| (id, counts.get(id).copied().unwrap_or_default()))
            .collect();
        value["unseen_replies"] = json!(selected);
    }
}

fn saved_chat_details(
    db: &VaultDb,
    contact: &str,
    include_inbox: bool,
    imported: &[History],
    value: &mut Value,
) -> Result<()> {
    value["contacts"] = json!(db.linked_contacts()?);
    value["history_shared"] = json!(db.history_sync_configured(contact)?);
    if include_inbox {
        reply_reminders(
            db,
            value,
            std::iter::once(contact).chain(imported.iter().map(|c| c.contact.as_str())),
        );
        if let Ok(counts) = db.linked_unopened_counts() {
            value["unopened"] = json!(counts.get(contact).copied().unwrap_or_default());
            // Only the first page was opened. Report zeroes too, since a
            // newer snapshot may remove a previously unread text. Never
            // include contacts that only had their names updated.
            if !imported.is_empty() {
                let refreshed: std::collections::BTreeMap<_, _> = imported
                    .iter()
                    .map(|chat| {
                        let id = chat.contact.as_str();
                        (id, counts.get(id).copied().unwrap_or_default())
                    })
                    .collect();
                value["refreshed_unopened"] = json!(refreshed);
            }
        }
        // Failure to read optional inbox metadata must neither suggest new
        // access nor prevent the user from reading a saved conversation.
        let now = unix_ms() / 1000;
        if let Ok(expired) = db.expired_inbox_replies(now) {
            value["expired_replies"] = json!(expired);
        }
        value["inbox"] = match db.saved_inbox(contact, now) {
            Ok(status) => json!(status),
            Err(_) => json!({"state":"unavailable"}),
        };
    }
    Ok(())
}

fn prepared_request(db: &VaultDb, code: String, now: u64) -> Result<Value> {
    let mut result = json!({"request":code, "qr":qr(&code)?});
    if let Ok(pending) = db.pending_linked_update(now)
        && pending.code == code
    {
        result["expires_at"] = json!(pending.expires_at);
    }
    Ok(result)
}

fn recent_copy_request(db: &VaultDb) -> Result<Value> {
    let now = unix_ms() / 1000;
    prepared_request(db, db.request_linked_history(now)?, now)
}

fn initial_history_request(db: &VaultDb, scope: InitialHistory) -> Result<Value> {
    let now = unix_ms() / 1000;
    let code = match scope {
        InitialHistory::Single => db.request_linked_catchup(None, now)?,
        InitialHistory::Group => db.request_shared_histories(now)?,
    };
    prepared_request(db, code, now)
}

fn reopened_update(pending: PendingUpdate) -> Result<Value> {
    Ok(json!({
        "request": pending.code, "qr": qr(&pending.code)?,
        "contact": pending.contact, "expires_at": pending.expires_at
    }))
}

fn target_history(db: &VaultDb, action: &DeviceLink) -> Result<Value> {
    match action {
        DeviceLink::HistoryRequest { .. } => recent_copy_request(db),
        DeviceLink::HistoryResume { .. } => {
            reopened_update(db.pending_linked_update(unix_ms() / 1000)?)
        }
        DeviceLink::HistorySharedRequest { consent: true, .. } => {
            initial_history_request(db, InitialHistory::Group)
        }
        DeviceLink::HistoryCatchup {
            contact: None,
            consent: true,
            ..
        } => initial_history_request(db, InitialHistory::Single),
        DeviceLink::HistoryCatchup {
            contact: Some(contact),
            consent: true,
            ..
        } => {
            let now = unix_ms() / 1000;
            prepared_request(db, db.request_linked_catchup(Some(contact), now)?, now)
        }
        DeviceLink::HistorySearch {
            contact,
            query,
            offset,
            ..
        } => {
            let page = db.search_linked_history(contact, query, *offset)?;
            Ok(json!({
                "matches":page.history, "offset":page.offset,
                "other_device_positions":page.other_device_positions
            }))
        }
        DeviceLink::HistoryShow {
            contact,
            offset,
            first_unopened,
            first_linked_reply,
            first_activity,
            include_inbox,
            ..
        } => {
            let choices = [*first_unopened, *first_linked_reply, *first_activity]
                .into_iter()
                .filter(|choice| *choice)
                .count();
            let jump = choices != 0;
            if jump && (!*include_inbox || *offset != 0 || contact.is_none() || choices != 1) {
                return Err(invalid());
            }
            let page = if *first_activity {
                // The user already picked this chat. Check both kinds of
                // reminder in the same transaction, scoped to that selection.
                let id = contact.as_deref().ok_or_else(invalid)?;
                db.open_only_activity_in(id, &[id])?
            } else if *first_linked_reply {
                db.open_linked_reply_page(contact.as_deref().ok_or_else(invalid)?)?
            } else {
                db.open_saved_page(contact.as_deref(), (!*first_unopened).then_some(*offset))?
            };
            let history = page.history;
            let mut value = json!({"history":history});
            if jump {
                value["offset"] = json!(page.offset);
            }
            if *first_linked_reply || (*first_activity && page.first_linked_reply.is_some()) {
                value["linked_reply_position"] = json!(page.first_linked_reply);
            }
            if *include_inbox && !page.new_positions.is_empty() {
                value["new_positions"] = json!(page.new_positions);
            }
            if *include_inbox && !page.other_device_positions.is_empty() {
                value["other_device_positions"] = json!(page.other_device_positions);
            }
            saved_chat_details(db, &history.contact, *include_inbox, &[], &mut value)?;
            Ok(value)
        }
        DeviceLink::NameInbox {
            account,
            device,
            contact,
            expires_at,
            name,
            ..
        } => {
            db.name_linked_inbox(
                account,
                device,
                contact,
                *expires_at,
                name,
                unix_ms() / 1000,
            )?;
            Ok(json!({"contacts":db.linked_contacts()?}))
        }
        DeviceLink::HistoryName {
            account,
            device,
            contact,
            expected,
            was_local,
            name,
            ..
        } => {
            db.name_linked_contact(account, device, contact, expected, *was_local, name)?;
            Ok(json!({"contacts":db.linked_contacts()?}))
        }
        DeviceLink::HistoryForget {
            contact,
            consent: true,
            ..
        } => {
            db.forget_linked_history(contact)?;
            Ok(json!({"forgotten":true,"contacts":db.linked_contacts()?}))
        }
        DeviceLink::RosterShow { .. } => {
            let roster = db.linked_device_roster()?.ok_or_else(invalid)?;
            Ok(json!({"roster":roster_json(&roster)}))
        }
        DeviceLink::HistoryImport {
            sealed,
            consent: true,
            include_inbox,
            ..
        } => {
            let encoded = sealed.strip_prefix(HISTORY_PREFIX).ok_or_else(invalid)?;
            let wire = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| invalid())?;
            let envelope = SealedEnvelope::from_wire_bytes(wire).map_err(|_| invalid())?;
            let before = include_inbox
                .then(|| db.linked_device_list_version())
                .transpose()?;
            let displayed = crate::device_history::import_for_display(db, &envelope)?;
            let update = displayed.update;
            let mut value = json!({"roster":roster_json(&update.roster),"history":update.histories.first(),
                "refreshed":update.histories.len()});
            if let Some(before) = before
                && db
                    .linked_device_list_version()
                    .is_ok_and(|now| now != before)
            {
                value["device_list_changed"] = json!(true);
            }
            if *include_inbox && !displayed.new_positions.is_empty() {
                value["new_positions"] = json!(displayed.new_positions);
            }
            if *include_inbox && !displayed.other_device_positions.is_empty() {
                value["other_device_positions"] = json!(displayed.other_device_positions);
            }
            if update.contacts_only != 0 {
                value["contacts_only"] = json!(update.contacts_only);
            }
            if update.kept_names != 0 {
                value["kept_names"] = json!(update.kept_names);
            }
            if update.histories.is_empty() && (update.contacts_only != 0 || update.kept_names != 0)
            {
                value["contacts"] = json!(db.linked_contacts()?);
                if *include_inbox && !update.copied_contacts.is_empty() {
                    // A directory may contain older contacts with identical names.
                    // Only offer IDs from this transfer, never inferred matches.
                    let now = unix_ms() / 1000;
                    let eligible: Vec<_> = update
                        .copied_contacts
                        .iter()
                        .filter(|id| {
                            matches!(db.saved_inbox(id, now), Ok(SavedInbox::Unconfigured))
                                && matches!(db.history_sync_configured(id), Ok(false))
                        })
                        .collect();
                    if update.contacts_only > 1 && !eligible.is_empty() {
                        value["setup_contacts"] = json!(eligible);
                    } else if let [contact] = eligible.as_slice() {
                        value["copied_contact"] = json!(contact);
                        value["inbox"] = json!(SavedInbox::Unconfigured);
                    }
                }
            } else if let Some(first) = update.histories.first() {
                saved_chat_details(
                    db,
                    &first.contact,
                    *include_inbox,
                    &update.histories,
                    &mut value,
                )?;
                if *include_inbox && update.histories.len() > 1 {
                    // Keep this shortcut scoped to the transfer, even when
                    // older subscriptions use the same router.
                    let mut groups = db.shared_history_groups().unwrap_or_default();
                    for ids in &mut groups {
                        ids.retain(|id| update.histories.iter().any(|chat| chat.contact == *id));
                    }
                    groups.retain(|ids| ids.len() > 1);
                    if !groups.is_empty() {
                        value["setup_groups"] = json!(groups);
                    }
                }
            }
            Ok(value)
        }
        _ => Err(invalid()),
    }
}

// Only the private launchers can opt in. Failure to open a page must
// leave the directory available for manual selection.
fn resume_texts(db: &VaultDb, at: u64, requested: ResumePage, directory: &mut Value) {
    let Ok(mut counts) = db.linked_unopened_counts() else {
        if requested != ResumePage::Directory {
            directory["read_unavailable"] = json!(true);
        }
        return;
    };
    let opened = match requested {
        ResumePage::OnlyUnread if counts.len() == 1 => {
            counts.keys().next().map(|id| db.open_only_unread_chat(id))
        }
        ResumePage::OnlyActivity => match db.linked_unseen_reply_counts() {
            Ok(replies) => {
                let mut contacts = counts.keys().chain(replies.keys());
                contacts.next().and_then(|id| {
                    contacts
                        .all(|other| other == id)
                        .then(|| db.open_only_activity_chat(id))
                })
            }
            Err(_) => {
                directory["read_unavailable"] = json!(true);
                None
            }
        },
        ResumePage::OnlyLinkedReplies => match db.linked_unseen_reply_counts() {
            Ok(replies) if replies.len() == 1 => replies
                .keys()
                .next()
                .map(|id| db.open_only_linked_reply_chat(id)),
            Ok(_) => None,
            Err(_) => {
                directory["read_unavailable"] = json!(true);
                None
            }
        },
        ResumePage::LastChat => Some(db.open_last_saved_chat()),
        _ => None,
    };
    if let Some(result) = opened {
        match result {
            Ok(page) => {
                let contact = &page.history.contact;
                if let Some(count) = counts.get_mut(contact) {
                    *count = count.saturating_sub(page.new_positions.len() as i64);
                }
                let shared = db.history_sync_configured(contact).unwrap_or(false);
                let inbox = db
                    .saved_inbox(contact, at)
                    .map(|v| json!(v))
                    .unwrap_or_else(|_| json!({"state":"unavailable"}));
                directory["opened"] = json!({
                    "history":page.history, "offset":page.offset,
                    "new_positions":page.new_positions,
                    "history_shared":shared, "inbox":inbox
                });
                if !page.other_device_positions.is_empty() {
                    directory["opened"]["other_device_positions"] =
                        json!(page.other_device_positions);
                }
                if requested == ResumePage::OnlyLinkedReplies
                    || (requested == ResumePage::OnlyActivity && page.first_linked_reply.is_some())
                {
                    directory["opened"]["linked_reply_position"] = json!(page.first_linked_reply);
                }
            }
            Err(_) => directory["read_unavailable"] = json!(true),
        }
        counts.retain(|_, remaining| *remaining > 0);
    }
    // An empty map overrides the earlier background copy count in the UI.
    if !counts.is_empty() || requested != ResumePage::Directory {
        directory["unopened_chats"] = json!(counts);
    }
}

#[cfg(feature = "android-inbox-lab")]
pub(super) fn lab_background_inboxes<'a>(
    inboxes: &'a wbg_vault::vault::device_link::chat::inbox::InboxDirectory,
    renewals: &[PendingRenewal],
    pin: &[u8; 32],
) -> Vec<&'a str> {
    // Only suggest a receive-only review. A queued draft is safe to leave
    // here. Neither a matching address nor a history grant proves the pin.
    inboxes
        .access
        .iter()
        .filter(|entry| {
            entry.established
                && !entry.needs_reapproval
                && !renewals.iter().any(|item| item.contact == entry.contact)
                && inboxes.matching_inbox_until(&entry.contact, pin) == Some(entry.expires_at)
        })
        .map(|entry| entry.contact.as_str())
        .collect()
}

#[cfg(feature = "android-inbox-lab")]
fn report_sealed_mail(
    directory: &mut Value,
    report: super::mobile_mail::linked::Replay,
    private_router: Option<&wbg_overlay::RouteHop>,
) {
    if let Some(router) = private_router {
        directory["lab_router"] = json!(router.to_peer_spec());
    }
    let incoming = !report.received.is_empty();
    let replies = private_router.is_some() && !report.linked_replies.is_empty();
    if incoming {
        directory["sealed_copy"] = json!("received");
        if private_router.is_some() {
            directory["sealed_chats"] = json!(report.received);
        }
    }
    if replies {
        directory["sealed_linked_replies"] = json!(report.linked_replies);
    }
    if report.unavailable {
        if incoming || replies {
            directory["sealed_copy_incomplete"] = json!(true);
        } else {
            directory["sealed_copy"] = json!("unavailable");
        }
    }
}

fn target(dir: &std::path::Path, action: &DeviceLink) -> Result<Value> {
    let now = || unix_ms() / 1000;
    let mut first_copy = None;
    let mut previous_device = None;
    let state = match action {
        DeviceLink::Request { passphrase } => {
            if passphrase.trim().chars().count() < 8 || passphrase.len() > 4096 {
                return Err(invalid());
            }
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(dir).map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => DaemonError::VaultAlreadyExists,
                _ => DaemonError::Io,
            })?;
            VaultDb::new_device_link(dir, passphrase.as_bytes(), now())?
        }
        DeviceLink::Resume { passphrase, .. }
        | DeviceLink::HistoryRequest { passphrase }
        | DeviceLink::HistoryResume { passphrase }
        | DeviceLink::HistorySharedRequest { passphrase, .. }
        | DeviceLink::HistoryCatchup { passphrase, .. }
        | DeviceLink::HistoryImport { passphrase, .. }
        | DeviceLink::HistorySearch { passphrase, .. }
        | DeviceLink::HistoryShow { passphrase, .. }
        | DeviceLink::NameInbox { passphrase, .. }
        | DeviceLink::HistoryName { passphrase, .. }
        | DeviceLink::HistoryForget { passphrase, .. }
        | DeviceLink::RosterShow { passphrase }
        | DeviceLink::Finish { passphrase, .. }
        | DeviceLink::ReplaceWithdrawn { passphrase, .. }
        | DeviceLink::ApplyRevocation { passphrase, .. } => {
            if !std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) {
                return Err(DaemonError::VaultNotInitialized);
            }
            let db = VaultDb::open_existing(dir, passphrase.as_bytes())?;
            if let DeviceLink::Finish {
                approval,
                account,
                request_copy,
                request_sync,
                history_consent,
                ..
            } = action
            {
                // Reject conflicting selections before committing the link.
                if request_sync.is_some() != *history_consent || (*request_copy && *history_consent)
                {
                    return Err(invalid());
                }
                let id = AccountId::from_wbg0_string(account).map_err(|_| invalid())?;
                db.finish_device_link(approval, id, now())?;
                // Confirmation is committed. A failed optional request can be
                // retried independently and must not prompt another approval.
                if *request_copy {
                    first_copy = recent_copy_request(&db).ok();
                } else if let Some(scope) = request_sync {
                    first_copy = initial_history_request(&db, *scope).ok();
                }
                db.device_link_state(now())?
            } else if let DeviceLink::ApplyRevocation { notice, .. } = action {
                db.apply_device_revocation(notice)?;
                db.device_link_state(now())?
            } else if let DeviceLink::ReplaceWithdrawn {
                device,
                account,
                clear_local_data,
                ..
            } = action
            {
                if !*clear_local_data {
                    return Err(invalid());
                }
                let mut key = [0; 32];
                hex::decode_to_slice(device.as_bytes(), &mut key).map_err(|_| invalid())?;
                let account = AccountId::from_wbg0_string(account).map_err(|_| invalid())?;
                db.replace_withdrawn_link(&key, account, now())?
            } else if let DeviceLink::Resume {
                include_contacts,
                router_policy,
                page,
                ..
            } = action
            {
                let state = if *page != ResumePage::Directory {
                    db.device_link_state(now())?
                } else {
                    let (state, replaced) = db.resume_device_link_with_previous_id(now())?;
                    previous_device = replaced;
                    state
                };
                if *include_contacts && let LinkState::Linked { device, account } = &state {
                    #[cfg(feature = "android-inbox-lab")]
                    let copies = dir.parent().and_then(|root| {
                        let router = super::network::linked_mail_router(root).ok()?;
                        // A bad snapshot or storage failure must not prevent reopening.
                        let report = super::mobile_mail::replay(root, &db, &router);
                        Some((router, report))
                    });
                    let at = now();
                    let inboxes = db.linked_inbox_directory(at)?;
                    let renewals = db.pending_inbox_renewals(at)?;
                    let mut directory = json!({
                        "device":hex::encode(device), "account":account.to_wbg0_string(),
                        "contacts":db.linked_contacts()?,
                        "inboxes":inboxes.access.iter().map(|item| &item.contact).collect::<Vec<_>>(),
                        "inbox_access":inboxes.access,
                        "renewals":renewals,
                        "pending_replies":inboxes.pending_replies,
                        "expired_replies":db.expired_inbox_replies(at)?
                    });
                    // Ordinary sign-in reveals only the deadline. Reuse the
                    // same verified request without extending or replacing it.
                    if let Ok(pending) = db.pending_linked_update(at) {
                        directory["pending_update_expires_at"] = json!(pending.expires_at);
                        if router_policy.is_some() && *page == ResumePage::PendingUpdate {
                            directory["pending_update"] = reopened_update(pending)?;
                        }
                    }
                    if !inboxes.closed.is_empty() {
                        directory["closed_inboxes"] = json!(inboxes.closed);
                    }
                    #[cfg(feature = "android-inbox-lab")]
                    if let Some((router, report)) = copies {
                        // Only private resume sets a policy. Reuse the lab pin
                        // checked for replay, never a contact-supplied address.
                        report_sealed_mail(&mut directory, report, router_policy.map(|_| &router));
                        if router_policy.is_some() {
                            let ready = lab_background_inboxes(&inboxes, &renewals, &router.hop_pk);
                            if !ready.is_empty() {
                                directory["lab_background_inboxes"] = json!(ready);
                            }
                            let reviews = inboxes.copy_reviews(&router.hop_pk);
                            if !reviews.is_empty() {
                                directory["copy_reviews"] = json!(reviews);
                            }
                        }
                    }
                    if let (Some(policy), Some(root)) = (router_policy, dir.parent()) {
                        // Show the comparison ID on the unlocked linked device,
                        // independently of either the request or the approval.
                        if let Ok(rows) = qr(&format!("WBG-LINK-DEVICE-1:{}", hex::encode(device)))
                        {
                            directory["device_qr"] = json!(rows);
                        }
                        resume_texts(&db, at, *page, &mut directory);
                        // Only the private launcher may opt in. Count every
                        // pending chat, including those paused for renewal.
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        if *page == ResumePage::OnlyQueue
                            && let [pending] = inboxes.pending_replies.as_slice()
                            && !renewals.iter().any(|item| item.contact == pending.contact)
                            && let Some(view) = super::device_text::resume_queue(&db, pending, at)
                        {
                            directory["reviewed_queue"] = view;
                        }
                        if let Ok(counts) = db.linked_unseen_reply_counts() {
                            directory["unseen_replies"] = json!(counts);
                        }
                        if !inboxes.setup_checks.is_empty() {
                            directory["setup_checks"] = json!(inboxes.setup_checks);
                        }
                        let groups = inboxes.receive_groups(&renewals);
                        if !groups.is_empty() {
                            directory["receive_groups"] = json!(groups);
                        }
                        let sources = inboxes.setup_receive_sources(&renewals);
                        if !sources.is_empty() {
                            directory["setup_receive_sources"] = json!(sources);
                        }
                        let confirmations = PendingRenewal::confirmation_groups(&renewals);
                        if !confirmations.is_empty() {
                            directory["confirmation_groups"] = json!(confirmations);
                        }
                        if let Ok(groups) = db.shared_history_groups()
                            && !groups.is_empty()
                        {
                            directory["setup_groups"] = json!(groups);
                            if let Ok(ready) = db.shared_renewal_groups(&inboxes, &renewals)
                                && !ready.is_empty()
                            {
                                directory["renewal_groups"] = json!(ready);
                            }
                        }
                        // Missing or disallowed hints must never block offline reading.
                        let routers: Vec<_> = db
                            .inbox_routers(at)
                            .unwrap_or_default()
                            .into_iter()
                            .filter_map(|hint| {
                                let spec = wbg_overlay::RouteHop::new(
                                    hint.address.to_string(),
                                    hint.relay,
                                )
                                .to_peer_spec();
                                policy(root, &spec).ok()?;
                                Some((hint, spec))
                            })
                            .collect();
                        let sources = inboxes
                            .setup_router_sources(routers.iter().map(|(hint, _)| hint), &renewals);
                        if !sources.is_empty() {
                            directory["setup_router_sources"] = json!(sources);
                        }
                        directory["inbox_routers"] = json!(routers.iter().map(|(hint, spec)| {
                            json!({"contact":hint.contact,"router":spec,"expires_at":hint.expires_at,
                                "shared_route":hint.shared_route})
                        }).collect::<Vec<_>>());
                        let histories: Vec<_> = db
                            .history_routers()
                            .unwrap_or_default()
                            .into_iter()
                            .filter_map(|hint| {
                                let spec = wbg_overlay::RouteHop::new(
                                    hint.address.to_string(),
                                    hint.relay,
                                )
                                .to_peer_spec();
                                policy(root, &spec).ok()?;
                                let mut saved = json!({"contact":hint.contact,"router":spec});
                                if !renewals.iter().any(|item| item.contact == hint.contact)
                                    && let Some(until) =
                                        inboxes.matching_inbox_until(&hint.contact, &hint.relay)
                                {
                                    saved["inbox_until"] = json!(until);
                                }
                                if let Some(until) = hint.confirmation_until
                                    && renewals.iter().any(|item| {
                                        item.contact == hint.contact
                                            && item.expires_at == until
                                            && item
                                                .setup
                                                .as_ref()
                                                .is_some_and(|s| !s.needs_reapproval)
                                    })
                                {
                                    saved["confirmation_until"] = json!(until);
                                }
                                Some(saved)
                            })
                            .collect();
                        directory["history_routers"] = json!(histories);
                    }
                    return Ok(directory);
                }
                state
            } else {
                return target_history(&db, action);
            }
        }
        _ => return Err(invalid()),
    };
    match state {
        LinkState::Pending { device, code } => {
            let expires_at = LinkRequest::check(&code, &device, now())?.expires_at()?;
            let device = hex::encode(device);
            let mut pending = json!({
                "device": device, "device_qr": qr(&format!("WBG-LINK-DEVICE-1:{device}"))?,
                "request": code, "qr": qr(&code)?, "expires_at":expires_at, "renewed":previous_device.is_some()
            });
            if let Some(old) = previous_device {
                pending["previous_device"] = json!(hex::encode(old));
            }
            Ok(pending)
        }
        LinkState::Linked { device, account } => {
            let mut result = json!({
                "device": hex::encode(device), "account": account.to_wbg0_string()
            });
            if let Some(request) = first_copy {
                result["first_copy"] = request;
            }
            // A failed or disallowed lookup must not undo a confirmed link.
            // Never look up the pin for a pending, revoked or generic request.
            #[cfg(feature = "android-inbox-lab")]
            if let DeviceLink::Finish {
                lab_router: Some(lookup),
                ..
            } = action
                && let Some(root) = dir.parent()
                && let Ok(router) = lookup(root)
            {
                result["lab_router"] = json!(router.to_peer_spec());
            }
            Ok(result)
        }
        LinkState::Revoked {
            device,
            account,
            cleanup_available,
        } => {
            let mut result = json!({
                "device": hex::encode(device), "account": account.to_wbg0_string(), "revoked": true
            });
            if cleanup_available {
                result["cleanup_available"] = json!(true);
            }
            Ok(result)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wbg_crypto::IdentityKeyPair;
    use wbg_vault::LocalAccountRecord;

    #[cfg(feature = "android-inbox-lab")]
    #[test]
    fn sealed_mail_keeps_outgoing_copies_separate_and_private() {
        let report = || super::super::mobile_mail::linked::Replay {
            received: [("first".into(), 2)].into(),
            linked_replies: [("second".into(), 1)].into(),
            unavailable: true,
        };
        let mut public = json!({});
        report_sealed_mail(&mut public, report(), None);
        assert_eq!(
            public,
            json!({"sealed_copy":"received","sealed_copy_incomplete":true})
        );
        let mut private = json!({});
        let router = wbg_overlay::RouteHop::new("192.168.1.2:4567", [9; 32]);
        report_sealed_mail(&mut private, report(), Some(&router));
        assert_eq!(private["lab_router"], router.to_peer_spec());
        assert_eq!(private["sealed_chats"], json!({"first":2}));
        assert_eq!(private["sealed_linked_replies"], json!({"second":1}));
        let mut only = report();
        only.received.clear();
        let mut directory = json!({});
        report_sealed_mail(&mut directory, only, Some(&router));
        assert_eq!(
            directory,
            json!({"lab_router":router.to_peer_spec(),
                "sealed_linked_replies":{"second":1},"sealed_copy_incomplete":true})
        );
    }

    #[test]
    fn encrypted_copy_qrs_fit_only_small_envelopes() {
        use sha2::{Digest, Sha256};
        let code = history_code(&[7; 1024]);
        assert_eq!(history_qrs(&code).unwrap(), [qr(&code).unwrap()]);
        for (size, count, version) in [(4096, 4, 1), (16384, 16, 2)] {
            let code = history_code(&vec![19; size]);
            let frames = history_qrs(&code).unwrap();
            assert_eq!(frames.len(), count);
            let id = hex::encode(Sha256::digest(code.as_bytes()));
            let body = code.strip_prefix(HISTORY_PREFIX).unwrap();
            for (i, rows) in frames.iter().enumerate() {
                let part = &body[1366 * i..body.len().min(1366 * (i + 1))];
                let expected = format!("WBG-HISTORY-PART-{version}:{id}:{}:{part}", i + 1);
                assert_eq!(*rows, qr(&expected).unwrap());
            }
        }
        assert!(history_qrs(&history_code(&[5; 65536])).is_none());
        assert!(history_qrs("WBG-REQUEST-1:invalid").is_none());
    }

    #[test]
    fn inbox_qrs_separate_requests_from_history_and_preserve_the_envelope() {
        use sha2::{Digest, Sha256};
        let body = URL_SAFE_NO_PAD.encode([19; 4096]);
        let code = format!("WBG-DEVICE-TEXT-1:{body}");
        let frames = inbox_request_qrs(&code).unwrap();
        let id = hex::encode(Sha256::digest(format!("WBG-INBOX-REQUEST-1:{body}")));
        assert_eq!(frames.len(), 4);
        for (i, rows) in frames.iter().enumerate() {
            let part = &body[1366 * i..body.len().min(1366 * (i + 1))];
            let expected = format!("WBG-INBOX-PART-1:{id}:{}:{part}", i + 1);
            assert_eq!(*rows, qr(&expected).unwrap());
        }
        assert!(history_qrs(&code).is_none());
        assert!(inbox_request_qrs(&history_code(&[19; 4096])).is_none());
        assert!(inbox_request_qrs(&format!("{code}A")).is_none());
        let approval = inbox_approval_qrs(&code).unwrap();
        let id = hex::encode(Sha256::digest(format!("WBG-INBOX-APPROVAL-1:{body}")));
        assert_eq!(approval.len(), 4);
        for (i, rows) in approval.iter().enumerate() {
            let part = &body[1366 * i..body.len().min(1366 * (i + 1))];
            let expected = format!("WBG-INBOX-APPROVAL-PART-1:{id}:{}:{part}", i + 1);
            assert_eq!(*rows, qr(&expected).unwrap());
        }
        assert!(inbox_approval_qrs(&history_code(&[19; 4096])).is_none());
        assert!(inbox_approval_qrs(&format!("{code}A")).is_none());
        let confirmation = inbox_confirmation_qrs(&code).unwrap();
        let id = hex::encode(Sha256::digest(format!("WBG-INBOX-CONFIRMATION-1:{body}")));
        assert_eq!(confirmation.len(), 4);
        for (i, rows) in confirmation.iter().enumerate() {
            let part = &body[1366 * i..body.len().min(1366 * (i + 1))];
            let expected = format!("WBG-INBOX-CONFIRMATION-PART-1:{id}:{}:{part}", i + 1);
            assert_eq!(*rows, qr(&expected).unwrap());
        }
        assert!(inbox_confirmation_qrs(&history_code(&[19; 4096])).is_none());
    }

    #[test]
    fn copied_contacts_offer_only_unconfigured_inboxes_from_this_import() {
        use crate::device_chat::Envelopes;
        use crate::device_history::{export_contacts, tests::*};
        use wbg_vault::vault::device_link::chat::{Action, Endpoint, InboxDuration};
        let (owner, source) = personal_vault();
        let chat = || conversation_with(&source, &owner, &IdentityKeyPair::generate().unwrap());
        let (old, first, second) = (chat(), chat(), chat());
        let root = tempfile::tempdir().unwrap();
        let (phone, device) = linked(&source, &owner, root.path());
        let now = unix_ms() / 1000;
        let import = |ids: &[&str], include| {
            let request = phone.request_linked_history(now).unwrap();
            let wire = export_contacts(&source, &owner, &device, &request, ids).unwrap();
            let action = serde_json::from_value(json!({
                "action":"history_import","passphrase":"fixture","consent":true,
                "include_inbox":include,"sealed":history_code(wire.as_wire_bytes())
            }))
            .unwrap();
            target_history(&phone, &action).unwrap()
        };
        assert!(
            import(&[&old, &first], false)
                .get("setup_contacts")
                .is_none()
        );
        let batch = import(&[&second, &first], true);
        assert_eq!(batch["setup_contacts"], json!([second, first]));
        assert_eq!(batch["contacts"].as_array().unwrap().len(), 3);
        assert!(batch["history"].is_null() && batch.get("copied_contact").is_none());
        assert!(phone.linked_inbox_contacts(now).unwrap().is_empty());
        phone
            .device_text(
                Endpoint::Linked,
                wbg_crypto::AccountId::from_wbg0_string(&first).unwrap(),
                Action::RequestInbox([8; 32], InboxDuration::Preview),
                now,
                &Envelopes,
            )
            .unwrap();
        let pending = import(&[&first, &second], true);
        assert_eq!(pending["setup_contacts"], json!([second]));
        assert!(pending.get("copied_contact").is_none());
        assert_eq!(phone.linked_inbox_contacts(now).unwrap(), [first]);
    }

    #[test]
    fn single_contact_offers_inbox_setup_without_granting_access() {
        use crate::device_history::{export_contacts, tests::*};
        let (owner, source) = personal_vault();
        let contact = conversation_with(&source, &owner, &IdentityKeyPair::generate().unwrap());
        let root = tempfile::tempdir().unwrap();
        let (phone, device) = linked(&source, &owner, root.path());
        let now = unix_ms() / 1000;
        for include in [false, true] {
            let request = phone.request_linked_history(now).unwrap();
            let wire = export_contacts(&source, &owner, &device, &request, &[&contact]).unwrap();
            let action = serde_json::from_value(json!({
                "action":"history_import","passphrase":"fixture","consent":true,
                "include_inbox":include,"sealed":history_code(wire.as_wire_bytes())
            }))
            .unwrap();
            let result = target_history(&phone, &action).unwrap();
            assert_eq!(result["contacts_only"], 1);
            assert!(result["history"].is_null());
            assert_eq!(
                result.get("copied_contact"),
                include.then(|| json!(contact)).as_ref()
            );
            assert_eq!(result.get("inbox").is_some(), include);
            if include {
                assert_eq!(result["inbox"]["state"], "unconfigured");
            }
            assert!(target_history(&phone, &action).is_err());
        }
        assert!(phone.linked_inbox_contacts(now).unwrap().is_empty());
        assert!(!phone.history_sync_configured(&contact).unwrap());
        assert!(
            phone
                .linked_history_for(Some(&contact))
                .unwrap()
                .messages
                .is_empty()
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn phone_router_invitation_requires_the_saved_live_pin_and_owner() {
        use crate::{CreateAccountRequest, DaemonConfig, DaemonHandle, types::RelayPinRequest};
        let root = tempfile::tempdir().unwrap();
        let mut relay_config = DaemonConfig::new(root.path().join("relay"));
        relay_config.automatic_relay_discovery = false;
        relay_config.relay_enabled = true;
        let relay = DaemonHandle::spawn(relay_config).await.unwrap();
        let spec = relay.peer_spec();
        let mut config = DaemonConfig::new(root.path());
        config.automatic_relay_discovery = false;
        config.mobile_media_controls = true;
        let settings = root
            .path()
            .join(crate::config::NETWORK_PREFERENCES_FILENAME);
        crate::config::write_atomic_0600(&settings, br#"{"mode":"relay_only","strict":false}"#)
            .unwrap();
        crate::config::save_connected_relay(root.path(), &spec).unwrap();
        let phone = DaemonHandle::spawn(config).await.unwrap();
        phone.overlay().connect_relay(&spec).await.unwrap();
        let active = phone
            .core
            .create_account(CreateAccountRequest {
                alias: "Owner".into(),
                passphrase: "disposable phone fixture".into(),
                home_domain: None,
            })
            .await
            .unwrap();
        let account = active.account.account_id;
        let show = |owner: &str, router: &str| {
            phone.core.device_link(
                DeviceLink::RouterInvitation {
                    account: owner.into(),
                    router: router.into(),
                },
                None,
            )
        };
        assert_eq!(
            show(&account, &spec).await.unwrap(),
            json!({"router_qr":qr(&spec).unwrap()})
        );
        assert!(show("wrong", &spec).await.is_err());
        let mut wrong = wbg_overlay::RouteHop::from_peer_spec(&spec).unwrap();
        wrong.hop_pk[0] ^= 1;
        assert!(show(&account, &wrong.to_peer_spec()).await.is_err());
        phone
            .core
            .change_router_access(
                "disconnect",
                RelayPinRequest {
                    peer_spec: spec.clone(),
                    confirm_recommendation: false,
                },
            )
            .await
            .unwrap();
        assert!(show(&account, &spec).await.is_err());
        phone.shutdown().await;
        relay.shutdown().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn desktop_router_invitation_needs_paired_owner_and_saved_live_pin() {
        use crate::{CreateAccountRequest, DaemonConfig, DaemonHandle};
        let root = tempfile::tempdir().unwrap();
        let mut config = DaemonConfig::new(root.path().join("relay"));
        config.automatic_relay_discovery = false;
        config.relay_enabled = true;
        let relay = DaemonHandle::spawn(config).await.unwrap();
        let spec = relay.peer_spec();
        let mut config = DaemonConfig::new(root.path());
        config.automatic_relay_discovery = false;
        let desktop = DaemonHandle::spawn(config).await.unwrap();
        let active = desktop
            .core
            .create_account(CreateAccountRequest {
                alias: "Owner".into(),
                passphrase: "disposable desktop fixture".into(),
                home_domain: None,
            })
            .await
            .unwrap();
        let generation = *desktop.core.vault_lock_generation.borrow();
        let account = active.account.account_id;
        let show = |owner: &str, paired| {
            desktop.core.device_link(
                DeviceLink::RouterInvitation {
                    account: owner.into(),
                    router: spec.clone(),
                },
                paired,
            )
        };
        desktop.overlay().connect_relay(&spec).await.unwrap();
        assert!(show(&account, Some(generation)).await.is_err());
        crate::config::save_connected_relay(root.path(), &spec).unwrap();
        assert!(show(&account, None).await.is_err());
        assert!(
            show(&account, Some(generation.wrapping_add(1)))
                .await
                .is_err()
        );
        assert!(show("wrong", Some(generation)).await.is_err());
        assert_eq!(
            show(&account, Some(generation)).await.unwrap(),
            json!({"router_qr":qr(&spec).unwrap()})
        );
        let settings = root
            .path()
            .join(crate::config::NETWORK_PREFERENCES_FILENAME);
        crate::config::write_atomic_0600(&settings, br#"{"mode":"relay_only","strict":false}"#)
            .unwrap();
        assert!(show(&account, Some(generation)).await.is_err());
        desktop.shutdown().await;
        relay.shutdown().await;
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_setup_reuses_only_an_unambiguous_live_inbox_router() {
        use crate::device_chat::{Envelopes, tests::vault};
        use crate::device_history::tests::linked;
        use crate::device_live::tests::ready_for_group_renewal;
        use tempfile::tempdir;
        use wbg_overlay::HopKeyPair;
        use wbg_vault::vault::device_link::chat::{Action, Endpoint, InboxDuration};

        let original = tempdir().unwrap();
        let root = tempdir().unwrap();
        let mobile = root.path().join("device-link");
        std::fs::create_dir(&mobile).unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let (phone, key) = linked(&owner, &alice, &mobile);
        let pin = HopKeyPair::generate().unwrap().public_key();
        let now = unix_ms() / 1000;
        let establish = |port| {
            let remote = tempdir().unwrap();
            let bob = IdentityKeyPair::generate().unwrap();
            let peer = vault(remote.path(), &bob);
            ready_for_group_renewal((&owner, &alice), (&peer, &bob), &phone, key, pin, now);
            let id = bob.account_id().to_wbg0_string();
            let address = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port);
            phone.remember_inbox_router(&id, address, pin, now).unwrap();
            id
        };
        let first = establish(7401);
        let second = establish(7402);
        let request = |relay| {
            let id = IdentityKeyPair::generate().unwrap().account_id();
            phone
                .device_text(
                    Endpoint::Linked,
                    id,
                    Action::RequestInbox(relay, InboxDuration::OneDay),
                    now,
                    &Envelopes,
                )
                .unwrap();
            id.to_wbg0_string()
        };
        let waiting = [request(pin), request(pin)];
        let different = request(HopKeyPair::generate().unwrap().public_key());
        drop(phone);
        let phone = VaultDb::open_existing(&mobile, b"separate fixture").unwrap();
        let directory = phone.linked_inbox_directory(now).unwrap();
        let conflicting = phone.inbox_routers(now).unwrap();
        assert_eq!(conflicting.len(), 2);
        assert!(directory.setup_router_sources(&conflicting, &[]).is_empty());
        phone.forget_inbox_router(&second).unwrap();
        let saved = phone.inbox_routers(now).unwrap();
        let matches = directory.setup_router_sources(&saved, &[]);
        assert_eq!(matches.len(), 2);
        assert!(!matches.contains_key(different.as_str()));
        for id in &waiting {
            assert_eq!(matches[id.as_str()], first);
        }
        drop(phone);
        let resume = |router_policy| {
            target(
                &mobile,
                &DeviceLink::Resume {
                    passphrase: "separate fixture".into(),
                    include_contacts: true,
                    page: ResumePage::Directory,
                    router_policy,
                },
            )
            .unwrap()
        };
        let ordinary = resume(None);
        assert!(ordinary.get("setup_router_sources").is_none());
        assert!(ordinary.get("setup_receive_sources").is_none());
        let denied = resume(Some(|_, _| Err(invalid())));
        assert!(denied.get("setup_router_sources").is_none());
        assert_eq!(denied["inbox_routers"], json!([]));
        let restored = resume(Some(super::super::network::phone_inbox_router));
        assert_eq!(restored["setup_router_sources"], json!(matches));
        assert_eq!(restored["inbox_routers"].as_array().unwrap().len(), 1);
        assert_eq!(restored["inbox_routers"][0]["contact"], first);
        let phone = VaultDb::open_existing(&mobile, b"separate fixture").unwrap();
        assert!(
            directory
                .setup_router_sources(std::iter::empty(), &[])
                .is_empty()
        );
        phone.forget_inbox_router(&first).unwrap();
        assert!(phone.inbox_routers(now).unwrap().is_empty());
        drop(phone);
        let unsaved = resume(Some(super::super::network::phone_inbox_router));
        assert_eq!(unsaved["inbox_routers"], json!([]));
        assert!(unsaved.get("setup_router_sources").is_none());
        let sources = unsaved["setup_receive_sources"].as_object().unwrap();
        assert_eq!(sources.len(), waiting.len());
        for id in &waiting {
            assert!(sources[id] == first || sources[id] == second);
        }
        assert_eq!(sources[&waiting[0]], sources[&waiting[1]]);
        let phone = VaultDb::open_existing(&mobile, b"separate fixture").unwrap();
        // An expired source cannot supply either a group or an address.
        let expired = phone.linked_inbox_directory(now + 900).unwrap();
        assert_eq!(expired.access.len(), 3);
        assert!(expired.setup_receive_sources(&[]).is_empty());
        assert!(expired.setup_router_sources(&saved, &[]).is_empty());
    }

    #[tokio::test]
    async fn reopen_approval_requires_the_current_owner_and_original_request_window() {
        use crate::{CreateAccountRequest, DaemonConfig, DaemonHandle};
        let root = tempfile::tempdir().unwrap();
        let mut config = DaemonConfig::new(root.path().join("owner"));
        config.automatic_relay_discovery = false;
        let owner = DaemonHandle::spawn(config).await.unwrap();
        let pass = "disposable owner fixture";
        let account = owner
            .core
            .create_account(CreateAccountRequest {
                alias: "Owner".into(),
                passphrase: pass.into(),
                home_domain: None,
            })
            .await
            .unwrap()
            .account
            .account_id;
        let dir = root.path().join("phone");
        let phone = |body| target(&dir, &serde_json::from_value(body).unwrap());
        let pending = phone(json!({"action":"request","passphrase":"phone fixture"})).unwrap();
        let id = pending["device"].as_str().unwrap();
        let until = pending["expires_at"].as_u64().unwrap();
        let run = |body| {
            owner
                .core
                .device_link(serde_json::from_value(body).unwrap(), None)
        };
        let reopen = json!({"action":"reopen_approval","account":account,"device":id,
            "expires_at":until,"passphrase":pass});
        assert!(run(reopen.clone()).await.is_err());
        let approved = run(json!({"action":"approve","device":id,"account":account,
            "request":pending["request"],"passphrase":pass,"name":"Phone"}))
        .await
        .unwrap();
        owner.core.lock_account().await;
        assert!(run(reopen.clone()).await.is_err());
        owner
            .core
            .unlock_account(PassphraseRequest {
                passphrase: pass.into(),
            })
            .await
            .unwrap();
        let list = run(json!({"action":"list"})).await.unwrap();
        assert_eq!(list["approval_deadlines"][id], until);
        assert_eq!(list["names"][id], "Phone");
        assert!(!list.to_string().contains("WBG-APPROVAL-"));
        for (key, value) in [
            ("account", json!("wrong")),
            ("device", json!("00".repeat(32))),
            ("expires_at", json!(until + 1)),
            ("passphrase", json!("wrong")),
        ] {
            let mut changed = reopen.clone();
            changed[key] = value;
            assert!(run(changed).await.is_err());
        }
        let resumed = run(reopen.clone()).await.unwrap();
        assert!(resumed == approved);
        assert!(run(json!({"action":"list"})).await.unwrap() == list);
        let finish = json!({"action":"finish","passphrase":"phone fixture",
            "account":account,"approval":resumed["approval"]});
        assert!(phone(finish.clone()).is_ok());
        assert!(phone(finish).is_err());
        run(json!({"action":"revoke","account":account,"device":id,"passphrase":pass}))
            .await
            .unwrap();
        assert!(run(reopen).await.is_err());
        assert!(
            run(json!({"action":"list"}))
                .await
                .unwrap()
                .get("approval_deadlines")
                .is_none()
        );
        owner.shutdown().await;
    }

    #[test]
    fn device_link_renewal_returns_the_previous_id_once_and_only_after_unlock() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("device-link");
        let pass = "renewal fixture";
        let at = unix_ms() / 1000 - 900;
        let LinkState::Pending { device: old, .. } =
            VaultDb::new_device_link(&dir, pass.as_bytes(), at).unwrap()
        else {
            panic!()
        };
        let resume = |password: &str| {
            let body = json!({"action":"resume","passphrase":password,"include_contacts":true});
            target(&dir, &serde_json::from_value(body).unwrap())
        };
        assert!(resume("wrong password").is_err());
        let renewed = resume(pass).unwrap();
        let current = renewed["device"].as_str().unwrap();
        assert_eq!(renewed["renewed"], true);
        assert_eq!(renewed["previous_device"], hex::encode(old));
        assert_ne!(current, hex::encode(old));
        assert_eq!(
            renewed["device_qr"],
            json!(qr(&format!("WBG-LINK-DEVICE-1:{current}")).unwrap())
        );
        let again = resume(pass).unwrap();
        assert_eq!(again["device"], current);
        assert_eq!(again["renewed"], false);
        assert!(again.get("previous_device").is_none());
    }

    #[test]
    fn device_link_client_reopens_separate_store_and_checks_confirmation() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("device-link");
        let run = |body| target(&dir, &serde_json::from_value(body).unwrap());
        let pass = "new device fixture";
        let request = json!({"action":"request", "passphrase":pass});
        let resume = json!({"action":"resume", "passphrase":pass});
        let started = unix_ms() / 1000;
        let pending = run(request.clone()).unwrap();
        assert_eq!(pending["renewed"], false);
        assert!(
            (started + 900..=unix_ms() / 1000 + 900)
                .contains(&pending["expires_at"].as_u64().unwrap())
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            assert!(crate::DaemonConfig::new(root.path()).saved_link_present());
            // Never use an external directory as a startup hint.
            let other = tempfile::tempdir().unwrap();
            let empty = crate::DaemonConfig::new(other.path());
            assert!(!empty.saved_link_present());
            std::os::unix::fs::symlink(&dir, other.path().join("device-link")).unwrap();
            assert!(!empty.saved_link_present());
        }
        assert!(run(request).is_err());
        assert!(run(json!({"action":"resume", "passphrase":"incorrect"})).is_err());
        assert!(run(resume.clone()).unwrap() == pending);
        assert!(
            serde_json::from_value::<DeviceLink>(json!({
                "action":"request", "passphrase":pass, "path":"outside"
            }))
            .is_err()
        );
        let key = pending["device"].as_str().unwrap();
        assert_eq!(
            pending["device_qr"],
            json!(qr(&format!("WBG-LINK-DEVICE-1:{key}")).unwrap())
        );
        let code = pending["request"].as_str().unwrap();
        let matrix = QrCode::new(code).unwrap();
        let rows = pending["qr"].as_array().unwrap();
        assert_eq!(rows.len(), matrix.width());
        for (y, row) in rows.iter().enumerate() {
            let row = row.as_str().unwrap();
            assert_eq!(row.len(), matrix.width());
            for (x, pixel) in row.bytes().enumerate() {
                assert_eq!(pixel == b'1', matrix[(x, y)] == Color::Dark);
            }
        }

        let owner = IdentityKeyPair::generate().unwrap();
        let account = owner.account_id().to_wbg0_string();
        let source = VaultDb::open_in_memory(b"owner fixture").unwrap();
        source
            .put_local_account(&LocalAccountRecord {
                account_id: account.clone(),
                alias: "Owner".into(),
                identity_seed_or_keys_blob: owner.to_secret_bytes().to_vec(),
                route_secret_blob: vec![],
                local_seq_floor: 0,
                created_at_ms: 1,
            })
            .unwrap();
        let now = unix_ms() / 1000;
        let req =
            LinkRequest::check(code, &hex::decode(key).unwrap().try_into().unwrap(), now).unwrap();
        let proof = source.approve_device_link(&owner, &req, now).unwrap();
        let mut finish =
            json!({"action":"finish", "passphrase":pass, "approval":proof, "account":"wrong"});
        assert!(run(finish.clone()).is_err());
        let other = IdentityKeyPair::generate()
            .unwrap()
            .account_id()
            .to_wbg0_string();
        finish["account"] = json!(other);
        assert!(run(finish.clone()).is_err());
        assert_eq!(run(resume.clone()).unwrap(), pending);
        finish["account"] = json!(account);
        #[cfg(feature = "android-inbox-lab")]
        {
            let lookup: LabRouter = |_| panic!("unconfirmed link consulted the router");
            let mut forged = finish.clone();
            forged["lab_router"] = json!(true);
            assert!(serde_json::from_value::<DeviceLink>(forged).is_err());
            assert!(phone_confirmation(&serde_json::to_vec(&resume).unwrap(), lookup).is_err());
            let mut rejected = finish.clone();
            rejected["account"] = json!(other);
            let action =
                phone_confirmation(&serde_json::to_vec(&rejected).unwrap(), lookup).unwrap();
            assert!(target(&dir, &action).is_err());
        }
        let replace = json!({"action":"replace_withdrawn", "passphrase":pass,
            "device":key, "account":account, "clear_local_data":true});
        assert!(run(replace.clone()).is_err());
        let linked = run(finish.clone()).unwrap();
        assert!(linked == json!({"device":key, "account":account}));
        assert!(run(replace.clone()).is_err());
        assert!(run(finish).is_err());
        assert!(run(resume.clone()).unwrap() == linked);
        let last_chat = DeviceLink::Resume {
            passphrase: pass.into(),
            include_contacts: true,
            page: ResumePage::LastChat,
            router_policy: Some(|_, _| Err(invalid())),
        };
        let empty = target(&dir, &last_chat).unwrap();
        assert_eq!(empty["read_unavailable"], true);
        assert_eq!(empty["device_qr"], pending["device_qr"]);
        assert!(empty.get("opened").is_none());
        let show = json!({"action":"roster_show","passphrase":pass});
        assert!(run(show.clone()).is_err());
        let reopen = json!({"action":"history_resume","passphrase":pass});
        assert!(run(reopen.clone()).is_err());
        let old = run(json!({"action":"history_request","passphrase":pass})).unwrap();
        let request = run(json!({"action":"history_request","passphrase":pass})).unwrap();
        assert!(run(json!({"action":"history_resume","passphrase":"incorrect"})).is_err());
        let restored = run(reopen.clone()).unwrap();
        assert!(restored["request"] != old["request"]);
        assert!(restored["request"] == request["request"] && restored["qr"] == request["qr"]);
        assert!(restored["contact"].is_null());
        let expires = restored["expires_at"].as_u64().unwrap();
        assert_eq!(request["expires_at"], expires);
        let directory = json!({"action":"resume","include_contacts":true,"passphrase":pass});
        let mut waiting = run(directory.clone()).unwrap();
        assert!(waiting.get("device_qr").is_none());
        assert_eq!(waiting["pending_update_expires_at"], expires);
        assert!(waiting.get("pending_update").is_none());
        let update = DeviceLink::Resume {
            passphrase: pass.into(),
            include_contacts: true,
            page: ResumePage::PendingUpdate,
            router_policy: Some(|_, _| Err(invalid())),
        };
        let resumed = target(&dir, &update).unwrap();
        assert!(resumed["pending_update"] == restored);
        assert_eq!(resumed["pending_update_expires_at"], expires);
        assert!(resumed.get("opened").is_none());
        let ordinary_page = target(&dir, &last_chat).unwrap();
        assert!(ordinary_page.get("pending_update").is_none());
        waiting
            .as_object_mut()
            .unwrap()
            .remove("pending_update_expires_at");
        assert_eq!(run(resume.clone()).unwrap(), linked);
        {
            let db = VaultDb::open_existing(&dir, pass.as_bytes()).unwrap();
            let last = db.pending_linked_update(expires - 1).unwrap();
            assert!(last.code == request["request"] && last.expires_at == expires);
            assert!(db.pending_linked_update(expires).is_err());
        }
        let device = hex::decode(key).unwrap().try_into().unwrap();
        let wire = crate::device_history::export(
            &source,
            &owner,
            &device,
            request["request"].as_str().unwrap(),
            &[],
        )
        .unwrap();
        let sealed = format!(
            "{HISTORY_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(wire.as_wire_bytes())
        );
        assert_eq!(history_qrs(&sealed).unwrap().len(), 1);
        let mut import =
            json!({"action":"history_import","passphrase":pass,"sealed":sealed,"consent":false});
        assert!(run(import.clone()).is_err());
        assert!(run(reopen.clone()).unwrap() == restored);
        assert!(run(show.clone()).is_err());
        import["consent"] = json!(true);
        let result = run(import.clone()).unwrap();
        assert!(result["history"].is_null());
        assert!(result["roster"]["approved"] == json!([key]));
        assert!(run(import).is_err());
        assert!(run(reopen.clone()).is_err());
        let consumed = target(&dir, &update).unwrap();
        assert!(consumed.get("pending_update").is_none());
        assert!(run(directory.clone()).unwrap() == waiting);
        assert!(run(show.clone()).unwrap()["roster"] == result["roster"]);

        // A second profile explicitly asks for a one-time copy. A failed
        // confirmation cannot mint one or replace an existing request.
        let second_dir = root.path().join("second-device");
        let second = |body| target(&second_dir, &serde_json::from_value(body).unwrap());
        let pending = second(json!({"action":"request", "passphrase":pass})).unwrap();
        let key2 = hex::decode(pending["device"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let issued = unix_ms() / 1000;
        let req2 = LinkRequest::check(pending["request"].as_str().unwrap(), &key2, issued).unwrap();
        let proof2 = source.approve_device_link(&owner, &req2, issued).unwrap();
        let mut combined = json!({"action":"finish","passphrase":pass,"approval":proof2,
            "account":other,"request_copy":true});
        assert!(second(combined.clone()).is_err());
        assert_eq!(second(resume.clone()).unwrap(), pending);
        combined["account"] = json!(account);
        #[cfg(not(feature = "android-inbox-lab"))]
        let confirmed = second(combined.clone()).unwrap();
        #[cfg(feature = "android-inbox-lab")]
        let confirmed = {
            let action = phone_confirmation(&serde_json::to_vec(&combined).unwrap(), |_| {
                Ok(wbg_overlay::RouteHop::new("192.168.1.2:4567", [9; 32]))
            })
            .unwrap();
            let result = target(&second_dir, &action).unwrap();
            let expected = wbg_overlay::RouteHop::new("192.168.1.2:4567", [9; 32]);
            assert_eq!(result["lab_router"], expected.to_peer_spec());
            result
        };
        assert!(second(combined).is_err());
        let copy = &confirmed["first_copy"];
        let code2 = copy["request"].as_str().unwrap();
        assert_eq!(copy["qr"], json!(qr(code2).unwrap()));
        assert!(second(resume.clone()).unwrap().get("first_copy").is_none());
        let wire2 = crate::device_history::export(&source, &owner, &key2, code2, &[]).unwrap();
        let sealed2 = format!(
            "{HISTORY_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(wire2.as_wire_bytes())
        );
        second(
            json!({"action":"history_import","passphrase":pass,"sealed":sealed2,"consent":true}),
        )
        .unwrap();

        let peer = crate::device_history::tests::conversation_with(
            &source,
            &owner,
            &IdentityKeyPair::generate().unwrap(),
        );
        let mut full = json!({"action":"history_catchup","passphrase":pass,"consent":false});
        assert!(run(full.clone()).is_err());
        full["consent"] = json!(true);
        let request = run(full.clone()).unwrap();
        let code = request["request"].as_str().unwrap();
        assert!(code.starts_with("WBG-CATCHUP-1:") && code.len() <= 300);
        let wire = crate::device_history::catch_up(&source, &owner, &device, code, &peer).unwrap();
        let sealed = format!(
            "{HISTORY_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(wire.as_wire_bytes())
        );
        assert!(history_qrs(&sealed).is_some());
        let result = run(
            json!({"action":"history_import","passphrase":pass,"sealed":sealed,"consent":true}),
        )
        .unwrap();
        assert_eq!(result["history"]["catch_up"], false);
        assert!(result.get("refreshed_unopened").is_none());
        for field in [
            "read_new_if_single",
            "read_last_chat",
            "read_linked_replies_if_single",
            "read_activity_if_single",
            "review_queue_if_single",
            "reopen_update",
            "page",
        ] {
            let mut forged = directory.clone();
            forged[field] = json!(true);
            assert!(serde_json::from_value::<DeviceLink>(forged).is_err());
        }
        let mut forged = directory.clone();
        forged["router_policy"] = json!(true);
        assert!(serde_json::from_value::<DeviceLink>(forged).is_err());
        assert_eq!(
            run(directory.clone()).unwrap(),
            json!({
                "device":key,"account":account,"contacts":[{"contact":peer,"alias":"Pilot"}],
                "inboxes":[],"inbox_access":[],"renewals":[],"pending_replies":[],"expired_replies":[]
            })
        );
        assert!(run(resume.clone()).unwrap() == linked);
        let read = json!({"action":"history_show","passphrase":pass,"contact":peer,"offset":0});
        let rename = json!({"action":"history_name","passphrase":pass,"account":account,
            "device":key,"contact":peer,"expected":"Pilot","was_local":false,"name":"Harbour"});
        for (field, wrong) in [
            ("account", json!(other)),
            ("device", json!("0".repeat(64))),
            ("contact", json!(other)),
            ("expected", json!("Old label")),
            ("was_local", json!(true)),
            ("name", json!("bad\u{202e}name")),
            ("name", json!("x".repeat(65))),
            ("passphrase", json!("wrong")),
        ] {
            let mut stale = rename.clone();
            stale[field] = wrong;
            assert!(run(stale).is_err());
        }
        let renamed = run(rename.clone()).unwrap();
        assert_eq!(
            renamed,
            json!({"contacts":[{"contact":peer,"alias":"Harbour","named_here":true}]})
        );
        assert!(run(rename.clone()).is_err());
        assert_eq!(
            run(directory.clone()).unwrap()["contacts"],
            renamed["contacts"]
        );
        assert_eq!(run(read.clone()).unwrap()["history"]["alias"], "Harbour");
        let mut with_inbox = read.clone();
        with_inbox["include_inbox"] = json!(true);
        assert!(run(read.clone()).unwrap().get("unseen_replies").is_none());
        assert_eq!(run(with_inbox.clone()).unwrap()["unseen_replies"][&peer], 0);
        let mut replies = with_inbox.clone();
        replies["first_linked_reply"] = json!(true);
        assert!(run(replies.clone()).is_err());
        replies["first_unopened"] = json!(true);
        assert!(run(replies).is_err());
        let mut jump = with_inbox.clone();
        jump["first_unopened"] = json!(true);
        assert!(run(jump.clone()).is_err());
        jump["offset"] = json!(50);
        assert!(run(jump.clone()).is_err());
        jump["contact"] = Value::Null;
        jump["offset"] = json!(0);
        assert!(run(jump).is_err());
        assert_eq!(
            run(with_inbox.clone()).unwrap()["inbox"],
            json!({"state":"unconfigured"})
        );
        assert_eq!(
            run(read.clone()).unwrap()["history"]["messages"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        full["contact"] = json!(peer);
        full["passphrase"] = json!("wrong");
        assert!(run(full.clone()).is_err());
        full["passphrase"] = json!(pass);
        let resume_code = run(full).unwrap();
        let continued = run(reopen.clone()).unwrap();
        assert!(continued["request"] == resume_code["request"] && continued["contact"] == peer);
        let continuation = target(&dir, &update).unwrap();
        assert!(continuation["pending_update"] == continued);
        assert!(continuation.get("opened").is_none());
        let mut missed = source
            .get_message(&format!("{peer}-first"))
            .unwrap()
            .unwrap();
        missed.message_id = "manual-update".into();
        missed.created_at_ms = 100;
        missed.body = "missed while offline".into();
        source.put_message(&missed).unwrap();
        let wire = crate::device_history::catch_up(
            &source,
            &owner,
            &device,
            resume_code["request"].as_str().unwrap(),
            &peer,
        )
        .unwrap();
        let page = run(json!({
            "action":"history_import","passphrase":pass,"consent":true,"include_inbox":true,
            "sealed":history_code(wire.as_wire_bytes())
        }))
        .unwrap();
        assert_eq!(page["new_positions"], json!([2]));
        assert_eq!(page["history"]["messages"][2]["body"], missed.body);
        assert_eq!(page["unopened"], 0);
        assert_eq!(page["refreshed_unopened"], json!({(peer.clone()):0}));
        assert_eq!(page["contacts"][0]["alias"], "Harbour");
        let search = json!({"action":"history_search","passphrase":pass,
            "contact":peer,"query":" WHILE OFFLINE "});
        let result = run(search.clone()).unwrap();
        assert_eq!(result["matches"]["contact"], peer);
        assert_eq!(result["matches"]["alias"], "Harbour");
        let mut clear = rename;
        clear["expected"] = json!("Harbour");
        clear["was_local"] = json!(true);
        clear["name"] = json!("");
        assert_eq!(
            run(clear).unwrap()["contacts"],
            json!([{"contact":peer,"alias":"Pilot"}])
        );
        assert_eq!(result["matches"]["messages"].as_array().unwrap().len(), 1);
        assert_eq!(result["matches"]["messages"][0]["body"], missed.body);
        assert!(result["matches"]["messages"][0].get("tag").is_none());
        assert!(result.get("query").is_none() && result.get("inbox").is_none());
        for (field, wrong) in [
            ("query", json!(" ")),
            ("query", json!("é".repeat(129))),
            ("query", json!("two\nlines")),
            ("contact", json!(other)),
            ("offset", json!(1)),
            ("passphrase", json!("incorrect")),
        ] {
            let mut invalid = search.clone();
            invalid[field] = wrong;
            assert!(run(invalid).is_err());
        }
        assert!(
            run(with_inbox.clone())
                .unwrap()
                .get("new_positions")
                .is_none()
        );
        // The contact can confirm a day renewal after the old inbox has
        // expired. Only explicit inbox and directory requests reveal the reminder.
        {
            use crate::device_chat::Envelopes;
            use wbg_vault::vault::device_link::chat::{Action, Endpoint, InboxDuration};
            let phone = VaultDb::open_existing(&dir, pass.as_bytes()).unwrap();
            let id = AccountId::from_wbg0_string(&peer).unwrap();
            let pin = wbg_overlay::HopKeyPair::generate().unwrap().public_key();
            for (action, at) in [
                (Action::RequestInbox(pin, InboxDuration::Preview), now - 901),
                (Action::RenewInbox(pin, InboxDuration::OneDay), now - 800),
            ] {
                phone
                    .device_text(Endpoint::Linked, id, action, at, &Envelopes)
                    .unwrap();
            }
        }
        assert_eq!(run(resume.clone()).unwrap(), linked);
        assert!(run(read).unwrap().get("inbox").is_none());
        assert_eq!(
            run(with_inbox.clone()).unwrap()["inbox"],
            json!({"state":"renewing","expires_at":now - 800 + 86400})
        );
        let reopened = run(directory.clone()).unwrap();
        assert_eq!(reopened["inboxes"], json!([]));
        assert_eq!(
            reopened["renewals"],
            json!([{"contact":peer,"expires_at":now - 800 + 86400,
                "setup":{"approve_by":now+100,"duration":"one_day","needs_reapproval":false}}])
        );
        // The private form can prepare just the latest transfer. On reopen
        // it can group all four grants, without exposing any router metadata.
        {
            use crate::device_chat::Envelopes;
            use wbg_vault::vault::device_link::{chat::Handoff, history::feed::Route};
            let route = Route {
                relay: [11; 32],
                owner: [12; 32],
            };
            let mut all = Vec::new();
            for _ in 0..2 {
                let mut pair = [(); 2].map(|()| {
                    crate::device_history::tests::conversation_with(
                        &source,
                        &owner,
                        &IdentityKeyPair::generate().unwrap(),
                    )
                });
                let request = run(json!({
                    "action":"history_shared_request","passphrase":pass,"consent":true
                }))
                .unwrap();
                let wire = source
                    .share_linked_histories(
                        &owner,
                        &device,
                        request["request"].as_str().unwrap(),
                        (&[&pair[0], &pair[1]], route),
                        unix_ms() / 1000,
                        |to, bytes| Envelopes.seal(to, bytes),
                    )
                    .unwrap();
                let imported = run(json!({
                    "action":"history_import","passphrase":pass,"consent":true,
                    "include_inbox":true,"sealed":history_code(&wire)
                }))
                .unwrap();
                pair.sort();
                assert_eq!(imported["setup_groups"], json!([pair]));
                assert_eq!(
                    imported["refreshed_unopened"],
                    json!({(pair[0].clone()):0, (pair[1].clone()):0})
                );
                all.extend(pair);
            }
            let generic = run(directory.clone()).unwrap();
            assert!(generic.get("setup_groups").is_none());
            assert!(generic.get("setup_router_sources").is_none());
            assert!(generic.get("receive_groups").is_none());
            assert!(generic.get("renewal_groups").is_none());
            assert!(generic.get("confirmation_groups").is_none());
            let private = DeviceLink::Resume {
                passphrase: pass.into(),
                include_contacts: true,
                page: ResumePage::Directory,
                router_policy: Some(|_, _| Err(invalid())),
            };
            all.sort();
            let saved = target(&dir, &private).unwrap();
            assert_eq!(saved["setup_groups"], json!([all]));
            assert!(saved.get("renewal_groups").is_none());
            assert_eq!(saved["inboxes"], json!([]));
            assert_eq!(saved["history_routers"], json!([]));
            assert!(saved.get("setup_checks").is_none());
            let ids = all
                .iter()
                .map(|id| AccountId::from_wbg0_string(id).unwrap())
                .collect::<Vec<_>>();
            VaultDb::open_existing(&dir, pass.as_bytes())
                .unwrap()
                .request_shared_inboxes(
                    &ids,
                    route.relay,
                    wbg_vault::vault::device_link::chat::InboxDuration::OneDay,
                    unix_ms() / 1000,
                )
                .unwrap();
            assert!(
                run(directory.clone())
                    .unwrap()
                    .get("setup_checks")
                    .is_none()
            );
            let waiting = target(&dir, &private).unwrap();
            assert_eq!(waiting["setup_checks"], json!([all]));
            assert_eq!(waiting["inbox_routers"], json!([]));
            assert!(waiting.get("setup_router_sources").is_none());
            // A newer transfer for a different contact was never displayed.
            // The shortcut must follow the user's last choice across restart.
            run(with_inbox.clone()).unwrap();
            let newer = crate::device_history::tests::conversation_with(
                &source,
                &owner,
                &IdentityKeyPair::generate().unwrap(),
            );
            let db = VaultDb::open_existing(&dir, pass.as_bytes()).unwrap();
            let req = db.request_linked_history(unix_ms() / 1000).unwrap();
            let copy =
                crate::device_history::export(&source, &owner, &device, &req, &[&newer]).unwrap();
            crate::device_history::import(&db, &copy).unwrap();
            db.linked_history_for(Some(&newer)).unwrap();
            drop(db);
            let mut find = search.clone();
            find["contact"] = json!(newer);
            assert_eq!(run(find.clone()).unwrap()["matches"]["messages"], json!([]));
            find["query"] = json!("fixture");
            assert_eq!(
                run(find).unwrap()["matches"]["messages"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
            assert!(target(&dir, &private).unwrap().get("opened").is_none());
            let recent = target(&dir, &last_chat).unwrap();
            assert_eq!(recent["opened"]["history"]["contact"], peer);
            assert_eq!(
                recent["opened"]["history"]["messages"][2]["body"],
                missed.body
            );
            assert_eq!(recent["opened"]["offset"], 0);
            assert_eq!(recent["opened"]["inbox"]["state"], "renewing");
            let db = VaultDb::open_existing(&dir, pass.as_bytes()).unwrap();
            let page = db.open_saved_page(Some(&newer), Some(0)).unwrap();
            db.name_linked_contact(&account, key, &newer, &page.history.alias, false, "Local")
                .unwrap();
            db.forget_linked_history(&newer).unwrap();
            // Importing the same chat again must not resurrect its private name.
            let req = db.request_linked_history(unix_ms() / 1000).unwrap();
            let copy =
                crate::device_history::export(&source, &owner, &device, &req, &[&newer]).unwrap();
            crate::device_history::import(&db, &copy).unwrap();
            assert_eq!(
                db.linked_history_for(Some(&newer)).unwrap().alias,
                page.history.alias
            );
            db.forget_linked_history(&newer).unwrap();
            drop(db);
            let cleared = target(&dir, &last_chat).unwrap();
            assert!(cleared.get("opened").is_none());
            assert_eq!(cleared["read_unavailable"], true);
            run(with_inbox.clone()).unwrap();
        }
        // A confirmation can request history, but the owner must still
        // choose and grant each chat. A request alone grants no inbox.
        for scope in ["single", "group"] {
            use crate::device_chat::Envelopes;
            use wbg_vault::vault::device_link::{chat::Handoff, history::feed::Route};
            let path = root.path().join(scope);
            let send = |body| target(&path, &serde_json::from_value(body).unwrap());
            let pending = send(json!({"action":"request","passphrase":pass})).unwrap();
            let key = hex::decode(pending["device"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let at = unix_ms() / 1000;
            let req = LinkRequest::check(pending["request"].as_str().unwrap(), &key, at).unwrap();
            let proof = source.approve_device_link(&owner, &req, at).unwrap();
            let mut body = json!({"action":"finish","account":account,"approval":proof,
                "passphrase":pass,"request_sync":scope});
            assert!(send(body.clone()).is_err());
            body["history_consent"] = json!(true);
            body["request_copy"] = json!(true);
            assert!(send(body.clone()).is_err());
            body["request_copy"] = json!(false);
            body["account"] = json!(other);
            assert!(send(body.clone()).is_err());
            assert!(send(resume.clone()).unwrap() == pending);
            body["account"] = json!(account);
            let confirmed = send(body.clone()).unwrap();
            assert!(send(body).is_err());
            let request = confirmed["first_copy"]["request"].as_str().unwrap();
            assert!(send(reopen.clone()).unwrap()["request"] == request);
            let empty = send(directory.clone()).unwrap();
            assert!(empty["contacts"] == json!([]) && empty["inboxes"] == json!([]));
            let route = Route {
                relay: [11; 32],
                owner: [12; 32],
            };
            let contacts = [(); 2].map(|()| {
                crate::device_history::tests::conversation_with(
                    &source,
                    &owner,
                    &IdentityKeyPair::generate().unwrap(),
                )
            });
            let seal = |to: &[u8; 32], bytes: &[u8]| Envelopes.seal(to, bytes);
            let one = || {
                source.share_linked_history(
                    &owner,
                    &key,
                    request,
                    (&contacts[0], route),
                    unix_ms() / 1000,
                    seal,
                )
            };
            let group = || {
                source.share_linked_histories(
                    &owner,
                    &key,
                    request,
                    (&[&contacts[0], &contacts[1]], route),
                    unix_ms() / 1000,
                    seal,
                )
            };
            let wire = if scope == "single" {
                assert!(group().is_err());
                one().unwrap()
            } else {
                assert!(one().is_err());
                group().unwrap()
            };
            let import = json!({"action":"history_import","passphrase":pass,
                "sealed":history_code(&wire),"consent":true});
            let result = send(import.clone()).unwrap();
            assert!(send(import).is_err());
            let saved = result["contacts"].as_array().unwrap();
            assert_eq!(saved.len(), if scope == "single" { 1 } else { 2 });
            assert!(saved.iter().all(|chat| chat["history_shared"] == true));
            assert!(send(directory.clone()).unwrap()["inboxes"] == json!([]));
            if scope == "group" {
                use wbg_vault::vault::device_link::chat::{Action, Endpoint, InboxDuration};
                // The old grants expire before reopening. The second chat
                // uses the same history address but a different inbox pin.
                let db = VaultDb::open_existing(&path, pass.as_bytes()).unwrap();
                let address = "127.0.0.1:48021".parse().unwrap();
                for (contact, pin) in contacts.iter().zip([route.relay, [19; 32]]) {
                    db.remember_history_router(contact, address, route.relay)
                        .unwrap();
                    let id = AccountId::from_wbg0_string(contact).unwrap();
                    for (action, stamp) in [
                        (Action::RequestInbox(pin, InboxDuration::Preview), at - 901),
                        (Action::RenewInbox(pin, InboxDuration::OneDay), at - 800),
                    ] {
                        db.device_text(Endpoint::Linked, id, action, stamp, &Envelopes)
                            .unwrap();
                    }
                }
                drop(db);
                let generic = send(directory.clone()).unwrap();
                assert!(generic.get("history_routers").is_none());
                assert_eq!(generic["inboxes"], json!([]));
                assert_eq!(generic["renewals"].as_array().unwrap().len(), 2);
                let resume = |policy: RouterPolicy| {
                    target(
                        &path,
                        &DeviceLink::Resume {
                            passphrase: pass.into(),
                            include_contacts: true,
                            page: ResumePage::Directory,
                            router_policy: Some(policy),
                        },
                    )
                    .unwrap()
                };
                assert_eq!(resume(|_, _| Err(invalid()))["history_routers"], json!([]));
                let allow: RouterPolicy =
                    |_, spec| wbg_overlay::RouteHop::from_peer_spec(spec).map_err(|_| invalid());
                let private = resume(allow);
                let hints = private["history_routers"].as_array().unwrap();
                assert_eq!(hints.len(), 2);
                for hint in hints {
                    if hint["contact"] == contacts[0] {
                        assert_eq!(hint["confirmation_until"], at - 800 + 86400);
                    } else {
                        assert!(hint.get("confirmation_until").is_none());
                    }
                }
                let db = VaultDb::open_existing(&path, pass.as_bytes()).unwrap();
                db.forget_history_router(&contacts[0]).unwrap();
                db.remember_history_router(&contacts[0], address, route.relay)
                    .unwrap();
                drop(db);
                assert!(
                    resume(allow)["history_routers"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|hint| hint.get("confirmation_until").is_none())
                );
            }
        }
        run(json!({"action":"history_request","passphrase":pass})).unwrap();
        assert!(run(reopen.clone()).is_ok());
        let notice = source
            .revoke_device_link(&owner, &hex::decode(key).unwrap().try_into().unwrap())
            .unwrap();
        let apply = json!({"action":"apply_revocation", "passphrase":pass, "notice":notice});
        assert!(run(apply).unwrap() == json!({"device":key, "account":account, "revoked":true}));
        assert!(run(resume).unwrap()["revoked"] == true);
        assert!(run(search).is_err());
        assert!(run(reopen).is_err());
        assert!(target(&dir, &last_chat).unwrap().get("opened").is_none());
        let withdrawn = target(&dir, &update).unwrap();
        assert!(withdrawn.get("pending_update").is_none());
        let revoked = run(directory).unwrap();
        assert!(revoked.get("contacts").is_none() && revoked.get("renewals").is_none());
        assert!(revoked.get("pending_replies").is_none());
        assert!(revoked.get("inbox_access").is_none());
        assert!(revoked.get("setup_groups").is_none());
        assert!(revoked.get("renewal_groups").is_none());
        assert!(revoked.get("setup_checks").is_none());
        assert!(revoked.get("expired_replies").is_none());
        assert!(run(with_inbox).is_err());
        assert!(run(show).is_err());
        assert!(!root.path().join("vault.db").exists());
        let db = VaultDb::open_existing(&dir, pass.as_bytes()).unwrap();
        assert!(db.get_local_account().unwrap().is_none());
        drop(db);
        for (field, value) in [
            ("passphrase", json!("incorrect")),
            ("clear_local_data", json!(false)),
            ("device", json!("77".repeat(32))),
            ("account", json!(other)),
        ] {
            let mut invalid = replace.clone();
            invalid[field] = value;
            assert!(run(invalid).is_err());
        }
        let fresh = run(replace.clone()).unwrap();
        assert_ne!(fresh["device"], key);
        assert!(fresh.get("account").is_none());
        assert!(run(replace).is_err());
        assert_eq!(
            run(json!({"action":"resume","passphrase":pass})).unwrap(),
            fresh
        );
        let id = hex::decode(fresh["device"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let at = unix_ms() / 1000;
        let req = LinkRequest::check(fresh["request"].as_str().unwrap(), &id, at).unwrap();
        let proof = source.approve_device_link(&owner, &req, at).unwrap();
        run(json!({"action":"finish","passphrase":pass,"approval":proof,"account":account}))
            .unwrap();
        let clean = target(&dir, &last_chat).unwrap();
        assert_eq!(clean["device"], fresh["device"]);
        assert_eq!(clean["account"], account);
        assert!(clean.get("opened").is_none());
        for field in [
            "contacts",
            "inboxes",
            "pending_replies",
            "renewals",
            "inbox_access",
        ] {
            assert_eq!(clean[field], json!([]));
        }
    }
}
