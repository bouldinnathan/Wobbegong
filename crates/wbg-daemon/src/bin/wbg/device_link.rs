//! Offline Linux preview. The private terminal is the only input for codes and passphrases.

use super::{read_hidden_passphrase, valid_passphrase_input};
use std::io::{self, IsTerminal};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use wbg_crypto::AccountId;
use wbg_daemon::DaemonError;
use wbg_vault::vault::device_link::{LinkRequest, LinkState};
use wbg_vault::{VaultDb, VaultError};
use zeroize::Zeroizing;

const USAGE: &str = "See wbg --help for device link and history commands. Enter codes and passphrases only at the prompts.";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn password(prompt: &str) -> Result<Zeroizing<String>, String> {
    let value = read_hidden_passphrase(prompt)?;
    if !valid_passphrase_input(&value) || value.trim().is_empty() {
        return Err("Use a nonblank passphrase of at most 4096 bytes.".into());
    }
    Ok(value)
}

fn print_code(code: &str, qr: bool) {
    println!("{code}");
    if qr && let Ok(matrix) = qrcode::QrCode::new(code.as_bytes()) {
        for row in matrix
            .render::<qrcode::render::unicode::Dense1x2>()
            .build()
            .lines()
        {
            println!("\x1b[0;38;2;0;0;0;48;2;255;255;255m{row}\x1b[0m");
        }
    }
}

fn display(state: LinkState, qr: bool) {
    match state {
        LinkState::Pending { device, code } => {
            println!("New device ID\n{}\nRequest", hex::encode(device));
            print_code(&code, qr);
            println!(
                "On the original device, check the full device ID directly against this screen. Requests last 15 minutes from creation."
            );
        }
        LinkState::Linked { account, device } => {
            println!(
                "Account link confirmed locally. Check current approval on the original device.\nAccount ID\n{}\nDevice ID\n{}",
                account.to_wbg0_string(),
                hex::encode(device)
            );
        }
        LinkState::Revoked {
            account,
            device,
            cleanup_available,
        } => {
            println!(
                "Account link revoked\nAccount ID\n{}\nDevice ID\n{}",
                account.to_wbg0_string(),
                hex::encode(device)
            );
            if cleanup_available {
                println!(
                    "To clear locked local copies, use apply-revocation with the signed notice."
                );
            }
        }
    }
}

fn vault_error(error: VaultError) -> String {
    match error {
        VaultError::InvalidPassphrase => "Incorrect passphrase or damaged device store.".into(),
        VaultError::InvalidInput(reason) => reason,
        _ => "Cannot open or update the device link. Check the folder and keep the existing files."
            .into(),
    }
}

fn approve(dir: &Path, qr: bool) -> Result<(), String> {
    let code = read_hidden_passphrase("Paste the request from your new device (hidden) ")?;
    let expected =
        read_hidden_passphrase("Enter the full device ID directly from that device (hidden) ")?;
    let mut device = [0; 32];
    hex::decode_to_slice(expected.trim(), &mut device).map_err(|_| "Invalid device ID.")?;
    let request = LinkRequest::check(code.trim(), &device, now()).map_err(vault_error)?;
    println!("Request verified for device {}", hex::encode(device));
    if read_hidden_passphrase("If this is your device, type LINK to approve (hidden) ")?.as_str()
        != "LINK"
    {
        return Err("Cancelled. No device approved.".into());
    }
    let pass = password("Stop the original client first. Original vault passphrase (hidden) ")?;
    let (account, proof) = wbg_daemon::config::approve_device_link(dir, pass.as_bytes(), &request)
        .map_err(|error| match error {
            DaemonError::DataDirInUse => "Close the original client before approving.".into(),
            DaemonError::InvalidPassphrase => "Incorrect original vault passphrase.".into(),
            DaemonError::InvalidInput(reason) => reason,
            _ => "Could not confirm approval. Check the original vault and retry the same request."
                .into(),
        })?;
    println!(
        "Original account ID\n{}\nApproval",
        account.to_wbg0_string()
    );
    print_code(&proof, qr);
    println!("On your new device, check the account ID directly against this screen.");
    Ok(())
}

fn retire_storage(dir: &Path, options: &[String]) -> Result<(), String> {
    use wbg_vault::vault::device_link::PermissionScope;
    let [role] = options else {
        return Err(USAGE.into());
    };
    let (scope, confirmation) = match role.as_str() {
        "links" => {
            println!(
                "Permanently revoke ALL of this account's linked devices, including paused links. You will need to link fresh profiles."
            );
            (PermissionScope::Links, "RETIRE LINKS")
        }
        "inboxes" => {
            println!(
                "End ALL hosted device sessions and discard queued copies for contacts' devices. Your regular messages will remain."
            );
            (PermissionScope::Inboxes, "RETIRE INBOXES")
        }
        _ => return Err(USAGE.into()),
    };
    println!(
        "Only proceed if permission storage was permanently lost. Check the mount or TPM and the WBG_DEVICE_PERMISSION_DIR, WBG_DEVICE_PERMISSION_BOOT_DIR or WBG_DEVICE_PERMISSION_TPM setting first. An older backup paired with the lost storage could still grant access."
    );
    if read_hidden_passphrase(&format!("Type {confirmation} to proceed (hidden) "))?.as_str()
        != confirmation
    {
        return Err("Cancelled. No permissions changed.".into());
    }
    let pass = password("Stop the desktop client first. Vault passphrase (hidden) ")?;
    let count = wbg_daemon::config::retire_device_storage(dir, pass.as_bytes(), scope)
        .map_err(|error| match error {
            DaemonError::DataDirInUse => "Close the client before retiring storage.",
            DaemonError::InvalidPassphrase => "Incorrect vault passphrase.",
            _ => "Could not retire storage. Check the vault and passphrase. Only a missing, previously enrolled permission can be retired once.",
        })?;
    match scope {
        PermissionScope::Links => println!(
            "Revoked {count} device links here. Reopen the desktop to send outstanding notices. Contacts may deliver until notified or until their grants expire."
        ),
        PermissionScope::Inboxes => println!(
            "Ended {count} hosted device sessions here. Contacts must obtain fresh approvals."
        ),
    }
    println!(
        "Configure separate storage before granting new access. Never restore an older vault together with the lost storage."
    );
    Ok(())
}

fn revoke(dir: &Path, qr: bool) -> Result<(), String> {
    let input = read_hidden_passphrase("Enter the full device ID to revoke (hidden) ")?;
    let mut device = [0; 32];
    hex::decode_to_slice(input.trim(), &mut device).map_err(|_| "Invalid device ID.")?;
    println!(
        "Permanently revoke device {} on this account?",
        hex::encode(device)
    );
    if read_hidden_passphrase("Type REVOKE to proceed (hidden) ")?.as_str() != "REVOKE" {
        return Err("Cancelled. No device revoked.".into());
    }
    let pass = password("Stop the original client first. Original vault passphrase (hidden) ")?;
    let notice = wbg_daemon::config::revoke_device_link(dir, pass.as_bytes(), &device)
        .map_err(|_| "Could not confirm revocation. Check the device ID, original vault and passphrase. Close the original client first.")?;
    println!(
        "Revoked on this account. If the device is available, use apply-revocation there.\nSigned notice"
    );
    print_code(&notice, qr);
    Ok(())
}

fn pinned_router(dir: &Path) -> Result<Zeroizing<String>, String> {
    let spec = read_hidden_passphrase("Pinned test router IPv4:port#key (hidden) ")?;
    let pin = wbg_daemon::device_live::pin(dir, spec.trim())
        .map_err(|_| "Check the pinned test router and profile network settings.")?;
    println!("Router public key {}", hex::encode(pin));
    Ok(spec)
}

fn stop_sharing(dir: &Path) -> Result<(), String> {
    let device = read_hidden_passphrase("Full linked device ID (hidden) ")?;
    let mut key = [0; 32];
    hex::decode_to_slice(device.trim(), &mut key).map_err(|_| "Invalid device ID.")?;
    let contact = read_hidden_passphrase("Verified contact account ID (hidden) ")?;
    let id = AccountId::from_wbg0_string(contact.trim())
        .map_err(|_| "Invalid contact ID.")?
        .to_wbg0_string();
    println!(
        "Stop sharing {id} with device {}? Previously delivered copies remain.",
        hex::encode(key)
    );
    if read_hidden_passphrase("Type STOP to confirm (hidden) ")?.as_str() != "STOP" {
        return Err("Cancelled.".into());
    }
    let pass = password("Original vault passphrase (hidden) ")?;
    wbg_daemon::device_feed::stop(dir, pass.as_bytes(), &key, &id).map_err(
        |_| "Close the original client and check the IDs, sharing approval and passphrase.",
    )?;
    println!("Automatic sharing stopped for that device and conversation.");
    Ok(())
}

fn sync_history(dir: &Path, once: bool) -> Result<(), String> {
    use wbg_daemon::device_feed::{self, Event};
    let spec = pinned_router(dir)?;
    println!(
        "Disposable profiles only. Pull updates for all conversations shared on this router. A signed withdrawal from the original desktop locks this link. The desktop can see when this device checks for changes. The router sees connection addresses and timing."
    );
    if read_hidden_passphrase("Verify the router and type SYNC to connect (hidden) ")?.as_str()
        != "SYNC"
    {
        return Err("Cancelled.".into());
    }
    let pass = password("Linked device passphrase (hidden) ")?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    if !once {
        println!("Checking for new texts. Press Enter to stop.");
        std::thread::spawn(move || {
            let _ = io::stdin().read_line(&mut String::new());
            let _ = tx.send(());
        });
    }
    let report = |event| match event {
        Event::Saved { revision, more } => println!(
            "Saved a page and device list revision {revision}. {}",
            if more {
                "Fetching more."
            } else {
                "Conversation current."
            }
        ),
        Event::Waiting if !once => println!(
            "Some updates are unavailable. Check the original client and sharing permissions. Retrying."
        ),
        Event::Waiting => {}
        Event::Revoked => println!(
            "The account owner revoked this link. Access is locked. Saved copies were not erased."
        ),
        Event::Current => println!("All shared conversations on this router are current."),
    };
    device_feed::run(dir,pass.as_bytes(),spec.trim(),once,rx,report).map_err(|err| {
        match err {
            DaemonError::InvalidVault => "No matching shared conversations. Import a history-share folder first and check the router.",
            DaemonError::RequestTimeout => "Some conversations could not be refreshed. Reopen the original client and check sharing permissions.",
            _ => "Cannot sync. Check the linked profile, passphrase, router and network settings.",
        }.to_owned()
    })
}

fn contact_ids(input: &str, previous: &[String]) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    for item in input.split(',') {
        let id = AccountId::from_wbg0_string(item.trim())
            .map_err(|_| "Invalid contact ID.")?
            .to_wbg0_string();
        if previous.contains(&id)
            || ids.contains(&id)
            || previous.len() + ids.len() >= wbg_vault::vault::device_link::history::MAX_SELECTION
        {
            return Err("Choose up to 16 different verified contacts.".into());
        }
        ids.push(id);
    }
    Ok(ids)
}

fn select_history(key: &[u8; 32], action: &str, catch_up: bool) -> Result<Vec<String>, String> {
    let selected = if action == "roster-export" {
        println!(
            "Share the device list only with device {}?",
            hex::encode(key)
        );
        vec![]
    } else {
        let input = read_hidden_passphrase(if catch_up {
            "Enter one verified contact ID for full text history (hidden) "
        } else if action == "mixed-export" {
            "Enter verified contact IDs for recent texts, separated by commas. Reserve at least one of 16 places for names only (hidden) "
        } else {
            "Enter up to 16 verified contact IDs separated by commas (hidden) "
        })?;
        let ids = contact_ids(&input, &[])?;
        if action == "mixed-export"
            && ids.len() == wbg_vault::vault::device_link::history::MAX_SELECTION
        {
            return Err("Leave room for a names-only contact or use history-export.".into());
        }
        if catch_up {
            if ids.len() != 1 {
                return Err("Choose one verified contact.".into());
            }
            if action == "history-share" {
                println!(
                    "Disposable profiles only. Share all eligible past and future texts, edits, deletions and the signed device list with device {} until stopped or revoked? This replaces any earlier sharing grant for the same conversation and device. The router sees timing and connection addresses.",
                    hex::encode(key)
                );
            } else {
                println!(
                    "Share one page of full eligible text history, including older messages, and the device list with device {}?",
                    hex::encode(key)
                );
            }
        } else if action == "contacts-export" {
            println!(
                "Share the device list and selected contact names and IDs with device {}? No texts will be copied.",
                hex::encode(key)
            );
        } else {
            println!(
                "Share the device list and up to 50 eligible texts per contact with device {}?",
                hex::encode(key)
            );
        }
        for id in &ids {
            if action == "mixed-export" {
                println!("Include recent texts for {id}");
            } else {
                println!("Contact {id}");
            }
        }
        ids
    };
    Ok(selected)
}

fn export_history(dir: &Path, destination: &Path, action: &str) -> Result<(), String> {
    let share = action == "history-share";
    let request = read_hidden_passphrase("Paste the linked device’s update request (hidden) ")?;
    let catch_up = request.trim().starts_with("WBG-CATCHUP-1:");
    if share && !catch_up {
        return Err("Use a history-start or history-continue request to enable sharing.".into());
    }
    if catch_up && matches!(action, "roster-export" | "contacts-export" | "mixed-export") {
        return Err("Use history-export for a full chat request.".into());
    }
    if action == "mixed-export" && !request.trim().starts_with("WBG-HISTORY-2:") {
        return Err("Use a history-request code for a mixed update.".into());
    }
    let id = read_hidden_passphrase("Enter the full linked device ID from its screen (hidden) ")?;
    let mut key = [0; 32];
    hex::decode_to_slice(id.trim(), &mut key).map_err(|_| "Invalid device ID.")?;
    let selected = select_history(&key, action, catch_up)?;
    let names_only = if action == "mixed-export" {
        let input = read_hidden_passphrase(
            "Enter other verified contact IDs for names and IDs only, separated by commas (hidden) ",
        )?;
        let names = contact_ids(&input, &selected)?;
        for id in &names {
            println!("Name and ID only (no texts) {id}");
        }
        println!(
            "Recent chats ({}). Names and IDs only ({}). This grants no ongoing access.",
            selected.len(),
            names.len()
        );
        names
    } else {
        Vec::new()
    };
    let spec = share.then(|| pinned_router(dir)).transpose()?;
    let confirmation = if share {
        "SHARE"
    } else if action == "mixed-export" {
        "MIXED"
    } else if action == "contacts-export" {
        "CONTACTS"
    } else if catch_up {
        "FULL"
    } else {
        "COPY"
    };
    if read_hidden_passphrase(&format!(
        "Type {confirmation} to authorize this transfer (hidden) "
    ))?
    .as_str()
        != confirmation
    {
        return Err("Cancelled. No conversation exported.".into());
    }
    let pass = password("Stop the original client first. Original vault passphrase (hidden) ")?;
    let contacts: Vec<_> = selected.iter().map(String::as_str).collect();
    if let Some(spec) = spec {
        wbg_daemon::device_feed::share(dir,pass.as_bytes(),&key,request.trim(),contacts[0],spec.trim(),
            |envelope|super::dm_files::write_envelope(destination,envelope)
        ).map_err(|err|match err {
            DaemonError::InvalidHopKey => "Open the original Linux client once to initialize its router identity, then close it.",
            _ => "Cannot share. Check the stopped profile, approval, request, contact, router and new output folder.",
        })?;
        println!(
            "Sharing enabled. Transfer the encrypted folder privately. Use history-stop on the original to withdraw access."
        );
        return Ok(());
    }
    let envelope = if action == "mixed-export" {
        let names: Vec<_> = names_only.iter().map(String::as_str).collect();
        wbg_daemon::config::export_device_mixed(dir, pass.as_bytes(), &key, request.trim(), &contacts, &names)
    } else if action == "contacts-export" {
        wbg_daemon::config::export_device_contacts(dir, pass.as_bytes(), &key, request.trim(), &contacts)
    } else if catch_up {
        wbg_daemon::config::export_device_catchup(dir, pass.as_bytes(), &key, request.trim(), contacts[0])
    } else {
        wbg_daemon::config::export_device_history(dir, pass.as_bytes(), &key, request.trim(), &contacts)
    }
        .map_err(|_| "Cannot export. Close the client and check the vault, approval, request age and selection. Use the latest original vault. If the selection is too large, try fewer chats.")?;
    super::dm_files::write_envelope(destination, &envelope)?;
    println!("Transfer the entire encrypted folder to the requesting device privately.");
    Ok(())
}

fn linked_history(
    action: &str,
    db: &VaultDb,
    folder: Option<&Path>,
    qr: bool,
) -> Result<(), String> {
    match action {
        "roster-show" => {
            let view = db
                .linked_device_roster()
                .map_err(vault_error)?
                .ok_or("No saved device list. Request an update first.")?;
            println!(
                "Last received device list, revision {}. This may be out of date.\nOriginal device {}",
                view.revision,
                hex::encode(view.primary)
            );
            for key in view.approved {
                println!("Approved {}", hex::encode(key));
            }
        }
        "history-request" | "history-start" | "history-continue" => {
            let code = match action {
                "history-start" => db.request_linked_catchup(None, now()),
                "history-continue" => {
                    let id = read_hidden_passphrase(
                        "Enter the contact ID of a saved full chat (hidden) ",
                    )?;
                    db.request_linked_catchup(Some(id.trim()), now())
                }
                _ => db.request_linked_history(now()),
            }
            .map_err(vault_error)?;
            display(db.device_link_state(now()).map_err(vault_error)?, false);
            println!("Update request (15 minutes, replaces any earlier request)");
            print_code(&code, qr);
        }
        "history-import" => {
            let envelope = super::dm_files::read_envelope(folder.ok_or(USAGE)?)?;
            if read_hidden_passphrase(
                "Type IMPORT to update the device list and refresh the included conversations (hidden) ",
            )?
            .as_str()
                != "IMPORT"
            {
                return Err("Cancelled. The saved copy is unchanged.".into());
            }
            let update = wbg_daemon::device_history::import(db, &envelope)
                .map_err(|_| "Cannot verify this transfer. Use the requesting device within 15 minutes. A copy can be imported once.")?;
            println!(
                "Saved device list revision {}. Use roster-show to review it.",
                update.roster.revision
            );
            if update.contacts_only > 0 {
                println!(
                    "Updated {} contact names and IDs without replacing their saved texts.",
                    update.contacts_only
                );
            }
            if update.kept_names > 0 {
                println!(
                    "Kept names from shared history ({}). Sync again to check for later changes.",
                    update.kept_names
                );
            }
            if let Some(more) = update.histories.first().and_then(|h| h.catch_up) {
                if db
                    .history_sync_configured(&update.histories[0].contact)
                    .map_err(vault_error)?
                {
                    println!(
                        "Automatic refresh configured. Run history-sync on the approved router to receive updates."
                    );
                } else if more {
                    println!("Page saved. Request the next page with history-continue.");
                } else {
                    println!(
                        "Caught up through this export. Use history-continue for later changes."
                    );
                }
            } else if !update.histories.is_empty() {
                let count: usize = update.histories.iter().map(|h| h.messages.len()).sum();
                println!(
                    "Saved {count} texts. Refreshed {} conversations. Use history-list to review them.",
                    update.histories.len()
                );
            }
        }
        "history-list" => {
            let contacts = db.linked_contacts().map_err(vault_error)?;
            println!("{} saved conversations", contacts.len());
            for item in &contacts {
                let suffix = if db
                    .history_sync_configured(&item.contact)
                    .map_err(vault_error)?
                {
                    " — automatic refresh configured"
                } else {
                    ""
                };
                println!("{:?} ({}){suffix}", item.alias, item.contact);
            }
        }
        "history-show" | "history-open" | "history-page" | "history-forget"
        | "history-disconnect" => {
            return saved_history(action, db);
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn saved_history(action: &str, db: &VaultDb) -> Result<(), String> {
    let contact = if action == "history-show" {
        None
    } else {
        let input = read_hidden_passphrase("Enter a saved contact ID (hidden) ")?;
        Some(
            AccountId::from_wbg0_string(input.trim())
                .map_err(|_| "Invalid contact ID.")?
                .to_wbg0_string(),
        )
    };
    if action == "history-disconnect" {
        let id = contact.as_deref().ok_or(USAGE)?;
        println!(
            "Disconnect {id} from automatic refresh on this device? Reconnecting requires a new history-share transfer."
        );
        if read_hidden_passphrase("Type DISCONNECT to keep the texts and stop checking (hidden) ")?
            .as_str()
            != "DISCONNECT"
        {
            return Err("Cancelled.".into());
        }
        db.disconnect_history(id).map_err(vault_error)?;
        println!("Disconnected. Use history-stop on the original to withdraw the grant.");
        return Ok(());
    }
    if action == "history-forget" {
        let id = contact.as_deref().ok_or(USAGE)?;
        println!("Remove the local copy for {id} and cancel any outstanding update request?");
        if read_hidden_passphrase("Type REMOVE to confirm (hidden) ")?.as_str() != "REMOVE" {
            return Err("Cancelled. The saved copy is unchanged.".into());
        }
        db.forget_linked_history(id).map_err(vault_error)?;
        println!("Removed from this linked device.");
        return Ok(());
    }
    let page = if action == "history-page" {
        read_hidden_passphrase("Enter the page number, starting at 1 for newest (hidden) ")?
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or("Use a positive page number.")?
    } else {
        1
    };
    let history = db
        .linked_history_page(contact.as_deref(), u64::from(page - 1) * 50)
        .map_err(|_| "No readable conversation copy on this device.")?;
    // Escape untrusted message text and aliases, including terminal controls.
    println!(
        "Read-only copy with {:?} ({})",
        history.alias, history.contact
    );
    for item in &history.messages {
        println!(
            "{} {} {:?}",
            item.created_at_ms,
            if item.outgoing { "You" } else { "Contact" },
            item.body
        );
    }
    if history.older {
        println!(
            "For older saved texts, use history-page and choose page {}.",
            u64::from(page) + 1
        );
    }
    if history.catch_up == Some(true) {
        println!("Use history-continue to request more changes from the original device.");
    }
    Ok(())
}

fn list(dir: &Path) -> Result<(), String> {
    let pass = password("Stop the original client first. Original vault passphrase (hidden) ")?;
    let roster = wbg_daemon::config::device_link_roster(dir, pass.as_bytes())
        .map_err(|_| "Check the original vault folder and passphrase, and close the client before listing approvals.")?;
    println!(
        "{} approvals. Only the other device can confirm completion.",
        roster.approved.len()
    );
    if !roster.paused.is_empty() {
        println!(
            "Paused approvals cannot share history or authorize new inboxes here. Check for missed revocations in the desktop app or revoke the device and link a fresh profile."
        );
    }
    for device in roster.approved {
        let status = if roster.paused.contains(&device) {
            "Paused "
        } else {
            ""
        };
        println!("{status}{}", hex::encode(device));
    }
    for device in roster.revoked {
        println!("Recently revoked {}", hex::encode(device));
    }
    Ok(())
}

fn device_options<'a>(
    action: &str,
    options: &'a [String],
) -> Result<(Option<&'a Path>, bool), String> {
    match (action, options) {
        (
            "history-import" | "history-export" | "history-share" | "roster-export"
            | "contacts-export" | "mixed-export",
            [path],
        ) if !path.is_empty() && !path.starts_with('-') => Ok((Some(Path::new(path)), false)),
        (
            "request" | "show" | "approve" | "revoke" | "history-request" | "history-start"
            | "history-continue",
            [flag],
        ) if flag == "--qr" => Ok((None, true)),
        (
            "request" | "show" | "finish" | "approve" | "list" | "revoke" | "apply-revocation"
            | "history-request" | "roster-show" | "history-show" | "history-list" | "history-open"
            | "history-forget" | "history-start" | "history-continue" | "history-page"
            | "history-stop" | "history-disconnect",
            [],
        ) => Ok((None, false)),
        _ => Err(USAGE.into()),
    }
}

pub(super) fn run(args: &[String]) -> Result<ExitCode, String> {
    let [action, path, options @ ..] = args else {
        return Err(USAGE.into());
    };
    if path.is_empty() || path.starts_with('-') {
        return Err(USAGE.into());
    }
    if matches!(action.as_str(), "to-code" | "from-code") {
        return super::device_chat::convert(action, Path::new(path), options);
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() || !io::stderr().is_terminal() {
        return Err(
            "Use a private interactive terminal on each device. Do not redirect the codes.".into(),
        );
    }
    if matches!(action.as_str(), "chat" | "peer") {
        return super::device_chat::run(action == "peer", &args[1..]);
    }
    if action == "retire-storage" {
        retire_storage(Path::new(path), options)?;
        return Ok(ExitCode::SUCCESS);
    }
    if action == "history-sync" {
        let once = match options {
            [] => false,
            [flag] if flag == "--once" => true,
            _ => return Err(USAGE.into()),
        };
        sync_history(Path::new(path), once)?;
        return Ok(ExitCode::SUCCESS);
    }
    let (folder, qr) = device_options(action, options)?;
    println!("Device link preview. Regular chats and recovery remain on the original device.");
    let dir = Path::new(path);
    let target = dir.join("device-link");
    match action.as_str() {
        "approve" => approve(dir, qr)?,
        "revoke" => revoke(dir, qr)?,
        "history-stop" => stop_sharing(dir)?,
        "history-export" | "roster-export" | "contacts-export" | "mixed-export"
        | "history-share" => {
            export_history(dir, folder.ok_or(USAGE)?, action)?;
        }
        "list" => list(dir)?,
        "request" => {
            let pass = password("Choose a separate passphrase for this device (hidden) ")?;
            if *password("Confirm the new passphrase (hidden) ")? != *pass {
                return Err("The passphrases did not match.".into());
            }
            std::fs::DirBuilder::new().mode(0o700).create(dir)
                .map_err(|_| "Choose a new folder under an existing private directory. Use show for a saved request.")?;
            display(
                VaultDb::new_device_link(&target, pass.as_bytes(), now()).map_err(vault_error)?,
                qr,
            );
        }
        _ => {
            let pass = password("New device passphrase (hidden) ")?;
            let db = wbg_daemon::config::open_device_link(&target, pass.as_bytes())
                .map_err(|_| "Check the new device folder, its permissions and the passphrase.")?;
            if action.starts_with("history-") || action == "roster-show" {
                linked_history(action, &db, folder, qr)?;
                return Ok(ExitCode::SUCCESS);
            }
            if action == "finish" {
                let code = read_hidden_passphrase(
                    "Paste the approval from your original device (hidden) ",
                )?;
                let expected = read_hidden_passphrase(
                    "Enter the full account ID directly from the original device (hidden) ",
                )?;
                let account = AccountId::from_wbg0_string(expected.trim())
                    .map_err(|_| "Invalid account ID.")?;
                db.finish_device_link(code.trim(), account, now())
                    .map_err(vault_error)?;
            } else if action == "apply-revocation" {
                let notice = read_hidden_passphrase(
                    "Paste the original account’s signed revocation notice (hidden) ",
                )?;
                db.apply_device_revocation(notice.trim())
                    .map_err(vault_error)?;
            }
            display(db.device_link_state(now()).map_err(vault_error)?, qr);
        }
    }
    Ok(ExitCode::SUCCESS)
}
