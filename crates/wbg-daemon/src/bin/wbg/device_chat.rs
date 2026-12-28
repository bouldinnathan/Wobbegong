//! Private exchanges between a linked device and a verified peer.
use super::{dm_files, read_hidden_passphrase, valid_passphrase_input};
use std::{path::Path, process::ExitCode};
use wbg_crypto::AccountId;
use wbg_daemon::{
    DaemonError,
    device_chat::{Command, run as execute},
};
use wbg_overlay::SealedEnvelope;
use wbg_vault::vault::device_link::chat::{Action, InboxDuration, Outcome};
use zeroize::Zeroizing;

const USAGE: &str = "See wbg --help for device chat and peer commands. Use separate private folders for each handoff.";

// One local, script-free page. Only a fixed label, frame numbers and QR
// coordinates reach the output. Never embed a folder name or a raw code.
fn camera_page(dir: &Path, kind: &str) -> Result<ExitCode, String> {
    use std::io::{self, BufWriter, Write};
    let packet = dm_files::read_envelope(dir)?;
    let frames = wbg_daemon::device_chat::offline_camera_frames(&packet, kind)
        .ok_or("This packet does not fit the camera format. Use the private text file instead.")?;
    let write_page = || -> io::Result<()> {
        let mut out = BufWriter::new(io::stdout().lock());
        writeln!(
            out,
            r#"<!doctype html><html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Wobbegong · Offline {kind}</title>
<style>html{{scroll-snap-type:y mandatory;background:#11252e;color:white;font:1rem system-ui;text-align:center}}
body{{margin:0}}section{{height:100vh;display:grid;justify-items:center;align-content:space-evenly;scroll-snap-align:start}}
svg{{width:min(94vw,74vh);background:white;shape-rendering:crispEdges}}strong{{font-size:1.25rem}}</style>"#
        )?;
        for (index, rows) in frames.iter().enumerate() {
            let part = index + 1;
            let size = rows.len() + 8;
            writeln!(
                out,
                r#"<section><strong>Scan offline {kind} · Part {part} of {}</strong>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" role="img" aria-label="Offline {kind} part {part}">
<rect width="100%" height="100%" fill="white"/><path d=""#,
                frames.len()
            )?;
            for (y, row) in rows.iter().enumerate() {
                for (x, cell) in row.bytes().enumerate() {
                    if cell == b'1' {
                        write!(out, "M{} {}h1v1h-1z", x + 4, y + 4)?;
                    }
                }
            }
            let hint = if part < frames.len() {
                "Keep the camera open. Scroll down for the next part."
            } else {
                "Check the contact and device on the phone before confirming."
            };
            writeln!(out, r#""/></svg><span>{hint}</span></section>"#)?;
        }
        writeln!(out, "</html>")?;
        out.flush()
    };
    write_page().map_err(|_| "Could not write the QR page. Discard any partial output.")?;
    Ok(ExitCode::SUCCESS)
}

// Convert only ciphertext. This operation never opens a vault, reads a
// passphrase, interprets the payload or prints a code to a terminal.
pub(super) fn convert(action: &str, dir: &Path, options: &[String]) -> Result<ExitCode, String> {
    use std::io::{self, IsTerminal, Read, Write};
    use wbg_daemon::device_chat::{CODE_LIMIT, from_code, to_code};
    const BAD: &str = "Use one complete WBG-DEVICE-TEXT-1 code from a private file.";
    if let [consent, flag, kind] = options
        && action == "to-code"
        && consent == "--consent"
        && flag == "--offline-qr"
        && matches!(kind.as_str(), "request" | "approval" | "text")
    {
        if io::stdout().is_terminal() {
            return Err("Redirect the QR page to a new private HTML file.".into());
        }
        return camera_page(dir, kind);
    }
    if options != ["--consent"] {
        return Err(USAGE.into());
    }
    match action {
        "to-code" if !io::stdout().is_terminal() => {
            let code = Zeroizing::new(to_code(&dm_files::read_envelope(dir)?).map_err(|_| BAD)?);
            writeln!(io::stdout().lock(), "{}", code.as_str())
                .map_err(|_| "Cannot write the complete code.")?;
        }
        "from-code" if !io::stdin().is_terminal() => {
            let mut input = Zeroizing::new(String::new());
            io::stdin()
                .take((CODE_LIMIT + 3) as u64)
                .read_to_string(&mut input)
                .map_err(|_| BAD)?;
            let line = input
                .strip_suffix("\r\n")
                .or_else(|| input.strip_suffix('\n'))
                .unwrap_or(&input);
            dm_files::write_envelope(dir, &from_code(line).map_err(|_| BAD)?)?;
        }
        _ => {
            return Err(
                "Redirect the code to or from a private file. Never type a code into the shell."
                    .into(),
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn folders<'a>(
    peer: bool,
    action: &str,
    paths: &'a [String],
) -> Result<(Option<&'a Path>, Option<&'a Path>), String> {
    if paths.iter().any(|p| p.is_empty() || p.starts_with('-')) {
        return Err(USAGE.into());
    }
    match (peer, action, paths) {
        (true, "replace-inbox", [input, output])
        | (false, "approve" | "approve-live" | "approve-sync" | "approve-inbox", [input, output]) => {
            Ok((Some(Path::new(input)), Some(Path::new(output))))
        }
        (true, "accept" | "accept-live" | "accept-sync" | "accept-inbox", [input])
        | (false, "finish-inbox", [input])
        | (_, "read", [input]) => Ok((Some(Path::new(input)), None)),
        (
            false,
            "request" | "request-live" | "request-sync" | "request-inbox" | "renew-inbox",
            [output],
        )
        | (_, "send" | "retry", [output]) => Ok((None, Some(Path::new(output)))),
        (false, "inbox" | "cancel-inbox", [])
        | (true, "revoke", [])
        | (_, "show" | "live" | "sync", []) => Ok((None, None)),
        _ => Err(USAGE.into()),
    }
}

fn confirm(
    contact: AccountId,
    device: Option<[u8; 32]>,
    action: &str,
) -> Result<InboxDuration, String> {
    println!("Contact account {contact}");
    if let Some(key) = device {
        println!("Linked device {}", hex::encode(key));
    }
    if action.ends_with("live") || action.ends_with("sync") {
        println!(
            "The contact's terminal checks for a signed revocation through this router every 12 seconds. The original desktop can tell when the chat is active. If it is offline, access can continue until the notice arrives or the grant expires."
        );
    }
    if action.ends_with("inbox") {
        println!(
            "Disposable accounts only. New plain texts from this contact can reach this device while the original is offline. Signed replies are saved and can sync later. The router sees addresses and timing. Access can continue until a revocation arrives or the selected period ends."
        );
        if action == "cancel-inbox" {
            return match read_hidden_passphrase("Wait 15 minutes and confirm the contact never accepted this renewal. Discarding it after acceptance can prevent delivery until expiry. Type DISCARD (hidden) ")?.as_str() {
                "DISCARD" => Ok(InboxDuration::Preview),
                _ => Err("Cancelled.".into()),
            };
        }
        if action == "renew-inbox" {
            println!(
                "Finish pending replies first. Replies pause until you import the contact's confirmation or discard this draft."
            );
        }
        if action == "replace-inbox" {
            println!(
                "This replaces the previous inbox for this device. Let it receive outstanding texts first. Repeat with the same approval to recover a lost confirmation."
            );
        }
        if matches!(action, "accept-inbox" | "replace-inbox") {
            println!(
                "For the first minute after acceptance, your regular client can send an encrypted setup signal so the linked device can send first."
            );
        }
        if !matches!(action, "inbox" | "finish-inbox") {
            println!(
                "Request, approve and accept within 15 minutes. Select the same option on each profile, counted from the request. Verify the IDs and router independently. Options ending in REPLIES let the contact copy new replies between separately approved devices for this chat on the same router until either approval ends. Update both device lists first."
            );
            return match read_hidden_passphrase(
                "Type INBOX for 15 minutes, DAY for 24 hours or FULLDAY for 24 hours plus 15 minutes. To share linked replies for those durations, type REPLIES, DAYREPLIES or FULLDAYREPLIES respectively (hidden) ",
            )?
            .as_str()
            {
                "INBOX" => Ok(InboxDuration::Preview),
                "REPLIES" => Ok(InboxDuration::PreviewWithReplies),
                "DAY" => Ok(InboxDuration::OneDay),
                "DAYREPLIES" => Ok(InboxDuration::OneDayWithReplies),
                "FULLDAY" => Ok(InboxDuration::DayWithSetup),
                "FULLDAYREPLIES" => Ok(InboxDuration::DayWithSetupAndReplies),
                _ => Err("Cancelled.".into()),
            };
        }
        if read_hidden_passphrase(
            "Verify the IDs and router independently. Type INBOX to continue (hidden) ",
        )?
        .as_str()
            != "INBOX"
        {
            return Err("Cancelled.".into());
        }
    } else if action.ends_with("sync") {
        println!(
            "Disposable accounts only. Delivered texts are signed and saved in both accounts and on the linked device. Copies can sync after the 15-minute session ends. Revoking access does not erase saved texts. The router sees connection addresses."
        );
        if read_hidden_passphrase(
            "Verify the IDs and router independently. Type SAVE to sync (hidden) ",
        )?
        .as_str()
            != "SAVE"
        {
            return Err("Cancelled.".into());
        }
    } else if action.ends_with("live") {
        println!(
            "Live preview for disposable accounts. The router sees each connection's address. Approval expires 15 minutes from the request. Revocation requires a signed notice on each endpoint."
        );
        if read_hidden_passphrase(
            "Verify the IDs and router independently. Type LIVE to proceed (hidden) ",
        )?
        .as_str()
            != "LIVE"
        {
            return Err("Cancelled.".into());
        }
    } else if matches!(action, "approve" | "accept" | "request") {
        println!(
            "Only proceed on disposable accounts. This allows offline texts for 15 minutes from request creation. A revocation takes effect on another device only when its signed notice arrives."
        );
        if read_hidden_passphrase(
            "Check the IDs independently and type ALLOW to continue (hidden) ",
        )?
        .as_str()
            != "ALLOW"
        {
            return Err("Cancelled. No session created.".into());
        }
    }
    Ok(InboxDuration::Preview)
}

fn output(result: Outcome, destination: Option<&Path>, action: &str) -> Result<ExitCode, String> {
    match result {
        Outcome::SavedHistory => println!(
            "Open the regular conversation or use device history-open on the linked device to read saved texts."
        ),
        Outcome::Live(_) => return Err(USAGE.into()),
        Outcome::Sealed(bytes) => {
            let envelope =
                SealedEnvelope::from_wire_bytes(bytes).map_err(|_| "Invalid sealed transfer.")?;
            dm_files::write_envelope(destination.ok_or(USAGE)?, &envelope).map_err(|err| {
                if matches!(action, "send" | "retry") {
                    format!("{err} Use retry with a new folder before sending another text.")
                } else {
                    err.to_string()
                }
            })?;
            println!(
                "{}",
                match action {
                    "replace-inbox" =>
                        "Give this confirmation privately to the linked device. They must use finish-inbox before checking the replacement inbox.",
                    "request" | "request-live" | "request-sync" | "request-inbox"
                    | "renew-inbox" => "Give the encrypted request folder to your original device.",
                    "approve-inbox" =>
                        "Give the approval to the verified contact. Use replace-inbox for a renewal or accept-inbox for a first request.",
                    "approve" | "approve-live" | "approve-sync" =>
                        "Give the encrypted approval folder to the verified contact. They must accept and send the first text.",
                    _ =>
                        "Transfer the encrypted folder privately. Delivery has not been confirmed.",
                }
            );
        }
        Outcome::Accepted if action == "finish-inbox" => {
            println!("Renewal confirmed. Open device chat inbox now to start sending.");
        }
        Outcome::Accepted if action == "cancel-inbox" => {
            println!("Renewal draft discarded. The previous expiry still applies.");
        }
        Outcome::Accepted if action == "accept-inbox" => {
            println!(
                "Inbox approved. Reopen the regular client now to send the encrypted setup signal. If the linked device misses it, send a plain text."
            );
        }
        Outcome::Accepted if action == "accept-sync" => {
            println!("Saved chat approved. Open device peer sync to send the first text.");
        }
        Outcome::Accepted if action == "accept-live" => {
            println!("Session accepted. Open device peer live to send the first text.");
        }
        Outcome::Accepted => {
            println!("Session accepted. Use device peer send to send the first text.");
        }
        Outcome::Revoked => {
            println!("The linked key is permanently blocked here for this account.");
        }
        Outcome::Messages(texts) => {
            if texts.is_empty() {
                println!("No texts in this session yet.");
            }
            for text in texts {
                println!(
                    "{} {:?}",
                    if text.outgoing { "You" } else { "Contact" },
                    text.body
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn router_pin(
    dir: &str,
    action: &str,
    spec: &mut Zeroizing<String>,
) -> Result<Option<[u8; 32]>, String> {
    if !["live", "sync", "inbox"]
        .iter()
        .any(|suffix| action.ends_with(suffix))
    {
        return Ok(None);
    }
    *spec = read_hidden_passphrase("Pinned test router IPv4:port#key (hidden) ")?;
    let key = wbg_daemon::device_live::pin(Path::new(dir), spec.trim())
        .map_err(|_| "Check the pinned test router and profile network settings.")?;
    println!("Router public key {}", hex::encode(key));
    Ok(Some(key))
}

fn device_id() -> Result<[u8; 32], String> {
    let id = read_hidden_passphrase("Enter the full device ID from the linked screen (hidden) ")?;
    let mut key = [0; 32];
    hex::decode_to_slice(id.trim(), &mut key).map_err(|_| "Invalid device ID.")?;
    Ok(key)
}

fn exchange_error(err: &DaemonError, action: &str) -> &'static str {
    match err {
        DaemonError::DataDirInUse => "Stop the client before using this profile.",
        DaemonError::InvalidPassphrase => "Incorrect passphrase.",
        _ if action == "replace-inbox" => {
            "Check the renewal approval, IDs, router and duration. Ask the linked device to collect queued texts before trying again."
        }
        _ if action == "renew-inbox" => {
            "Check the contact and pinned router. Confirm pending replies first. After expiry, use request-inbox."
        }
        _ if action == "finish-inbox" => {
            "Check the contact and router. Ask the contact to reissue the confirmation with the same approval."
        }
        _ if action == "cancel-inbox" => {
            "Only discard a pending renewal after its 15-minute setup window and before expiry."
        }
        _ if action.ends_with("inbox") => {
            "Check the IDs, router and matching duration. Complete setup within 15 minutes. After expiry, repeat all three steps."
        }
        _ => {
            "Cannot complete this exchange. Check the two IDs, verification, device approval and 15-minute window. Use an unused packet. The contact sends first."
        }
    }
}

pub(super) fn run(peer: bool, args: &[String]) -> Result<ExitCode, String> {
    let [action, dir, paths @ ..] = args else {
        return Err(USAGE.into());
    };
    if dir.is_empty() || dir.starts_with('-') {
        return Err(USAGE.into());
    }
    let (input, destination) = folders(peer, action, paths)?;
    let envelope = input.map(dm_files::read_envelope).transpose()?;
    let wire = || {
        envelope
            .as_ref()
            .map(SealedEnvelope::as_wire_bytes)
            .ok_or(USAGE)
    };
    println!(
        "Device text preview. Stop any client that uses this profile. Use private terminals and test accounts only."
    );
    let account = read_hidden_passphrase(if peer {
        "Verified original account ID (hidden) "
    } else {
        "Verified contact account ID (hidden) "
    })?;
    let contact = AccountId::from_wbg0_string(account.trim()).map_err(|_| "Invalid account ID.")?;
    let device = if peer
        || matches!(
            action.as_str(),
            "approve" | "approve-live" | "approve-sync" | "approve-inbox"
        ) {
        Some(device_id()?)
    } else {
        None
    };
    let mut spec = Zeroizing::new(String::new());
    let relay = router_pin(dir, action, &mut spec)?;
    let duration = confirm(contact, device, action)?;
    let pass = read_hidden_passphrase("This profile’s passphrase (hidden) ")?;
    if !valid_passphrase_input(&pass) {
        return Err("Invalid passphrase.".into());
    }
    let text = match action.as_str() {
        "send" => read_hidden_passphrase("One line of text, at most 2048 UTF-8 bytes (hidden) ")?,
        "revoke" => {
            read_hidden_passphrase("Signed revocation notice from the original account (hidden) ")?
        }
        _ => Zeroizing::new(String::new()),
    };
    let command = match action.as_str() {
        "live" | "sync" | "inbox" => {
            return live(
                Path::new(dir),
                pass.as_bytes(),
                contact,
                device,
                if action == "inbox" {
                    wbg_daemon::device_live::Mode::Inbox(spec.trim())
                } else if action == "sync" {
                    wbg_daemon::device_live::Mode::Saved(spec.trim())
                } else {
                    wbg_daemon::device_live::Mode::Temporary(spec.trim())
                },
            );
        }
        "approve-inbox" => {
            Command::ApproveInbox(device.ok_or(USAGE)?, wire()?, relay.ok_or(USAGE)?, duration)
        }
        "approve-sync" => Command::ApproveSync(device.ok_or(USAGE)?, wire()?, relay.ok_or(USAGE)?),
        "approve-live" => Command::ApproveLive(device.ok_or(USAGE)?, wire()?, relay.ok_or(USAGE)?),
        "approve" => Command::Approve(device.ok_or(USAGE)?, wire()?),
        "revoke" => Command::Revoke(device.ok_or(USAGE)?, text.trim()),
        other => {
            let op = match other {
                "accept-inbox" => Action::AcceptInbox(wire()?, relay.ok_or(USAGE)?, duration),
                "renew-inbox" => Action::RenewInbox(relay.ok_or(USAGE)?, duration),
                "replace-inbox" => Action::ReplaceInbox(wire()?, relay.ok_or(USAGE)?, duration),
                "finish-inbox" => Action::FinishInbox(wire()?, relay.ok_or(USAGE)?),
                "cancel-inbox" => Action::CancelInbox(relay.ok_or(USAGE)?),
                "request-inbox" => Action::RequestInbox(relay.ok_or(USAGE)?, duration),
                "accept-sync" => Action::AcceptSync(wire()?, relay.ok_or(USAGE)?),
                "request-sync" => Action::RequestSync(relay.ok_or(USAGE)?),
                "accept-live" => Action::AcceptLive(wire()?, relay.ok_or(USAGE)?),
                "request-live" => Action::RequestLive(relay.ok_or(USAGE)?),
                "accept" => Action::Accept(wire()?),
                "request" => Action::Request,
                "send" => Action::Send(&text),
                "read" => Action::Read(wire()?),
                "retry" => Action::Retry,
                "show" => Action::Show,
                _ => return Err(USAGE.into()),
            };
            match device {
                Some(key) => Command::Peer(key, op),
                None => Command::Linked(op),
            }
        }
    };
    let result = execute(Path::new(dir), pass.as_bytes(), contact, command)
        .map_err(|err| exchange_error(&err, action))?;
    output(result, destination, action)
}

fn live(
    dir: &Path,
    pass: &[u8],
    contact: AccountId,
    device: Option<[u8; 32]>,
    mode: wbg_daemon::device_live::Mode<'_>,
) -> Result<ExitCode, String> {
    use std::io::{self, BufRead};
    use wbg_daemon::device_live::{self, Event};
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let mut sender = Some(tx);
    device_live::run(dir,pass,contact,device,mode,rx,|event|match event{
        Event::Connected=>{
            if matches!(mode, device_live::Mode::Inbox(_)) {
                println!("Connected. Wait for inbox setup or a contact text. Text is visible in this terminal. Enter one line to send or /quit to exit.");
            } else {
                println!("Connected. The contact sends first. Text is visible in this terminal. Enter one line to send or /quit to exit.");
            }
            if let Some(tx)=sender.take(){
                std::thread::spawn(move||{
                    for line in io::stdin().lock().lines().map_while(Result::ok){
                        if line=="/quit" || tx.blocking_send(Zeroizing::new(line)).is_err(){break;}
                    }
                });
            }
        }
        Event::InboxReady=>println!("Inbox ready. You can send a text."),
        Event::InboxPaused=>println!("Device list changed. Sending and retries paused. Renew this inbox before replying."),
        Event::LinkedReply=>println!("Saved a reply from another linked device."),
        Event::Busy=>println!("Text was not queued. Wait for setup, a text or a receipt and use 1–2048 UTF-8 bytes."),
        Event::Queued=>println!("Queued. Waiting for the other device."),
        Event::Delivered=>println!("Delivered."),
        Event::Revoked=>println!("The original account revoked this device. The chat has ended."),
        Event::CheckUnavailable=>println!("Could not send a revocation check. Retrying. A revoked device may retain access until the notice arrives or the grant expires."),
        Event::Incoming(body)=>println!("Contact {body:?}"),
    }).map_err(|_|"Session unavailable or ended. Check the grant, router, credentials and network settings. Reopen before expiry to retry unconfirmed delivery.")?;
    Ok(ExitCode::SUCCESS)
}
