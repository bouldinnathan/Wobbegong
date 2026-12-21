//! Router ownership uses the local daemon capability on each machine.
//! Ordinary relay invitations and browser pairing do not grant control.
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use super::{ipc_error_code, send_ipc_request};

const CLAIM: &str = "/api/v1/host/router-claim";
const NODES: &str = "/api/v1/host/nodes";
const BAD_REPLY: &str = "Unexpected reply. Check the link status before retrying.";
const CLAIM_USAGE: &str = "Use wbg router claim [start|status|approve|cancel] or wbg router unclaim. Enter codes only at the prompt.";
const NODES_USAGE: &str = "Use wbg nodes manage, link, list, label ID, status ID, report [ID], traffic ID, pause ID, resume ID, unlink ID or forget ID. To check one file, use wbg nodes report ID --verify-copy MESSAGE_ID ATTACHMENT_INDEX --consent. Enter invitations and labels only at the prompt.";

fn require_terminal() -> Result<(), String> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(
            "Use a private interactive terminal without input or output redirection.".into(),
        );
    }
    Ok(())
}

fn confirm(message: &str) -> Result<(), String> {
    require_terminal()?;
    println!("{message}");
    print!("Type yes to continue or press Enter to cancel. ");
    let mut answer = String::new();
    io::stdout()
        .flush()
        .and_then(|()| io::stdin().read_line(&mut answer))
        .map_err(|_| "Could not read your confirmation.")?;
    if !answer.trim().eq_ignore_ascii_case("yes") {
        return Err("Cancelled. No request sent.".into());
    }
    Ok(())
}

fn hidden(prompt: &str) -> Result<Zeroizing<String>, String> {
    require_terminal()?;
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|_| "Could not read the hidden terminal prompt.".into())
}

fn valid_invitation(value: &str) -> bool {
    let Some(encoded) = value.strip_prefix("wbclaim1-") else {
        return false;
    };
    let mut bytes = Zeroizing::new([0_u8; 64]);
    encoded.len() == 86
        && matches!(
            URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes[..]),
            Ok(64)
        )
}

fn valid_id(id: &str) -> bool {
    id.strip_prefix("router-").is_some_and(|suffix| {
        suffix.len() == 16
            && suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn valid_code(code: &str) -> bool {
    code.len() == 8 && code.bytes().all(|b| b.is_ascii_digit())
}

fn take_secret(body: &mut Value, key: &str) -> Zeroizing<String> {
    match body.get_mut(key) {
        Some(Value::String(value)) => Zeroizing::new(std::mem::take(value)),
        _ => Zeroizing::new(String::new()),
    }
}

fn post(dir: &Path, path: &str, mut body: Value) -> Result<Value, String> {
    let request = send_ipc_request(dir, "POST", path, Some(&body));
    for key in ["code", "invitation"] {
        if let Some(Value::String(secret)) = body.get_mut(key) {
            secret.zeroize();
        }
    }
    let (status, reply) = request.map_err(|_| {
        if path == CLAIM {
            "Cannot confirm the request. Check the local router service and run wbg router claim status."
        } else {
            "Cannot confirm the request. Check your local daemon, unlock the account and run wbg nodes list."
        }
    })?;
    if status == 200 {
        return Ok(reply);
    }
    if path == CLAIM && body["action"] == "share-traffic" {
        return Err(match status {
            403 => "Approve a router link first. Check wbg router claim status.",
            409 => "Traffic sharing is already active. Run wbg router traffic to see the time remaining.",
            _ => "Sharing unconfirmed. Run wbg router traffic on the router and check that both installations are up to date.",
        }.into());
    }
    // Never print the daemon response or an argument that could contain a ticket.
    Err(match (status, ipc_error_code(&reply)) {
        (_, "vault_locked") => "Unlock the account and try again.",
        (_, "relay_key_mismatch") => "The saved router key differs. Verify the router fingerprint before continuing.",
        (_, "mesh_access_denied" | "relay_tunnel_required") => "Check the network policy and connect to the approved router first.",
        (400 | 404 | 409, _) if body["action"] == "label" => "Could not confirm the private label. Check that this router is still listed and your account daemon supports labels.",
        (400 | 404, _) if body["action"] == "verify-copy" => "Could not verify the full copy on that router. Check the link, saved DM, attachment index and app versions.",
        (409, _) if body["action"] == "verify-copy" => "The router or attachment is busy or changed. Check the link and try again.",
        (403, _) if path == CLAIM => "Approval refused. Check wbg router claim status. After a wrong or expired code, forget the pending entry on the account and start a fresh claim.",
        (403, _) => "Control refused. Check that this is your linked router. A public router invitation cannot grant control.",
        (404, _) => "No matching link or claim. Check both installations support linking and review the current status.",
        (409, _) if path == CLAIM => "This claim may have expired or the router may already have an owner. Run wbg router claim status.",
        (409, _) => "Check wbg nodes list and the router's claim status. Use a fresh private invitation for an unclaimed router.",
        (408 | 502..=504, _) => "Router unavailable. Check the pinned connection and retry status before changing or forgetting a link.",
        _ => "Could not confirm the change. Check the account and router link status.",
    }.into())
}

pub(super) fn router(dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    let action = match args {
        [cmd] if cmd == "claim" => "start",
        [cmd, action]
            if cmd == "claim"
                && matches!(action.as_str(), "start" | "status" | "approve" | "cancel") =>
        {
            action.as_str()
        }
        [cmd] if cmd == "unclaim" => "revoke",
        _ => return Err(CLAIM_USAGE.into()),
    };
    let mut body = json!({ "action": action });
    match action {
        "start" => require_terminal()?,
        "approve" => {
            let mut code = hidden(
                "Enter the eight digits shown by wbg nodes link on your own account (hidden) ",
            )?;
            if !valid_code(&code) {
                return Err("Enter all eight digits, including any leading zeroes.".into());
            }
            body["code"] = Value::String(std::mem::take(&mut *code));
        }
        "revoke" => confirm(
            "Revoke the linked account's control? The router keeps its identity and stored data.",
        )?,
        _ => {}
    }
    let mut reply = post(dir, CLAIM, body)?;
    let invitation = take_secret(&mut reply, "invitation");
    let state = reply["state"].as_str().ok_or(BAD_REPLY)?;
    if action == "start" && state == "offered" {
        let seconds = reply["expires_in_seconds"].as_u64().ok_or(BAD_REPLY)?;
        if !valid_invitation(&invitation) || seconds == 0 {
            return Err(BAD_REPLY.into());
        }
        println!("Keep this invitation private. It expires in {seconds} seconds.");
        println!("{}", invitation.as_str());
        println!(
            "On your account device, unlock Wobbegong and connect to this router with its verified key saved. Run wbg nodes link now and paste the invitation at the prompt."
        );
        println!("Then run wbg router claim approve here. Use wbg router claim cancel to cancel.");
    } else if matches!(state, "unclaimed" | "offered" | "pending" | "linked") {
        println!("{}", json!({ "state": state }));
        if !matches!(
            (action, state),
            ("status", _) | ("approve", "linked") | ("cancel" | "revoke", "unclaimed")
        ) {
            return Err("Claim change unconfirmed. Check wbg router claim status.".into());
        }
    } else {
        return Err(BAD_REPLY.into());
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) fn traffic_sharing(dir: &Path, share: bool) -> Result<ExitCode, String> {
    let action = if share {
        confirm(
            "Share live forwarding, mailbox collection and media service totals, including byte counts, with the linked account only?\n\
             Sharing starts now and lasts up to one hour. Earlier activity stays private. Repeated reads may reveal when traffic occurs. These counts earn no credit.\n\
             End sharing early with wbg router traffic stop-sharing.",
        )?;
        "share-traffic"
    } else {
        "stop-sharing"
    };
    let reply = post(dir, CLAIM, json!({ "action": action }))?;
    let state = reply["state"].as_str().ok_or(BAD_REPLY)?;
    let seconds = reply["sharing_seconds_left"].as_u64().ok_or(BAD_REPLY)?;
    if !matches!(
        (share, state, seconds),
        (true, "sharing", 1..=3600) | (false, "private", 0)
    ) {
        return Err("Sharing change unconfirmed. Check wbg router traffic on this router.".into());
    }
    println!(
        "{}",
        json!({ "state": state, "sharing_seconds_left": seconds })
    );
    Ok(ExitCode::SUCCESS)
}

fn link(dir: &Path) -> Result<ExitCode, String> {
    let mut invitation = hidden("Paste the private invitation from wbg router claim (hidden) ")?;
    if !valid_invitation(&invitation) {
        return Err("Use a fresh invitation from wbg router claim. A public invitation from wbg router invite only connects to the network.".into());
    }
    confirm(
        "Link this router to the unlocked account? The account can inspect the router and pause or resume new media uploads.",
    )?;
    let mut body = json!({ "action": "link" });
    body["invitation"] = Value::String(std::mem::take(&mut *invitation));
    let mut reply = post(dir, NODES, body)?;
    let code = take_secret(&mut reply, "code");
    let id = reply["id"]
        .as_str()
        .filter(|id| valid_id(id))
        .ok_or(BAD_REPLY)?;
    if reply["state"] != "pending" || !valid_code(&code) {
        return Err(BAD_REPLY.into());
    }
    println!(
        "Link pending for {id}. On the router, run wbg router claim approve and enter this code there."
    );
    println!("{}", code.as_str());
    println!("After approval, run wbg nodes status {id} here.");
    Ok(ExitCode::SUCCESS)
}

fn listed_router(node: &Value) -> Result<(&str, &str), &'static str> {
    let id = node["id"]
        .as_str()
        .filter(|id| valid_id(id))
        .ok_or(BAD_REPLY)?;
    let state = node["state"]
        .as_str()
        .filter(|s| matches!(*s, "linked" | "pending"))
        .ok_or(BAD_REPLY)?;
    Ok((id, state))
}

fn only_router(reply: &Value) -> Result<&str, &'static str> {
    match reply["nodes"].as_array().ok_or(BAD_REPLY)?.as_slice() {
        [] => Err("No saved routers for this account. Link your own router with wbg nodes link."),
        [node] => Ok(listed_router(node)?.0),
        _ => Err(
            "Several routers are saved. Run wbg nodes list, then wbg nodes report ID for one router.",
        ),
    }
}

fn answer(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    let mut line = String::new();
    // At most 40 UTF-8 characters plus the line ending. Never use a prefix
    // of an overlong or interrupted answer as an action or router number.
    io::stdout()
        .flush()
        .and_then(|()| io::stdin().lock().take(162).read_line(&mut line))
        .map_err(|_| "Could not read your choice.")?;
    let text = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .ok_or("Missing or overlong entry. No change requested.")?;
    Ok(text.trim_matches(' ').to_owned())
}

fn valid_label(label: &str) -> bool {
    !label.trim_matches(' ').is_empty()
        && label.chars().count() <= 40
        && label
            .chars()
            .all(|c| c.is_alphanumeric() || " .-_()".contains(c))
}

fn display_label(node: &Value) -> &str {
    match &node["label"] {
        Value::Null => "[no label]",
        Value::String(text) if valid_label(text) => text,
        _ => "[invalid label hidden]",
    }
}

fn label_router(dir: &Path, id: &str) -> Result<ExitCode, String> {
    require_terminal()?;
    println!("Private label for {id}. Saved only in this account's vault.");
    println!(
        "Use up to 40 letters, numbers, spaces, periods, hyphens, underscores or parentheses."
    );
    let mut label = answer("New label, /clear to remove it, or Enter to leave unchanged  ")?;
    if label.is_empty() {
        println!("Label unchanged.");
        return Ok(ExitCode::SUCCESS);
    }
    if label == "/clear" {
        confirm(&format!(
            "Clear the private label for {id}? This keeps the link."
        ))?;
        label.clear();
    } else if !valid_label(&label) {
        return Err("Invalid label. Check the length and allowed characters.".into());
    }
    let reply = post(
        dir,
        NODES,
        json!({"action": "label", "id": id, "label": label}),
    )?;
    let expected = if label.is_empty() {
        "cleared"
    } else {
        "labeled"
    };
    if reply["id"] != id || reply["state"] != expected {
        return Err(BAD_REPLY.into());
    }
    println!(
        "{}",
        if label.is_empty() {
            "Private label cleared."
        } else {
            "Private label saved."
        }
    );
    Ok(ExitCode::SUCCESS)
}

fn select_router<'a>(nodes: &'a [Value], number: &str) -> Result<Option<&'a str>, &'static str> {
    if number.is_empty() {
        return Ok(None);
    }
    let row = number
        .parse::<usize>()
        .ok()
        .filter(|_| number.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| nodes.get(i))
        .ok_or("Choose a router by its number in the list.")?;
    Ok(Some(listed_router(row)?.0))
}

fn manage(reply: &Value) -> Result<Option<(&'static str, &str)>, String> {
    let nodes = reply["nodes"].as_array().ok_or(BAD_REPLY)?;
    if nodes.is_empty() {
        println!("No saved routers. Use wbg nodes link to link your own router.");
        return Ok(None);
    }
    println!("Saved routers · last known link state · private label");
    let mut seen = std::collections::BTreeSet::new();
    for (i, node) in nodes.iter().enumerate() {
        let (id, state) = listed_router(node)?;
        if !seen.insert(id) {
            return Err(BAD_REPLY.into());
        }
        println!("{:>2}. {id}  {state}  {}", i + 1, display_label(node));
    }
    let Some(id) = select_router(nodes, &answer("Router number or Enter to exit  ")?)? else {
        return Ok(None);
    };
    println!("Selected {id}. Type label to rename it locally.");
    println!(
        "Type status for a live check, report for shared activity, or pause or resume for new media uploads. These actions contact the router."
    );
    let action = match answer("Action or Enter to exit  ")?
        .to_ascii_lowercase()
        .as_str()
    {
        "" => return Ok(None),
        "label" | "rename" => "label",
        "status" => "status",
        "report" => "traffic",
        "pause" => "pause",
        "resume" => "resume",
        _ => return Err("Choose label, status, report, pause or resume.".into()),
    };
    Ok(Some((action, id)))
}

fn print_shared_traffic(elapsed: u64, traffic: &Value) {
    println!(
        "Linked router activity over the last {}m {}s",
        elapsed / 60,
        elapsed % 60
    );
    println!(
        "Forwarded envelopes      {} ({} bytes)",
        traffic["forwarded"], traffic["forwarded_bytes"]
    );
    println!(
        "Mailbox collections      {} envelopes",
        traffic["mailbox_collected"]
    );
    println!(
        "Encrypted copies saved   {} ({} bytes)",
        traffic["replicas_stored"], traffic["replica_bytes_stored"]
    );
    println!(
        "Encrypted parts read     {} ({} bytes)",
        traffic["replica_chunks_read"], traffic["replica_bytes_read"]
    );
    println!(
        "Sharing ends in at most {}m {}s.",
        (3600 - elapsed) / 60,
        (3600 - elapsed) % 60
    );
    println!(
        "These router-wide counts overlap and include retries. They do not prove delivery or earn credit."
    );
}

pub(super) fn account(dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    let saved;
    let mut check = None;
    let managing = matches!(args, [cmd] if cmd == "manage");
    let mut report = args.first().is_some_and(|arg| arg == "report");
    let (action, id) = match args {
        [action] if action == "link" => return link(dir),
        [_] if managing => {
            require_terminal()?;
            saved = post(dir, NODES, json!({"action": "list"}))?;
            let Some(selection) = manage(&saved)? else {
                return Ok(ExitCode::SUCCESS);
            };
            report = selection.0 == "traffic";
            selection
        }
        [_] if report => {
            // Resolve only against this local vault. Never poll every router
            // or choose arbitrarily between a pending link and a live one.
            saved = post(dir, NODES, json!({ "action": "list" }))?;
            ("traffic", only_router(&saved)?)
        }
        [_, id] if report && valid_id(id) => ("traffic", id.as_str()),
        [_, id, flag, message, index, consent]
            if report
                && valid_id(id)
                && flag == "--verify-copy"
                && consent == "--consent"
                && !message.is_empty()
                && !message.starts_with('-')
                && message.len() <= 256
                && !message.chars().any(char::is_control)
                && index.bytes().all(|b| b.is_ascii_digit()) =>
        {
            check = Some((message, index.parse::<usize>().map_err(|_| NODES_USAGE)?));
            ("verify-copy", id.as_str())
        }
        [action] if action == "list" => {
            let reply = post(dir, NODES, json!({ "action": "list" }))?;
            let mut nodes = Vec::new();
            for node in reply["nodes"].as_array().ok_or(BAD_REPLY)? {
                // Keep private labels off redirected and scripted output.
                let (id, state) = listed_router(node)?;
                nodes.push(json!({ "id": id, "state": state }));
            }
            println!("{}", json!({ "nodes": nodes }));
            return Ok(ExitCode::SUCCESS);
        }
        [action, id]
            if valid_id(id)
                && matches!(
                    action.as_str(),
                    "label" | "status" | "traffic" | "pause" | "resume" | "unlink" | "forget"
                ) =>
        {
            (action.as_str(), id.as_str())
        }
        _ => return Err(NODES_USAGE.into()),
    };
    match action {
        "label" => return label_router(dir, id),
        "pause" if managing => confirm(&format!(
            "Pause new media uploads on {id}? Existing uploads can finish. Message forwarding continues."
        ))?,
        "resume" if managing => confirm(&format!(
            "Allow new media uploads on {id} again? The operator's local pause or drain still applies."
        ))?,
        "unlink" => confirm(&format!(
            "Revoke this account's control of {id} on the router? Its identity and data stay in place."
        ))?,
        "forget" => confirm(&format!(
            "Remove only the local entry for {id}? The router stays linked unless you revoke access there with wbg router unclaim."
        ))?,
        _ => {}
    }
    let mut body = json!({ "action": action, "id": id });
    if let Some((message, index)) = check {
        body["message_id"] = json!(message);
        body["attachment_index"] = json!(index);
        body["user_consented"] = json!(true);
    }
    let reply = post(dir, NODES, body)?;
    if reply["id"].as_str() != Some(id) {
        return Err(BAD_REPLY.into());
    }
    let state = reply["state"].as_str().ok_or(BAD_REPLY)?;
    let mut output = json!({ "id": id, "state": state });
    let confirmed = match (action, state) {
        ("traffic" | "verify-copy", "linked") => {
            let elapsed = reply["elapsed_seconds"]
                .as_u64()
                .filter(|&n| n < 3600)
                .ok_or(BAD_REPLY)?;
            if reply["verified_for_credit"] != false {
                return Err(BAD_REPLY.into());
            }
            let mut traffic = json!({});
            for key in [
                "forwarded",
                "forwarded_bytes",
                "mailbox_collected",
                "replicas_stored",
                "replica_bytes_stored",
                "replica_chunks_read",
                "replica_bytes_read",
            ] {
                traffic[key] = json!(reply["traffic"][key].as_u64().ok_or(BAD_REPLY)?);
            }
            if report {
                let verified = if action == "verify-copy" {
                    let read = &reply["retrieval"];
                    if read["storage_service"] != "unverified" {
                        return Err(BAD_REPLY.into());
                    }
                    Some((
                        read["verified_remote_bytes"]
                            .as_u64()
                            .filter(|&v| v > 0)
                            .ok_or(BAD_REPLY)?,
                        read["recovery_ms"].as_u64().ok_or(BAD_REPLY)?,
                    ))
                } else {
                    None
                };
                print_shared_traffic(elapsed, &traffic);
                if let Some((bytes, ms)) = verified {
                    println!(
                        "Verified retrieval of this file from the linked router ({bytes} encrypted bytes in {ms} ms)."
                    );
                    println!(
                        "This check adds reads to the totals. It does not verify capacity or continued storage."
                    );
                }
                return Ok(ExitCode::SUCCESS);
            }
            output["traffic"] = traffic;
            output["elapsed_seconds"] = json!(elapsed);
            output["verified_for_credit"] = json!(false);
            true
        }
        ("status" | "pause" | "resume", "linked") => {
            let paused = reply["uploads_paused"].as_bool().ok_or(BAD_REPLY)?;
            let draining = reply["draining"].as_bool().ok_or(BAD_REPLY)?;
            let uptime = reply["uptime_seconds"].as_u64().ok_or(BAD_REPLY)?;
            if managing {
                println!(
                    "Router reached. Running for {}h {}m {}s.",
                    uptime / 3600,
                    uptime / 60 % 60,
                    uptime % 60
                );
                println!(
                    "{}",
                    if draining {
                        "Draining. New uploads are paused."
                    } else if paused {
                        "New media uploads are paused."
                    } else {
                        "New media uploads are enabled within the router's limits."
                    }
                );
            }
            output["uploads_paused"] = json!(paused);
            output["draining"] = json!(draining);
            output["uptime_seconds"] = json!(uptime);
            action == "status" || paused == (action == "pause")
        }
        ("unlink", "unlinked") | ("forget", "forgotten") => true,
        (_, "pending" | "unavailable") => false,
        _ => return Err(BAD_REPLY.into()),
    };
    if !report && !managing {
        println!("{output}");
    }
    if !confirmed {
        match state {
            "pending" => eprintln!(
                "Waiting for approval. Run wbg router claim approve on the router, then wbg nodes status {id} here."
            ),
            "unavailable" if matches!(action, "traffic" | "verify-copy") => eprintln!(
                "Traffic unavailable. Check wbg nodes status {id}. The router owner must enable sharing with wbg router traffic share."
            ),
            "unavailable" => eprintln!(
                "Router unavailable. Check its pinned connection and run wbg nodes status {id} before retrying."
            ),
            _ => eprintln!(
                "The router may have a local pause or drain in effect. Check wbg nodes status {id} and Router Settings on the host."
            ),
        }
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

#[test]
fn report_needs_one_unambiguous_link() {
    let id = "router-0123456789abcdef";
    let linked = json!({"id":id, "state":"linked"});
    let pending = json!({"id":"router-0000111122223333", "state":"pending"});
    assert_eq!(only_router(&json!({"nodes":[linked]})), Ok(id));
    assert!(only_router(&json!({"nodes":[]})).is_err());
    assert!(only_router(&json!({"nodes":[linked, pending]})).is_err());
    assert!(only_router(&json!({"nodes":[{"id":"unexpected", "state":"linked"}]})).is_err());

    // Private names can coincide or look like row numbers. A choice always
    // refers to the ID in the displayed list, including pending links.
    let mut nodes = [linked, pending];
    for node in &mut nodes {
        node["label"] = json!("2");
    }
    assert_eq!(select_router(&nodes, "1"), Ok(Some(id)));
    assert_eq!(
        select_router(&nodes, "2"),
        Ok(Some("router-0000111122223333"))
    );
    assert_eq!(select_router(&nodes, ""), Ok(None));
    for choice in ["0", "+1", "3", "Home", id] {
        assert!(select_router(&nodes, choice).is_err());
    }
    assert!(valid_label("Étage 2 (Home-1)_A."));
    assert!(valid_label(&"東".repeat(40)));
    assert!(!valid_label(&"東".repeat(41)));
    for unsafe_label in ["   ", "/clear", "x\u{1b}[2J", "x\u{202e}abc", "x\ny"] {
        nodes[0]["label"] = json!(unsafe_label);
        assert_eq!(display_label(&nodes[0]), "[invalid label hidden]");
    }
}
