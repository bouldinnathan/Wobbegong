//! Copy a reviewed set of saved DM attachments between connected pinned relays.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

use serde::Serialize;
use serde_json::{Value, json};
use wbg_daemon::{DaemonIpcFile, read_daemon_ipc_file};

use super::{
    ipc_action_error, ipc_error_code, percent_encode_segment, send_ipc_to, take_flag, take_opt,
};

const MAX_HANDOFF_ATTACHMENTS: usize = 16;
const STANDBY_USAGE: &str = "usage: wbg media standby-relay SCHEDULE_ID --from HOST:PORT#KEY --to HOST:PORT#KEY [--remove|--move-now] --consent";
const USAGE: &str = "usage: wbg media handoff-relay-copies MESSAGE_ID ATTACHMENT_INDEX [MESSAGE_ID ATTACHMENT_INDEX ...] --from HOST:PORT#KEY --to HOST:PORT#KEY --consent";

/// Bind a grant to the current file and revision, even if a worker or
/// another client changes the schedule while the operator is reviewing it.
pub(super) fn standby(data_dir: &Path, mut args: Vec<String>) -> Result<ExitCode, String> {
    let source = take_opt(&mut args, "--from")?;
    let destination = take_opt(&mut args, "--to")?;
    let remove = take_flag(&mut args, "--remove");
    let move_now = take_flag(&mut args, "--move-now");
    if remove && move_now {
        return Err(STANDBY_USAGE.into());
    }
    let consent = take_flag(&mut args, "--consent");
    let (true, Some(source), Some(destination), [id]) =
        (consent, source, destination, args.as_slice())
    else {
        return Err(STANDBY_USAGE.into());
    };
    let id = id
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or(STANDBY_USAGE)?;
    let ipc = read_daemon_ipc_file(data_dir)
        .map_err(|_| "failed to read valid daemon-ipc.json in data directory")?;
    let (status, response) = send_ipc_to(&ipc, "GET", "/api/v1/media/relay-repairs", None)?;
    if status != 200 {
        return Err(ipc_action_error("list relay repairs", status, &response));
    }
    let job = response["jobs"]
        .as_array()
        .and_then(|jobs| jobs.iter().find(|job| job["id"] == id))
        .ok_or("schedule unavailable. Check wbg media relay-repairs")?;
    // The saved source may be offline. Only the exact standby already
    // approved for this revision can take over the current schedule.
    let standby_matches = if remove || move_now {
        job["standby_relay"] == destination
    } else {
        job["standby_relay"].is_null()
    };
    if job["relay_spec"] != source || !standby_matches {
        return Err(if remove || move_now {
            "Run wbg media relay-repairs and use the exact current router and approved standby for this schedule."
        } else {
            "Check the current router in wbg media relay-repairs. Remove the existing standby before choosing another."
        }.into());
    }
    let mut body = json!({
        "id": id, "message_id": job["message_id"], "attachment_index": job["attachment_index"],
        "source_relay": source, "standby_relay": destination,
        "standby_revision": job["standby_revision"].as_u64().unwrap_or(0),
        "enabled": !remove, "user_consented": true,
    });
    if move_now {
        body["promote_now"] = json!(true);
    }
    let (status, response) = send_ipc_to(
        &ipc,
        "POST",
        "/api/v1/media/relay-repair-standby",
        Some(&body),
    )?;
    if move_now {
        return match status {
            200 if response["ok"] == true => {
                println!("{}", json!({"ok": true}));
                Ok(ExitCode::SUCCESS)
            }
            200 => Err("Move unconfirmed. Check the latest schedule with wbg media relay-repairs.".into()),
            503 => Err("Move unconfirmed. Run wbg media relay-repairs to check the latest schedule. Check that you have a complete local copy and the standby is online, accepts uploads and has enough free space.".into()),
            _ => Err(ipc_action_error("move to standby router", status, &response)),
        };
    }
    if status != 200 {
        return Err(ipc_action_error("change standby router", status, &response));
    }
    println!("{response}");
    Ok(ExitCode::SUCCESS)
}

#[derive(Serialize)]
struct Selection<'a> {
    message_id: &'a str,
    attachment_index: usize,
}

pub(super) fn run(data_dir: &Path, mut args: Vec<String>) -> Result<ExitCode, String> {
    let source = take_opt(&mut args, "--from")?;
    let destination = take_opt(&mut args, "--to")?;
    let (true, Some(source), Some(destination)) =
        (take_flag(&mut args, "--consent"), source, destination)
    else {
        return Err(USAGE.into());
    };
    let selection = parse_selection(&args)?;
    let ipc = read_daemon_ipc_file(data_dir)
        .map_err(|_| "failed to read valid daemon-ipc.json in data directory")?;
    let body = prepare(&ipc, source.trim(), destination.trim())?;
    let mut results = Vec::with_capacity(selection.len());
    let mut confirmed = 0;
    // Keep one authenticated daemon endpoint for the entire batch. Each copy
    // uses the existing per-attachment memory limit and transfer slot.
    for item in &selection {
        let path = format!(
            "/api/v1/messages/{}/attachments/{}/handoff-relay-copy",
            percent_encode_segment(item.message_id),
            item.attachment_index
        );
        let mut result = json!(item);
        let stop = match send_ipc_to(&ipc, "POST", &path, Some(&body)) {
            Ok((200, report)) => {
                let outcome = if report["replicas_stored"].as_u64() == Some(1) {
                    confirmed += 1;
                    "confirmed"
                } else if report["relays_paused"].as_u64() == Some(1) {
                    "destination_paused"
                } else if report["relays_without_space"].as_u64() == Some(1) {
                    "destination_full"
                } else {
                    "destination_unconfirmed"
                };
                result["outcome"] = json!(outcome);
                result["report"] = report;
                matches!(outcome, "destination_paused" | "destination_unconfirmed")
            }
            Ok((status, error)) => {
                result["outcome"] = json!(if status == 404 {
                    "attachment_or_source_unavailable"
                } else {
                    "refused"
                });
                result["http_status"] = json!(status);
                result["error"] = json!(ipc_error_code(&error));
                !matches!(status, 400 | 404 | 507)
            }
            Err(_) => {
                result["outcome"] = json!("ipc_unconfirmed");
                true
            }
        };
        results.push(result);
        if stop {
            break;
        }
    }
    let unattempted = &selection[results.len()..];
    println!(
        "{}",
        json!({ "confirmed": confirmed, "results": results, "unattempted": unattempted })
    );
    Ok(if confirmed == selection.len() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn parse_selection(args: &[String]) -> Result<Vec<Selection<'_>>, String> {
    if args.is_empty() || args.len() % 2 != 0 || args.len() / 2 > MAX_HANDOFF_ATTACHMENTS {
        return Err(format!(
            "choose one to {MAX_HANDOFF_ATTACHMENTS} message and index pairs. {USAGE}"
        ));
    }
    let mut seen = BTreeSet::new();
    let mut selection = Vec::with_capacity(args.len() / 2);
    for pair in args.chunks_exact(2) {
        let message_id = pair[0].as_str();
        if message_id.is_empty()
            || message_id.starts_with('-')
            || message_id.len() > 256
            || message_id.chars().any(char::is_control)
        {
            return Err("invalid message ID in handoff selection".into());
        }
        let attachment_index = pair[1]
            .parse::<usize>()
            .map_err(|_| "invalid attachment index in handoff selection")?;
        if !seen.insert((message_id, attachment_index)) {
            return Err("select each message and attachment index only once".into());
        }
        selection.push(Selection {
            message_id,
            attachment_index,
        });
    }
    Ok(selection)
}

fn prepare(ipc: &DaemonIpcFile, source: &str, destination: &str) -> Result<Value, String> {
    let (status, state) = send_ipc_to(ipc, "GET", "/api/v1/status", None)?;
    if status != 200 {
        return Err(ipc_action_error("relay handoff preflight", status, &state));
    }
    if state["unlocked"] != true {
        return Err("unlock the vault before copying relay attachments".into());
    }
    let targets = state["relay_connections"]["restore_targets"].as_array();
    let connected = |spec| {
        targets.is_some_and(|targets| targets.iter().any(|entry| entry.as_str() == Some(spec)))
    };
    if !connected(source) || !connected(destination) {
        return Err(
            "choose two connected relay specs from relay_connections.restore_targets in wbg status"
                .into(),
        );
    }
    if source.split_once('#').map(|(_, key)| key) == destination.split_once('#').map(|(_, key)| key)
    {
        return Err("choose two different relay keys".into());
    }
    if let Some((_, key)) = destination.split_once('#')
        && state["relay_connections"]["media_denied_specs"]
            .as_array()
            .is_some_and(|specs| {
                specs.iter().filter_map(Value::as_str).any(|spec| {
                    spec.split_once('#')
                        .is_some_and(|(_, denied)| denied == key)
                })
            })
    {
        return Err("media uploads to this destination are disabled in Mesh and routers".into());
    }
    let generation = state["vault_lock_generation"]
        .as_u64()
        .ok_or("the daemon did not report its vault lock generation")?;
    Ok(json!({
        "user_consented": true, "source_relay": source, "destination_relay": destination,
        "expected_vault_lock_generation": generation,
    }))
}
