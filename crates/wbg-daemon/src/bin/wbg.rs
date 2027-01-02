//! `wbg` — Wobbegong E2EE command-line client driving `wbgd` over numeric IPv4 loopback IPC.
//!
//! Reads `<data-dir>/daemon-ipc.json`, authenticates with `X-Wbg-Capability`, never emits
//! URL query strings, and prints structured JSON responses to stdout.

#![forbid(unsafe_code)]

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::net::TcpStream;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use wbg_daemon::config::{RouterLimits, RouterMailboxMode, default_router_directory};
use wbg_daemon::{
    CAPABILITY_HEADER, DISCORD_ARCHIVE_MAX_MESSAGES, DISCORD_ARCHIVE_MAX_SOURCE_BYTES,
    DISCORD_ARCHIVE_MAX_SOURCE_PARTS, DISCORD_ARCHIVE_SNAPSHOT_FORMAT, DaemonConfig, DaemonError,
    DaemonIpcFile, DiscordExportInfo, compact_media_store, discord_preview_rows,
    forget_default_vault, headless_vault_selection_file, inspect_discord_export,
    parse_media_relay_limit, parse_strict_loopback_ipc_addr, parse_vault_profile,
    read_daemon_ipc_file, read_headless_vault_selection, read_saved_media_limit,
    read_saved_media_relay_limit, remember_default_vault, validate_loopback_ipc_addr,
    write_saved_media_limit, write_saved_media_relay_limit,
};
use wbg_overlay::MAX_ENVELOPE_PAYLOAD_LEN;
use wbg_vault::DEFAULT_BLOCKSTORE_QUOTA_BYTES;
use zeroize::{Zeroize, Zeroizing};

#[path = "wbg/archive_zip.rs"]
mod archive_zip;
#[cfg(target_os = "linux")]
#[path = "wbg/device_chat.rs"]
mod device_chat;
#[cfg(target_os = "linux")]
#[path = "wbg/device_link.rs"]
mod device_link;
#[path = "wbg/discord_package.rs"]
mod discord_package;
#[path = "wbg/discrub.rs"]
mod discrub;
#[path = "wbg/dm_files.rs"]
mod dm_files;
#[path = "wbg/doctor.rs"]
mod doctor;
#[path = "wbg/media_handoff.rs"]
mod media_handoff;
#[path = "wbg/mesh_enrollment.rs"]
mod mesh_enrollment;
#[path = "wbg/mesh_prepare.rs"]
mod mesh_prepare;
#[path = "wbg/node_links.rs"]
mod node_links;
#[cfg(target_os = "linux")]
#[path = "wbg/router_settings.rs"]
mod router_settings;
#[cfg(target_os = "linux")]
#[path = "wbg/update_status.rs"]
mod update_status;

const MAX_PASSPHRASE_INPUT_BYTES: usize = 4096;
const MAX_HOUSE_RULES_BYTES: usize = 2048;
const CREATE_WITH_RULES_PATH: &str = "/api/v1/spaces/create-with-rules";
const MAX_ARCHIVE_SEARCH_INPUT_BYTES: usize = 16 * 1024;
const MAX_ARCHIVE_SNAPSHOT_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARCHIVE_SELECTION_BYTES: usize = 64 * 1024 * 1024;
const ARCHIVES_PATH: &str = "/api/v1/archives/discord";
const ARCHIVE_SEARCH_PATH: &str = "/api/v1/archives/discord/search";
const CHECK_PASSPHRASE_PATH: &str = "/api/v1/account/check-passphrase";
const UI_LOCKDOWN_PATH: &str = "/api/v1/ui/lockdown";
const UI_REPLACE_PATH: &str = "/api/v1/ui/replace-browser";
const UI_HANDOFF_PATH: &str = "/api/v1/ui/handoff";
const UI_REVOKE_OTHERS_PATH: &str = "/api/v1/ui/revoke-others";
const DIRECTORY_PROBE_PATH: &str = "/api/v1/host/directory-probe";

fn percent_encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for &b in raw.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn send_ipc_request(
    data_dir: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> std::result::Result<(u16, Value), String> {
    let ipc = read_daemon_ipc_file(data_dir)
        .map_err(|_| "failed to read valid daemon-ipc.json in data directory".to_string())?;
    send_ipc_to(&ipc, method, path, body)
}

fn send_ipc_to(
    ipc: &DaemonIpcFile,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> std::result::Result<(u16, Value), String> {
    if path.contains('?') {
        return Err("URL query strings are strictly prohibited".to_string());
    }
    let host_port = ipc
        .api_url
        .strip_prefix("http://")
        .ok_or_else(|| "invalid api_url scheme in daemon-ipc.json".to_string())?;
    let addr = parse_strict_loopback_ipc_addr(host_port)
        .map_err(|_| "non-loopback IPC address in daemon-ipc.json".to_string())?;
    validate_loopback_ipc_addr(addr).map_err(|_| "non-loopback IPC address".to_string())?;

    let body_bytes = Zeroizing::new(match body {
        Some(val) => serde_json::to_vec(val).map_err(|_| "failed to encode JSON body")?,
        None if method == "POST" && path != UI_LOCKDOWN_PATH => b"{}".to_vec(),
        None => Vec::new(),
    });

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|_| "failed to connect to wbgd loopback IPC".to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let mut req_head = String::with_capacity(256);
    let _ = write!(
        req_head,
        "{method} {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         {CAPABILITY_HEADER}: {}\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        ipc.capability.trim(),
        body_bytes.len()
    );
    stream
        .write_all(req_head.as_bytes())
        .map_err(|_| "failed writing HTTP headers".to_string())?;
    req_head.clear();
    if !body_bytes.is_empty() {
        stream
            .write_all(&body_bytes)
            .map_err(|_| "failed writing HTTP body".to_string())?;
    }
    stream
        .flush()
        .map_err(|_| "failed flushing IPC socket".to_string())?;

    let mut raw_resp = Zeroizing::new(Vec::new());
    // One base64-encoded 128 KiB envelope plus JSON and HTTP headers.
    let limit = if matches!(path, dm_files::EXPORT | dm_files::IMPORT) {
        192 * 1024
    } else if path.starts_with("/api/v1/host/media-copy/") {
        64 * 1024 * 1024
    } else if path == DIRECTORY_PROBE_PATH {
        4096
    } else if path.starts_with("/api/v1/spaces/") && path.ends_with("/export-mine") {
        // Up to six JSON bytes per text byte, plus timestamps and headers.
        50 * 1024 * 1024
    } else {
        u64::MAX
    };
    stream
        .take(limit.saturating_add(1))
        .read_to_end(&mut raw_resp)
        .map_err(|_| "failed reading IPC response".to_string())?;
    if raw_resp.len() as u64 > limit {
        if path == DIRECTORY_PROBE_PATH {
            return Err("The router check returned an oversized response.".into());
        }
        if path.ends_with("/export-mine") {
            return Err("The daemon returned an oversized Space export.".into());
        }
        return Err("The daemon returned an oversized DM file response.".into());
    }

    let Some(hdr_end) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed HTTP response from daemon".to_string());
    };
    let head_str =
        std::str::from_utf8(&raw_resp[..hdr_end]).map_err(|_| "non-UTF-8 response header")?;
    let status_line = head_str
        .lines()
        .next()
        .ok_or_else(|| "empty HTTP response".to_string())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "invalid HTTP status code".to_string())?;

    // Older hosts may return plain text. Retain only recognized Space
    // refusal codes for fixed guidance, never arbitrary error details.
    let payload_bytes = &raw_resp[hdr_end + 4..];
    if status_code != 200
        && matches!(
            path,
            "/api/v1/spaces/join-review" | "/api/v1/spaces/join" | "/api/v1/spaces/dismiss"
        )
    {
        let error = serde_json::from_slice::<Value>(payload_bytes).unwrap_or(Value::Null);
        let refusal = match (status_code, error["error"].as_str()) {
            (403, Some("member_not_authorized")) => json!({"error": "member_not_authorized"}),
            (409, Some("space_membership_unavailable")) => {
                json!({"error": "space_membership_unavailable"})
            }
            _ => Value::Null,
        };
        return Ok((status_code, refusal));
    }
    if (matches!(path, UI_LOCKDOWN_PATH | CREATE_WITH_RULES_PATH) && status_code == 404)
        || (matches!(path, "/api/v1/host/router-health" | DIRECTORY_PROBE_PATH)
            && status_code != 200)
        || (matches!(path, UI_HANDOFF_PATH | UI_REVOKE_OTHERS_PATH) && status_code != 200)
        || (status_code != 200
            && path.starts_with("/api/v1/messages/")
            && path.ends_with("/delete-for-me"))
        || (status_code != 200
            && path.starts_with("/api/v1/spaces/")
            && (path.ends_with("/invite-review")
                || path.ends_with("/invite-reviewed")
                || path.ends_with("/revoke-review")
                || path.ends_with("/revoke-reviewed")
                || path.ends_with("/rules")
                || path.ends_with("/remove-local")
                || path.ends_with("/export-mine")))
    {
        return Ok((status_code, Value::Null));
    }
    let json_val: Value = if payload_bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(payload_bytes)
            .map_err(|_| "invalid JSON response body from daemon".to_string())?
    };
    Ok((status_code, json_val))
}

fn take_opt(args: &mut Vec<String>, flag: &str) -> std::result::Result<Option<String>, String> {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        if pos + 1 >= args.len() {
            return Err(format!("missing value for {flag}"));
        }
        let val = args.remove(pos + 1);
        args.remove(pos);
        return Ok(Some(val));
    }
    let eq_prefix = format!("{flag}=");
    if let Some(pos) = args.iter().position(|a| a.starts_with(&eq_prefix)) {
        let raw = args.remove(pos);
        return Ok(Some(raw[eq_prefix.len()..].to_string()));
    }
    Ok(None)
}

fn take_flag(args: &mut Vec<String>, flag: &str) -> bool {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        args.remove(pos);
        true
    } else {
        false
    }
}

fn pop_positional(args: &mut Vec<String>, label: &str) -> std::result::Result<String, String> {
    if args.is_empty() {
        return Err(format!("missing required argument <{label}>"));
    }
    Ok(args.remove(0))
}

fn read_dm_text() -> std::result::Result<Zeroizing<String>, String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err("pipe or redirect the DM text into wbg dm send-once".into());
    }
    let mut text = Zeroizing::new(String::new());
    stdin
        .take((MAX_ENVELOPE_PAYLOAD_LEN + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|_| "could not read UTF-8 DM text from standard input")?;
    if text.len() > MAX_ENVELOPE_PAYLOAD_LEN {
        return Err("the DM text exceeds the encrypted envelope size".into());
    }
    if text.trim().is_empty() {
        return Err("standard input must contain DM text".into());
    }
    Ok(text)
}

fn read_archive_search() -> std::result::Result<Value, String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err("pipe or redirect a JSON search object into wbg archives search".into());
    }
    let mut input = Zeroizing::new(Vec::new());
    stdin
        .take((MAX_ARCHIVE_SEARCH_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|_| "could not read archive search from standard input")?;
    if input.len() > MAX_ARCHIVE_SEARCH_INPUT_BYTES {
        return Err("archive search input exceeds 16 KiB".into());
    }
    match serde_json::from_slice(&input) {
        Ok(Value::Object(fields)) => Ok(Value::Object(fields)),
        _ => Err("standard input must contain a JSON archive search object".into()),
    }
}

fn archive_file_size(path: &str) -> std::result::Result<u64, String> {
    let metadata = fs::metadata(path).map_err(|_| "could not open the archive input")?;
    if !metadata.is_file() {
        return Err("the archive input must be a regular JSON file".into());
    }
    Ok(metadata.len())
}

fn read_archive_file(path: &str, limit: usize) -> std::result::Result<Zeroizing<String>, String> {
    if archive_file_size(path)? > limit as u64 {
        return Err("archive input exceeds its size limit".into());
    }
    let source = fs::File::open(path).map_err(|_| "could not open the archive input")?;
    read_archive_contents(source, limit)
}

fn read_archive_contents(
    source: fs::File,
    limit: usize,
) -> std::result::Result<Zeroizing<String>, String> {
    let metadata = source
        .metadata()
        .map_err(|_| "could not check the archive input")?;
    if !metadata.is_file() {
        return Err("the archive input must be a regular JSON file".into());
    }
    if metadata.len() > limit as u64 {
        return Err("archive input exceeds its size limit".into());
    }
    let mut contents = Zeroizing::new(String::new());
    source
        .take(limit as u64 + 1)
        .read_to_string(&mut contents)
        .map_err(|_| "could not read UTF-8 JSON from the archive input")?;
    if contents.len() > limit {
        return Err("archive input exceeds its size limit".into());
    }
    Ok(contents)
}

fn valid_discord_id(value: &str) -> bool {
    !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok()
}

fn discord_id(value: &Value) -> Option<String> {
    if let Some(id) = value.as_str() {
        valid_discord_id(id).then(|| id.to_owned())
    } else {
        value.as_u64().filter(|&id| id > 0).map(|id| id.to_string())
    }
}

// Compare only normalized versions of the same source message within one
// server channel. No message IDs or content fingerprints leave this process.
type PreviewRow = (u64, [u8; 32]);

fn discord_summary(mut rows: Vec<PreviewRow>) -> Value {
    let total = rows.len();
    rows.sort_unstable();
    rows.dedup();
    let versions = rows.len();
    rows.dedup_by_key(|row| row.0);
    json!({
        "total_rows": total,
        "distinct_messages": rows.len(),
        "duplicate_rows": total - versions,
        "additional_versions": versions - rows.len(),
        "coverage": "unknown",
    })
}

#[derive(serde::Serialize)]
struct ArchiveInputChannel {
    #[serde(flatten)]
    info: DiscordExportInfo,
    parts: usize,
    source_bytes: usize,
    #[serde(skip)]
    preview: Option<Vec<PreviewRow>>,
}

#[derive(Default)]
struct ArchiveInputSelection {
    channels: BTreeMap<String, ArchiveInputChannel>,
    skipped_files: usize,
    selected_parts: Vec<Zeroizing<String>>,
}

fn inspect_archive_inputs(
    files: &[String],
    selected: Option<&str>,
) -> std::result::Result<ArchiveInputSelection, String> {
    if let Some(zip) = archive_zip::selection(files)? {
        return inspect_archive_zip(zip, selected);
    }
    if !(1..=DISCORD_ARCHIVE_MAX_SOURCE_PARTS).contains(&files.len()) {
        return Err("choose between 1 and 64 Discord JSON files".into());
    }
    let mut selection = ArchiveInputSelection::default();
    let mut remaining = MAX_ARCHIVE_SELECTION_BYTES;
    for path in files {
        let size = archive_file_size(path)?;
        if size > remaining as u64 {
            return Err("selected Discord JSON files exceed 64 MiB".into());
        }
        if size > DISCORD_ARCHIVE_MAX_SOURCE_BYTES as u64 {
            remaining -= size as usize;
            selection.skipped_files += 1;
            continue;
        }
        let raw = read_archive_file(path, remaining.min(DISCORD_ARCHIVE_MAX_SOURCE_BYTES))?;
        remaining -= raw.len();
        selection.add_json_part(raw, selected)?;
    }
    Ok(selection)
}

fn inspect_archive_zip(
    path: &Path,
    selected: Option<&str>,
) -> std::result::Result<ArchiveInputSelection, String> {
    let input = archive_zip::Input::open(path)?;
    let zip = input.directory()?;
    let mut selection = ArchiveInputSelection::default();
    let mut names = BTreeSet::new();
    let mut remaining = MAX_ARCHIVE_SELECTION_BYTES as u64;
    for entry in zip
        .entries()
        .filter(|entry| archive_zip::json_stem(&entry.name).is_some())
    {
        if !names.insert(entry.name.clone()) {
            return Err("the Discord ZIP repeats a JSON filename".into());
        }
        if names.len() > DISCORD_ARCHIVE_MAX_SOURCE_PARTS || entry.uncompressed_size > remaining {
            return Err(
                "choose a Discord ZIP with at most 64 JSON files totaling up to 64 MiB".into(),
            );
        }
        remaining -= entry.uncompressed_size;
        if entry.uncompressed_size > DISCORD_ARCHIVE_MAX_SOURCE_BYTES as u64 {
            selection.skipped_files += 1;
            continue;
        }
        selection.add_json_part(
            input.read_text(&entry, DISCORD_ARCHIVE_MAX_SOURCE_BYTES)?,
            selected,
        )?;
    }
    Ok(selection)
}

impl ArchiveInputSelection {
    fn add_json_part(
        &mut self,
        raw: Zeroizing<String>,
        selected: Option<&str>,
    ) -> std::result::Result<(), String> {
        let Some(info) = inspect_discord_export(&raw) else {
            self.skipped_files += 1;
            return Ok(());
        };
        let key = format!("{}/{}", info.guild_id, info.channel_id);
        let include = selected == Some(key.as_str());
        let channel = match self.channels.entry(key) {
            Entry::Vacant(entry) => entry.insert(ArchiveInputChannel {
                info,
                parts: 1,
                source_bytes: raw.len(),
                preview: selected.is_none().then(Vec::new),
            }),
            Entry::Occupied(entry) => {
                let channel = entry.into_mut();
                if channel.info.channel_type != info.channel_type {
                    return Err(
                        "JSON parts disagree on the type of a Discord server channel".into(),
                    );
                }
                channel.info.messages += info.messages;
                channel.parts += 1;
                channel.source_bytes += raw.len();
                channel
            }
        };
        let too_large = channel.source_bytes > DISCORD_ARCHIVE_MAX_SOURCE_BYTES
            || channel.info.messages > DISCORD_ARCHIVE_MAX_MESSAGES;
        if include {
            if too_large {
                return Err("the selected channel exceeds 16 MiB or 20,000 messages".into());
            }
            self.selected_parts.push(raw);
        } else if let Some(rows) = channel.preview.as_mut() {
            // A missing part count must never look like a complete comparison.
            if !too_large && let Some(part) = discord_preview_rows(&raw) {
                rows.extend(part);
            } else {
                channel.preview = None;
            }
        }
        Ok(())
    }
}

fn inspect_archive_files(files: &[String]) -> std::result::Result<ExitCode, String> {
    let selection = inspect_archive_inputs(files, None)?;
    let channels: Vec<_> = selection
        .channels
        .into_values()
        .map(|channel| {
            let mut info = json!(channel);
            info["summary"] = channel.preview.map_or_else(
                || json!({"coverage": "unknown", "counts_unavailable": true}),
                discord_summary,
            );
            info
        })
        .collect();
    let catalog = json!({ "channels": channels, "skipped_files": selection.skipped_files });
    println!("{catalog}");
    Ok(ExitCode::SUCCESS)
}

fn import_selected_archive(
    data_dir: &Path,
    files: &[String],
    channel: &str,
) -> std::result::Result<ExitCode, String> {
    let selection = inspect_archive_inputs(files, Some(channel))?;
    let source = match selection.selected_parts.as_slice() {
        [] => {
            return Err(
                "the selected server channel was not found; use wbg archives inspect".into(),
            );
        }
        [part] => json!({ "source_json": part.as_str(), "authorized_to_retain": true }),
        parts => {
            let raw: Vec<_> = parts.iter().map(|part| part.as_str()).collect();
            json!({ "source_parts": raw, "authorized_to_retain": true })
        }
    };
    send_archive_import(
        data_dir,
        ARCHIVES_PATH,
        &source,
        Some(selection.skipped_files),
    )
}

fn import_archive(data_dir: &Path, files: &[String]) -> std::result::Result<ExitCode, String> {
    let body = if let [file] = files {
        let contents = read_archive_file(file, MAX_ARCHIVE_SNAPSHOT_FILE_BYTES)?;
        let document: Value = serde_json::from_str(&contents)
            .map_err(|_| "the archive input must be a JSON object")?;
        if !document.is_object() {
            return Err("the archive input must be a JSON object".into());
        }
        if document["format"].as_str() == Some(DISCORD_ARCHIVE_SNAPSHOT_FORMAT) {
            json!({ "snapshot": document, "authorized_to_retain": true })
        } else {
            if contents.len() > DISCORD_ARCHIVE_MAX_SOURCE_BYTES {
                return Err("Discord exporter JSON exceeds 16 MiB".into());
            }
            json!({ "source_json": *contents, "authorized_to_retain": true })
        }
    } else {
        let mut remaining = DISCORD_ARCHIVE_MAX_SOURCE_BYTES;
        let mut parts = Vec::with_capacity(files.len());
        for file in files {
            let contents = read_archive_file(file, remaining)?;
            remaining -= contents.len();
            parts.push(contents);
        }
        let raw: Vec<_> = parts.iter().map(|part| part.as_str()).collect();
        json!({ "source_parts": raw, "authorized_to_retain": true })
    };
    send_archive_import(data_dir, ARCHIVES_PATH, &body, None)
}

fn send_archive_import(
    data_dir: &Path,
    path: &str,
    body: &Value,
    skipped_files: Option<usize>,
) -> std::result::Result<ExitCode, String> {
    let (status, mut response) = send_ipc_request(data_dir, "POST", path, Some(body))?;
    if status != 200 {
        return Err(ipc_action_error("archive import", status, &response));
    }
    let mut summary = response
        .get_mut("import_summary")
        .map(Value::take)
        .ok_or("the daemon did not report the archive import counts")?;
    if let Some(skipped_files) = skipped_files {
        summary["skipped_files"] = json!(skipped_files);
    }
    println!("{summary}");
    Ok(ExitCode::SUCCESS)
}

fn ipc_action_error(action: &str, status: u16, response: &Value) -> String {
    let code = ipc_error_code(response);
    format!("{action} failed (HTTP {status}, {code})")
}

fn ipc_error_code(response: &Value) -> &str {
    response["error"]
        .as_str()
        .filter(|code| {
            code.len() <= 64 && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        })
        .unwrap_or("unknown_error")
}

fn start_private_export(output: &Path) -> std::result::Result<tempfile::NamedTempFile, String> {
    match fs::symlink_metadata(output) {
        Ok(_) => return Err("the output file already exists".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("could not check the output file".into()),
    }
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    tempfile::NamedTempFile::new_in(parent)
        .map_err(|_| "could not create a private temporary file in the output directory".into())
}

fn finish_private_export(
    file: tempfile::NamedTempFile,
    output: &Path,
) -> std::result::Result<(), String> {
    file.as_file()
        .sync_all()
        .map_err(|_| "could not sync the output file")?;
    file.persist_noclobber(output).map_err(|error| {
        if error.error.kind() == io::ErrorKind::AlreadyExists {
            "the output file already exists"
        } else {
            "could not save the output file"
        }
    })?;
    Ok(())
}

fn export_archive(
    data_dir: &Path,
    guild_id: &str,
    channel_id: &str,
    output: &Path,
) -> std::result::Result<ExitCode, String> {
    let guild = percent_encode_segment(guild_id);
    let channel = percent_encode_segment(channel_id);
    let (status, archive) = send_ipc_request(
        data_dir,
        "GET",
        &format!("{ARCHIVES_PATH}/{guild}/{channel}"),
        None,
    )?;
    if status != 200 {
        return Err(ipc_action_error("archive export", status, &archive));
    }
    let mut file = start_private_export(output)?;
    let snapshot =
        json!({ "format": DISCORD_ARCHIVE_SNAPSHOT_FORMAT, "version": 1, "archive": archive });
    serde_json::to_writer(&mut file, &snapshot)
        .map_err(|_| "could not write the archive output")?;
    file.write_all(b"\n")
        .map_err(|_| "could not finish the archive output")?;
    finish_private_export(file, output)?;
    println!("{}", json!({ "exported": true }));
    Ok(ExitCode::SUCCESS)
}

fn encrypted_dm_copy(
    data_dir: &Path,
    restoring: bool,
    args: &[String],
) -> std::result::Result<ExitCode, String> {
    use wbg_daemon::ipc::MAX_DM_COPY_BYTES;
    const MAGIC: &[u8] = b"WBGDMEDIA\x01";
    const USAGE: &str = "Usage: wbg media backup-file MESSAGE_ID ATTACHMENT_INDEX NEW_FILE --consent or wbg media restore-file MESSAGE_ID ATTACHMENT_INDEX FILE --consent";
    let [id, index, name, consent] = args else {
        return Err(USAGE.into());
    };
    if consent != "--consent" || id.is_empty() || id.starts_with('-') || name.starts_with('-') {
        return Err(USAGE.into());
    }
    let index = index.parse::<usize>().map_err(|_| USAGE)?;
    let message = percent_encode_segment(id);
    let path = format!("/api/v1/host/media-copy/{message}/{index}");
    let file = Path::new(name);
    if restoring {
        const BAD: &str =
            "Choose a complete Wobbegong encrypted attachment backup of up to 47 MiB.";
        let input = archive_zip::open_archive_file(file).map_err(|_| BAD)?;
        let metadata = input.metadata().map_err(|_| BAD)?;
        let limit = (MAX_DM_COPY_BYTES + MAGIC.len()) as u64;
        if !metadata.is_file() || metadata.len() > limit {
            return Err(BAD.into());
        }
        let mut data = Vec::new();
        input
            .take(limit + 1)
            .read_to_end(&mut data)
            .map_err(|_| BAD)?;
        let bytes = data
            .strip_prefix(MAGIC)
            .filter(|part| (16..=MAX_DM_COPY_BYTES).contains(&part.len()))
            .ok_or(BAD)?;
        let request =
            json!({"action":"restore", "user_consented":true, "ciphertext":STANDARD.encode(bytes)});
        let (status, result) = send_ipc_request(data_dir, "POST", &path, Some(&request))?;
        if status != 200 || result["available_offline"] != true {
            return Err(format!(
                "{}. Unlock the original DM, check the attachment index and available storage. A backup cannot bring back a deleted message.",
                ipc_action_error("Media restore", status, &result)
            ));
        }
        println!("{}", json!({"available_offline":true}));
    } else {
        let mut output = start_private_export(file)?;
        let request = json!({"action":"backup", "user_consented":true});
        let (status, result) = send_ipc_request(data_dir, "POST", &path, Some(&request))?;
        if status != 200 {
            return Err(format!(
                "{}. Unlock the DM and keep the complete file offline first. Backups support up to 47 MiB of encrypted data.",
                ipc_action_error("Media backup", status, &result)
            ));
        }
        let bytes = result["ciphertext"]
            .as_str()
            .and_then(|value| STANDARD.decode(value).ok())
            .filter(|data| (16..=MAX_DM_COPY_BYTES).contains(&data.len()))
            .ok_or("Invalid encrypted attachment response.")?;
        output
            .write_all(MAGIC)
            .and_then(|_| output.write_all(&bytes))
            .map_err(|_| "Could not write the encrypted attachment.")?;
        finish_private_export(output, file)?;
        println!("{}", json!({"backup_saved":true}));
    }
    Ok(ExitCode::SUCCESS)
}

fn export_dm_attachment(
    data_dir: &Path,
    message_id: &str,
    index: usize,
    output: &Path,
    allow_relay: bool,
) -> std::result::Result<ExitCode, String> {
    let mut file = start_private_export(output)?;
    let message = percent_encode_segment(message_id);
    let path = format!("/api/v1/messages/{message}/attachments/{index}/export");
    let (status, mut response) = send_ipc_request(
        data_dir,
        "POST",
        &path,
        Some(&json!({ "allow_relay": allow_relay })),
    )?;
    if status != 200 {
        return Err(ipc_action_error("media export", status, &response));
    }
    let Some(Value::String(encoded)) = response.get_mut("data_b64").map(Value::take) else {
        return Err("the daemon did not return the exported attachment".into());
    };
    let encoded = Zeroizing::new(encoded);
    let plaintext = Zeroizing::new(
        STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| "invalid exported attachment bytes")?,
    );
    file.write_all(&plaintext)
        .map_err(|_| "could not write exported attachment")?;
    finish_private_export(file, output)?;
    println!("{}", json!({ "exported": true, "bytes": plaintext.len() }));
    Ok(ExitCode::SUCCESS)
}

fn take_attachment_cursor(args: &mut Vec<String>) -> std::result::Result<Value, String> {
    let Some(cursor) = take_opt(args, "--after")? else {
        return Ok(Value::Null);
    };
    let (row_id, index) = cursor
        .split_once(':')
        .and_then(|(row_id, index)| Some((row_id.parse::<i64>().ok()?, index.parse::<u32>().ok()?)))
        .filter(|(row_id, _)| *row_id > 0)
        .ok_or("expected --after ROW_ID:INDEX")?;
    Ok(json!({ "row_id": row_id, "index": index }))
}

fn media_limit_command(data_dir: &Path, args: &[String]) -> std::result::Result<ExitCode, String> {
    let saved = match args {
        [] => read_saved_media_limit(data_dir)
            .map_err(|err| format!("{err}. Run wbg media limit default for this directory."))?,
        [limit] => {
            let saved = if limit == "default" {
                None
            } else {
                Some(
                    limit
                        .parse::<NonZeroU32>()
                        .map_err(|_| "use a positive whole number of MiB or default")?,
                )
            };
            write_saved_media_limit(data_dir, saved).map_err(|err| err.to_string())?;
            saved
        }
        _ => return Err("usage: wbg media limit [MIB|default]".into()),
    };
    println!(
        "{}",
        json!({
            "saved_limit_mib": saved,
            "default_limit_mib": DEFAULT_BLOCKSTORE_QUOTA_BYTES / (1024 * 1024),
            "applies_on_restart": true,
        })
    );
    Ok(ExitCode::SUCCESS)
}

fn media_relay_limit_command(
    data_dir: &Path,
    args: &[String],
) -> std::result::Result<ExitCode, String> {
    let saved = match args {
        [] => read_saved_media_relay_limit(data_dir)
            .map_err(|err| format!("{err}. Set a new limit with wbg media relay-limit."))?,
        [limit] => {
            let saved = if limit == "default" {
                None
            } else {
                Some(
                    parse_media_relay_limit(limit)
                        .map_err(|_| "use a whole number between 0 and 32 or default")?,
                )
            };
            write_saved_media_relay_limit(data_dir, saved).map_err(|err| err.to_string())?;
            saved
        }
        _ => return Err("usage: wbg media relay-limit [0-32|default]".into()),
    };
    println!(
        "{}",
        json!({ "saved_relay_copy_limit": saved, "applies_on_restart": true })
    );
    Ok(ExitCode::SUCCESS)
}

fn media_compact_command(
    data_dir: &Path,
    args: &[String],
) -> std::result::Result<ExitCode, String> {
    if !args.is_empty() {
        return Err("usage: wbg media compact".into());
    }
    let result = compact_media_store(data_dir).map_err(|err| match err {
        err @ (DaemonError::InvalidHopKey | DaemonError::InvalidRouterStore) => err.to_string(),
        DaemonError::DataDirInUse => "stop Wobbegong for this vault before compacting".into(),
        DaemonError::InvalidVaultLock => {
            "invalid or unreadable vault lock file. Check the selected vault directory".into()
        }
        DaemonError::InvalidInput(message) => message,
        _ => "could not compact the blockstore. Check permissions and free disk space".into(),
    })?;
    println!(
        "{}",
        json!({
            "database_bytes_before": result.database_bytes_before,
            "database_bytes_after": result.database_bytes_after,
            "database_bytes_reclaimed": result.database_bytes_before.saturating_sub(result.database_bytes_after),
        })
    );
    Ok(ExitCode::SUCCESS)
}

fn account_passphrase(
    data_dir: &Path,
    args: &mut Vec<String>,
    from_stdin: bool,
    confirm_new: bool,
) -> std::result::Result<Zeroizing<String>, String> {
    let explicit = take_opt(args, "--passphrase")?.map(Zeroizing::new);
    if !from_stdin {
        if let Some(passphrase) = explicit {
            return Ok(passphrase);
        }
        if !args.is_empty() {
            return pop_positional(args, "passphrase").map(Zeroizing::new);
        }
        return prompt_account_passphrase(data_dir, confirm_new);
    }
    if explicit.is_some() || !args.is_empty() {
        return Err("--passphrase-stdin must be the only passphrase input".to_string());
    }

    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err("pipe the passphrase from a password prompt or secret manager".to_string());
    }
    let mut passphrase = Zeroizing::new(String::new());
    stdin
        .take((MAX_PASSPHRASE_INPUT_BYTES + 3) as u64)
        .read_to_string(&mut passphrase)
        .map_err(|_| "failed to read a UTF-8 passphrase from stdin".to_string())?;
    if passphrase.ends_with('\n') {
        passphrase.pop();
        if passphrase.ends_with('\r') {
            passphrase.pop();
        }
    }
    if !valid_passphrase_input(&passphrase) {
        return Err("stdin must contain one nonempty passphrase of at most 4096 bytes".to_string());
    }
    Ok(passphrase)
}

fn valid_passphrase_input(passphrase: &str) -> bool {
    !passphrase.is_empty()
        && passphrase.len() <= MAX_PASSPHRASE_INPUT_BYTES
        && !passphrase
            .bytes()
            .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
}

fn read_hidden_passphrase(prompt: &str) -> Result<Zeroizing<String>, String> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|_| "could not read the hidden terminal passphrase".to_string())
}

#[cfg(target_os = "linux")]
fn snapshot_vault_command(original: &Path, destination: &Path) -> Result<ExitCode, String> {
    if !io::stdin().is_terminal() {
        return Err("Use a private interactive terminal. Piped passphrases are disabled.".into());
    }
    eprintln!(
        "Use encrypted storage you control. The encrypted database contains account keys and history. Some settings can reveal router addresses. Media files and the node key are excluded. A snapshot cannot enroll a new device."
    );
    let passphrase = read_hidden_passphrase("Original vault passphrase (hidden) ")?;
    if !valid_passphrase_input(&passphrase) {
        return Err("Enter a nonempty passphrase of at most 4096 bytes.".into());
    }
    wbg_daemon::config::create_vault_snapshot(original, destination, passphrase.as_bytes())
        .map_err(|error| match error {
            DaemonError::DataDirInUse => "This vault is in use. Close Wobbegong and stop its headless service before copying it.",
            DaemonError::InvalidVaultLock | DaemonError::InvalidVault =>
                "Choose a stopped original vault with its private daemon.lock, vault.db and vault.salt files.",
            DaemonError::InvalidPassphrase => "Could not unlock the original vault. Check its passphrase.",
            DaemonError::Conflict(reason) if reason == "snapshot destination exists" =>
                "The destination already exists. Choose a new folder name. No existing files were replaced.",
            DaemonError::Conflict(reason) if reason == "snapshot sync uncertain" =>
                "The snapshot was written but storage could not confirm it was saved. Keep the original and verify the new folder after reconnecting the drive.",
            DaemonError::InvalidInput(reason) if reason == "pending vault journal" =>
                "A vault journal is present. Reopen the original and close it normally. Never delete a journal.",
            DaemonError::InvalidInput(reason) if reason == "unsafe client settings" =>
                "Could not safely copy the saved client settings. Check ownership, permissions and links. Keep the original.",
            DaemonError::InvalidInput(reason) if reason == "unsafe snapshot destination" || reason == "invalid backup directory" || reason == "unsafe vault comparison" =>
                "Choose paths without links. Use a new folder outside the original, under an existing private directory owned by this Linux user.",
            DaemonError::DiskFull => "Not enough space for the snapshot. Keep the original and choose a drive with more space.",
            _ => "Could not create and verify the snapshot. Keep the original. Check the vault folder, permissions, storage space and supported filesystem.",
        })?;
    println!(
        "Snapshot saved and verified against the stopped original. Keep the original vault and passphrase. Do not launch a snapshot or rename its files."
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(target_os = "linux")]
fn verify_vault_command(dir: &Path, options: &[String]) -> Result<ExitCode, String> {
    let mut options = options.to_vec();
    let original = take_opt(&mut options, "--compare-current")?;
    if original
        .as_ref()
        .is_some_and(|dir| dir.is_empty() || dir.starts_with("--"))
    {
        return Err("Give the original vault folder after --compare-current.".into());
    }
    let match_account = take_flag(&mut options, "--match-account");
    let media = take_flag(&mut options, "--local-dm-media");
    let client_settings = take_flag(&mut options, "--client-settings");
    if client_settings && original.is_none() {
        return Err("Use --client-settings with --compare-current ORIGINAL. Specify a separate stopped original vault folder.".into());
    }
    if !options.is_empty() {
        return Err("Use --compare-current ORIGINAL, --client-settings, --match-account and --local-dm-media at most once each after the backup directory.".into());
    }
    if !io::stdin().is_terminal() {
        return Err("Use a private interactive terminal. Piped passphrases are disabled.".into());
    }
    if original.is_none() && wbg_vault::VaultDb::offline_salt_filename(dir).is_err() {
        return Err("No complete backup found. Choose the folder with vault.db and exactly one matching salt file (vault.salt or snapshot.salt).".into());
    }
    let expected = if match_account {
        let input = rpassword::prompt_password(
            "Expected full WBG0 account ID from your original account (hidden) ",
        )
        .map(Zeroizing::new)
        .map_err(|_| "Could not read the account ID from the private terminal.")?;
        let id = input
            .parse::<wbg_crypto::AccountId>()
            .ok()
            .filter(|id| id.to_wbg0_string() == input.as_str())
            .ok_or("Enter the complete WBG0 account ID without spaces.")?;
        Some(id)
    } else {
        None
    };
    let passphrase = read_hidden_passphrase("Backup passphrase (hidden) ")?;
    if !valid_passphrase_input(&passphrase) {
        return Err("Enter a nonempty passphrase of at most 4096 bytes.".into());
    }
    let checked = if let Some(source) = &original {
        let compare = if client_settings {
            wbg_daemon::config::verify_vault_copy_with_client_settings
        } else {
            wbg_daemon::config::verify_vault_copy_against_original
        };
        compare(
            dir,
            Path::new(source),
            passphrase.as_bytes(),
            expected.as_ref(),
            media,
        )
    } else if media {
        wbg_daemon::config::verify_vault_copy_with_media(
            dir,
            passphrase.as_bytes(),
            expected.as_ref(),
        )
        .map(Some)
    } else {
        wbg_daemon::config::verify_vault_copy_with_account(
            dir,
            passphrase.as_bytes(),
            expected.as_ref(),
        )
        .map(|()| None)
    };
    if matches!(&checked, Err(DaemonError::Conflict(reason)) if reason == "stopped vault files differ")
    {
        eprintln!(
            "The backup and original differ in vault.db or vault.salt. This cannot tell which is newer. Keep both copies and check the folders."
        );
        return Ok(ExitCode::FAILURE);
    }
    if matches!(&checked, Err(DaemonError::Conflict(reason)) if reason == "stopped client settings differ")
    {
        eprintln!(
            "Selected saved client settings differ or are missing from one folder. Keep both copies and check the original before making a fresh backup."
        );
        return Ok(ExitCode::FAILURE);
    }
    let report = checked.map_err(|error| match error {
        DaemonError::DataDirInUse if original.is_some() => "A vault is in use. Close Wobbegong and stop the service for both folders before comparing them.",
        DaemonError::InvalidVaultLock if original.is_some() => "Both folders need their own private daemon.lock file belonging to this Linux user.",
        DaemonError::InvalidInput(reason) if reason == "unsafe vault comparison" =>
            "Choose two different stopped vault folders owned by this Linux user. Check private file permissions, links and files that may have changed.",
        DaemonError::InvalidInput(reason) if reason == "unsafe client settings" =>
            "Could not safely compare the saved client settings. Keep both copies. Check file ownership, private permissions and links, then retry with both clients stopped.",
        DaemonError::DataDirInUse => "This vault is in use. Choose a separate copy made while Wobbegong was stopped.",
        DaemonError::InvalidVaultLock => "Cannot lock this backup. Check that it includes the original private daemon.lock file and belongs to this Linux user.",
        DaemonError::InvalidInput(reason) if reason == "pending vault journal" =>
            "A vault journal is present. Keep the files together. Make a new copy after a clean shutdown. Do not remove the journal.",
        DaemonError::InvalidInput(reason) if reason == "vault account mismatch" =>
            "This backup does not match the expected account ID. Keep all copies and check the ID and backup folder.",
        DaemonError::InvalidInput(reason) if reason == "invalid stored account identity" =>
            "The saved identity is unreadable, unsupported or belongs to a different account. Keep all copies and check the backup source and app version.",
        DaemonError::InvalidInput(reason) if reason == "pending blockstore journal" =>
            "The media store has a pending journal. Preserve it and make a new copy after a clean shutdown.",
        DaemonError::InvalidInput(reason) if reason == "invalid backup directory" =>
            "Choose each vault folder directly. Use paths without linked folders.",
        DaemonError::InvalidInput(reason) if reason == "invalid backup blockstore" =>
            "Could not read the backup media store safely. Check for links, incomplete copies or an unsupported format. Keep the original.",
        DaemonError::InvalidInput(reason) if reason == "inconsistent DM attachment metadata" =>
            "The backup contains inconsistent or unsupported DM attachment details. Keep all copies. The media check could not finish.",
        DaemonError::InvalidPassphrase => "Could not unlock this copy. Check the backup passphrase and matching database and salt. Keep the original files.",
        _ => "Could not verify the encrypted database and account. Keep all copies and check the backup source and app version.",
    })?;
    if client_settings {
        println!(
            "The backup's encrypted database and salt exactly match the original supplied for this check. Never run both copies."
        );
        println!(
            "Selected saved client settings match byte for byte. Other profile files were not compared."
        );
    } else if original.is_some() {
        println!(
            "The backup's encrypted database and salt exactly match the original supplied for this check. Other profile files were not compared. Never run both copies."
        );
    }
    Ok(print_vault_verification(report, match_account))
}

#[cfg(target_os = "linux")]
fn print_vault_verification(
    report: Option<wbg_daemon::config::OfflineMediaReport>,
    match_account: bool,
) -> ExitCode {
    if match_account {
        println!("The backup matches the expected account ID.");
    }
    if let Some(scan) = report {
        println!("Encrypted database integrity and account check passed.");
        println!(
            "DM attachments across {} references, counting each file once\n{} verified, {} absent, {} damaged or incomplete, {} skipped\n{} encrypted bytes checked",
            scan.references,
            scan.verified,
            scan.absent,
            scan.damaged,
            scan.skipped,
            scan.checked_ciphertext_bytes,
        );
        if scan.references == 0 {
            println!("No eligible DM attachments found. The media store was not examined.");
        }
        if scan.absent > 0 {
            println!("Absent files may never have been saved on this device.");
        }
        if scan.truncated {
            println!("Only the newest 4,096 attachment references were examined.");
        }
        if scan.skipped > 0 {
            println!("Some files exceeded the remaining 256 MiB scan budget.");
        }
        println!(
            "This checks active DM references in the backup only. Backup age, Spaces and device recovery remain unchecked."
        );
        if scan.truncated || scan.skipped + scan.absent + scan.damaged > 0 {
            eprintln!(
                "The local attachment check is incomplete. Keep the original and all backup copies."
            );
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    println!(
        "Encrypted database integrity and account check passed. This does not check attachments, backup age or device recovery."
    );
    ExitCode::SUCCESS
}

#[cfg(target_os = "linux")]
fn change_passphrase_command(data_dir: &Path) -> Result<ExitCode, String> {
    if !io::stdin().is_terminal() {
        return Err("Use a private interactive terminal. Piped passphrases are disabled.".into());
    }
    if wbg_vault::VaultDb::inspect_files(data_dir) != wbg_vault::VaultFiles::Found {
        return Err(
            "No complete vault found. Check the selection with wbg vault list --selected.".into(),
        );
    }
    // On Linux rpassword prompts and reads from /dev/tty. This offline
    // operation does not depend on the daemon's IPC file.
    let current = read_hidden_passphrase(
        "Close Wobbegong and stop wbgd for this vault first. Leave space for a second encrypted vault.\n\
         Existing backups will still use the old passphrase.\n\
         Current vault passphrase (hidden) ",
    )?;
    if !valid_passphrase_input(&current) || current.trim().is_empty() {
        return Err("Enter the current passphrase, up to 4096 bytes.".into());
    }
    let new = read_hidden_passphrase("New vault passphrase (hidden) ")?;
    if !valid_passphrase_input(&new) || new.trim().is_empty() {
        return Err("Choose a nonblank passphrase of at most 4096 bytes.".into());
    }
    if *current == *new {
        return Err("Choose a different passphrase.".into());
    }
    let confirmation = read_hidden_passphrase("Repeat the new vault passphrase (hidden) ")?;
    if *confirmation != *new {
        return Err("The new passphrases did not match.".into());
    }
    drop(confirmation);
    wbg_daemon::change_vault_passphrase(data_dir, current.as_bytes(), new.as_bytes())
        .map_err(|error| match error {
            DaemonError::DataDirInUse => "Close Wobbegong and stop wbgd for this vault, then retry.",
            DaemonError::InvalidPassphrase => "The current vault passphrase was incorrect.",
            DaemonError::Vault(wbg_vault::VaultError::PassphraseSync) => "The new passphrase was installed, but the final disk sync failed. Keep both passphrases until you reopen the vault.",
            DaemonError::InvalidInput(_) => "Check the vault selection. If a journal remains, reopen and close Wobbegong normally before retrying.",
            DaemonError::InvalidVaultLock => "Check the selected vault folder and its lock file permissions.",
            DaemonError::VaultNotInitialized | DaemonError::InvalidVault => "Check the selected vault and its matching vault.db and vault.salt files.",
            DaemonError::DiskFull => "Free space for a second encrypted vault and try again.",
            _ => "Could not confirm the change. Keep both passphrases and check vault permissions and free disk space.",
        })?;
    println!("Vault passphrase changed. Restart Wobbegong and unlock with the new passphrase.");
    Ok(ExitCode::SUCCESS)
}

fn prompt_account_passphrase(
    data_dir: &Path,
    confirm_new: bool,
) -> std::result::Result<Zeroizing<String>, String> {
    if !io::stdin().is_terminal() {
        return Err("open an interactive terminal or use --passphrase-stdin with a pipe".into());
    }
    read_daemon_ipc_file(data_dir).map_err(|_| {
        "start wobbegong or wbgd for this vault before entering a passphrase".to_string()
    })?;
    let prompt = if confirm_new {
        "Choose a vault passphrase (hidden) "
    } else {
        "Vault passphrase (hidden) "
    };
    let passphrase = read_hidden_passphrase(prompt)?;
    if !valid_passphrase_input(&passphrase) {
        return Err("enter a nonempty passphrase of at most 4096 bytes".into());
    }
    if confirm_new {
        let confirmation = read_hidden_passphrase("Repeat the vault passphrase (hidden) ")?;
        if *passphrase != *confirmation {
            return Err("the passphrases did not match".into());
        }
    }
    Ok(passphrase)
}

fn relay_setup_guidance(code: &str) -> &'static str {
    match code {
        "relay_timeout" => {
            "Connection timed out. Check that the router is running, the network or VPN is connected and the firewall permits the selected TCP port. Then retry."
        }
        "relay_connection_refused" => {
            "Connection refused. Check that Wobbegong is running as a router and listening on the selected TCP port."
        }
        "relay_unreachable" => {
            "Could not reach the router. Check the hostname or IP address and your network or VPN connection."
        }
        "relay_connection_interrupted" => {
            "The connection closed during setup. Confirm the router's TCP port with its operator and retry."
        }
        "relay_not_router" => {
            "This Wobbegong device is not acting as a router. Ask the operator for a router address."
        }
        "relay_verification_failed" | "relay_key_mismatch" => {
            "Could not verify the router's identity. Confirm the address, port and fingerprint with the operator through another channel. Keep any saved key."
        }
        "bad_request" => {
            "Enter a hostname or IP address, optionally followed by a TCP port, such as router.example:19410."
        }
        "remote_transport_disabled" => {
            "Remote relays are disabled. Check the network settings and restart Wobbegong."
        }
        "mesh_access_denied" => {
            "Check Mesh for a disconnected or blocked router. On a private mesh, check both profiles' access lists with the administrator."
        }
        "relay_pins_unavailable" => {
            "Saved relay keys are unavailable. Check that the vault is readable before retrying."
        }
        _ => {
            "Wobbegong could not complete the router check. Retry or confirm the address and port with the operator."
        }
    }
}

fn approve_relay(preview: wbg_daemon::relay_trust::RelayPreview) -> Result<String, String> {
    let Some(spec) = preview.peer_spec else {
        return Err(format!(
            "Relay key changed for {}. Expected {}, received {}. Verify with the operator and use the separate Replace key action in Mesh.",
            preview.address,
            preview.previous_fingerprint.unwrap_or_default(),
            preview.fingerprint
        ));
    };
    if preview.needs_approval {
        if !io::stdin().is_terminal() {
            return Err("Relay approval needs a terminal or a verified HOST:PORT#KEY.".into());
        }
        eprintln!(
            "First connection to {}\nFingerprint {}\nCompare this with the relay operator if possible.",
            preview.address, preview.fingerprint
        );
        eprint!("Trust this relay? [y/N] ");
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|_| "Unable to read relay approval")?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "yes" | "y") {
            return Err("Relay approval cancelled. No key saved.".into());
        }
    }
    Ok(spec)
}

fn confirm_replacement(data_dir: &Path, old: &str) -> Result<Value, String> {
    if !io::stdin().is_terminal() {
        return Err("Review both fingerprints in a terminal or in Mesh.".into());
    }
    let (code, review) = send_ipc_request(
        data_dir,
        "POST",
        "/api/v1/peers/review-replacement",
        Some(&json!({ "peer_spec": old })),
    )?;
    if code != 200 {
        return Err(relay_setup_guidance(review["error"].as_str().unwrap_or_default()).into());
    }
    let (Some(old_id), Some(new_id), Some(new)) = (
        review["old_fingerprint"].as_str(),
        review["new_fingerprint"].as_str(),
        review["replacement_spec"].as_str(),
    ) else {
        return Err("Incomplete key review. No change was made.".into());
    };
    if review["peer_spec"] != old || new_id == old_id {
        return Err("The saved router changed. Check its identity again.".into());
    }
    eprintln!(
        "Saved fingerprint  {old_id}\nNew fingerprint    {new_id}\nCheck the new fingerprint with the operator through a trusted channel."
    );
    eprint!("Type REPLACE to trust the verified new key, or press Enter to cancel. ");
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|_| "Could not read confirmation")?;
    if answer.trim() != "REPLACE" {
        return Err("Replacement cancelled. The saved key is unchanged.".into());
    }
    Ok(json!({"peer_spec": old, "replacement_spec": new}))
}

fn router_traffic_command(dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    match args {
        [cmd] if cmd == "share" => return node_links::traffic_sharing(dir, true),
        [cmd] if cmd == "stop-sharing" => return node_links::traffic_sharing(dir, false),
        [] => {}
        [cmd] if cmd == "--json" => {}
        _ => return Err("Use wbg router traffic [--json], share or stop-sharing.".into()),
    }
    let (code, report) = send_ipc_request(dir, "GET", "/api/v1/host/router-traffic", None)?;
    if code != 200 {
        return Err("Cannot read the local traffic totals. Check that the router is running, up to date and able to save its settings.".into());
    }
    if !args.is_empty() {
        println!("{report}");
        return Ok(ExitCode::SUCCESS);
    }
    let media_available = report["since_start"]["replicas_stored"].is_u64();
    let row = |label: &str, data: &Value| {
        println!(
            "{label}    accepted {}    forwarded {} ({} sealed bytes)\n  Mailbox    writes {}    collected {}    expired {}    evicted {}",
            data["accepted"],
            data["forwarded"],
            data["forwarded_bytes"],
            data["mailbox_written"],
            data["mailbox_collected"],
            data["expired"],
            data["evicted"]
        );
        if media_available {
            let count = |key: &str| {
                data[key]
                    .as_u64()
                    .map_or_else(|| "—".to_owned(), |n| n.to_string())
            };
            println!(
                "  Media      replicas committed {} ({} bytes)    parts read {} ({} bytes)",
                count("replicas_stored"),
                count("replica_bytes_stored"),
                count("replica_chunks_read"),
                count("replica_bytes_read")
            );
        }
    };
    println!(
        "Waiting in mailbox {}. These router totals do not verify delivery or credit.\n\
         Forwarded counts successful writes. Collected means a device acknowledged a mailbox batch.",
        report["mailbox_pending"]
    );
    if let Some(seconds @ 1..=3600) = report["sharing_seconds_left"].as_u64() {
        println!(
            "The linked account can read live totals for another {seconds} seconds. End sharing with wbg router traffic stop-sharing."
        );
    }
    if media_available {
        println!(
            "Media totals cover encrypted bytes. A stored copy counts once. Repeat reads count again.\n\
             For current disk use, run wbg router storage usage."
        );
    } else {
        println!("The running router does not report media activity.");
    }
    row("Since startup", &report["since_start"]);
    if report["history_incomplete_since_start"] == true {
        println!("Some totals could not be saved during this run. History may be incomplete.");
    }
    println!("Last seven UTC days, grouped by whether an account was linked");
    for day in report["daily"]
        .as_array()
        .ok_or("Missing router traffic history.")?
    {
        let when = match day["utc_days_ago"].as_u64() {
            Some(0) => "Today".to_owned(),
            Some(1) => "Yesterday".to_owned(),
            Some(n @ 2..=6) => format!("{n} days ago"),
            _ => return Err("Invalid router traffic history.".into()),
        };
        let state = if day["claimed"] == true {
            "linked"
        } else {
            "unclaimed"
        };
        row(&format!("{when} ({state})"), day);
    }
    Ok(ExitCode::SUCCESS)
}

fn print_router_activity(result: &serde_json::Value) {
    let activity = &result["activity"];
    // Older daemons provide directional status only.
    let Some(uptime) = activity["uptime_seconds"].as_u64() else {
        return;
    };
    let elapsed = |seconds: u64| match seconds {
        0..=59 => format!("{seconds}s"),
        60..=3599 => format!("{}m {}s", seconds / 60, seconds % 60),
        _ => format!("{}h {}m", seconds / 3600, seconds / 60 % 60),
    };
    let age = |key: &str| {
        activity[key].as_u64().map_or_else(
            || "none since startup".to_string(),
            |s| format!("{} ago", elapsed(s)),
        )
    };
    println!(
        "Uptime {}. Connected peers (clients and routers) {} active, {} idle. Activity means forwarding traffic in the last {}s.",
        elapsed(uptime),
        activity["active_peers"],
        activity["idle_peers"],
        activity["active_window_seconds"]
    );
    println!(
        "Authenticated inbound tunnels {}. Last successful inbound connection {}, outbound {}.",
        activity["inbound_tunnels"],
        age("last_inbound_bind_seconds_ago"),
        age("last_outbound_bind_seconds_ago")
    );
    println!(
        "Last successful tunnel data write {}. Reconnecting tunnels {}. Reconnect attempts since startup {}.",
        age("last_tunnel_write_seconds_ago"),
        activity["reconnecting_tunnels"],
        activity["reconnect_attempts_since_start"]
    );
    // Directory mode has its own guidance, including withdrawals and expiry.
    if result["directory_status"].is_string() && result["directory_status"] != "disabled" {
        return;
    }
    match result["upstream_retry"].as_str() {
        Some("awaiting_upstream") => {
            println!("Waiting for the pinned upstream. The router retries automatically.");
        }
        Some("policy_blocked") => println!("The mesh policy blocks the pinned upstream."),
        Some("directory") => {
            println!("The router automatically checks and retries signed directory entries.");
        }
        Some("awaiting_directory") => {
            println!("Waiting for a permitted upstream in the signed directory.");
        }
        _ => {}
    }
}

const MAILBOX_HELP: &str = concat!(
    "  off     Disable background mail. Normal queued delivery continues when a device reconnects.\n",
    "  checks  Let an authenticated device ask whether mail is waiting.\n",
    "  copies  Also let it fetch up to 120 KiB of its sealed mail without acknowledging delivery.\n",
    "Each phone must opt in separately. Changes take effect when the router restarts."
);

fn mailbox_mode(choice: &str) -> Result<RouterMailboxMode, String> {
    match choice {
        "off" => Ok(RouterMailboxMode::Off),
        "checks" => Ok(RouterMailboxMode::Checks),
        "copies" => Ok(RouterMailboxMode::Copies),
        _ => Err("Choose off, checks or copies.".into()),
    }
}

#[derive(serde::Serialize)]
struct RouterMailboxStatus {
    saved: RouterMailboxMode,
    configured: bool,
    effective: Option<RouterMailboxMode>,
    eligible: Option<bool>,
}

fn router_mailbox(
    dir: &Path,
    change: Option<RouterMailboxMode>,
) -> Result<RouterMailboxStatus, String> {
    let saved = if change == Some(RouterMailboxMode::Off) {
        // Recovery must work even if a damaged preference prevents startup.
        None
    } else {
        RouterMailboxMode::load(dir).map_err(
            |_| "Cannot read the saved mailbox setting. Check permissions or save off to reset it.",
        )?
    };
    let live = send_ipc_request(dir, "GET", "/api/v1/status", None)
        .ok()
        .filter(|(code, _)| *code == 200)
        .and_then(|(_, status)| {
            let router = status.get("router")?;
            let mode = mailbox_mode(router["mailbox_background_mode"].as_str()?).ok()?;
            Some((mode, router["mailbox_background_eligible"].as_bool()?))
        });
    if let Some(mode) = change {
        if mode != RouterMailboxMode::Off && !matches!(live, Some((_, true))) {
            return Err("Start an up-to-date managed router in this directory with private or loopback listening and advertised addresses before enabling background mail.".into());
        }
        mode.save(dir).map_err(|err| err.to_string())?;
    }
    let saved = change.or(saved);
    Ok(RouterMailboxStatus {
        saved: saved.unwrap_or_default(),
        configured: saved.is_some(),
        effective: live.map(|(mode, _)| mode),
        eligible: live.map(|(_, eligible)| eligible),
    })
}

fn router_mailbox_command(dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    const USAGE: &str = "wbg [--data-dir DIR] router mailbox [off|checks|copies]";
    let change = match args {
        [] => None,
        [flag] if flag == "--help" || flag == "-h" => {
            println!("Usage: {USAGE}\n{MAILBOX_HELP}");
            return Ok(ExitCode::SUCCESS);
        }
        [mode] => Some(mailbox_mode(mode)?),
        _ => return Err(format!("Usage: {USAGE}")),
    };
    let status = router_mailbox(dir, change)?;
    println!("{}", json!(status));
    if status.effective.is_none() {
        eprintln!("Running mode unavailable. The router may be stopped or need an update.");
    }
    if let Some(mode) = change {
        if mode == RouterMailboxMode::Off {
            eprintln!("Normal queued delivery continues when a device reconnects.");
        } else {
            eprintln!(
                "Each phone must opt in separately. Background requests do not acknowledge delivery."
            );
        }
        eprintln!("Saved. Restart the managed router using this directory to apply the setting.");
        #[cfg(target_os = "linux")]
        if default_router_directory().as_deref() == Some(dir) {
            eprintln!("For an APT or pacman router, run wbg updates restart router now");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn router_limits_command(data_dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    const USAGE: &str = "wbg router limits [--media-mib N] [--local-reserve-mib N] [--retention-hours N] [--forward-kib-s N] [--serve-kib-s N]\n       wbg router limits suggested\n       wbg router limits default";
    if args == ["--help"] || args == ["-h"] {
        println!("Usage: {USAGE}");
        println!(
            "Forwarding and serving each allow 128 to 1024 KiB/s. Hosted media, directory reads and queued mail share the serving rate."
        );
        println!(
            "With no saved limits, Linux chooses rates at startup from local power and link speed. Use suggested to preview that choice without saving."
        );
        println!(
            "Saving any option fixes all five values. Use default to save 64 MiB, 24 hours, no local reserve and both rates at 1024 KiB/s."
        );
        return Ok(ExitCode::SUCCESS);
    }
    if args == ["suggested"] {
        println!("{}", json!(RouterLimits::suggested()));
        return Ok(ExitCode::SUCCESS);
    }
    let limits = if args == ["default"] {
        RouterLimits::default()
    } else {
        let mut limits = RouterLimits::load(data_dir).map_err(|err| err.to_string())?;
        let mut rest = args.to_vec();
        for (flag, field) in [
            ("--media-mib", &mut limits.media_mib),
            ("--local-reserve-mib", &mut limits.local_reserve_mib),
            ("--retention-hours", &mut limits.retention_hours),
            ("--forward-kib-s", &mut limits.forward_kib_s),
            ("--serve-kib-s", &mut limits.serve_kib_s),
        ] {
            if let Some(value) = take_opt(&mut rest, flag)? {
                *field = value
                    .parse()
                    .map_err(|_| format!("Use a nonnegative whole number for {flag}."))?;
            }
        }
        if !rest.is_empty() {
            return Err(format!("Unknown or repeated option. Use {USAGE}"));
        }
        limits
    };
    if !args.is_empty() {
        limits.save(data_dir).map_err(|err| err.to_string())?;
        eprintln!("Saved. Restart the managed router using this directory to apply the limits.");
        #[cfg(target_os = "linux")]
        if default_router_directory().as_deref() == Some(data_dir) {
            eprintln!("For an APT or pacman router, run wbg updates restart router now");
        }
    }
    println!("{}", json!(limits));
    Ok(ExitCode::SUCCESS)
}

#[derive(serde::Deserialize, serde::Serialize)]
struct RouterDrainStatus {
    draining: bool,
    active_forwards: u64,
    pending_uploads: u64,
    mailbox_pending: u64,
    hosted_media_copies: u64,
    hosted_media_bytes: u64,
    drained: bool,
    uploads_paused: bool,
}

fn router_drain(data_dir: &Path, draining: Option<bool>) -> Result<RouterDrainStatus, String> {
    let body = draining.map(|enabled| json!({ "draining": enabled }));
    let method = if body.is_some() { "POST" } else { "GET" };
    let (status, result) =
        send_ipc_request(data_dir, method, "/api/v1/host/router-drain", body.as_ref())?;
    if status == 404 {
        return Err("Update the local router to use drain controls.".into());
    }
    if status != 200 {
        return Err(ipc_action_error("Router drain", status, &result));
    }
    let state: RouterDrainStatus = serde_json::from_value(result)
        .map_err(|_| "The router did not report complete drain progress.")?;
    if draining.is_some_and(|enabled| enabled != state.draining) {
        return Err("Could not confirm the change. Check wbg router drain.".into());
    }
    Ok(state)
}

fn router_withdraw_command(data_dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    if args != ["--consent"] {
        return Err(
            "Withdrawal permanently removes hosted media from this router, possibly the last available copy. Mail and router identity are preserved. Start with wbg router drain start and wait for pending uploads to finish. To remove one batch, use wbg router media withdraw --consent.".into(),
        );
    }
    eprintln!(
        "Withdrawing one batch of hosted media. This could remove the last copy. Mail and router identity are preserved."
    );
    let (status, result) = send_ipc_request(
        data_dir,
        "POST",
        "/api/v1/host/router-withdraw",
        Some(&json!({ "user_consented": true })),
    )
    .map_err(|err| {
        format!("{err}. Withdrawal unconfirmed. Check wbg router drain before retrying.")
    })?;
    if status != 200 {
        return Err(format!(
            "{}. Check wbg router drain. Drain must be active and pending uploads must be zero.",
            ipc_action_error("Media withdrawal", status, &result)
        ));
    }
    let remaining = result["remaining_copies"]
        .as_u64()
        .ok_or("Withdrawal unconfirmed. Check wbg router drain before retrying.")?;
    println!("{result}");
    if remaining > 0 {
        eprintln!("More copies remain. Review wbg router drain before withdrawing another batch.");
    }
    Ok(ExitCode::SUCCESS)
}

fn private_router_list_note(result: &Value) -> Option<String> {
    let status = result["directory_status"].as_str()?;
    let details = &result["directory_connections"];
    let mut note = match status {
        "ready" => "Private router list verified.",
        "absent" => "Running independently. To connect to other routers, verify the publisher key through a trusted channel and install this group's signed list.",
        "withdrawn" => "The publisher withdrew all recommendations. Saved approvals remain. Return forwarding requires a new signed list.",
        "expired" => "The private router list expired. Check the clock and ask the publisher for a fresh signed list.",
        "not_yet_valid" => "The private router list is not yet valid. Check the clock. The router checks the list again automatically.",
        "excluded" => "Local mesh policy excludes all entries on the private router list. Review allowed router keys with the administrator.",
        "disabled" => return None,
        _ => "Private router list unavailable. Check its signature, expiry, file permissions and the system clock.",
    }.to_owned();
    if let Some(remaining) = details["remaining_seconds"].as_u64() {
        let _ = write!(note, " Expires in {remaining}s.");
    }
    if let Some(excluded @ 1..) = details["excluded"].as_u64() {
        let noun = if excluded == 1 { "entry" } else { "entries" };
        let _ = write!(note, " Local rules exclude {excluded} {noun}.");
    }
    if status == "ready" {
        match (details["eligible"].as_u64(), details["connected"].as_u64(), details["failed"].as_u64()) {
            (Some(0), _, _) if details["self_listed"] == true => note.push_str(
                " Only this router is eligible. To connect to a peer, ask the publisher to include another permitted router."
            ),
            (Some(0), _, _) => note.push_str(
                " No permitted destination. Check this profile's network settings with the administrator."
            ),
            (Some(eligible), Some(connected), Some(failed)) => {
                let _ = write!(note, " Connected to {connected} of {eligible} eligible peers.");
                if failed > 0 {
                    let noun = if failed == 1 { "router" } else { "routers" };
                    let _ = write!(note, " The last connection attempt failed for {failed} {noun}.");
                    let reasons = details["failure_reasons"].as_array();
                    let mut explained = false;
                    for code in [
                        "relay_timeout", "relay_connection_refused", "relay_unreachable",
                        "relay_verification_failed", "relay_not_router", "relay_connection_interrupted",
                    ] {
                        if reasons.is_some_and(|list| list.iter().any(|value| value == code)) {
                            let entries: Vec<_> = details["failure_entries"][code].as_array()
                                .into_iter().flatten().take(8)
                                .filter_map(Value::as_u64).filter(|n| (1..=8).contains(n))
                                .map(|n| format!("#{n}")).collect();
                            if !entries.is_empty() {
                                let noun = if entries.len() == 1 { "entry" } else { "entries" };
                                let _ = write!(note, "\nSigned list {noun} {} — {}", entries.join(", "), relay_setup_guidance(code));
                            } else {
                                let _ = write!(note, "\n{}", relay_setup_guidance(code));
                            }
                            explained = true;
                        }
                    }
                    if !explained {
                        note.push_str(" Check the network and confirm the addresses and keys with the publisher.");
                    }
                }
                if connected < eligible {
                    note.push_str(" The router retries automatically when a slot is available.");
                }
            }
            _ => match result["upstream_retry"].as_str() {
                Some("directory") => note.push_str(" The router automatically checks and retries signed directory entries."),
                Some("awaiting_directory") => note.push_str(" Waiting for a permitted upstream in the signed directory."),
                _ => {}
            },
        }
    }
    Some(note)
}

enum RouterDisplay {
    Fingerprint,
    Invite,
    InviteQr,
}

#[cfg(target_os = "linux")]
fn verify_router_mailbox(dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    const USAGE: &str = "Usage: wbg [--data-dir DIR] router verify-mailbox [--against ORIGINAL_DIR] [--expect-fingerprint SHA256:…]. Stop the router before checking its mailbox.";
    let mut args = args.to_vec();
    let original = take_opt(&mut args, "--against")?;
    if original
        .as_ref()
        .is_some_and(|path| path.trim().is_empty() || path.starts_with('-'))
    {
        return Err(USAGE.into());
    }
    let expected = match args.as_slice() {
        [] => None,
        [flag, fingerprint]
            if flag == "--expect-fingerprint" && fingerprint.starts_with("SHA256:") =>
        {
            Some(fingerprint)
        }
        _ => return Err(USAGE.into()),
    };
    let report = wbg_daemon::config::verify_router_mailbox(dir, original.as_deref().map(Path::new)).map_err(|error| match error {
        DaemonError::DataDirInUse => "Router profile is busy. Stop the router and any other check on this profile first.",
        _ => "Could not safely inspect the mailbox. Keep the backup untouched. Check the router directory, private permissions, identity and volume markers, queue files and scan limits. Use separate directories for a comparison.",
    })?;
    let fingerprint = wbg_daemon::relay_trust::fingerprint(&report.key);
    if expected.is_some_and(|value| value != &fingerprint) {
        return Err("Router fingerprint mismatch. Do not start this copy. Check the selected backup against your independent record.".into());
    }
    println!("Router fingerprint: {fingerprint}");
    if expected.is_none() {
        println!("Compare this fingerprint with the one recorded before the backup.");
    }
    println!(
        "Queue files: {}. Complete frames: {}. Framed bytes: {}.",
        report.queues, report.frames, report.valid_bytes
    );
    println!(
        "Incomplete queues: {}. Expired queues: {}. Over capacity: {}.",
        report.incomplete_queues,
        report.expired_queues,
        if report.over_capacity { "yes" } else { "no" }
    );
    match report.matches_original {
        Some(true) => println!(
            "The router identity, volume marker, queue files and expiry timestamps match the selected original."
        ),
        Some(false) => {
            eprintln!(
                "Mailbox mismatch. The router, volume marker, queue files or expiry timestamps differ. Keep both copies stopped and check the backup before starting."
            );
            return Ok(ExitCode::FAILURE);
        }
        None => println!(
            "A wholly missing queue can pass this check. Use --against ORIGINAL_DIR to compare with a separate stopped router."
        ),
    }
    println!("This read-only check cannot prove freshness or confirm delivery.");
    if report.incomplete_queues != 0 || report.expired_queues != 0 || report.over_capacity {
        eprintln!(
            "Startup may discard queued data. Keep this backup untouched and compare with another stopped copy before starting."
        );
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

fn show_router_identity(data_dir: &Path, display: RouterDisplay) -> Result<(), String> {
    let (code, status) = send_ipc_request(data_dir, "GET", "/api/v1/status", None)?;
    if code != 200 {
        return Err("Could not read the router's current address and key.".into());
    }
    let spec = status["relay_peer_spec"]
        .as_str()
        .ok_or("No listening relay in this profile")?;
    let (address, Some(key)) =
        wbg_overlay::parse_peer_spec(spec).map_err(|_| "Invalid relay address")?
    else {
        return Err("Missing relay key".into());
    };
    if matches!(display, RouterDisplay::Fingerprint) {
        println!(
            "{}  {}",
            address,
            wbg_daemon::relay_trust::fingerprint(&key)
        );
        return Ok(());
    }
    let endpoint = address
        .parse::<std::net::SocketAddr>()
        .ok()
        .filter(|addr| wbg_overlay::node::is_relay_advertise_addr(*addr))
        .ok_or("Configure a reachable router address before sharing an invitation.")?;
    let invitation = wbg_overlay::RouteHop::new(address, key).to_peer_spec();
    if matches!(display, RouterDisplay::Invite) {
        println!("{invitation}");
        return Ok(());
    }
    if endpoint.ip().to_canonical().is_loopback() {
        return Err("A phone cannot reach this computer's loopback address. Configure the router on its LAN or VPN address first.".into());
    }
    if !io::stdout().is_terminal() {
        return Err(
            "Open the QR code in a terminal or omit --qr for the one-line invitation.".into(),
        );
    }
    // Encode the same pinned endpoint locally. Never include the status
    // response, a claim code, a browser pairing ticket or an account ID.
    let code = qrcode::QrCode::new(invitation.as_bytes())
        .map_err(|_| "Could not render the invitation. Omit --qr for the one-line version.")?;
    let image = code.render::<qrcode::render::unicode::Dense1x2>().build();
    println!("Router invitation for {endpoint}. Share only with trusted people.");
    println!("Scan as text, then paste into Use an invitation. Accounts stay separate.");
    // Standard half-block characters pack two rows into one terminal line.
    // Set both colors so either terminal theme keeps the white quiet zone.
    for row in image.lines() {
        println!("\x1b[0;38;2;0;0;0;48;2;255;255;255m{row}\x1b[0m");
    }
    Ok(())
}

fn router_links_command(data_dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    const LINKS: &str = "/api/v1/host/router-links";
    let (wanted, supplied) = match args {
        [action] if action == "links" => (None, None),
        [action, rest @ ..]
            if matches!(action.as_str(), "approve" | "revoke") && rest.len() <= 1 =>
        {
            (Some(action == "approve"), rest.first())
        }
        _ => {
            return Err(
                "Use wbg router key, invite, claim, unclaim, fingerprint, links, status, settings, mailbox, limits, drain, storage usage, media relay-uploads, media withdraw, approve [FINGERPRINT] or revoke [FINGERPRINT].".into(),
            );
        }
    };
    let (status, result) = send_ipc_request(data_dir, "GET", LINKS, None)?;
    if status == 404 {
        return Err("Update the local router to use return paths.".into());
    }
    let links = result["links"]
        .as_array()
        .filter(|_| status == 200)
        .ok_or("Could not list router links. Check the router service and its saved approvals.")?;
    if wanted.is_none() {
        print_router_activity(&result);
        if let Some(note) = private_router_list_note(&result) {
            println!("{note}");
        }
        if let (Some(outgoing), Some(incoming)) = (
            result["outgoing_connected"].as_bool(),
            result["incoming_observed"].as_bool(),
        ) {
            println!(
                "Outgoing router link {}. Incoming router link {}. Public reachability is untested.",
                if outgoing { "connected" } else { "absent" },
                if incoming { "observed" } else { "unconfirmed" }
            );
        }
    }
    let mut matched = false;
    for link in links {
        let fingerprint = link["fingerprint"]
            .as_str()
            .ok_or("Missing router fingerprint")?;
        let address = link["address"].as_str().ok_or("Missing router address")?;
        if link["direction"] == "outgoing" {
            if wanted.is_none() {
                matched = true;
                let back = match link["return_status"].as_str() {
                    Some("available") => "return forwarding available",
                    Some("approval_required") => "ask the upstream operator to approve this router",
                    Some("update_local") => "update the upstream router",
                    Some("update_remote") => "update this router and verify its upstream pin",
                    Some("timeout") => "return check timed out",
                    _ => "return forwarding unavailable",
                };
                println!("{address}  {fingerprint}  outgoing  connected  {back}");
            }
            continue;
        }
        let approved = link["approved"] == true;
        let connected = link["connected"] == true;
        if link["directory_allowed"] == false && wanted != Some(false) {
            if supplied.is_none_or(|value| value == fingerprint) {
                matched = true;
                println!(
                    "{address}  {fingerprint}  Outside this private router list. Return forwarding is disabled."
                );
                if wanted == Some(true) && supplied.is_some() {
                    return Err("Ask the directory operator to authorize this router first.".into());
                }
            }
            continue;
        }
        if link["update_required"] == true && wanted != Some(false) {
            matched |= wanted.is_none();
            println!(
                "{address}  {fingerprint}  Update the incoming router and verify its pinned upstream before approving a return path."
            );
            continue;
        }
        if supplied.is_some_and(|value| value != fingerprint)
            || wanted.is_some_and(|allow| allow == approved || (allow && !connected))
        {
            continue;
        }
        matched = true;
        println!(
            "{address}  {fingerprint}  incoming  {}  {}",
            if connected { "connected" } else { "offline" },
            if link["can_forward_back"] == true {
                "approved, return forwarding available"
            } else if approved {
                "approved"
            } else {
                "awaiting approval"
            }
        );
        let Some(allow) = wanted else { continue };
        if supplied.is_none() {
            if !io::stdin().is_terminal() {
                return Err("Use a terminal or supply the exact fingerprint verified with the other operator.".into());
            }
            if allow {
                eprint!(
                    "Compare with 'wbg router fingerprint' on the other router. Allow forwarding back to this router? [y/N] "
                );
            } else {
                eprint!("Revoke this router's return path? [y/N] ");
            }
            io::stderr()
                .flush()
                .map_err(|_| "Could not show the prompt")?;
            let mut answer = String::new();
            io::stdin()
                .read_line(&mut answer)
                .map_err(|_| "Could not read confirmation")?;
            if !matches!(answer.trim().to_ascii_lowercase().as_str(), "yes" | "y") {
                continue;
            }
        }
        let (status, changed) = send_ipc_request(
            data_dir,
            "POST",
            LINKS,
            Some(&json!({"fingerprint": fingerprint, "approved": allow})),
        )?;
        if status != 200 {
            return Err(relay_setup_guidance(changed["error"].as_str().unwrap_or_default()).into());
        }
        println!(
            "{}",
            if allow {
                "Return path approved."
            } else {
                "Return path revoked."
            }
        );
    }
    if !matched {
        if supplied.is_some() {
            return Err("No matching router needs this change. Check 'wbg router links'.".into());
        }
        if result["directory_status"].is_string() && result["directory_status"] != "disabled" {
            if wanted.is_some() {
                println!(
                    "No matching incoming router links. Check the private list with 'wbg router links'."
                );
            }
        } else {
            println!(
                "No matching incoming router links. For a new link, update both routers and configure this router as the other router's upstream."
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn public_handle_body(args: &[String]) -> Result<Option<Value>, String> {
    let action = match args {
        [] => return Ok(None),
        [action] if action == "status" => return Ok(None),
        [action] if matches!(action.as_str(), "withdraw" | "retry" | "publish") => action,
        _ => return Err("Use wbg handles [status|withdraw|publish|retry].".into()),
    };
    if action == "publish" {
        if !io::stdin().is_terminal() {
            return Err("Confirm public discovery in a terminal or in Account and Vault.".into());
        }
        eprintln!(
            "Anyone who guesses user@host can look up your name, public keys, routing information and update time.\n\
             Router operators can observe lookups. Copies may remain after withdrawal.\n\
             Publishing needs an unlocked account, --publish-public-handles and a connected home relay selected in Mesh and routers."
        );
        eprint!("Type PUBLISH to enable public discovery again, or press Enter to cancel. ");
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|_| "Could not read publication confirmation")?;
        if answer.trim() != "PUBLISH" {
            return Err("Publication cancelled. No settings changed.".into());
        }
    }
    Ok(Some(json!({ "action": action })))
}

fn request_limits_body(args: &[String]) -> Result<Option<Value>, String> {
    let limit = |value: &str| {
        value
            .parse::<u16>()
            .ok()
            .filter(|&n| n <= 1000)
            .ok_or("Use a whole number from 0 to 1000 for each request limit.")
    };
    match args {
        [] => Ok(None),
        [action] if action == "limits" => Ok(None),
        [action, hourly, daily] if action == "limits" => Ok(Some(json!({
            "hourly": limit(hourly)?,
            "daily": limit(daily)?,
        }))),
        [action, id] if matches!(action.as_str(), "block" | "unblock") => {
            let account = id
                .parse::<wbg_crypto::AccountId>()
                .map_err(|_| "Use the sender's full WBG0 account ID.")?
                .to_wbg0_string();
            Ok(Some(if action == "block" {
                json!({ "block_account": account })
            } else {
                json!({ "unblock_account": account })
            }))
        }
        _ => Err("Use wbg requests, wbg requests limits HOURLY DAILY, or wbg requests block|unblock ACCOUNT_ID.".into()),
    }
}

fn confirm_terminal_action(action: &str, cancelled: &str) -> Result<(), String> {
    use std::io::BufRead as _;
    eprint!("Type '{action}' to confirm or press Enter to cancel. ");
    io::stderr().flush().map_err(|_| cancelled)?;
    let mut answer = String::new();
    io::stdin()
        .lock()
        .take(16)
        .read_line(&mut answer)
        .map_err(|_| cancelled)?;
    if answer
        .strip_suffix("\r\n")
        .or_else(|| answer.strip_suffix('\n'))
        != Some(action)
    {
        return Err(cancelled.into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn block_mesh(data_dir: &Path, router: bool) -> Result<ExitCode, String> {
    use std::io::BufRead as _;
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Use a private interactive terminal to block a device.".into());
    }
    eprint!(
        "Paste the public key to block (43 characters from mesh key or router key), or press Enter to cancel. "
    );
    io::stderr().flush().map_err(|_| "Cancelled.")?;
    let mut input = String::new();
    io::stdin()
        .lock()
        .take(48)
        .read_line(&mut input)
        .map_err(|_| "Cancelled.")?;
    let Some(key) = input
        .strip_suffix('\n')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("Cancelled. No changes made.".into());
    };
    wbg_daemon::block_mesh_key(data_dir, router, key, |review| {
        eprintln!("{review}This changes only this profile. It cannot recall previous messages.");
        confirm_terminal_action("block", "Cancelled.").is_ok()
    })?;
    println!(
        "Block saved. Running profiles reload within about two seconds. Repeat on every remaining router and client."
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(target_os = "linux")]
fn install_mesh(data_dir: &Path, router: bool, files: &[String]) -> Result<ExitCode, String> {
    let [file] = files else {
        return Err(
            "Use wbg mesh install client.json or wbg router mesh install router.json.".into(),
        );
    };
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Use a private interactive terminal to review this group.".into());
    }
    wbg_daemon::install_managed_mesh(data_dir, Path::new(file), router, |review| {
        eprintln!("{review}");
        eprintln!(
            "This group will restrict connections and disable LAN discovery on this profile."
        );
        eprintln!(
            "Verify the group, your entry (*) and all other keys independently. The file is unsigned."
        );
        confirm_terminal_action("install", "Cancelled.").is_ok()
    })?;
    println!(
        "Installed private group rules. Start this profile to apply them. Other profiles need their own installation."
    );
    Ok(ExitCode::SUCCESS)
}

fn delete_received_dm(data_dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    const USAGE: &str = "Use wbg delete-for-me MESSAGE_ID for a DM you received.";
    const INVALID: &str = "Could not verify the received DM. No deletion requested.";
    const UNKNOWN: &str = "Deletion unconfirmed. Check your DM history before retrying.";
    let [id] = args else {
        return Err(USAGE.into());
    };
    if id.trim().is_empty() || id.starts_with('-') {
        return Err(USAGE.into());
    }
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Deleting a received DM requires a terminal for both input and stderr.".into());
    }
    let path = format!(
        "/api/v1/messages/{}/delete-for-me",
        percent_encode_segment(id)
    );
    let request = |method: &str, body: Option<&Value>, failure: &str| -> Result<Value, String> {
        let (status, reply) =
            send_ipc_request(data_dir, method, &path, body).map_err(|_| failure.to_owned())?;
        match status {
            200 => Ok(reply),
            403 => Err("Unlock the correct vault and choose a DM you received. Sent and Space messages are ineligible.".into()),
            404 => Err("DM unavailable. Check the message ID and host version.".into()),
            409 => Err("The DM or account changed. Check your history and review again.".into()),
            _ => Err(failure.into()),
        }
    };
    let review = request("GET", None, INVALID)?;
    let account_id = |key: &str| {
        review[key]
            .as_str()
            .filter(|value| {
                value
                    .parse::<wbg_crypto::AccountId>()
                    .is_ok_and(|parsed| parsed.to_wbg0_string() == *value)
            })
            .ok_or(INVALID)
    };
    let account = account_id("account_id")?;
    let contact = account_id("contact_id")?;
    let created = review["created_at_ms"].as_u64().ok_or(INVALID)?;
    let edited = match review.get("edited_at_ms") {
        Some(Value::Null) => "No recorded edit.".to_owned(),
        Some(value) if value.is_u64() => format!("Edited at {value} (Unix milliseconds)."),
        _ => return Err(INVALID.into()),
    };
    if review.as_object().is_none_or(|fields| fields.len() != 5)
        || review["message_id"] != id.as_str()
        || account == contact
    {
        return Err(INVALID.into());
    }
    eprintln!(
        "Delete this received DM from your vault?\nMessage ID {id:?}\nYour account {account}\nSender {contact}\nCreated at {created} (Unix milliseconds). {edited}\n\
         This removes the message from this vault only. The sender’s copy, backups and other copies remain."
    );
    confirm_terminal_action("DELETE", "Cancelled. No deletion requested.")?;
    let body = json!({"confirm": true, "review": review});
    let reply = request("POST", Some(&body), UNKNOWN)?;
    if reply.as_object().is_none_or(|fields| fields.len() != 3)
        || reply["message_id"] != id.as_str()
        || reply["deleted"] != true
        || reply["local_only"] != true
    {
        return Err(UNKNOWN.into());
    }
    println!("{}", terminal_json(&reply));
    Ok(ExitCode::SUCCESS)
}

const LEGACY_SPACE_WARNING: &str = "This older Space may share a network record with other Spaces from the same owner. Members could miss updates, including removals. The owner should create a replacement Space with an updated version of Wobbegong.";
const SPACE_CONFLICT_WARNING: &str = "Joining is blocked, even offline. Another active Space uses this network record, so you could miss updates, including removals. Ask the owner to create a replacement Space with an updated version of Wobbegong.";

fn space_record_flag(response: &Value, key: &str) -> Option<bool> {
    response.get(key).map_or(Some(false), Value::as_bool)
}

fn review_space_invite(data_dir: &Path, sid: &str, cid: &str) -> Result<ExitCode, String> {
    const INVALID: &str = "Could not verify the Space and recipient. No invitation sent.";
    const UNKNOWN: &str = "Invitation unconfirmed. Check 'wbg spaces list' before retrying.";
    const CANCELLED: &str = "Cancelled. No invitation sent.";
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Space invite review requires a terminal for both input and stderr.".into());
    }
    let base = format!("/api/v1/spaces/{}", percent_encode_segment(sid));
    let post = |action: &str, body: Value, failure: &str| -> Result<Value, String> {
        let (status, reply) =
            send_ipc_request(data_dir, "POST", &format!("{base}/{action}"), Some(&body))
                .map_err(|_| failure.to_owned())?;
        match status {
            200 => Ok(reply),
            403 => Err("Check that the Space owner's vault is unlocked and the contact is eligible for an invitation.".into()),
            404 => Err("Invite review unavailable. Check the Space and contact IDs and update the host if necessary.".into()),
            409 => Err("The Space or recipient changed. Refresh the member and contact lists and review again.".into()),
            _ => Err(failure.into()),
        }
    };
    let preview = post("invite-review", json!({"contact_id": cid}), INVALID)?;
    let review = &preview["review"];
    let name = preview["space_name"].as_str().ok_or(INVALID)?;
    let legacy = preview["legacy_record"].as_bool().ok_or(INVALID)?;
    let owner = review["owner_id"].as_str().ok_or(INVALID)?;
    let epoch = review["epoch"].as_u64().filter(|&n| n > 0).ok_or(INVALID)?;
    let alias = review["alias"].as_str().ok_or(INVALID)?;
    let verified = review["verified"].as_bool().ok_or(INVALID)?;
    let mut members = BTreeSet::new();
    for member in review["members"].as_array().ok_or(INVALID)? {
        let id = member.as_str().ok_or(INVALID)?;
        if id.trim().is_empty() || !members.insert(id) {
            return Err(INVALID.into());
        }
    }
    if preview["space_id"] != sid
        || preview["contact_id"] != cid
        || review["space_id"] != sid
        || review["space_name"] != name
        || review["legacy_record"] != legacy
        || review["contact_id"] != cid
        || name.trim().is_empty()
        || !members.contains(owner)
    {
        return Err(INVALID.into());
    }

    // Quoted debug strings escape control characters and bidi overrides.
    eprintln!(
        "Space {name:?} ({sid:?})\nCurrent members: {}",
        members.len()
    );
    if legacy {
        eprintln!("{LEGACY_SPACE_WARNING}");
    }
    let verification = if verified { "verified" } else { "unverified" };
    eprintln!("Recipient {alias:?} ({verification})\nFull account ID {cid:?}");
    let action = if members.contains(cid) {
        eprintln!(
            "Already a member. Reissuing immediately resends access, including earlier messages."
        );
        "reissue"
    } else {
        eprintln!(
            "Adding this contact immediately grants access to all channels and threads and may reveal earlier messages, even if you never copy the code."
        );
        "add"
    };
    confirm_terminal_action(action, CANCELLED)?;
    let reply = post(
        "invite-reviewed",
        json!({"contact_id": cid, "review": review}),
        UNKNOWN,
    )?;
    if reply.as_object().is_none_or(|fields| fields.len() != 2)
        || reply["epoch"].as_u64() != Some(epoch)
        || !reply["space_invite_code"]
            .as_str()
            .and_then(|code| code.strip_prefix("WBG0:"))
            .is_some_and(|code| {
                !code.is_empty()
                    && code
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
    {
        return Err(UNKNOWN.into());
    }
    println!("{reply:#}");
    Ok(ExitCode::SUCCESS)
}

fn review_space_revocation(data_dir: &Path, sid: &str, mid: &str) -> Result<ExitCode, String> {
    const INVALID: &str = "Could not verify the Space and member. No removal requested.";
    const UNKNOWN: &str = "Removal unconfirmed. Check 'wbg spaces list' before retrying.";
    let valid_account = |id: &str| {
        id.parse::<wbg_crypto::AccountId>()
            .is_ok_and(|account| account.to_wbg0_string() == id)
    };
    if sid.is_empty()
        || sid.starts_with('-')
        || !sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || !valid_account(mid)
    {
        return Err(
            "Use wbg spaces revoke SPACE_ID MEMBER_ID with the full WBG0 account ID.".into(),
        );
    }
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(
            "Removing a Space member requires a terminal for both input and stderr.".into(),
        );
    }
    let base = format!("/api/v1/spaces/{}", percent_encode_segment(sid));
    let post = |action: &str, body: Value, failure: &str| -> Result<Value, String> {
        let (status, reply) =
            send_ipc_request(data_dir, "POST", &format!("{base}/{action}"), Some(&body))
                .map_err(|_| failure.to_owned())?;
        match status {
            200 => Ok(reply),
            403 => Err("Unlock the Space owner's vault to remove a member.".into()),
            404 => Err("Removal review unavailable. Check the Space and member IDs and update the host if necessary.".into()),
            409 => Err("The Space or member changed. Check 'wbg spaces list' and review again.".into()),
            _ => Err(failure.into()),
        }
    };
    let review = post("revoke-review", json!({"member_id": mid}), INVALID)?;
    let name = review["space_name"]
        .as_str()
        .filter(|n| !n.trim().is_empty())
        .ok_or(INVALID)?;
    let owner = review["owner_id"].as_str().ok_or(INVALID)?;
    let epoch = review["epoch"].as_u64().filter(|&n| n > 0).ok_or(INVALID)?;
    let next_epoch = epoch.checked_add(1).ok_or(INVALID)?;
    let verified = review["verified"].as_bool().ok_or(INVALID)?;
    let alias = match review.get("alias") {
        Some(Value::String(alias)) => format!("{alias:?}"),
        Some(Value::Null) if !verified => "No saved alias".to_owned(),
        _ => return Err(INVALID.into()),
    };
    let members = review["members"].as_array().ok_or(INVALID)?;
    let mut previous = "";
    for member in members {
        let id = member.as_str().ok_or(INVALID)?;
        if id <= previous || !valid_account(id) {
            return Err(INVALID.into());
        }
        previous = id;
    }
    if review["space_id"] != sid
        || review["member_id"] != mid
        || owner == mid
        || !members.iter().any(|id| id == owner)
        || !members.iter().any(|id| id == mid)
    {
        return Err(INVALID.into());
    }
    let verification = if verified { "verified" } else { "unverified" };
    eprintln!(
        "Remove a member from Space {name:?} ({sid:?})?\nOwner {owner}\nCurrent members: {} (epoch {epoch})\nMember {alias} ({verification})\nFull account ID {mid}",
        members.len()
    );
    if space_record_flag(&review, "legacy_record").ok_or(INVALID)? {
        eprintln!("{LEGACY_SPACE_WARNING}");
    }
    eprintln!(
        "This rotates the Space keys and blocks new invitations to this account until you lift the revocation.\n\
         Offline devices may retain access until they receive the update. This cannot erase copies saved elsewhere."
    );
    confirm_terminal_action("REVOKE", "Cancelled. No removal requested.")?;
    let reply = post(
        "revoke-reviewed",
        json!({"member_id": mid, "review": review, "confirm": true}),
        UNKNOWN,
    )?;
    if reply["space_id"] != sid || reply["new_epoch"].as_u64() != Some(next_epoch) {
        return Err(UNKNOWN.into());
    }
    println!("{}", json!({"space_id": sid, "new_epoch": next_epoch}));
    Ok(ExitCode::SUCCESS)
}

// Keep responses valid JSON for scripts. JSON already escapes ASCII
// controls, but names can also contain C1 controls or direction overrides.
fn terminal_json(value: &Value) -> String {
    let mut output = String::new();
    for ch in format!("{value:#}").chars() {
        match ch {
            '\u{7f}'..='\u{9f}'
            | '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => {
                let _ = write!(output, "\\u{:04x}", ch as u32);
            }
            _ => output.push(ch),
        }
    }
    output
}

fn checked_house_rules(raw: &str) -> Option<&str> {
    // Check controls before trimming, including stray CR, escape and bidi controls.
    if raw.chars().any(|ch| {
        (ch.is_control() && ch != '\n')
            || matches!(
                ch,
                '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            )
    }) {
        return None;
    }
    let rules = raw.trim();
    (!rules.is_empty() && rules.len() <= MAX_HOUSE_RULES_BYTES).then_some(rules)
}

fn read_house_rules(path: &str) -> Result<String, String> {
    const INVALID: &str = "Choose a regular UTF-8 text file with 1 to 2,048 bytes of house rules after trimming. Use line breaks and spaces without tabs, control characters or text direction overrides.";
    if path.is_empty() || path.starts_with('-') {
        return Err(INVALID.into());
    }
    // Reuse the bounded regular-file reader. Allow CRLF and a final line break.
    let raw = read_archive_file(path, 2 * MAX_HOUSE_RULES_BYTES + 2).map_err(|_| INVALID)?;
    let normalized = Zeroizing::new(raw.replace("\r\n", "\n"));
    checked_house_rules(&normalized)
        .map(str::to_owned)
        .ok_or_else(|| INVALID.into())
}

fn space_rules_text(response: &Value, version: &Value) -> Option<String> {
    let version = version.as_u64().filter(|&n| n > 0)?;
    let rules = response["rules"]
        .as_array()
        .filter(|rows| !rows.is_empty())?;
    let mut text = format!("Space rules, version {version}");
    if response.get("house_rules_v1").is_some() {
        text.push_str(" (Wobbegong)");
    }
    for (index, rule) in rules.iter().enumerate() {
        let rule = rule.as_str().filter(|s| !s.trim().is_empty())?;
        let _ = write!(text, "\n{}. {rule:?}", index + 1);
    }
    if let Some(value) = response.get("house_rules_v1") {
        let owner_text = value.as_str()?;
        if checked_house_rules(owner_text)? != owner_text {
            return None;
        }
        text.push_str("\nHouse rules, version 1 (untrusted text from the Space owner)");
        for line in owner_text.lines() {
            let _ = write!(text, "\n  | {line}");
        }
        text.push_str("\nEnd of owner text. Never share your passphrase or pairing codes.");
    }
    Some(text)
}

fn space_offer_text(offer: &Value, pending: Option<&str>) -> Option<String> {
    let review = &offer["review"];
    let field = |key: &str| review[key].as_str().filter(|s| !s.trim().is_empty());
    let sid = field("space_id")?;
    if pending.is_some_and(|id| id != sid) {
        return None;
    }
    let owner = field("owner_id")?;
    let account = field("account_id")?;
    field("package_id")?;
    let epoch = review["epoch"].as_u64().filter(|&n| n > 0)?;
    let name = offer["space_name"]
        .as_str()
        .filter(|s| !s.trim().is_empty())?;
    let count = offer["member_count"].as_u64().filter(|&n| n > 0)?;
    let rules = space_rules_text(offer, &review["rules_version"])?;
    let mut text = format!(
        "Invited Space (check the owner ID) {name:?}\nSpace ID {sid:?} • epoch {epoch}\nOwner {owner:?}\nYour account {account:?}\nMembers {count}\n{rules}"
    );
    let legacy = space_record_flag(offer, "legacy_record")?;
    if offer["channel_directory_verified"] == false {
        text.push_str(
            "\nChannel names will appear after this device receives the owner's signed directory.",
        );
    }
    if space_record_flag(offer, "record_conflict")? {
        let _ = write!(text, "\n{SPACE_CONFLICT_WARNING}");
    } else if legacy {
        let _ = write!(text, "\n{LEGACY_SPACE_WARNING}");
    }
    Some(text)
}

fn show_space_rules(data_dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    let [sid] = args else {
        return Err("Use wbg spaces rules SPACE_ID.".into());
    };
    if sid.trim().is_empty() || sid.starts_with('-') {
        return Err("Choose a Space ID from 'wbg spaces list'.".into());
    }
    let path = format!("/api/v1/spaces/{}/rules", percent_encode_segment(sid));
    let (status, response) = send_ipc_request(data_dir, "GET", &path, None)?;
    if status != 200 {
        return Err(
            "Rules unavailable. Check your unlocked vault, Space ID and host version.".into(),
        );
    }
    let rules = space_rules_text(&response, &response["rules_version"])
        .ok_or("Could not read the complete Space rules.")?;
    let acceptance = match response.get("accepted_at_ms") {
        Some(Value::Null) => "No acceptance recorded for this account.".to_string(),
        Some(value) if value.is_u64() => format!("Accepted at {value} (Unix milliseconds)."),
        _ => return Err("Could not verify the acceptance record.".into()),
    };
    let legacy = space_record_flag(&response, "legacy_record")
        .ok_or("Could not verify the Space record status.")?;
    println!("Space {sid:?}\n{rules}\n{acceptance}");
    if legacy {
        println!("{LEGACY_SPACE_WARNING}");
    }
    Ok(ExitCode::SUCCESS)
}

fn export_my_space_posts(data_dir: &Path, mut args: Vec<String>) -> Result<ExitCode, String> {
    const USAGE: &str = "Use wbg spaces export-mine SPACE_ID --output NEW_FILE --consent. This saves unencrypted text outside the vault.";
    const INVALID: &str = "Unexpected Space export. No output file saved.";
    const TOO_LARGE: &str =
        "Space export exceeds 10,000 posts or 8 MiB of text. No output file saved.";
    let filename = take_opt(&mut args, "--output")?
        .filter(|s| !s.trim().is_empty() && !s.starts_with('-'))
        .ok_or(USAGE)?;
    if !take_flag(&mut args, "--consent") {
        return Err(USAGE.into());
    }
    let [sid] = args.as_slice() else {
        return Err(USAGE.into());
    };
    if sid.trim().is_empty() || sid.starts_with('-') {
        return Err(USAGE.into());
    }
    eprintln!(
        "This plaintext file will remain after you lock the vault or remove this Space. Keep it private."
    );
    eprintln!(
        "Only your locally confirmed text is included. Unconfirmed older or remote posts, files and media are skipped."
    );
    let output = Path::new(&filename);
    let mut file = start_private_export(output)?;
    let path = format!("/api/v1/spaces/{}/export-mine", percent_encode_segment(sid));
    let (status, export) = send_ipc_request(
        data_dir,
        "POST",
        &path,
        Some(&json!({"user_consented": true})),
    )?;
    match status {
        200 => {}
        403 => {
            return Err(
                "Unlock the correct vault and check that you still have access to this Space."
                    .into(),
            );
        }
        404 => return Err("Space export unavailable. Check the Space ID and host version.".into()),
        409 => return Err(TOO_LARGE.into()),
        _ => return Err("Could not export Space posts. No output file saved.".into()),
    }
    // Reject unexpected metadata at both levels before writing any plaintext.
    if export.as_object().is_none_or(|fields| fields.len() != 4)
        || export["format"] != "wobbegong-space-posts"
        || export["version"].as_u64() != Some(1)
    {
        return Err(INVALID.into());
    }
    let omitted = export["omitted_unconfirmed"].as_u64().ok_or(INVALID)?;
    let posts = export["posts"].as_array().ok_or(INVALID)?;
    if posts.len() > 10_000 {
        return Err(TOO_LARGE.into());
    }
    let mut previous = 0;
    let mut remaining: usize = 8 * 1024 * 1024;
    for post in posts {
        let created = post["created_at_ms"].as_u64().ok_or(INVALID)?;
        let edited = post.get("edited_at_ms").ok_or(INVALID)?;
        let text = post["text"].as_str().ok_or(INVALID)?;
        if post.as_object().is_none_or(|fields| fields.len() != 3)
            || !(edited.is_null() || edited.is_u64())
            || created < previous
        {
            return Err(INVALID.into());
        }
        previous = created;
        remaining = remaining.checked_sub(text.len()).ok_or(TOO_LARGE)?;
    }
    {
        let mut writer = io::BufWriter::new(&mut file);
        serde_json::to_writer(&mut writer, &export)
            .map_err(|_| "Could not write the Space export.")?;
        writer
            .write_all(b"\n")
            .and_then(|()| writer.flush())
            .map_err(|_| "Could not finish the Space export.")?;
    }
    finish_private_export(file, output)?;
    println!(
        "{}",
        json!({"exported": posts.len(), "omitted_unconfirmed": omitted})
    );
    Ok(ExitCode::SUCCESS)
}

fn remove_local_space(data_dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    const USAGE: &str =
        "Use wbg spaces remove-local SPACE_ID. Choose the ID from 'wbg spaces list'.";
    const INVALID: &str = "Could not verify this membership. No local data removed.";
    const UNKNOWN: &str = "Local removal unconfirmed. Check 'wbg spaces list' before retrying.";
    let [sid] = args else {
        return Err(USAGE.into());
    };
    if sid.trim().is_empty() || sid.starts_with('-') {
        return Err(USAGE.into());
    }
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Local Space removal requires a terminal for both input and stderr.".into());
    }
    let base = format!("/api/v1/spaces/{}", percent_encode_segment(sid));
    let (status, rules) =
        send_ipc_request(data_dir, "GET", &format!("{base}/rules"), None).map_err(|_| INVALID)?;
    if status != 200 {
        return Err(
            "Check the unlocked vault, Space ID and host version. No local data removed.".into(),
        );
    }
    let review = &rules["local_removal"];
    if review.is_null() {
        return Err("Local removal is unavailable to Space owners. If you are a member, check the host version.".into());
    }
    let field = |key: &str| {
        review[key]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or(INVALID)
    };
    let account = field("account_id")?;
    let owner = field("owner_id")?;
    let name = field("space_name")?;
    let epoch = review["epoch"].as_u64().filter(|&n| n > 0).ok_or(INVALID)?;
    let count = review["channel_count"].as_u64().ok_or(INVALID)?;
    let accepted = review.get("accepted_at_ms").ok_or(INVALID)?;
    if field("space_id")? != sid.as_str()
        || account.trim() == owner.trim()
        || !(accepted.is_null() || accepted.is_u64())
    {
        return Err(INVALID.into());
    }

    eprintln!(
        "Remove Space {name:?} from this vault?\nSpace ID {sid:?} • epoch {epoch}\nYour account {account:?}\nOwner {owner:?}\nChannels {count}\n\
         You will lose the channel history and keys in this vault. Earlier posts and other copies remain.\n\
         The owner will not be notified. You will stay on the member list. Contact the owner separately to be removed."
    );
    confirm_terminal_action("REMOVE", "Cancelled. No local data removed.")?;
    let body = json!({"confirm": true, "review": review});
    let (status, reply) = send_ipc_request(
        data_dir,
        "POST",
        &format!("{base}/remove-local"),
        Some(&body),
    )
    .map_err(|_| UNKNOWN)?;
    match status {
        200 if reply["removed"] == true && reply["space_id"] == sid.as_str() => {}
        409 => return Err("The Space changed. Check 'wbg spaces list' and review again.".into()),
        403 | 404 => return Err(
            "Local removal unavailable. Check your unlocked account, membership and host version."
                .into(),
        ),
        _ => return Err(UNKNOWN.into()),
    }
    let channels = reply["channel_ids"].as_array().ok_or(UNKNOWN)?;
    let mut ids = BTreeSet::new();
    if channels.len() as u64 != count {
        return Err(UNKNOWN.into());
    }
    for channel in channels {
        let id = channel.as_str().ok_or(UNKNOWN)?;
        if id.trim().is_empty() || !ids.insert(id) {
            return Err(UNKNOWN.into());
        }
    }
    println!(
        "{}",
        terminal_json(&json!({"removed": true, "space_id": sid, "channel_ids": channels}))
    );
    Ok(ExitCode::SUCCESS)
}

fn space_offer_command(
    data_dir: &Path,
    mut args: Vec<String>,
    dismiss: bool,
) -> Result<ExitCode, String> {
    const USAGE: &str = "Use wbg spaces join [CODE | --pending SPACE_ID] [--review] or wbg spaces dismiss SPACE_ID.";
    const INVALID: &str = "Could not review the complete Space invitation. Check your unlocked account and the invitation.";
    const UNKNOWN: &str = "Space action unconfirmed. Check 'wbg spaces list' before retrying.";
    let preview_only = !dismiss && take_flag(&mut args, "--review");
    let pending = if dismiss {
        Some(pop_positional(&mut args, "space_id")?)
    } else {
        take_opt(&mut args, "--pending")?
    };
    let mut request = json!({});
    let interactive = io::stdin().is_terminal() && io::stderr().is_terminal();
    if !preview_only && !interactive {
        return Err("Joining or dismissing requires a terminal for input and stderr. Use 'wbg spaces join --review' to read the offer only.".into());
    }
    if let Some(sid) = pending.as_deref() {
        if !args.is_empty() || sid.trim().is_empty() || sid.starts_with('-') {
            return Err(USAGE.into());
        }
        request["pending_space_id"] = json!(sid);
    } else {
        let code = match take_opt(&mut args, "--code")? {
            Some(code) if args.is_empty() => code,
            None if args.len() == 1 => args.remove(0),
            None if args.is_empty() && interactive => {
                rpassword::prompt_password("Paste the Space invitation code (hidden) ")
                    .map_err(|_| "Could not read the invitation in this terminal.")?
            }
            _ => return Err(USAGE.into()),
        };
        if !code.trim().starts_with("WBG0:") {
            return Err(USAGE.into());
        }
        request["space_invite_code"] = Value::String(code);
    }
    let post = |action: &str, body: &Value, failure: &str| -> Result<Value, String> {
        let path = format!("/api/v1/spaces/{action}");
        let (status, reply) = send_ipc_request(data_dir, "POST", &path, Some(body))
            .map_err(|_| failure.to_owned())?;
        match status {
            200 => Ok(reply),
            403 if reply["error"] == "member_not_authorized" => Err("This account is not on the signed member list. Ask the owner to check your access.".into()),
            409 if reply["error"] == "space_membership_unavailable" => Err("Could not read this Space’s membership record. Older Spaces from the same owner can conflict. Ask the owner to check the Space before trying again.".into()),
            404 => Err("Space invitation unavailable. Check the pending list and update the host if necessary.".into()),
            409 => Err("The invitation or rules changed. Check 'wbg spaces list' and review again.".into()),
            _ => Err(failure.into()),
        }
    };
    let offer = post("join-review", &request, INVALID)?;
    let text = space_offer_text(&offer, pending.as_deref()).ok_or(INVALID)?;
    if preview_only {
        println!("{text}\nReview only. No changes made.");
        return Ok(ExitCode::SUCCESS);
    }
    eprintln!("{text}");
    if !dismiss && offer["record_conflict"] == true {
        return Err(
            "No changes made. You can still review or dismiss a pending invitation.".into(),
        );
    }
    let review = &offer["review"];
    let action = if dismiss {
        eprintln!("Dismiss this pending invitation without joining.");
        "dismiss"
    } else {
        if offer.get("house_rules_v1").is_some() {
            eprintln!("Do you agree to the Space owner’s house rules above?");
            confirm_terminal_action("agree", "Cancelled. No changes made.")?;
            request["accept_house_rules_v1"] = json!(true);
        }
        eprintln!("Joining means you agree to all the rules above.");
        "join"
    };
    confirm_terminal_action(action, "Cancelled. No changes made.")?;
    request[if dismiss { "review" } else { "accept" }] = review.clone();
    let reply = post(action, &request, UNKNOWN)?;
    if dismiss {
        if reply["dismissed"] != true {
            return Err(UNKNOWN.into());
        }
        println!("{{\"dismissed\":true}}");
    } else {
        let joined: wbg_daemon::SpaceEnvelopeResponse =
            serde_json::from_value(reply).map_err(|_| UNKNOWN)?;
        if review["space_id"] != joined.space.space_id
            || review["owner_id"] != joined.space.owner_id
        {
            return Err(UNKNOWN.into());
        }
        println!("{}", terminal_json(&json!(joined)));
    }
    Ok(ExitCode::SUCCESS)
}

fn valid_browser_session_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn handoff_browser(data_dir: &Path, args: &[String]) -> std::result::Result<ExitCode, String> {
    const USAGE: &str = "Use 'wbg ui handoff OLD_ID --keep NEW_ID'. Get the old ID from 'wbg ui sessions' and the new ID from Account and Vault in the replacement browser.";
    const INVALID: &str = "Use two different 16-digit hexadecimal browser session IDs. Check the new ID in the replacement browser.";
    const UNKNOWN: &str = "Could not confirm the handoff. Keep both browsers open and check 'wbg ui sessions' on the original host with the same vault selection.";
    let [old_id, keep, keep_id] = args else {
        return Err(USAGE.into());
    };
    if keep != "--keep" {
        return Err(USAGE.into());
    }
    if old_id.eq_ignore_ascii_case(keep_id)
        || !valid_browser_session_id(old_id)
        || !valid_browser_session_id(keep_id)
    {
        return Err(INVALID.into());
    }
    let request = json!({ "old_id": old_id, "keep_id": keep_id });
    let (status, reply) =
        send_ipc_request(data_dir, "POST", UI_HANDOFF_PATH, Some(&request)).map_err(|_| UNKNOWN)?;
    match status {
        200 if reply["revoked"] == true && reply["kept"] == true => {
            println!("Old browser disconnected. The replacement browser keeps access to the same vault on this host.");
            Ok(ExitCode::SUCCESS)
        }
        400 => Err(INVALID.into()),
        404 => Err("Browser handoff is unavailable on this host. Keep the old browser connected. Check the selected vault and update the host before trying again.".into()),
        409 => Err("Handoff stopped. Unlock the vault, keep the replacement browser connected, and check both IDs with 'wbg ui sessions' before retrying.".into()),
        _ => Err(UNKNOWN.into()),
    }
}

fn revoke_other_browsers(data_dir: &Path, args: &[String]) -> Result<ExitCode, String> {
    const USAGE: &str = "Use 'wbg ui revoke-others --keep ID'. Enter the 16-digit hexadecimal session ID shown in Account and Vault on the trusted, connected browser with the vault unlocked. If no browser is trusted, use 'wbg ui lockdown'.";
    const UNKNOWN: &str = "Could not confirm browser revocation. Keep the trusted browser open and check 'wbg ui sessions' on this host with the same vault selection.";
    let [keep, id] = args else {
        return Err(USAGE.into());
    };
    if keep != "--keep" || !valid_browser_session_id(id) {
        return Err(USAGE.into());
    }
    let request = json!({ "keep_id": id });
    let (status, reply) = send_ipc_request(data_dir, "POST", UI_REVOKE_OTHERS_PATH, Some(&request))
        .map_err(|_| UNKNOWN)?;
    match status {
        200 => {
            let (Some(true), Some(true), Some(sessions), Some(codes)) = (
                reply["revoked"].as_bool(),
                reply["kept"].as_bool(),
                reply["sessions_revoked"].as_u64(),
                reply["codes_cancelled"].as_u64(),
            ) else {
                return Err(UNKNOWN.into());
            };
            let session_word = if sessions == 1 { "session" } else { "sessions" };
            let code_word = if codes == 1 { "code" } else { "codes" };
            println!(
                "The trusted browser kept access to this vault. Revoked {sessions} other {session_word} and cancelled {codes} unused pairing or launch {code_word}."
            );
            Ok(ExitCode::SUCCESS)
        }
        400 => Err(USAGE.into()),
        404 => Err("This host cannot revoke other browsers while keeping one session. Check the selected vault and update the host. Use 'wbg ui lockdown' if no browser is trusted.".into()),
        409 => Err("No changes made. Unlock the vault in the trusted browser, keep it connected and recheck its session ID in Account and Vault. Use 'wbg ui lockdown' if no browser is trusted.".into()),
        _ => Err(UNKNOWN.into()),
    }
}

fn peer_action_body(
    action: &str,
    args: &[String],
    status: impl FnOnce() -> Result<(u16, Value), String>,
) -> Result<Value, String> {
    match args {
        [spec] if !spec.is_empty() && !spec.starts_with('-') => Ok(json!({"peer_spec": spec})),
        [spec, flag] if action == "save" && flag == "--confirm-recommendation" => {
            // Older daemons may ignore unknown request fields. Require a live,
            // explicitly temporary pin before sending the confirmation.
            let (code, current) = status()?;
            if code != 200
                || !current["relay_connections"]["entries"]
                    .as_array()
                    .is_some_and(|entries| {
                        entries.iter().any(|row| {
                            row["temporary_recommendation"] == true
                                && row["saved"] == false
                                && matches!(row["role"].as_str(), Some("primary" | "standby"))
                                && row["save_spec"].as_str() == Some(spec)
                        })
                    })
            {
                return Err("No matching live recommendation. Check wbg status and the daemon version before saving.".into());
            }
            Ok(json!({"peer_spec": spec, "confirm_recommendation": true}))
        }
        _ if action == "save" => {
            Err("Usage: wbg peers save HOST:PORT#KEY [--confirm-recommendation]".into())
        }
        _ => Err(format!("Usage: wbg peers {action} HOST:PORT#KEY")),
    }
}

#[allow(clippy::too_many_lines)]
fn execute_subcommand(
    data_dir: &Path,
    mut rest: Vec<String>,
) -> std::result::Result<ExitCode, String> {
    if rest.is_empty() {
        print!("{}", usage_text());
        return Ok(ExitCode::from(2));
    }

    let top = rest.remove(0);
    let (method, path, mut body, maybe_out_path): (&str, String, Option<Value>, Option<PathBuf>) =
        match top.as_str() {
            "-h" | "--help" | "help" => {
                print!("{}", usage_text());
                return Ok(ExitCode::SUCCESS);
            }
            "status" => ("GET", "/api/v1/status".to_string(), None, None),
            "nodes" => return node_links::account(data_dir, &rest),
            "storage" if rest == ["usage"] => ("GET", "/api/v1/storage/usage".into(), None, None),
            "storage" => return Err("Usage: wbg storage usage".into()),
            "handles" => {
                let body = public_handle_body(&rest)?;
                let method = if body.is_some() { "POST" } else { "GET" };
                (method, "/api/v1/account/public-handle".into(), body, None)
            }
            "requests" => {
                let body = request_limits_body(&rest)?;
                let method = if body.is_some() { "POST" } else { "GET" };
                (method, "/api/v1/account/request-limits".into(), body, None)
            }

            "ui" => {
                let (method, path, body, refusal) = match rest.as_slice() {
                    [command, options @ ..]
                        if command == "url" && (options.is_empty() || options == ["--port"]) => (
                            "GET",
                            "/api/v1/ui/url",
                            None,
                            "the daemon refused to report the headless browser address",
                        ),
                    [command] if command == "access-code" => (
                        "POST",
                        "/api/v1/ui/access-code",
                        None,
                        "the daemon refused to issue a browser access code",
                    ),
                    [command] if command == "cancel-code" => (
                        "POST",
                        "/api/v1/ui/cancel-code",
                        None,
                        "the daemon refused to cancel the browser access code",
                    ),
                    [command] if command == "sessions" => (
                        "GET",
                        "/api/v1/ui/sessions",
                        None,
                        "the daemon refused to list browser sessions",
                    ),
                    [command, args @ ..] if command == "handoff" => {
                        return handoff_browser(data_dir, args);
                    }
                    [command, args @ ..] if command == "revoke-others" => {
                        return revoke_other_browsers(data_dir, args);
                    }
                    [command, id] if command == "revoke-session" => (
                        "POST",
                        "/api/v1/ui/revoke-session",
                        Some(json!({ "id": id })),
                        "could not revoke the browser session. Use the 16-digit ID from wbg ui sessions",
                    ),
                    [command] if command == "revoke-access" => (
                        "POST",
                        "/api/v1/ui/revoke-access",
                        None,
                        "the daemon refused to revoke browser access",
                    ),
                    [command] if command == "lockdown" => (
                        "POST",
                        UI_LOCKDOWN_PATH,
                        None,
                        "the daemon did not confirm browser revocation and vault lock",
                    ),
                    [command, confirm] if command == "replace-browser" && confirm == "--revoke-all" => (
                        "POST",
                        UI_REPLACE_PATH,
                        None,
                        "Replacement was not confirmed. Check 'wbg ui sessions' on the same vault. Use 'wbg ui lockdown' if browser access might still be active.",
                    ),
                    [command, ..] if command == "replace-browser" => {
                        return Err("This disconnects every browser, cancels unused codes and locks the original vault. Check your passphrase before locking your last open session. To continue, run 'wbg ui replace-browser --revoke-all' with the same vault options.".into());
                    }
                    _ => return Err("expected wbg ui url [--port], access-code, cancel-code, sessions, handoff OLD_ID --keep NEW_ID, revoke-others --keep ID, revoke-session ID, revoke-access, lockdown, or replace-browser --revoke-all".into()),
                };
                let (status, mut reply) = send_ipc_request(data_dir, method, path, body.as_ref())?;
                if path == UI_REPLACE_PATH && status == 409 {
                    return Err("No changes made. Select the original, existing vault on this host. A browser code cannot restore missing vault files.".into());
                }
                if path == UI_REPLACE_PATH && status == 404 {
                    return Err("This host cannot replace a browser in one step. Check the selected vault and host version. Use 'wbg ui lockdown' on a supported host to disconnect all browsers.".into());
                }
                if status == 404 && path == UI_LOCKDOWN_PATH {
                    return Err(
                        "This host does not support lockdown. Run 'wbg ui revoke-access' then 'wbg account lock'. Use the same vault selection for both commands, including any --service-vault, --profile or --data-dir option before the command.".into(),
                    );
                }
                if status == 404 {
                    return Err("start wobbegong in headless mode for this vault first".into());
                }
                if status != 200 {
                    return Err(refusal.into());
                }
                if path == UI_LOCKDOWN_PATH || path == UI_REPLACE_PATH {
                    let (Some(true), Some(true), Some(sessions), Some(codes)) = (
                        reply["locked"].as_bool(),
                        reply["revoked"].as_bool(),
                        reply["sessions_revoked"].as_u64(),
                        reply["codes_cancelled"].as_u64(),
                    ) else {
                        return Err(refusal.into());
                    };
                    let summary = format!(
                        "Vault locked. Browser sessions revoked: {sessions}. Unused codes cancelled: {codes}."
                    );
                    if path == UI_LOCKDOWN_PATH {
                        println!(
                            "{summary}\n\
                             Other copies were not erased. To reconnect, use a fresh browser access code and your vault passphrase.\n\
                             Suspect account misuse? Warn contacts through a separate trusted channel. Recover access has a warning you can copy."
                        );
                        return Ok(ExitCode::SUCCESS);
                    }
                    eprintln!(
                        "{summary}\nOther copies were not erased. In a trusted browser, open the address from 'wbg ui url' for this vault. Enter the next code once within five minutes, then unlock with your passphrase. Keep the code private."
                    );
                }
                if path == "/api/v1/ui/url" {
                    let addr = reply["listen_addr"]
                        .as_str()
                        .and_then(|value| parse_strict_loopback_ipc_addr(value).ok())
                        .filter(|addr| addr.port() != 0)
                        .ok_or("the daemon did not return a valid headless browser address")?;
                    if rest.len() == 2 {
                        println!("{}", addr.port());
                    } else {
                        println!("http://{addr}/");
                    }
                    return Ok(ExitCode::SUCCESS);
                }
                if path == "/api/v1/ui/cancel-code" {
                    match reply.get("cancelled").and_then(Value::as_bool) {
                        Some(true) => println!("Unused browser access code cancelled."),
                        Some(false) => println!("No unused browser access code."),
                        None => {
                            return Err("the daemon did not confirm the access code state".into());
                        }
                    }
                    return Ok(ExitCode::SUCCESS);
                }
                if path == "/api/v1/ui/revoke-access" {
                    const UNKNOWN: &str = "Could not confirm browser revocation. Check 'wbg ui sessions' on this host with the same vault selection.";
                    if reply["revoked"].as_bool() != Some(true) {
                        return Err(UNKNOWN.into());
                    }
                    match (reply.get("sessions_revoked"), reply.get("codes_cancelled")) {
                        (None, None) => println!(
                            "Browser access revoked. This host does not report counts. Check 'wbg ui sessions' with the same vault selection."
                        ),
                        (Some(sessions), Some(codes)) => {
                            let sessions = sessions.as_u64().ok_or(UNKNOWN)?;
                            let codes = codes.as_u64().ok_or(UNKNOWN)?;
                            println!(
                                "Browser sessions revoked: {sessions}. Unused codes cancelled: {codes}."
                            );
                        }
                        _ => return Err(UNKNOWN.into()),
                    }
                    println!(
                        "This affects only browser access to this vault. Its lock state and account keys are unchanged."
                    );
                    return Ok(ExitCode::SUCCESS);
                }
                if path == "/api/v1/ui/sessions" {
                    let formatted = serde_json::to_string_pretty(&reply)
                        .map_err(|_| "could not format browser sessions")?;
                    println!("{formatted}");
                    return Ok(ExitCode::SUCCESS);
                }
                if path == "/api/v1/ui/revoke-session" {
                    if reply.get("revoked").and_then(Value::as_bool) != Some(true) {
                        return Err("no paired browser matches that session ID".into());
                    }
                    println!("Browser session revoked.");
                    return Ok(ExitCode::SUCCESS);
                }
                let Some(Value::String(code)) = reply.get_mut("code") else {
                    return Err("the daemon did not return a browser access code".into());
                };
                let code = Zeroizing::new(std::mem::take(code));
                if code.len() != 64 || !code.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err("the daemon returned an invalid browser access code".into());
                }
                println!("{}", code.as_str());
                return Ok(ExitCode::SUCCESS);
            }

            "account" => {
                let sub = pop_positional(
                    &mut rest,
                    "create|unlock|check-passphrase|change-passphrase|lock",
                )?;
                match sub.as_str() {
                    "change-passphrase" => {
                        if !rest.is_empty() {
                            rest.zeroize();
                            return Err("Usage: wbg account change-passphrase".into());
                        }
                        #[cfg(target_os = "linux")]
                        return change_passphrase_command(data_dir);
                        #[cfg(not(target_os = "linux"))]
                        return Err("Changing the vault passphrase is available on Linux.".into());
                    }
                    "create" => {
                        let from_stdin = take_flag(&mut rest, "--passphrase-stdin");
                        let alias = match take_opt(&mut rest, "--alias")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "alias")?,
                        };
                        let passphrase = account_passphrase(data_dir, &mut rest, from_stdin, true)?;
                        (
                            "POST",
                            "/api/v1/account/create".to_string(),
                            Some(json!({ "alias": alias, "passphrase": passphrase.as_str() })),
                            None,
                        )
                    }
                    "unlock" | "check-passphrase" => {
                        let from_stdin = take_flag(&mut rest, "--passphrase-stdin");
                        let path = if sub == "check-passphrase" {
                            if !rest.is_empty() {
                                rest.zeroize();
                                return Err(
                                    "usage: wbg account check-passphrase [--passphrase-stdin]"
                                        .into(),
                                );
                            }
                            CHECK_PASSPHRASE_PATH
                        } else {
                            "/api/v1/account/unlock"
                        };
                        let passphrase =
                            account_passphrase(data_dir, &mut rest, from_stdin, false)?;
                        (
                            "POST",
                            path.to_string(),
                            Some(json!({ "passphrase": passphrase.as_str() })),
                            None,
                        )
                    }
                    "lock" => ("POST", "/api/v1/account/lock".to_string(), None, None),
                    _ => {
                        return Err(
                            "unknown account subcommand (expected create|unlock|check-passphrase|change-passphrase|lock)".into()
                        );
                    }
                }
            }

            "peers" => {
                let sub = pop_positional(&mut rest, "peer action (see wbg help)")?;
                match sub.as_str() {
                    "replace" => {
                        let [old] = rest.as_slice() else {
                            return Err("Usage: wbg peers replace HOST:PORT#OLD_KEY".into());
                        };
                        let request = confirm_replacement(data_dir, old)?;
                        ("POST", "/api/v1/peers/replace".into(), Some(request), None)
                    }
                    action @ ("save" | "forget" | "reconnect" | "prefer" | "disconnect"
                    | "resume" | "block" | "unblock" | "deny-media" | "allow-media") => {
                        let request = peer_action_body(action, &rest, || {
                            send_ipc_request(data_dir, "GET", "/api/v1/status", None)
                        })?;
                        (
                            "POST",
                            format!("/api/v1/peers/{action}"),
                            Some(request),
                            None,
                        )
                    }
                    "connect" | "add-relay" => {
                        let add_relay = sub == "add-relay";
                        let relay = add_relay || take_flag(&mut rest, "--relay");
                        let addr = match take_opt(&mut rest, "--addr")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "addr")?,
                        };
                        if add_relay && !rest.is_empty() {
                            return Err("Usage: wbg peers add-relay HOST[:PORT]".into());
                        }
                        // Without --relay the peer can still negotiate relay service.
                        // Never turn a pipe into first-use approval, even on loopback.
                        let addr = if !io::stdin().is_terminal() || addr.contains('#') {
                            wbg_daemon::relay_trust::connection_pin(data_dir, &addr)
                                .map_err(|error| relay_setup_guidance(error.http_status().2))?
                                .ok_or("Supply a verified HOST:PORT#KEY or approve this router in a terminal first.")?
                        } else if relay {
                            let (status, body) = send_ipc_request(
                                data_dir,
                                "POST",
                                "/api/v1/server/preview",
                                Some(&json!({"domain": addr})),
                            )?;
                            if status != 200 {
                                return Err(relay_setup_guidance(
                                    body["error"].as_str().unwrap_or_default(),
                                )
                                .into());
                            }
                            approve_relay(
                                serde_json::from_value(body)
                                    .map_err(|_| "Invalid relay preview")?,
                            )?
                        } else {
                            addr
                        };
                        let (path, payload) = if add_relay {
                            ("/api/v1/peers/add-relay", json!({ "peer_spec": addr }))
                        } else if relay {
                            (
                                "/api/v1/peers/connect",
                                json!({ "addr": addr, "relay": true }),
                            )
                        } else {
                            ("/api/v1/peers/connect", json!({ "addr": addr }))
                        };
                        ("POST", path.to_string(), Some(payload), None)
                    }
                    _ => {
                        return Err(
                            "Unknown peers subcommand. Run wbg help for the available actions."
                                .into(),
                        );
                    }
                }
            }

            "invites" => {
                let sub = pop_positional(&mut rest, "create|list|revoke|accept")?;
                match sub.as_str() {
                    "create" => ("POST", "/api/v1/invites/create".to_string(), None, None),
                    "list" => ("GET", "/api/v1/invites".to_string(), None, None),
                    "revoke" => {
                        let invite_id = pop_positional(&mut rest, "invite_id")?;
                        (
                            "POST",
                            "/api/v1/invites/revoke".to_string(),
                            Some(json!({ "invite_id": invite_id })),
                            None,
                        )
                    }
                    "accept" => {
                        let alias = take_opt(&mut rest, "--alias")?;
                        let code = match take_opt(&mut rest, "--code")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "invite_code")?,
                        };
                        (
                            "POST",
                            "/api/v1/invites/accept".to_string(),
                            Some(json!({ "invite_code": code, "alias": alias })),
                            None,
                        )
                    }
                    _ => {
                        return Err(
                            "unknown invites subcommand (expected create|list|revoke|accept)"
                                .into(),
                        );
                    }
                }
            }

            "contacts" => {
                let sub = pop_positional(&mut rest, "list|verify|separate-copies")?;
                match sub.as_str() {
                    "list" => ("GET", "/api/v1/contacts".to_string(), None, None),
                    "separate-copies" => {
                        let [contact, choice] = rest.as_slice() else {
                            return Err("Use wbg contacts separate-copies CONTACT_ID on|off".into());
                        };
                        let enabled = match choice.as_str() {
                            "on" => true,
                            "off" => false,
                            _ => return Err("Choose on or off.".into()),
                        };
                        let (status, snapshot) =
                            send_ipc_request(data_dir, "GET", "/api/v1/contacts", None)?;
                        let policy = &snapshot["relay_placements"];
                        if status != 200
                            || !policy["separate_contacts"].is_array()
                            || !policy["revision"].is_u64()
                        {
                            return Err("Unlock an updated Wobbegong client before changing copy separation.".into());
                        }
                        (
                            "POST",
                            "/api/v1/contacts/relay-placement".to_owned(),
                            Some(json!({
                                "mode": "separate", "contact_id": contact, "enabled": enabled,
                                "revision": policy["revision"]
                            })),
                            None,
                        )
                    }
                    "verify" => {
                        let cid = match take_opt(&mut rest, "--contact-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "contact_id")?,
                        };
                        let code = match take_opt(&mut rest, "--safety-code")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "safety_code")?,
                        };
                        (
                            "POST",
                            "/api/v1/contacts/verify".to_string(),
                            Some(json!({ "contact_id": cid, "safety_code": code })),
                            None,
                        )
                    }
                    _ => {
                        return Err(
                            "unknown contacts subcommand (expected list|verify|separate-copies)"
                                .into(),
                        );
                    }
                }
            }

            "archives" => {
                let action = pop_positional(
                    &mut rest,
                    "list|search|open-message|inspect|inspect-package|inspect-discrub|import|import-package|import-discrub|export|erase-message|remove",
                )?;
                match action.as_str() {
                    "list" if rest.is_empty() => ("GET", ARCHIVES_PATH.into(), None, None),
                    "search" if rest.is_empty() => (
                        "POST",
                        ARCHIVE_SEARCH_PATH.into(),
                        Some(read_archive_search()?),
                        None,
                    ),
                    "open-message" => {
                        let observation_id = take_opt(&mut rest, "--observation-id")?;
                        let context = take_opt(&mut rest, "--context")?
                            .map(|value| {
                                value
                                    .parse::<usize>()
                                    .map_err(|_| "expected a whole number for --context")
                            })
                            .transpose()?;
                        let guild_id = pop_positional(&mut rest, "guild_id")?;
                        let channel_id = pop_positional(&mut rest, "channel_id")?;
                        let message_id = pop_positional(&mut rest, "message_id")?;
                        if !rest.is_empty() {
                            return Err("usage: wbg archives open-message GUILD_ID CHANNEL_ID MESSAGE_ID [--observation-id ID] [--context N]".into());
                        }
                        (
                            "POST",
                            "/api/v1/archives/discord/open-message".into(),
                            Some(json!({ "guild_id": guild_id, "channel_id": channel_id,
                                "message_id": message_id, "observation_id": observation_id, "context": context })),
                            None,
                        )
                    }
                    "import" => {
                        let channel = take_opt(&mut rest, "--channel")?;
                        if !take_flag(&mut rest, "--consent")
                            || !(1..=DISCORD_ARCHIVE_MAX_SOURCE_PARTS).contains(&rest.len())
                        {
                            return Err(
                                "usage: wbg archives import FILE [FILE ...] [--channel GUILD_ID/CHANNEL_ID] --consent".into()
                            );
                        }
                        if let Some(channel) = channel {
                            return import_selected_archive(data_dir, &rest, &channel);
                        }
                        if archive_zip::selection(&rest)?.is_some() {
                            return Err("use --channel GUILD_ID/CHANNEL_ID from wbg archives inspect to import a ZIP".into());
                        }
                        return import_archive(data_dir, &rest);
                    }
                    "import-discrub" => {
                        let channel = take_opt(&mut rest, "--channel")?;
                        let group = take_opt(&mut rest, "--group")?;
                        if let (true, Some(channel), true) = (
                            take_flag(&mut rest, "--consent"),
                            channel,
                            (1..=DISCORD_ARCHIVE_MAX_SOURCE_PARTS).contains(&rest.len()),
                        ) {
                            return discrub::import_pages(
                                data_dir,
                                &channel,
                                &rest,
                                group.as_deref(),
                            );
                        }
                        return Err("usage: wbg archives import-discrub --channel GUILD_ID/CHANNEL_ID PAGE [PAGE ...] --consent".into());
                    }
                    "import-package" => {
                        let channel = take_opt(&mut rest, "--channel")?;
                        let approved = take_flag(&mut rest, "--consent");
                        if let (true, [input]) = (approved, rest.as_slice()) {
                            return discord_package::import(
                                data_dir,
                                Path::new(input),
                                channel.as_deref(),
                            );
                        }
                        return Err(
                            "usage: wbg archives import-package CHANNEL_DIRECTORY --consent, or PACKAGE.zip --channel GUILD_ID/CHANNEL_ID --consent".into(),
                        );
                    }
                    "export" => {
                        let output = take_opt(&mut rest, "--output")?;
                        if let (Some(output), [guild_id, channel_id]) = (output, rest.as_slice()) {
                            return export_archive(
                                data_dir,
                                guild_id,
                                channel_id,
                                Path::new(&output),
                            );
                        }
                        return Err(
                            "usage: wbg archives export GUILD_ID CHANNEL_ID --output FILE".into(),
                        );
                    }
                    "erase-message" => {
                        let confirmed = take_flag(&mut rest, "--consent");
                        let (true, [guild_id, channel_id, message_id]) =
                            (confirmed, rest.as_slice())
                        else {
                            return Err("usage: wbg archives erase-message GUILD_ID CHANNEL_ID MESSAGE_ID --consent".into());
                        };
                        let guild = percent_encode_segment(guild_id);
                        let channel = percent_encode_segment(channel_id);
                        let message = percent_encode_segment(message_id);
                        (
                            "POST",
                            format!("{ARCHIVES_PATH}/{guild}/{channel}/messages/{message}/erase"),
                            Some(json!({ "authorized_to_erase": true })),
                            None,
                        )
                    }
                    "remove" => {
                        let confirmed = take_flag(&mut rest, "--consent");
                        let (true, [guild_id, channel_id]) = (confirmed, rest.as_slice()) else {
                            return Err(
                                "usage: wbg archives remove GUILD_ID CHANNEL_ID --consent".into()
                            );
                        };
                        let guild = percent_encode_segment(guild_id);
                        let channel = percent_encode_segment(channel_id);
                        (
                            "POST",
                            format!("{ARCHIVES_PATH}/{guild}/{channel}/delete"),
                            None,
                            None,
                        )
                    }
                    _ => {
                        return Err(
                            "usage: wbg archives list|search|open-message|inspect|inspect-package|inspect-discrub|import|import-package|import-discrub|export|erase-message|remove (see wbg --help)".into(),
                        );
                    }
                }
            }

            "dm" => {
                let sub = pop_positional(
                    &mut rest,
                    "send|send-once|new-send-id|list|read|pending|retry|export-file|export-receipt|import-file|export-code|receipt-code|import-code",
                )?;
                match sub.as_str() {
                    "export-file" | "export-receipt" | "import-file"
                    | "export-code" | "receipt-code" | "import-code" => {
                        return dm_files::run(data_dir, &sub, &rest);
                    }
                    "send" => {
                        let reply_to = take_opt(&mut rest, "--reply-to")?;
                        let cid = match take_opt(&mut rest, "--contact-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "contact_id")?,
                        };
                        let body = match take_opt(&mut rest, "--body")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "body")?,
                        };
                        if !rest.is_empty() {
                            return Err("Unexpected DM arguments. Put vault options before dm send.".into());
                        }
                        let seg = percent_encode_segment(&cid);
                        (
                            "POST",
                            format!("/api/v1/dms/{seg}/send"),
                            Some(json!({ "body": body, "reply_to_id": reply_to })),
                            None,
                        )
                    }
                    "send-once" => {
                        let reply_to = take_opt(&mut rest, "--reply-to")?;
                        let cid = pop_positional(&mut rest, "contact_id")?;
                        let operation_id = pop_positional(&mut rest, "send_id")?;
                        if operation_id.len() != 32 || !operation_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                            return Err("a direct send ID must contain 32 hex characters".into());
                        }
                        if !rest.is_empty() {
                            return Err("usage: wbg dm send-once CONTACT_ID SEND_ID [--reply-to MESSAGE_ID] < MESSAGE_FILE".into());
                        }
                        let text = read_dm_text()?;
                        let seg = percent_encode_segment(&cid);
                        (
                            "POST",
                            format!("/api/v1/dms/{seg}/send-once"),
                            Some(json!({ "body": text.as_str(), "reply_to_id": reply_to, "operation_id": operation_id })),
                            None,
                        )
                    }
                    "list" => {
                        let cid = match take_opt(&mut rest, "--contact-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "contact_id")?,
                        };
                        let seg = percent_encode_segment(&cid);
                        ("GET", format!("/api/v1/dms/{seg}/messages"), None, None)
                    }
                    "read" => {
                        let cid = match take_opt(&mut rest, "--contact-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "contact_id")?,
                        };
                        let mid = match take_opt(&mut rest, "--message-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "message_id")?,
                        };
                        let seg = percent_encode_segment(&cid);
                        (
                            "POST",
                            format!("/api/v1/dms/{seg}/read"),
                            Some(json!({ "message_id": mid })),
                            None,
                        )
                    }
                    "pending" => {
                        let before = take_opt(&mut rest, "--before")?;
                        if !rest.is_empty() {
                            return Err("usage: wbg dm pending [--before CURSOR]".into());
                        }
                        ("POST", "/api/v1/dms/pending".into(), Some(json!({ "before": before })), None)
                    }
                    "retry" => {
                        let id = pop_positional(&mut rest, "message_id")?;
                        let seg = percent_encode_segment(&id);
                        (
                            "POST",
                            format!("/api/v1/messages/{seg}/retry"),
                            Some(json!({})),
                            None,
                        )
                    }
                    _ => return Err("unknown dm subcommand (expected send|send-once|new-send-id|list|read|pending|retry|export-file|export-receipt|import-file|export-code|receipt-code|import-code)".into()),
                }
            }

            "spaces" => {
                let sub = pop_positional(
                    &mut rest,
                    "create|list|channel|invite|join|dismiss|rules|export-mine|remove-local|revoke|lift-revocation",
                )?;
                match sub.as_str() {
                    "create" => {
                        let file = take_opt(&mut rest, "--rules-file")?;
                        let name = match take_opt(&mut rest, "--name")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "name")?,
                        };
                        if !rest.is_empty() {
                            return Err("Use wbg spaces create NAME [--rules-file FILE].".into());
                        }
                        let mut body = json!({"name": name});
                        // Older hosts ignore unknown fields on ordinary creation.
                        let path = if let Some(file) = file {
                            body["house_rules_v1"] = Value::String(read_house_rules(&file)?);
                            CREATE_WITH_RULES_PATH
                        } else {
                            "/api/v1/spaces"
                        };
                        ("POST", path.to_owned(), Some(body), None)
                    }
                    "list" => ("GET", "/api/v1/spaces".to_string(), None, None),
                    "channel" => {
                        let kind = take_opt(&mut rest, "--kind")?;
                        let sid = match take_opt(&mut rest, "--space-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "space_id")?,
                        };
                        let name = match take_opt(&mut rest, "--name")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "name")?,
                        };
                        let seg = percent_encode_segment(&sid);
                        (
                            "POST",
                            format!("/api/v1/spaces/{seg}/channels"),
                            Some(json!({ "name": name, "kind": kind })),
                            None,
                        )
                    }
                    "invite" => {
                        let review = take_flag(&mut rest, "--review");
                        let contact = take_opt(&mut rest, "--contact-id")?;
                        let sid = match take_opt(&mut rest, "--space-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "space_id")?,
                        };
                        let cid = match contact {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "contact_id")?,
                        };
                        if !rest.is_empty()
                            || [&sid, &cid]
                                .iter()
                                .any(|id| id.trim().is_empty() || id.starts_with('-'))
                        {
                            return Err(
                                "Use wbg spaces invite SPACE_ID CONTACT_ID [--review].".into()
                            );
                        }
                        if review || io::stdin().is_terminal() {
                            return review_space_invite(data_dir, &sid, &cid);
                        }
                        let seg = percent_encode_segment(&sid);
                        (
                            "POST",
                            format!("/api/v1/spaces/{seg}/invite"),
                            Some(json!({ "contact_id": cid })),
                            None,
                        )
                    }
                    "join" | "dismiss" => {
                        return space_offer_command(data_dir, rest, sub == "dismiss");
                    }
                    "rules" => return show_space_rules(data_dir, &rest),
                    "export-mine" => return export_my_space_posts(data_dir, rest),
                    "remove-local" => return remove_local_space(data_dir, &rest),
                    "revoke" | "lift-revocation" => {
                        let epoch = if sub == "lift-revocation" {
                            let value = take_opt(&mut rest, "--epoch")?
                                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                                .and_then(|s| s.parse::<u64>().ok())
                                .filter(|&n| n > 0)
                                .ok_or("Pass --epoch with the current positive epoch from 'wbg spaces list'.")?;
                            Some(value)
                        } else {
                            None
                        };
                        let member = take_opt(&mut rest, "--member-id")?;
                        let sid = match take_opt(&mut rest, "--space-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "space_id")?,
                        };
                        let mid = match member {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "member_id")?,
                        };
                        let Some(epoch) = epoch else {
                            if !rest.is_empty() {
                                return Err("Use wbg spaces revoke SPACE_ID MEMBER_ID.".into());
                            }
                            return review_space_revocation(data_dir, &sid, &mid);
                        };
                        if !rest.is_empty()
                            || [&sid, &mid]
                                .iter()
                                .any(|id| id.trim().is_empty() || id.starts_with('-'))
                        {
                            return Err("usage: wbg spaces lift-revocation SPACE_ID MEMBER_ID --epoch EPOCH".into());
                        }
                        let seg = percent_encode_segment(&sid);
                        (
                            "POST",
                            format!("/api/v1/spaces/{seg}/lift-revocation"),
                            Some(json!({"member_id": mid, "expected_epoch": epoch})),
                            None,
                        )
                    }
                    _ => return Err("unknown spaces subcommand".into()),
                }
            }

            "channel" => {
                let sub = pop_positional(&mut rest, "send|list")?;
                match sub.as_str() {
                    "send" => {
                        let thread_root = take_opt(&mut rest, "--thread-root")?;
                        let reply_to = take_opt(&mut rest, "--reply-to")?;
                        let ch_id = match take_opt(&mut rest, "--channel-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "channel_id")?,
                        };
                        let body = match take_opt(&mut rest, "--body")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "body")?,
                        };
                        if !rest.is_empty() {
                            return Err("Unexpected channel arguments. Put vault options before channel send.".into());
                        }
                        let seg = percent_encode_segment(&ch_id);
                        (
                            "POST",
                            format!("/api/v1/channels/{seg}/send"),
                            Some(json!({
                                "body": body,
                                "thread_root_id": thread_root,
                                "reply_to_id": reply_to,
                            })),
                            None,
                        )
                    }
                    "list" => {
                        let ch_id = match take_opt(&mut rest, "--channel-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "channel_id")?,
                        };
                        let seg = percent_encode_segment(&ch_id);
                        (
                            "GET",
                            format!("/api/v1/channels/{seg}/messages"),
                            None,
                            None,
                        )
                    }
                    _ => return Err("unknown channel subcommand (expected send|list)".into()),
                }
            }

            "react" => {
                let remove = take_flag(&mut rest, "--remove");
                let mid = match take_opt(&mut rest, "--message-id")? {
                    Some(v) => v,
                    None => pop_positional(&mut rest, "message_id")?,
                };
                let emoji = match take_opt(&mut rest, "--emoji")? {
                    Some(v) => v,
                    None => pop_positional(&mut rest, "emoji")?,
                };
                let seg = percent_encode_segment(&mid);
                (
                    "POST",
                    format!("/api/v1/messages/{seg}/react"),
                    Some(json!({ "emoji": emoji, "remove": remove })),
                    None,
                )
            }

            "delete-for-me" => return delete_received_dm(data_dir, &rest),
            "delete" => {
                let mid = match take_opt(&mut rest, "--message-id")? {
                    Some(v) => v,
                    None => pop_positional(&mut rest, "message_id")?,
                };
                if !rest.is_empty() || mid.trim().is_empty() || mid.starts_with('-') {
                    return Err("Use wbg delete MESSAGE_ID. To remove a received DM only from this vault, use wbg delete-for-me MESSAGE_ID.".into());
                }
                let seg = percent_encode_segment(&mid);
                ("POST", format!("/api/v1/messages/{seg}/delete"), None, None)
            }

            "media" => {
                let sub = pop_positional(&mut rest, "media subcommand")?;
                match sub.as_str() {
                    "limit" if rest.as_slice() == ["apply"] => {
                        ("POST", "/api/v1/host/media-limit".into(), None, None)
                    }
                    "limit" => return media_limit_command(data_dir, &rest),
                    "relay-limit" => return media_relay_limit_command(data_dir, &rest),
                    "relay-uploads" => {
                        let (method, body) = match rest.as_slice() {
                            [] => ("GET", None),
                            [action] if action == "pause" => {
                                ("POST", Some(json!({ "paused": true })))
                            }
                            [action] if action == "resume" => {
                                ("POST", Some(json!({ "paused": false })))
                            }
                            _ => return Err("usage: wbg media relay-uploads [pause|resume]".into()),
                        };
                        (method, "/api/v1/host/relay-uploads".into(), body, None)
                    }
                    "compact" => return media_compact_command(data_dir, &rest),
                    "estimate-dm" | "estimate-dms" => {
                        let usage = if sub == "estimate-dms" {
                            "Use wbg media estimate-dms [--saved-goals] --copies 1..32 [--reserve-percent 0..100] [--disk]."
                        } else {
                            "Use wbg media estimate-dm CONTACT_ID --copies 1..32 [--reserve-percent 0..100] [--disk]."
                        };
                        let disk = take_flag(&mut rest, "--disk");
                        let goals = sub == "estimate-dms" && take_flag(&mut rest, "--saved-goals");
                        let copies = take_opt(&mut rest, "--copies")?
                            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                            .and_then(|s| s.parse::<u8>().ok())
                            .filter(|n| (1..=32).contains(n))
                            .ok_or(usage)?;
                        let reserve_percent = match take_opt(&mut rest, "--reserve-percent")? {
                            None => 10,
                            Some(s) if s.bytes().all(|b| b.is_ascii_digit()) => {
                                s.parse::<u8>().ok().filter(|&n| n <= 100).ok_or(usage)?
                            }
                            _ => return Err(usage.into()),
                        };
                        let path = match (sub.as_str(), rest.as_slice()) {
                            ("estimate-dms", []) => "/api/v1/dms/storage-estimate".to_owned(),
                            ("estimate-dm", [contact])
                                if !contact.trim().is_empty() && !contact.starts_with('-') =>
                            {
                                let seg = percent_encode_segment(contact);
                                format!("/api/v1/dms/{seg}/storage-estimate")
                            }
                            _ => return Err(usage.into()),
                        };
                        let mut plan =
                            json!({ "copies": copies, "reserve_percent": reserve_percent });
                        if disk {
                            plan["include_disk"] = true.into();
                        }
                        if goals {
                            plan["use_saved_goals"] = true.into();
                        }
                        ("POST", path, Some(plan), None)
                    }
                    "upload" => {
                        let file_path = take_opt(&mut rest, "--file")?;
                        let explicit_b64 = take_opt(&mut rest, "--data-b64")?;
                        let mut filename = take_opt(&mut rest, "--filename")?;
                        let mime = take_opt(&mut rest, "--mime")?
                            .unwrap_or_else(|| "application/octet-stream".to_string());
                        let data_b64 = if let Some(b64) = explicit_b64 {
                            b64
                        } else {
                            let path_str = match file_path {
                                Some(p) => p,
                                None => pop_positional(&mut rest, "file")?,
                            };
                            if filename.is_none() {
                                filename = Path::new(&path_str)
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .map(ToOwned::to_owned);
                            }
                            let raw = fs::read(&path_str)
                                .map_err(|_| "failed reading media file".to_string())?;
                            STANDARD.encode(raw)
                        };
                        (
                            "POST",
                            "/api/v1/media/upload".to_string(),
                            Some(json!({
                                "filename": filename.unwrap_or_else(|| "attachment.bin".to_string()),
                                "mime": mime,
                                "data_b64": data_b64,
                            })),
                            None,
                        )
                    }
                    "backup-file" | "restore-file" => {
                        return encrypted_dm_copy(data_dir, sub == "restore-file", &rest);
                    }
                    "export" => {
                        let output = take_opt(&mut rest, "--output")?;
                        let allow_relay = take_flag(&mut rest, "--from-relays");
                        if let (Some(output), [message_id, index]) = (output, rest.as_slice()) {
                            let index = index
                                .parse::<usize>()
                                .map_err(|_| "invalid attachment index")?;
                            return export_dm_attachment(
                                data_dir,
                                message_id,
                                index,
                                Path::new(&output),
                                allow_relay,
                            );
                        }
                        return Err("usage: wbg media export MESSAGE_ID ATTACHMENT_INDEX --output FILE [--from-relays]".into());
                    }
                    "download" => {
                        let out_file = take_opt(&mut rest, "--out")?.map(PathBuf::from);
                        let att_json = take_opt(&mut rest, "--attachment-json")?;
                        let attachment = if let Some(raw_json) = att_json {
                            serde_json::from_str::<Value>(&raw_json)
                                .map_err(|_| "invalid --attachment-json".to_string())?
                        } else {
                            let blob_cid = match take_opt(&mut rest, "--blob-cid")? {
                                Some(v) => v,
                                None => pop_positional(&mut rest, "blob_cid")?,
                            };
                            let media_key = match take_opt(&mut rest, "--media-key")? {
                                Some(v) => v,
                                None => pop_positional(&mut rest, "media_key")?,
                            };
                            let filename = take_opt(&mut rest, "--filename")?
                                .unwrap_or_else(|| "download.bin".to_string());
                            let mime = take_opt(&mut rest, "--mime")?
                                .unwrap_or_else(|| "application/octet-stream".to_string());
                            let total_bytes = take_opt(&mut rest, "--total-bytes")?
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(0);
                            let chunk_count = take_opt(&mut rest, "--chunk-count")?
                                .and_then(|s| s.parse::<u32>().ok())
                                .unwrap_or(1);
                            json!({
                                "blob_cid": blob_cid,
                                "media_key": media_key,
                                "filename": filename,
                                "mime": mime,
                                "total_bytes": total_bytes,
                                "chunk_count": chunk_count,
                            })
                        };
                        (
                            "POST",
                            "/api/v1/media/download".to_string(),
                            Some(json!({ "attachment": attachment })),
                            out_file,
                        )
                    }
                    "list" => {
                        let filename = take_opt(&mut rest, "--filename")?;
                        let after = take_attachment_cursor(&mut rest)?;
                        let path = match rest.as_slice() {
                            [] => "/api/v1/dms/attachments".to_string(),
                            [contact_id] => format!(
                                "/api/v1/dms/{}/attachments",
                                percent_encode_segment(contact_id)
                            ),
                            _ => return Err("usage: wbg media list [CONTACT_ID] [--filename TEXT] [--after ROW_ID:INDEX]".into()),
                        };
                        (
                            "POST",
                            path,
                            Some(json!({ "after": after, "filename": filename })),
                            None,
                        )
                    }
                    "list-local" => {
                        let filename = take_opt(&mut rest, "--filename")?;
                        let after = take_attachment_cursor(&mut rest)?;
                        if !rest.is_empty() {
                            return Err("usage: wbg media list-local [--filename TEXT] [--after ROW_ID:INDEX]".into());
                        }
                        (
                            "POST",
                            "/api/v1/media/list-local".to_string(),
                            Some(json!({ "after": after, "filename": filename })),
                            None,
                        )
                    }
                    "cleanup-preview" | "cleanup" => {
                        let body = if sub == "cleanup" {
                            if !take_flag(&mut rest, "--consent") {
                                return Err("review with wbg media cleanup-preview, then pass --consent to clean up".into());
                            }
                            let preview_id = pop_positional(&mut rest, "preview_id")?;
                            json!({ "preview_id": preview_id, "user_consented": true })
                        } else {
                            json!({})
                        };
                        if !rest.is_empty() {
                            return Err(format!("unexpected arguments for wbg media {sub}"));
                        }
                        ("POST", format!("/api/v1/media/{sub}"), Some(body), None)
                    }
                    "reclaim-expired-relay" => {
                        if !take_flag(&mut rest, "--consent") || !rest.is_empty() {
                            return Err("usage: wbg media reclaim-expired-relay --consent".into());
                        }
                        (
                            "POST",
                            "/api/v1/media/reclaim-expired-relay".to_string(),
                            Some(json!({ "user_consented": true })),
                            None,
                        )
                    }
                    "handoff-relay-copies" => return media_handoff::run(data_dir, rest),
                    "standby-relay" => return media_handoff::standby(data_dir, rest),
                    "relay-repairs" => {
                        if !rest.is_empty() {
                            return Err("usage: wbg media relay-repairs".into());
                        }
                        ("GET", "/api/v1/media/relay-repairs".to_string(), None, None)
                    }
                    "cancel-relay-repair" => {
                        let id = pop_positional(&mut rest, "schedule_id")?
                            .parse::<i64>()
                            .map_err(|_| "invalid repair schedule ID".to_string())?;
                        if id <= 0 || !rest.is_empty() {
                            return Err("usage: wbg media cancel-relay-repair SCHEDULE_ID".into());
                        }
                        (
                            "POST",
                            "/api/v1/media/cancel-relay-repair".to_string(),
                            Some(json!({ "id": id })),
                            None,
                        )
                    }
                    "check-relays"
                    | "keep-offline"
                    | "remove-local"
                    | "verify-relay-copy"
                    | "restore-relay-copy"
                    | "handoff-relay-copy"
                    | "repair-relay-copy"
                    | "schedule-relay-repair"
                    | "share-to-dm" => {
                        let mut action = sub.as_str();
                        let consent = take_flag(&mut rest, "--consent");
                        let copy_details = matches!(
                            action,
                            "restore-relay-copy" | "handoff-relay-copy" | "repair-relay-copy"
                        ) && take_flag(&mut rest, "--details");
                        let operation_id = if sub == "share-to-dm" {
                            take_opt(&mut rest, "--operation-id")?
                        } else {
                            None
                        };
                        let message_id =
                            percent_encode_segment(&pop_positional(&mut rest, "message_id")?);
                        let index = pop_positional(&mut rest, "attachment_index")?
                            .parse::<usize>()
                            .map_err(|_| "invalid attachment index".to_string())?;
                        let mut body = if sub == "check-relays" {
                            let details = take_flag(&mut rest, "--details");
                            if consent || !rest.is_empty() {
                                return Err(
                                    "usage: wbg media check-relays MESSAGE_ID ATTACHMENT_INDEX [--details]"
                                        .into(),
                                );
                            }
                            json!({ "include_details": details, "include_separation": true })
                        } else if matches!(sub.as_str(), "keep-offline" | "remove-local") {
                            if !consent || !rest.is_empty() {
                                return Err(format!(
                                    "usage: wbg media {sub} MESSAGE_ID ATTACHMENT_INDEX --consent"
                                ));
                            }
                            json!({ "user_consented": true })
                        } else if sub == "share-to-dm" {
                            let contact_id = pop_positional(&mut rest, "contact_id")?;
                            if !consent || !rest.is_empty() {
                                return Err("usage: wbg media share-to-dm MESSAGE_ID ATTACHMENT_INDEX CONTACT_ID --consent [--operation-id SEND_ID]".into());
                            }
                            let mut body =
                                json!({ "user_consented": true, "contact_id": contact_id });
                            if let Some(id) = operation_id {
                                action = "share-to-dm-once";
                                body["operation_id"] = json!(id);
                            }
                            body
                        } else if sub == "verify-relay-copy" {
                            match take_opt(&mut rest, "--from")? {
                                Some(source)
                                    if consent
                                        && rest.is_empty()
                                        && !message_id.is_empty()
                                        && !message_id.starts_with("--")
                                        && matches!(wbg_overlay::parse_peer_spec(&source), Ok((_, Some(_))))
                                        && wbg_daemon::normalize_relay_endpoint(&source)
                                            .is_ok_and(|(spec, _)| spec.eq_ignore_ascii_case(&source)) =>
                                {
                                    json!({ "user_consented": true, "source_relay": source })
                                }
                                _ => return Err("usage: wbg media verify-relay-copy MESSAGE_ID ATTACHMENT_INDEX --from HOST:PORT#KEY --consent".into()),
                            }
                        } else if sub == "handoff-relay-copy" {
                            let from = take_opt(&mut rest, "--from")?;
                            let to = take_opt(&mut rest, "--to")?;
                            match (from, to) {
                                (Some(source), Some(destination)) if consent && rest.is_empty() =>
                                    json!({ "user_consented": true, "source_relay": source, "destination_relay": destination }),
                                _ => return Err("usage: wbg media handoff-relay-copy MESSAGE_ID ATTACHMENT_INDEX --from HOST:PORT#KEY --to HOST:PORT#KEY --consent [--details]".into()),
                            }
                        } else if matches!(
                            sub.as_str(),
                            "repair-relay-copy" | "schedule-relay-repair"
                        ) {
                            match take_opt(&mut rest, "--to")? {
                                Some(relay_spec) if consent && rest.is_empty() => {
                                    json!({ "user_consented": true, "relay_spec": relay_spec })
                                }
                                _ => {
                                    let options = if sub == "repair-relay-copy" {
                                        " [--details]"
                                    } else {
                                        ""
                                    };
                                    return Err(format!(
                                        "usage: wbg media {sub} MESSAGE_ID ATTACHMENT_INDEX --to HOST:PORT#KEY --consent{options}"
                                    ));
                                }
                            }
                        } else {
                            let relay = take_opt(&mut rest, "--relay")?;
                            if !consent || !rest.is_empty() {
                                return Err("usage: wbg media restore-relay-copy MESSAGE_ID ATTACHMENT_INDEX [--relay HOST:PORT#KEY] --consent [--details]".into());
                            }
                            if let Some(relay_spec) = relay {
                                action = "restore-relay-copy-to";
                                json!({ "user_consented": true, "relay_spec": relay_spec })
                            } else {
                                json!({ "user_consented": true })
                            }
                        };
                        if copy_details {
                            body["include_details"] = json!(true);
                        }
                        (
                            "POST",
                            format!("/api/v1/messages/{message_id}/attachments/{index}/{action}"),
                            Some(body),
                            None,
                        )
                    }
                    _ => return Err("unknown media subcommand; pass wbg --help for usage".into()),
                }
            }

            "embeds" => {
                let sub = pop_positional(&mut rest, "unfurl")?;
                if sub != "unfurl" {
                    return Err("unknown embeds subcommand (expected unfurl)".into());
                }
                let consent = take_flag(&mut rest, "--consent");
                let url = match take_opt(&mut rest, "--url")? {
                    Some(v) => v,
                    None => pop_positional(&mut rest, "url")?,
                };
                (
                    "POST",
                    "/api/v1/embeds/unfurl".to_string(),
                    Some(json!({ "url": url, "user_consented": consent })),
                    None,
                )
            }

            "calls" => {
                let sub = pop_positional(&mut rest, "active|join|leave|frame")?;
                match sub.as_str() {
                    "active" => ("GET", "/api/v1/calls/active".to_string(), None, None),
                    "join" => {
                        let room_id = match take_opt(&mut rest, "--room-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "room_id")?,
                        };
                        (
                            "POST",
                            "/api/v1/calls/join".to_string(),
                            Some(json!({ "room_id": room_id })),
                            None,
                        )
                    }
                    "leave" => {
                        let room_id = match take_opt(&mut rest, "--room-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "room_id")?,
                        };
                        (
                            "POST",
                            "/api/v1/calls/leave".to_string(),
                            Some(json!({ "room_id": room_id })),
                            None,
                        )
                    }
                    "frame" => {
                        let room_id = match take_opt(&mut rest, "--room-id")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "room_id")?,
                        };
                        let kind = match take_opt(&mut rest, "--kind")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "kind")?,
                        };
                        let data_b64 = match take_opt(&mut rest, "--data-b64")? {
                            Some(v) => v,
                            None => pop_positional(&mut rest, "data_b64")?,
                        };
                        (
                            "POST",
                            "/api/v1/calls/frame".to_string(),
                            Some(json!({
                                "room_id": room_id,
                                "kind": kind,
                                "data_b64": data_b64,
                            })),
                            None,
                        )
                    }
                    _ => {
                        return Err(
                            "unknown calls subcommand (expected active|join|leave|frame)".into(),
                        );
                    }
                }
            }

            _ => return Err("unknown wbg subcommand; pass --help for usage".into()),
        };

    let response = send_ipc_request(data_dir, method, &path, body.as_ref());
    let sensitive_fields: &[&str] = if path == ARCHIVE_SEARCH_PATH {
        &[
            "query",
            "exact_phrase",
            "exclude_terms",
            "author",
            "attachment_name",
            "message_ref",
        ]
    } else {
        &["passphrase", "body", "house_rules_v1"]
    };
    for &field in sensitive_fields {
        if let Some(Value::String(text)) = body.as_mut().and_then(|payload| payload.get_mut(field))
        {
            text.zeroize();
        }
    }
    let (status, resp_json) = response.map_err(|error| {
        if path.ends_with("/send-once") || path.ends_with("/share-to-dm-once") {
            format!("{error}. Retry with the same send ID and unchanged input.")
        } else if path.ends_with("/share-to-dm") {
            format!("{error}. Check the destination DM before sharing again.")
        } else {
            error
        }
    })?;

    if path == CREATE_WITH_RULES_PATH && status == 404 {
        return Err(
            "Update the host to create a Space with house rules. No Space was created.".into(),
        );
    }

    if path == CHECK_PASSPHRASE_PATH {
        // Only report a confirmed result. Never echo arbitrary response fields.
        if status == 200 && resp_json["verified"] == true {
            println!("{}", json!({ "verified": true }));
            return Ok(ExitCode::SUCCESS);
        }
        match resp_json["error"].as_str() {
            Some(error @ ("invalid_passphrase" | "vault_locked" | "unauthorized")) => {
                println!("{}", json!({ "error": error }));
                return Ok(ExitCode::FAILURE);
            }
            _ => return Err("the daemon could not verify the passphrase".into()),
        }
    }

    if status == 200
        && let Some(out_path) = maybe_out_path
    {
        if let Some(b64) = resp_json.get("data_b64").and_then(Value::as_str)
            && let Ok(bytes) = STANDARD.decode(b64)
        {
            fs::write(&out_path, bytes).map_err(|_| "failed writing output file".to_string())?;
        }
    }

    if status != 200 && path == "/api/v1/account/unlock" {
        // Preserve the machine-readable reply on stdout. An interrupted
        // upgrade can also surface as a generic database or I/O failure.
        match ipc_error_code(&resp_json) {
            "disk_full" => eprintln!(
                "Free space on the vault drive outside the vault folder, then retry unlock. Keep all vault files together."
            ),
            "internal_error" => eprintln!(
                "Keep all vault files together. Check free space and write access to the vault folder, then retry unlock."
            ),
            "local_request_busy" => {
                eprintln!("Wait for the current operation to finish, then retry unlock.")
            }
            _ => {}
        }
    }
    if status == 409 && path == "/api/v1/peers/save" && ipc_error_code(&resp_json) == "conflict" {
        eprintln!(
            "Check wbg status. For a temporary recommendation, verify the full key before adding --confirm-recommendation. Saving stops list selection and keeps trusting the key after withdrawal."
        );
    }
    if status == 409
        && matches!(
            path.as_str(),
            "/api/v1/invites/create" | "/api/v1/invites/accept"
        )
    {
        match ipc_error_code(&resp_json) {
            "invite_route_incompatible" => eprintln!("{}", DaemonError::InviteRouteIncompatible),
            "relay_tunnel_required" => eprintln!("{}", DaemonError::RelayTunnelRequired),
            _ => {}
        }
    }
    if status == 409
        && path.ends_with("/schedule-relay-repair")
        && ipc_error_code(&resp_json) == "relay_repair_already_scheduled"
    {
        eprintln!("{}", DaemonError::RelayRepairAlreadyScheduled);
    }
    if status == 200 && path.ends_with("/storage-estimate") && resp_json["truncated"] == true {
        eprintln!("Partial estimate. Only the newest 4096 attachment references are included.");
    }
    let formatted = if matches!(path.as_str(), "/api/v1/spaces" | CREATE_WITH_RULES_PATH) {
        terminal_json(&resp_json)
    } else {
        serde_json::to_string_pretty(&resp_json).unwrap_or_else(|_| "{}".to_string())
    };
    println!("{formatted}");

    let repair_confirmed =
        !path.ends_with("/repair-relay-copy") || resp_json["replicas_stored"].as_u64() == Some(1);
    if (200..300).contains(&status) && repair_confirmed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn usage_text() -> &'static str {
    concat!(
        "Usage: wbg [--data-dir <DIR> | --profile <NAME> | --service-vault] <COMMAND> [ARGS]\n\n",
        "  --service-vault          Use the vault explicitly selected for the Linux user service\n\n",
        "Commands:\n",
        "  status\n",
        "  device request NEW_DIR [--qr]  Create a 15-minute device link request (Linux preview)\n",
        "  device approve VAULT_DIR [--qr]  Check the device ID and approve on the stopped original\n",
        "  device list VAULT_DIR    List approvals and recent revocations on the stopped original\n",
        "  device revoke VAULT_DIR [--qr]  Revoke a device and print its signed notice\n",
        "  device retire-storage VAULT_DIR links|inboxes  Retire lost separate permission storage on a stopped desktop\n",
        "  device apply-revocation DIR  Record a signed notice on a linked device\n",
        "  device finish DIR        Confirm the original account on the new device\n",
        "  device show DIR [--qr]   Reopen a request or check a confirmed link\n",
        "  device history-request DIR [--qr]  Request a device list and optional conversations\n",
        "  device history-start DIR [--qr]  Request the first page of one full text conversation\n",
        "  device history-continue DIR [--qr]  Resume that contact or request later changes\n",
        "  device history-page DIR  Read a saved page, newest first\n",
        "  device roster-export VAULT_DIR NEW_DIRECTORY  Seal just the approved device list\n",
        "  device contacts-export VAULT_DIR NEW_DIRECTORY  Seal selected names and IDs without texts\n",
        "  device mixed-export VAULT_DIR NEW_DIRECTORY  Seal recent chats and names-only contacts together\n",
        "  device roster-show DIR  Read this device's last received device list\n",
        "  device history-export VAULT_DIR NEW_DIRECTORY  Seal up to 16 selected conversations\n",
        "  device history-share VAULT_DIR NEW_DIRECTORY  Allow continuing updates for one device and contact\n",
        "  device history-sync DIR [--once]  Pull shared texts and signed device lists on a pinned router\n",
        "  device history-stop VAULT_DIR  Stop sharing one conversation with a linked device\n",
        "  device history-disconnect DIR  Keep local texts and stop checking for updates\n",
        "  device history-import DIR DIRECTORY  Update the device list and refresh selected conversations\n",
        "  device history-list DIR  List saved contacts on this device\n",
        "  device history-open DIR  Read one saved conversation by contact ID\n",
        "  device history-forget DIR  Remove one local copy and cancel outstanding updates\n",
        "  device history-show DIR  Read the last imported copy in a private terminal\n",
        "  device chat request LINK_DIR OUT  Request 15 minutes of offline texts (Linux preview)\n",
        "  device chat approve VAULT_DIR IN OUT  Authorize one linked device and verified contact\n",
        "  device peer accept VAULT_DIR IN  Accept a verified contact's linked device\n",
        "  device chat request-live LINK_DIR OUT  Request a pinned test router session\n",
        "  device chat approve-live VAULT_DIR IN OUT  Approve that device, contact and router\n",
        "  device peer accept-live VAULT_DIR IN  Accept a live device grant\n",
        "  device chat|peer live DIR  Exchange live texts for the rest of the 15-minute grant\n",
        "  device chat request-sync LINK_DIR OUT  Request live texts saved in both accounts\n",
        "  device chat approve-sync VAULT_DIR IN OUT  Approve saved texts for one verified contact\n",
        "  device peer accept-sync VAULT_DIR IN  Accept saved texts and automatic account copies\n",
        "  device chat|peer sync DIR  Exchange texts under a saved-chat grant\n",
        "  device chat request-inbox LINK_DIR OUT  Request new ordinary DM texts\n",
        "  device chat approve-inbox OWNER_DIR IN OUT  Approve one linked inbox\n",
        "  device peer accept-inbox PEER_DIR IN  Also send new plain DMs to this device\n",
        "  device chat renew-inbox LINK_DIR OUT  Prepare a new grant for the same inbox\n",
        "  device peer replace-inbox PEER_DIR IN OUT  Accept renewal and return confirmation\n",
        "  device chat finish-inbox LINK_DIR IN  Switch to the confirmed renewal\n",
        "  device chat cancel-inbox LINK_DIR  Discard a renewal the contact never accepted\n",
        "  device chat inbox LINK_DIR  Receive and reply until the 15-minute or 24-hour grant expires\n",
        "  device chat|peer send|retry DIR OUT  Seal text or re-export the last packet\n",
        "  device chat|peer read DIR IN  Open one incoming text\n",
        "  device chat|peer show DIR  Show the active exchange in a private terminal\n",
        "  device peer revoke VAULT_DIR  Apply the original account's signed notice\n",
        "  device to-code DIRECTORY --consent >code.txt  Convert a sealed folder for Android\n",
        "  device to-code DIRECTORY --consent --offline-qr request|approval|text >private.html\n",
        "                          Show a sealed offline packet to a nearby Android phone\n",
        "  device from-code NEW_DIRECTORY --consent <code.txt  Convert an Android text code\n",
        "    Device links do not enable live messaging or account recovery.\n",
        "  doctor                  Check the selected client locally without printing private identifiers\n",
        "  directory check <DIR>   Validate private router list files locally without contacting routers\n",
        "  directory probe <PROFILE> --consent  Ask the running daemon to check its primary private list\n",
        "                          Each contacted router sees your source IP. A matching key does not prove DM delivery or public availability.\n",
        "  directory install <PROFILE> <ISSUE_DIR>  Install a private list against a pinned key on Linux\n",
        "  directory rotate <PROFILE> <ISSUE_DIR> [--transit]  Replace the trusted publisher and list on Linux\n",
        "    Stop the profile and back up its key, list and acceptance record first. Enter independently verified public keys at the prompts.\n",
        "    Use --transit for the profile's separate list of intermediary routers.\n",
        "  storage usage            Measure local profile disk use by category in bytes\n",
        "  desktop [--choose-vault|--offline]  Check and open the installed Linux desktop app\n",
        "  --profile NAME desktop [--new] [--offline]  Open a separate Linux desktop account\n",
        "    Use --new only for an unused profile. Finish signup in the app. To reopen, omit --new.\n",
        "    After interrupted setup, run wbg --profile NAME vault list --selected. Keep partial files.\n",
        "    If you never created an account, retry with a different unused name.\n",
        "  updates                  Show Linux update settings, versions and restart instructions\n",
        "  updates install          Confirm a Wobbegong-only package update in this terminal\n",
        "  updates automatic|ask|manual  Update only Wobbegong and set the computer's update mode\n",
        "  updates check-activation  Check the installed Linux package and saved withdrawals locally\n",
        "  updates restart router WHEN                 Restart now or after 1–1440 minutes\n",
        "  updates restart headless WHEN --lock-vault  Restart now or after 1–1440 minutes and lock the vault\n",
        "  updates cancel router|headless                 Cancel a pending service restart\n",
        "  ui url [--port]          Print the headless browser URL or its port\n",
        "  ui access-code           Generate a one-time headless browser code\n",
        "  ui cancel-code           Cancel the unused code and keep paired browsers connected\n",
        "  ui sessions              List paired headless browsers\n",
        "  ui handoff OLD_ID --keep NEW_ID  Disconnect the old browser only if the replacement is connected\n",
        "    Unlock the vault and enter the new session ID shown in Account and Vault on the replacement browser.\n",
        "  ui revoke-session <ID>   Disconnect one headless browser\n",
        "  ui revoke-others --keep ID  Disconnect all other browsers and cancel unused pairing and launch codes\n",
        "    Use the session ID from Account and Vault in a connected, unlocked browser you trust. If none is trusted, use ui lockdown.\n",
        "  ui revoke-access         Revoke browser sessions and unused codes without changing the vault lock state\n",
        "  ui lockdown              Revoke all browser sessions and unused codes and lock this vault\n",
        "  ui replace-browser --revoke-all    Lock and revoke all browser access, then issue one replacement code\n",
        "    Check your passphrase first. You need the original vault and passphrase to reconnect.\n",
        "  vault list                List local vault files without starting the daemon\n",
        "  vault list --selected     Inspect the vault selected by the launcher\n",
        "  vault list --under <DIR>  Search a chosen folder and nearby subfolders\n",
        "  vault snapshot ORIGINAL NEW_DIR  Copy and verify a stopped Linux chat vault and selected settings, excluding media files\n",
        "  vault verify <DIR> [--compare-current ORIGINAL [--client-settings]] [--match-account] [--local-dm-media]  Check a stopped Linux backup read-only\n",
        "    --compare-current ORIGINAL  Compare vault.db and vault.salt with a separate stopped original folder\n",
        "    --client-settings       With --compare-current, also compare selected saved client settings byte for byte\n",
        "    --match-account         Privately enter the original WBG0 account ID to confirm the backup matches\n",
        "    --local-dm-media        Check saved DM files offline, up to 4,096 references and 256 MiB\n",
        "  vault remember <DIR>     Use an existing vault folder by default\n",
        "  vault forget             Resume automatic discovery on the next start\n",
        "  account create --alias <ALIAS> [--passphrase-stdin]\n",
        "  account unlock [--passphrase-stdin]\n",
        "  account check-passphrase [--passphrase-stdin]  Check the unlocked vault without changing the session\n",
        "  account change-passphrase  Linux only. Stop Wobbegong and wbgd first. Hidden terminal prompts only.\n",
        "  account lock\n",
        "    Create, unlock and check-passphrase use a hidden terminal prompt. Use --passphrase-stdin for a pipe.\n",
        "  handles [status]          Show public discovery and pending withdrawals for this unlocked account\n",
        "  handles withdraw          Stop renewal locally and send signed withdrawals to approved routers\n",
        "  handles retry             Retry pending withdrawals on approved live routers\n",
        "  handles publish           Confirm public discovery again in a terminal\n",
        "    Publishing requires --publish-public-handles and a connected home relay selected in Mesh and routers.\n",
        "    Updated clients reject records after 24 hours. Old or copied records can remain.\n",
        "  requests [limits]          Show request limits and blocked senders for the unlocked account\n",
        "  requests limits HOURLY DAILY  Set rolling limits (0–1000 each, defaults 10 and 50)\n",
        "    Either zero stops unsolicited first contacts and new space invitations.\n",
        "  requests block ACCOUNT_ID    Decline new invitations from this account\n",
        "  requests unblock ACCOUNT_ID  Remove a sender block\n",
        "  peers add-relay <HOST[:PORT]>  Add a trusted router and keep a working primary\n",
        "  peers connect <ADDR> [--relay]  Connect and make a negotiated relay primary\n",
        "    Unattended connections require an invitation or an address with a saved key.\n",
        "  relay trust <HOST[:PORT]>  Inspect and approve an upstream relay for router setup\n",
        "  relay invite [--qr]        Print this profile's router invitation as text or QR\n",
        "  router invite [--qr]       Show the installed router's HOST:PORT#KEY or a QR code\n",
        "  router claim [start|status|approve|cancel]  Link this router to one account. Start is the default\n",
        "  router unclaim             Revoke the linked account here and keep the router identity\n",
        "  nodes link                 Paste a private claim invitation into a hidden terminal prompt\n",
        "  nodes manage               Pick a saved router by number in a private terminal\n",
        "  nodes label ID             Set a private label at the prompt. Type /clear to remove it\n",
        "  nodes list                 List this account's pending and linked routers\n",
        "  nodes status ID            Check approval, upload settings and uptime\n",
        "  nodes report [ID]          Show activity shared by one linked router. Omit ID for a single link\n",
        "  nodes report ID --verify-copy MESSAGE_ID ATTACHMENT_INDEX --consent\n",
        "                             Read and check a complete DM attachment from that router during sharing.\n",
        "                             No copy is saved. The reads count toward the router's totals.\n",
        "  nodes traffic ID           Read live totals while the router owner permits sharing\n",
        "  nodes pause|resume ID      Pause or resume new media uploads on a linked router\n",
        "  nodes unlink ID            Ask the router to revoke this account's control\n",
        "  nodes forget ID            Remove the local entry only. The router may stay linked\n",
        "  mesh key                   Print this profile's public mesh key (unpadded base64url)\n",
        "  mesh enrollment            Print this unlocked account ID and public device key for a private group\n",
        "  mesh prepare NEW_DIR       Prepare separate private group files for clients and routers\n",
        "  mesh install client.json   Review and install a first group on a stopped Linux client\n",
        "  router mesh install router.json  Review and install a first group on a stopped Linux router\n",
        "  mesh block | router mesh block  Block one public key on this managed Linux profile\n",
        "  router key                 Print the installed router's public mesh key\n",
        "  relay fingerprint          Show this router's address and public fingerprint\n",
        "  router fingerprint         Show the installed router's fingerprint\n",
        "  router links               Show uptime, peer activity, retries, links and return paths\n",
        "  router status              Inspect the router without selecting a chat vault\n",
        "  router doctor              Check local routing, mailbox and media status privately\n",
        "  router doctor --dm         Diagnose two-router DM delays locally. Run on both routers\n",
        "  router verify-mailbox [--against ORIGINAL_DIR] [--expect-fingerprint SHA256:…]\n",
        "                            Inspect a stopped Linux router before startup\n",
        "  router traffic [--json]    Show seven days of local forwarding, mailbox and media activity\n",
        "  router traffic share       Let the linked account read new traffic totals for up to one hour\n",
        "  router traffic stop-sharing  End access to traffic totals immediately\n",
        "  router settings            Manage the installed Linux router and new media copies\n",
        "  router mailbox [off|checks|copies]  Show or change background mail for opted-in phones\n",
        "  router limits [suggested|default]  Show configured limits, preview suggestions or save fixed defaults\n",
        "  router limits [--media-mib N] [--local-reserve-mib N] [--retention-hours N] [--forward-kib-s N] [--serve-kib-s N]\n",
        "    Save any subset for the next restart. Forwarding and serving each allow 128 to 1024 KiB/s.\n",
        "    Hosted media, directory reads and queued mail share the serving rate.\n",
        "  router storage usage       Measure the router's disk use by category\n",
        "  router drain [start|cancel]  Show progress, refuse new forwards, mail and uploads, or resume\n",
        "    Existing mail can still be collected. Draining never withdraws media or stops the service.\n",
        "  router media relay-uploads [pause|resume]  Manage new router media copies\n",
        "  router media withdraw --consent  Permanently remove one batch of hosted media, possibly the last copy\n",
        "    Requires active drain and no pending uploads. Keeps mail and router identity.\n",
        "  router approve [FINGERPRINT]  Allow a verified router to receive return traffic\n",
        "  router revoke [FINGERPRINT]   Withdraw return forwarding, including while offline\n",
        "  peers save <HOST:PORT#KEY> [--confirm-recommendation]  Save a connected relay for reconnect\n",
        "    Verify the full key before confirming a temporary router. Saving stops list selection\n",
        "    and keeps trusting the key even after the list withdraws it.\n",
        "  peers disconnect <HOST:PORT#KEY>  Pause this key until resume or restart\n",
        "  peers resume <HOST:PORT#KEY>  Lift a pause without saving trust\n",
        "  peers forget <HOST:PORT#KEY>  Remove saved trust and keep the live connection\n",
        "  peers block <HOST:PORT#KEY>  Disconnect and block this key across restarts\n",
        "  peers unblock <HOST:PORT#KEY>  Remove a block without adding trust\n",
        "  peers deny-media <HOST:PORT#KEY>  Stop new media uploads to this key at all addresses\n",
        "  peers allow-media <HOST:PORT#KEY>  Clear that restriction using the original denied entry\n",
        "  peers replace <HOST:PORT#OLD_KEY>  Verify and replace a changed key interactively\n",
        "  peers reconnect <HOST:PORT#KEY>  Retry the saved relay and keep a live primary\n",
        "  peers prefer <HOST:PORT#KEY>  Make a connected standby primary for this run\n",
        "  invites <create|list|revoke INVITE_ID|accept>\n",
        "  contacts <list|verify>\n",
        "  contacts separate-copies CONTACT_ID on|off  Skip repeated hosts and storage groups for new DM uploads\n",
        "  archives list             List saved Discord channels and archive storage usage\n",
        "  archives search           Read a JSON search object from stdin\n",
        "  archives open-message <GUILD_ID> <CHANNEL_ID> <MESSAGE_ID> [--observation-id ID] [--context N]\n",
        "  archives inspect <FILE> [FILE ...]  List source channels and counts locally\n",
        "    Counts compare selected rows only. Missing messages do not prove deletion.\n",
        "  archives import <FILE> [FILE ...] [--channel GUILD_ID/CHANNEL_ID] --consent\n",
        "  archives inspect <DISCORDCHATEXPORTER.zip>\n",
        "  archives import <DISCORDCHATEXPORTER.zip> --channel GUILD_ID/CHANNEL_ID --consent\n",
        "  archives inspect-discrub <DISCRUB.zip>\n",
        "  archives inspect-discrub --channel GUILD_ID/CHANNEL_ID <PAGE> [PAGE ...]\n",
        "  archives inspect-discrub <DISCRUB.zip> --channel GUILD_ID/CHANNEL_ID --group GROUP\n",
        "  archives import-discrub --channel GUILD_ID/CHANNEL_ID <PAGE> [PAGE ...] --consent\n",
        "  archives import-discrub <DISCRUB.zip> --channel GUILD_ID/CHANNEL_ID --group GROUP --consent\n",
        "  archives inspect-package <CHANNEL_DIRECTORY> [--summary]\n",
        "  archives inspect-package <PACKAGE.zip> [--channel GUILD_ID/CHANNEL_ID]\n",
        "  archives import-package <CHANNEL_DIRECTORY> --consent\n",
        "  archives import-package <PACKAGE.zip> --channel GUILD_ID/CHANNEL_ID --consent\n",
        "  archives export <GUILD_ID> <CHANNEL_ID> --output <FILE>\n",
        "  archives remove <GUILD_ID> <CHANNEL_ID> --consent\n",
        "  archives erase-message <GUILD_ID> <CHANNEL_ID> <MESSAGE_ID> --consent\n",
        "  dm <send|list|read>\n",
        "  dm new-send-id           Generate an ID for one retryable send\n",
        "  dm send-once <CONTACT_ID> <SEND_ID> [--reply-to <MESSAGE_ID>] < MESSAGE_FILE\n",
        "    Retry unchanged input with the same ID to avoid a duplicate. Recipients can read it again.\n",
        "  dm retry <MESSAGE_ID>     Request an earlier retry of the saved message\n",
        "  dm pending [--before <CURSOR>]  List unconfirmed outgoing DMs and their retry state\n",
        "  dm export-file <MESSAGE_ID> <NEW_DIRECTORY> --consent\n",
        "  dm export-receipt <MESSAGE_ID> <NEW_DIRECTORY> --consent\n",
        "  dm import-file <CONTACT_ID> <DIRECTORY> --consent\n",
        "  dm export-code <MESSAGE_ID> --consent > DM_CODE_FILE\n",
        "  dm receipt-code <MESSAGE_ID> --consent > RECEIPT_CODE_FILE\n",
        "  dm import-code <CONTACT_ID> --consent < CODE_FILE\n",
        "    On Linux, verify the contact first. Select Mesh > Offline with strict mode off and restart both clients.\n",
        "    Transfer the whole directory or one encrypted line. Import a code only through redirected input.\n",
        "    Exporting a queued text DM does not confirm delivery. Import the returned receipt to confirm it.\n",
        "  spaces <create|list|channel|invite|join|dismiss|rules|export-mine|remove-local|revoke|lift-revocation>\n",
        "  spaces channel <SPACE_ID> <NAME> [--kind text|media|voice]   Space owner only.\n",
        "  spaces create <NAME> [--rules-file FILE]\n",
        "    Optional house rules are fixed at creation and visible to invitees and members.\n",
        "    Use plain UTF-8 text up to 2,048 bytes after trimming. Use spaces instead of tabs.\n",
        "  spaces list             Show Spaces and pending invitations\n",
        "  spaces join [CODE | --pending SPACE_ID] [--review]\n",
        "    Omit CODE for a hidden paste kept out of shell history. --review only shows the offer.\n",
        "    Read all rules. Type 'agree' for house rules if present, then 'join' to accept. Enter cancels.\n",
        "  spaces dismiss <SPACE_ID>   Review and type 'dismiss' to remove a pending invitation\n",
        "  spaces rules <SPACE_ID>     Show the rules and any recorded acceptance\n",
        "  spaces export-mine <SPACE_ID> --output <NEW_FILE> --consent\n",
        "    Save your locally confirmed text as plaintext JSON before removing a Space.\n",
        "    Skips unconfirmed older or remote posts and all attachments. Protect this file separately.\n",
        "  spaces remove-local <SPACE_ID>   Members can remove channel history and keys from this vault.\n",
        "    Review in a terminal and type REMOVE. Earlier posts, other copies and membership remain.\n",
        "    Contact the owner separately to be removed from the member list.\n",
        "  spaces invite <SPACE_ID> <CONTACT_ID> [--review]\n",
        "    Terminal input prompts for review. With redirected input, invitations grant access immediately.\n",
        "    Use --review to require a terminal for input and stderr. Enter cancels.\n",
        "  spaces revoke <SPACE_ID> <MEMBER_ID>   Owners can remove a member and rotate Space keys.\n",
        "    Review the full account ID in a terminal. Type REVOKE to confirm or press Enter to cancel.\n",
        "  spaces lift-revocation <SPACE_ID> <MEMBER_ID> --epoch <EPOCH>\n",
        "    Use the current epoch from 'wbg spaces list'. Lifting a revocation grants no access.\n",
        "    A separate invitation can share earlier messages.\n",
        "  channel <send|list>\n",
        "  react <MESSAGE_ID> <EMOJI> [--remove]\n",
        "  delete <MESSAGE_ID>\n",
        "  delete-for-me <MESSAGE_ID>  Remove a received DM from this vault only. Other copies remain.\n",
        "    Review the sender and timestamps in a terminal. Type DELETE to confirm or press Enter to cancel.\n",
        "  media <upload|download>\n",
        "  media estimate-dm <CONTACT_ID> --copies 1..32 [--reserve-percent 0..100] [--disk]\n",
        "  media estimate-dms [--saved-goals] --copies 1..32 [--reserve-percent 0..100] [--disk]\n",
        "    --disk estimates router database pages and separately reports this profile's local media database size.\n",
        "    With --saved-goals, --copies applies only to DMs without a goal.\n",
        "    Plan encrypted attachment storage for one chat or all visible saved DMs.\n",
        "    Apply one hypothetical copy count to all files with a 10% reserve by default.\n",
        "    Local records only. No uploads, storage grants, reservations or setting changes.\n",
        "  media limit [MIB|default]  Read, save, or clear the host limit for next startup\n",
        "  media limit apply           Apply the saved media cap to the running daemon\n",
        "  media relay-limit [0-32|default]  Save the relay attempt limit for new attachments\n",
        "  media relay-uploads [pause|resume]  Show or change admission of new uploads to this relay\n",
        "  media list [CONTACT_ID] [--filename TEXT] [--after ROW_ID:INDEX]\n",
        "  media list-local [--filename TEXT] [--after ROW_ID:INDEX]\n",
        "  media check-relays <MESSAGE_ID> <ATTACHMENT_INDEX> [--details]\n",
        "  media verify-relay-copy <MESSAGE_ID> <ATTACHMENT_INDEX> --from HOST:PORT#KEY --consent\n",
        "    Retrieve and verify the entire file from one connected router without saving a copy.\n",
        "  media keep-offline <MESSAGE_ID> <ATTACHMENT_INDEX> --consent\n",
        "  media export <MESSAGE_ID> <ATTACHMENT_INDEX> --output <FILE> [--from-relays]\n",
        "  media backup-file <MESSAGE_ID> <ATTACHMENT_INDEX> <NEW_FILE> --consent  Encrypted offline copy only\n",
        "  media restore-file <MESSAGE_ID> <ATTACHMENT_INDEX> <FILE> --consent  Requires the original live DM\n",
        "  media remove-local <MESSAGE_ID> <ATTACHMENT_INDEX> --consent\n",
        "  media cleanup-preview\n",
        "  media cleanup <PREVIEW_ID> --consent\n",
        "  media compact            Reclaim unused blockstore disk space with the daemon stopped\n",
        "  media reclaim-expired-relay --consent\n",
        "  media restore-relay-copy <MESSAGE_ID> <ATTACHMENT_INDEX> [--relay HOST:PORT#KEY] --consent [--details]\n",
        "  media handoff-relay-copy <MESSAGE_ID> <ATTACHMENT_INDEX> --from HOST:PORT#KEY --to HOST:PORT#KEY --consent [--details]\n",
        "  media repair-relay-copy <MESSAGE_ID> <ATTACHMENT_INDEX> --to HOST:PORT#KEY --consent [--details]\n",
        "    Add --details to see bytes recovered locally and from relays, elapsed time and acknowledged copies.\n",
        "  media schedule-relay-repair <MESSAGE_ID> <ATTACHMENT_INDEX> --to HOST:PORT#KEY --consent\n",
        "  media relay-repairs\n",
        "  media standby-relay <SCHEDULE_ID> --from HOST:PORT#KEY --to HOST:PORT#KEY [--remove|--move-now] --consent\n",
        "    Approve a standby or remove its approval. Use --move-now to switch to the approved standby even if the source is offline. This leaves any original copy untouched.\n",
        "  media cancel-relay-repair <SCHEDULE_ID>\n",
        "  media handoff-relay-copies <MESSAGE_ID> <ATTACHMENT_INDEX> [...] --from HOST:PORT#KEY --to HOST:PORT#KEY --consent\n",
        "  media share-to-dm <MESSAGE_ID> <ATTACHMENT_INDEX> <CONTACT_ID> --consent [--operation-id SEND_ID]\n",
        "    Use the same operation ID for retries of this share. Recipients can reopen or save the file.\n",
        "  embeds unfurl <URL> [--consent]\n",
        "  calls <active|join|leave|frame>\n"
    )
}

#[cfg(target_os = "linux")]
fn rotate_directory(profile: &Path, issue: &Path, transit: bool) -> Result<ExitCode, String> {
    fn prompt(label: &str) -> Result<Zeroizing<String>, &'static str> {
        use std::io::BufRead as _;
        const FAILED: &str = "Could not read a complete line. Rotation cancelled.";
        print!("{label}");
        io::stdout().flush().map_err(|_| FAILED)?;
        let mut line = Zeroizing::new(String::new());
        // Require the line ending within the limit. Never accept a truncated key.
        io::stdin()
            .lock()
            .take(44)
            .read_line(&mut line)
            .map_err(|_| FAILED)?;
        if line.pop() != Some('\n') {
            return Err("Expected one line of at most 43 characters. Rotation cancelled.");
        }
        Ok(line)
    }

    fn public_key(label: &str) -> Result<Zeroizing<String>, &'static str> {
        let key = prompt(label)?;
        if key.len() != 43 || URL_SAFE_NO_PAD.decode_slice(key.as_bytes(), &mut [0; 32]) != Ok(32) {
            return Err(
                "Enter the full 43-character public key in unpadded base64url with no spaces.",
            );
        }
        Ok(key)
    }

    if !io::stdin().is_terminal() || !io::stdout().is_terminal() || !io::stderr().is_terminal() {
        return Err(
            "Use a private interactive terminal without redirection to rotate a publisher.".into(),
        );
    }
    println!(
        "Stop this profile and privately back up router-directory.pub, router-directory.json and router-directory.accepted if present."
    );
    if transit {
        println!(
            "This changes only the transit list. Back up the files in the profile's transit folder."
        );
    }
    println!(
        "Verify both full publisher public keys independently of the incoming list. Input is visible. Never enter a private key."
    );
    let old_key = public_key("Current publisher PUBLIC key: ")?;
    let new_key = public_key("New publisher PUBLIC key: ")?;
    if *old_key == *new_key {
        return Err("The keys are identical. Use wbg directory install to renew this list.".into());
    }
    if *prompt("Type ROTATE to replace the trusted publisher and list, or press Enter to cancel: ")?
        != "ROTATE"
    {
        return Err("Rotation cancelled. No changes made.".into());
    }
    wbg_daemon::rotate_router_directory(profile, issue, transit, &old_key, &new_key)?;
    println!("Trusted publisher and signed router list replaced. No routers were contacted.");
    Ok(ExitCode::SUCCESS)
}

fn directory_probe_report(response: &Value) -> Result<(String, bool), &'static str> {
    const INVALID: &str = "Invalid router check response. Update the CLI and daemon together.";
    let fields = response
        .as_object()
        .filter(|o| o.len() == 1)
        .ok_or(INVALID)?;
    let results = fields
        .get("results")
        .and_then(Value::as_array)
        .filter(|rows| (1..=8).contains(&rows.len()))
        .ok_or(INVALID)?;
    let mut text = String::new();
    let mut verified = 0;
    let mut failed = 0;
    for (index, value) in results.iter().enumerate() {
        let label = match value.as_str().ok_or(INVALID)? {
            "verified" => {
                verified += 1;
                "Router key verified"
            }
            "excluded" => "Skipped by local policy",
            "self" => "Skipped this router",
            outcome => {
                failed += 1;
                match outcome {
                    "timeout" => "Timed out",
                    "refused" => "Connection refused",
                    "unreachable" => "Unreachable",
                    "key_mismatch" => "Router key mismatch",
                    "unverified" => "Could not verify router",
                    _ => return Err(INVALID),
                }
            }
        };
        let _ = writeln!(text, "Entry #{}  {label}", index + 1);
    }
    let skipped = results.len() - verified - failed;
    let _ = writeln!(
        text,
        "{verified} verified, {failed} failed, {skipped} skipped"
    );
    Ok((text, verified > 0 && failed == 0))
}

fn probe_directory(profile: &Path) -> Result<ExitCode, String> {
    eprintln!("Each listed router contacted by this check can see your source IP address.");
    match send_ipc_request(profile, "POST", DIRECTORY_PROBE_PATH, Some(&json!({"consent": true})))? {
        (200, result) => {
            let (report, ok) = directory_probe_report(&result)?;
            print!("{report}");
            Ok(if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        (403, _) => Err("Use an unlocked client in Automatic mode with no saved routers, or a router configured for this private list. Check the profile’s network policy.".into()),
        (409, _) => Err("Check the current signed list with wbg directory check PROFILE. Use wbg directory install PROFILE ISSUE_DIR for a verified replacement.".into()),
        (404 | 405, _) => Err("This daemon does not support router checks. Update it or use wbg directory check PROFILE for offline validation.".into()),
        _ => Err("Router check unavailable. Check the running daemon and try again.".into()),
    }
}

fn is_vault_selector(arg: &str) -> bool {
    matches!(
        arg.split('=').next(),
        Some("--data-dir" | "--profile" | "--service-vault")
    )
}

fn run_cli(mut args: Vec<String>) -> std::result::Result<ExitCode, String> {
    #[cfg(target_os = "linux")]
    if args.first().is_some_and(|command| command == "device") {
        return device_link::run(&args[1..]);
    }
    if args.first().is_some_and(|command| command == "directory") {
        const USAGE: &str = "Usage: wbg directory check DIR, wbg directory probe PROFILE --consent, wbg directory install PROFILE ISSUE_DIR (Linux), or wbg directory rotate PROFILE ISSUE_DIR [--transit] (Linux).";
        if let [_, action, profile, consent] = args.as_slice()
            && action == "probe"
            && !profile.trim().is_empty()
            && !profile.starts_with('-')
            && consent == "--consent"
        {
            return probe_directory(Path::new(profile));
        }
        if args.iter().any(|arg| arg == "--consent") {
            return Err(USAGE.into());
        }
        #[cfg(target_os = "linux")]
        if let [_, action, profile, issue, flags @ ..] = args.as_slice()
            && action == "rotate"
            && [profile, issue]
                .iter()
                .all(|path| !path.is_empty() && !path.starts_with('-'))
        {
            let transit = match flags {
                [] => false,
                [flag] if flag == "--transit" => true,
                _ => return Err(USAGE.into()),
            };
            return rotate_directory(Path::new(profile), Path::new(issue), transit);
        }
        #[cfg(target_os = "linux")]
        if let [_, action, profile, issue] = args.as_slice()
            && action == "install"
            && !profile.is_empty()
            && !issue.is_empty()
        {
            return Ok(
                match wbg_daemon::install_router_directory(
                    std::path::Path::new(profile),
                    std::path::Path::new(issue),
                ) {
                    Ok(true) => {
                        println!(
                            "Signed router list installed. The trusted publisher key is unchanged."
                        );
                        ExitCode::SUCCESS
                    }
                    Ok(false) => {
                        println!("This signed router list is already installed.");
                        ExitCode::SUCCESS
                    }
                    Err(reason) => {
                        eprintln!("{reason}");
                        ExitCode::FAILURE
                    }
                },
            );
        }
        let [_, action, dir] = args.as_slice() else {
            return Err(USAGE.into());
        };
        if action != "check" || dir.is_empty() {
            return Err(USAGE.into());
        }
        return Ok(
            match wbg_daemon::check_router_directory(std::path::Path::new(dir)) {
                Ok((count, remaining)) => {
                    if count == 0 {
                        println!(
                            "Signature matches the local publisher key. Verified withdrawal of all temporary router recommendations from this list. Valid for {remaining} more seconds."
                        );
                        println!("Saved router pins and LAN discovery settings are unchanged.");
                    } else {
                        println!(
                            "Signature matches the local publisher key. Router entries: {count}. Valid for {remaining} more seconds."
                        );
                    }
                    println!("Verify the publisher independently. No routers were contacted.");
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    eprintln!("{reason}");
                    ExitCode::FAILURE
                }
            },
        );
    }
    #[cfg(target_os = "linux")]
    if args == ["router", "settings"] {
        return router_settings::run();
    }
    #[cfg(target_os = "linux")]
    if let [group, action, rest @ ..] = args.as_slice()
        && group == "updates"
    {
        // Service activation and restart guards must run before vault selection.
        update_status::manage_updates(action, rest)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let [group, action, host] = args.as_slice()
        && group == "relay"
        && action == "trust"
    {
        if !io::stdin().is_terminal() && !host.contains('#') {
            return Err("Supply a verified HOST:PORT#KEY for unattended setup.".into());
        }
        let preview = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "Could not start relay inspection")?
            .block_on(wbg_daemon::relay_trust::preview(host, None))
            .map_err(|error| relay_setup_guidance(error.http_status().2))?;
        println!("{}", approve_relay(preview)?);
        return Ok(ExitCode::SUCCESS);
    }
    const CHOOSE_ONE: &str =
        "Choose one vault. Use --profile, --data-dir or --service-vault once before the command.";
    let mut explicit = None;
    let mut profile = None;
    let mut service_vault = false;
    if args.first().is_some_and(|arg| is_vault_selector(arg)) {
        let flag = args.remove(0);
        if flag == "--service-vault" {
            service_vault = true;
        } else {
            let (name, value) = match flag.split_once('=') {
                Some((name, value)) => (name, value.to_owned()),
                None => {
                    if args.first().is_some_and(|arg| is_vault_selector(arg)) {
                        return Err(CHOOSE_ONE.into());
                    }
                    (flag.as_str(), pop_positional(&mut args, &flag)?)
                }
            };
            match name {
                "--data-dir" if !value.trim().is_empty() => explicit = Some(PathBuf::from(value)),
                "--profile" => profile = Some(parse_vault_profile(&value)?),
                _ => return Err(CHOOSE_ONE.into()),
            }
        }
    }
    if args.first().is_some_and(|arg| is_vault_selector(arg)) {
        return Err(CHOOSE_ONE.into());
    }
    #[cfg(target_os = "linux")]
    if let [group, flags @ ..] = args.as_slice()
        && group == "desktop"
    {
        // Only parse the selector before the package check. Do not resolve
        // a vault, consult service settings or look up IPC credentials here.
        if explicit.is_some() || service_vault {
            return Err("Use wbg --profile NAME desktop or wbg desktop --choose-vault.".into());
        }
        return update_status::launch_desktop(profile.as_deref(), flags);
    }
    // Older callers also put --data-dir after these commands. Never search
    // message bodies or other free-form arguments for a vault to open.
    if matches!(
        args.first().map(String::as_str),
        Some("router" | "status" | "doctor" | "ui" | "mesh" | "storage" | "relay" | "updates")
    ) || matches!(args.as_slice(), [group, action, ..]
            if (group == "vault" && action == "list") || (group == "account" && action == "lock"))
    {
        if let Some(dir) = take_opt(&mut args, "--data-dir")? {
            if dir.trim().is_empty()
                || is_vault_selector(&dir)
                || explicit.is_some()
                || profile.is_some()
                || service_vault
            {
                return Err(CHOOSE_ONE.into());
            }
            explicit = Some(PathBuf::from(dir));
        }
        if args.iter().any(|arg| is_vault_selector(arg)) {
            return Err(CHOOSE_ONE.into());
        }
    } else if matches!(args.as_slice(), [group, action, ..]
        if matches!(group.as_str(), "dm" | "channel") && action == "send")
    {
        // A trailing --data-dir=PATH with no body must not send a private path.
        // Only an explicit --body can quote selector-like message text.
        if args
            .windows(2)
            .any(|pair| pair[0] != "--body" && is_vault_selector(&pair[1]))
        {
            return Err(
                "Put vault options before the command. Use --body to send literal option text."
                    .into(),
            );
        }
    } else if args.iter().any(|arg| is_vault_selector(arg)) {
        return Err(CHOOSE_ONE.into());
    }
    if let [group, action, files @ ..] = args.as_slice()
        && group == "mesh"
        && action == "prepare"
    {
        if let [file] = files
            && profile.is_none()
            && explicit.is_none()
            && !service_vault
        {
            return mesh_prepare::prepare(Path::new(file));
        }
        return Err(
            "Use wbg mesh prepare NEW_DIR without a profile. This creates files for review only."
                .into(),
        );
    }
    if args.first().is_some_and(|group| group == "router") {
        if profile.is_some() || service_vault {
            return Err("Use --data-dir for a custom router directory.".into());
        }
        if explicit.is_none() {
            explicit = Some(
                default_router_directory()
                    .ok_or("Use --data-dir to select your router's state directory.")?,
            );
        }
        match args.as_slice() {
            #[cfg(target_os = "linux")]
            [_, group, action] if group == "mesh" && action == "block" => {
                return block_mesh(explicit.as_deref().ok_or("Missing router directory")?, true);
            }
            #[cfg(target_os = "linux")]
            [_, group, action, files @ ..] if group == "mesh" && action == "install" => {
                return install_mesh(
                    explicit.as_deref().ok_or("Missing router directory")?,
                    true,
                    files,
                );
            }
            #[cfg(target_os = "linux")]
            [_, cmd, options @ ..] if cmd == "verify-mailbox" => {
                return verify_router_mailbox(
                    explicit.as_deref().ok_or("Missing router directory")?,
                    options,
                );
            }
            [_, cmd, options @ ..] if cmd == "doctor" => {
                let two_router_dm = match options {
                    [] => false,
                    [flag] if flag == "--dm" => true,
                    _ => return Err("Usage: wbg router doctor [--dm]".into()),
                };
                return Ok(doctor::router(
                    explicit.as_deref().ok_or("Missing router directory")?,
                    two_router_dm,
                ));
            }
            [_, cmd, ..] if matches!(cmd.as_str(), "claim" | "unclaim") => {
                return node_links::router(
                    explicit.as_deref().ok_or("Missing router directory")?,
                    &args[1..],
                );
            }
            [_, cmd, options @ ..] if cmd == "traffic" => {
                return router_traffic_command(
                    explicit.as_deref().ok_or("Missing router directory")?,
                    options,
                );
            }
            [_, cmd, options @ ..] if cmd == "mailbox" => {
                return router_mailbox_command(
                    explicit.as_deref().ok_or("Missing router directory")?,
                    options,
                );
            }
            [_, cmd, options @ ..] if cmd == "limits" => {
                return router_limits_command(
                    explicit.as_deref().ok_or("Missing router directory")?,
                    options,
                );
            }
            [_, cmd, options @ ..] if cmd == "drain" => {
                let draining = match options {
                    [] => None,
                    [action] if action == "start" => Some(true),
                    [action] if action == "cancel" => Some(false),
                    _ => return Err("Use wbg router drain [start|cancel].".into()),
                };
                let status = router_drain(
                    explicit.as_deref().ok_or("Missing router directory")?,
                    draining,
                )?;
                println!("{}", json!(status));
                return Ok(ExitCode::SUCCESS);
            }
            [_, cmd, action, options @ ..] if cmd == "media" && action == "withdraw" => {
                return router_withdraw_command(
                    explicit.as_deref().ok_or("Missing router directory")?,
                    options,
                );
            }
            [_, cmd] if cmd == "status" => {
                args.remove(0);
            }
            [_, cmd, action] if cmd == "storage" && action == "usage" => {
                args.remove(0);
            }
            [_, cmd, action, ..] if cmd == "media" && action == "relay-uploads" => {
                args.remove(0);
            }
            [_, cmd] if cmd == "key" => args[0] = "mesh".into(),
            [_, cmd, ..] if matches!(cmd.as_str(), "fingerprint" | "invite") => {
                args[0] = "relay".into();
            }
            _ => {
                return router_links_command(
                    explicit.as_deref().ok_or("Missing router directory")?,
                    &args[1..],
                );
            }
        }
    }
    if matches!(args.as_slice(), [command, action] if command == "dm" && action == "new-send-id") {
        let mut id = [0; 16];
        getrandom::getrandom(&mut id).map_err(|_| "could not generate a direct send ID")?;
        println!("{}", hex::encode(id));
        return Ok(ExitCode::SUCCESS);
    }
    if let [command, action, files @ ..] = args.as_slice()
        && command == "archives"
        && action == "inspect"
    {
        return inspect_archive_files(files);
    }
    if let [command, action, folders @ ..] = args.as_slice()
        && command == "archives"
        && action == "inspect-package"
    {
        let mut inputs = folders.to_vec();
        let channel = take_opt(&mut inputs, "--channel")?;
        let summary = take_flag(&mut inputs, "--summary");
        let [input] = inputs.as_slice() else {
            return Err("usage: wbg archives inspect-package CHANNEL_DIRECTORY [--summary] or PACKAGE.zip [--channel GUILD_ID/CHANNEL_ID]".into());
        };
        return discord_package::inspect(Path::new(input), channel.as_deref(), summary);
    }
    if let [command, action, inputs @ ..] = args.as_slice()
        && command == "archives"
        && action == "inspect-discrub"
    {
        let mut pages = inputs.to_vec();
        if let Some(channel) = take_opt(&mut pages, "--channel")? {
            let group = take_opt(&mut pages, "--group")?;
            if !(1..=DISCORD_ARCHIVE_MAX_SOURCE_PARTS).contains(&pages.len()) {
                return Err("choose between 1 and 64 Discrub pages or one ZIP group".into());
            }
            return discrub::inspect_pages(&channel, &pages, group.as_deref());
        }
        let [input] = inputs else {
            return Err("usage: wbg archives inspect-discrub DISCRUB.zip".into());
        };
        return discrub::inspect_zip(Path::new(input));
    }
    if service_vault {
        let selection = headless_vault_selection_file()
            .ok_or("could not find the Linux user service configuration directory")?;
        explicit = Some(
            read_headless_vault_selection(&selection)
                .map_err(|_| "the selected service vault is unavailable or incomplete")?
                .ok_or("no vault was explicitly selected for the Linux user service")?,
        );
    }
    if args.first().is_some_and(|arg| arg == "vault") {
        let (inventory, scan_complete) = match args.as_slice() {
            [_, action, source, destination] if action == "snapshot"
                && [source, destination].iter().all(|p| !p.is_empty() && !p.starts_with("--"))
                && explicit.is_none() && profile.is_none() => {
                #[cfg(target_os = "linux")]
                return snapshot_vault_command(Path::new(source), Path::new(destination));
                #[cfg(not(target_os = "linux"))]
                return Err("Offline chat snapshots are available on Linux.".into());
            }
            [_, action, ..] if action == "snapshot" => {
                return Err("Usage: wbg vault snapshot ORIGINAL NEW_DIR. Choose both folders explicitly. Enter the passphrase only at the hidden prompt.".into());
            }
            [_, action, dir, options @ ..] if action == "verify"
                && !dir.is_empty() && !dir.starts_with("--")
                && explicit.is_none() && profile.is_none() => {
                #[cfg(target_os = "linux")]
                return verify_vault_command(Path::new(dir), options);
                #[cfg(not(target_os = "linux"))]
                return Err("Offline vault verification is available on Linux.".into());
            }
            [_, action, ..] if action == "verify" => {
                return Err("Usage: wbg vault verify DIR [--compare-current ORIGINAL [--client-settings]] [--match-account] [--local-dm-media]. Choose the backup directory explicitly. Enter the account ID and passphrase only at hidden prompts.".into());
            }
            [_, list] if list == "list" => {
                (DaemonConfig::list_local_vaults(explicit, profile.as_deref()), None)
            }
            [_, list, selected] if list == "list" && selected == "--selected" => {
                let config = DaemonConfig::with_discovered_vault(explicit, profile.as_deref());
                if let Some(error) = config.vault_selection_error() {
                    return Err(error.into());
                }
                let path = std::path::absolute(&config.data_dir)
                    .map_err(|_| "could not resolve the selected vault folder")?;
                (vec![(path, config.vault_status())], None)
            }
            [_, list, under, root]
                if list == "list" && under == "--under" && explicit.is_none() && profile.is_none() =>
            {
                let scan = DaemonConfig::scan_local_vaults(Path::new(root))
                    .map_err(|_| "could not open the vault search folder")?;
                (scan.vaults, Some(scan.complete))
            }
            [_, remember, dir] if remember == "remember" && explicit.is_none() && profile.is_none() => {
                remember_default_vault(Path::new(dir))
                    .map_err(|_| "could not remember the vault. Check the folder and its vault.db and vault.salt files.")?;
                println!("Vault folder remembered for future launches.");
                return Ok(ExitCode::SUCCESS);
            }
            [_, forget] if forget == "forget" && explicit.is_none() && profile.is_none() => {
                forget_default_vault().map_err(|_| "could not clear the remembered vault folder")?;
                println!("Remembered vault folder cleared.");
                return Ok(ExitCode::SUCCESS);
            }
            _ => return Err(
                "usage: wbg vault list [--selected | --under DIR], wbg vault snapshot ORIGINAL NEW_DIR, wbg vault verify DIR [--compare-current ORIGINAL [--client-settings]] [--match-account] [--local-dm-media], wbg vault remember DIR, or wbg vault forget (see wbg --help)"
                    .into(),
            ),
        };
        let vaults: Vec<_> = inventory
            .into_iter()
            .map(|(path, status)| {
                let data_dir = serde_json::to_value(&path)
                    .map_err(|_| "a vault path could not be represented as text")?;
                if status == wbg_daemon::VaultStatus::Invalid
                    && let Some(hint) = wbg_daemon::config::chat_snapshot_hint(&path)
                {
                    return Ok(json!({
                        "data_dir": data_dir, "vault_status": "snapshot", "guidance": hint
                    }));
                }
                Ok(json!({ "data_dir": data_dir, "vault_status": status }))
            })
            .collect::<std::result::Result<_, &str>>()?;
        let mut output = json!({ "vaults": vaults });
        if let Some(complete) = scan_complete {
            output["scan_complete"] = json!(complete);
        }
        let formatted = serde_json::to_string_pretty(&output)
            .map_err(|_| "failed to format local vault list")?;
        println!("{formatted}");
        return Ok(ExitCode::SUCCESS);
    }
    // The package activation guard also runs this executable with --version.
    if matches!(
        args.first().map(String::as_str),
        Some("-V" | "--version" | "version")
    ) {
        println!("wbg {}", wbg_daemon::build_version_label());
        return Ok(ExitCode::SUCCESS);
    }
    let config = DaemonConfig::with_discovered_vault(explicit, profile.as_deref());
    if let [cmd, options @ ..] = args.as_slice()
        && cmd == "doctor"
    {
        if !options.is_empty() {
            return Err("Usage: wbg doctor".into());
        }
        return Ok(doctor::client(&config, service_vault));
    }
    if matches!(args.as_slice(), [command] if command == "updates") {
        #[cfg(target_os = "linux")]
        {
            update_status::show(&config);
            return Ok(ExitCode::SUCCESS);
        }
        #[cfg(not(target_os = "linux"))]
        return Err("Update status is available on Linux.".into());
    }
    if let Some(error) = config.vault_selection_error()
        && args
            .first()
            .is_some_and(|arg| !matches!(arg.as_str(), "-h" | "--help" | "help"))
    {
        return Err(error.into());
    }
    if let [group, action, options @ ..] = args.as_slice()
        && group == "mesh"
    {
        match action.as_str() {
            "enrollment" if options.is_empty() => {
                return mesh_enrollment::enrollment(&config.data_dir);
            }
            #[cfg(target_os = "linux")]
            "block" if options.is_empty() => return block_mesh(&config.data_dir, false),
            #[cfg(target_os = "linux")]
            "install" => return install_mesh(&config.data_dir, false, options),
            _ => {}
        }
    }
    if matches!(args.as_slice(), [group, action] if group == "mesh" && action == "key") {
        let key = config
            .existing_hop_public_key()
            .map_err(|_| "Cannot safely read this profile's identity. Check its owner and private file permissions.")?
            .ok_or("No mesh identity found. Check the selected profile or start Wobbegong once for a new profile.")?;
        println!("{}", URL_SAFE_NO_PAD.encode(key));
        return Ok(ExitCode::SUCCESS);
    }
    if let [group, action, options @ ..] = args.as_slice()
        && group == "relay"
        && matches!(action.as_str(), "fingerprint" | "invite")
    {
        let display = match (action.as_str(), options) {
            ("fingerprint", []) => RouterDisplay::Fingerprint,
            ("invite", []) => RouterDisplay::Invite,
            ("invite", [flag]) if flag == "--qr" => RouterDisplay::InviteQr,
            _ => return Err("Use fingerprint or invite [--qr] for this router.".into()),
        };
        show_router_identity(&config.data_dir, display)?;
        return Ok(ExitCode::SUCCESS);
    }
    execute_subcommand(&config.data_dir, args)
}

fn main() -> ExitCode {
    match run_cli(env::args().skip(1).collect()) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("wbg error: {msg}");
            ExitCode::from(2)
        }
    }
}

#[test]
fn directory_probe_reports_only_valid_positions_and_outcomes() {
    let report = |results: Value| directory_probe_report(&json!({"results": results})).unwrap();
    let (text, ok) = report(json!(["self", "verified", "excluded"]));
    assert!(ok && text.contains("Entry #2  Router key verified"));
    assert!(text.contains("1 verified, 0 failed, 2 skipped"));
    assert!(!report(json!(["self", "excluded"])).1);
    let (text, ok) = report(json!([
        "verified",
        "excluded",
        "self",
        "timeout",
        "refused",
        "unreachable",
        "key_mismatch",
        "unverified"
    ]));
    assert!(!ok && text.contains("1 verified, 5 failed, 2 skipped"));
    for bad in [
        json!([]),
        json!({"results": []}),
        json!({"results": vec!["verified"; 9]}),
        json!({"results": ["verified", "untrusted"]}),
        json!({"results": [true]}),
        json!({"results": ["verified"], "address": "untrusted"}),
    ] {
        assert!(directory_probe_report(&bad).is_err());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn stopped_vault_comparison_rejects_stale_copies_busy_or_aliased_inputs() {
    use std::os::unix::fs::symlink;
    use wbg_daemon::config::{
        verify_vault_copy, verify_vault_copy_against_original,
        verify_vault_copy_with_client_settings, verify_vault_copy_with_media, write_atomic_0600,
    };
    use wbg_vault::{LocalAccountRecord, VAULT_DB_FILENAME, VAULT_SALT_FILENAME, VaultDb};

    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let backup = root.path().join("backup");
    assert!(matches!(
        verify_vault_command(&backup, &["--client-settings".into()]),
        Err(message) if message.contains("--compare-current")
    ));
    let identity = wbg_crypto::IdentityKeyPair::generate().unwrap();
    let account = identity.account_id();
    let passphrase = b"disposable comparison";
    let owner = LocalAccountRecord {
        account_id: account.to_wbg0_string(),
        alias: "fixture".into(),
        identity_seed_or_keys_blob: identity.to_secret_bytes().to_vec(),
        route_secret_blob: vec![2],
        local_seq_floor: 1,
        created_at_ms: 1,
    };
    drop(VaultDb::create_initialized(&source, passphrase, &owner, &[]).unwrap());
    for dir in [&source, &backup] {
        write_atomic_0600(&dir.join("daemon.lock"), &[]).unwrap();
    }
    for name in [VAULT_DB_FILENAME, VAULT_SALT_FILENAME] {
        fs::copy(source.join(name), backup.join(name)).unwrap();
    }
    {
        use std::os::unix::fs::MetadataExt;
        use wbg_daemon::config::create_vault_snapshot;
        let destination = root.path().join("snapshot");
        let create = || create_vault_snapshot(&source, &destination, passphrase);
        let lock = fs::File::open(source.join("daemon.lock")).unwrap();
        lock.try_lock().unwrap();
        assert!(matches!(create(), Err(DaemonError::DataDirInUse)));
        drop(lock);
        assert!(create_vault_snapshot(&source, &destination, b"wrong").is_err());
        assert!(create_vault_snapshot(&source, &source.join("inside"), passphrase).is_err());
        let link = source.join("network-preferences.json");
        symlink(source.join("vault.db"), &link).unwrap();
        assert!(create().is_err());
        fs::remove_file(link).unwrap();
        assert!(!destination.exists());
        symlink(&backup, &destination).unwrap();
        assert!(create().is_err());
        fs::remove_file(&destination).unwrap();

        let selected = [
            "media-relay-limit",
            "router-directory.accepted",
            "transit/router-directory.json",
            "transit/router-directory.accepted",
        ];
        let excluded = ["hop.key", "daemon-ipc.json", "blocks/media", "unrelated"];
        for name in selected.into_iter().chain(excluded) {
            write_atomic_0600(&source.join(name), b"fixture").unwrap();
        }
        create().unwrap();
        assert!(matches!(create(), Err(DaemonError::Conflict(_))));
        assert_eq!(fs::metadata(&destination).unwrap().mode() & 0o777, 0o700);
        assert!(!destination.join(VAULT_SALT_FILENAME).exists());
        assert_eq!(
            VaultDb::inspect_files(&destination),
            wbg_vault::VaultFiles::Invalid
        );
        assert!(remember_default_vault(&destination).is_err());
        for name in selected {
            let path = destination.join(name);
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            assert_eq!(fs::read(path).unwrap(), b"fixture");
        }
        assert!(excluded.iter().all(|name| !destination.join(name).exists()));
        verify_vault_copy_with_client_settings(
            &destination,
            &source,
            passphrase,
            Some(&account),
            false,
        )
        .unwrap();
        assert!(
            create_vault_snapshot(&destination, &root.path().join("clone"), passphrase).is_err()
        );
        assert!(!fs::read_dir(root.path()).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".wbg-incomplete-")
        }));
        for name in selected.into_iter().chain(excluded) {
            fs::remove_file(source.join(name)).unwrap();
        }
    }
    let snapshot = || {
        fs::read_dir(&backup)
            .unwrap()
            .map(|entry| {
                let file = entry.unwrap();
                (
                    file.file_name(),
                    (
                        file.metadata().unwrap().modified().unwrap(),
                        fs::read(file.path()).unwrap(),
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>()
    };
    let before = snapshot();
    let compare = |original: &Path| {
        verify_vault_copy_against_original(&backup, original, passphrase, Some(&account), true)
    };
    assert_eq!(compare(&source).unwrap().unwrap().references, 0);
    assert!(compare(&backup).is_err());
    let alias = root.path().join("linked");
    symlink(&source, &alias).unwrap();
    assert!(compare(&alias).is_err());
    for result in [
        verify_vault_copy(&alias, passphrase),
        verify_vault_copy_with_media(&alias, passphrase, None).map(|_| ()),
    ] {
        assert!(
            matches!(result, Err(DaemonError::InvalidInput(reason)) if reason == "invalid backup directory")
        );
    }
    fs::remove_file(&alias).unwrap();
    for dir in [&source, &backup] {
        let lease = fs::File::open(dir.join("daemon.lock")).unwrap();
        lease.try_lock().unwrap();
        assert!(matches!(compare(&source), Err(DaemonError::DataDirInUse)));
        drop(lease);
        let journal = dir.join("vault.db-wal");
        fs::write(&journal, b"pending").unwrap();
        assert!(
            matches!(compare(&source), Err(DaemonError::InvalidInput(reason)) if reason == "pending vault journal")
        );
        fs::remove_file(journal).unwrap();
        fs::hard_link(dir.join(VAULT_SALT_FILENAME), &alias).unwrap();
        assert!(compare(&source).is_err());
        fs::remove_file(&alias).unwrap();
    }
    // Absent on both sides is a match. A difference in any selected file
    // matters, even if the two settings would parse to the same value.
    let settings = || {
        verify_vault_copy_with_client_settings(&backup, &source, passphrase, Some(&account), true)
    };
    let differs = || {
        assert!(
            matches!(settings(), Err(DaemonError::Conflict(reason)) if reason == "stopped client settings differ")
        );
    };
    assert_eq!(settings().unwrap().unwrap().references, 0);
    for (name, original, changed) in [
        ("media-relay-limit", "1\n", "2\n"),
        ("blocked-routers.json", "[]\n", "[ ]"),
    ] {
        let file = source.join(name);
        let copy = backup.join(name);
        write_atomic_0600(&file, original.as_bytes()).unwrap();
        differs();
        write_atomic_0600(&copy, changed.as_bytes()).unwrap();
        differs();
        write_atomic_0600(&copy, original.as_bytes()).unwrap();
        settings().unwrap();
        fs::remove_file(&copy).unwrap();
        for link in [symlink::<&Path, &Path>, fs::hard_link::<&Path, &Path>] {
            link(&file, &copy).unwrap();
            assert!(
                matches!(settings(), Err(DaemonError::InvalidInput(reason)) if reason == "unsafe client settings")
            );
            fs::remove_file(&copy).unwrap();
        }
        fs::remove_file(file).unwrap();
    }
    let extra = backup.join("transit/router-directory.json");
    write_atomic_0600(&extra, b"{}").unwrap();
    differs();
    compare(&source).unwrap();
    fs::remove_file(&extra).unwrap();
    fs::remove_dir(extra.parent().unwrap()).unwrap();
    // The pre-deletion copy is still valid and belongs to the right account.
    // Only the full comparison can distinguish it from the stopped source.
    let vault = VaultDb::open_existing(&source, passphrase).unwrap();
    vault
        .apply_tombstone("old", &owner.account_id, 2, |_, _| None)
        .unwrap();
    drop(vault);
    assert!(
        matches!(compare(&source), Err(DaemonError::Conflict(reason)) if reason == "stopped vault files differ")
    );
    assert!(snapshot() == before);

    // The stored ID alone still matches in both damaged copies. Neither
    // the basic check nor a media check may report a usable identity.
    let other = wbg_crypto::IdentityKeyPair::generate().unwrap();
    let mut damaged = owner;
    for blob in [other.to_secret_bytes().to_vec(), vec![1]] {
        damaged.identity_seed_or_keys_blob = blob;
        let vault = VaultDb::open_existing(&backup, passphrase).unwrap();
        vault.put_local_account(&damaged).unwrap();
        drop(vault);
        let prior = snapshot();
        for result in [
            verify_vault_copy(&backup, passphrase),
            verify_vault_copy_with_media(&backup, passphrase, Some(&account)).map(|_| ()),
        ] {
            assert!(
                matches!(result, Err(DaemonError::InvalidInput(reason)) if reason == "invalid stored account identity")
            );
        }
        assert!(snapshot() == prior);
    }
}

#[test]
fn recommendation_confirmation_needs_exact_live_status() {
    let args = [
        "host:19410#key".to_string(),
        "--confirm-recommendation".to_string(),
    ];
    assert_eq!(
        peer_action_body("save", &args[..1], || unreachable!()).unwrap(),
        json!({"peer_spec":args[0]})
    );
    assert!(peer_action_body("prefer", &args, || unreachable!()).is_err());
    let mut row = json!({"save_spec":args[0], "role":"standby", "saved":false});
    let check = |entry: &Value| {
        peer_action_body("save", &args, || {
            Ok((200, json!({"relay_connections":{"entries":[entry]}})))
        })
    };
    assert!(check(&row).is_err());
    row["temporary_recommendation"] = json!(true);
    assert_eq!(check(&row).unwrap()["confirm_recommendation"], true);
    row["role"] = json!("unavailable");
    assert!(check(&row).is_err());
    row["role"] = json!("primary");
    row["save_spec"] = json!("host:19410#other");
    assert!(check(&row).is_err());
}

#[test]
fn space_offer_requires_complete_rules_and_matching_pending_id() {
    let mut offer = json!({
        "space_name": "Club\u{1b}[2J\n\u{202e}", "member_count": 3,
        "review": {"space_id":"abc","owner_id":"owner","account_id":"me",
            "epoch":4,"rules_version":2,"package_id":"opaque"},
        "rules":["First rule","Second rule\u{9b}"]
    });
    let shown = space_offer_text(&offer, Some("abc")).unwrap();
    assert!(shown.contains("First rule") && shown.contains("Second rule"));
    assert!(shown.contains("version 2") && !shown.contains("opaque"));
    let output = terminal_json(&offer);
    for text in [&shown, &output] {
        assert!(!text.contains(['\u{1b}', '\u{9b}', '\u{202e}']));
    }
    assert_eq!(serde_json::from_str::<Value>(&output).unwrap(), offer);
    assert!(space_offer_text(&offer, Some("other")).is_none());
    for rules in [json!([]), json!(["OK", null]), json!([" "])] {
        offer["rules"] = rules;
        assert!(space_offer_text(&offer, None).is_none());
    }
}

#[test]
fn private_router_list_distinguishes_self_failure_and_expiry() {
    let mut report = json!({
        "directory_status": "ready", "upstream_retry": "awaiting_directory",
        "directory_connections": {"eligible": 0, "connected": 0, "failed": 0,
            "excluded": 1, "self_listed": true, "remaining_seconds": 47}
    });
    let note = private_router_list_note(&report).unwrap();
    assert!(note.contains("Only this router") && note.contains("47s"));
    assert!(note.contains("exclude 1 entry") && !note.contains("retries"));
    report["directory_connections"]["eligible"] = json!(2);
    report["directory_connections"]["connected"] = json!(1);
    report["directory_connections"]["failed"] = json!(1);
    let note = private_router_list_note(&report).unwrap();
    assert!(note.contains("1 of 2") && note.contains("failed for 1 router"));
    assert!(!note.contains("timed out"));
    report["directory_connections"]["failure_reasons"] = json!(["relay_timeout", "untrusted-text"]);
    let note = private_router_list_note(&report).unwrap();
    assert!(note.contains("timed out") && !note.contains("untrusted-text"));
    report["directory_connections"]["failure_reasons"] = json!(["relay_verification_failed"]);
    report["directory_connections"]["failure_entries"] =
        json!({"relay_verification_failed": [2, "untrusted-text", 0, 99]});
    let note = private_router_list_note(&report).unwrap();
    assert!(note.contains("Signed list entry #2 —") && !note.contains("untrusted-text"));
    assert!(note.contains("fingerprint") && !note.contains("timed out"));
    report["directory_status"] = json!("expired");
    report["directory_connections"] = Value::Null;
    let note = private_router_list_note(&report).unwrap();
    assert!(note.contains("expired") && !note.contains("Waiting"));
    assert!(private_router_list_note(&json!({})).is_none());
}
