//! Normalize selected Discrub pages before sending them over local IPC.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::archive_zip::{self, Directory, Input, ZipEntry};
use super::{
    ARCHIVES_PATH, DISCORD_ARCHIVE_MAX_MESSAGES, DISCORD_ARCHIVE_MAX_SOURCE_BYTES,
    DISCORD_ARCHIVE_MAX_SOURCE_PARTS, discord_id, discord_preview_rows, discord_summary,
    read_archive_file, send_archive_import, valid_discord_id,
};

const MAX_DISCRUB_GROUPS: usize = 2_048;

pub(super) fn inspect_zip(path: &Path) -> Result<ExitCode, String> {
    let input = Input::open(path)?;
    let zip = input.directory()?;
    let groups: Vec<_> = page_groups(&zip)?
        .into_iter()
        .map(|(group, pages)| json!({ "group": group, "page_count": pages.len() }))
        .collect();
    println!("{}", json!({ "groups": groups }));
    Ok(ExitCode::SUCCESS)
}

struct SelectedPages<'a> {
    guild_id: &'a str,
    channel_id: &'a str,
    messages: Vec<Value>,
    page_gaps: Option<u32>,
}

fn selected_pages<'a>(
    target: &'a str,
    pages: &[String],
    group: Option<&str>,
) -> Result<SelectedPages<'a>, String> {
    let (guild_id, channel_id) = target
        .split_once('/')
        .filter(|(guild, channel)| valid_discord_id(guild) && valid_discord_id(channel))
        .ok_or("choose a saved Discord server channel as GUILD_ID/CHANNEL_ID")?;
    let mut messages = Vec::new();
    let mut page_gaps = None;
    match (archive_zip::selection(pages)?, group) {
        (Some(path), Some(group)) => {
            let input = Input::open(path)?;
            let zip = input.directory()?;
            let mut pages = page_groups(&zip)?
                .remove(group)
                .ok_or("choose a group from wbg archives inspect-discrub")?;
            pages.sort_by_key(|(page, _)| *page);
            if pages.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return Err("the selected Discrub ZIP group repeats a page number".into());
            }
            // Only gaps between observed page numbers are knowable here.
            page_gaps = Some(pages.windows(2).map(|pair| pair[1].0 - pair[0].0 - 1).sum());
            let total_bytes = pages.iter().fold(0u64, |sum, (_, entry)| {
                sum.saturating_add(entry.uncompressed_size)
            });
            if pages.len() > DISCORD_ARCHIVE_MAX_SOURCE_PARTS
                || total_bytes > DISCORD_ARCHIVE_MAX_SOURCE_BYTES as u64
            {
                return Err("choose at most 64 Discrub ZIP pages totaling up to 16 MiB".into());
            }
            for (_, entry) in pages {
                let raw = input.read_text(&entry, DISCORD_ARCHIVE_MAX_SOURCE_BYTES)?;
                normalize_page(&raw, guild_id, channel_id, &mut messages)?;
            }
        }
        (None, None) => {
            let mut remaining = DISCORD_ARCHIVE_MAX_SOURCE_BYTES;
            for page in pages {
                let raw = read_archive_file(page, remaining)?;
                remaining -= raw.len();
                normalize_page(&raw, guild_id, channel_id, &mut messages)?;
            }
        }
        (Some(_), None) => return Err("use --group with a Discrub ZIP".into()),
        (None, Some(_)) => return Err("--group requires one Discrub ZIP".into()),
    }
    let transcript = Zeroizing::new(
        serde_json::to_vec(&messages).map_err(|_| "could not encode the selected transcript")?,
    );
    if transcript.len() > DISCORD_ARCHIVE_MAX_SOURCE_BYTES {
        return Err("the selected Discrub transcript exceeds 16 MiB".into());
    }
    Ok(SelectedPages {
        guild_id,
        channel_id,
        messages,
        page_gaps,
    })
}

pub(super) fn inspect_pages(
    target: &str,
    pages: &[String],
    group: Option<&str>,
) -> Result<ExitCode, String> {
    let SelectedPages {
        guild_id,
        channel_id,
        messages,
        page_gaps,
    } = selected_pages(target, pages, group)?;
    // Unlike import, standalone inspection has no saved channel to establish
    // server scope. Reject rows without a matching source server ID.
    if messages
        .iter()
        .any(|row| row["guild_id"].as_str() != Some(guild_id))
    {
        return Err("offline Discrub counts require a matching server ID on every message".into());
    }
    // Only the shared local normalizer receives this temporary wrapper.
    // Discrub pages supply no channel type. No channel is created or saved.
    let raw = Zeroizing::new(
        json!({
            "wobbegong_source": "discrub_json",
            "guild": { "id": guild_id },
            "channel": { "id": channel_id, "type": "GuildTextChat" },
            "messages": messages,
        })
        .to_string(),
    );
    let rows = discord_preview_rows(&raw).ok_or("could not preview the selected Discrub pages")?;
    let mut summary = discord_summary(rows);
    if let Some(gaps) = page_gaps {
        summary["missing_page_numbers_between_parts"] = json!(gaps);
    }
    println!(
        "{}",
        json!({"guild_id": guild_id, "channel_id": channel_id, "summary": summary})
    );
    Ok(ExitCode::SUCCESS)
}

pub(super) fn import_pages(
    data_dir: &Path,
    target: &str,
    pages: &[String],
    group: Option<&str>,
) -> Result<ExitCode, String> {
    let SelectedPages {
        guild_id,
        channel_id,
        messages,
        ..
    } = selected_pages(target, pages, group)?;
    let path = format!("{ARCHIVES_PATH}/{guild_id}/{channel_id}/discrub");
    send_archive_import(
        data_dir,
        &path,
        &json!({
            "messages": messages, "authorized_to_retain": true,
        }),
        None,
    )
}

fn normalize_page(
    raw: &str,
    guild_id: &str,
    channel_id: &str,
    messages: &mut Vec<Value>,
) -> Result<(), String> {
    let rows: Vec<Value> = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .map_err(|_| "choose message JSON pages exported by Discrub")?;
    if rows.is_empty() {
        return Err("choose nonempty Discrub message pages".into());
    }
    if messages.len() + rows.len() > DISCORD_ARCHIVE_MAX_MESSAGES {
        return Err("selected Discrub pages exceed 20,000 messages".into());
    }
    for row in rows {
        messages.push(normalize_message(&row, guild_id, channel_id)?);
    }
    Ok(())
}

type PageGroups<'a> = BTreeMap<String, Vec<(u32, ZipEntry<'a>)>>;

fn page_groups<'a>(zip: &'a Directory<'_>) -> Result<PageGroups<'a>, String> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for entry in zip.entries() {
        if let Some((group, page)) = page_group(&entry.name) {
            groups.entry(group).or_default().push((page, entry));
            if groups.len() > MAX_DISCRUB_GROUPS {
                return Err("the Discrub ZIP exceeds 2,048 page groups".into());
            }
        }
    }
    Ok(groups)
}

fn page_group(path: &str) -> Option<(String, u32)> {
    let stem = archive_zip::json_stem(path)?;
    let (folder, filename) = stem.rsplit_once('/')?;
    if let Some((name, page)) = filename.rsplit_once("-page-")
        && !name.is_empty()
        && (1..=9).contains(&page.len())
        && !page.starts_with('0')
        && page.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Some((format!("{folder}/{name}"), page.parse().ok()?));
    }
    (folder.rsplit('/').next() == Some("threads") && !filename.is_empty())
        .then(|| (stem.to_owned(), 1))
}

fn optional_id(value: &Value) -> Option<Option<String>> {
    if value.is_null() {
        Some(None)
    } else {
        discord_id(value).map(Some)
    }
}

fn normalize_message(row: &Value, guild_id: &str, channel_id: &str) -> Result<Value, String> {
    let id = discord_id(&row["id"]).ok_or("a Discrub row has an invalid message ID")?;
    let supplied_guild =
        optional_id(&row["guild_id"]).ok_or("a Discrub row has an invalid server ID")?;
    if discord_id(&row["channel_id"]).as_deref() != Some(channel_id)
        || supplied_guild.as_deref().is_some_and(|id| id != guild_id)
    {
        return Err("every Discrub message must belong to the selected server channel".into());
    }
    let content = row["content"]
        .as_str()
        .filter(|text| text.len() <= 65_536)
        .ok_or("a Discrub row has invalid message text")?;
    let timestamp = row["timestamp"]
        .as_str()
        .filter(|stamp| !stamp.is_empty() && stamp.len() <= 64)
        .ok_or("a Discrub row has an invalid sent timestamp")?;
    let edited_at = row["edited_timestamp"].as_str();
    if edited_at.is_some_and(|stamp| stamp.len() > 64) {
        return Err("a Discrub row has an invalid edit timestamp".into());
    }
    let author = row["author"]["global_name"]
        .as_str()
        .filter(|name| !name.is_empty())
        .or_else(|| row["author"]["username"].as_str());
    let nickname = row["member"]["nick"].as_str();
    let attachments: Vec<_> = row["attachments"]
        .as_array()
        .into_iter()
        .flatten()
        .take(16)
        .filter_map(|item| {
            let name = item["filename"]
                .as_str()
                .map(|name| name.chars().take(200).collect::<String>());
            let url = item["url"].as_str().filter(|url| {
                url.starts_with("https://")
                    && url.len() <= 2048
                    && !url.chars().any(char::is_whitespace)
            });
            (name.is_some() || url.is_some()).then(|| json!({ "fileName": name, "url": url }))
        })
        .collect();
    Ok(json!({
        "id": id, "channel_id": channel_id, "guild_id": supplied_guild,
        "content": content, "timestamp": timestamp, "timestampEdited": edited_at,
        "author": { "name": author.map(|name| name.chars().take(100).collect::<String>()),
            "nickname": nickname.map(|name| name.chars().take(100).collect::<String>()) },
        "reference": normalize_reference(&row["message_reference"]), "attachments": attachments,
    }))
}

fn normalize_reference(reference: &Value) -> Option<Value> {
    Some(json!({
        "messageId": discord_id(&reference["message_id"])?,
        "channelId": optional_id(&reference["channel_id"])?,
        "guildId": optional_id(&reference["guild_id"])?,
    }))
}
