//! Reads one selected server channel from a Discord Data Package.

#[path = "discord_package/zip_input.rs"]
mod zip_input;

use std::path::Path;
use std::process::ExitCode;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::archive_zip::open_archive_file;
use super::{
    ARCHIVES_PATH, DISCORD_ARCHIVE_MAX_MESSAGES, DISCORD_ARCHIVE_MAX_SOURCE_BYTES,
    DiscordExportInfo, discord_id, discord_preview_rows, discord_summary, read_archive_contents,
    send_archive_import, valid_discord_id,
};

const MAX_DESCRIPTOR_BYTES: usize = 16 * 1024;

pub(super) fn inspect(
    input: &Path,
    channel: Option<&str>,
    summary: bool,
) -> Result<ExitCode, String> {
    let (info, source) = match (input.is_dir(), channel) {
        (true, None) => load_channel(input)?,
        (true, Some(_)) => return Err("an extracted folder already selects the channel".into()),
        (false, Some(channel)) => zip_input::load_selected_channel(input, channel)?,
        (false, None) if summary => {
            return Err("choose one server channel with --channel GUILD_ID/CHANNEL_ID".into());
        }
        (false, None) => {
            let channels = zip_input::inspect_archive(input)?;
            println!("{}", json!({ "channels": channels }));
            return Ok(ExitCode::SUCCESS);
        }
    };
    let mut view = json!(info);
    if summary || channel.is_some() {
        let rows =
            discord_preview_rows(&source).ok_or("could not preview the selected transcript")?;
        view["summary"] = discord_summary(rows);
        view["summary"]["scope"] = json!("package_owner_messages_only");
    }
    println!("{view}");
    Ok(ExitCode::SUCCESS)
}

pub(super) fn import(
    data_dir: &Path,
    input: &Path,
    channel: Option<&str>,
) -> Result<ExitCode, String> {
    let source = match (input.is_dir(), channel) {
        (true, None) => load_channel(input)?.1,
        (true, Some(_)) => return Err("an extracted folder already selects the channel".into()),
        (false, Some(channel)) => zip_input::load_selected_channel(input, channel)?.1,
        (false, None) => return Err("use --channel GUILD_ID/CHANNEL_ID with a Discord ZIP".into()),
    };
    send_archive_import(
        data_dir,
        ARCHIVES_PATH,
        &json!({ "source_json": source.as_str(), "authorized_to_retain": true }),
        None,
    )
}

fn load_channel(folder: &Path) -> Result<(DiscordExportInfo, Zeroizing<String>), String> {
    let folder_name = folder
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("choose one extracted Discord channel directory")?;
    let folder_id = folder_name.strip_prefix('c').unwrap_or(folder_name);
    if !valid_discord_id(folder_id) {
        return Err(
            "choose the numbered channel directory from the package's messages folder".into(),
        );
    }
    let descriptor = read_package_json(&folder.join("channel.json"), MAX_DESCRIPTOR_BYTES)?;
    let channel = normalize_descriptor(&descriptor, folder_id)?;
    let transcript = read_package_json(
        &folder.join("messages.json"),
        DISCORD_ARCHIVE_MAX_SOURCE_BYTES,
    )?;
    build_source(channel, &transcript)
}

#[derive(serde::Serialize)]
struct PackageChannel {
    guild_id: String,
    channel_id: String,
    channel_type: &'static str,
    server: String,
    channel: String,
}

fn normalize_descriptor(descriptor: &Value, folder_id: &str) -> Result<PackageChannel, String> {
    let channel_id = discord_id(&descriptor["id"])
        .filter(|id| id == folder_id)
        .ok_or("the channel descriptor ID does not match the folder")?;
    let guild = &descriptor["guild"];
    let guild_id = discord_id(&guild["id"])
        .or_else(|| discord_id(guild))
        .or_else(|| discord_id(&descriptor["guild_id"]))
        .ok_or("choose a Discord server channel with a server ID")?;
    let kind = channel_type(&descriptor["type"])
        .ok_or("choose a server text channel, announcement channel, or public thread")?;
    if (!descriptor["guild_id"].is_null()
        && discord_id(&descriptor["guild_id"]).as_deref() != Some(guild_id.as_str()))
        || ["recipients", "recipient_ids"].iter().any(|key| {
            let field = &descriptor[*key];
            !field.is_null() && !field.as_array().is_some_and(Vec::is_empty)
        })
    {
        return Err("the descriptor contains private recipients or inconsistent server IDs".into());
    }

    Ok(PackageChannel {
        guild_id,
        channel_id,
        channel_type: kind,
        server: label(&guild["name"], "Discord server"),
        channel: label(&descriptor["name"], "Imported channel"),
    })
}

fn build_source(
    channel: PackageChannel,
    transcript: &Value,
) -> Result<(DiscordExportInfo, Zeroizing<String>), String> {
    let rows = transcript
        .as_array()
        .filter(|rows| rows.len() <= DISCORD_ARCHIVE_MAX_MESSAGES)
        .ok_or("choose a Discord messages.json with at most 20,000 messages")?;
    let messages = rows
        .iter()
        .map(|row| normalize_message(row, &channel.guild_id, &channel.channel_id))
        .collect::<Result<Vec<_>, _>>()?;
    let info = DiscordExportInfo {
        guild_id: channel.guild_id,
        channel_id: channel.channel_id,
        channel_type: channel.channel_type.into(),
        server: channel.server,
        channel: channel.channel,
        messages: messages.len(),
    };
    let source = Zeroizing::new(
        json!({
            "guild": { "id": info.guild_id, "name": info.server },
            "channel": { "id": info.channel_id, "name": info.channel, "type": info.channel_type },
            "messages": messages,
            "wobbegong_source": "discord_data_package",
        })
        .to_string(),
    );
    if source.len() > DISCORD_ARCHIVE_MAX_SOURCE_BYTES {
        return Err("the selected channel exceeds the 16 MiB import limit".into());
    }
    Ok((info, source))
}

fn read_package_json(path: &Path, limit: usize) -> Result<Value, String> {
    let file = open_archive_file(path).map_err(|_| "could not open the package JSON file")?;
    let raw = read_archive_contents(file, limit)?;
    parse_package_json(&raw)
}

fn parse_package_json(raw: &str) -> Result<Value, String> {
    serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .map_err(|_| "could not parse the Discord package JSON file".into())
}

fn label(field: &Value, fallback: &str) -> String {
    field
        .as_str()
        .filter(|label| !label.trim().is_empty())
        .unwrap_or(fallback)
        .chars()
        .take(100)
        .collect()
}

fn channel_type(field: &Value) -> Option<&'static str> {
    match (field.as_u64(), field.as_str()) {
        (Some(0), _) | (_, Some("0" | "GUILD_TEXT")) => Some("GuildTextChat"),
        (Some(5), _) | (_, Some("5" | "GUILD_ANNOUNCEMENT" | "GUILD_NEWS")) => Some("GuildNews"),
        (Some(10), _) | (_, Some("10" | "ANNOUNCEMENT_THREAD" | "GUILD_NEWS_THREAD")) => {
            Some("GuildNewsThread")
        }
        (Some(11), _) | (_, Some("11" | "PUBLIC_THREAD" | "GUILD_PUBLIC_THREAD")) => {
            Some("GuildPublicThread")
        }
        _ => None,
    }
}

fn normalize_message(row: &Value, guild_id: &str, channel_id: &str) -> Result<Value, String> {
    let id = discord_id(&row["ID"]).ok_or("a package row has an invalid message ID")?;
    if [("guild_id", guild_id), ("channel_id", channel_id)]
        .into_iter()
        .any(|(key, expected)| {
            !row[key].is_null() && discord_id(&row[key]).as_deref() != Some(expected)
        })
    {
        return Err("a package message belongs to a different server or channel".into());
    }
    let timestamp = row["Timestamp"]
        .as_str()
        .filter(|time| !time.is_empty() && time.len() <= 64)
        .ok_or("a package row has an invalid sent timestamp")?;
    let content = row["Contents"]
        .as_str()
        .filter(|text| text.len() <= 65_536)
        .ok_or("a package row has invalid message text")?;
    let candidates: Vec<_> = match &row["Attachments"] {
        Value::String(text) => text.split_whitespace().take(16).map(Some).collect(),
        Value::Array(links) => links
            .iter()
            .take(16)
            .map(|link| link.as_str().or_else(|| link["url"].as_str()))
            .collect(),
        _ => Vec::new(),
    };
    let attachments: Vec<_> = candidates
        .into_iter()
        .flatten()
        .filter(|url| {
            url.starts_with("https://")
                && url.len() <= 2048
                && !url.chars().any(char::is_whitespace)
        })
        .map(|url| json!({ "url": url }))
        .collect();
    Ok(json!({ "id": id, "timestamp": timestamp, "content": content, "attachments": attachments }))
}
