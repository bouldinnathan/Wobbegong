//! Catalog a Discord Data Package and open one selected server transcript.

use std::collections::{BTreeMap, btree_map::Entry};
use std::path::Path;

use zeroize::Zeroizing;

use super::super::archive_zip::{self, Directory, Input};
use super::{
    DISCORD_ARCHIVE_MAX_SOURCE_BYTES, DiscordExportInfo, MAX_DESCRIPTOR_BYTES, PackageChannel,
    build_source, normalize_descriptor, parse_package_json, valid_discord_id,
};

const MAX_CHANNEL_FOLDERS: usize = 2_048;

struct ZipChannel {
    channel: PackageChannel,
    transcript_path: String,
}

pub(super) fn inspect_archive(path: &Path) -> Result<Vec<PackageChannel>, String> {
    let input = Input::open(path)?;
    let zip = input.directory()?;
    Ok(catalog(&zip, &input)?
        .into_values()
        .map(|entry| entry.channel)
        .collect())
}

pub(super) fn load_selected_channel(
    path: &Path,
    selection: &str,
) -> Result<(DiscordExportInfo, Zeroizing<String>), String> {
    let (guild_id, channel_id) = selection
        .split_once('/')
        .filter(|(guild_id, channel_id)| valid_discord_id(guild_id) && valid_discord_id(channel_id))
        .ok_or("use --channel GUILD_ID/CHANNEL_ID from wbg archives inspect-package")?;
    let input = Input::open(path)?;
    let zip = input.directory()?;
    let selected = catalog(&zip, &input)?
        .remove(channel_id)
        .filter(|entry| entry.channel.guild_id == guild_id)
        .ok_or("the selected server channel was not found in this Discord ZIP")?;
    let entry = zip
        .by_name(selected.transcript_path)
        .ok_or("the selected transcript is missing from the Discord ZIP")?;
    let transcript =
        parse_package_json(&input.read_text(&entry, DISCORD_ARCHIVE_MAX_SOURCE_BYTES)?)?;
    build_source(selected.channel, &transcript)
}

fn catalog(zip: &Directory<'_>, input: &Input) -> Result<BTreeMap<String, ZipChannel>, String> {
    let mut descriptors = BTreeMap::new();
    let mut transcripts = BTreeMap::new();
    for entry in zip.entries() {
        let Some((folder, id, is_descriptor)) = package_path(&entry.name) else {
            continue;
        };
        if is_descriptor {
            let Entry::Vacant(slot) = descriptors.entry(folder.to_owned()) else {
                return Err("the Discord ZIP repeats a channel descriptor".into());
            };
            let descriptor = parse_package_json(&input.read_text(&entry, MAX_DESCRIPTOR_BYTES)?)?;
            slot.insert(normalize_descriptor(&descriptor, id).ok());
        } else if transcripts
            .insert(folder.to_owned(), entry.name.clone())
            .is_some()
        {
            return Err("the Discord ZIP repeats a channel transcript".into());
        }
        if descriptors.len() > MAX_CHANNEL_FOLDERS || transcripts.len() > MAX_CHANNEL_FOLDERS {
            return Err("the Discord ZIP exceeds 2,048 channel folders".into());
        }
    }
    let mut channels = BTreeMap::new();
    for (folder, channel) in descriptors {
        if let (Some(channel), Some(transcript_path)) = (channel, transcripts.remove(&folder)) {
            let Entry::Vacant(slot) = channels.entry(channel.channel_id.clone()) else {
                return Err("the Discord ZIP repeats an eligible server channel".into());
            };
            slot.insert(ZipChannel {
                channel,
                transcript_path,
            });
        }
    }
    Ok(channels)
}

fn package_path(path: &str) -> Option<(&str, &str, bool)> {
    if !archive_zip::is_relative_path(path) {
        return None;
    }
    let (folder, file) = path.rsplit_once('/')?;
    let (messages, segment) = folder.rsplit_once('/')?;
    let mut parts = messages.rsplitn(2, '/');
    if !parts.next()?.eq_ignore_ascii_case("messages")
        || parts
            .next()
            .is_some_and(|root| root.is_empty() || matches!(root, "." | "..") || root.contains('/'))
    {
        return None;
    }
    let id = segment.strip_prefix(['c', 'C']).unwrap_or(segment);
    let is_descriptor = file.eq_ignore_ascii_case("channel.json");
    (valid_discord_id(id) && (is_descriptor || file.eq_ignore_ascii_case("messages.json")))
        .then_some((folder, id, is_descriptor))
}
