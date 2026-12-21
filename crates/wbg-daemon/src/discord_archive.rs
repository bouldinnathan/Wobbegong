//! Personal channel archives in the unlocked vault. Only selected, inert JSON fields are kept.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch;
use wbg_vault::VaultDb;
use wbg_vault::vault::{DISCORD_ARCHIVE_CHANNEL_LIMIT, DISCORD_ARCHIVE_STORAGE_LIMIT};

use crate::error::{DaemonError, Result};
use crate::service::{
    DaemonCore, UnlockedRuntime, during_vault_session, require_vault_session, unix_ms,
};

/// Maximum total bytes of selected Discord exporter JSON input.
pub const DISCORD_ARCHIVE_MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum selected JSON parts for one Discord channel.
pub const DISCORD_ARCHIVE_MAX_SOURCE_PARTS: usize = 64;
/// Format identifier of the portable personal Discord channel JSON.
pub const DISCORD_ARCHIVE_SNAPSHOT_FORMAT: &str = "wobbegong.discord-channel";
const MAX_CHANNEL_BYTES: usize = 24 * 1024 * 1024;
/// Maximum message rows in one selected Discord channel import.
pub const DISCORD_ARCHIVE_MAX_MESSAGES: usize = 20_000;
const MAX_VERSIONS: usize = 16;
const MAX_SEARCH_RESULTS: usize = 50;
const MAX_SEARCH_TERMS: usize = 12;
const MAX_MESSAGE_CONTEXT: usize = 10;

#[derive(Deserialize)]
pub(crate) struct SaveDiscordArchiveRequest {
    source_json: Option<String>,
    #[serde(default)]
    source_parts: Vec<String>,
    snapshot: Option<DiscordArchiveSnapshot>,
    authorized_to_retain: bool,
    #[serde(default)]
    include_change_id: bool,
}

#[derive(Deserialize)]
pub(crate) struct AppendDiscrubRequest {
    messages: Vec<SourceMessage>,
    authorized_to_retain: bool,
    #[serde(default)]
    include_change_id: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EraseDiscordMessageRequest {
    authorized_to_erase: bool,
}

#[derive(Deserialize, Serialize)]
struct DiscordArchiveSnapshot {
    format: String,
    version: u32,
    archive: SnapshotChannel,
}

#[derive(Deserialize, Serialize)]
struct SnapshotChannel {
    guild_id: String,
    channel_id: String,
    channel_type: String,
    server: String,
    channel: String,
    parent_id: Option<String>,
    parent: Option<String>,
    entries: Vec<SnapshotEntry>,
}

#[derive(Deserialize, Serialize)]
struct SnapshotEntry {
    id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    source_removed: bool,
    #[serde(flatten)]
    contents: MessageContents,
    previous_versions: Vec<MessageContents>,
}

#[derive(Default, Serialize)]
struct ImportSummary {
    new_messages: usize,
    new_versions: usize,
    unchanged_messages: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    erased_messages_skipped: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resumed_observations: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_removal_reports: Option<usize>,
}

#[derive(Deserialize)]
pub(crate) struct SearchDiscordArchivesRequest {
    #[serde(default)]
    query: String,
    exact_phrase: Option<String>,
    exclude_terms: Option<String>,
    author: Option<String>,
    attachment_name: Option<String>,
    message_ref: Option<String>,
    channel: Option<SearchChannel>,
    sent_from: Option<String>,
    sent_through: Option<String>,
    #[serde(default)]
    latest_only: bool,
    before: Option<ArchiveMessageLocator>,
}

#[derive(Deserialize)]
struct SearchChannel {
    guild_id: String,
    channel_id: String,
}

#[derive(Deserialize)]
struct ArchiveMessageLocator {
    message_id: String,
    #[serde(flatten)]
    channel: SearchChannel,
}

#[derive(Deserialize)]
pub(crate) struct OpenDiscordMessageRequest {
    #[serde(flatten)]
    target: ArchiveMessageLocator,
    observation_id: Option<String>,
    context: Option<usize>,
}

struct SearchMessage {
    id: u64,
    channel: Option<SearchChannel>,
}

impl SearchMessage {
    fn parse(input: &str) -> Option<Self> {
        if input.len() > 128 {
            return None;
        }
        if let Some(id) = source_id(input) {
            return Some(Self { id, channel: None });
        }
        let path = input
            .strip_prefix("https://discord.com/channels/")
            .or_else(|| input.strip_prefix("https://discordapp.com/channels/"))?;
        let (guild_id, tail) = path.split_once('/')?;
        let (channel_id, id) = tail.split_once('/')?;
        let id = source_id(id)?;
        validate_channel_ids(guild_id, channel_id).ok()?;
        Some(Self {
            id,
            channel: Some(SearchChannel {
                guild_id: guild_id.to_owned(),
                channel_id: channel_id.to_owned(),
            }),
        })
    }
}

struct ArchiveSearch {
    terms: Vec<String>,
    exact_phrase: Option<String>,
    excluded: Vec<String>,
    author: Option<String>,
    attachment_name: Option<String>,
    message: Option<SearchMessage>,
    channel: Option<SearchChannel>,
    sent_from: Option<String>,
    sent_through: Option<String>,
    latest_only: bool,
    before: Option<(u64, SearchChannel)>,
}

#[derive(Deserialize)]
struct SourceExport {
    guild: SourceGuild,
    channel: SourceChannel,
    messages: Vec<SourceMessage>,
    #[serde(default, rename = "wobbegong_source")]
    source_format: ArchiveSource,
}

impl SourceExport {
    fn messages_match_channel(&self) -> bool {
        let requires_channel = self.source_format == ArchiveSource::DiscrubJson;
        (!requires_channel || !self.messages.is_empty())
            && self.messages.iter().all(|message| {
                message.belongs_to(&self.guild.id, &self.channel.id, requires_channel)
            })
    }
}

/// Local catalog details from a DiscordChatExporter-compatible server export.
#[derive(Serialize)]
pub struct DiscordExportInfo {
    /// Source server identifier.
    pub guild_id: String,
    /// Source channel identifier.
    pub channel_id: String,
    /// Server channel type from the export.
    pub channel_type: String,
    /// Display label for the server.
    pub server: String,
    /// Display label for the channel.
    pub channel: String,
    /// Message rows in this file, before merging overlapping parts.
    pub messages: usize,
}

/// Describes an eligible channel export without transmitting or storing its content.
/// Returns `None` for unsupported formats, private conversations, or invalid input.
#[must_use]
pub fn inspect_discord_export(raw: &str) -> Option<DiscordExportInfo> {
    let source: SourceExport = serde_json::from_str(raw).ok()?;
    validate_channel_ids(&source.guild.id, &source.channel.id).ok()?;
    if !source.source_format.is_channel_json()
        || !source.channel.is_server_channel()
        || !source.messages_match_channel()
        || source
            .messages
            .iter()
            .any(|message| source_id(&message.id).is_none())
    {
        return None;
    }
    Some(DiscordExportInfo {
        guild_id: source.guild.id,
        channel_id: source.channel.id,
        channel_type: source.channel.kind,
        server: bounded_label(source.guild.name, "Discord server"),
        channel: bounded_label(source.channel.name, "Imported channel"),
        messages: source.messages.len(),
    })
}

/// Returns message IDs and normalized version fingerprints for a local
/// preview. Keep these transient and group them within one selected channel.
#[must_use]
pub fn discord_preview_rows(raw: &str) -> Option<Vec<(u64, [u8; 32])>> {
    if raw.len() > DISCORD_ARCHIVE_MAX_SOURCE_BYTES {
        return None;
    }
    let source: SourceExport = serde_json::from_str(raw).ok()?;
    validate_channel_ids(&source.guild.id, &source.channel.id).ok()?;
    if !source.channel.is_server_channel()
        || source.messages.len() > DISCORD_ARCHIVE_MAX_MESSAGES
        || !source.messages_match_channel()
    {
        return None;
    }
    source
        .messages
        .into_iter()
        .map(|message| {
            let (id, contents) = message.normalize(source.source_format).ok()?;
            let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&contents).ok()?);
            Some((id, *blake3::hash(&bytes).as_bytes()))
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum ArchiveSource {
    #[default]
    ChannelJson,
    DiscordDataPackage,
    DiscrubJson,
}

impl ArchiveSource {
    fn is_channel_json(&self) -> bool {
        *self == Self::ChannelJson
    }
}

#[derive(Deserialize)]
struct SourceGuild {
    id: String,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourceChannel {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    name: Option<String>,
    category_id: Option<String>,
    category: Option<String>,
    recipients: Option<Vec<serde::de::IgnoredAny>>,
}

impl SourceChannel {
    fn is_server_channel(&self) -> bool {
        allowed_kind(&self.kind) && self.recipients.as_ref().is_none_or(Vec::is_empty)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SourceMessage {
    id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    wobbegong_source_removed: bool,
    #[serde(rename = "channel_id")]
    channel_id: Option<String>,
    #[serde(rename = "guild_id")]
    guild_id: Option<String>,
    content: String,
    timestamp: String,
    timestamp_edited: Option<String>,
    author: Option<SourceAuthor>,
    reference: Option<MessageReference>,
    attachments: Option<Vec<AttachmentReference>>,
}

#[derive(Deserialize, Serialize)]
struct SourceAuthor {
    name: Option<String>,
    nickname: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct MessageReference {
    message_id: Option<String>,
    channel_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guild_id: Option<String>,
}

impl MessageReference {
    fn normalize(self) -> Option<Self> {
        source_id(self.message_id.as_deref()?)?;
        for id in [&self.channel_id, &self.guild_id].into_iter().flatten() {
            source_id(id)?;
        }
        Some(self)
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentReference {
    file_name: Option<String>,
    url: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
struct MessageContents {
    author: String,
    timestamp: String,
    edited_at: Option<String>,
    text: String,
    reference: Option<MessageReference>,
    attachments: Vec<AttachmentReference>,
    #[serde(default, skip_serializing_if = "ArchiveSource::is_channel_json")]
    source_format: ArchiveSource,
}

#[derive(Deserialize, Serialize)]
struct ObservedVersion {
    contents: MessageContents,
    observed_at_ms: u64,
    source_digest: String,
    signature: String,
}

impl ObservedVersion {
    fn observation_id(&self) -> String {
        blake3::hash(self.signature.as_bytes()).to_hex().to_string()
    }
}

#[derive(Default, Deserialize, Serialize)]
struct SavedChannel {
    server: String,
    channel: String,
    kind: String,
    parent_id: Option<String>,
    parent: Option<String>,
    signer: String,
    messages: BTreeMap<u64, Vec<ObservedVersion>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    removals: BTreeMap<u64, RemovalReport>,
}

#[derive(Deserialize, Serialize)]
struct RemovalReport {
    observed_at_ms: u64,
    source_digest: String,
    signature: String,
}

#[derive(Serialize)]
struct DisplayMessage<'a> {
    id: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    source_removed: bool,
    #[serde(flatten)]
    contents: &'a MessageContents,
    previous_versions: Vec<&'a MessageContents>,
}

#[derive(Serialize)]
struct ArchiveSearchHit {
    guild_id: String,
    channel_id: String,
    channel_label: String,
    message_id: String,
    observation_id: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    source_removed: bool,
    author: String,
    timestamp: String,
    excerpt: String,
    previous_version: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    attachment_file_name: Option<String>,
}

fn source_id(raw: &str) -> Option<u64> {
    if raw.starts_with('0') || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok().filter(|&id| id != 0)
}

fn validate_channel_ids(guild_id: &str, channel_id: &str) -> Result<()> {
    if source_id(guild_id).is_none() || source_id(channel_id).is_none() {
        return Err(DaemonError::InvalidInput(
            "invalid Discord channel IDs".into(),
        ));
    }
    Ok(())
}

fn discord_message_erasure_marker(guild_id: &str, channel_id: &str, message_id: u64) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key("Wobbegong personal Discord archive erasure v1");
    hash.update(guild_id.as_bytes());
    hash.update(b"/");
    hash.update(channel_id.as_bytes());
    hash.update(b"/");
    hash.update(&message_id.to_be_bytes());
    *hash.finalize().as_bytes()
}

fn allowed_kind(kind: &str) -> bool {
    matches!(
        kind,
        "GuildTextChat" | "GuildNews" | "GuildNewsThread" | "GuildPublicThread"
    )
}

fn bounded_label(raw: Option<String>, fallback: &str) -> String {
    raw.as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback)
        .chars()
        .take(100)
        .collect()
}

fn check_thread_parent(saved: &SavedChannel, incoming: Option<&str>) -> Result<()> {
    if matches!(saved.kind.as_str(), "GuildNewsThread" | "GuildPublicThread")
        && let (Some(old), Some(new)) = (saved.parent_id.as_deref(), incoming)
        && old != new
    {
        return Err(DaemonError::Conflict(
            "saved Discord thread has a different parent channel".into(),
        ));
    }
    Ok(())
}

fn merge_channel_metadata(
    saved: &mut SavedChannel,
    sources: &[(SourceExport, blake3::Hash)],
) -> Result<()> {
    let mut ids = sources
        .iter()
        .filter_map(|(part, _)| part.channel.category_id.as_deref())
        .filter(|id| source_id(id).is_some());
    if let Some(id) = ids.next() {
        if ids.any(|other| other != id) {
            return Err(DaemonError::InvalidInput(
                "Discord JSON parts have different parent IDs".into(),
            ));
        }
        check_thread_parent(saved, Some(id))?;
        // A channel can move categories. Do not carry the previous category's name across.
        if saved.parent_id.as_deref().is_some_and(|old| old != id) {
            saved.parent = None;
        }
        saved.parent_id = Some(id.to_owned());
    }
    let first_label = |field: fn(&SourceExport) -> &Option<String>| {
        sources.iter().find_map(|(part, _)| {
            field(part)
                .as_ref()
                .filter(|label| !label.trim().is_empty())
                .cloned()
        })
    };
    if saved.kind.is_empty() {
        saved.server = "Discord server".into();
        saved.channel = "Imported channel".into();
    }
    saved.server = bounded_label(first_label(|part| &part.guild.name), &saved.server);
    saved.channel = bounded_label(first_label(|part| &part.channel.name), &saved.channel);
    if let Some(label) = first_label(|part| &part.channel.category) {
        saved.parent = Some(bounded_label(Some(label), ""));
    }
    Ok(())
}

impl SourceMessage {
    fn belongs_to(&self, guild_id: &str, channel_id: &str, requires_channel: bool) -> bool {
        self.channel_id
            .as_deref()
            .map_or(!requires_channel, |id| id == channel_id)
            && self.guild_id.as_deref().is_none_or(|id| id == guild_id)
    }

    fn normalize(self, source_format: ArchiveSource) -> Result<(u64, MessageContents)> {
        let id = source_id(&self.id)
            .ok_or_else(|| DaemonError::InvalidInput("invalid Discord message ID".to_string()))?;
        let author = self.author.and_then(|author| {
            author
                .nickname
                .filter(|name| !name.is_empty())
                .or(author.name)
        });
        let contents = MessageContents {
            author: bounded_label(author, "Unknown author"),
            timestamp: self.timestamp,
            edited_at: self.timestamp_edited,
            text: self.content,
            reference: self.reference,
            attachments: self.attachments.unwrap_or_default(),
            source_format,
        };
        Ok((id, contents.normalize()?))
    }
}

impl MessageContents {
    fn normalize(mut self) -> Result<Self> {
        if self.text.len() > 65_536
            || self.author.chars().count() > 100
            || self.timestamp.is_empty()
            || self.timestamp.len() > 64
            || self
                .edited_at
                .as_ref()
                .is_some_and(|stamp| stamp.len() > 64)
        {
            return Err(DaemonError::InvalidInput(
                "invalid Discord message fields".into(),
            ));
        }
        if self.source_format == ArchiveSource::DiscordDataPackage {
            self.author = "Package owner".into();
            self.edited_at = None;
            self.reference = None;
        } else {
            self.reference = self.reference.and_then(MessageReference::normalize);
        }
        self.attachments = self
            .attachments
            .into_iter()
            .take(16)
            .map(|attachment| AttachmentReference {
                file_name: attachment
                    .file_name
                    .map(|name| name.chars().take(200).collect()),
                url: attachment.url.filter(|url| {
                    url.starts_with("https://")
                        && url.len() <= 2048
                        && !url.chars().any(char::is_whitespace)
                }),
            })
            .filter(|attachment| attachment.file_name.is_some() || attachment.url.is_some())
            .collect();
        Ok(self)
    }
}

fn load_channel(vault: &VaultDb, guild_id: &str, channel_id: &str) -> Result<Option<SavedChannel>> {
    vault
        .get_discord_archive(guild_id, channel_id)?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(DaemonError::from))
        .transpose()
}

fn display_message<'a>(
    saved: &SavedChannel,
    id: u64,
    versions: &'a [ObservedVersion],
    include_previous: bool,
) -> Option<DisplayMessage<'a>> {
    let (latest, previous) = versions.split_last()?;
    Some(DisplayMessage {
        id: id.to_string(),
        source_removed: saved.removals.contains_key(&id),
        contents: &latest.contents,
        previous_versions: if include_previous {
            previous.iter().map(|version| &version.contents).collect()
        } else {
            Vec::new()
        },
    })
}

fn channel_view(guild_id: &str, channel_id: &str, saved: &SavedChannel) -> Value {
    let entries = saved
        .messages
        .iter()
        .filter_map(|(id, versions)| display_message(saved, *id, versions, true))
        .collect();
    archive_view(guild_id, channel_id, saved, entries)
}

fn archive_view(
    guild_id: &str,
    channel_id: &str,
    saved: &SavedChannel,
    entries: Vec<DisplayMessage<'_>>,
) -> Value {
    json!({ "guild_id": guild_id, "channel_id": channel_id, "server": saved.server,
        "channel": saved.channel, "channel_type": saved.kind, "parent": saved.parent,
        "parent_id": saved.parent_id, "entries": entries })
}

// Re-read and validate the chosen files on every attempt. Only reuse local
// signing work, never the permission to import or an earlier copy of a row.
const PROOF_BYTES: usize = 32 + 64;
const CHECKPOINT_ROWS: usize = 512;

struct ImportSession<'a> {
    rt: &'a UnlockedRuntime,
    channel: (&'a str, &'a str),
    selection: [u8; 32],
    observed_at_ms: u64,
    proofs: Vec<u8>,
    cursor: usize,
    resumed: usize,
    removals: usize,
    checkpointed: bool,
}

impl<'a> ImportSession<'a> {
    fn checkpoint_digest(
        selection: &[u8; 32],
        observed_at_ms: u64,
        records: &[u8],
    ) -> blake3::Hash {
        let mut hash = blake3::Hasher::new();
        hash.update(b"wbg.discord-signed-progress.v1");
        hash.update(selection);
        hash.update(&observed_at_ms.to_be_bytes());
        hash.update(records);
        hash.finalize()
    }

    fn start(
        rt: &'a UnlockedRuntime,
        channel: (&'a str, &'a str),
        signer: &str,
        digests: impl IntoIterator<Item = blake3::Hash>,
    ) -> Result<Self> {
        let mut input = blake3::Hasher::new();
        input.update(&serde_json::to_vec(&(
            "wbg.discord-retry.v1",
            channel,
            signer,
        ))?);
        for digest in digests {
            input.update(digest.as_bytes());
        }
        let selection = *input.finalize().as_bytes();
        let now = unix_ms();
        let mut observed_at_ms = now;
        let mut proofs = Vec::new();
        if let Some((stamp, mut buffer)) = rt.vault.discord_import_progress(&selection, now)? {
            // The last record authenticates the entire prefix, including
            // every cached signature and the exact selection and timestamp.
            let size = buffer.len().saturating_sub(PROOF_BYTES);
            let (records, seal) = buffer.split_at(size);
            let digest = Self::checkpoint_digest(&selection, stamp, records);
            if size > 0
                && size.is_multiple_of(CHECKPOINT_ROWS * PROOF_BYTES)
                && let Some(signature) = seal.strip_prefix(digest.as_bytes())
                && let Ok(signature) = signature.try_into()
                && rt
                    .descriptor
                    .verify_message(digest.as_bytes(), signature)
                    .is_ok()
            {
                buffer.truncate(size);
                proofs = buffer;
                observed_at_ms = stamp;
            } else {
                rt.vault.discard_discord_import()?;
            }
        }
        Ok(Self {
            rt,
            channel,
            selection,
            observed_at_ms,
            checkpointed: !proofs.is_empty(),
            proofs,
            cursor: 0,
            resumed: 0,
            removals: 0,
        })
    }

    fn sign(&mut self, facts: &[u8]) -> Result<String> {
        let digest = blake3::hash(facts);
        if let Some(record) = self.proofs.get(self.cursor..self.cursor + PROOF_BYTES)
            && &record[..32] == digest.as_bytes()
        {
            self.cursor += PROOF_BYTES;
            self.resumed += 1;
            return Ok(hex::encode(&record[32..]));
        }
        self.proofs.truncate(self.cursor);
        let signature = self.rt.identity.sign(digest.as_bytes());
        // Snapshots can have many versions. Bound the retry buffer separately
        // from the archive and finish any excess observations in memory.
        if self.cursor < DISCORD_ARCHIVE_MAX_MESSAGES * PROOF_BYTES {
            self.proofs.extend_from_slice(digest.as_bytes());
            self.proofs.extend_from_slice(&signature);
            self.cursor += PROOF_BYTES;
            if self.cursor.is_multiple_of(CHECKPOINT_ROWS * PROOF_BYTES) {
                let digest =
                    Self::checkpoint_digest(&self.selection, self.observed_at_ms, &self.proofs);
                self.proofs.extend_from_slice(digest.as_bytes());
                self.proofs
                    .extend_from_slice(&self.rt.identity.sign(digest.as_bytes()));
                self.rt.vault.checkpoint_discord_import(
                    &self.selection,
                    self.observed_at_ms,
                    &self.proofs,
                )?;
                self.proofs.truncate(self.cursor);
                self.checkpointed = true;
            }
        }
        Ok(hex::encode(signature))
    }

    fn observe(
        &mut self,
        saved: &mut SavedChannel,
        id: u64,
        contents: MessageContents,
        digest: &str,
    ) -> Result<()> {
        let versions = saved.messages.entry(id).or_default();
        if versions.iter().any(|version| version.contents == contents) {
            return Ok(());
        }
        if versions.len() >= MAX_VERSIONS {
            return Err(DaemonError::PayloadTooLarge);
        }
        let (guild_id, channel_id) = self.channel;
        let observed_at_ms = self.observed_at_ms;
        let facts = zeroize::Zeroizing::new(serde_json::to_vec(&(
            "wbg.discord-archive.v1",
            guild_id,
            channel_id,
            &saved.kind,
            id,
            observed_at_ms,
            digest,
            &contents,
        ))?);
        versions.push(ObservedVersion {
            contents,
            observed_at_ms,
            source_digest: digest.to_string(),
            signature: self.sign(&facts)?,
        });
        Ok(())
    }

    fn report_removal(&mut self, saved: &mut SavedChannel, id: u64, digest: &str) -> Result<()> {
        if saved.removals.contains_key(&id) {
            return Ok(());
        }
        let facts = serde_json::to_vec(&(
            "wbg.discord-removal-report.v1",
            self.channel,
            &saved.kind,
            id,
            self.observed_at_ms,
            digest,
        ))?;
        saved.removals.insert(
            id,
            RemovalReport {
                observed_at_ms: self.observed_at_ms,
                source_digest: digest.to_string(),
                signature: self.sign(&facts)?,
            },
        );
        self.removals += 1;
        Ok(())
    }

    fn finish(
        mut self,
        saved: &SavedChannel,
        previous: BTreeMap<u64, (usize, bool)>,
        erased: usize,
    ) -> Result<ImportSummary> {
        let mut summary = persist_channel(
            self.rt,
            self.channel.0,
            self.channel.1,
            saved,
            previous,
            erased,
        )?;
        // The same transaction published the channel and cleared its retry buffer.
        self.checkpointed = false;
        summary.resumed_observations = (self.resumed > 0).then_some(self.resumed);
        summary.new_removal_reports = (self.removals > 0).then_some(self.removals);
        Ok(summary)
    }
}

impl Drop for ImportSession<'_> {
    fn drop(&mut self) {
        if self.checkpointed {
            let _ = self.rt.vault.discard_discord_import();
        }
    }
}

fn persist_channel(
    rt: &UnlockedRuntime,
    guild_id: &str,
    channel_id: &str,
    saved: &SavedChannel,
    previous_lengths: BTreeMap<u64, (usize, bool)>,
    erased_messages_skipped: usize,
) -> Result<ImportSummary> {
    if saved.messages.len() > DISCORD_ARCHIVE_MAX_MESSAGES {
        return Err(DaemonError::PayloadTooLarge);
    }
    let bytes = serde_json::to_vec(saved)?;
    if bytes.len() > MAX_CHANNEL_BYTES {
        return Err(DaemonError::PayloadTooLarge);
    }
    let label = format!("{} / #{}", saved.server, saved.channel);
    rt.vault
        .put_discord_archive(guild_id, channel_id, &label, &bytes)?;
    rt.discord_archives_changed.send_replace(());
    let mut summary = ImportSummary {
        erased_messages_skipped: (erased_messages_skipped != 0).then_some(erased_messages_skipped),
        ..Default::default()
    };
    for (id, (previous, was_removed)) in previous_lengths {
        let added = saved.messages[&id].len() - previous;
        let first_version = usize::from(previous == 0);
        summary.new_messages += first_version;
        summary.new_versions += added - first_version;
        summary.unchanged_messages +=
            usize::from(added == 0 && was_removed == saved.removals.contains_key(&id));
    }
    Ok(summary)
}

fn committed_import_response(
    core: &DaemonCore,
    guild_id: &str,
    channel_id: &str,
    mut view: Value,
    summary: ImportSummary,
    include_change_id: bool,
) -> Value {
    // The vault guard orders commits and events. A process-local ID lets a
    // browser recognize a delayed notification for its own completed save.
    static NEXT_CHANGE_ID: AtomicU64 = AtomicU64::new(1);
    let change_id = NEXT_CHANGE_ID.fetch_add(1, Ordering::Relaxed);
    core.emit_event(
        "discord_archive_changed",
        json!({"guild_id": guild_id, "channel_id": channel_id, "change_id": change_id}),
    );
    view["import_summary"] = json!(summary);
    if include_change_id {
        view["change_id"] = json!(change_id);
    }
    view
}

fn import_discord_messages(
    rt: &UnlockedRuntime,
    saved: &mut SavedChannel,
    channel_ids: (&str, &str),
    parts: impl IntoIterator<Item = (ArchiveSource, Vec<SourceMessage>, blake3::Hash)>,
) -> Result<ImportSummary> {
    saved.signer = rt.descriptor.to_wbg0_string()?;
    let parts: Vec<_> = parts.into_iter().collect();
    let mut import = ImportSession::start(
        rt,
        channel_ids,
        &saved.signer,
        parts.iter().map(|part| part.2),
    )?;
    let mut previous_lengths = BTreeMap::new();
    let erasures = rt
        .vault
        .discord_archive_erasure_markers(channel_ids.0, channel_ids.1)?;
    let mut erased_in_import = BTreeSet::new();
    for (format, messages, digest) in parts {
        let digest = digest.to_hex().to_string();
        for message in messages {
            let removed = message.wobbegong_source_removed && format.is_channel_json();
            let (id, contents) = message.normalize(format)?;
            if erasures.contains(
                discord_message_erasure_marker(channel_ids.0, channel_ids.1, id).as_slice(),
            ) {
                erased_in_import.insert(id);
                continue;
            }
            previous_lengths.entry(id).or_insert_with(|| {
                (
                    saved.messages.get(&id).map_or(0, Vec::len),
                    saved.removals.contains_key(&id),
                )
            });
            import.observe(saved, id, contents, &digest)?;
            if removed {
                import.report_removal(saved, id, &digest)?;
            }
        }
    }
    import.finish(saved, previous_lengths, erased_in_import.len())
}

fn save_discord_snapshot(
    core: &DaemonCore,
    rt: &UnlockedRuntime,
    snapshot: DiscordArchiveSnapshot,
    include_change_id: bool,
) -> Result<Value> {
    if snapshot.format != DISCORD_ARCHIVE_SNAPSHOT_FORMAT
        || snapshot.version != 1
        || !allowed_kind(&snapshot.archive.channel_type)
    {
        return Err(DaemonError::InvalidInput(
            "unsupported Wobbegong Discord channel snapshot".into(),
        ));
    }
    let archive = &snapshot.archive;
    validate_channel_ids(&archive.guild_id, &archive.channel_id)?;
    if archive.entries.len() > DISCORD_ARCHIVE_MAX_MESSAGES {
        return Err(DaemonError::PayloadTooLarge);
    }
    if archive
        .parent_id
        .as_deref()
        .is_some_and(|id| source_id(id).is_none())
        || [&archive.server, &archive.channel]
            .into_iter()
            .chain(archive.parent.iter())
            .any(|label| label.chars().count() > 100)
    {
        return Err(DaemonError::InvalidInput(
            "invalid Wobbegong Discord channel metadata".into(),
        ));
    }
    let bytes = serde_json::to_vec(&snapshot)?;
    if bytes.len() > MAX_CHANNEL_BYTES {
        return Err(DaemonError::PayloadTooLarge);
    }
    let input = blake3::hash(&bytes);
    let digest = input.to_hex().to_string();
    drop(bytes);
    let SnapshotChannel {
        guild_id,
        channel_id,
        channel_type,
        server,
        channel,
        parent_id,
        parent,
        entries,
    } = snapshot.archive;
    let mut saved = load_channel(&rt.vault, &guild_id, &channel_id)?.unwrap_or_default();
    check_thread_parent(&saved, parent_id.as_deref())?;
    if saved.kind.is_empty() {
        saved.server = server;
        saved.channel = channel;
        saved.kind = channel_type;
        saved.parent_id = parent_id;
        saved.parent = parent;
    } else if saved.kind != channel_type {
        return Err(DaemonError::Conflict(
            "saved channel type differs from snapshot".into(),
        ));
    }
    saved.signer = rt.descriptor.to_wbg0_string()?;
    let mut import = ImportSession::start(rt, (&guild_id, &channel_id), &saved.signer, [input])?;
    let mut previous_lengths = BTreeMap::new();
    let erasures = rt
        .vault
        .discord_archive_erasure_markers(&guild_id, &channel_id)?;
    let mut seen = BTreeSet::new();
    let mut erased_in_import = 0;
    for entry in entries {
        let invalid_message =
            || DaemonError::InvalidInput("invalid or repeated Discord message ID".into());
        let id = source_id(&entry.id).ok_or_else(invalid_message)?;
        if entry.previous_versions.len() >= MAX_VERSIONS {
            return Err(DaemonError::PayloadTooLarge);
        }
        if !seen.insert(id) {
            return Err(invalid_message());
        }
        if erasures.contains(discord_message_erasure_marker(&guild_id, &channel_id, id).as_slice())
        {
            erased_in_import += 1;
            continue;
        }
        let original_len = saved.messages.get(&id).map_or(0, Vec::len);
        previous_lengths.insert(id, (original_len, saved.removals.contains_key(&id)));
        for contents in entry.previous_versions.into_iter().chain([entry.contents]) {
            import.observe(&mut saved, id, contents.normalize()?, &digest)?;
        }
        if entry.source_removed {
            import.report_removal(&mut saved, id, &digest)?;
        }
        if original_len != 0 {
            // Preserve the local current version and the order of its existing history.
            saved.messages.get_mut(&id).unwrap()[original_len - 1..].rotate_left(1);
        }
    }
    let summary = import.finish(&saved, previous_lengths, erased_in_import)?;
    Ok(committed_import_response(
        core,
        &guild_id,
        &channel_id,
        channel_view(&guild_id, &channel_id, &saved),
        summary,
        include_change_id,
    ))
}

fn calendar_day(stamp: &str) -> bool {
    let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = *stamp.as_bytes() else {
        return false;
    };
    if ![y1, y2, y3, y4, m1, m2, d1, d2]
        .iter()
        .all(u8::is_ascii_digit)
    {
        return false;
    }
    let year = u16::from(y1 - b'0') * 1000
        + u16::from(y2 - b'0') * 100
        + u16::from(y3 - b'0') * 10
        + u16::from(y4 - b'0');
    let month = (m1 - b'0') * 10 + (m2 - b'0');
    let day = (d1 - b'0') * 10 + (d2 - b'0');
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let last_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u8::from(leap),
        _ => 0,
    };
    year > 0 && (1..=last_day).contains(&day)
}

impl ArchiveSearch {
    fn read(req: SearchDiscordArchivesRequest) -> Result<Self> {
        let terms = search_terms(&req.query)?;
        let excluded = search_terms(req.exclude_terms.as_deref().unwrap_or_default())?;
        let exact_phrase = req
            .exact_phrase
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if exact_phrase.is_some_and(|phrase| phrase.chars().take(201).count() > 200) {
            return Err(DaemonError::InvalidInput(
                "expected an exact phrase of up to 200 characters".into(),
            ));
        }
        let author = req
            .author
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty());
        if author.is_some_and(|name| {
            name.chars().take(101).count() > 100 || name.chars().any(char::is_control)
        }) {
            return Err(DaemonError::InvalidInput(
                "expected an author label of up to 100 characters".into(),
            ));
        }
        let attachment_name = req
            .attachment_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty());
        if attachment_name.is_some_and(|name| {
            name.chars().take(201).count() > 200 || name.chars().any(char::is_control)
        }) {
            return Err(DaemonError::InvalidInput(
                "expected an attachment filename of up to 200 characters".into(),
            ));
        }
        let message = req
            .message_ref
            .as_deref()
            .map(str::trim)
            .filter(|input| !input.is_empty())
            .map(|input| {
                SearchMessage::parse(input).ok_or_else(|| {
                    DaemonError::InvalidInput("expected a Discord server message link or ID".into())
                })
            })
            .transpose()?;
        if let Some(channel) = &req.channel {
            validate_channel_ids(&channel.guild_id, &channel.channel_id)?;
        }
        let before = req
            .before
            .map(|cursor| {
                let message_id = source_id(&cursor.message_id).ok_or_else(|| {
                    DaemonError::InvalidInput("invalid archive search cursor".into())
                })?;
                validate_channel_ids(&cursor.channel.guild_id, &cursor.channel.channel_id)?;
                Ok::<_, DaemonError>((message_id, cursor.channel))
            })
            .transpose()?;
        if [req.sent_from.as_deref(), req.sent_through.as_deref()]
            .into_iter()
            .flatten()
            .any(|date| !calendar_day(date))
            || matches!((&req.sent_from, &req.sent_through), (Some(from), Some(through)) if from > through)
        {
            return Err(DaemonError::InvalidInput(
                "expected an ordered date range in YYYY-MM-DD form".into(),
            ));
        }
        if terms.is_empty()
            && excluded.is_empty()
            && exact_phrase.is_none()
            && author.is_none()
            && attachment_name.is_none()
            && message.is_none()
            && req.channel.is_none()
            && req.sent_from.is_none()
            && req.sent_through.is_none()
        {
            return Err(DaemonError::InvalidInput(
                "enter search terms or a filter".into(),
            ));
        }
        Ok(Self {
            terms,
            exact_phrase: exact_phrase.map(str::to_lowercase),
            excluded,
            author: author.map(str::to_lowercase),
            attachment_name: attachment_name.map(str::to_lowercase),
            message,
            channel: req.channel,
            sent_from: req.sent_from,
            sent_through: req.sent_through,
            latest_only: req.latest_only,
            before,
        })
    }

    fn matching_version<'a>(
        &self,
        contents: &'a MessageContents,
    ) -> Option<(String, Option<&'a str>)> {
        if self.sent_from.is_some() || self.sent_through.is_some() {
            let stamp = &contents.timestamp;
            let day = stamp.get(..10)?;
            if !calendar_day(day)
                || !matches!(stamp.as_bytes().get(10), None | Some(b'T' | b't' | b' '))
                || self.sent_from.as_deref().is_some_and(|start| day < start)
                || self.sent_through.as_deref().is_some_and(|end| day > end)
            {
                return None;
            }
        }
        let author = contents.author.to_lowercase();
        if self
            .author
            .as_ref()
            .is_some_and(|name| !author.contains(name))
        {
            return None;
        }
        let file_name = if let Some(needle) = &self.attachment_name {
            Some(
                contents
                    .attachments
                    .iter()
                    .filter_map(|attachment| attachment.file_name.as_deref())
                    .find(|name| name.to_lowercase().contains(needle))?,
            )
        } else {
            None
        };
        if self.terms.is_empty() && self.exact_phrase.is_none() && self.excluded.is_empty() {
            return Some((String::new(), file_name));
        }
        let text = contents.text.to_lowercase();
        if self
            .exact_phrase
            .as_ref()
            .is_some_and(|phrase| !text.contains(phrase))
            || self.excluded.iter().any(|term| text.contains(term))
        {
            return None;
        }
        self.terms
            .iter()
            .all(|term| author.contains(term) || text.contains(term))
            .then_some((text, file_name))
    }
}

fn search_terms(input: &str) -> Result<Vec<String>> {
    let invalid_query =
        || DaemonError::InvalidInput("expected up to 12 search terms in 200 characters".into());
    if input.chars().take(201).count() > 200 {
        return Err(invalid_query());
    }
    let terms: Vec<_> = input
        .split_whitespace()
        .take(MAX_SEARCH_TERMS + 1)
        .map(str::to_lowercase)
        .collect();
    if terms.len() > MAX_SEARCH_TERMS {
        return Err(invalid_query());
    }
    Ok(terms)
}

fn search_excerpt(
    text: &str,
    lowered: &str,
    terms: &[String],
    exact_phrase: Option<&str>,
) -> String {
    let offset = exact_phrase
        .and_then(|phrase| lowered.find(phrase))
        .or_else(|| terms.iter().filter_map(|term| lowered.find(term)).min())
        .unwrap_or(0);
    // Count original characters before the match. Lowercasing may expand a character.
    let mut lower_offset = 0;
    let before = text
        .chars()
        .take_while(|ch| {
            if lower_offset >= offset {
                return false;
            }
            lower_offset += ch.to_lowercase().map(char::len_utf8).sum::<usize>();
            true
        })
        .count()
        .saturating_sub(40);
    let mut chars = text.chars().skip(before);
    let mut excerpt = String::new();
    if before != 0 {
        excerpt.push('…');
    }
    excerpt.extend(chars.by_ref().take(240));
    if chars.next().is_some() {
        excerpt.push('…');
    }
    excerpt
}

fn search_channels(
    vault: &VaultDb,
    search: &ArchiveSearch,
    checkpoint: &dyn Fn() -> Result<()>,
) -> Result<Value> {
    let mut channels = vault.list_discord_archives()?;
    let link_channel = search
        .message
        .as_ref()
        .and_then(|message| message.channel.as_ref());
    for selected in search.channel.iter().chain(link_channel) {
        channels.retain(|(guild_id, channel_id, _)| {
            *guild_id == selected.guild_id && *channel_id == selected.channel_id
        });
    }
    let mut hits = BTreeMap::new();
    let mut total = 0;
    let versions_to_check = if search.latest_only { 1 } else { MAX_VERSIONS };
    let message_range = search
        .message
        .as_ref()
        .map_or(u64::MIN..=u64::MAX, |message| message.id..=message.id);
    let before = search
        .before
        .as_ref()
        .map(|(id, channel)| (*id, channel.guild_id.as_str(), channel.channel_id.as_str()));
    let mut older_matches = 0;
    for (guild_id, channel_id, label) in &channels {
        checkpoint()?;
        let Some(saved) = load_channel(vault, guild_id, channel_id)? else {
            continue;
        };
        for (id, versions) in saved.messages.range(message_range.clone()).rev() {
            checkpoint()?;
            let Some((version_idx, version, (lowered, file_name))) = versions
                .iter()
                .rev()
                .take(versions_to_check)
                .enumerate()
                .find_map(|(index, version)| {
                    search
                        .matching_version(&version.contents)
                        .map(|matched| (index, version, matched))
                })
            else {
                continue;
            };
            total += 1;
            // Discord snowflake order lets us keep the newest hits across channels.
            let key = (*id, guild_id.as_str(), channel_id.as_str());
            if before.is_some_and(|before| key >= before) {
                continue;
            }
            older_matches += 1;
            if hits.len() == MAX_SEARCH_RESULTS {
                if hits
                    .first_key_value()
                    .is_some_and(|(oldest, _)| key < *oldest)
                {
                    continue;
                }
                hits.pop_first();
            }
            let contents = &version.contents;
            hits.insert(
                key,
                ArchiveSearchHit {
                    guild_id: guild_id.clone(),
                    channel_id: channel_id.clone(),
                    channel_label: label.clone(),
                    message_id: id.to_string(),
                    observation_id: version.observation_id(),
                    source_removed: saved.removals.contains_key(id),
                    author: contents.author.clone(),
                    timestamp: contents.timestamp.clone(),
                    excerpt: search_excerpt(
                        &contents.text,
                        &lowered,
                        &search.terms,
                        search.exact_phrase.as_deref(),
                    ),
                    previous_version: version_idx != 0,
                    attachment_file_name: file_name.map(str::to_owned),
                },
            );
        }
    }
    let next_cursor = hits
        .first_key_value()
        .filter(|_| older_matches > hits.len())
        .map(|((id, guild, channel), _)| {
            json!({ "message_id": id.to_string(), "guild_id": guild, "channel_id": channel })
        });
    let hits: Vec<_> = hits.into_values().rev().collect();
    Ok(
        json!({ "hits": hits, "total": total, "channels_searched": channels.len(),
        "next_cursor": next_cursor }),
    )
}

fn check_archive_search(
    session: &watch::Receiver<()>,
    archives: &watch::Receiver<()>,
) -> Result<()> {
    require_vault_session(session)?;
    if archives.has_changed().unwrap_or(true) {
        return Err(DaemonError::Conflict(
            "saved channels changed during search".into(),
        ));
    }
    Ok(())
}

impl DaemonCore {
    pub(crate) async fn search_discord_archives(
        self: &Arc<Self>,
        req: SearchDiscordArchivesRequest,
    ) -> Result<Value> {
        let search = ArchiveSearch::read(req)?;
        self.run_archive_search(move |vault, checkpoint| {
            search_channels(vault, &search, checkpoint)
        })
        .await
    }

    async fn run_archive_search(
        self: &Arc<Self>,
        search: impl FnOnce(&VaultDb, &dyn Fn() -> Result<()>) -> Result<Value> + Send + 'static,
    ) -> Result<Value> {
        let (vault, mut session, archives) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            (
                Arc::clone(&rt.vault),
                rt.session_lifetime.subscribe(),
                rt.discord_archives_changed.subscribe(),
            )
        };
        let permit = Arc::clone(&self.history_search_slot)
            .try_acquire_owned()
            .map_err(|_| DaemonError::Conflict("archive search already in progress".into()))?;
        let worker_session = session.clone();
        let worker_archives = archives.clone();
        let core = Arc::clone(self);
        let response = during_vault_session(&mut session, async move {
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _core = core;
                let checkpoint = || check_archive_search(&worker_session, &worker_archives);
                checkpoint()?;
                search(&vault, &checkpoint)
            })
            .await
            .map_err(|_| DaemonError::Io)?
        })
        .await?;
        // Serialize the final check with archive changes and vault lock.
        let _guard = self.unlocked.lock().await;
        check_archive_search(&session, &archives)?;
        Ok(response)
    }

    pub(crate) async fn list_discord_archives(&self) -> Result<Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let channels: Vec<_> = rt.vault.list_discord_archives()?.into_iter().map(|(guild_id, channel_id, label)| {
            json!({ "guild_id": guild_id, "channel_id": channel_id, "label": label })
        }).collect();
        Ok(json!({
            "channels": channels,
            "usage": {
                "channels_used": channels.len(),
                "channel_limit": DISCORD_ARCHIVE_CHANNEL_LIMIT,
                "used_bytes": rt.vault.discord_archive_payload_bytes()?,
                "quota_bytes": DISCORD_ARCHIVE_STORAGE_LIMIT,
            },
        }))
    }

    pub(crate) async fn save_discord_archive(
        &self,
        req: SaveDiscordArchiveRequest,
    ) -> Result<Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if !req.authorized_to_retain {
            return Err(DaemonError::ConsentRequired);
        }
        if let Some(snapshot) = req.snapshot {
            if req.source_json.is_some() || !req.source_parts.is_empty() {
                return Err(DaemonError::InvalidInput(
                    "provide a Wobbegong snapshot on its own".into(),
                ));
            }
            return save_discord_snapshot(self, rt, snapshot, req.include_change_id);
        }
        let parts = match (req.source_json, req.source_parts) {
            (Some(source), parts) if parts.is_empty() => vec![source],
            (None, parts) if parts.len() >= 2 => parts,
            _ => {
                return Err(DaemonError::InvalidInput(
                    "provide one Discord export or a set of JSON parts".into(),
                ));
            }
        };
        if parts.len() > DISCORD_ARCHIVE_MAX_SOURCE_PARTS
            || parts.iter().map(String::len).sum::<usize>() > DISCORD_ARCHIVE_MAX_SOURCE_BYTES
        {
            return Err(DaemonError::PayloadTooLarge);
        }
        let split = parts.len() > 1;
        let sources: Vec<(SourceExport, blake3::Hash)> = parts
            .into_iter()
            .map(|raw| Ok((serde_json::from_str(&raw)?, blake3::hash(raw.as_bytes()))))
            .collect::<Result<_>>()?;
        let source = &sources[0].0;
        let guild_id = source.guild.id.clone();
        let channel_id = source.channel.id.clone();
        validate_channel_ids(&guild_id, &channel_id)?;
        let message_count = sources
            .iter()
            .map(|(page, _)| page.messages.len())
            .sum::<usize>();
        if !source.channel.is_server_channel()
            || (!split && message_count > DISCORD_ARCHIVE_MAX_MESSAGES)
        {
            return Err(DaemonError::InvalidInput(
                "unsupported Discord channel or message count".into(),
            ));
        }
        if split {
            if message_count > DISCORD_ARCHIVE_MAX_MESSAGES {
                return Err(DaemonError::PayloadTooLarge);
            }
            if sources.iter().any(|(page, _)| {
                !page.source_format.is_channel_json()
                    || !page.channel.is_server_channel()
                    || page.guild.id != guild_id
                    || page.channel.id != channel_id
                    || page.channel.kind != source.channel.kind
            }) {
                return Err(DaemonError::InvalidInput(
                    "JSON parts must belong to the same Discord server channel".into(),
                ));
            }
        }
        if sources
            .iter()
            .any(|(page, _)| !page.messages_match_channel())
        {
            return Err(DaemonError::InvalidInput(
                "Discord messages must belong to the selected server channel".into(),
            ));
        }
        let mut saved = load_channel(&rt.vault, &guild_id, &channel_id)?.unwrap_or_default();
        if !saved.kind.is_empty() && saved.kind != source.channel.kind {
            return Err(DaemonError::Conflict(
                "saved channel type differs from export".into(),
            ));
        }
        if saved.kind.is_empty() || source.source_format.is_channel_json() {
            merge_channel_metadata(&mut saved, &sources)?;
        }
        saved.kind.clone_from(&source.channel.kind);
        let parts = sources
            .into_iter()
            .map(|(source, digest)| (source.source_format, source.messages, digest));
        let summary = import_discord_messages(rt, &mut saved, (&guild_id, &channel_id), parts)?;
        Ok(committed_import_response(
            self,
            &guild_id,
            &channel_id,
            channel_view(&guild_id, &channel_id, &saved),
            summary,
            req.include_change_id,
        ))
    }

    pub(crate) async fn append_discrub_archive(
        &self,
        guild_id: &str,
        channel_id: &str,
        req: AppendDiscrubRequest,
    ) -> Result<Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if !req.authorized_to_retain {
            return Err(DaemonError::ConsentRequired);
        }
        validate_channel_ids(guild_id, channel_id)?;
        if req.messages.len() > DISCORD_ARCHIVE_MAX_MESSAGES {
            return Err(DaemonError::PayloadTooLarge);
        }
        if req.messages.is_empty()
            || req
                .messages
                .iter()
                .any(|message| !message.belongs_to(guild_id, channel_id, true))
        {
            return Err(DaemonError::InvalidInput(
                "Discrub messages must belong to the selected server channel".into(),
            ));
        }
        let transcript = zeroize::Zeroizing::new(serde_json::to_vec(&req.messages)?);
        if transcript.len() > DISCORD_ARCHIVE_MAX_SOURCE_BYTES {
            return Err(DaemonError::PayloadTooLarge);
        }
        let mut saved = load_channel(&rt.vault, guild_id, channel_id)?
            .filter(|saved| allowed_kind(&saved.kind))
            .ok_or_else(|| DaemonError::NotFound("saved Discord server channel".into()))?;
        let summary = import_discord_messages(
            rt,
            &mut saved,
            (guild_id, channel_id),
            [(
                ArchiveSource::DiscrubJson,
                req.messages,
                blake3::hash(&transcript),
            )],
        )?;
        Ok(committed_import_response(
            self,
            guild_id,
            channel_id,
            json!({}),
            summary,
            req.include_change_id,
        ))
    }

    pub(crate) async fn open_discord_archive(
        &self,
        guild_id: &str,
        channel_id: &str,
    ) -> Result<Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        validate_channel_ids(guild_id, channel_id)?;
        let saved = load_channel(&rt.vault, guild_id, channel_id)?
            .ok_or_else(|| DaemonError::NotFound("saved Discord channel".into()))?;
        Ok(channel_view(guild_id, channel_id, &saved))
    }

    pub(crate) async fn open_discord_message(
        &self,
        req: OpenDiscordMessageRequest,
    ) -> Result<Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let SearchChannel {
            guild_id,
            channel_id,
        } = req.target.channel;
        validate_channel_ids(&guild_id, &channel_id)?;
        let id = source_id(&req.target.message_id)
            .ok_or_else(|| DaemonError::InvalidInput("invalid Discord message ID".into()))?;
        let context = req.context.unwrap_or_default();
        if context > MAX_MESSAGE_CONTEXT {
            return Err(DaemonError::InvalidInput(
                "Discord message context exceeds the limit".into(),
            ));
        }
        if req
            .observation_id
            .as_ref()
            .is_some_and(|key| key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(DaemonError::InvalidInput(
                "invalid Discord observation ID".into(),
            ));
        }
        let saved = load_channel(&rt.vault, &guild_id, &channel_id)?
            .ok_or_else(|| DaemonError::NotFound("saved Discord channel".into()))?;
        let unavailable = || DaemonError::NotFound("saved Discord message or observation".into());
        let versions = saved.messages.get(&id).ok_or_else(unavailable)?;
        let entry = display_message(&saved, id, versions, true).ok_or_else(unavailable)?;
        let previous_index = if let Some(key) = req.observation_id.as_deref() {
            let index = versions
                .iter()
                .position(|version| version.observation_id().eq_ignore_ascii_case(key))
                .ok_or_else(unavailable)?;
            (index < entry.previous_versions.len()).then_some(index)
        } else {
            None
        };
        use std::ops::Bound::{Excluded, Unbounded};
        let mut entries: Vec<_> = saved
            .messages
            .range(..id)
            .rev()
            .filter_map(|(id, versions)| display_message(&saved, *id, versions, false))
            .take(context)
            .collect();
        entries.reverse();
        entries.push(entry);
        entries.extend(
            saved
                .messages
                .range((Excluded(id), Unbounded))
                .filter_map(|(id, versions)| display_message(&saved, *id, versions, false))
                .take(context),
        );
        let mut view = archive_view(&guild_id, &channel_id, &saved, entries);
        view["focused_message"] = json!({
            "message_id": id.to_string(),
            "observation_id": req.observation_id,
            "channel_message_count": saved.messages.len(),
            "matched_previous_index": previous_index,
            "context_limit": MAX_MESSAGE_CONTEXT,
        });
        if context > 0 {
            view["focused_message"]["context"] = json!(context);
        }
        Ok(view)
    }

    pub(crate) async fn erase_discord_message(
        &self,
        guild_id: &str,
        channel_id: &str,
        message_id: &str,
        request: EraseDiscordMessageRequest,
    ) -> Result<Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if !request.authorized_to_erase {
            return Err(DaemonError::ConsentRequired);
        }
        validate_channel_ids(guild_id, channel_id)?;
        let id = source_id(message_id)
            .ok_or_else(|| DaemonError::InvalidInput("invalid Discord message ID".into()))?;
        let marker = discord_message_erasure_marker(guild_id, channel_id, id);
        let mut saved = load_channel(&rt.vault, guild_id, channel_id)?.unwrap_or_default();
        if saved.messages.remove(&id).is_none() {
            if rt
                .vault
                .discord_archive_erasure_markers(guild_id, channel_id)?
                .contains(marker.as_slice())
            {
                return Ok(json!({ "erased": true }));
            }
            return Err(DaemonError::NotFound("saved Discord message".into()));
        }
        saved.removals.remove(&id);
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&saved)?);
        if !rt
            .vault
            .erase_discord_archive_message(guild_id, channel_id, &marker, &bytes)?
        {
            return Err(DaemonError::Conflict(
                "saved Discord archive changed".into(),
            ));
        }
        rt.discord_archives_changed.send_replace(());
        self.emit_event(
            "discord_archive_message_erased",
            json!({
                "guild_id": guild_id, "channel_id": channel_id, "message_id": message_id,
            }),
        );
        Ok(json!({ "erased": true }))
    }

    pub(crate) async fn delete_discord_archive(
        &self,
        guild_id: &str,
        channel_id: &str,
    ) -> Result<Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        validate_channel_ids(guild_id, channel_id)?;
        let deleted = rt.vault.delete_discord_archive(guild_id, channel_id)?;
        if deleted {
            rt.discord_archives_changed.send_replace(());
            self.emit_event(
                "discord_archive_removed",
                json!({ "guild_id": guild_id, "channel_id": channel_id }),
            );
        }
        Ok(json!({ "deleted": deleted }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;
    use tokio::{sync::oneshot, task::JoinHandle, time::timeout};

    use crate::types::CreateAccountRequest;
    use crate::{DaemonConfig, DaemonHandle};

    #[tokio::test]
    async fn discord_resume_revalidates_selection_after_restart_and_never_publishes_partial_rows() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = DaemonHandle::spawn(DaemonConfig::new(dir.path()))
            .await
            .unwrap();
        let passphrase = "resume-discord-fixture";
        daemon
            .core
            .create_account(CreateAccountRequest {
                alias: "Archive owner".into(),
                passphrase: passphrase.into(),
                home_domain: None,
            })
            .await
            .unwrap();
        let raw = json!({
            "guild": {"id":"10"}, "channel":{"id":"20", "type":"GuildTextChat"},
            "messages": (1..=CHECKPOINT_ROWS + 1).map(|i| json!({
                "id": i.to_string(), "timestamp": "2026-11-26", "content": "Selected"
            })).collect::<Vec<_>>()
        })
        .to_string();
        let digest = blake3::hash(raw.as_bytes());
        {
            let guard = daemon.core.unlocked.lock().await;
            let rt = guard.as_ref().unwrap();
            let source: SourceExport = serde_json::from_str(&raw).unwrap();
            let mut saved = SavedChannel {
                kind: source.channel.kind,
                signer: rt.descriptor.to_wbg0_string().unwrap(),
                ..Default::default()
            };
            let mut import =
                ImportSession::start(rt, ("10", "20"), &saved.signer, [digest]).unwrap();
            for row in source.messages.into_iter().take(CHECKPOINT_ROWS) {
                let (id, contents) = row.normalize(source.source_format).unwrap();
                import
                    .observe(&mut saved, id, contents, &digest.to_hex())
                    .unwrap();
            }
            assert!(import.checkpointed);
            assert!(rt.vault.list_discord_archives().unwrap().is_empty());
            let now = unix_ms();
            let (_, proofs) = rt
                .vault
                .discord_import_progress(&import.selection, now)
                .unwrap()
                .unwrap();
            assert_eq!(proofs.len(), (CHECKPOINT_ROWS + 1) * PROOF_BYTES);
            assert!(!proofs.windows(8).any(|part| part == b"Selected"));
            let mut damaged = proofs.clone();
            damaged[32] ^= 1;
            rt.vault
                .checkpoint_discord_import(&import.selection, import.observed_at_ms, &damaged)
                .unwrap();
            let rejected = ImportSession::start(rt, ("10", "20"), &saved.signer, [digest]).unwrap();
            assert!(rejected.proofs.is_empty());
            rt.vault
                .checkpoint_discord_import(&import.selection, import.observed_at_ms, &proofs)
                .unwrap();
            assert!(
                rt.vault
                    .discord_import_progress(&[0; 32], now)
                    .unwrap()
                    .is_none()
            );
            assert!(
                rt.vault
                    .discord_import_progress(&import.selection, now)
                    .unwrap()
                    .is_none()
            );
            // Simulate the durable boundary of a crash with no normal Drop cleanup.
            rt.vault
                .checkpoint_discord_import(&import.selection, import.observed_at_ms, &proofs)
                .unwrap();
            import.checkpointed = false;
        }
        daemon.shutdown().await;
        let daemon = DaemonHandle::spawn(DaemonConfig::new(dir.path()))
            .await
            .unwrap();
        daemon
            .core
            .unlock_account(crate::types::PassphraseRequest {
                passphrase: passphrase.into(),
            })
            .await
            .unwrap();
        let save = |authorized_to_retain| SaveDiscordArchiveRequest {
            source_json: Some(raw.clone()),
            source_parts: vec![],
            snapshot: None,
            authorized_to_retain,
            include_change_id: true,
        };
        let mut events = daemon.core.subscribe_events();
        let mut changes = || {
            std::iter::from_fn(|| events.try_recv().ok())
                .filter(|event| event.event == "discord_archive_changed")
                .map(|event| event.data)
                .collect::<Vec<_>>()
        };
        assert!(matches!(
            daemon.core.save_discord_archive(save(false)).await,
            Err(DaemonError::ConsentRequired)
        ));
        assert!(changes().is_empty());
        let result = daemon.core.save_discord_archive(save(true)).await.unwrap();
        let first_id = result["change_id"].as_u64().unwrap();
        assert!(first_id > 0);
        assert_eq!(
            changes(),
            [json!({"guild_id":"10", "channel_id":"20", "change_id":first_id})]
        );
        assert_eq!(
            result["import_summary"]["resumed_observations"],
            CHECKPOINT_ROWS
        );
        assert_eq!(
            result["import_summary"]["new_messages"],
            CHECKPOINT_ROWS + 1
        );
        let mut legacy = save(true);
        legacy.include_change_id = false;
        let repeat = daemon.core.save_discord_archive(legacy).await.unwrap();
        assert!(repeat.get("change_id").is_none());
        let repeated = changes();
        assert_eq!(repeated.len(), 1);
        let repeat_id = repeated[0]["change_id"].as_u64().unwrap();
        assert!(repeat_id > first_id);
        assert!(repeat["import_summary"]["resumed_observations"].is_null());
        assert_eq!(
            repeat["import_summary"]["unchanged_messages"],
            CHECKPOINT_ROWS + 1
        );

        let mut removal = save(true);
        removal.source_json = Some(
            json!({
                "guild": {"id":"10"}, "channel":{"id":"20", "type":"GuildTextChat"},
                "messages":[{"id":"1", "timestamp":"2026-11-26", "content":"Selected",
                             "wobbegongSourceRemoved":true}]
            })
            .to_string(),
        );
        let updated = daemon.core.save_discord_archive(removal).await.unwrap();
        let removed_id = updated["change_id"].as_u64().unwrap();
        assert!(removed_id > repeat_id);
        assert_eq!(
            changes(),
            [json!({"guild_id":"10", "channel_id":"20", "change_id":removed_id})]
        );
        let current = daemon
            .core
            .open_discord_message(
                serde_json::from_value(json!({
                    "guild_id":"10", "channel_id":"20", "message_id":"1", "context":0
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(current["entries"][0]["id"], "1");
        assert_eq!(current["entries"][0]["source_removed"], true);
        daemon.shutdown().await;
    }

    async fn hold_archive_search(
        core: &Arc<DaemonCore>,
    ) -> (mpsc::Sender<()>, JoinHandle<Result<Value>>) {
        let (started, wait_for_start) = oneshot::channel();
        let (release, wait_for_release) = mpsc::channel();
        let core = Arc::clone(core);
        let search = tokio::spawn(async move {
            core.run_archive_search(move |_, _| {
                started.send(()).map_err(|_| DaemonError::Io)?;
                wait_for_release
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_| DaemonError::Io)?;
                Ok(json!({"hits": ["result from the earlier archive"]}))
            })
            .await
        });
        timeout(Duration::from_secs(2), wait_for_start)
            .await
            .unwrap()
            .unwrap();
        (release, search)
    }

    #[tokio::test]
    async fn pending_archive_search_cannot_delay_lock_or_return_removed_content() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = DaemonHandle::spawn(DaemonConfig::new(dir.path()))
            .await
            .unwrap();
        let core = &daemon.core;
        core.create_account(CreateAccountRequest {
            alias: "Archive search fixture".into(),
            passphrase: "archive-search-session".into(),
            home_domain: None,
        })
        .await
        .unwrap();
        {
            let guard = core.unlocked.lock().await;
            guard
                .as_ref()
                .unwrap()
                .vault
                .put_discord_archive("10", "20", "Fixture channel", b"{}")
                .unwrap();
        }
        let (release, search) = hold_archive_search(core).await;
        let removed = timeout(
            Duration::from_secs(2),
            core.delete_discord_archive("10", "20"),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(removed, json!({"deleted": true}));
        release.send(()).unwrap();
        assert!(matches!(
            search.await.unwrap(),
            Err(DaemonError::Conflict(_))
        ));

        let (release, search) = hold_archive_search(core).await;
        timeout(Duration::from_secs(2), core.lock_account())
            .await
            .unwrap();
        assert!(matches!(
            timeout(Duration::from_secs(2), search)
                .await
                .unwrap()
                .unwrap(),
            Err(DaemonError::VaultLocked)
        ));
        release.send(()).unwrap();
        let _completed = timeout(
            Duration::from_secs(2),
            Arc::clone(&core.history_search_slot).acquire_owned(),
        )
        .await
        .unwrap()
        .unwrap();
        daemon.shutdown().await;
    }
}
