//! Message-authorized, range-based playback of encrypted video attachments.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Weak};
use std::time::Duration;

use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout_at};
use wbg_crypto::{
    AttachmentCapability, BlobCid, MEDIA_CHUNK_BYTES, MediaKey, SUITE_TAG, decrypt_media_chunk,
};
use wbg_overlay::{AppCall, AppReply, ReplicaAvailability, RouteHop};
use wbg_vault::blockstore::OfflineAttachmentReservation;
use wbg_vault::{MessageRecord, MessageScopeKind, VaultDb, VaultError};
use zeroize::Zeroizing;

use crate::error::{DaemonError, Result};
use crate::media_repair::{dm_attachment, validate_replica_extent};
use crate::replicas::TAG_BYTES;
use crate::service::{DaemonCore, UnlockedRuntime, media_replica_handle, parse_wbg0_or_hex_32};
use crate::types::{AttachmentRef, MediaCacheFailure};

const CACHE_BYTES: usize = 8 * 1024 * 1024;
const RELAY_PROBE_CONCURRENCY: usize = 4;
const RELAY_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

type CacheKey = ([u8; 32], u32);

#[derive(Default)]
pub(crate) struct MediaChunkCache {
    chunks: VecDeque<(CacheKey, Vec<u8>)>,
    video_reads: BTreeMap<CacheKey, Weak<Mutex<()>>>,
    bytes: usize,
    retention: Option<VideoRetention>,
}

impl MediaChunkCache {
    fn video_read_gate(&mut self, key: CacheKey) -> Arc<Mutex<()>> {
        self.video_reads.retain(|_, gate| gate.strong_count() != 0);
        if let Some(gate) = self.video_reads.get(&key).and_then(Weak::upgrade) {
            return gate;
        }
        let gate = Arc::new(Mutex::new(()));
        self.video_reads.insert(key, Arc::downgrade(&gate));
        gate
    }

    pub(crate) fn get(&mut self, handle: [u8; 32], index: u32) -> Option<Vec<u8>> {
        if let Some(retention) = &self.retention
            && retention.handle == handle
            && let Some(Some(bytes)) = retention.chunks.get(index as usize)
        {
            return Some(bytes.clone());
        }
        let index_in_cache = self
            .chunks
            .iter()
            .position(|(key, _)| *key == (handle, index))?;
        let cached = self.chunks.remove(index_in_cache)?;
        let bytes = cached.1.clone();
        self.chunks.push_back(cached);
        Some(bytes)
    }

    fn insert(&mut self, key: CacheKey, bytes: Vec<u8>) {
        if let Some(index) = self.chunks.iter().position(|(stored, _)| *stored == key)
            && let Some(cached) = self.chunks.remove(index)
        {
            self.chunks.push_back(cached);
            return;
        }
        while self.bytes + bytes.len() > CACHE_BYTES {
            let Some((_, removed)) = self.chunks.pop_front() else {
                return;
            };
            self.bytes -= removed.len();
        }
        self.bytes += bytes.len();
        self.chunks.push_back((key, bytes));
    }

    pub(crate) fn remember_complete(&mut self, handle: [u8; 32], chunks: &[Vec<u8>]) {
        if chunks.iter().map(Vec::len).sum::<usize>() <= CACHE_BYTES {
            for (index, bytes) in (0..).zip(chunks) {
                self.insert((handle, index), bytes.clone());
            }
        }
    }

    pub(crate) fn cancel_video_retention(&mut self, cid: &[u8; 32]) {
        if self.retention.as_ref().is_some_and(|save| &save.cid == cid) {
            self.retention = None;
        }
    }

    pub(crate) fn cancel_video_for_message(&mut self, message_id: &str) {
        if self
            .retention
            .as_ref()
            .is_some_and(|save| save.message_id == message_id)
        {
            self.retention = None;
        }
    }
}

/// One opt-in save per unlocked vault. Only authenticated ciphertext is kept
/// here, up to the existing replica size limit, until the complete file is saved.
struct VideoRetention {
    message_id: String,
    attachment_index: usize,
    handle: [u8; 32],
    cid: [u8; 32],
    plaintext_digest: Option<[u8; 32]>,
    chunks: Vec<Option<Vec<u8>>>,
    remaining: usize,
    // Dropped with the save on cancellation, replacement or vault lock.
    reservation: Option<OfflineAttachmentReservation>,
    attempt: Arc<()>,
    failure: Option<MediaCacheFailure>,
}

impl VideoRetention {
    fn new(video: &VideoPlayback, plaintext_digest: Option<[u8; 32]>) -> Self {
        let total = video.cap.chunk_count as usize;
        Self {
            message_id: video.message_id.clone(),
            attachment_index: video.attachment_index,
            handle: video.handle,
            cid: *video.cap.blob_cid.as_bytes(),
            plaintext_digest,
            chunks: vec![None; total],
            remaining: total,
            reservation: None,
            attempt: Arc::new(()),
            failure: None,
        }
    }

    fn matches(&self, video: &VideoPlayback) -> bool {
        self.message_id == video.message_id
            && self.attachment_index == video.attachment_index
            && self.handle == video.handle
    }

    fn record(&mut self, index: u32, bytes: &[u8]) {
        if let Some(slot @ None) = self.chunks.get_mut(index as usize) {
            *slot = Some(bytes.to_vec());
            self.remaining -= 1;
        }
    }
}

pub(crate) struct VideoPlayback {
    message_id: String,
    attachment_index: usize,
    vault: Weak<VaultDb>,
    cap: AttachmentCapability,
    handle: [u8; 32],
    pub(crate) content_type: &'static str,
}

#[derive(Serialize)]
pub(crate) struct VideoCopyStatus {
    saved_chunks: usize,
    available_chunks: usize,
    total_chunks: u32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    saving_while_playing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    save_failure: Option<MediaCacheFailure>,
}

#[derive(Deserialize)]
pub(crate) struct VideoRetentionRequest {
    pub enabled: bool,
}

#[derive(PartialEq, Eq)]
pub(crate) enum VideoSaveAction {
    Start,
    StartIfIdle,
    Retry,
    Cancel,
}

#[derive(Deserialize)]
pub(crate) struct RelayProbeRequest {
    #[serde(default)]
    include_details: bool,
    #[serde(default)]
    include_separation: bool,
}

impl RelayProbeRequest {
    // Older browsers also read copy goals from Contacts. Returning a raw
    // count alone could incorrectly show that a separation goal was met.
    fn require_separation_support(&self) -> Result<()> {
        if !self.include_separation {
            return Err(DaemonError::Conflict(
                "This DM requires a copy check that compares hosts and storage groups. Refresh or update your client.".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Default, Serialize)]
pub(crate) struct MediaRelayStatus {
    complete: usize,
    partial: usize,
    expired: usize,
    missing: usize,
    unchecked: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    earliest_relay_expiry_ms: Option<u64>,
    /// Local monitoring preference. Never sent with the relay probe.
    #[serde(skip_serializing_if = "Option::is_none")]
    copy_goal: Option<u8>,
    /// DM-only distinct host/group tally at this local placement revision.
    /// Keep the raw complete count for compatibility, but never attach a
    /// separation goal to that count in clients that only know copy_goal.
    #[serde(skip_serializing_if = "Option::is_none")]
    separated_complete: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    separated_copy_goal: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    placement_revision: Option<u64>,
    /// Encrypted size of one full copy, independent of the number reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    ciphertext_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relays: Option<Vec<RelayProbeReport>>,
}

#[derive(Serialize)]
struct RelayProbeReport {
    relay_spec: String,
    status: &'static str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    draining: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_ms: Option<u64>,
}

pub(crate) struct RelayObservation {
    pub(crate) index: usize,
    pub(crate) availability: ReplicaAvailability,
    pub(crate) present: Vec<u8>,
    pub(crate) expires_at_ms: Option<u64>,
    pub(crate) draining: bool,
}

impl VideoPlayback {
    pub(crate) fn len(&self) -> u64 {
        self.cap.total_bytes
    }

    fn check_access(&self, rt: &UnlockedRuntime) -> Result<()> {
        if !self.vault.ptr_eq(&Arc::downgrade(&rt.vault)) {
            return Err(DaemonError::VaultLocked);
        }
        // A range may be waiting to write when an edit replaces an
        // attachment at the same message and index.
        let current = message_attachment(rt, &self.message_id, self.attachment_index)?;
        let key = Zeroizing::new(parse_wbg0_or_hex_32(&current.media_key)?);
        let cid = parse_wbg0_or_hex_32(&current.blob_cid)?;
        if current.total_bytes != self.cap.total_bytes
            || current.chunk_count != self.cap.chunk_count
            || current.mime != self.content_type
            || media_replica_handle(&cid, &MediaKey::from_bytes(*key)) != self.handle
        {
            return Err(DaemonError::NotFound("video attachment changed".into()));
        }
        Ok(())
    }

    fn authenticate(&self, index: u32, ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        decrypt_media_chunk(&self.cap, index, ciphertext)
            .ok()
            .map(Zeroizing::new)
    }
}

fn attachment_message(rt: &UnlockedRuntime, id: &str) -> Result<MessageRecord> {
    let msg = rt
        .vault
        .get_message(id)?
        .filter(|message| !message.deleted)
        .ok_or_else(|| DaemonError::NotFound("attachment message".into()))?;
    if msg.scope_kind == MessageScopeKind::Channel {
        let channel = rt
            .vault
            .get_channel(&msg.scope_id)?
            .ok_or_else(|| DaemonError::NotFound("attachment channel".into()))?;
        let space = rt
            .vault
            .get_space(&channel.space_id)?
            .ok_or_else(|| DaemonError::NotFound("attachment space".into()))?;
        DaemonCore::ensure_active_space_member(&space, &rt.account_id_str)?;
    }
    Ok(msg)
}

fn message_attachment(
    rt: &UnlockedRuntime,
    message_id: &str,
    index: usize,
) -> Result<AttachmentRef> {
    let message = attachment_message(rt, message_id)?;
    attachment_at(&message, index)
}

fn attachment_at(message: &MessageRecord, index: usize) -> Result<AttachmentRef> {
    let attachments: Vec<AttachmentRef> =
        serde_json::from_str(&message.attachments_json).unwrap_or_default();
    attachments
        .into_iter()
        .nth(index)
        .ok_or_else(|| DaemonError::NotFound("message attachment".into()))
}

// Check the exact DM grant before a probe and again after network I/O.
// A removed contact or a due timer cannot authorize this lookup merely
// because another conversation still has a copy of the same file.
fn relay_probe_source(
    rt: &UnlockedRuntime,
    message_id: &str,
    index: usize,
) -> Result<(Option<String>, AttachmentRef)> {
    if !message_id.starts_with("dm-") {
        let message = attachment_message(rt, message_id)?;
        if message.scope_kind == MessageScopeKind::Channel {
            return Ok((None, attachment_at(&message, index)?));
        }
    }
    let (contact, attachment) = dm_attachment(rt, message_id, index)?;
    if rt.vault.dm_removed(&contact)? {
        return Err(DaemonError::NotFound("DM attachment".into()));
    }
    Ok((Some(contact), attachment))
}

pub(crate) fn playable_video_type(attachment: &AttachmentRef) -> Result<&'static str> {
    let content_type = match attachment.mime.as_str() {
        "video/webm" => "video/webm",
        "video/mp4" => "video/mp4",
        "video/ogg" => "video/ogg",
        "video/quicktime" => "video/quicktime",
        "video/x-m4v" => "video/x-m4v",
        "video/matroska" => "video/matroska",
        "video/x-matroska" => "video/x-matroska",
        _ => {
            return Err(DaemonError::InvalidInput(
                "unsupported video container".into(),
            ));
        }
    };
    if attachment.total_bytes == 0
        || attachment.chunk_count > 4096
        || u64::from(attachment.chunk_count)
            != attachment.total_bytes.div_ceil(MEDIA_CHUNK_BYTES as u64)
    {
        return Err(DaemonError::InvalidInput(
            "invalid video attachment size".into(),
        ));
    }
    Ok(content_type)
}

/// A sender's pairing is only a display hint. Both files must be independent,
/// playable uploads in this message. Never resolve a label against a vault,
/// provider or relay, and never substitute a file during a range request.
pub(crate) fn validate_video_choices(
    scope: MessageScopeKind,
    attachments: &[AttachmentRef],
) -> Result<()> {
    if !attachments
        .iter()
        .any(|file| file.smaller_video_for.is_some())
    {
        return Ok(());
    }
    let invalid = || {
        DaemonError::InvalidInput(
            "Pair a smaller uploaded video with one larger original in the same DM message.".into(),
        )
    };
    if scope != MessageScopeKind::Dm {
        return Err(invalid());
    }

    // Count aliases of the same ciphertext together. Unrelated duplicate
    // files remain legal, but an ambiguous slot cannot be part of a pair.
    let mut slots = BTreeMap::new();
    for file in attachments {
        let cid = parse_wbg0_or_hex_32(&file.blob_cid).map_err(|_| invalid())?;
        slots
            .entry(cid)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(file));
    }
    // Taking each slot once rules out fan-out, chains and cycles.
    let mut take = |id: &str| {
        let cid = parse_wbg0_or_hex_32(id).map_err(|_| invalid())?;
        let file = slots.remove(&cid).flatten().ok_or_else(invalid)?;
        if file.blob_cid != id || file.commons_source.is_some() {
            return Err(invalid());
        }
        playable_video_type(file)?;
        let key = Zeroizing::new(parse_wbg0_or_hex_32(&file.media_key).map_err(|_| invalid())?);
        Ok((file.total_bytes, key))
    };
    for file in attachments {
        if let Some(id) = &file.smaller_video_for {
            let (small_bytes, small_key) = take(&file.blob_cid)?;
            let (original_bytes, original_key) = take(id)?;
            if small_bytes >= original_bytes || *small_key == *original_key {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

/// Unsupported peer hints must not hide a message or change its attachments.
pub(crate) fn sanitize_video_choices(scope: MessageScopeKind, attachments: &mut [AttachmentRef]) {
    if validate_video_choices(scope, attachments).is_err() {
        for file in attachments {
            file.smaller_video_for = None;
        }
    }
}

impl DaemonCore {
    // The native picker names a message and a slot, never a filesystem path
    // or a raw capability. A surviving grant elsewhere cannot replace it.
    pub(crate) async fn image_export_source(
        &self,
        message_id: &str,
        index: usize,
    ) -> Result<AttachmentRef> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if message_id.starts_with("dm-") {
            let (contact, attachment) = dm_attachment(rt, message_id, index)?;
            if rt.vault.dm_removed(&contact)? {
                return Err(DaemonError::NotFound("image attachment".into()));
            }
            return Ok(attachment);
        }
        let message = attachment_message(rt, message_id)?;
        if message.scope_kind != MessageScopeKind::Channel {
            return Err(DaemonError::NotFound("image attachment".into()));
        }
        attachment_at(&message, index)
    }

    pub(crate) async fn check_video_access(&self, video: &VideoPlayback) -> Result<()> {
        let guard = self.unlocked.lock().await;
        video.check_access(guard.as_ref().ok_or(DaemonError::VaultLocked)?)
    }

    pub(crate) async fn prepare_video(
        &self,
        message_id: &str,
        index: usize,
    ) -> Result<VideoPlayback> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let att = message_attachment(rt, message_id, index)?;
        let content_type = playable_video_type(&att)?;
        let cid = parse_wbg0_or_hex_32(&att.blob_cid)?;
        let key = Zeroizing::new(parse_wbg0_or_hex_32(&att.media_key)?);
        let media_key = MediaKey::from_bytes(*key);
        let handle = media_replica_handle(&cid, &media_key);
        Ok(VideoPlayback {
            message_id: message_id.into(),
            attachment_index: index,
            vault: Arc::downgrade(&rt.vault),
            handle,
            content_type,
            cap: AttachmentCapability {
                suite: SUITE_TAG,
                blob_cid: BlobCid(cid),
                media_key,
                mime: content_type.into(),
                total_bytes: att.total_bytes,
                chunk_count: att.chunk_count,
                sha256_or_b3: [0; 32],
            },
        })
    }

    pub(crate) async fn read_video_chunk(
        &self,
        video: &VideoPlayback,
        index: u32,
        local_only: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if local_only {
            let guard = self.unlocked.lock().await;
            video.check_access(guard.as_ref().ok_or(DaemonError::VaultLocked)?)?;
            return self
                .blockstore
                .get_chunk(video.cap.blob_cid.as_bytes(), index)?
                .and_then(|ciphertext| video.authenticate(index, &ciphertext))
                .ok_or_else(|| DaemonError::NotFound("stored video part".into()));
        }
        let (gate, attempt) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard
                .as_mut()
                .filter(|rt| video.vault.ptr_eq(&Arc::downgrade(&rt.vault)))
                .ok_or(DaemonError::VaultLocked)?;
            let gate = rt.media_chunks.video_read_gate((video.handle, index));
            let attempt = rt
                .media_chunks
                .retention
                .as_ref()
                .filter(|save| save.matches(video) && save.reservation.is_some())
                .map(|save| Arc::clone(&save.attempt));
            (gate, attempt)
        };
        // Read the cache again once an overlapping fetch has had a chance to fill it.
        // The vault can lock while requests wait for this part.
        let _read = gate.lock().await;
        let result = self.read_video_part(video, index).await;
        if result.is_err()
            && let Some(attempt) = attempt
        {
            // A late failure must never release a new save of the same video.
            let mut guard = self.unlocked.lock().await;
            if let Some(save) = guard
                .as_mut()
                .and_then(|rt| rt.media_chunks.retention.as_mut())
                && Arc::ptr_eq(&attempt, &save.attempt)
            {
                save.reservation = None;
                save.attempt = Arc::new(());
            }
        }
        result
    }

    async fn read_video_part(
        &self,
        video: &VideoPlayback,
        index: u32,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let local = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            video.check_access(rt)?;
            let verified = |ciphertext: Vec<u8>| {
                video
                    .authenticate(index, &ciphertext)
                    .map(|plaintext| (ciphertext, plaintext))
            };
            match rt.media_chunks.get(video.handle, index).and_then(verified) {
                Some(part) => Some(part),
                None => self
                    .blockstore
                    .get_chunk(video.cap.blob_cid.as_bytes(), index)?
                    .and_then(verified),
            }
        };
        let from_relay = local.is_none();
        let (ciphertext, plaintext) = match local {
            Some(part) => part,
            None => {
                let relays = self.client_routers().await;
                self.fetch_authenticated_media_chunk(
                    &relays,
                    video.handle,
                    index,
                    &video.cap,
                    || self.check_video_access(video),
                )
                .await?
            }
        };
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        video.check_access(rt)?;
        if let Some(save) = &mut rt.media_chunks.retention
            && save.matches(video)
        {
            save.record(index, &ciphertext);
            if save.remaining == 0 && save.failure.is_none() {
                dm_attachment(rt, &video.message_id, video.attachment_index)?;
                self.finish_video_save(&mut rt.media_chunks, video);
            }
        }
        if from_relay {
            rt.media_chunks.insert((video.handle, index), ciphertext);
        }
        Ok(plaintext)
    }

    pub(crate) async fn video_copy_status(
        &self,
        message_id: &str,
        index: usize,
    ) -> Result<VideoCopyStatus> {
        let video = self.prepare_video(message_id, index).await?;
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        video.check_access(rt)?;
        self.video_status(&video, &rt.media_chunks)
    }

    pub(crate) async fn set_video_retention(
        &self,
        message_id: &str,
        index: usize,
        action: VideoSaveAction,
    ) -> Result<VideoCopyStatus> {
        let video = self.prepare_video(message_id, index).await?;
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        video.check_access(rt)?;
        let (_, attachment) = dm_attachment(rt, message_id, index)?;
        if action != VideoSaveAction::Cancel && Self::offline_save_pending(rt, video.handle)? {
            return Err(DaemonError::Conflict(
                "this video is already queued for offline saving".into(),
            ));
        }
        let cache = &mut rt.media_chunks;
        let current = cache
            .retention
            .as_ref()
            .is_some_and(|save| save.matches(&video));
        if action == VideoSaveAction::StartIfIdle {
            let status = self.video_status(&video, cache)?;
            if current || status.saved_chunks == status.total_chunks as usize {
                return Ok(status);
            }
            if cache.retention.is_some() {
                return Err(DaemonError::Conflict(
                    "another video save is in progress".into(),
                ));
            }
        }
        if action == VideoSaveAction::Retry && !current {
            return self.video_status(&video, cache);
        }
        if action != VideoSaveAction::Cancel {
            let ciphertext_bytes = validate_replica_extent(&attachment)?;
            if !current {
                let digest = attachment
                    .sha256_or_b3
                    .as_deref()
                    .filter(|digest| !digest.trim().is_empty())
                    .map(parse_wbg0_or_hex_32)
                    .transpose()?;
                let mut save = VideoRetention::new(&video, digest);
                for ((handle, part), ciphertext) in &cache.chunks {
                    if *handle == video.handle
                        && decrypt_media_chunk(&video.cap, *part, ciphertext)
                            .map(Zeroizing::new)
                            .is_ok()
                    {
                        save.record(*part, ciphertext);
                    }
                }
                cache.retention = Some(save);
            }
            // Replacing a save releases its quota before we claim the new
            // extent. A full store must still permit playback. Report a save
            // failure only once all verified chunks are ready to write.
            if let Some(save) = cache.retention.as_mut()
                && save.reservation.is_none()
            {
                save.reservation = self
                    .blockstore
                    .reserve_offline_attachment(save.cid, ciphertext_bytes)
                    .ok();
            }
            self.finish_video_save(cache, &video);
        } else if current {
            cache.retention = None;
        }
        self.video_status(&video, cache)
    }

    pub(crate) async fn retry_video_save(
        &self,
        message_id: &str,
        index: usize,
    ) -> Result<VideoCopyStatus> {
        self.set_video_retention(message_id, index, VideoSaveAction::Retry)
            .await
    }

    pub(crate) fn video_save_reserved(rt: &UnlockedRuntime, attachment: &AttachmentRef) -> bool {
        rt.media_chunks.retention.as_ref().is_some_and(|save| {
            save.reservation.is_some()
                && dm_attachment(rt, &save.message_id, save.attachment_index)
                    .is_ok_and(|(_, saved)| &saved == attachment)
        })
    }

    pub(crate) fn retain_verified_video_copy(
        &self,
        rt: &mut UnlockedRuntime,
        attachment: &AttachmentRef,
        handle: [u8; 32],
        complete: &mut Option<Vec<Vec<u8>>>,
        retry: bool,
        reservation: &mut Option<OfflineAttachmentReservation>,
    ) -> Option<std::result::Result<(), MediaCacheFailure>> {
        let pending = rt.media_chunks.retention.as_ref()?;
        if pending.handle != handle {
            return None;
        }
        // A full download validates the caller's attachment metadata. Match it to
        // the authorized message so the staged save uses the same extent and digest.
        let (_, saved) = dm_attachment(rt, &pending.message_id, pending.attachment_index).ok()?;
        if &saved != attachment {
            return None;
        }
        // A full download may have started before range retention. Consume
        // at most one hold and release the other before the quota recheck.
        let pending = rt.media_chunks.retention.as_mut()?;
        let held = pending.reservation.take().or(reservation.take());
        let Some(chunks) = complete.take() else {
            rt.media_chunks.retention = None;
            return Some(Ok(()));
        };
        let result = match pending.failure {
            Some(failure) if !retry => Err(failure),
            _ => self.write_verified_video_copy(&pending.cid, &chunks, held),
        };
        let cache = &mut rt.media_chunks;
        match result {
            Ok(()) => cache.retention = None,
            Err(failure) => {
                cache.remember_complete(handle, &chunks);
                let save = cache.retention.as_mut()?;
                save.chunks = chunks.into_iter().map(Some).collect();
                save.remaining = 0;
                save.failure = Some(failure);
            }
        }
        Some(result)
    }

    fn finish_video_save(&self, cache: &mut MediaChunkCache, video: &VideoPlayback) {
        let Some(save) = cache.retention.as_mut().filter(|save| save.remaining == 0) else {
            return;
        };
        // Every exit below consumes the hold, including digest failures.
        let reservation = save.reservation.take();
        let Some(chunks) = save
            .chunks
            .iter()
            .map(Option::as_deref)
            .collect::<Option<Vec<_>>>()
        else {
            return;
        };
        if let Some(expected) = save.plaintext_digest {
            let mut digest = blake3::Hasher::new();
            for (index, ciphertext) in (0..).zip(&chunks) {
                let Ok(plaintext) = decrypt_media_chunk(&video.cap, index, ciphertext) else {
                    save.failure = Some(MediaCacheFailure::Storage);
                    return;
                };
                digest.update(&Zeroizing::new(plaintext));
            }
            if digest.finalize().as_bytes() != &expected {
                save.failure = Some(MediaCacheFailure::Storage);
                return;
            }
        }
        match self.write_verified_video_copy(&save.cid, &chunks, reservation) {
            Ok(()) => cache.retention = None,
            Err(failure) => save.failure = Some(failure),
        }
    }

    fn write_verified_video_copy<B: AsRef<[u8]>>(
        &self,
        cid: &[u8; 32],
        chunks: &[B],
        reservation: Option<OfflineAttachmentReservation>,
    ) -> std::result::Result<(), MediaCacheFailure> {
        match reservation {
            Some(held) => self
                .blockstore
                .save_reserved_offline_attachment(chunks, held),
            // Space may have become available since playback started.
            None => self.blockstore.save_offline_attachment(cid, chunks),
        }
        .map_err(|error| match error {
            VaultError::QuotaExceeded => MediaCacheFailure::Quota,
            error if error.is_disk_full() => MediaCacheFailure::DiskFull,
            _ => MediaCacheFailure::Storage,
        })
    }

    fn video_status(
        &self,
        video: &VideoPlayback,
        cache: &MediaChunkCache,
    ) -> Result<VideoCopyStatus> {
        let total_chunks = video.cap.chunk_count;
        let saved = self
            .blockstore
            .blob_chunk_indexes(video.cap.blob_cid.as_bytes(), total_chunks)?;
        let mut available: BTreeSet<_> = saved.iter().copied().collect();
        available.extend(cache.chunks.iter().filter_map(|((handle, index), _)| {
            (*handle == video.handle && *index < total_chunks).then_some(*index)
        }));
        let retention = cache.retention.as_ref().filter(|save| save.matches(video));
        if let Some(save) = retention {
            available.extend(
                (0..total_chunks)
                    .zip(&save.chunks)
                    .filter_map(|(index, part)| part.is_some().then_some(index)),
            );
        }
        Ok(VideoCopyStatus {
            saved_chunks: saved.len(),
            available_chunks: available.len(),
            total_chunks,
            saving_while_playing: retention.is_some(),
            save_failure: retention.and_then(|save| save.failure),
        })
    }

    pub(crate) async fn check_attachment_relays(
        &self,
        message_id: &str,
        index: usize,
        request: RelayProbeRequest,
        video_only: bool,
    ) -> Result<MediaRelayStatus> {
        let (vault, handle, ciphertext_bytes) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let (contact, attachment) = relay_probe_source(rt, message_id, index)?;
            let ciphertext_bytes = if video_only {
                playable_video_type(&attachment)?;
                attachment.total_bytes + u64::from(attachment.chunk_count) * TAG_BYTES as u64
            } else {
                validate_replica_extent(&attachment)?
            };
            if let Some(id) = contact
                && rt.vault.relay_separation_enabled(&id)?
            {
                request.require_separation_support()?;
            }
            let cid = parse_wbg0_or_hex_32(&attachment.blob_cid)?;
            let key = Zeroizing::new(parse_wbg0_or_hex_32(&attachment.media_key)?);
            let handle = media_replica_handle(&cid, &MediaKey::from_bytes(*key));
            (Arc::downgrade(&rt.vault), handle, ciphertext_bytes)
        };
        self.probe_attachment_relays(message_id, index, &vault, handle, ciphertext_bytes, request)
            .await
    }

    async fn probe_attachment_relays(
        &self,
        message_id: &str,
        attachment_index: usize,
        vault: &Weak<VaultDb>,
        handle: [u8; 32],
        ciphertext_bytes: u64,
        request: RelayProbeRequest,
    ) -> Result<MediaRelayStatus> {
        // Different addresses of one router cannot add extra copies.
        let mut seen = BTreeSet::new();
        let mut relays = self.client_routers().await;
        relays.retain(|peer| seen.insert(peer.hop_pk));
        let mut status = MediaRelayStatus {
            unchecked: relays.len(),
            relays: request.include_details.then(|| {
                relays
                    .iter()
                    .map(|hop| RelayProbeReport {
                        relay_spec: hop.to_peer_spec(),
                        status: "unchecked",
                        expires_at_ms: None,
                        draining: false,
                    })
                    .collect()
            }),
            ..Default::default()
        };
        let reports = self
            .probe_relay_availability(relays.clone(), handle, ciphertext_bytes)
            .await;
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        if !vault.ptr_eq(&Arc::downgrade(&rt.vault)) {
            return Err(DaemonError::VaultLocked);
        }
        let (contact, current) = relay_probe_source(rt, message_id, attachment_index)?;
        let cid = parse_wbg0_or_hex_32(&current.blob_cid)?;
        let key = Zeroizing::new(parse_wbg0_or_hex_32(&current.media_key)?);
        if media_replica_handle(&cid, &MediaKey::from_bytes(*key)) != handle
            || current
                .total_bytes
                .checked_add(u64::from(current.chunk_count) * TAG_BYTES as u64)
                != Some(ciphertext_bytes)
        {
            return Err(DaemonError::NotFound("attachment changed".into()));
        }
        if let Some(id) = contact {
            let goal = rt.vault.relay_copy_goal(&id)?;
            let complete = reports
                .iter()
                .filter(|report| report.availability == ReplicaAvailability::Complete)
                .map(|report| &relays[report.index]);
            if let Some((count, revision)) = rt.separated_complete(&id, complete)? {
                // A paired browser may have enabled the rule during the probe.
                request.require_separation_support()?;
                status.separated_complete = Some(count);
                status.placement_revision = Some(revision);
                status.separated_copy_goal = goal;
            } else {
                status.copy_goal = goal;
            }
            status.ciphertext_bytes = request.include_details.then_some(ciphertext_bytes);
        }
        let count =
            u32::try_from(ciphertext_bytes.div_ceil((MEDIA_CHUNK_BYTES + TAG_BYTES) as u64))
                .map_err(|_| DaemonError::InvalidInput("invalid attachment size".into()))?;
        for RelayObservation {
            index,
            availability,
            present,
            expires_at_ms,
            draining,
        } in reports
        {
            // Only an existing user-requested probe can supply range hints.
            // They never enter the browser response or durable storage.
            rt.media_sources
                .observe(handle, relays[index].hop_pk, count, availability, present);
            status.unchecked -= 1;
            let (count, label) = match availability {
                ReplicaAvailability::Complete => (&mut status.complete, "complete"),
                ReplicaAvailability::Partial => (&mut status.partial, "partial"),
                ReplicaAvailability::Expired => (&mut status.expired, "expired"),
                ReplicaAvailability::Missing => (&mut status.missing, "missing"),
            };
            *count += 1;
            if let Some(expiry) = expires_at_ms {
                let previous = status.earliest_relay_expiry_ms;
                status.earliest_relay_expiry_ms =
                    Some(previous.map_or(expiry, |earlier| earlier.min(expiry)));
            }
            if let Some(relays) = status.relays.as_mut() {
                relays[index].status = label;
                relays[index].expires_at_ms = expires_at_ms;
                relays[index].draining = draining;
            }
        }
        if let Some(relays) = status.relays.as_mut() {
            relays.sort_unstable_by(|left, right| left.relay_spec.cmp(&right.relay_spec));
        }
        Ok(status)
    }

    pub(crate) async fn probe_relay_availability(
        &self,
        relays: Vec<RouteHop>,
        handle: [u8; 32],
        ciphertext_bytes: u64,
    ) -> Vec<RelayObservation> {
        let mut reports = Vec::with_capacity(relays.len());
        // Give another group or host a chance before the deadline, even
        // if the first operator's routers occupy several addresses.
        let probes = stream::iter(self.ordered_media_probes(relays).await.into_iter().map(
            |(index, hop)| async move {
                let reply = self
                    .overlay
                    .call_direct(
                        &hop,
                        AppCall::ReplicaProbe {
                            handle,
                            ciphertext_bytes,
                        },
                    )
                    .await;
                (index, reply)
            },
        ));
        let mut replies = probes.buffer_unordered(RELAY_PROBE_CONCURRENCY);
        let deadline = Instant::now() + RELAY_PROBE_TIMEOUT;
        while let Ok(Some((index, reply))) = timeout_at(deadline, replies.next()).await {
            if let Ok(AppReply::ReplicaProbeResult {
                availability,
                present,
                expires_at_ms,
                draining,
            }) = reply
            {
                // Display only representable dates on complete copies.
                // Remote clock claims never trigger retrieval or renewal.
                let expires_at_ms = expires_at_ms.filter(|date| {
                    availability == ReplicaAvailability::Complete
                        && crate::service::valid_relay_expiry(date)
                });
                reports.push(RelayObservation {
                    index,
                    availability,
                    present,
                    expires_at_ms,
                    // This is display-only. It grants no repair or download.
                    draining: draining && availability == ReplicaAvailability::Complete,
                });
            }
        }
        reports
    }
}

pub(crate) struct VideoRange {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) partial: bool,
}

impl VideoRange {
    pub(crate) fn parse(header: Option<&str>, size: u64) -> Option<Self> {
        let last = size.checked_sub(1)?;
        let Some(header) = header else {
            return Some(Self {
                start: 0,
                end: last,
                partial: false,
            });
        };
        let (start, end) = header.trim().strip_prefix("bytes=")?.split_once('-')?;
        let parse = |raw: &str| {
            if !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()) {
                raw.parse::<u64>().ok()
            } else {
                None
            }
        };
        let (start, end) = if start.is_empty() {
            let suffix = parse(end)?;
            if suffix == 0 {
                return None;
            }
            (size.saturating_sub(suffix), last)
        } else {
            (
                parse(start)?,
                if end.is_empty() {
                    last
                } else {
                    parse(end)?.min(last)
                },
            )
        };
        (start <= end).then_some(Self {
            start,
            end,
            partial: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saving_video_retains_parts_evicted_from_the_smaller_session_cache() {
        let chunk_count = u32::try_from(CACHE_BYTES / MEDIA_CHUNK_BYTES + 2).unwrap();
        let cid = [1; 32];
        let video = VideoPlayback {
            message_id: "video-fixture".into(),
            attachment_index: 0,
            vault: Weak::new(),
            cap: AttachmentCapability {
                suite: SUITE_TAG,
                blob_cid: BlobCid(cid),
                media_key: MediaKey::from_bytes([2; 32]),
                mime: "video/webm".into(),
                total_bytes: u64::from(chunk_count) * MEDIA_CHUNK_BYTES as u64,
                chunk_count,
                sha256_or_b3: [0; 32],
            },
            handle: [3; 32],
            content_type: "video/webm",
        };
        let mut retention = VideoRetention::new(&video, None);
        let mut cache = MediaChunkCache::default();
        let bytes = vec![4; MEDIA_CHUNK_BYTES + TAG_BYTES];
        for index in 0..(chunk_count - 1) {
            retention.record(index, &bytes);
            cache.insert((video.handle, index), bytes.clone());
        }
        assert_eq!(retention.remaining, 1);
        assert!(cache.get(video.handle, 0).is_none());
        cache.retention = Some(retention);
        assert_eq!(cache.get(video.handle, 0), Some(bytes));
        cache.cancel_video_retention(&cid);
        assert!(cache.get(video.handle, 0).is_none());
    }
}
