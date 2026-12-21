//! Local, unlocked-vault inventory of attachment copies and saved references.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use wbg_crypto::{MEDIA_CHUNK_BYTES, encode_wbg0_string};
use wbg_vault::vault::{AttachmentInventoryFilter, AttachmentInventoryRow};
use wbg_vault::{MessageScopeKind, VaultError};

use crate::commons_media::{MediaKind, saved_commons_page, saved_commons_source_matches};
use crate::error::{DaemonError, Result};
use crate::media_repair::{dm_attachment, validate_replica_extent};
use crate::replicas::TAG_BYTES;
use crate::service::{
    DaemonCore, UnlockedRuntime, is_saved_image_type, media_draft_release_token,
    parse_wbg0_or_hex_32, saved_media_handle,
};
use crate::types::{AttachmentRef, CommonsMediaSource};
use crate::video::playable_video_type;

const PAGE_SIZE: u32 = 24;
const LOCAL_COPY_SCAN_ROWS: u32 = PAGE_SIZE * 8;
const CLEANUP_BATCH_SIZE: usize = 128;
const ESTIMATE_REFERENCES: u32 = 4096;

#[cfg(target_os = "linux")]
struct BackupFile {
    cap: wbg_crypto::AttachmentCapability,
    digest: Option<[u8; 32]>,
}

/// The caller holds the stopped profile's exclusive lease for both readers.
#[cfg(target_os = "linux")]
pub(crate) fn verify_offline_media(
    dir: &std::path::Path,
    passphrase: &[u8],
    expected: Option<&wbg_crypto::AccountId>,
) -> Result<crate::config::OfflineMediaReport> {
    use wbg_vault::blockstore::OfflineBlockReader;

    // Keep the newest-reference order for the byte budget. Validate all
    // duplicate references before trusting a file, including a digest that
    // appears only on an older message. Never retain filenames or labels.
    let mut files = Vec::<BackupFile>::new();
    let mut by_cid = HashMap::<_, usize>::new();
    let mut report = crate::config::OfflineMediaReport::default();
    report.truncated = wbg_vault::VaultDb::verify_offline_profile(
        dir,
        passphrase,
        expected,
        crate::config::backup_identity_matches,
        Some(ESTIMATE_REFERENCES),
        |raw| {
            let invalid = || VaultError::InvalidInput("inconsistent DM attachment metadata".into());
            let att: AttachmentRef = serde_json::from_str(raw).map_err(|_| invalid())?;
            let mut cap = crate::media_repair::repair_capability(&att).map_err(|_| invalid())?;
            cap.mime = String::new();
            let digest = att
                .sha256_or_b3
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .map(parse_wbg0_or_hex_32)
                .transpose()
                .map_err(|_| invalid())?;
            report.references += 1;
            if let Some(&index) = by_cid.get(&cap.blob_cid) {
                let prior = &mut files[index];
                if !bool::from(
                    prior
                        .cap
                        .media_key
                        .as_bytes()
                        .ct_eq(cap.media_key.as_bytes()),
                ) || prior.cap.total_bytes != cap.total_bytes
                    || prior.cap.chunk_count != cap.chunk_count
                    || prior.digest.zip(digest).is_some_and(|(a, b)| a != b)
                {
                    return Err(invalid());
                }
                prior.digest = prior.digest.or(digest);
            } else {
                by_cid.insert(cap.blob_cid, files.len());
                files.push(BackupFile { cap, digest });
            }
            Ok(())
        },
    )?;
    if files.is_empty() {
        return Ok(report);
    }
    let reader = match OfflineBlockReader::open(&dir.join("blocks")) {
        Ok(reader) => reader,
        Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            report.absent = files.len() as u32;
            return Ok(report);
        }
        Err(VaultError::InvalidInput(reason)) if reason == "pending blockstore journal" => {
            return Err(DaemonError::InvalidInput(reason));
        }
        Err(_) => {
            return Err(DaemonError::InvalidInput(
                "invalid backup blockstore".into(),
            ));
        }
    };
    for file in files {
        verify_backup_file(&reader, &file, &mut report)?;
    }
    Ok(report)
}

#[cfg(target_os = "linux")]
fn verify_backup_file(
    reader: &wbg_vault::blockstore::OfflineBlockReader,
    file: &BackupFile,
    report: &mut crate::config::OfflineMediaReport,
) -> Result<()> {
    use wbg_vault::blockstore::OfflineCopyStatus;
    use zeroize::Zeroizing;

    const BUDGET: u64 = 256 * crate::config::BYTES_PER_MIB;
    let cap = &file.cap;
    // Geometry was validated by repair_capability. Do not start a file we
    // cannot finish. Charge actual bytes even if a malformed chunk is larger.
    let extent = cap.total_bytes + u64::from(cap.chunk_count) * TAG_BYTES as u64;
    if extent > BUDGET - report.checked_ciphertext_bytes {
        report.skipped += 1;
        return Ok(());
    }
    let mut ciphertext = blake3::Hasher::new();
    let mut plaintext = file.digest.map(|_| blake3::Hasher::new());
    let result = reader.visit_copy(cap.blob_cid.as_bytes(), cap.chunk_count, |index, chunk| {
        if chunk.len() as u64 > BUDGET - report.checked_ciphertext_bytes {
            // A file with the declared chunk lengths would have fit.
            return Err(VaultError::ChunkTooLarge);
        }
        report.checked_ciphertext_bytes += chunk.len() as u64;
        let part = Zeroizing::new(
            wbg_crypto::decrypt_media_chunk(cap, index, chunk)
                .map_err(|_| VaultError::Crypto("invalid backup chunk".into()))?,
        );
        ciphertext.update(chunk);
        if let Some(hash) = &mut plaintext {
            hash.update(&part);
        }
        Ok(())
    });
    match result {
        Ok(OfflineCopyStatus::Absent) => report.absent += 1,
        Ok(OfflineCopyStatus::Complete)
            if ciphertext.finalize().as_bytes() == cap.blob_cid.as_bytes()
                && plaintext.map(|hash| *hash.finalize().as_bytes()) == file.digest =>
        {
            report.verified += 1;
        }
        Ok(OfflineCopyStatus::Incomplete | OfflineCopyStatus::Complete)
        | Err(VaultError::ChunkTooLarge | VaultError::Crypto(_)) => report.damaged += 1,
        Err(_) => {
            return Err(DaemonError::InvalidInput(
                "invalid backup blockstore".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DmStorageEstimateRequest {
    copies: u8,
    reserve_percent: u8,
    #[serde(default)]
    use_saved_goals: bool,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
struct InventoryCursor {
    row_id: i64,
    index: u32,
}

#[derive(Deserialize)]
pub(crate) struct MediaInventoryRequest {
    after: Option<InventoryCursor>,
    filename: Option<String>,
    gif_filter: Option<PickerInventoryFilter>,
    video_filter: Option<PickerInventoryFilter>,
    image_filter: Option<PickerInventoryFilter>,
    commons_filter: Option<CommonsInventoryFilter>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DmMediaInventoryRequest {
    after: Option<InventoryCursor>,
    filename: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct DmMediaInventoryResponse {
    entries: Vec<DmAttachmentReference>,
    next: Option<InventoryCursor>,
}

#[derive(Serialize)]
struct DmAttachmentReference {
    #[serde(skip_serializing_if = "Option::is_none")]
    contact_id: Option<String>,
    message_id: String,
    attachment_index: u32,
    filename: String,
    mime: String,
    total_bytes: u64,
}

#[derive(Deserialize)]
struct PickerInventoryFilter {
    query: String,
    exclude_contact_id: Option<String>,
    current_contact_id: Option<String>,
    #[serde(default)]
    include_relay_candidates: bool,
    #[serde(default)]
    offline_only: bool,
}

#[derive(Deserialize)]
struct CommonsInventoryFilter {
    url: String,
    current_contact_id: Option<String>,
    exclude_contact_id: Option<String>,
    #[serde(default)]
    include_relay_candidates: bool,
}

#[derive(Serialize)]
pub(crate) struct MediaInventoryResponse {
    entries: Vec<LocalCopy>,
    next: Option<InventoryCursor>,
}

#[derive(Serialize)]
struct LocalCopy {
    message_id: String,
    attachment_index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    contact_id: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    uploaded_video: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    mime: Option<String>,
    blob_cid: String,
    filename: String,
    conversation: String,
    stored_bytes: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    damaged: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    can_verify_relay: bool,
    total_bytes: u64,
    from_current_dm: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    commons_source: Option<CommonsMediaSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alt_text: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct MediaCleanupRequest {
    preview_id: String,
    user_consented: bool,
}

#[derive(Serialize)]
pub(crate) struct MediaCleanupSummary {
    preview_id: String,
    copies: usize,
    ciphertext_bytes: u64,
}

#[derive(Deserialize)]
pub(crate) struct ReleaseMediaDraftRequest {
    blob_cid: String,
    draft_release_token: String,
}

impl DaemonCore {
    pub(crate) async fn release_media_draft(
        &self,
        request: ReleaseMediaDraftRequest,
    ) -> Result<bool> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        let cid = parse_wbg0_or_hex_32(&request.blob_cid)?;
        let token = parse_wbg0_or_hex_32(&request.draft_release_token)?;
        let expected = media_draft_release_token(&rt.media_draft_session, &cid);
        if !bool::from(expected.ct_eq(&token)) {
            return Err(DaemonError::Forbidden("invalid media draft release".into()));
        }
        let released = self
            .blockstore
            .release_attachment_draft(&cid, &rt.media_draft_session)?;
        rt.draft_audiences.remove(&cid);
        Ok(released)
    }

    pub(crate) async fn list_local_media(
        self: &Arc<Self>,
        request: MediaInventoryRequest,
    ) -> Result<MediaInventoryResponse> {
        let core = Arc::clone(self);
        tokio::task::spawn_blocking(move || core.read_local_media_page(request))
            .await
            .map_err(|_| DaemonError::Io)?
    }

    /// Plan from local attachment metadata only. Count the same encrypted
    /// payload once even when shared across DMs. When using saved goals,
    /// budget the largest count requested for each distinct payload.
    pub(crate) async fn estimate_dm_storage(
        self: &Arc<Self>,
        contact_id: Option<&str>,
        request: DmStorageEstimateRequest,
    ) -> Result<serde_json::Value> {
        let DmStorageEstimateRequest {
            copies,
            reserve_percent,
            use_saved_goals,
        } = request;
        if use_saved_goals && contact_id.is_some() {
            return Err(DaemonError::InvalidInput(
                "saved goals require the all-DM estimate".into(),
            ));
        }
        if !(1..=32).contains(&copies) || reserve_percent > 100 {
            return Err(DaemonError::InvalidInput(
                "Choose 1 to 32 copies and a reserve from 0 to 100 percent.".into(),
            ));
        }
        let core = Arc::clone(self);
        let contact_id = contact_id.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            let guard = core.unlocked.blocking_lock();
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let mut references = 0u32;
            let mut saved_goal_references = 0u32;
            let mut files = HashMap::new();
            let invalid = || VaultError::InvalidInput("inconsistent DM attachment metadata".into());
            let mut count = |raw: &str, goal: Option<u8>| {
                let att: AttachmentRef = serde_json::from_str(raw).map_err(|_| invalid())?;
                let handle = saved_media_handle(&att.blob_cid, &att.media_key).ok_or_else(invalid)?;
                let extent = validate_replica_extent(&att).map_err(|_| invalid())?;
                let copies = goal.unwrap_or(copies);
                let (plain, encrypted, requested) = files.entry(handle).or_insert((att.total_bytes, extent, copies));
                if *plain != att.total_bytes || *encrypted != extent {
                    return Err(invalid());
                }
                *requested = (*requested).max(copies);
                saved_goal_references += u32::from(goal.is_some());
                references += 1;
                Ok(())
            };
            let truncated = if use_saved_goals {
                rt.vault.visit_dm_attachment_goals(ESTIMATE_REFERENCES, count)?
            } else {
                rt.vault.visit_dm_attachments(contact_id.as_deref(), ESTIMATE_REFERENCES, |raw| count(raw, None))?
            };
            // Each validated copy is at most 64 MiB. Even 4,096 distinct
            // files at 32 copies plus 100% reserve fit exact JS integers.
            let plaintext_bytes: u64 = files.values().map(|pair| pair.0).sum();
            let ciphertext_bytes: u64 = files.values().map(|pair| pair.1).sum();
            let replica_bytes: u64 = files.values().map(|(_, size, n)| size * u64::from(*n)).sum();
            let reserve_bytes = (replica_bytes * u64::from(reserve_percent)).div_ceil(100);
            let mut result = serde_json::json!({
                "reserve_percent": reserve_percent,
                "references": references, "unique_files": files.len(), "truncated": truncated,
                "plaintext_bytes": plaintext_bytes, "encryption_bytes": ciphertext_bytes - plaintext_bytes,
                "ciphertext_bytes": ciphertext_bytes, "replica_bytes": replica_bytes,
                "reserve_bytes": reserve_bytes, "total_bytes": replica_bytes + reserve_bytes,
            });
            if use_saved_goals {
                let planned: u32 = files.values().map(|(_, _, n)| u32::from(*n)).sum();
                result["planned_copies"] = planned.into();
                result["saved_goal_references"] = saved_goal_references.into();
                result["fallback_copies"] = copies.into();
            } else {
                result["copies"] = copies.into();
            }
            Ok(result)
        })
        .await
        .map_err(|_| DaemonError::Io)?
    }

    pub(crate) async fn list_dm_media(
        self: &Arc<Self>,
        contact_id: Option<&str>,
        request: DmMediaInventoryRequest,
    ) -> Result<DmMediaInventoryResponse> {
        let core = Arc::clone(self);
        let contact_id = contact_id.map(str::to_owned);
        tokio::task::spawn_blocking(move || core.read_dm_media_page(contact_id.as_deref(), request))
            .await
            .map_err(|_| DaemonError::Io)?
    }

    fn read_dm_media_page(
        &self,
        contact_id: Option<&str>,
        request: DmMediaInventoryRequest,
    ) -> Result<DmMediaInventoryResponse> {
        let guard = self.unlocked.blocking_lock();
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if let Some(contact_id) = contact_id
            && rt.vault.get_contact(contact_id)?.is_none()
        {
            return Err(DaemonError::NotFound("DM contact".into()));
        }
        let query = filename_filter(request.filename.as_deref())?;
        if request.after.is_some_and(|cursor| cursor.row_id <= 0) {
            return Err(DaemonError::InvalidInput(
                "invalid attachment cursor".into(),
            ));
        }
        let mut rows = rt.vault.list_attachment_inventory_rows(
            request.after.map(|cursor| (cursor.row_id, cursor.index)),
            PAGE_SIZE + 1,
            Some(AttachmentInventoryFilter::Dm {
                contact_id,
                account_id: &rt.account_id_str,
                query,
            }),
        )?;
        let next = truncate_inventory_page(&mut rows);
        let entries = rows
            .into_iter()
            .filter_map(|row| {
                Some(DmAttachmentReference {
                    contact_id: contact_id.is_none().then_some(row.scope_id),
                    message_id: row.message_id,
                    attachment_index: row.index,
                    filename: row.filename,
                    mime: row.mime,
                    total_bytes: u64::try_from(row.plaintext_bytes).ok()?,
                })
            })
            .collect();
        Ok(DmMediaInventoryResponse { entries, next })
    }

    pub(crate) async fn cleanup_local_media(
        self: &Arc<Self>,
        review: Option<MediaCleanupRequest>,
    ) -> Result<MediaCleanupSummary> {
        if review.as_ref().is_some_and(|review| !review.user_consented) {
            return Err(DaemonError::ConsentRequired);
        }
        let core = Arc::clone(self);
        tokio::task::spawn_blocking(move || core.process_media_cleanup(review))
            .await
            .map_err(|_| DaemonError::Io)?
    }

    fn process_media_cleanup(
        &self,
        review: Option<MediaCleanupRequest>,
    ) -> Result<MediaCleanupSummary> {
        // Local sends and inbound message commits use this same lock. No new message
        // can reference a selected blob between the scan and the deletion.
        let guard = self.unlocked.blocking_lock();
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let retained = rt
            .vault
            .list_live_attachment_cids()?
            .iter()
            .filter_map(|cid| parse_wbg0_or_hex_32(cid).ok())
            .collect::<BTreeSet<_>>();
        let draft_session = &rt.media_draft_session;
        let batch = self.blockstore.reclaim_attachment_batch(
            &retained,
            draft_session,
            CLEANUP_BATCH_SIZE,
            |entries| {
                review.as_ref().is_some_and(|review| {
                    review.preview_id == cleanup_preview_id(draft_session, entries)
                })
            },
        )?;
        let preview_id = cleanup_preview_id(draft_session, &batch);
        if review.is_some_and(|review| review.preview_id != preview_id) {
            return Err(DaemonError::Conflict(
                "unused attachment copies changed".into(),
            ));
        }
        Ok(MediaCleanupSummary {
            preview_id,
            copies: batch.len(),
            ciphertext_bytes: batch.iter().map(|(_, bytes)| bytes).sum(),
        })
    }

    fn read_local_media_page(
        &self,
        request: MediaInventoryRequest,
    ) -> Result<MediaInventoryResponse> {
        let guard = self.unlocked.blocking_lock();
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let filename = filename_filter(request.filename.as_deref())?;
        let video = request.video_filter.is_some();
        let image = request.image_filter.is_some();
        let picker = match (
            &request.gif_filter,
            &request.video_filter,
            &request.image_filter,
        ) {
            (Some(picker), None, None)
            | (None, Some(picker), None)
            | (None, None, Some(picker)) => Some(picker),
            (None, None, None) => None,
            _ => {
                return Err(DaemonError::InvalidInput(
                    "choose one media picker filter".into(),
                ));
            }
        };
        let offline_only = picker.is_some_and(|filter| filter.offline_only);
        let include_relay_candidates = picker.is_some_and(|filter| filter.include_relay_candidates)
            || request
                .commons_filter
                .as_ref()
                .is_some_and(|filter| filter.include_relay_candidates);
        if picker.is_some_and(|filter| filter.query.trim().chars().count() > 200) {
            return Err(DaemonError::InvalidInput(
                "media search query is too long".into(),
            ));
        }
        let commons_filter = request.commons_filter.as_ref();
        let commons = commons_filter
            .map(|filter| {
                if filter.current_contact_id.is_some() == filter.exclude_contact_id.is_some() {
                    return Err(DaemonError::InvalidInput(
                        "choose one Commons conversation filter".into(),
                    ));
                }
                saved_commons_page(&filter.url).map(|(kind, url)| (kind, url, filter))
            })
            .transpose()?;
        let filter = match (picker, commons.as_ref(), filename) {
            (None, None, None) => None,
            (None, None, Some(query)) => Some(AttachmentInventoryFilter::Filename { query }),
            (Some(picker), None, None) if video => Some(AttachmentInventoryFilter::Video {
                query: picker.query.trim(),
                exclude_contact_id: picker.exclude_contact_id.as_deref(),
                account_id: &rt.account_id_str,
            }),
            (Some(picker), None, None) if image => Some(AttachmentInventoryFilter::Image {
                query: picker.query.trim(),
                exclude_contact_id: picker.exclude_contact_id.as_deref(),
                account_id: &rt.account_id_str,
            }),
            (Some(picker), None, None) => Some(AttachmentInventoryFilter::Gif {
                query: picker.query.trim(),
                exclude_contact_id: picker.exclude_contact_id.as_deref(),
            }),
            (None, Some((kind, page_url, commons_filter)), None) => {
                Some(AttachmentInventoryFilter::Commons {
                    page_url,
                    mime: kind.mime(),
                    contact_id: commons_filter.current_contact_id.as_deref(),
                    exclude_contact_id: commons_filter.exclude_contact_id.as_deref(),
                })
            }
            _ => {
                return Err(DaemonError::InvalidInput(
                    "choose one local media filter".into(),
                ));
            }
        };
        let local_copies = picker.is_none() && commons.is_none();
        let scan_rows = if local_copies {
            LOCAL_COPY_SCAN_ROWS
        } else {
            PAGE_SIZE
        };
        let mut rows = rt
            .vault
            .list_attachment_inventory_rows(
                request.after.map(|cursor| (cursor.row_id, cursor.index)),
                scan_rows + 1,
                filter,
            )?
            .into_iter();
        let mut last_examined = None;
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for _ in 0..scan_rows {
            let Some(row) = rows.next() else { break };
            last_examined = Some(InventoryCursor {
                row_id: row.row_id,
                index: row.index,
            });
            let mut commons_source = None;
            let mut uploaded_video = false;
            let mut alt_text = None;
            if picker.is_some() || commons.is_some() {
                let attachment = match dm_attachment(rt, &row.message_id, row.index as usize) {
                    Ok((_, attachment)) => attachment,
                    Err(DaemonError::Forbidden(_) | DaemonError::NotFound(_)) => continue,
                    Err(err) => return Err(err),
                };
                if let Some((kind, page_url, _)) = &commons {
                    let Some(source) = attachment.commons_source.as_ref().filter(|source| {
                        saved_commons_source_matches(
                            source,
                            &attachment.mime,
                            attachment.total_bytes,
                            *kind,
                            page_url,
                        )
                    }) else {
                        continue;
                    };
                    commons_source = Some(source.clone());
                } else {
                    let gif = !video && !image;
                    if (video && playable_video_type(&attachment).is_err())
                        || (image && !is_saved_image_type(&attachment.mime))
                        || (gif && attachment.mime != "image/gif")
                    {
                        continue;
                    }
                    uploaded_video = video && attachment.commons_source.is_none();
                    commons_source = attachment
                        .commons_source
                        .as_ref()
                        .filter(|source| {
                            saved_commons_page(&source.page_url).is_ok_and(|(kind, page_url)| {
                                (gif && kind == MediaKind::Gif
                                    || video && kind == MediaKind::Webm
                                    || image && matches!(kind, MediaKind::Png | MediaKind::Jpeg))
                                    && saved_commons_source_matches(
                                        source,
                                        &attachment.mime,
                                        attachment.total_bytes,
                                        kind,
                                        &page_url,
                                    )
                            })
                        })
                        .cloned();
                    if image && attachment.commons_source.is_some() && commons_source.is_none() {
                        continue;
                    }
                }
                if attachment.mime.starts_with("image/") {
                    alt_text = attachment.alt_text.clone();
                }
            }
            let Some(conversation) = conversation_label(rt, &row)? else {
                continue;
            };
            let (Ok(cid), Ok(size)) = (
                parse_wbg0_or_hex_32(&row.blob_cid),
                u64::try_from(row.plaintext_bytes),
            ) else {
                continue;
            };
            let from_current_dm = picker
                .and_then(|filter| filter.current_contact_id.as_deref())
                .or_else(|| commons_filter.and_then(|filter| filter.current_contact_id.as_deref()))
                .is_some_and(|contact_id| contact_id == row.scope_id);
            if seen.contains(&(from_current_dm, cid)) {
                continue;
            }
            let chunks = size.div_ceil(MEDIA_CHUNK_BYTES as u64).max(1);
            let expected_bytes = size + chunks * TAG_BYTES as u64;
            let (bytes, damaged) = if local_copies {
                let Some(copy) = self
                    .blockstore
                    .local_attachment_copy(&cid, expected_bytes)?
                else {
                    continue;
                };
                (copy.stored_bytes, copy.damaged)
            } else {
                let local = if video || image {
                    // The picker checks the index. Copying or playback authenticates the bytes.
                    let chunk_count = u32::try_from(chunks).map_err(|_| {
                        DaemonError::InvalidInput("invalid attachment extent".into())
                    })?;
                    let indexes = self.blockstore.blob_chunk_indexes(&cid, chunk_count)?;
                    Ok((indexes.len() as u64 == chunks).then_some(expected_bytes))
                } else {
                    self.blockstore.verified_blob_size(&cid)
                };
                match local {
                    Ok(Some(bytes)) if bytes == expected_bytes => (bytes, false),
                    Ok(_) | Err(VaultError::BlobCidMismatch)
                        if !offline_only && (from_current_dm || include_relay_candidates) =>
                    {
                        (0, false)
                    }
                    Ok(_) | Err(VaultError::BlobCidMismatch) => continue,
                    Err(err) => return Err(err.into()),
                }
            };
            seen.insert((from_current_dm, cid));
            entries.push(LocalCopy {
                message_id: row.message_id,
                attachment_index: row.index,
                contact_id: (image || video && commons_source.is_none()).then_some(row.scope_id),
                uploaded_video,
                mime: image.then_some(row.mime),
                blob_cid: encode_wbg0_string(&cid),
                filename: row.filename,
                conversation: conversation.chars().take(256).collect(),
                stored_bytes: bytes,
                damaged,
                can_verify_relay: local_copies && row.scope_kind == MessageScopeKind::Dm,
                total_bytes: size,
                from_current_dm,
                commons_source,
                alt_text,
            });
            if entries.len() == PAGE_SIZE as usize {
                break;
            }
        }
        if commons.is_none() {
            entries.sort_by_key(|entry| Reverse((entry.from_current_dm, entry.stored_bytes)));
        }
        // The remaining row can be the lookahead. Resume after the examined
        // row, even if it was skipped, so the next request never skips a copy.
        let next = if rows.as_slice().is_empty() {
            None
        } else {
            last_examined
        };
        Ok(MediaInventoryResponse { entries, next })
    }
}

fn filename_filter(query: Option<&str>) -> Result<Option<&str>> {
    let query = query.map(str::trim).filter(|query| !query.is_empty());
    if query.is_some_and(|query| query.chars().count() > 200) {
        return Err(DaemonError::InvalidInput(
            "filename filter is too long".into(),
        ));
    }
    Ok(query)
}

fn truncate_inventory_page(rows: &mut Vec<AttachmentInventoryRow>) -> Option<InventoryCursor> {
    if rows.len() <= PAGE_SIZE as usize {
        return None;
    }
    rows.truncate(PAGE_SIZE as usize);
    rows.last().map(|row| InventoryCursor {
        row_id: row.row_id,
        index: row.index,
    })
}

fn cleanup_preview_id(session: &[u8; 16], entries: &[([u8; 32], u64)]) -> String {
    let mut hash = blake3::Hasher::new_derive_key("Wobbegong local attachment cleanup review v1");
    hash.update(session);
    for (cid, bytes) in entries {
        hash.update(cid);
        hash.update(&bytes.to_le_bytes());
    }
    hash.finalize().to_hex().to_string()
}

fn conversation_label(
    rt: &UnlockedRuntime,
    row: &AttachmentInventoryRow,
) -> Result<Option<String>> {
    if row.scope_kind == MessageScopeKind::Dm {
        return Ok(rt
            .vault
            .get_contact(&row.scope_id)?
            .map(|mut contact| std::mem::take(&mut contact.alias)));
    }
    let Some(channel) = rt.vault.get_channel(&row.scope_id)? else {
        return Ok(None);
    };
    let Some(space) = rt.vault.get_space(&channel.space_id)? else {
        return Ok(None);
    };
    match DaemonCore::ensure_active_space_member(&space, &rt.account_id_str) {
        Ok(()) => Ok(Some(format!("{} / #{}", space.name, channel.name))),
        Err(DaemonError::Crypto(wbg_crypto::CryptoError::MemberNotAuthorized)) => Ok(None),
        Err(err) => Err(err),
    }
}
