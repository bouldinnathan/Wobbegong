//! Durable offline saves are explicit. Only the unlocked vault can link a
//! random ciphertext stage to a message, contact and attachment keys.
use super::*;
use crate::media_repair::repair_capability;
use wbg_vault::OfflineSaveJob;

#[derive(Default)]
pub(super) struct SaveWorker {
    pub(super) wake: Notify,
    cancelled: watch::Sender<()>,
}

fn source(rt: &UnlockedRuntime, job: &OfflineSaveJob) -> Result<AttachmentRef> {
    let (_, attachment) = dm_attachment(rt, &job.message_id, job.attachment_index)?;
    let cap = repair_capability(&attachment)?;
    if media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key) != job.attachment_handle {
        return Err(DaemonError::NotFound("offline attachment changed".into()));
    }
    Ok(attachment)
}

fn current(rt: &UnlockedRuntime, job: &OfflineSaveJob, expected: &AttachmentRef) -> Result<()> {
    if !rt
        .vault
        .offline_save(job.id)?
        .is_some_and(|row| row.stage_key == job.stage_key)
        || dm_attachment(rt, &job.message_id, job.attachment_index)?.1 != *expected
    {
        return Err(DaemonError::Conflict("offline save stopped".into()));
    }
    Ok(())
}

impl DaemonCore {
    pub(crate) fn offline_save_pending(rt: &UnlockedRuntime, handle: [u8; 32]) -> Result<bool> {
        Ok(rt
            .vault
            .list_offline_saves()?
            .iter()
            .any(|job| job.attachment_handle == handle && job.status != "complete"))
    }

    pub(crate) async fn queue_offline_save(
        &self,
        message: &str,
        index: usize,
        consent: bool,
    ) -> Result<i64> {
        if !consent {
            return Err(DaemonError::ConsentRequired);
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let (_, attachment) = dm_attachment(rt, message, index)?;
        if Self::video_save_reserved(rt, &attachment) {
            return Err(DaemonError::Conflict("already saving as you watch".into()));
        }
        let cap = repair_capability(&attachment)?;
        let handle = media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key);
        let mut stage = [0; 32];
        getrandom::getrandom(&mut stage).map_err(|_| DaemonError::Io)?;
        let id = rt
            .vault
            .queue_offline_save(message, index, &handle, &stage)?
            .ok_or_else(|| DaemonError::Conflict("offline save queue is full".into()))?;
        if let Some(job) = rt.vault.offline_save(id)?
            && matches!(job.status.as_str(), "quota" | "disk_full" | "failed")
        {
            self.retry_offline_save(rt, &job)?;
        } else {
            self.offline_saves.wake.notify_one();
        }
        Ok(id)
    }

    pub(crate) async fn list_offline_saves(&self) -> Result<serde_json::Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let mut rows = Vec::new();
        for job in rt.vault.list_offline_saves()? {
            match source(rt, &job) {
                Ok(attachment) => rows.push(json!({
                    "id":job.id, "filename":attachment.filename, "saved_bytes":job.saved_bytes,
                    "total_bytes":attachment.total_bytes, "status":job.status,
                })),
                Err(DaemonError::NotFound(_) | DaemonError::Forbidden(_)) => {
                    self.discard_save(rt, &job)?
                }
                Err(err) => return Err(err),
            }
        }
        let mut response = json!({"jobs":rows});
        if self.config.mobile_media_controls {
            response["mobile_transfers"] = json!(if self.optional_media_ready() {
                "ready"
            } else {
                "paused"
            });
        }
        Ok(response)
    }

    pub(crate) async fn change_offline_save(&self, id: i64, retry: bool) -> Result<()> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let job = rt
            .vault
            .offline_save(id)?
            .ok_or_else(|| DaemonError::NotFound("offline save".into()))?;
        if retry {
            self.retry_offline_save(rt, &job)
        } else {
            self.discard_save(rt, &job)
        }
    }

    fn retry_offline_save(&self, rt: &UnlockedRuntime, job: &OfflineSaveJob) -> Result<()> {
        source(rt, job)?;
        if !matches!(job.status.as_str(), "saving" | "complete") {
            rt.vault
                .update_offline_save(job.id, job.saved_bytes, "queued", 0)?;
            self.offline_saves.wake.notify_one();
        }
        Ok(())
    }

    fn discard_save(&self, rt: &UnlockedRuntime, job: &OfflineSaveJob) -> Result<()> {
        // Revoke first. A crash between stores leaves only an orphan which
        // the worker prunes after unlock, never a resumable cancelled job.
        rt.vault.remove_offline_save(job.id)?;
        self.offline_message_removed();
        self.blockstore.discard_offline_stage(&job.stage_key)?;
        Ok(())
    }

    pub(super) fn stop_offline_saves_for_copy(
        &self,
        rt: &UnlockedRuntime,
        cid: &[u8; 32],
    ) -> Result<()> {
        for job in rt.vault.list_offline_saves()? {
            match source(rt, &job) {
                Ok(att) if &parse_wbg0_or_hex_32(&att.blob_cid)? != cid => continue,
                Ok(_) | Err(DaemonError::NotFound(_) | DaemonError::Forbidden(_)) => {
                    self.discard_save(rt, &job)?
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    pub(crate) fn offline_message_removed(&self) {
        self.offline_saves.cancelled.send_replace(());
        self.offline_saves.wake.notify_one();
    }

    pub(super) fn spawn_offline_save_worker(
        core: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let worker = async {
                loop {
                    core.offline_saves.wake.notified().await;
                    let Ok(mut session) = core.vault_session().await else {
                        continue;
                    };
                    let _ = during_vault_session(&mut session, core.process_offline_queue()).await;
                }
            };
            tokio::select! {
                _ = shutdown.changed() => {}
                () = worker => {}
            }
        })
    }

    async fn process_offline_queue(&self) -> Result<()> {
        let mut binds = self.overlay.subscribe_tunnel_binds();
        let mut last_bind = *binds.borrow_and_update();
        let mut resume = BTreeMap::<i64, u32>::new();
        {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let keep: Vec<_> = rt
                .vault
                .list_offline_saves()?
                .iter()
                .map(|job| job.stage_key)
                .collect();
            self.blockstore.prune_offline_stages(&keep)?;
        }
        loop {
            let mut cancelled = self.offline_saves.cancelled.subscribe();
            let epoch = *binds.borrow_and_update();
            let new_connection = last_bind != epoch;
            last_bind = epoch;
            let ready = self.optional_media_ready();
            let connected = ready && !self.client_routers().await.is_empty();
            let mut due = None;
            let mut waiting = false;
            {
                let guard = self.unlocked.lock().await;
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                let jobs = rt.vault.list_offline_saves()?;
                resume.retain(|id, _| jobs.iter().any(|job| job.id == *id));
                for job in jobs {
                    let attachment = match source(rt, &job) {
                        Ok(att) => att,
                        Err(DaemonError::NotFound(_) | DaemonError::Forbidden(_)) => {
                            self.discard_save(rt, &job)?;
                            continue;
                        }
                        Err(err) => return Err(err),
                    };
                    // Revocation and orphan cleanup still run while transfers are paused.
                    if !ready || !matches!(job.status.as_str(), "queued" | "saving" | "waiting") {
                        continue;
                    }
                    // Do not repeatedly read and authenticate a large stage on
                    // a disconnected device. Local and explicit retries still run.
                    if job.status == "waiting"
                        && (!connected || (!new_connection && job.next_attempt_ms > unix_ms()))
                    {
                        waiting = true;
                        continue;
                    }
                    due = Some((job, attachment));
                    break;
                }
            }
            let Some((job, attachment)) = due else {
                if !waiting {
                    return Ok(());
                }
                tokio::select! {
                    biased;
                    () = self.optional_media_paused() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_secs(5)), if connected => {}
                    changed = binds.changed() => {
                        if changed.is_err() {
                            return Ok(());
                        }
                    }
                    () = self.offline_saves.wake.notified() => {}
                }
                continue;
            };
            let work =
                self.save_offline_parts(&job, &attachment, resume.entry(job.id).or_default());
            tokio::pin!(work);
            let result = loop {
                tokio::select! {
                    biased;
                    // Drop all active reads and the transfer permit. The next
                    // wake rechecks the durable stage, including after restart.
                    () = self.optional_media_paused() => return Ok(()),
                    result = &mut work => break result,
                    _ = cancelled.changed() => {
                        if let Err(err) = self.check_offline_save(&job, &attachment).await {
                            break Err(err);
                        }
                    }
                }
            };
            if let Err(error) = result {
                let guard = self.unlocked.lock().await;
                if !self.optional_media_ready() {
                    return Ok(());
                }
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                let Some(row) = rt.vault.offline_save(job.id)? else {
                    continue;
                };
                let (status, next) = match error {
                    DaemonError::NotFound(_) | DaemonError::RelayReadBusy => {
                        ("waiting", unix_ms().saturating_add(30_000))
                    }
                    DaemonError::MediaStorageFull => ("quota", 0),
                    DaemonError::DiskFull => ("disk_full", 0),
                    _ => ("failed", 0),
                };
                rt.vault
                    .update_offline_save(job.id, row.saved_bytes, status, next)?;
            }
        }
    }

    async fn check_offline_save(
        &self,
        job: &OfflineSaveJob,
        attachment: &AttachmentRef,
    ) -> Result<()> {
        let guard = self.unlocked.lock().await;
        current(
            guard.as_ref().ok_or(DaemonError::VaultLocked)?,
            job,
            attachment,
        )
    }

    async fn save_offline_parts(
        &self,
        job: &OfflineSaveJob,
        attachment: &AttachmentRef,
        resume_at: &mut u32,
    ) -> Result<()> {
        let _slot = self
            .attachment_transfer_slot
            .acquire()
            .await
            .map_err(|_| DaemonError::Io)?;
        let cap = repair_capability(attachment)?;
        let cid = cap.blob_cid.as_bytes();
        let expected = attachment
            .sha256_or_b3
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(parse_wbg0_or_hex_32)
            .transpose()?;
        let mut saved = 0u64;
        let mut chunks = vec![None; cap.chunk_count as usize];
        let mut missing = Vec::new();
        // An interrupted transfer may have holes anywhere. Authenticate the
        // bytes again on resume instead of trusting a saved progress counter.
        for index in 0..cap.chunk_count {
            if !self.optional_media_ready() {
                return Ok(());
            }
            let verify = |bytes: Vec<u8>| {
                decrypt_media_chunk(&cap, index, &bytes)
                    .ok()
                    .map(|part| (bytes, Zeroizing::new(part)))
            };
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            current(rt, job, attachment)?;
            let mut local = self.blockstore.get_chunk(cid, index)?.and_then(verify);
            if local.is_none() {
                local = self
                    .blockstore
                    .offline_stage_chunk(&job.stage_key, index)?
                    .and_then(verify);
            }
            if local.is_none()
                && let Some((bytes, part)) = rt
                    .media_chunks
                    .get(job.attachment_handle, index)
                    .and_then(verify)
            {
                self.blockstore
                    .put_offline_stage_chunk(&job.stage_key, index, &bytes)?;
                local = Some((bytes, part));
            }
            if let Some((bytes, part)) = local {
                saved += part.len() as u64;
                chunks[index as usize] = Some(bytes);
            } else {
                missing.push(index);
            }
        }

        let peers = self.client_routers().await;
        {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            current(rt, job, attachment)?;
            rt.vault.update_offline_save(job.id, saved, "saving", 0)?;
            // Rotate equally scarce gaps after a failed pass. One long
            // unavailable span must not starve all later parts indefinitely.
            let offset = missing.partition_point(|index| *index < *resume_at);
            missing.rotate_left(offset);
            rt.media_sources.rarest_first(
                job.attachment_handle,
                &peers,
                cap.chunk_count,
                &mut missing,
            );
        }

        let mut gaps = 0;
        for index in missing {
            if !self.optional_media_ready() {
                return Ok(());
            }
            if peers.is_empty() {
                break;
            }
            let reply = self
                .fetch_authenticated_media_chunk(&peers, job.attachment_handle, index, &cap, || {
                    self.check_offline_save(job, attachment)
                })
                .await;
            let (bytes, part) = match reply {
                Ok(part) => part,
                Err(DaemonError::NotFound(_)) => {
                    self.check_offline_save(job, attachment).await?;
                    *resume_at = (index + 1) % cap.chunk_count;
                    gaps += 1;
                    if gaps == 4 {
                        break;
                    }
                    continue;
                }
                Err(DaemonError::RelayReadBusy) => {
                    *resume_at = (index + 1) % cap.chunk_count;
                    return Err(DaemonError::RelayReadBusy);
                }
                Err(err) => return Err(err),
            };
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            current(rt, job, attachment)?;
            self.blockstore
                .put_offline_stage_chunk(&job.stage_key, index, &bytes)?;
            saved += part.len() as u64;
            rt.vault.update_offline_save(job.id, saved, "saving", 0)?;
            chunks[index as usize] = Some(bytes);
        }
        let chunks: Vec<Vec<u8>> = chunks
            .into_iter()
            .collect::<Option<_>>()
            .ok_or_else(|| DaemonError::NotFound("offline attachment parts".into()))?;
        if let Some(expected) = expected {
            // Completion order is independent of the sender's digest order.
            let mut digest = blake3::Hasher::new();
            for (index, bytes) in chunks.iter().enumerate() {
                if !self.optional_media_ready() {
                    return Ok(());
                }
                let part = Zeroizing::new(decrypt_media_chunk(&cap, index as u32, bytes)?);
                digest.update(&part);
            }
            if digest.finalize().as_bytes() != &expected {
                return Err(DaemonError::InvalidInput(
                    "offline save digest mismatch".into(),
                ));
            }
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        current(rt, job, attachment)?;
        // The block store checks the full ciphertext digest before swapping
        // the partial stage for a managed attachment in one transaction.
        self.blockstore
            .finish_offline_stage(&job.stage_key, cid, &chunks)?;
        rt.vault.update_offline_save(job.id, saved, "complete", 0)?;
        Ok(())
    }
}
