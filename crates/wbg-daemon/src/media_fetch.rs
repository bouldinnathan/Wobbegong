//! Attachment reads use only the caller's permitted sources. Health is local to
//! this unlocked session and object. A slow or missing copy remains a fallback.
use super::*;

const SECOND_SOURCE_AFTER: Duration = Duration::from_millis(650);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(6);
const CHUNK_TIMEOUT: Duration = Duration::from_secs(12);
const OBSERVATION_TTL: Duration = Duration::from_secs(30);
const MAX_OBSERVATIONS: usize = 128;

type Source = ([u8; 32], [u8; 32]);

#[derive(Default)]
pub(super) struct SourceHealth {
    recent: HashMap<Source, (Instant, bool)>,
}

impl SourceHealth {
    fn record(&mut self, source: Source, verified: bool) {
        self.recent.insert(source, (Instant::now(), verified));
        if self.recent.len() > MAX_OBSERVATIONS
            && let Some(oldest) = self
                .recent
                .iter()
                .min_by_key(|(_, (time, _))| *time)
                .map(|(key, _)| *key)
        {
            self.recent.remove(&oldest);
        }
    }

    fn order(&mut self, relays: &mut [&RouteHop], handle: [u8; 32], index: u32) {
        self.recent
            .retain(|_, (time, _)| time.elapsed() < OBSERVATION_TTL);
        // Distribute adjacent parts across equally ranked sources.
        if !relays.is_empty() {
            relays.rotate_left(index as usize % relays.len());
        }
        relays.sort_by_key(|hop| match self.recent.get(&(handle, hop.hop_pk)) {
            Some((_, true)) => 0,
            None => 1,
            Some((_, false)) => 2,
        });
    }
}

impl DaemonCore {
    pub(crate) async fn fetch_authenticated_media_chunk<F>(
        &self,
        relays: &[RouteHop],
        handle: [u8; 32],
        index: u32,
        cap: &AttachmentCapability,
        check_access: impl Fn() -> F + Send,
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>
    where
        F: Future<Output = Result<()>> + Send,
    {
        let mut session = self.vault_session().await?;
        let work = async move {
            check_access().await?;
            let mut candidates: Vec<_> = relays.iter().collect();
            {
                let mut guard = self.unlocked.lock().await;
                let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
                rt.media_sources.order(&mut candidates, handle, index);
            }
            let mut candidates = candidates.into_iter().peekable();
            let mut tried = BTreeSet::new();
            let mut pending = FuturesUnordered::new();
            let mut busy = false;
            loop {
                // A failed attempt frees one slot immediately. A pending
                // first read keeps the second slot idle until the timer.
                if pending.len() < 2 {
                    for hop in candidates.by_ref() {
                        if tried.contains(&hop.hop_pk)
                            || !self.client_routers().await.contains(hop)
                            || !self.overlay.has_live_relay_tunnel(hop).await
                        {
                            continue;
                        }
                        check_access().await?;
                        tried.insert(hop.hop_pk);
                        pending.push(async move {
                            let read = self.fetch_media_replica_chunk(
                                std::slice::from_ref(hop),
                                handle,
                                index,
                            );
                            let result = tokio::time::timeout(ATTEMPT_TIMEOUT, read)
                                .await
                                .unwrap_or(Err(DaemonError::RelayReadBusy));
                            (hop.hop_pk, result)
                        });
                        break;
                    }
                }
                if pending.is_empty() {
                    break;
                }
                // These futures own their sockets. A winner, a lock or a
                // cancelled request drops both reads without detached tasks.
                let (key, reply) = tokio::select! {
                    result = pending.next() => result.expect("at least one active read"),
                    _ = tokio::time::sleep(SECOND_SOURCE_AFTER),
                        if pending.len() == 1 && candidates.peek().is_some() => continue,
                };
                check_access().await?;
                let verified = match reply {
                    Ok(Some(bytes)) => decrypt_media_chunk(cap, index, &bytes)
                        .ok()
                        .map(|part| (bytes, Zeroizing::new(part))),
                    Ok(None) => None,
                    Err(DaemonError::RelayReadBusy) => {
                        busy = true;
                        None
                    }
                    Err(err) => return Err(err),
                };
                let mut guard = self.unlocked.lock().await;
                let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
                rt.media_sources.record((handle, key), verified.is_some());
                if let Some(chunk) = verified {
                    return Ok(chunk);
                }
            }
            if busy {
                return Err(DaemonError::RelayReadBusy);
            }
            Err(DaemonError::NotFound(format!(
                "authenticated media chunk {index}"
            )))
        };
        tokio::time::timeout(CHUNK_TIMEOUT, during_vault_session(&mut session, work))
            .await
            .unwrap_or(Err(DaemonError::RelayReadBusy))
    }
}

#[cfg(test)]
#[tokio::test]
async fn media_range_fails_over_without_expanding_consent() {
    let root = tempfile::tempdir().unwrap();
    let daemon = crate::DaemonHandle::spawn(DaemonConfig::new(root.path()))
        .await
        .unwrap();
    let core = &daemon.core;
    core.create_account(CreateAccountRequest {
        alias: "Playback fixture".into(),
        passphrase: "temporary playback fixture".into(),
        home_domain: None,
    })
    .await
    .unwrap();
    let (chunks, cap) = encrypt_media(b"verified video part", "video/webm").unwrap();
    let handle = media_replica_handle(cap.blob_cid.as_bytes(), &cap.media_key);
    let mut servers = Vec::new();
    let mut hops = Vec::new();
    let (reads, mut requests) = tokio::sync::mpsc::unbounded_channel();
    for number in 0..3 {
        let server = OverlayNode::bind_loopback(true).await.unwrap();
        let data = chunks[0].ciphertext.clone();
        let reads = reads.clone();
        server
            .set_call_handler(Arc::new(move |call| {
                let mut data = data.clone();
                let reads = reads.clone();
                Box::pin(async move {
                    if let AppCall::ReplicaGetChunk { chunk_index, .. } = call {
                        let _ = reads.send(number);
                        match number {
                            0 => tokio::time::sleep(ATTEMPT_TIMEOUT).await,
                            1 => data[0] ^= 1,
                            _ => {}
                        }
                        return AppReply::ReplicaGetChunkResult {
                            chunk_index,
                            data: Some(data),
                        };
                    }
                    AppReply::Error {
                        message: "Fixture serves only media".into(),
                    }
                })
            }))
            .await;
        core.overlay
            .connect_relay(&server.peer_spec())
            .await
            .unwrap();
        hops.push(server.local_route_hop());
        servers.push(server);
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        let allowed = || async { Ok(()) };
        let (_, part) = core
            .fetch_authenticated_media_chunk(&hops, handle, 0, &cap, allowed)
            .await
            .unwrap();
        assert_eq!(part.as_slice(), b"verified video part");
        for source in [0, 1, 2] {
            assert_eq!(requests.try_recv(), Ok(source));
        }
        core.fetch_authenticated_media_chunk(&hops, handle, 0, &cap, allowed)
            .await
            .unwrap();
        assert_eq!(requests.try_recv(), Ok(2));
        for sources in [&hops[1..2], &hops[..0]] {
            assert!(matches!(
                core.fetch_authenticated_media_chunk(sources, handle, 0, &cap, allowed)
                    .await,
                Err(DaemonError::NotFound(_))
            ));
        }
        assert_eq!(requests.try_recv(), Ok(1));
        assert!(requests.is_empty());
    })
    .await
    .expect("a stalled source cannot block verified playback");
    daemon.shutdown().await;
    for server in servers {
        server.shutdown();
    }
}
