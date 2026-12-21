//! Attachment reads use only the caller's permitted sources. Health is local to
//! this unlocked session and object. A slow or missing copy remains a fallback.
use super::*;
use crate::replicas::{MAX_STAGED_BYTES, TAG_BYTES};
use wbg_overlay::ReplicaAvailability;

const SECOND_SOURCE_AFTER: Duration = Duration::from_millis(650);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(6);
const CHUNK_TIMEOUT: Duration = Duration::from_secs(12);
const OBSERVATION_TTL: Duration = Duration::from_secs(30);
const MAX_OBSERVATIONS: usize = 128;
const MAX_CHUNKS: usize = MAX_STAGED_BYTES.div_ceil(wbg_crypto::MEDIA_CHUNK_BYTES + TAG_BYTES);

type Source = ([u8; 32], [u8; 32]);

struct AvailabilityHint {
    count: u32,
    availability: ReplicaAvailability,
    present: Box<[u8]>,
}

impl AvailabilityHint {
    fn has_chunk(&self, count: u32, index: u32) -> Option<bool> {
        if self.count != count || index >= count {
            return None;
        }
        Some(match self.availability {
            ReplicaAvailability::Complete => true,
            ReplicaAvailability::Missing | ReplicaAvailability::Expired => false,
            ReplicaAvailability::Partial => {
                self.present[index as usize / 8] & (1 << (index % 8)) != 0
            }
        })
    }
}

#[derive(Default)]
pub(crate) struct SourceHealth {
    recent: HashMap<Source, (Instant, bool)>,
    hints: HashMap<Source, (Instant, AvailabilityHint)>,
}

fn remember<T>(observations: &mut HashMap<Source, (Instant, T)>, source: Source, value: T) {
    observations.insert(source, (Instant::now(), value));
    if observations.len() > MAX_OBSERVATIONS
        && let Some(oldest) = observations
            .iter()
            .min_by_key(|(_, (time, _))| *time)
            .map(|(key, _)| *key)
    {
        observations.remove(&oldest);
    }
}

impl SourceHealth {
    fn record(&mut self, source: Source, verified: bool) {
        remember(&mut self.recent, source, verified);
    }

    // Only consume replies to existing authorized probes. A malformed or
    // legacy partial report supersedes any earlier hint with unknown state.
    pub(crate) fn observe(
        &mut self,
        handle: [u8; 32],
        key: [u8; 32],
        count: u32,
        availability: ReplicaAvailability,
        present: Vec<u8>,
    ) {
        let source = (handle, key);
        let valid = match availability {
            ReplicaAvailability::Partial => {
                present.len() == (count as usize).div_ceil(8)
                    && (count.is_multiple_of(8)
                        || present.last().is_some_and(|byte| byte >> (count % 8) == 0))
            }
            _ => present.is_empty(),
        };
        if count == 0 || count as usize > MAX_CHUNKS || !valid {
            self.hints.remove(&source);
            return;
        }
        remember(
            &mut self.hints,
            source,
            AvailabilityHint {
                count,
                availability,
                present: present.into_boxed_slice(),
            },
        );
    }

    fn expire_hints(&mut self) {
        self.hints
            .retain(|_, (time, _)| time.elapsed() < OBSERVATION_TTL);
    }

    pub(crate) fn rarest_first(
        &mut self,
        handle: [u8; 32],
        peers: &[RouteHop],
        count: u32,
        missing: &mut [u32],
    ) {
        self.expire_hints();
        // Iterate the reports so multiple endpoints for one key count once.
        let hints: Vec<_> = self
            .hints
            .iter()
            .filter_map(|((object, key), (_, hint))| {
                (*object == handle
                    && hint.count == count
                    && peers.iter().any(|hop| hop.hop_pk == *key))
                .then_some(hint)
            })
            .collect();
        missing.sort_by_cached_key(|&index| {
            let holders = hints
                .iter()
                .filter(|hint| hint.has_chunk(count, index) == Some(true))
                .count();
            // Keep the worker's rotated retry order within each tier.
            (holders == 0, holders)
        });
    }

    fn order(
        &mut self,
        relays: &mut [&RouteHop],
        handle: [u8; 32],
        count: u32,
        index: u32,
        groups: &BTreeMap<String, u8>,
    ) {
        self.recent
            .retain(|_, (time, _)| time.elapsed() < OBSERVATION_TTL);
        self.expire_hints();
        // Distribute adjacent parts across equally ranked sources.
        if relays.len() < 2 {
            return;
        }
        relays.rotate_left(index as usize % relays.len());
        let mut ranked = Vec::with_capacity(relays.len());
        for &hop in relays.iter() {
            let source = (handle, hop.hop_pk);
            let verified = self.recent.get(&source).map(|(_, ok)| *ok);
            let holder = self
                .hints
                .get(&source)
                .and_then(|(_, hint)| hint.has_chunk(count, index));
            // A failed read demotes even a self-reported holder. A reported
            // absence never disqualifies a permitted source as a fallback.
            let rank = (
                holder == Some(false),
                verified == Some(false),
                holder.is_none(),
                verified != Some(true),
            );
            ranked.push((rank, hop));
        }
        // Only break ties. Group labels never override a verified read
        // or an availability hint, and never remove a fallback.
        ranked.sort_by_key(|&(rank, _)| rank);
        let mut slots = relays.iter_mut();
        for tier in ranked.chunk_by(|a, b| a.0 == b.0) {
            let ordered = media_placement::storage_order(tier.iter().map(|&(_, hop)| hop), groups);
            for ((_, hop), slot) in ordered.into_iter().zip(slots.by_ref()) {
                *slot = hop;
            }
        }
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
                rt.media_sources.order(
                    &mut candidates,
                    handle,
                    cap.chunk_count,
                    index,
                    &rt.relay_read_groups,
                );
            }
            let mut candidates = candidates.into_iter().peekable();
            let mut tried = BTreeSet::new();
            let mut pending = FuturesUnordered::new();
            let mut busy = false;
            loop {
                // The first read and a fallback after failure are requested
                // work. Racing another copy while one is in flight is optional.
                if pending.is_empty() || (pending.len() == 1 && self.optional_media_ready()) {
                    while let Some(&hop) = candidates.peek() {
                        if tried.contains(&hop.hop_pk)
                            || !self.client_routers().await.contains(hop)
                            || !self.overlay.has_live_relay_tunnel(hop).await
                        {
                            candidates.next();
                            continue;
                        }
                        check_access().await?;
                        if !pending.is_empty() && !self.optional_media_ready() {
                            // Keep this candidate for a later serial retry.
                            break;
                        }
                        candidates.next();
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
                        if pending.len() == 1 && candidates.peek().is_some()
                            && self.optional_media_ready() => continue,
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

#[test]
fn availability_hints_prioritize_rare_parts_and_distinct_current_holders() {
    use ReplicaAvailability::{Complete, Partial};
    let mut health = SourceHealth::default();
    let handle = [7; 32];
    let a = RouteHop::new("a", [1; 32]);
    let b = RouteHop::new("b", [2; 32]);
    let c = RouteHop::new("c", [3; 32]);
    let peers = [a.clone(), b.clone(), b.router_session(), c.clone()];
    health.observe(handle, a.hop_pk, 10, Partial, vec![2, 1]);
    health.observe(handle, b.hop_pk, 10, Partial, vec![3, 0]);
    health.observe(handle, [4; 32], 10, Complete, vec![]); // no longer a peer
    health.observe(handle, c.hop_pk, 9, Complete, vec![]);
    let mut missing = [9, 8, 1, 0];
    health.rarest_first(handle, &peers, 10, &mut missing);
    assert_eq!(missing, [8, 0, 1, 9]);
    for invalid in [vec![], vec![1], vec![1, 4]] {
        health.observe(handle, c.hop_pk, 10, Complete, vec![]);
        health.observe(handle, c.hop_pk, 10, Partial, invalid);
        let mut sources = [&b, &c, &a];
        health.order(&mut sources, handle, 10, 8, &BTreeMap::new());
        assert_eq!(sources, [&a, &c, &b]);
    }
    health.hints.get_mut(&(handle, a.hop_pk)).unwrap().0 = Instant::now() - OBSERVATION_TTL;
    health.rarest_first(handle, &peers, 10, &mut missing);
    assert_eq!(missing, [0, 1, 8, 9]);
}

#[cfg(test)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn media_range_fails_over_without_expanding_consent() {
    use crate::types::RelayPlacementRequest as Placement;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let root = tempfile::tempdir().unwrap();
    let mut config = DaemonConfig::new(root.path());
    // Use only pinned numeric loopback addresses, with no automatic discovery.
    config.allow_pinned_remote_relays = true;
    config.automatic_relay_discovery = false;
    config.mobile_media_controls = true;
    let daemon = crate::DaemonHandle::spawn(config).await.unwrap();
    let core = &daemon.core;
    core.update_mobile_conditions(true);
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
    let release = Arc::new(tokio::sync::Notify::new());
    for (number, host) in [1, 1, 2, 2, 1, 1, 3, 4, 5].into_iter().enumerate() {
        let server = OverlayNode::bind(OverlayConfig {
            listen_addr: ([127, 0, 0, host], 0).into(),
            relay_enabled: true,
            ..OverlayConfig::default()
        })
        .await
        .unwrap();
        let data = chunks[0].ciphertext.clone();
        let reads = reads.clone();
        let release = Arc::clone(&release);
        server
            .set_call_handler(Arc::new(move |call| {
                let mut data = data.clone();
                let reads = reads.clone();
                let release = Arc::clone(&release);
                Box::pin(async move {
                    if let AppCall::ReplicaProbe { .. } = call {
                        if host != 2 {
                            tokio::time::sleep(ATTEMPT_TIMEOUT).await;
                        }
                        return AppReply::ReplicaProbeResult {
                            availability: ReplicaAvailability::Complete,
                            present: Vec::new(),
                            expires_at_ms: None,
                            draining: false,
                        };
                    }
                    if let AppCall::ReplicaGetChunk { chunk_index, .. } = call {
                        let _ = reads.send(number);
                        match number {
                            0 | 1 | 6..=8 => tokio::time::sleep(ATTEMPT_TIMEOUT).await,
                            3 => data[0] ^= 1,
                            4 => {
                                release.notified().await;
                                return AppReply::ReplicaGetChunkResult {
                                    chunk_index,
                                    data: None,
                                };
                            }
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
    // Both checks put a healthy answer fifth. The first four are either
    // different ports of one host or different hosts of one operator.
    let probe_hops = [4, 5, 0, 1, 2].map(|i| hops[i].clone());
    let grouped = [6, 7, 8, 0, 2].map(|i| hops[i].clone());
    hops.truncate(4);
    tokio::time::timeout(Duration::from_secs(3), async {
        let allowed = || async { Ok(()) };
        let (_, part) = core
            .fetch_authenticated_media_chunk(&hops[..3], handle, 0, &cap, allowed)
            .await
            .unwrap();
        assert_eq!(part.as_slice(), b"verified video part");
        assert_eq!(requests.try_recv(), Ok(0));
        assert_eq!(requests.try_recv(), Ok(2));
        core.fetch_authenticated_media_chunk(&hops, handle, 0, &cap, allowed)
            .await
            .unwrap();
        assert_eq!(requests.try_recv(), Ok(2));
        // Without prior observations, a corrupt response must still fall
        // through to a permitted second port on the same host.
        core.unlocked.lock().await.as_mut().unwrap().media_sources = SourceHealth::default();
        let same_host = [hops[3].clone(), hops[2].clone()];
        core.fetch_authenticated_media_chunk(&same_host, handle, 0, &cap, allowed)
            .await
            .unwrap();
        assert_eq!(requests.try_recv(), Ok(3));
        assert_eq!(requests.try_recv(), Ok(2));
        for sources in [&hops[3..], &hops[..0]] {
            assert!(matches!(
                core.fetch_authenticated_media_chunk(sources, handle, 0, &cap, allowed)
                    .await,
                Err(DaemonError::NotFound(_))
            ));
        }
        assert_eq!(requests.try_recv(), Ok(3));
        assert!(requests.is_empty());
    })
    .await
    .expect("a stalled source cannot block verified playback");
    // Conditions change while the requested part is in flight. Let the
    // normal second-source timer pass, then report that the first copy is gone.
    tokio::time::timeout(Duration::from_secs(3), async {
        let (result, ()) = tokio::join!(
            core.fetch_authenticated_media_chunk(&probe_hops[..2], handle, 0, &cap, || async {
                Ok(())
            }),
            async {
                assert_eq!(requests.recv().await, Some(4));
                core.update_mobile_conditions(false);
                tokio::time::sleep(SECOND_SOURCE_AFTER + Duration::from_millis(150)).await;
                assert!(
                    requests.is_empty(),
                    "paused transfers must not race a second router"
                );
                release.notify_one();
            },
        );
        assert_eq!(result.unwrap().1.as_slice(), b"verified video part");
        assert_eq!(requests.try_recv(), Ok(5));
    })
    .await
    .expect("a missing copy still permits a serial fallback");
    // Apply labels in the current session. Clear the earlier successful
    // read so it cannot put the healthy router first on its own.
    core.update_mobile_conditions(true);
    let contact_id = AccountId([7; 32]).to_wbg0_string();
    let (dm_upload, legacy_upload) = {
        let mut guard = core.unlocked.lock().await;
        let rt = guard.as_mut().unwrap();
        rt.media_sources = SourceHealth::default();
        rt.vault
            .upsert_contact(&ContactRecord {
                contact_id: contact_id.clone(),
                alias: "Transfer fixture".into(),
                descriptor_cbor: vec![],
                safety_code: String::new(),
                verified: false,
                route_blob: vec![],
                dht_record_cap_opt: None,
                updated_at_ms: unix_ms(),
            })
            .unwrap();
        (
            UploadPlacement::prepare(rt, Some((MessageScopeKind::Dm, &contact_id))).unwrap(),
            UploadPlacement::prepare(rt, None).unwrap(),
        )
    };
    for (i, hop) in grouped.iter().enumerate() {
        core.set_relay_placement(crate::types::RelayPlacementRequest::StorageGroup {
            key: URL_SAFE_NO_PAD.encode(hop.hop_pk),
            group: if i == 4 { 2 } else { 1 },
        })
        .await
        .unwrap();
    }
    // A label only ranks future candidates. An actual local-only change
    // must still stop both kinds of upload before the next chunk.
    assert!(dm_upload.current(core).await && legacy_upload.current(core).await);
    core.set_relay_placement(crate::types::RelayPlacementRequest::Selected {
        contact_id: contact_id.clone(),
        keys: Vec::new(),
    })
    .await
    .unwrap();
    assert!(!dm_upload.current(core).await && !legacy_upload.current(core).await);
    let (_, part) = tokio::time::timeout(
        Duration::from_secs(3),
        core.fetch_authenticated_media_chunk(&grouped, handle, 0, &cap, || async { Ok(()) }),
    )
    .await
    .expect("one operator must not occupy both read slots")
    .unwrap();
    assert_eq!(part.as_slice(), b"verified video part");
    assert_eq!(requests.try_recv(), Ok(6));
    assert_eq!(requests.try_recv(), Ok(2));
    // A label must not add the healthy key to a restricted source list.
    assert!(matches!(
        core.fetch_authenticated_media_chunk(&hops[3..], handle, 0, &cap, || async { Ok(()) })
            .await,
        Err(DaemonError::NotFound(_))
    ));
    assert_eq!(requests.try_recv(), Ok(3));
    assert!(requests.is_empty());

    let bytes = chunks[0].ciphertext.len() as u64;
    let (same_host, same_group) = tokio::join!(
        core.probe_relay_availability(probe_hops.into(), handle, bytes),
        core.probe_relay_availability(grouped.clone().into(), handle, bytes),
    );
    for reports in [same_host, same_group] {
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].index, 4);
        assert_eq!(reports[0].availability, ReplicaAvailability::Complete);
    }
    assert!(
        requests.is_empty(),
        "availability checks must not fetch data"
    );

    // Enable separation without an explicit selection. Even older unscoped
    // clients must stay local. A stale edit cannot turn the rule off.
    let original = core
        .set_relay_placement(Placement::Default {
            contact_id: contact_id.clone(),
        })
        .await
        .unwrap();
    let separate = |enabled| Placement::Separate {
        contact_id: contact_id.clone(),
        revision: original.revision,
        enabled,
    };
    core.set_relay_placement(separate(true)).await.unwrap();
    assert!(matches!(
        core.set_relay_placement(separate(false)).await,
        Err(DaemonError::Conflict(_))
    ));
    {
        let guard = core.unlocked.lock().await;
        let rt = guard.as_ref().unwrap();
        assert_eq!(UploadPlacement::prepare(rt, None).unwrap().count(), Some(0));
    }
    // The second port on host 1 must be skipped despite a different label.
    // The skipped port must not consume the spare's group or the attempt cap.
    core.set_relay_placement(Placement::StorageGroup {
        key: URL_SAFE_NO_PAD.encode(hops[1].hop_pk),
        group: 2,
    })
    .await
    .unwrap();
    let chosen = [&hops[0], &hops[1], &grouped[0], &hops[2]];
    let saved = core
        .set_relay_placement(Placement::Selected {
            contact_id: contact_id.clone(),
            keys: chosen.map(|hop| URL_SAFE_NO_PAD.encode(hop.hop_pk)).into(),
        })
        .await
        .unwrap();
    assert_eq!(saved.separate_contacts, [contact_id.clone()]);
    let strict = {
        let guard = core.unlocked.lock().await;
        let rt = guard.as_ref().unwrap();
        assert_eq!(
            rt.separated_complete(&contact_id, grouped.iter().rev())
                .unwrap(),
            Some((2, saved.revision))
        );
        UploadPlacement::prepare(rt, Some((MessageScopeKind::Dm, &contact_id))).unwrap()
    };
    let mut candidates = grouped.to_vec();
    candidates.push(hops[1].clone());
    assert_eq!(strict.select(&mut candidates, Some(2)), Some(2));
    assert_eq!(candidates, [hops[0].clone(), hops[2].clone()]);
    assert!(strict.current(core).await);
    core.set_relay_placement(Placement::StorageGroup {
        key: URL_SAFE_NO_PAD.encode(hops[2].hop_pk),
        group: 1,
    })
    .await
    .unwrap();
    assert!(!strict.current(core).await);
    {
        let guard = core.unlocked.lock().await;
        let vault = &guard.as_ref().unwrap().vault;
        vault.set_dm_blocked(&contact_id, true).unwrap();
        vault.set_dm_removed(&contact_id, true).unwrap();
        assert!(vault.set_relay_separation(&contact_id, false).is_err());
        assert!(vault.set_relay_placement(&contact_id, None).is_err());
        vault.set_dm_removed(&contact_id, false).unwrap();
        assert!(vault.relay_separation_enabled(&contact_id).unwrap());
        assert_eq!(vault.relay_placements().unwrap(), saved.placements);
    }
    daemon.shutdown().await;
    for server in servers {
        server.shutdown();
    }
}
