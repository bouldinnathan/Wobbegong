//! Only a post's author can drive playback. Viewers request a short-lived,
//! private subscription instead of broadcasting their activity to the Space.
use super::*;
use wbg_overlay::SealedEnvelope;
use wbg_vault::SpaceRecord;

const LEASE: Duration = Duration::from_secs(60);

#[derive(PartialEq, Eq)]
struct Video {
    channel: String,
    epoch: u64,
    revision: u64,
    message: String,
    youtube: String,
}

// Keep the sequence after Stop so a late request cannot resubscribe a viewer.
struct Peer {
    video: Option<Video>,
    sequence: u64,
    expires: Instant,
}

#[derive(Default)]
pub(super) struct Subscriptions {
    hosts: HashMap<String, Peer>,
    viewers: HashMap<String, Peer>,
}

impl Subscriptions {
    fn recipients(
        &mut self,
        target: Video,
        author: String,
        hosting: bool,
        signal: WatchSyncSignal,
    ) -> Result<Vec<String>> {
        let now = Instant::now();
        if hosting {
            if matches!(signal, WatchSyncSignal::Request) {
                return Err(denied());
            }
            self.viewers.retain(|_, peer| peer.expires > now);
            let mut recipients = Vec::new();
            for (id, peer) in &mut self.viewers {
                if peer.video.as_ref() == Some(&target) {
                    recipients.push(id.clone());
                    if matches!(signal, WatchSyncSignal::Stop) {
                        peer.video = None;
                    }
                }
            }
            return Ok(recipients);
        }
        self.hosts.retain(|_, peer| peer.expires > now);
        match signal {
            WatchSyncSignal::Playback { .. } => return Err(denied()),
            WatchSyncSignal::Request => {
                let peer = self.hosts.entry(author.clone()).or_insert(Peer {
                    video: None,
                    sequence: 0,
                    expires: now,
                });
                peer.video = Some(target);
                peer.expires = now + LEASE;
            }
            WatchSyncSignal::Stop => {
                let Some(peer) = self
                    .hosts
                    .get_mut(&author)
                    .filter(|p| p.video.as_ref() == Some(&target))
                else {
                    return Ok(Vec::new());
                };
                peer.video = None;
            }
        }
        Ok(vec![author])
    }
}

#[derive(Serialize, Deserialize)]
struct Signal {
    sender: String,
    sequence: u64,
    sent_at_ms: u64,
    request: WatchSyncRequest,
}

impl Signal {
    fn signed_bytes(&self, space: &SpaceRecord, channel: &str, recipient: &str) -> Result<Vec<u8>> {
        encode_cbor_vec(&(
            "wbg.channel-watch.v1",
            &space.space_id,
            channel,
            space.epoch,
            recipient,
            self,
        ))
    }
}

fn denied() -> DaemonError {
    DaemonError::Forbidden("This playback action is not available for this channel post.".into())
}

fn video(
    rt: &UnlockedRuntime,
    space: &SpaceRecord,
    channel: &str,
    req: &WatchSyncRequest,
) -> Result<(Video, String)> {
    if !valid_watch_signal(req) || req.attachment_index != WATCH_LINK_NO_ATTACHMENT {
        return Err(DaemonError::InvalidInput(
            "Invalid YouTube playback options.".into(),
        ));
    }
    let missing = || DaemonError::NotFound("Channel video".into());
    let id = req.youtube_video_id.as_ref().ok_or_else(missing)?;
    let post = rt
        .vault
        .get_message(&req.message_id)?
        .filter(|post| {
            !post.deleted
                && post.scope_kind == MessageScopeKind::Channel
                && post.scope_id == channel
                && crate::youtube::message_has_video(&post.body, id)
        })
        .ok_or_else(missing)?;
    DaemonCore::ensure_active_space_member(space, &post.sender_id)?;
    Ok((
        Video {
            channel: channel.to_owned(),
            epoch: space.epoch,
            revision: rt.vault.space_access_revision(&space.space_id)?,
            message: post.message_id.clone(),
            youtube: id.clone(),
        },
        post.sender_id.clone(),
    ))
}

impl DaemonCore {
    pub(crate) async fn send_channel_watch(
        &self,
        channel: &str,
        request: WatchSyncRequest,
    ) -> Result<bool> {
        let (vault, frames) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            let space = Self::active_channel_space(rt, channel)?;
            let (target, author) = video(rt, &space, channel, &request)?;
            let hosting = author == rt.account_id_str;
            let recipients =
                rt.channel_watches
                    .recipients(target, author, hosting, request.signal)?;
            if recipients.is_empty() {
                return Ok(false);
            }
            let signal = Signal {
                sender: rt.account_id_str.clone(),
                sequence: rt.vault.next_local_seq()?,
                sent_at_ms: unix_ms(),
                request,
            };
            let mut frames = Vec::new();
            for id in recipients {
                let Some(peer) = Self::lookup_known_descriptor(rt, &id)
                    .filter(|d| d.account_id().to_wbg0_string() == id)
                else {
                    continue;
                };
                let Some(route) = Self::lookup_known_route(rt, &id) else {
                    continue;
                };
                let sig = rt
                    .identity
                    .sign(&signal.signed_bytes(&space, channel, &id)?);
                let bytes = Zeroizing::new(encode_cbor_vec(&(&signal, sig.as_slice()))?);
                let frame = AppMessage::ChannelWatch {
                    space_id: space.space_id.clone(),
                    channel_id: channel.to_string(),
                    epoch: space.epoch,
                    payload: SealedEnvelope::seal_to_x25519(&peer.x25519_pk, &bytes)?
                        .into_wire_bytes(),
                };
                frames.push((id, route, frame));
            }
            (Arc::clone(&rt.vault), frames)
        };

        // Recheck current membership at each handoff. Never enqueue offline playback.
        let vault = vault.as_ref();
        let mut sends = stream::iter(frames)
            .map(move |(id, route, frame)| async move {
                self.send_route_message_report_for(&route, frame, Some((vault, &id)))
                    .await
            })
            .buffer_unordered(8);
        let mut delivered: Result<bool> =
            Err(OverlayError::Transport("no route to watch participants").into());
        while let Some(result) = sends.next().await {
            delivered = delivered.or(result.map(|_| true));
        }
        delivered
    }

    pub(super) async fn receive_channel_watch(
        &self,
        space_id: &str,
        channel: &str,
        epoch: u64,
        payload: Vec<u8>,
    ) -> Result<()> {
        if payload.len() > 4096 {
            return Err(denied());
        }
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        let space = Self::active_channel_space(rt, channel)?;
        if space.space_id != space_id || space.epoch != epoch {
            return Err(denied());
        }
        let envelope = SealedEnvelope::from_wire_bytes(payload)?;
        let bytes = Zeroizing::new(envelope.open_for_identity(&rt.identity)?);
        let (signal, sig): (Signal, Vec<u8>) = decode_cbor_slice(&bytes)?;
        let sender = &signal.sender;
        let now_ms = unix_ms();
        if sender == &rt.account_id_str
            || signal.sequence == 0
            || signal.sent_at_ms > now_ms.saturating_add(WATCH_SYNC_CLOCK_SKEW_MS)
            || now_ms.saturating_sub(signal.sent_at_ms) > WATCH_SYNC_LIFETIME_MS
        {
            return Err(denied());
        }
        Self::ensure_active_space_member(&space, sender)?;
        let descriptor = Self::lookup_known_descriptor(rt, sender)
            .filter(|d| d.account_id().to_wbg0_string() == *sender)
            .ok_or_else(denied)?;
        descriptor.verify_message(
            &signal.signed_bytes(&space, channel, &rt.account_id_str)?,
            &sig.try_into().map_err(|_| denied())?,
        )?;
        let (target, author) = video(rt, &space, channel, &signal.request)?;
        let now = Instant::now();
        let peers = if author == rt.account_id_str {
            &mut rt.channel_watches.viewers
        } else if &author == sender {
            &mut rt.channel_watches.hosts
        } else {
            return Err(denied());
        };
        peers.retain(|_, peer| peer.expires > now);
        let peer = peers.entry(sender.clone()).or_insert(Peer {
            video: None,
            sequence: 0,
            expires: now,
        });
        if signal.sequence <= peer.sequence {
            return Ok(());
        }
        match signal.request.signal {
            WatchSyncSignal::Request if author == rt.account_id_str => {
                peer.video = Some(target);
                peer.expires = now + LEASE;
            }
            WatchSyncSignal::Playback { .. }
                if &author == sender && peer.video.as_ref() == Some(&target) => {}
            WatchSyncSignal::Stop => {
                peer.expires = now + LEASE;
                if peer.video.as_ref() == Some(&target) {
                    peer.video = None;
                } else {
                    peer.sequence = signal.sequence;
                    return Ok(());
                }
            }
            _ => return Err(denied()),
        }
        peer.sequence = signal.sequence;
        self.emit_event(
            "watch_sync",
            json!({
                "channel_id": channel, "sender_id": sender, "sequence": signal.sequence,
                "sent_at_ms": signal.sent_at_ms, "request": signal.request,
            }),
        );
        Ok(())
    }
}
