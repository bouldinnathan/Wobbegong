//! Shared Space keys protect signed participation announcements. Media uses
//! a separate key for each live recipient. Including its signed wrapper on
//! every packet lets the receiver recover after losing the first frame.
use super::*;
use serde::{Deserialize, Serialize};
use std::time::Instant;
use wbg_crypto::IdentityKeyPair;

type Join = [u8; 16];
const REFRESH: Duration = Duration::from_secs(25);
const EXPIRE: Duration = Duration::from_secs(90);
const MAX_WRAPPER: usize = 4096;
const CONTROL_CONTEXT: &str = "wbg.space-call.presence.v1";

#[test]
fn group_call_keys_require_current_joins_and_rotate_on_exit() {
    let sender = IdentityKeyPair::generate().unwrap();
    let recipient = IdentityKeyPair::generate().unwrap();
    let outsider = IdentityKeyPair::generate().unwrap();
    let room = "chan-fixture";
    let id = sender.account_id().to_wbg0_string();
    let label = context(room, 5, [1; 16], [2; 16]);
    let slot = MediaKeySlot::new(&sender, &recipient.descriptor(), &label, 7).unwrap();
    let frame = slot
        .encrypt(room, "screen", &sender.account_id(), 8, b"live")
        .unwrap();
    let bundle = SpaceEpochBundle::from_bytes(&slot.wrapper).unwrap();
    assert!(bundle.open(&outsider).is_err());
    let mut call = GroupCall::default();
    call.change_epoch(5);
    call.local_join(Some([2; 16]));
    let mut info = Presence {
        attempt: [1; 16],
        answer: None,
        sent_ms: unix_ms(),
    };
    call.observe(&id, CALL_CTRL_JOIN, &info);
    let read = |call: &mut GroupCall| {
        call.open(&recipient, room, &sender.account_id(), "screen", 8, &frame)
    };
    assert!(read(&mut call).is_err());
    info.answer = call.local;
    call.observe(&id, CALL_CTRL_JOIN, &info);
    assert_eq!(read(&mut call).unwrap().as_slice(), b"live");
    assert!(
        call.open(&recipient, room, &sender.account_id(), "audio", 8, &frame)
            .is_err()
    );
    call.outgoing.insert(id.clone(), slot);
    call.observe(&id, CALL_CTRL_LEAVE, &info);
    assert!(call.outgoing.is_empty() && call.incoming.is_empty());
    assert!(read(&mut call).is_err());
    call.local_join(Some([9; 16]));
    info.answer = call.local;
    call.observe(&id, CALL_CTRL_JOIN, &info);
    assert!(read(&mut call).is_err());
    assert!(call.expire(Instant::now() + EXPIRE));
    assert!(call.peers.is_empty());
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Presence {
    attempt: Join,
    answer: Option<Join>,
    sent_ms: u64,
}

struct Peer {
    attempt: Join,
    confirmed: bool,
    expires: Instant,
}

struct MediaKeySlot {
    key: SpaceEpochKey,
    wrapper: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct GroupCall {
    epoch: u64,
    local: Option<Join>,
    refresh: Option<Instant>,
    peers: BTreeMap<String, Peer>,
    outgoing: BTreeMap<String, MediaKeySlot>,
    incoming: BTreeMap<String, MediaKeySlot>,
}

impl GroupCall {
    fn change_epoch(&mut self, epoch: u64) {
        if self.epoch != epoch {
            self.outgoing.clear();
            self.incoming.clear();
            self.epoch = epoch;
        }
    }

    pub(super) fn reconcile(&mut self, epoch: u64, members: &[String]) {
        self.change_epoch(epoch);
        let prior = self.peers.len();
        self.peers.retain(|peer, _| members.contains(peer));
        if prior != self.peers.len() {
            self.outgoing.clear();
            self.incoming.retain(|peer, _| members.contains(peer));
        }
    }

    pub(super) fn local_join(&mut self, join: Option<Join>) {
        self.local = join;
        self.refresh = join.map(|_| Instant::now() + REFRESH);
        self.outgoing.clear();
        self.incoming.clear();
        for peer in self.peers.values_mut() {
            peer.confirmed = false;
        }
    }

    fn expire(&mut self, now: Instant) -> bool {
        let prior = self.peers.len();
        self.peers.retain(|_, entry| entry.expires > now);
        if prior == self.peers.len() {
            return false;
        }
        self.outgoing.clear();
        self.incoming
            .retain(|peer, _| self.peers.contains_key(peer));
        true
    }

    fn observe(&mut self, peer: &str, kind: &str, info: &Presence) -> Option<Join> {
        let previous = self.peers.get(peer);
        if kind == CALL_CTRL_LEAVE {
            if previous.is_some_and(|p| p.attempt == info.attempt) {
                self.peers.remove(peer);
                self.outgoing.clear();
                self.incoming.remove(peer);
            }
            return None;
        }
        let same = previous.is_some_and(|p| p.attempt == info.attempt);
        let ready = same && previous.is_some_and(|p| p.confirmed);
        let confirmed = ready || (self.local.is_some() && info.answer == self.local);
        if !same || ready != confirmed {
            self.outgoing.clear();
            self.incoming.remove(peer);
        }
        self.peers.insert(
            peer.to_string(),
            Peer {
                attempt: info.attempt,
                confirmed,
                expires: Instant::now() + EXPIRE,
            },
        );
        // Only the first matching reply gets a reply of its own.
        self.local.filter(|_| info.answer.is_none() || !ready)
    }

    fn roster(&self, me: &str) -> BTreeSet<String> {
        let mut ids: BTreeSet<_> = self
            .peers
            .iter()
            .filter(|(_, p)| self.local.is_none() || p.confirmed)
            .map(|(id, _)| id.clone())
            .collect();
        if self.local.is_some() {
            ids.insert(me.to_string());
        }
        ids
    }
}

fn context(room: &str, epoch: u64, sender: Join, recipient: Join) -> String {
    format!(
        "wbg.space-call.media.v1\0{room}\0{epoch}\0{}\0{}",
        hex::encode(sender),
        hex::encode(recipient)
    )
}

fn presence_bytes(
    room: &str,
    epoch: u64,
    kind: &str,
    seq: u64,
    info: &Presence,
) -> Result<Vec<u8>> {
    encode_cbor_vec(&(CONTROL_CONTEXT, room, epoch, kind, seq, info))
}

fn no_access() -> DaemonError {
    DaemonError::Forbidden("Join this voice channel again to refresh its participants.".into())
}

fn presence_message(
    rt: &mut UnlockedRuntime,
    room: &str,
    space_key: &SpaceEpochKey,
    kind: &str,
    attempt: Join,
    answer: Option<Join>,
) -> Result<AppMessage> {
    let seq = next_room_tx_seq(rt, room, true)?;
    let info = Presence {
        attempt,
        answer,
        sent_ms: unix_ms(),
    };
    let epoch = space_key.epoch();
    let signature = rt
        .identity
        .sign(&presence_bytes(room, epoch, kind, seq, &info)?);
    let signed = encode_cbor_vec(&(info, signature.to_vec()))?;
    let encrypted_frame = encrypt_call_frame(
        space_key,
        &format!("{CONTROL_CONTEXT}\0{room}"),
        &rt.account_id,
        seq,
        &signed,
    )?;
    Ok(AppMessage::VoiceCallFrame {
        room_id: room.to_string(),
        epoch,
        sender_id: rt.account_id.to_bytes(),
        kind: kind.to_string(),
        seq,
        encrypted_frame,
    })
}

fn verify_presence(
    rt: &UnlockedRuntime,
    room: &str,
    key: &SpaceEpochKey,
    sender: &AccountId,
    kind: &str,
    seq: u64,
    bytes: &[u8],
) -> Result<Presence> {
    if bytes.len() > 1024 {
        return Err(no_access());
    }
    let signed = Zeroizing::new(decrypt_call_frame(
        key,
        &format!("{CONTROL_CONTEXT}\0{room}"),
        sender,
        seq,
        bytes,
    )?);
    let (info, signature): (Presence, Vec<u8>) = decode_cbor_slice(&signed)?;
    if info.sent_ms.abs_diff(unix_ms()) > EXPIRE.as_millis() as u64
        || (kind == CALL_CTRL_LEAVE && info.answer.is_some())
    {
        return Err(no_access());
    }
    let descriptor = DaemonCore::lookup_known_descriptor(rt, &sender.to_wbg0_string())
        .filter(|d| d.account_id() == *sender)
        .ok_or_else(no_access)?;
    descriptor.verify_message(
        &presence_bytes(room, key.epoch(), kind, seq, &info)?,
        &signature.try_into().map_err(|_| no_access())?,
    )?;
    Ok(info)
}

pub(super) fn change(
    rt: &mut UnlockedRuntime,
    room: &str,
    resolved: &ResolvedCallRoom,
    joining: bool,
) -> Result<Option<AppMessage>> {
    if !resolved.space {
        return Ok(None);
    }
    let (kind, nonce) = if joining {
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| DaemonError::Io)?;
        (CALL_CTRL_JOIN, nonce)
    } else {
        let Some(nonce) = rt.group_calls.get(room).and_then(|call| call.local) else {
            return Ok(None);
        };
        (CALL_CTRL_LEAVE, nonce)
    };
    let msg = presence_message(rt, room, &resolved.epoch_key, kind, nonce, None);
    if !joining || msg.is_ok() {
        let call = rt.group_calls.entry(room.to_string()).or_default();
        call.change_epoch(resolved.epoch_key.epoch());
        call.expire(Instant::now());
        call.local_join(joining.then_some(nonce));
        let roster = call.roster(&rt.account_id_str);
        if roster.is_empty() {
            rt.active_calls.remove(room);
        } else {
            rt.active_calls.insert(room.to_string(), roster);
        }
    }
    msg.map(Some)
}

impl MediaKeySlot {
    fn new(
        identity: &IdentityKeyPair,
        descriptor: &IdentityDescriptor,
        label: &str,
        generation: u64,
    ) -> Result<Self> {
        let key = SpaceEpochKey::generate(generation)?;
        let wrapper =
            SpaceEpochBundle::seal(identity, label, &key, std::slice::from_ref(descriptor))?
                .to_bytes()?;
        if wrapper.len() > MAX_WRAPPER {
            return Err(DaemonError::PayloadTooLarge);
        }
        Ok(Self { key, wrapper })
    }

    fn encrypt(
        &self,
        room: &str,
        kind: &str,
        sender: &AccountId,
        seq: u64,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let ciphertext =
            encrypt_call_frame(&self.key, &format!("{room}\0{kind}"), sender, seq, data)?;
        let n = u16::try_from(self.wrapper.len()).map_err(|_| DaemonError::PayloadTooLarge)?;
        Ok([n.to_be_bytes().as_slice(), &self.wrapper, &ciphertext].concat())
    }
}

impl GroupCall {
    fn open(
        &mut self,
        identity: &IdentityKeyPair,
        room: &str,
        sender: &AccountId,
        kind: &str,
        seq: u64,
        frame: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let id = sender.to_wbg0_string();
        let peer = self
            .peers
            .get(&id)
            .filter(|p| p.confirmed && p.expires > Instant::now())
            .ok_or_else(no_access)?;
        let local = self.local.ok_or_else(no_access)?;
        let (len, data) = frame.split_at_checked(2).ok_or_else(no_access)?;
        let n = usize::from(u16::from_be_bytes([len[0], len[1]]));
        if n == 0 || n > MAX_WRAPPER {
            return Err(no_access());
        }
        let (wrapper, ciphertext) = data.split_at_checked(n).ok_or_else(no_access)?;
        let open = |key: &SpaceEpochKey| -> Result<_> {
            Ok(Zeroizing::new(decrypt_call_frame(
                key,
                &format!("{room}\0{kind}"),
                sender,
                seq,
                ciphertext,
            )?))
        };
        let last = self.incoming.get(&id);
        if let Some(slot) = last.filter(|entry| entry.wrapper == wrapper) {
            return open(&slot.key);
        }

        let bundle = SpaceEpochBundle::from_bytes(wrapper)?;
        if bundle.issuer.account_id() != *sender
            || bundle.entries.len() != 1
            || bundle.epoch == 0
            || bundle.epoch > seq
            || last.is_some_and(|entry| entry.key.epoch() >= bundle.epoch)
            || bundle.space_id != context(room, self.epoch, peer.attempt, local)
        {
            return Err(no_access());
        }
        let key = bundle.open(identity)?;
        let plaintext = open(&key)?;
        self.incoming.insert(
            id,
            MediaKeySlot {
                key,
                wrapper: wrapper.to_vec(),
            },
        );
        Ok(plaintext)
    }
}

type Routed = (PrivateRoute, AppMessage);

pub(super) fn prepare(
    rt: &mut UnlockedRuntime,
    room: &str,
    resolved: &ResolvedCallRoom,
    kind: &str,
    seq: u64,
    data: &[u8],
) -> Result<(Vec<Routed>, usize)> {
    let epoch = resolved.epoch_key.epoch();
    let call = rt.group_calls.get(room).ok_or_else(no_access)?;
    let local = call.local.ok_or_else(no_access)?;
    let now = Instant::now();
    let audience: Vec<_> = resolved
        .recipient_ids
        .iter()
        .filter_map(|id| {
            let peer = call
                .peers
                .get(id)
                .filter(|p| p.confirmed && p.expires > now)?;
            Some((id, peer.attempt))
        })
        .collect();
    // Bound the scratch space used for individually addressed copies.
    if (data.len() + MAX_WRAPPER).saturating_mul(audience.len()) > 16 * 1024 * 1024 {
        return Err(DaemonError::PayloadTooLarge);
    }
    let mut routes = Vec::new();
    for &(id, attempt) in &audience {
        let Some(route) = DaemonCore::lookup_known_route(rt, id) else {
            continue;
        };
        let descriptor = if rt
            .group_calls
            .get(room)
            .is_some_and(|c| c.epoch != epoch || !c.outgoing.contains_key(id))
        {
            Some(
                DaemonCore::lookup_known_descriptor(rt, id)
                    .filter(|d| d.account_id().to_wbg0_string() == *id)
                    .ok_or_else(no_access)?,
            )
        } else {
            None
        };
        let call = rt.group_calls.get_mut(room).ok_or_else(no_access)?;
        call.change_epoch(epoch);
        if let Some(descriptor) = descriptor {
            let slot = MediaKeySlot::new(
                &rt.identity,
                &descriptor,
                &context(room, epoch, local, attempt),
                seq,
            )?;
            call.outgoing.insert(id.clone(), slot);
        }
        let encrypted_frame = call.outgoing.get(id).ok_or_else(no_access)?.encrypt(
            room,
            kind,
            &rt.account_id,
            seq,
            data,
        )?;
        routes.push((
            route,
            AppMessage::VoiceCallFrame {
                room_id: room.to_string(),
                epoch,
                sender_id: rt.account_id.to_bytes(),
                kind: kind.to_string(),
                seq,
                encrypted_frame,
            },
        ));
    }
    Ok((routes, audience.len()))
}

impl DaemonCore {
    pub(super) fn expire_group_call(&self, rt: &mut UnlockedRuntime, room: &str) {
        if rt
            .group_calls
            .get_mut(room)
            .is_some_and(|call| call.expire(Instant::now()))
        {
            self.report_group_roster(rt, room);
        }
    }

    fn report_group_roster(&self, rt: &mut UnlockedRuntime, room: &str) {
        let Some(call) = rt.group_calls.get(room) else {
            return;
        };
        let participants = call.roster(&rt.account_id_str);
        if rt.active_calls.get(room) == Some(&participants) {
            return;
        }
        if participants.is_empty() {
            if rt.active_calls.remove(room).is_none() {
                return;
            }
        } else {
            rt.active_calls
                .insert(room.to_string(), participants.clone());
        }
        self.emit_event(
            "call_state",
            json!({"room_id": room, "participants": participants}),
        );
    }

    pub(super) async fn receive_group_frame(
        &self,
        room: &str,
        epoch: u64,
        sender: &AccountId,
        kind: &str,
        seq: u64,
        bytes: &[u8],
    ) -> Result<()> {
        let action = match kind {
            CALL_CTRL_JOIN | CALL_CTRL_LEAVE => CallAction::Presence,
            "audio" | "screen" => CallAction::Media,
            CALL_CAMERA if room.starts_with(BROADCAST_PREFIX) => CallAction::Media,
            _ => return Ok(()),
        };
        if call_room_id(room)? != room {
            return Ok(());
        }
        let peer = sender.to_wbg0_string();
        let response = {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else {
                return Ok(());
            };
            if sender == &rt.account_id {
                return Ok(());
            }
            let space_key = Self::resolve_call_room_inbound(rt, room, epoch, &peer, action)?;
            let key = (room.to_string(), sender.to_bytes(), epoch);
            let Some(next) = rt
                .call_rx_seq
                .get(&key)
                .copied()
                .unwrap_or_default()
                .after_frame(kind, seq)?
            else {
                return Ok(());
            };
            if matches!(action, CallAction::Media) {
                if !rt.joined_calls.contains(room) {
                    return Ok(());
                }
                let call = rt.group_calls.get_mut(room).ok_or_else(no_access)?;
                call.change_epoch(epoch);
                let body = call.open(&rt.identity, room, sender, kind, seq, bytes)?;
                if kind == CALL_CAMERA {
                    validate_camera_frame(&body)?;
                }
                rt.call_rx_seq.insert(key, next);
                self.emit_event("call_frame", json!({
                    "room_id": room, "kind": kind, "sender_id": peer, "seq": seq, "data_b64": STANDARD.encode(&*body),
                }));
                return Ok(());
            }
            let info = verify_presence(rt, room, &space_key, sender, kind, seq, bytes)?;
            let call = rt.group_calls.entry(room.to_string()).or_default();
            if info.answer.is_some() && info.answer != call.local {
                return Ok(());
            }
            call.change_epoch(epoch);
            call.expire(Instant::now());
            let answer = call.observe(&peer, kind, &info);
            rt.call_rx_seq.insert(key, next);
            self.report_group_roster(rt, room);
            if let Some(local) = answer
                && let Some(route) = Self::lookup_known_route(rt, &peer)
            {
                Some((
                    route,
                    presence_message(
                        rt,
                        room,
                        &space_key,
                        CALL_CTRL_JOIN,
                        local,
                        Some(info.attempt),
                    )?,
                ))
            } else {
                None
            }
        };
        if let Some((route, message)) = response {
            self.send_route_message(&route, message).await?;
        }
        Ok(())
    }

    pub(crate) async fn refresh_group_calls(&self) {
        let mut sends = Vec::new();
        {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else { return };
            if rt.group_calls.is_empty() {
                return;
            }
            let now = Instant::now();
            let rooms: Vec<_> = rt.group_calls.keys().cloned().collect();
            for room in rooms {
                let Some(call) = rt.group_calls.get_mut(&room) else {
                    continue;
                };
                let expired = call.expire(now);
                let idle = call.local.is_none() && call.peers.is_empty();
                let due = call
                    .local
                    .filter(|_| call.refresh.is_some_and(|t| t <= now));
                if expired {
                    self.report_group_roster(rt, &room);
                }
                if idle {
                    rt.group_calls.remove(&room);
                    continue;
                }
                let Some(attempt) = due else { continue };
                if let Some(call) = rt.group_calls.get_mut(&room) {
                    call.refresh = Some(now + REFRESH);
                }
                let Ok(resolved) =
                    Self::resolve_call_room_outbound(rt, &room, CallAction::Presence)
                else {
                    continue;
                };
                if !resolved.space || !rt.joined_calls.contains(&room) {
                    continue;
                }
                let Ok(msg) = presence_message(
                    rt,
                    &room,
                    &resolved.epoch_key,
                    CALL_CTRL_JOIN,
                    attempt,
                    None,
                ) else {
                    continue;
                };
                for route in Self::routes_for_peer_ids(rt, &resolved.recipient_ids) {
                    sends.push((route, msg.clone()));
                }
            }
        }
        if !sends.is_empty() {
            let dispatch = stream::iter(sends).for_each_concurrent(4, |(route, msg)| async move {
                let _ = self.send_route_message(&route, msg).await;
            });
            let _ = tokio::time::timeout(PICTURE_FRAME_DISPATCH_TIMEOUT, dispatch).await;
        }
    }
}
